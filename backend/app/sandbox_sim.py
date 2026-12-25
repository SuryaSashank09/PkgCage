"""Docker sandbox runner, strace parser, canary planter, and inert simulator (SRS FR-17..FR-21, EH-4, EH-5, EH-7, SEC-1..SEC-7).

NEVER executes untrusted package code on the host process (SEC-1).
When Docker is available and an archive is provided, runs each queued package inside an
isolated non-root container attached ONLY to an internal `--internal` Docker network shared
with the PkgCage DNS/HTTP Sink container, streaming `strace` events and enforcing the 120s
timeout (EH-5) and crash/interrupt container cleanup (EH-7).
When Docker is absent, inert fixtures continue to work in labeled `inert_simulation` mode,
while real user-uploaded packages requiring sandboxing are marked `incomplete` (EH-4 / BR-5).
"""

from __future__ import annotations

import atexit
import base64
import json
import posixpath
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .config import SANDBOX_TIMEOUT_S
from .fetcher import ArchiveLimitError, ArchiveSafetyError, safe_extract_archive
from .validation import strip_control_chars, validate_npm_install_path

_ACTIVE_LOCK = threading.Lock()
_ACTIVE_CONTAINERS: set[str] = set()
_ACTIVE_NETWORKS: set[str] = set()

_STRACE_PID_BRACKET_RE = re.compile(r"^\[pid\s+(\d+)\]\s+(.*)$")
_STRACE_PID_BARE_RE = re.compile(r"^(\d+)\s+(.*)$")
_STRACE_TS_RE = re.compile(r"^\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+(.*)$")
_STRACE_UNFINISHED_RE = re.compile(r"^([A-Za-z0-9_]+)\((.*)<unfinished \.\.\.>$")
_STRACE_RESUMED_RE = re.compile(r"^<\.\.\.\s+([A-Za-z0-9_]+)\s+resumed>\s*(.*)$")
_STRACE_INLINE_ATTACH_RE = re.compile(r"^(.*)strace:\s+Process\s+(\d+)\s+attached\s*$")
_STRACE_SIGNAL_EXIT_RE = re.compile(r"^\+\+\+\s+(?:exited with (\d+)|killed by [A-Z0-9_+]+(?:\s+\(core dumped\))?)\s+\+\+\+$")
_STRACE_EXIT_SYSCALL_RE = re.compile(r"^exit(?:_group)?\((-?\d+)?\)\s*=\s*\?$")
_STRACE_RETURN_RE = re.compile(
    r"\)\s*=\s*(-?\d+|0x[0-9a-fA-F]+|\?)(?:\s+([A-Z0-9_]+))?(?:\s+(?:\([^)]*\)|<[^>]*>))*\s*$"
)
_STRACE_CLONE_BODY_RE = re.compile(r"^(clone3?|v?fork)\((.*)$")

_CRED_PATH_HINTS = (".env", ".aws/credentials", ".ssh/id_", ".npmrc", ".pypirc", ".kube/config", ".netrc")
_AMBIGUOUS_CRED_FILENAMES = frozenset({"credentials", ".env", ".npmrc", ".pypirc", ".netrc", "config", "id_rsa", "id_ed25519"})
_SENSITIVE_SHELL_BINS = (
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/bash",
    "/usr/bin/bash",
    "/bin/dash",
    "/usr/bin/dash",
    "/bin/ash",
    "/usr/bin/zsh",
    "/usr/bin/curl",
    "/usr/bin/wget",
    "/usr/bin/nc",
    "/bin/nc",
    "/usr/bin/ncat",
)
_SENSITIVE_SHELL_NAMES = frozenset({"sh", "bash", "dash", "ash", "zsh", "curl", "wget", "nc", "ncat"})
def _build_wrapper_script(ecosystem: str) -> str:
    """Return the exact canonical sh -c script executed inside PkgCage's sandbox container."""
    if ecosystem == "npm":
        return (
            'exec 2>&1; '
            'if [ -d /work/staged_nm ]; then mkdir -p /work/node_modules && cp -r /work/staged_nm/. /work/node_modules/; fi && '
            'if [ -d /work/deps ]; then npm install --offline --ignore-scripts --no-audit --no-fund --no-save /work/deps/*.tgz; fi && '
            'npm install --offline --no-audit --no-fund "/work/$PKGCAGE_ARCHIVE_FILE" && '
            'node -e "const p=require(\'/work/node_modules/.package-lock.json\').packages||{};'
            'const t=process.env.PKGCAGE_TARGET_PKG;'
            'const k=(t&&p[\'node_modules/\'+t])?(\'node_modules/\'+t):Object.keys(p).find(x=>x.startsWith(\'node_modules/\'));'
            'const mod=k?k.slice(\'node_modules/\'.length):t;require(mod);"'
        )
    return (
        'exec 2>&1; '
        'pip install --no-index --no-deps --user "/work/$PKGCAGE_ARCHIVE_FILE" && '
        'python3 -c "import importlib, os; importlib.import_module(os.environ[\'PKGCAGE_TARGET_PKG\'].replace(\'-\', \'_\'))"'
    )


_WRAPPER_SCRIPTS_EXACT: dict[str, tuple[str, ...]] = {
    "npm": (
        _build_wrapper_script("npm"),
        (
            'exec 2>&1; '
            'if [ -d /work/deps ]; then npm install --offline --ignore-scripts --no-audit --no-fund --no-save /work/deps/*.tgz; fi && '
            'npm install --offline --no-audit --no-fund "/work/$PKGCAGE_ARCHIVE_FILE" && '
            'node -e "const p=require(\'/work/node_modules/.package-lock.json\').packages||{};'
            'const t=process.env.PKGCAGE_TARGET_PKG;'
            'const k=(t&&p[\'node_modules/\'+t])?(\'node_modules/\'+t):Object.keys(p).find(x=>x.startsWith(\'node_modules/\'));'
            'const mod=k?k.slice(\'node_modules/\'.length):t;require(mod);"'
        ),
        (
            'npm install --offline --no-audit --no-fund "/work/$PKGCAGE_ARCHIVE_FILE" && '
            'node -e "const p=require(\'/work/node_modules/.package-lock.json\').packages||{};'
            'const k=Object.keys(p).find(x=>x.startsWith(\'node_modules/\'));'
            'const mod=k?k.slice(\'node_modules/\'.length):process.env.PKGCAGE_TARGET_PKG;'
            'require(mod);"'
        ),
        'npm install --offline --no-audit --no-fund "/work/$PKGCAGE_ARCHIVE_FILE"',
    ),
    "pypi": (
        _build_wrapper_script("pypi"),
        (
            'pip install --no-index --no-deps --user "/work/$PKGCAGE_ARCHIVE_FILE" && '
            'python3 -c "import importlib, os; importlib.import_module(os.environ[\'PKGCAGE_TARGET_PKG\'].replace(\'-\', \'_\'))"'
        ),
        'pip install --no-index --no-deps --user "/work/$PKGCAGE_ARCHIVE_FILE"',
    ),
}
_WRAPPER_SCRIPT_PREFIXES = tuple(_WRAPPER_SCRIPTS_EXACT["npm"] + _WRAPPER_SCRIPTS_EXACT["pypi"])
_HARNESS_SCRIPT_PREFIXES = (
    "const p=require('/work/node_modules/.package-lock.json')",
    "import importlib, os; importlib.import_module(",
)
_PKG_MANAGER_BINS = frozenset({"npm", "pip", "pip3"})
_CONNECT_INVALID_ERRNOS = frozenset({"EBADF", "EFAULT", "EINVAL", "ENOTSOCK"})


def _register_resource(container_id: str | None = None, network_id: str | None = None) -> None:
    with _ACTIVE_LOCK:
        if container_id:
            _ACTIVE_CONTAINERS.add(container_id)
        if network_id:
            _ACTIVE_NETWORKS.add(network_id)


def _unregister_resource(container_id: str | None = None, network_id: str | None = None) -> None:
    with _ACTIVE_LOCK:
        if container_id:
            _ACTIVE_CONTAINERS.discard(container_id)
        if network_id:
            _ACTIVE_NETWORKS.discard(network_id)


def _cleanup_active_at_exit() -> None:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return
    with _ACTIVE_LOCK:
        containers = list(_ACTIVE_CONTAINERS)
        networks = list(_ACTIVE_NETWORKS)
    for cid in containers:
        subprocess.run([docker_bin, "rm", "-f", cid], capture_output=True, check=False, timeout=10)
    for nid in networks:
        subprocess.run([docker_bin, "network", "rm", nid], capture_output=True, check=False, timeout=10)


atexit.register(_cleanup_active_at_exit)


def cleanup_orphan_containers() -> dict[str, int]:
    """Remove any leftover PkgCage containers and internal networks from crashed/interrupted runs (EH-7, AT-13)."""
    docker_bin = shutil.which("docker")
    removed = {"containers": 0, "networks": 0}
    if not docker_bin:
        return removed
    try:
        ps = subprocess.run(
            [docker_bin, "ps", "-aq", "--filter", "label=pkgcage.managed=true"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        cids = [line.strip() for line in ps.stdout.splitlines() if line.strip()]
        for cid in cids:
            subprocess.run([docker_bin, "rm", "-f", cid], capture_output=True, timeout=10, check=False)
            removed["containers"] += 1

        nets = subprocess.run(
            [docker_bin, "network", "ls", "-q", "--filter", "label=pkgcage.managed=true"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        nids = [line.strip() for line in nets.stdout.splitlines() if line.strip()]
        for nid in nids:
            subprocess.run([docker_bin, "network", "rm", nid], capture_output=True, timeout=10, check=False)
            removed["networks"] += 1
    except (OSError, subprocess.SubprocessError):
        pass
    return removed


REQUIRED_SANDBOX_IMAGES: tuple[str, ...] = (
    "pkgcage/sink:latest",
    "pkgcage/node-sandbox:latest",
    "pkgcage/python-sandbox:latest",
)
SANDBOX_PROBE_IMAGES: tuple[str, ...] = (
    "pkgcage/node-sandbox:latest",
    "pkgcage/python-sandbox:latest",
)


def _probe_restricted_container(docker_bin: str, image: str) -> tuple[bool, str]:
    """Verify a sandbox image can start under full isolation flags without pulling or running package code."""
    probe_name = f"pkgcage-probe-{secrets.token_hex(6)}"
    cmd = [
        docker_bin, "run", "--rm", "--pull=never",
        "--name", probe_name,
        "--label", "pkgcage.managed=true",
        "--user", "10001:10001",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=512m",
        "--cpus=1.0",
        "--pids-limit=128",
        "--network=none",
        image,
        "strace", "-e", "trace=none", "true",
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        if res.returncode == 0:
            return True, ""
        err = strip_control_chars((res.stderr or res.stdout or "").strip(), single_line=True)[:160]
        try:
            subprocess.run([docker_bin, "rm", "-f", probe_name], capture_output=True, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
        return False, err or f"exit status {res.returncode}"
    except subprocess.TimeoutExpired:
        try:
            subprocess.run([docker_bin, "rm", "-f", probe_name], capture_output=True, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
        return False, "restricted container probe timed out after 10s"
    except (OSError, subprocess.SubprocessError) as exc:
        try:
            subprocess.run([docker_bin, "rm", "-f", probe_name], capture_output=True, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
        return False, type(exc).__name__


def probe_docker() -> dict[str, Any]:
    """Check Docker daemon connectivity, local sandbox image presence, and restricted container startup."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {
            "available": False,
            "daemon_available": False,
            "images_ready": False,
            "sandbox_ready": False,
            "missing_images": list(REQUIRED_SANDBOX_IMAGES),
            "present_images": [],
            "mode": "inert_simulation",
            "detail": "Docker CLI not found on host; untrusted package code is never executed on host (SEC-1 / EH-4).",
        }

    daemon_version = ""
    try:
        res = subprocess.run(
            [docker_bin, "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode == 0:
            daemon_version = res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        daemon_version = ""

    if not daemon_version:
        return {
            "available": False,
            "daemon_available": False,
            "images_ready": False,
            "sandbox_ready": False,
            "missing_images": list(REQUIRED_SANDBOX_IMAGES),
            "present_images": [],
            "mode": "inert_simulation",
            "detail": "Docker CLI present but daemon unavailable; falling back to safe static-only / inert simulation mode.",
        }

    present_images: list[str] = []
    missing_images: list[str] = []
    for image in REQUIRED_SANDBOX_IMAGES:
        try:
            inspect_res = subprocess.run(
                [docker_bin, "image", "inspect", "--format", "{{.Id}}", image],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if inspect_res.returncode == 0 and inspect_res.stdout.strip():
                present_images.append(image)
            else:
                missing_images.append(image)
        except (OSError, subprocess.SubprocessError):
            missing_images.append(image)

    if missing_images:
        return {
            "available": False,
            "daemon_available": True,
            "images_ready": False,
            "sandbox_ready": False,
            "missing_images": missing_images,
            "present_images": present_images,
            "mode": "images_missing",
            "version": daemon_version,
            "detail": (
                f"Docker daemon {daemon_version} is reachable, but required sandbox image(s) "
                f"are missing locally: {', '.join(missing_images)}."
            ),
        }

    for sbx_image in SANDBOX_PROBE_IMAGES:
        ok, err_detail = _probe_restricted_container(docker_bin, sbx_image)
        if not ok:
            return {
                "available": False,
                "daemon_available": True,
                "images_ready": True,
                "sandbox_ready": False,
                "missing_images": [],
                "present_images": present_images,
                "probe_failed_image": sbx_image,
                "mode": "sandbox_probe_failed",
                "version": daemon_version,
                "detail": (
                    f"Docker daemon {daemon_version} and required images are present, "
                    f"but restricted container startup probe failed for {sbx_image}"
                    + (f": {err_detail}" if err_detail else ".")
                ),
            }

    return {
        "available": True,
        "daemon_available": True,
        "images_ready": True,
        "sandbox_ready": True,
        "missing_images": [],
        "present_images": present_images,
        "mode": "docker_ready",
        "version": daemon_version,
        "detail": (
            f"Docker daemon {daemon_version} and all {len(REQUIRED_SANDBOX_IMAGES)} "
            "required sandbox images passed restricted container readiness checks."
        ),
    }


def encode_canary_variants(value: str) -> dict[str, str]:
    """Compute exact encodings searched by the Sink (FR-21)."""
    raw = value.encode("utf-8")
    return {
        "plain": value,
        "base64": base64.b64encode(raw).decode("ascii"),
        "hex": raw.hex(),
        "url_encoded": quote(value, safe=""),
    }


_AWS_KEY_ID_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_AWS_SECRET_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_OPAQUE_TOKEN_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _random_canary_token(prefix: str, length: int, alphabet: str) -> str:
    """Generate a high-entropy synthetic canary token free of scanner fingerprint markers."""
    body_len = max(1, length - len(prefix))
    while True:
        val = prefix + "".join(secrets.choice(alphabet) for _ in range(body_len))
        low = val.lower()
        if "canary" in low or "pkgcage" in low or val.startswith("AKIAIOSFODNN"):
            continue
        return val


def build_canary_bundle(package_id: str) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Generate unique non-fingerprintable synthetic canary values per run (FR-20, SEC-F5)."""
    aws_key = _random_canary_token("AKIA", 20, _AWS_KEY_ID_ALPHABET)
    aws_secret = _random_canary_token("", 40, _AWS_SECRET_ALPHABET)
    api_tok = _random_canary_token("tok_", 36, _OPAQUE_TOKEN_ALPHABET)
    values = {
        "AWS_ACCESS_KEY_ID": aws_key,
        "AWS_SECRET_ACCESS_KEY": aws_secret,
        "PKGCAGE_API_TOKEN": api_tok,
    }
    records = [
        {"package_id": package_id, "name": "AWS_ACCESS_KEY_ID", "location": "env + ~/.aws/credentials", "value": aws_key, "matched": False},
        {"package_id": package_id, "name": "AWS_SECRET_ACCESS_KEY", "location": "env + ~/.aws/credentials", "value": aws_secret, "matched": False},
        {"package_id": package_id, "name": "PKGCAGE_API_TOKEN", "location": "env + .env", "value": api_tok, "matched": False},
    ]
    return values, records


def _split_strace_prefix(raw: str, default_pid: int | None = 1) -> tuple[int | None, bool, str]:
    """Extract optional pid ([pid N] or N) and timestamp prefix without inferring parent PID."""
    has_explicit_pid = False
    pid = default_pid
    rest = raw

    m_br = _STRACE_PID_BRACKET_RE.match(rest)
    if m_br:
        pid = int(m_br.group(1))
        has_explicit_pid = True
        rest = m_br.group(2).strip()
    else:
        m_bare = _STRACE_PID_BARE_RE.match(rest)
        if m_bare:
            pid = int(m_bare.group(1))
            has_explicit_pid = True
            rest = m_bare.group(2).strip()

    m_ts = _STRACE_TS_RE.match(rest)
    if m_ts:
        rest = m_ts.group(1).strip()

    return pid, has_explicit_pid, rest


def _parse_return_trailer(body: str) -> tuple[bool, int | None, str | None, bool | None, bool]:
    """Parse strace '= <ret> [ERRNO]' suffix.

    Returns (return_parsed, int_value_or_none, errno_or_none, succeeded_or_none, uncertain_outcome).
    Interrupted ('= ? ERESTARTSYS', '= ? <unavailable>') or truncated trailers NEVER set succeeded=True.
    """
    m = _STRACE_RETURN_RE.search(body)
    if not m:
        return False, None, None, None, False
    ret_tok = m.group(1)
    errno = m.group(2)
    if ret_tok == "?":
        return True, None, errno or "INTERRUPTED", False, True
    try:
        ret_val = int(ret_tok, 16) if ret_tok.startswith("0x") else int(ret_tok)
    except ValueError:
        return False, None, errno, None, True
    succeeded = (ret_val >= 0) and (errno is None)
    return True, ret_val, errno, succeeded, False


def _parse_c_quoted_string(text: str, pos: int) -> tuple[str, int, bool, bool]:
    """Parse a C-style quoted strace string literal at text[pos] == '"'.

    Handles escaped quotes, backslashes, hex/octal escapes, and trailing strace '...' truncation.
    Returns (decoded, next_pos, closed_quote, strace_ellipsis).
    """
    n = len(text)
    if pos >= n or text[pos] != '"':
        return "", pos, False, False
    i = pos + 1
    out: list[str] = []
    escape_map = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "0": "\0"}
    while i < n:
        ch = text[i]
        if ch == '"':
            i += 1
            ellipsis = False
            if text[i : i + 3] == "...":
                ellipsis = True
                i += 3
            return "".join(out), i, True, ellipsis
        if ch == "\\":
            i += 1
            if i >= n:
                out.append("\\")
                return "".join(out), i, False, False
            esc = text[i]
            if esc == "x" and i + 2 < n:
                hex_part = text[i + 1 : i + 3]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 3
                    continue
            if esc in "01234567":
                oct_digits = esc
                j = i + 1
                while j < min(n, i + 3) and text[j] in "01234567":
                    oct_digits += text[j]
                    j += 1
                out.append(chr(int(oct_digits, 8)))
                i = j
                continue
            out.append(escape_map.get(esc, esc))
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), i, False, False


def _skip_ws_and_commas(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in " \t\r\n,":
        pos += 1
    return pos


def _parse_strace_argv_list(text: str, pos: int) -> tuple[list[str], str, int, bool]:
    """Parse strace argv list '[...]' handling ']' and escapes inside quoted strings."""
    n = len(text)
    if pos >= n or text[pos] != "[":
        return [], "", pos, False
    start = pos
    i = pos + 1
    argv: list[str] = []
    truncated = False
    while i < n:
        ch = text[i]
        if ch in " \t\r\n,":
            i += 1
            continue
        if ch == "]":
            i += 1
            return argv, text[start:i], i, truncated
        if ch == '"':
            val, next_i, closed, ellipsis = _parse_c_quoted_string(text, i)
            argv.append(val)
            if not closed or ellipsis:
                truncated = True
            i = next_i
            continue
        if text[i : i + 2] == "/*":
            end_c = text.find("*/", i + 2)
            i = n if end_c == -1 else end_c + 2
            continue
        if text[i : i + 3] == "...":
            truncated = True
            i += 3
            continue
        i += 1
    return argv, text[start:i], i, True


def _parse_dirfd_token(raw_token: str) -> tuple[str, str | None]:
    """Extract dirfd kind ('AT_FDCWD', fd) and optional strace -y path annotation '5</dir>'."""
    tok = raw_token.strip()
    m_ann = re.match(r"^\d+<(.+)>$", tok)
    if m_ann:
        return tok, posixpath.normpath(m_ann.group(1))
    return tok, None


def _resolve_syscall_path(
    raw_path: str,
    *,
    dirfd: str | None = None,
    dirfd_path: str | None = None,
    proc_cwd: str | None = None,
) -> tuple[str | None, bool]:
    """Resolve POSIX path relative to dirfd / cwd. Returns (resolved_path, is_resolved)."""
    if not raw_path:
        return None, False
    if raw_path.startswith("/"):
        return posixpath.normpath(raw_path), True
    if dirfd_path is not None and dirfd_path.startswith("/"):
        return posixpath.normpath(posixpath.join(dirfd_path, raw_path)), True
    if dirfd in (None, "AT_FDCWD") and proc_cwd is not None and proc_cwd.startswith("/"):
        return posixpath.normpath(posixpath.join(proc_cwd, raw_path)), True
    return None, False


def _is_sensitive_shell_binary(binary: str) -> bool:
    base = binary.rsplit("/", 1)[-1]
    return binary in _SENSITIVE_SHELL_BINS or base in _SENSITIVE_SHELL_NAMES


def _is_trusted_wrapper_execve(
    binary: str,
    argv: list[str],
    *,
    expected_ecosystem: str | None = None,
    expected_script: str | None = None,
    truncated: bool = False,
) -> bool:
    """Verify exact PkgCage outer wrapper sh -c command without accepting arbitrary trailing suffixes."""
    if truncated:
        return False
    base = binary.rsplit("/", 1)[-1]
    if base not in ("sh", "bash", "dash", "ash"):
        return False
    if len(argv) != 3 or argv[0].rsplit("/", 1)[-1] not in ("sh", "bash", "dash", "ash") or argv[1] != "-c":
        return False
    cmd = argv[2]
    if expected_script is not None:
        return cmd == expected_script
    ecos = (expected_ecosystem,) if expected_ecosystem in _WRAPPER_SCRIPTS_EXACT else ("npm", "pypi")
    for eco in ecos:
        if cmd in _WRAPPER_SCRIPTS_EXACT[eco]:
            return True
    return False


def _is_package_manager_execve(binary: str, argv: list[str]) -> bool:
    base = binary.rsplit("/", 1)[-1]
    if base in _PKG_MANAGER_BINS:
        return len(argv) >= 2 and argv[1] == "install"
    if base == "node" and len(argv) >= 3:
        return ("npm-cli.js" in argv[1] or argv[1].endswith("/npm")) and argv[2] == "install"
    if base in ("python", "python3") and len(argv) >= 4:
        return argv[1:4] == ["-m", "pip", "install"]
    return False


def _is_harness_import_execve(binary: str, argv: list[str]) -> bool:
    base = binary.rsplit("/", 1)[-1]
    if base not in ("node", "python", "python3"):
        return False
    if len(argv) < 3 or argv[1] not in ("-e", "-c"):
        return False
    return any(argv[2].startswith(prefix) for prefix in _HARNESS_SCRIPT_PREFIXES)


def _parse_execve_like_body(body: str) -> dict[str, Any] | None:
    """Parse execve(...) or execveat(...) body using C-string/argv scanner."""
    is_execveat = body.startswith("execveat(")
    if not body.startswith("execve(") and not is_execveat:
        return None
    pos = len("execveat(") if is_execveat else len("execve(")
    dirfd = None
    dirfd_path = None
    if is_execveat:
        qpos = body.find('"', pos)
        if qpos == -1:
            return None
        dirfd_raw = body[pos:qpos].rstrip(" ,")
        dirfd, dirfd_path = _parse_dirfd_token(dirfd_raw)
        pos = qpos
    pos = _skip_ws_and_commas(body, pos)
    if pos >= len(body) or body[pos] != '"':
        return None
    raw_bin, pos, closed, bin_ellipsis = _parse_c_quoted_string(body, pos)
    if not closed and not bin_ellipsis:
        return None
    pos = _skip_ws_and_commas(body, pos)
    argv: list[str] = []
    argv_raw = "[]"
    argv_truncated = False
    if pos < len(body) and body[pos] == "[":
        argv, argv_raw, pos, argv_truncated = _parse_strace_argv_list(body, pos)
    trailer_flags = body[pos:]
    return {
        "syscall": "execveat" if is_execveat else "execve",
        "dirfd": dirfd,
        "dirfd_path": dirfd_path,
        "binary": raw_bin,
        "argv": argv,
        "argv_raw": argv_raw,
        "truncated": bool(bin_ellipsis or argv_truncated),
        "at_empty_path": is_execveat and "AT_EMPTY_PATH" in trailer_flags,
    }


def _parse_open_like_body(body: str) -> dict[str, Any] | None:
    """Parse open(...), openat(...), or openat2(...) body cleanly."""
    m = re.match(r"^(open(?:at|at2)?)\(", body)
    if not m:
        return None
    syscall_name = m.group(1)
    pos = m.end()
    dirfd = None
    dirfd_path = None
    if syscall_name in ("openat", "openat2"):
        # dirfd precedes first quoted pathname (excluding optional <dir> inside dirfd annotation if not quoted)
        qpos = body.find('"', pos)
        if qpos == -1:
            return None
        dirfd_raw = body[pos:qpos].rstrip(" ,")
        if not dirfd_raw:
            return None
        dirfd, dirfd_path = _parse_dirfd_token(dirfd_raw)
        pos = qpos
    pos = _skip_ws_and_commas(body, pos)
    if pos >= len(body) or body[pos] != '"':
        return None
    raw_path, _, closed, ellipsis = _parse_c_quoted_string(body, pos)
    if not closed:
        return None
    return {
        "syscall": syscall_name,
        "dirfd": dirfd,
        "dirfd_path": dirfd_path,
        "raw_path": raw_path,
        "truncated": ellipsis,
    }


def _parse_completed_syscall(
    pid: int,
    body: str,
    t_ms: int,
    *,
    proc_cwd: str | None = None,
) -> dict[str, Any] | None:
    """Parse one complete syscall body into a structured internal observation dict."""
    ret_parsed, ret_val, errno, succeeded, uncertain_outcome = _parse_return_trailer(body)

    if body.startswith("chdir("):
        raw_dir, _, closed, ellipsis = _parse_c_quoted_string(body, len("chdir("))
        if closed and ret_parsed and succeeded is True:
            if ellipsis or not raw_dir:
                return {"kind": "chdir_uncertain", "t_ms": t_ms, "pid": pid, "raw_path": raw_dir}
            resolved, is_res = _resolve_syscall_path(raw_dir, proc_cwd=proc_cwd)
            if is_res:
                return {"kind": "chdir", "t_ms": t_ms, "pid": pid, "path": resolved}
            return {"kind": "chdir_uncertain", "t_ms": t_ms, "pid": pid, "raw_path": raw_dir}
        return None

    if body.startswith("fchdir("):
        if ret_parsed and succeeded is True:
            # Handle annotated fchdir(5</home/sandbox/.aws>) if available, else unknown cwd
            m_ann = re.match(r"^fchdir\(\d+<([^>]+)>\)", body)
            new_cwd = posixpath.normpath(m_ann.group(1)) if m_ann else None
            return {"kind": "chdir", "t_ms": t_ms, "pid": pid, "path": new_cwd}
        return None

    m_clone = _STRACE_CLONE_BODY_RE.match(body)
    if m_clone:
        syscall_name = m_clone.group(1)
        args_str = m_clone.group(2)
        if uncertain_outcome or not ret_parsed or succeeded is not True or ret_val is None or ret_val <= 0:
            return {
                "kind": "failed_process_create",
                "t_ms": t_ms,
                "pid": pid,
                "syscall": syscall_name,
                "errno": errno,
                "return_parsed": ret_parsed,
                "uncertain_outcome": uncertain_outcome,
            }
        return {
            "kind": "process_create",
            "t_ms": t_ms,
            "pid": pid,
            "child_pid": ret_val,
            "is_thread": "CLONE_THREAD" in args_str,
            "shares_fs": "CLONE_FS" in args_str,
            "syscall": syscall_name,
        }

    exec_info = _parse_execve_like_body(body)
    if exec_info is not None:
        raw_bin = exec_info["binary"]
        resolved_bin, bin_resolved = _resolve_syscall_path(
            raw_bin,
            dirfd=exec_info["dirfd"],
            dirfd_path=exec_info["dirfd_path"],
            proc_cwd=proc_cwd,
        )
        effective_bin = resolved_bin if bin_resolved and resolved_bin else raw_bin
        argv = exec_info["argv"]
        if uncertain_outcome:
            return {
                "kind": "interrupted_syscall",
                "t_ms": t_ms,
                "pid": pid,
                "syscall": exec_info["syscall"],
                "errno": errno,
                "detail": f"Interrupted {exec_info['syscall']}({effective_bin}) = ? {errno}",
            }
        if not ret_parsed or succeeded is not True:
            return {
                "kind": "failed_execve",
                "t_ms": t_ms,
                "pid": pid,
                "syscall": exec_info["syscall"],
                "binary": effective_bin,
                "errno": errno,
                "return_parsed": ret_parsed,
            }
        is_shell = bool(exec_info["at_empty_path"] and not effective_bin) or _is_sensitive_shell_binary(effective_bin)
        detail = (
            f"Executed fd-based binary via execveat(AT_EMPTY_PATH) {exec_info['argv_raw'][:120]}"
            if exec_info["at_empty_path"] and not effective_bin
            else f"{effective_bin} {exec_info['argv_raw'][:140]}"
        )
        return {
            "kind": "event",
            "event": {
                "t_ms": t_ms,
                "pid": pid,
                "syscall": exec_info["syscall"],
                "detail": detail,
                "flag": "warn" if is_shell else "normal",
            },
            "binary": effective_bin,
            "argv": argv,
            "args": exec_info["argv_raw"],
            "is_shell": is_shell,
            "truncated": bool(exec_info.get("truncated")),
        }

    open_info = _parse_open_like_body(body)
    if open_info is not None:
        raw_path = open_info["raw_path"]
        resolved_path, is_resolved = _resolve_syscall_path(
            raw_path,
            dirfd=open_info["dirfd"],
            dirfd_path=open_info["dirfd_path"],
            proc_cwd=proc_cwd,
        )
        check_path = resolved_path if is_resolved and resolved_path else raw_path
        is_cred = any(hint in check_path for hint in _CRED_PATH_HINTS)
        if not is_cred:
            # Ambiguous relative open of credential-like basename when dirfd/cwd is unknown
            if (
                not is_resolved
                and posixpath.basename(raw_path) in _AMBIGUOUS_CRED_FILENAMES
                and ret_parsed
                and succeeded is True
            ):
                return {
                    "kind": "unresolved_relative_open",
                    "t_ms": t_ms,
                    "pid": pid,
                    "syscall": open_info["syscall"],
                    "raw_path": raw_path,
                    "dirfd": open_info["dirfd"],
                }
            return None
        if uncertain_outcome:
            return {
                "kind": "interrupted_syscall",
                "t_ms": t_ms,
                "pid": pid,
                "syscall": open_info["syscall"],
                "errno": errno,
                "detail": f"Interrupted {open_info['syscall']}({check_path}) = ? {errno}",
            }
        # Failed open/openat (e.g., ENOENT, EACCES) or truncated line must NEVER be treated as a file read.
        if not ret_parsed or succeeded is not True:
            return {
                "kind": "failed_open",
                "t_ms": t_ms,
                "pid": pid,
                "syscall": open_info["syscall"],
                "path": check_path,
                "errno": errno,
                "return_parsed": ret_parsed,
            }
        return {
            "kind": "event",
            "event": {
                "t_ms": t_ms,
                "pid": pid,
                "syscall": "openat",
                "detail": f"Opened credential/canary path: {check_path}",
                "flag": "warn",
            },
        }

    m_conn = re.match(r"^connect\([^,]+,\s*\{([^}]+)\}", body)
    if m_conn:
        sock = m_conn.group(1)
        if "AF_UNIX" in sock or "AF_NETLINK" in sock:
            return None
        if not ret_parsed or errno in _CONNECT_INVALID_ERRNOS:
            return {
                "kind": "failed_connect",
                "t_ms": t_ms,
                "pid": pid,
                "syscall": "connect",
                "errno": errno,
                "return_parsed": ret_parsed,
            }
        if uncertain_outcome:
            return {
                "kind": "interrupted_syscall",
                "t_ms": t_ms,
                "pid": pid,
                "syscall": "connect",
                "errno": errno,
                "detail": f"Interrupted connect({sock[:120]}) = ? {errno}",
            }
        suffix = f" ({errno})" if errno else ""
        return {
            "kind": "event",
            "event": {
                "t_ms": t_ms,
                "pid": pid,
                "syscall": "connect",
                "detail": f"Outbound socket connect({sock[:120]}){suffix}",
                "flag": "warn",
            },
        }

    return None


class StraceAnalyzer:
    """Stateful strace -f stream parser with <unfinished>/<resumed> reassembly and O(1)/bounded process ancestry."""

    _OBS_CLASSES = ("cred", "net", "shell", "role", "normal")
    _SECURITY_CLASSES = ("cred", "net", "shell")

    def __init__(
        self,
        max_events: int = 500,
        *,
        wrapper_expected: bool = False,
        expected_ecosystem: str | None = None,
        expected_script: str | None = None,
        max_procs: int = 4096,
    ) -> None:
        self.max_events = max(10, int(max_events))
        self.max_procs = max(64, int(max_procs))
        self.wrapper_expected = wrapper_expected
        self.expected_ecosystem = expected_ecosystem
        self.expected_script = expected_script
        self.root_pid: int | None = None
        self.root_generation: int | None = None
        self.root_verified = False
        self.missing_root = False
        self._proc_seq = 0
        self._obs_seq = 0
        self._nodes_since_prune = 0
        self._provisional_unprefixed_pid: int | None = None
        self._inline_split: tuple[int, str, int, int] | None = None
        self._pending: dict[int, tuple[str, str, int]] = {}
        self._pending_seq: dict[int, int] = {}
        self._active_procs: dict[int, dict[str, Any]] = {}
        self._recent_unlinked_exited: dict[int, dict[str, Any]] = {}
        self._pid_gen_counts: dict[int, int] = {}
        self._max_gen_entries = self.max_procs * 2
        self._pid_gen_table_capped = False
        self._children_by_parent: dict[tuple[int, int], list[dict[str, Any]]] = {}
        self._all_procs: list[dict[str, Any]] = []
        self._total_process_count = 0
        self._total_thread_count = 0
        self._has_unknown_ancestry = False
        self._unattributed_pids_sample: set[int] = set()
        self.evicted_process_records = 0
        self.proc_limit_exceeded = False

        # Separate bounded ingestion buckets for confirmed vs uncertain ancestry so unknown floods never crowd out confirmed package evidence
        role_cap = max(64, self.max_events // 5)
        self._class_caps: dict[str, int] = {
            "cred": self.max_events,
            "net": self.max_events,
            "shell": self.max_events,
            "role": role_cap,
            "normal": self.max_events,
        }
        self._confirmed_buckets: dict[str, list[tuple[int, dict[str, Any], dict[str, Any]]]] = {
            c: [] for c in self._OBS_CLASSES
        }
        self._uncertain_buckets: dict[str, list[tuple[int, dict[str, Any], dict[str, Any]]]] = {
            c: [] for c in self._OBS_CLASSES
        }
        self._ingested_by_class: dict[str, int] = {c: 0 for c in self._OBS_CLASSES}
        self._dropped_confirmed_by_class: dict[str, int] = {c: 0 for c in self._OBS_CLASSES}
        self._dropped_uncertain_by_class: dict[str, int] = {c: 0 for c in self._OBS_CLASSES}

        self.events: list[dict[str, Any]] = []
        self.unfinished_orphans = 0
        self.resumed_orphans = 0
        self.malformed_lines = 0
        self.interrupted_syscalls = 0
        self.unresolved_relative_opens = 0
        self.unresolved_paths = 0
        self.failed_open_count = 0
        self.failed_exec_count = 0
        self.failed_connect_count = 0
        self.failed_process_create_count = 0
        self.wrapper_suppressed_count = 0
        self.process_create_events = 0
        self.dropped_normal_events = 0
        self.dropped_warn_events = 0

    def _next_pid_generation(self, pid: int) -> int:
        gen = self._pid_gen_counts.pop(pid, 0) + 1
        self._pid_gen_counts[pid] = gen
        while len(self._pid_gen_counts) > self._max_gen_entries:
            self._pid_gen_table_capped = True
            evict_pid = next((k for k in self._pid_gen_counts if k not in self._active_procs and k != pid), None)
            if evict_pid is None:
                evict_pid = next((k for k in self._pid_gen_counts if k != pid), None)
            if evict_pid is None:
                break
            self._pid_gen_counts.pop(evict_pid, None)
        return gen

    def _prune_proc_history_if_needed(self, *, force: bool = False) -> None:
        """Bound retained process history strictly to max_procs using O(1) amortized cooldown."""
        if len(self._all_procs) <= self.max_procs:
            return
        cooldown = max(256, self.max_procs // 4)
        if not force and self._nodes_since_prune < cooldown:
            return
        self._nodes_since_prune = 0

        critical_keep: list[dict[str, Any]] = []
        live_desc: list[dict[str, Any]] = []
        evictable: list[dict[str, Any]] = []

        for p in self._all_procs:
            key = (p["pid"], p["generation"])
            has_children = bool(self._children_by_parent.get(key))
            if p["ancestry_status"] == "root" or p.get("_retained_obs", False):
                critical_keep.append(p)
            elif p["alive"] and (p["ancestry_status"] == "verified_descendant" or has_children):
                live_desc.append(p)
            else:
                evictable.append(p)

        excess = len(self._all_procs) - self.max_procs
        dropped: list[dict[str, Any]] = []
        if excess > 0:
            drop_evict = min(excess, len(evictable))
            if drop_evict > 0:
                dropped.extend(evictable[:drop_evict])
                evictable = evictable[drop_evict:]
                excess -= drop_evict

        # If live descendants still exceed safe cap, drop oldest unretained live descendants and mark incomplete
        if excess > 0:
            self.proc_limit_exceeded = True
            drop_live = min(excess, len(live_desc))
            if drop_live > 0:
                dropped.extend(live_desc[:drop_live])
                live_desc = live_desc[drop_live:]
                excess -= drop_live

        if excess > 0:
            self.proc_limit_exceeded = True
            non_root = [p for p in critical_keep if p["ancestry_status"] != "root"]
            roots = [p for p in critical_keep if p["ancestry_status"] == "root"]
            drop_crit = min(excess, len(non_root))
            dropped.extend(non_root[:drop_crit])
            critical_keep = roots + non_root[drop_crit:]

        if dropped:
            drop_keys = {(p["pid"], p["generation"]) for p in dropped}
            for p in dropped:
                if self._active_procs.get(p["pid"]) is p:
                    self._active_procs.pop(p["pid"], None)
                if self._recent_unlinked_exited.get(p["pid"]) is p:
                    self._recent_unlinked_exited.pop(p["pid"], None)
                if p["ancestry_status"] == "unknown":
                    self._has_unknown_ancestry = True
                    if len(self._unattributed_pids_sample) < 256:
                        self._unattributed_pids_sample.add(p["pid"])
                self.evicted_process_records += 1
            for k in drop_keys:
                self._children_by_parent.pop(k, None)
            # Prune references to dropped children inside surviving parents' lists
            for pkey, clist in list(self._children_by_parent.items()):
                filtered = [c for c in clist if (c["pid"], c["generation"]) not in drop_keys]
                if filtered:
                    self._children_by_parent[pkey] = filtered
                else:
                    self._children_by_parent.pop(pkey, None)

        self._all_procs = critical_keep + live_desc + evictable
        self._all_procs.sort(key=lambda p: p["first_seen_order"])

    def _new_proc(
        self,
        pid: int,
        *,
        ppid: int | None,
        parent_gen: int | None,
        ancestry_status: str,
        depth: int | None,
        role: str,
        is_thread: bool = False,
        cwd: str | None = None,
        tgid: int | None = None,
    ) -> dict[str, Any]:
        self._proc_seq += 1
        self._nodes_since_prune += 1
        self._recent_unlinked_exited.pop(pid, None)
        gen = self._next_pid_generation(pid)
        node = {
            "pid": pid,
            "generation": gen,
            "ppid": ppid,
            "parent_generation": parent_gen,
            "ancestry_status": ancestry_status,
            "depth": depth,
            "role": role,
            "is_thread": is_thread,
            "tgid": pid if not is_thread else tgid,
            "cwd": cwd,
            "first_seen_order": self._proc_seq,
            "commands": [],
            "alive": True,
            "exited": False,
            "exit_code": None,
            "_retained_obs": False,
        }
        self._active_procs[pid] = node
        self._all_procs.append(node)
        if is_thread:
            self._total_thread_count += 1
        else:
            self._total_process_count += 1
        if ppid is not None and parent_gen is not None:
            self._children_by_parent.setdefault((ppid, parent_gen), []).append(node)
        self._prune_proc_history_if_needed()
        return node

    def _ensure_proc(self, pid: int) -> dict[str, Any]:
        existing = self._active_procs.get(pid)
        if existing is not None:
            return existing
        # Never assume the first seen PID is root before ancestry / wrapper evidence is established.
        return self._new_proc(
            pid,
            ppid=None,
            parent_gen=None,
            ancestry_status="unknown",
            depth=None,
            role="unknown",
        )

    def _propagate_descendants(self, parent_node: dict[str, Any]) -> None:
        """Iteratively propagate verified ancestry, depth, and CWD via parent->children index."""
        queue: deque[dict[str, Any]] = deque([parent_node])
        visited: set[tuple[int, int]] = set()
        while queue:
            cur = queue.popleft()
            key = (cur["pid"], cur["generation"])
            if key in visited:
                continue
            visited.add(key)
            for child in self._children_by_parent.get(key, ()):
                if cur["ancestry_status"] in ("root", "verified_descendant"):
                    child["ancestry_status"] = "verified_descendant"
                    child["depth"] = None if cur["depth"] is None else cur["depth"] + 1
                    if child["cwd"] is None and cur["cwd"] is not None:
                        child["cwd"] = cur["cwd"]
                    if child["role"] == "unknown":
                        child["role"] = "package_process"
                queue.append(child)

    def _promote_root(self, node: dict[str, Any], *, role: str, verified: bool) -> None:
        self.root_pid = node["pid"]
        self.root_generation = node["generation"]
        self.root_verified = verified
        node["ancestry_status"] = "root"
        node["depth"] = 0
        node["role"] = role
        if node["cwd"] is None and verified:
            node["cwd"] = "/work"
        self._propagate_descendants(node)

    def _attach_existing_child_node(
        self,
        parent_node: dict[str, Any],
        existing: dict[str, Any],
        child_pid: int,
        is_thread: bool,
        child_tgid: int | None,
    ) -> None:
        existing["ppid"] = parent_node["pid"]
        existing["parent_generation"] = parent_node["generation"]
        if not existing["is_thread"] and is_thread:
            self._total_process_count = max(0, self._total_process_count - 1)
            self._total_thread_count += 1
        existing["is_thread"] = is_thread
        existing["tgid"] = child_tgid
        self._children_by_parent.setdefault((parent_node["pid"], parent_node["generation"]), []).append(existing)
        if existing["cwd"] is None and parent_node["cwd"] is not None:
            existing["cwd"] = parent_node["cwd"]
        if parent_node["ancestry_status"] in ("root", "verified_descendant"):
            existing["ancestry_status"] = "verified_descendant"
            existing["depth"] = None if parent_node["depth"] is None else parent_node["depth"] + 1
            if parent_node["role"] in ("package_manager", "package_harness", "package_process", "wrapper_shell", "unknown"):
                existing["role"] = "package_process"
            self._unattributed_pids_sample.discard(child_pid)
        self._propagate_descendants(existing)

    def _record_child(
        self,
        parent_node: dict[str, Any],
        child_pid: int,
        is_thread: bool,
        *,
        syscall_start_seq: int | None = None,
    ) -> None:
        self.process_create_events += 1
        existing = self._active_procs.get(child_pid)
        child_tgid = parent_node.get("tgid") if is_thread else child_pid
        if existing is not None and not existing["exited"] and existing["ancestry_status"] == "unknown":
            # Out-of-order strace -f emission: child ran before parent's <... clone resumed> completed.
            self._attach_existing_child_node(parent_node, existing, child_pid, is_thread, child_tgid)
            return

        # vfork/clone race: child ran and exited (e.g. ENOENT fallback) before parent's <... vfork resumed> arrived.
        if existing is None and syscall_start_seq is not None:
            exited_cand = self._recent_unlinked_exited.get(child_pid)
            if (
                exited_cand is not None
                and exited_cand["ancestry_status"] == "unknown"
                and exited_cand["ppid"] is None
                and exited_cand["first_seen_order"] > syscall_start_seq
            ):
                self._recent_unlinked_exited.pop(child_pid, None)
                self._attach_existing_child_node(parent_node, exited_cand, child_pid, is_thread, child_tgid)
                return

        if parent_node["ancestry_status"] in ("root", "verified_descendant"):
            status = "verified_descendant"
            depth = None if parent_node["depth"] is None else parent_node["depth"] + 1
            role = "package_process"
        else:
            status = "unknown"
            depth = None
            role = "unknown"

        self._new_proc(
            child_pid,
            ppid=parent_node["pid"],
            parent_gen=parent_node["generation"],
            ancestry_status=status,
            depth=depth,
            role=role,
            is_thread=is_thread,
            cwd=parent_node["cwd"],
            tgid=child_tgid,
        )

    def _mark_exited(self, pid: int, exit_code: int | None = None, *, kill_thread_group: bool = False) -> None:
        self._pending.pop(pid, None)
        self._pending_seq.pop(pid, None)
        node = self._active_procs.pop(pid, None)
        if node is None:
            return
        node["alive"] = False
        node["exited"] = True
        node["exit_code"] = exit_code
        if node["ancestry_status"] == "unknown" and node["ppid"] is None:
            self._recent_unlinked_exited[pid] = node
            if len(self._recent_unlinked_exited) > self.max_procs:
                self._recent_unlinked_exited.pop(next(iter(self._recent_unlinked_exited)), None)
        if kill_thread_group:
            tgid = node.get("tgid")
            if tgid is not None:
                for peer_pid, peer in list(self._active_procs.items()):
                    if peer.get("tgid") == tgid and peer.get("is_thread"):
                        self._pending.pop(peer_pid, None)
                        self._pending_seq.pop(peer_pid, None)
                        self._active_procs.pop(peer_pid, None)
                        peer["alive"] = False
                        peer["exited"] = True
                        peer["exit_code"] = exit_code
                        if peer["ancestry_status"] == "unknown" and peer["ppid"] is None:
                            self._recent_unlinked_exited[peer_pid] = peer
                            if len(self._recent_unlinked_exited) > self.max_procs:
                                self._recent_unlinked_exited.pop(next(iter(self._recent_unlinked_exited)), None)

    def _root_node(self) -> dict[str, Any] | None:
        return getattr(self, "_root_node_ref", None)

    def _resolve_event_flag_and_attribution(
        self,
        node: dict[str, Any],
        obs: dict[str, Any],
    ) -> tuple[dict[str, Any], bool, bool]:
        """Return (event_dict, confirmed_package_attributed, is_wrapper_suppressed)."""
        ev = dict(obs["event"])
        syscall = ev["syscall"]
        is_wrapper_exec = False

        if syscall in ("execve", "execveat"):
            binary = obs.get("binary", "")
            argv = obs.get("argv") or []
            is_first_exec = len(node["commands"]) == 0
            if len(node["commands"]) < 10:
                node["commands"].append(f"{binary} {obs.get('args', '')[:80]}")
            if (
                node["ancestry_status"] == "root"
                and node["generation"] == 1
                and is_first_exec
                and _is_trusted_wrapper_execve(
                    binary,
                    argv,
                    expected_ecosystem=self.expected_ecosystem,
                    expected_script=self.expected_script,
                    truncated=bool(obs.get("truncated")),
                )
            ):
                node["role"] = "wrapper_shell"
                ev["flag"] = "normal"
                ev["detail"] = f"{ev['detail']} [trusted wrapper]"
                self.wrapper_suppressed_count += 1
                is_wrapper_exec = True
            elif node["role"] == "wrapper_shell" and not is_first_exec:
                # Shell optimization (exec without fork) replaced wrapper with harness/manager
                if _is_package_manager_execve(binary, argv):
                    node["role"] = "package_manager"
                    ev["flag"] = "normal"
                elif _is_harness_import_execve(binary, argv):
                    node["role"] = "package_harness"
                    ev["flag"] = "normal"
                else:
                    node["role"] = "package_process"
            else:
                root = self._root_node()
                if (
                    root is not None
                    and root["role"] == "wrapper_shell"
                    and node["ppid"] == root["pid"]
                    and node["parent_generation"] == root["generation"]
                    and not node["is_thread"]
                    and is_first_exec
                ):
                    if _is_package_manager_execve(binary, argv):
                        node["role"] = "package_manager"
                        ev["flag"] = "normal"
                    elif _is_harness_import_execve(binary, argv):
                        node["role"] = "package_harness"
                        ev["flag"] = "normal"

        if node["ancestry_status"] == "unknown":
            # Never silence suspicious actions from unlinked PIDs; preserve raw flag + mark uncertain lineage!
            ev["detail"] = f"{ev['detail']} [ancestry: unknown — unverified lineage]"
            ev["ancestry_status"] = "unknown"
            ev["attribution"] = "uncertain"
            return ev, False, False

        ev["ancestry_status"] = node["ancestry_status"]
        if is_wrapper_exec:
            ev["attribution"] = "wrapper_suppressed"
            return ev, False, True

        attributed = node["ancestry_status"] in ("root", "verified_descendant")
        ev["attribution"] = "package" if attributed else "uncertain"
        return ev, attributed, False

    def _realias_provisional_root(self, real_pid: int) -> None:
        """Reconcile initial unprefixed placeholder PID 1 with the true Linux PID once strace reveals it."""
        prov_node = self._active_procs.pop(1, None)
        if prov_node is None:
            return
        prov_node["pid"] = real_pid
        if not prov_node["is_thread"]:
            prov_node["tgid"] = real_pid
        self._active_procs[real_pid] = prov_node
        if 1 in self._pid_gen_counts:
            self._pid_gen_counts[real_pid] = self._pid_gen_counts.pop(1)
        gen = prov_node["generation"]
        if (1, gen) in self._children_by_parent:
            children = self._children_by_parent.pop((1, gen))
            for c in children:
                c["ppid"] = real_pid
            self._children_by_parent[(real_pid, gen)] = children
        if 1 in self._pending:
            self._pending[real_pid] = self._pending.pop(1)
        if 1 in self._pending_seq:
            self._pending_seq[real_pid] = self._pending_seq.pop(1)
        if self.root_pid == 1:
            self.root_pid = real_pid
        for bucket_map in (self._confirmed_buckets, self._uncertain_buckets):
            for lst in bucket_map.values():
                for _, node, obs in lst:
                    if node is prov_node:
                        obs["event"]["pid"] = real_pid
        for ev in self.events:
            if ev.get("pid") == 1:
                ev["pid"] = real_pid
        if self._inline_split is not None and self._inline_split[0] == 1:
            self._inline_split = (real_pid, self._inline_split[1], self._inline_split[2], self._inline_split[3])
        self._provisional_unprefixed_pid = None

    def feed_line(self, line: str, t_ms: int) -> dict[str, Any] | None:
        """Consume one strace line, handle inline Process attached splits, <unfinished>/<resumed>, and root aliasing."""
        raw = strip_control_chars(line.strip(), single_line=True)
        if not raw:
            return None

        # Continuation fragment of a syscall line interrupted mid-output by 'strace: Process N attached\n'
        has_prefix_or_ts = bool(
            _STRACE_PID_BRACKET_RE.match(raw)
            or _STRACE_PID_BARE_RE.match(raw)
            or _STRACE_TS_RE.match(raw)
        )
        split_start_seq: int | None = None
        if (
            self._inline_split is not None
            and not raw.startswith("strace:")
            and not has_prefix_or_ts
        ):
            split_pid, prefix_frag, split_t_ms, split_start_seq = self._inline_split
            self._inline_split = None
            pid = split_pid
            has_explicit_pid = True
            sep = "" if (prefix_frag.endswith("(") or raw.startswith((",", ")", "<unfinished"))) else " "
            rest = f"{prefix_frag}{sep}{raw}"
            t_ms = t_ms if t_ms >= split_t_ms else split_t_ms
        else:
            if raw.startswith("strace:"):
                return None
            default_pid = self.root_pid if self.root_pid is not None else self._provisional_unprefixed_pid
            pid, has_explicit_pid, rest = _split_strace_prefix(raw, default_pid=default_pid)
            if not rest:
                return None
            if pid is None:
                pid = 1
                if not has_explicit_pid and self._provisional_unprefixed_pid is None:
                    self._provisional_unprefixed_pid = 1

        if self._inline_split is not None and pid == self._inline_split[0]:
            self._inline_split = None
            self.unfinished_orphans += 1

        m_inline_att = _STRACE_INLINE_ATTACH_RE.match(rest)
        if m_inline_att:
            prefix_frag = m_inline_att.group(1)
            if re.match(r"^[A-Za-z0-9_]+\(", prefix_frag):
                self._ensure_proc(pid)
                self._inline_split = (pid, prefix_frag, t_ms, self._proc_seq)
                return None
            self.malformed_lines += 1
            return None

        m_exit_banner = _STRACE_SIGNAL_EXIT_RE.match(rest)
        if m_exit_banner:
            code = int(m_exit_banner.group(1)) if m_exit_banner.group(1) is not None else None
            self._mark_exited(pid, code)
            return None

        if rest.startswith("--- SIG"):
            return None

        if _STRACE_EXIT_SYSCALL_RE.match(rest):
            m_code = re.search(r"\((-?\d+)\)", rest)
            self._mark_exited(
                pid,
                int(m_code.group(1)) if m_code else None,
                kill_thread_group=rest.startswith("exit_group("),
            )
            return None

        m_unfin = _STRACE_UNFINISHED_RE.match(rest)
        if m_unfin:
            if pid in self._pending:
                self.unfinished_orphans += 1
            self._ensure_proc(pid)
            prefix_body = rest[: -len("<unfinished ...>")].rstrip()
            self._pending[pid] = (m_unfin.group(1), prefix_body, t_ms)
            self._pending_seq[pid] = split_start_seq if split_start_seq is not None else self._proc_seq
            return None

        resumed_start_seq: int | None = None
        m_res = _STRACE_RESUMED_RE.match(rest)
        if m_res:
            resumed_name = m_res.group(1)
            suffix = m_res.group(2).lstrip()
            if (
                has_explicit_pid
                and pid != 1
                and self._provisional_unprefixed_pid == 1
                and pid not in self._pending
                and pid not in self._active_procs
                and pid not in self._pid_gen_counts
                and 1 in self._pending
                and self._pending[1][0] == resumed_name
            ):
                self._realias_provisional_root(pid)
            pending = self._pending.pop(pid, None)
            resumed_start_seq = self._pending_seq.pop(pid, None)
            if not pending or pending[0] != resumed_name:
                self.resumed_orphans += 1
                return None
            _, prefix_body, start_t_ms = pending
            sep = "" if (prefix_body.endswith("(") or suffix.startswith((",", ")"))) else " "
            body = f"{prefix_body}{sep}{suffix}"
            effective_t_ms = t_ms if t_ms >= start_t_ms else start_t_ms
        else:
            if not re.match(r"^[A-Za-z0-9_]+\(", rest):
                self.malformed_lines += 1
                return None
            if pid in self._pending:
                self._pending.pop(pid, None)
                self._pending_seq.pop(pid, None)
                self.unfinished_orphans += 1
            body = rest
            effective_t_ms = t_ms

        if not re.match(r"^[A-Za-z0-9_]+\(", body):
            self.malformed_lines += 1
            return None

        node = self._ensure_proc(pid)
        obs = _parse_completed_syscall(pid, body, effective_t_ms, proc_cwd=node["cwd"])
        if obs is None:
            return None

        kind = obs["kind"]
        if kind == "chdir":
            new_cwd = obs.get("path")
            node["cwd"] = new_cwd
            tgid = node.get("tgid")
            if tgid is not None:
                for peer in self._active_procs.values():
                    if peer.get("tgid") == tgid:
                        peer["cwd"] = new_cwd
            return None
        if kind == "chdir_uncertain":
            node["cwd"] = None
            tgid = node.get("tgid")
            if tgid is not None:
                for peer in self._active_procs.values():
                    if peer.get("tgid") == tgid:
                        peer["cwd"] = None
            self.unresolved_paths += 1
            return None
        if kind == "process_create":
            start_seq = resumed_start_seq if resumed_start_seq is not None else split_start_seq
            self._record_child(node, obs["child_pid"], bool(obs.get("is_thread")), syscall_start_seq=start_seq)
            return None
        if kind == "failed_process_create":
            self.failed_process_create_count += 1
            if obs.get("uncertain_outcome"):
                self.interrupted_syscalls += 1
            return None
        if kind == "interrupted_syscall":
            self.interrupted_syscalls += 1
            return None
        if kind == "unresolved_relative_open":
            self.unresolved_relative_opens += 1
            self.unresolved_paths += 1
            return None
        if kind == "failed_open":
            self.failed_open_count += 1
            return None
        if kind == "failed_execve":
            self.failed_exec_count += 1
            return None
        if kind == "failed_connect":
            self.failed_connect_count += 1
            return None

        # Check genuine root wrapper identification (never let a child or package args claim root!)
        if (
            obs["event"]["syscall"] == "execve"
            and self.root_pid is None
            and node["ppid"] is None
            and node["generation"] == 1
            and not node["commands"]
            and _is_trusted_wrapper_execve(
                obs.get("binary", ""),
                obs.get("argv") or [],
                expected_ecosystem=self.expected_ecosystem,
                expected_script=self.expected_script,
                truncated=bool(obs.get("truncated")),
            )
        ):
            self._root_node_ref = node
            self._promote_root(node, role="wrapper_shell", verified=True)

        self._obs_seq += 1
        seq = self._obs_seq
        ev = obs["event"]
        obs_bin = obs.get("binary", "")
        obs_argv = obs.get("argv") or []
        is_trusted_root_exec = (
            ev["syscall"] == "execve"
            and node is self._root_node()
            and not node["commands"]
            and _is_trusted_wrapper_execve(
                obs_bin,
                obs_argv,
                expected_ecosystem=self.expected_ecosystem,
                expected_script=self.expected_script,
                truncated=bool(obs.get("truncated")),
            )
        )
        is_role_exec = (
            ev["syscall"] in ("execve", "execveat")
            and not node["commands"]
            and (
                is_trusted_root_exec
                or (
                    self.root_pid is not None
                    and node["ppid"] == self.root_pid
                    and node["parent_generation"] == self.root_generation
                    and not node["is_thread"]
                    and (_is_package_manager_execve(obs_bin, obs_argv) or _is_harness_import_execve(obs_bin, obs_argv))
                )
            )
        )
        if ev["syscall"] == "openat" and ev["flag"] == "warn":
            obs_cls = "cred"
        elif ev["syscall"] == "connect" and ev["flag"] == "warn":
            obs_cls = "net"
        elif is_role_exec:
            obs_cls = "role"
        elif ev["syscall"] in ("execve", "execveat") and ev["flag"] == "warn":
            obs_cls = "shell"
        else:
            obs_cls = "normal"

        self._ingested_by_class[obs_cls] += 1
        is_uncertain_at_ingest = node["ancestry_status"] == "unknown"
        bucket_map = self._uncertain_buckets if is_uncertain_at_ingest else self._confirmed_buckets
        dropped_map = self._dropped_uncertain_by_class if is_uncertain_at_ingest else self._dropped_confirmed_by_class
        bucket = bucket_map[obs_cls]
        if len(bucket) < self._class_caps[obs_cls]:
            node["_retained_obs"] = True
            bucket.append((seq, node, obs))
        else:
            dropped_map[obs_cls] += 1
            if obs_cls in self._SECURITY_CLASSES:
                self.dropped_warn_events += 1
            else:
                self.dropped_normal_events += 1

        ev_preview, _, _ = self._resolve_event_flag_and_attribution(node, obs)
        if len(self.events) < self.max_events:
            self.events.append(ev_preview)
        return ev_preview

    def feed_lines(self, lines: list[str] | Any, base_t_ms: int = 0) -> None:
        """Feed an iterable of trace lines with optional monotonic fallback timestamps."""
        for idx, line in enumerate(lines):
            self.feed_line(line, base_t_ms + idx)

    def finalize(self) -> dict[str, Any]:
        """Reconcile root/ancestry and select representative bounded events across signal and attribution classes."""
        dangling_unfinished = len(self._pending) + (1 if self._inline_split is not None else 0)

        # If no wrapper root was established yet, resolve root strictly per wrapper_expected mode
        if self.root_pid is None:
            if self.wrapper_expected:
                self.missing_root = True
                self.root_verified = False
            else:
                unparented = [
                    p for p in self._all_procs if p["ppid"] is None and p["generation"] == 1
                ]
                if unparented:
                    unparented.sort(key=lambda p: p["first_seen_order"])
                    self._root_node_ref = unparented[0]
                    self._promote_root(unparented[0], role="package_process", verified=True)
                else:
                    self.missing_root = True

        # Enforce hard max_procs bound after final root/ancestry reconciliation
        self._prune_proc_history_if_needed(force=True)

        # Reset commands & non-root roles before chronological replay
        for node in self._all_procs:
            node["commands"] = []
            if node["ancestry_status"] == "root":
                node["role"] = "package_process"
            elif node["ancestry_status"] == "verified_descendant":
                node["role"] = "package_process"
            else:
                node["role"] = "unknown"

        combined: list[tuple[int, str, dict[str, Any], dict[str, Any]]] = []
        for bucket_map in (self._confirmed_buckets, self._uncertain_buckets):
            for cls_name in self._OBS_CLASSES:
                for seq, node, obs in bucket_map[cls_name]:
                    combined.append((seq, cls_name, node, obs))
        combined.sort(key=lambda item: item[0])

        resolved_items: list[tuple[int, str, dict[str, Any], bool, bool]] = []
        attributed_events: list[dict[str, Any]] = []
        uncertain_events: list[dict[str, Any]] = []
        self.wrapper_suppressed_count = 0

        for seq, cls_name, node, obs in combined:
            ev, attributed, is_wrapper = self._resolve_event_flag_and_attribution(node, obs)
            resolved_items.append((seq, cls_name, ev, attributed, is_wrapper))
            if attributed:
                attributed_events.append(ev)
            elif ev["attribution"] == "uncertain" and ev["flag"] in ("warn", "critical"):
                uncertain_events.append(ev)

        # Separate warn classes (cred, net, shell), wrapper role events, and normal noise
        by_sec_cls: dict[str, list[tuple[int, str, dict[str, Any], bool, bool]]] = {
            "cred": [],
            "net": [],
            "shell": [],
        }
        other_warn: list[tuple[int, str, dict[str, Any], bool, bool]] = []
        role_items: list[tuple[int, str, dict[str, Any], bool, bool]] = []
        normal_items: list[tuple[int, str, dict[str, Any], bool, bool]] = []

        for item in resolved_items:
            _, orig_cls, ev, _, _ = item
            if ev["flag"] in ("warn", "critical"):
                if orig_cls in by_sec_cls:
                    by_sec_cls[orig_cls].append(item)
                else:
                    other_warn.append(item)
            elif orig_cls == "role":
                role_items.append(item)
            else:
                normal_items.append(item)

        warn_pools: dict[str, list[tuple[int, str, dict[str, Any], bool, bool]]] = {
            k: v for k, v in by_sec_cls.items() if v
        }
        if other_warn:
            warn_pools["other_warn"] = other_warn

        total_warn_resolved = sum(len(v) for v in warn_pools.values())
        kept_warn: list[tuple[int, str, dict[str, Any], bool, bool]] = []
        kept_normal: list[tuple[int, str, dict[str, Any], bool, bool]] = []

        # Reserve 1 report slot for trusted wrapper role event whenever it contributed to classification
        wrapper_role_items = [item for item in role_items if item[4]]
        reserved_wrapper: list[tuple[int, str, dict[str, Any], bool, bool]] = []
        if wrapper_role_items and self.max_events >= 2:
            reserved_wrapper = [wrapper_role_items[0]]

        if total_warn_resolved + len(reserved_wrapper) <= self.max_events:
            for pool_items in warn_pools.values():
                kept_warn.extend(pool_items)
            rem_roles = [r for r in role_items if not reserved_wrapper or r[0] != reserved_wrapper[0][0]]
            rem = self.max_events - len(kept_warn) - len(reserved_wrapper)
            kept_extra_roles = rem_roles[:rem]
            rem -= len(kept_extra_roles)
            kept_normal = reserved_wrapper + kept_extra_roles + normal_items[:rem]
        else:
            budget = self.max_events - len(reserved_wrapper)
            kept_normal = list(reserved_wrapper)
            # Allocate smallest security classes first; prefer confirmed 'package' attribution inside any overflowing class
            ordered_pools = sorted(warn_pools.items(), key=lambda kv: (len(kv[1]), kv[0]))
            remaining_classes = len(ordered_pools)
            for _, pool_items in ordered_pools:
                share = max(1, budget // remaining_classes) if remaining_classes > 0 else budget
                if len(pool_items) <= share:
                    kept_warn.extend(pool_items)
                    budget -= len(pool_items)
                else:
                    pkg_items = [it for it in pool_items if it[2]["attribution"] == "package"]
                    unc_items = [it for it in pool_items if it[2]["attribution"] != "package"]
                    picked: list[tuple[int, str, dict[str, Any], bool, bool]] = []
                    for sub in (pkg_items, unc_items):
                        need = share - len(picked)
                        if need <= 0:
                            break
                        if len(sub) <= need:
                            picked.extend(sub)
                        else:
                            head_n = need // 2
                            tail_n = need - head_n
                            picked.extend(sub[:head_n] + (sub[-tail_n:] if tail_n > 0 else []))
                    kept_warn.extend(picked)
                    budget -= len(picked)
                remaining_classes -= 1

        selected = sorted(kept_warn + kept_normal, key=lambda item: item[0])
        resolved_events = [item[2] for item in selected]
        self.events = resolved_events

        retained_by_class: dict[str, int] = {c: 0 for c in self._OBS_CLASSES}
        retained_by_attr: dict[str, int] = {"package": 0, "wrapper_suppressed": 0, "uncertain": 0}
        for _, orig_cls, ev, _, _ in selected:
            retained_by_class[orig_cls] = retained_by_class.get(orig_cls, 0) + 1
            a_key = ev.get("attribution", "uncertain")
            retained_by_attr[a_key] = retained_by_attr.get(a_key, 0) + 1

        resolved_by_attr: dict[str, int] = {"package": 0, "wrapper_suppressed": 0, "uncertain": 0}
        for _, _, ev, _, _ in resolved_items:
            a_key = ev.get("attribution", "uncertain")
            resolved_by_attr[a_key] = resolved_by_attr.get(a_key, 0) + 1

        dropped_conf_total = sum(self._dropped_confirmed_by_class.values())
        dropped_unc_total = sum(self._dropped_uncertain_by_class.values())
        counts_by_attribution = {
            "package": {
                "total": resolved_by_attr["package"] + dropped_conf_total,
                "retained": retained_by_attr["package"],
                "dropped": max(0, (resolved_by_attr["package"] + dropped_conf_total) - retained_by_attr["package"]),
            },
            "wrapper_suppressed": {
                "total": resolved_by_attr["wrapper_suppressed"],
                "retained": retained_by_attr["wrapper_suppressed"],
                "dropped": max(0, resolved_by_attr["wrapper_suppressed"] - retained_by_attr["wrapper_suppressed"]),
            },
            "uncertain": {
                "total": resolved_by_attr["uncertain"] + dropped_unc_total,
                "retained": retained_by_attr["uncertain"],
                "dropped": max(0, (resolved_by_attr["uncertain"] + dropped_unc_total) - retained_by_attr["uncertain"]),
            },
        }

        counts_by_class: dict[str, dict[str, int]] = {}
        for cls_name in self._OBS_CLASSES:
            tot = self._ingested_by_class[cls_name]
            ret = retained_by_class[cls_name]
            counts_by_class[cls_name] = {
                "total": tot,
                "retained": ret,
                "dropped": max(0, tot - ret),
            }

        dropped_normal = counts_by_class["normal"]["dropped"] + counts_by_class["role"]["dropped"]
        dropped_warn = (
            counts_by_class["cred"]["dropped"]
            + counts_by_class["net"]["dropped"]
            + counts_by_class["shell"]["dropped"]
        )
        dropped_sec_ingestion = (
            sum(self._dropped_confirmed_by_class[c] for c in self._SECURITY_CLASSES)
            + sum(self._dropped_uncertain_by_class[c] for c in self._SECURITY_CLASSES)
        )

        unattributed_set = set(self._unattributed_pids_sample)
        for p in self._all_procs:
            if p["ancestry_status"] == "unknown":
                unattributed_set.add(p["pid"])
        unattributed_pids = sorted(unattributed_set)[:256]

        unfinished_total = self.unfinished_orphans + dangling_unfinished
        ancestry_uncertain = bool(
            self._has_unknown_ancestry
            or unattributed_pids
            or self.missing_root
            or unfinished_total
            or self.resumed_orphans
            or self.unresolved_relative_opens
            or self.unresolved_paths
            or self.proc_limit_exceeded
        )
        trace_degraded = bool(
            dropped_sec_ingestion > 0
            or dropped_warn > 0
            or self.interrupted_syscalls > 0
            or self.missing_root
            or bool(uncertain_events)
            or unfinished_total > 0
            or self.resumed_orphans > 0
            or self.unresolved_relative_opens > 0
            or self.unresolved_paths > 0
            or self.proc_limit_exceeded
        )
        events_truncated = bool(dropped_normal > 0 or dropped_warn > 0)

        coverage_notes: list[str] = []
        if self.missing_root:
            coverage_notes.append("Missing expected root sandbox wrapper execve; root PID could not be verified.")
        if self._has_unknown_ancestry or unattributed_pids:
            coverage_notes.append(
                f"Missing creation events for {len(unattributed_pids)} unattributed PID(s): {', '.join(str(p) for p in unattributed_pids[:16])}."
            )
        if unfinished_total or self.resumed_orphans:
            coverage_notes.append(
                f"Incomplete syscall reassembly (unfinished_orphans={unfinished_total}, resumed_orphans={self.resumed_orphans})."
            )
        if self.interrupted_syscalls:
            coverage_notes.append(f"{self.interrupted_syscalls} interrupted/unknown-return syscall(s) (= ?).")
        if self.unresolved_paths or self.unresolved_relative_opens:
            coverage_notes.append(
                f"Unresolved path/chdir tracking (unresolved_paths={self.unresolved_paths}, unresolved_relative_opens={self.unresolved_relative_opens})."
            )
        if self.proc_limit_exceeded:
            coverage_notes.append(
                f"Active process metadata limit exceeded (max_procs={self.max_procs}); evicted {self.evicted_process_records} records."
            )
        elif self.evicted_process_records:
            coverage_notes.append(
                f"Evicted {self.evicted_process_records} inactive/orphan process metadata records beyond max_procs={self.max_procs}."
            )
        if events_truncated:
            coverage_notes.append(
                f"Trace event cap applied: dropped {dropped_normal} normal and {dropped_warn} warn event(s)."
            )

        total_observed = sum(self._ingested_by_class.values())

        diagnostics = {
            "root_pid": self.root_pid,
            "root_verified": self.root_verified,
            "missing_root": self.missing_root,
            "ancestry_uncertain": ancestry_uncertain,
            "unattributed_pids": unattributed_pids,
            "process_count": self._total_process_count,
            "thread_count": self._total_thread_count,
            "wrapper_suppressed_count": self.wrapper_suppressed_count,
            "total_events_observed": total_observed,
            "retained_events": len(resolved_events),
            "events_truncated": events_truncated,
            "dropped_normal_events": dropped_normal,
            "dropped_warn_events": dropped_warn,
            "trace_degraded": trace_degraded,
            "unfinished_orphans": unfinished_total,
            "resumed_orphans": self.resumed_orphans,
            "malformed_lines": self.malformed_lines,
            "interrupted_syscalls": self.interrupted_syscalls,
            "unresolved_relative_opens": self.unresolved_relative_opens,
            "unresolved_paths": self.unresolved_paths,
            "evicted_process_records": self.evicted_process_records,
            "proc_limit_exceeded": self.proc_limit_exceeded,
            "pid_gen_table_capped": self._pid_gen_table_capped,
            "counts_by_class": counts_by_class,
            "counts_by_attribution": counts_by_attribution,
            "coverage_notes": coverage_notes,
        }

        return {
            "root_pid": self.root_pid,
            "root_verified": self.root_verified,
            "missing_root": self.missing_root,
            "processes": [dict(p) for p in self._all_procs],
            "attributed_events": attributed_events,
            "uncertain_events": uncertain_events,
            "events": resolved_events,
            "diagnostics": diagnostics,
            "counts_by_class": counts_by_class,
            "counts_by_attribution": counts_by_attribution,
            "unattributed_pids": unattributed_pids,
            "ancestry_uncertain": ancestry_uncertain,
            "trace_degraded": trace_degraded,
            "events_truncated": events_truncated,
            "dropped_normal_events": dropped_normal,
            "dropped_warn_events": dropped_warn,
            "dropped_security_ingestion": dropped_sec_ingestion,
            "proc_limit_exceeded": self.proc_limit_exceeded,
            "pid_gen_table_capped": self._pid_gen_table_capped,
            "dropped_security_ingestion": dropped_sec_ingestion,
            "unfinished_orphans": unfinished_total,
            "resumed_orphans": self.resumed_orphans,
            "malformed_lines": self.malformed_lines,
            "interrupted_syscalls": self.interrupted_syscalls,
            "unresolved_relative_opens": self.unresolved_relative_opens,
            "unresolved_paths": self.unresolved_paths,
            "evicted_process_records": self.evicted_process_records,
            "failed_open_count": self.failed_open_count,
            "failed_exec_count": self.failed_exec_count,
            "failed_connect_count": self.failed_connect_count,
            "failed_process_create_count": self.failed_process_create_count,
            "wrapper_suppressed_count": self.wrapper_suppressed_count,
            "process_create_events": self.process_create_events,
        }


def parse_strace_line(line: str, t_ms: int) -> dict[str, Any] | None:
    """Parse one complete line of strace (-f -tt -e trace=process,file,network) into a report event (FR-19)."""
    raw = strip_control_chars(line.strip(), single_line=True)
    if not raw or raw.startswith("strace:"):
        return None
    if raw.endswith("<unfinished ...>") or raw.startswith("<..."):
        return None
    pid, _, rest = _split_strace_prefix(raw, default_pid=1)
    if not rest:
        return None
    obs = _parse_completed_syscall(pid if pid is not None else 1, rest, t_ms)
    if not obs or obs.get("kind") != "event":
        return None
    return obs["event"]


def summarize_sandbox_observations(
    pkg: dict[str, Any],
    events: list[dict[str, Any]],
    sink_events: list[dict[str, Any]],
    canaries: list[dict[str, Any]],
    next_finding_id,
    trace_context: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Turn collected strace + sink events into standardized Finding objects (FR-20, FR-21, BR-8)."""
    findings: list[dict[str, Any]] = []
    canary_hits = [s for s in sink_events if s.get("canary_match")]
    if canary_hits:
        first = canary_hits[0]
        matched_name = first.get("canary_name") or "CANARY"
        for c in canaries:
            if c["name"] == matched_name:
                c["matched"] = True
                c["encodings"] = sorted({str(h.get("encoding") or "plain") for h in canary_hits})
                c["channel"] = str(first.get("protocol") or "HTTP")
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "SBX-CANARY-LEAK",
            "signal_key": "canary_leak",
            "stage": "sandbox",
            "title": f"Canary secret exfiltrated over {first.get('protocol', 'HTTP')}",
            "points": 100,
            "forces_score": 100,
            "evidence": {
                "summary": f"Sink captured planted canary ({matched_name}) in {first.get('encoding', 'plain')} form to {first.get('destination')}.",
                "file": None,
                "line": None,
                "snippet": strip_control_chars(str(first.get("detail") or ""), single_line=True)[:200],
                "network_target": str(first.get("destination") or ""),
                "canary_encoding": str(first.get("encoding") or "plain"),
            },
            "suggested_action": "Remove package immediately and rotate any exposed credentials (BR-8).",
        })
        return findings

    eval_events = trace_context.get("attributed_events", events) if trace_context is not None else events
    cred_reads = [e for e in eval_events if e["syscall"] == "openat" and e["flag"] == "warn"]
    net_attempts = [e for e in eval_events if e["syscall"] == "connect" and e["flag"] == "warn"] + [
        {"detail": f"{s.get('protocol')} -> {s.get('destination')}"} for s in sink_events
    ]
    shell_spawns = [e for e in eval_events if e["syscall"] in ("execve", "execveat") and e["flag"] == "warn"]

    if cred_reads and net_attempts:
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "SBX-CRED-OUTBOUND",
            "signal_key": "cred_read_and_outbound",
            "stage": "sandbox",
            "title": "Credential file read followed by outbound connection attempt",
            "points": 70,
            "forces_score": None,
            "evidence": {
                "summary": f"{cred_reads[0]['detail']}; outbound target {net_attempts[0]['detail']}.",
                "file": None,
                "line": None,
                "snippet": strip_control_chars(cred_reads[0]["detail"], single_line=True)[:200],
            },
            "suggested_action": "Block package; runtime behavior reads credentials and initiates outbound traffic.",
        })
    elif shell_spawns or net_attempts:
        sample = shell_spawns[0] if shell_spawns else net_attempts[0]
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "SBX-SHELL-OR-NET",
            "signal_key": "unexpected_shell_or_net",
            "stage": "sandbox",
            "title": "Unexpected shell execution or network activity during install/import",
            "points": 30,
            "forces_score": None,
            "evidence": {
                "summary": strip_control_chars(str(sample["detail"]), single_line=True),
                "file": None,
                "line": None,
                "snippet": strip_control_chars(str(sample["detail"]), single_line=True)[:200],
            },
            "suggested_action": "Inspect install/import trace to confirm shell or network activity is expected.",
        })

    if trace_context is not None:
        uncertain_events = trace_context.get("uncertain_events") or []
        if uncertain_events:
            findings.append({
                "id": next_finding_id(),
                "package_id": pkg["id"],
                "rule_id": "SBX-UNCERTAIN-ACTIVITY",
                "signal_key": "uncertain_ancestry_activity",
                "stage": "sandbox",
                "title": "Suspicious activity observed in PID(s) without verified parent lineage",
                "points": 0,
                "forces_score": None,
                "evidence": {
                    "summary": (
                        f"{len(uncertain_events)} suspicious syscall(s) preserved from unlinked PID(s) "
                        f"{trace_context.get('unattributed_pids', [])}; ancestry incomplete, not attributed as confirmed package behavior."
                    ),
                    "file": None,
                    "line": None,
                    "snippet": strip_control_chars(str(uncertain_events[0]["detail"]), single_line=True)[:200],
                },
                "suggested_action": "Re-run with full strace capture; uncertain lineage cannot pass unattended (BR-5).",
            })
        if trace_context.get("ancestry_uncertain") or trace_context.get("trace_degraded"):
            notes = (trace_context.get("diagnostics") or {}).get("coverage_notes") or []
            reason = (
                "BR-5: Sandbox trace coverage is incomplete ("
                + ("; ".join(notes) if notes else "uncertain process ancestry or truncated trace events")
                + ")."
            )
            if trace_context.get("trace_degraded"):
                pkg["trace_degraded"] = True
                pkg["evidence_loss_reason"] = reason
            if pkg.get("analysis_status") != "incomplete":
                pkg["analysis_status"] = "incomplete"
                pkg["incomplete_reason"] = reason
    return findings


def _stage_npm_node_modules_layout(
    dep_layout: list[tuple[Path, str]],
    staged_nm_dir: Path,
    scratch_dir: Path,
) -> tuple[set[Path], set[Path]]:
    """Safely unpack verified npm dependency tarballs into their exact lockfile node_modules paths.

    Preserves multiple versions of the same package, enforces VR-8 traversal/symlink rejection,
    and executes zero dependency install scripts (--ignore-scripts semantics).
    Returns (staged_archive_paths, rejected_unsafe_archive_paths).
    """
    valid_items: list[tuple[Path, str]] = []
    for raw_arc, raw_lock_path in dep_layout:
        arc_path = Path(raw_arc)
        if not arc_path.is_file():
            continue
        clean_lp = validate_npm_install_path(raw_lock_path)
        if not clean_lp or not clean_lp.startswith("node_modules/"):
            continue
        rel_subpath = clean_lp[len("node_modules/"):]
        if rel_subpath:
            valid_items.append((arc_path, rel_subpath))

    staged_nm_dir.mkdir(parents=True, exist_ok=True)
    dest_root = staged_nm_dir.resolve()
    scratch_dir.mkdir(parents=True, exist_ok=True)

    # Sort shallowest paths first so nested <pkg>/node_modules/<dep> dirs are never clobbered
    valid_items.sort(key=lambda item: (item[1].count("/"), item[1]))

    staged_arcs: set[Path] = set()
    rejected_arcs: set[Path] = set()
    unpacked_roots: dict[Path, Path] = {}

    for idx, (arc_path, rel_subpath) in enumerate(valid_items):
        if arc_path in rejected_arcs:
            continue
        target_dir = (dest_root / rel_subpath).resolve()
        if dest_root == target_dir or dest_root not in target_dir.parents:
            continue

        src_root = unpacked_roots.get(arc_path)
        if src_root is None:
            unpack_dir = scratch_dir / f"dep_{idx:03d}"
            try:
                raw_bytes = arc_path.read_bytes()
                safe_extract_archive(raw_bytes, arc_path.name, unpack_dir)
            except (ArchiveSafetyError, ArchiveLimitError, OSError):
                shutil.rmtree(unpack_dir, ignore_errors=True)
                rejected_arcs.add(arc_path)
                continue

            pkg_subdir = unpack_dir / "package"
            if pkg_subdir.is_dir():
                src_root = pkg_subdir
            else:
                children = [c for c in unpack_dir.iterdir() if c.is_dir()]
                if len(children) == 1 and (children[0] / "package.json").is_file():
                    src_root = children[0]
                else:
                    src_root = unpack_dir
            unpacked_roots[arc_path] = src_root

        target_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src_root, target_dir, dirs_exist_ok=True)
        staged_arcs.add(arc_path)

    return staged_arcs, rejected_arcs


def run_docker_sandbox(
    pkg: dict[str, Any],
    archive_path: Path,
    next_finding_id,
    *,
    timeout_s: int = SANDBOX_TIMEOUT_S,
    dep_archives: list[Path] | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Execute one package inside an isolated Docker sandbox + internal sink network (SEC-2..SEC-7)."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return None, [], [], []

    run_id = secrets.token_hex(6)
    net_name = f"pkgcage-net-{run_id}"
    sink_name = f"pkgcage-sink-{run_id}"
    sbx_name = f"pkgcage-sbx-{run_id}"

    eco = pkg["ecosystem"]
    sbx_image = "pkgcage/node-sandbox:latest" if eco == "npm" else "pkgcage/python-sandbox:latest"
    sink_image = "pkgcage/sink:latest"

    canaries_map, canary_records = build_canary_bundle(pkg["id"])
    events: list[dict[str, Any]] = []
    sink_events: list[dict[str, Any]] = []
    t0 = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="pkgcage_sbx_") as tmpdir:
        tmp = Path(tmpdir)
        dotenv_file = tmp / ".env"
        dotenv_file.write_text(
            f"PKGCAGE_API_TOKEN={canaries_map['PKGCAGE_API_TOKEN']}\n"
            f"AWS_ACCESS_KEY_ID={canaries_map['AWS_ACCESS_KEY_ID']}\n",
            encoding="utf-8",
        )
        aws_creds_file = tmp / "credentials"
        aws_creds_file.write_text(
            f"[default]\naws_access_key_id = {canaries_map['AWS_ACCESS_KEY_ID']}\n"
            f"aws_secret_access_key = {canaries_map['AWS_SECRET_ACCESS_KEY']}\n",
            encoding="utf-8",
        )
        sink_log_host = tmp / "sink_events.jsonl"

        created_net = False
        created_sink = False
        created_sbx = False
        timed_out = False
        trace_summary: dict[str, Any] | None = None

        try:
            # 1. Create internal network with NO internet route (SEC-5)
            subprocess.run(
                [
                    docker_bin, "network", "create",
                    "--driver", "bridge",
                    "--internal",
                    "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                    "--label", "pkgcage.managed=true",
                    net_name,
                ],
                capture_output=True,
                check=True,
                timeout=15,
            )
            created_net = True
            _register_resource(network_id=net_name)

            # 2. Start Sink container on internal network
            subprocess.run(
                [
                    docker_bin, "run", "-d",
                    "--name", sink_name,
                    "--network", net_name,
                    "--label", "pkgcage.managed=true",
                    "-e", f"PKGCAGE_PACKAGE_ID={pkg['id']}",
                    "-e", f"PKGCAGE_CANARIES_JSON={json.dumps(canaries_map)}",
                    sink_image,
                ],
                capture_output=True,
                check=True,
                timeout=20,
            )
            created_sink = True
            _register_resource(container_id=sink_name)

            insp = subprocess.run(
                [docker_bin, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", sink_name],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            sink_ip = insp.stdout.strip() or "127.0.0.1"

            # Wait briefly for sink_server.py to bind DNS/HTTP ports before starting sandbox
            for _ in range(20):
                slogs = subprocess.run([docker_bin, "logs", sink_name], capture_output=True, text=True, timeout=5, check=False)
                if "sink_ready" in (slogs.stdout or ""):
                    break
                time.sleep(0.2)

            # 3. Create locked-down non-root Sandbox container (SEC-2..SEC-4, AUTH-8, VR-5: never interpolate pkg name)
            pkg_arg = archive_path.name
            inner_script = _build_wrapper_script(eco)

            subprocess.run(
                [
                    docker_bin, "create",
                    "--name", sbx_name,
                    "--label", "pkgcage.managed=true",
                    "--user", "10001:10001",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--memory=512m",
                    "--cpus=1.0",
                    "--pids-limit=128",
                    "--network", net_name,
                    "--dns", sink_ip,
                    "-e", f"PKGCAGE_TARGET_PKG={pkg['name']}",
                    "-e", f"PKGCAGE_ARCHIVE_FILE={pkg_arg}",
                    "-e", "NPM_CONFIG_UPDATE_NOTIFIER=false",
                    "-e", f"AWS_ACCESS_KEY_ID={canaries_map['AWS_ACCESS_KEY_ID']}",
                    "-e", f"AWS_SECRET_ACCESS_KEY={canaries_map['AWS_SECRET_ACCESS_KEY']}",
                    "-e", f"PKGCAGE_API_TOKEN={canaries_map['PKGCAGE_API_TOKEN']}",
                    sbx_image,
                    "strace", "-f", "-tt", "-s", "1024", "-e", "trace=process,file,network",
                    "sh", "-c", inner_script,
                ],
                capture_output=True,
                check=True,
                timeout=15,
            )
            created_sbx = True
            _register_resource(container_id=sbx_name)

            # Copy package archive, verified dependency archives, + canary files into container (no host bind mounts, SEC-3)
            subprocess.run([docker_bin, "cp", str(archive_path), f"{sbx_name}:/work/{pkg_arg}"], capture_output=True, check=True, timeout=15)
            valid_deps = [Path(dp) for dp in (dep_archives or []) if dp and Path(dp).is_file()]
            raw_layout = pkg.get("_dep_layout") if isinstance(pkg.get("_dep_layout"), list) else []
            if eco == "npm" and (raw_layout or valid_deps):
                staged_arcs: set[Path] = set()
                rejected_arcs: set[Path] = set()
                if raw_layout:
                    staged_nm_dir = tmp / "staged_nm"
                    staged_arcs, rejected_arcs = _stage_npm_node_modules_layout(
                        [(Path(a), str(lp)) for a, lp in raw_layout],
                        staged_nm_dir,
                        tmp / "_dep_unpack",
                    )
                    if staged_nm_dir.is_dir() and any(staged_nm_dir.iterdir()):
                        subprocess.run([docker_bin, "cp", str(staged_nm_dir), f"{sbx_name}:/work/staged_nm"], capture_output=True, check=True, timeout=30)
                remaining_deps = [dp for dp in valid_deps if dp not in staged_arcs and dp not in rejected_arcs]
                if remaining_deps:
                    deps_stage_dir = tmp / "deps"
                    deps_stage_dir.mkdir(parents=True, exist_ok=True)
                    for idx, dp in enumerate(remaining_deps):
                        safe_dep_name = re.sub(r"[^A-Za-z0-9._-]", "_", dp.name)
                        if not safe_dep_name.endswith((".tgz", ".tar.gz")):
                            safe_dep_name += ".tgz"
                        shutil.copy2(dp, deps_stage_dir / f"{idx:03d}_{safe_dep_name}")
                    subprocess.run([docker_bin, "cp", str(deps_stage_dir), f"{sbx_name}:/work/deps"], capture_output=True, check=True, timeout=20)
            subprocess.run([docker_bin, "cp", str(dotenv_file), f"{sbx_name}:/work/.env"], capture_output=True, check=True, timeout=10)
            subprocess.run([docker_bin, "cp", str(aws_creds_file), f"{sbx_name}:/home/sandbox/.aws/credentials"], capture_output=True, check=True, timeout=10)

            # 4. Run container: child stdout+stderr go to proc.stdout; kernel strace goes exclusively to proc.stderr
            proc = subprocess.Popen(
                [docker_bin, "start", "-a", sbx_name],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
            )
            has_sep_stderr = getattr(proc, "stderr", None) is not None
            trace_stream = proc.stderr if has_sep_stderr else proc.stdout
            assert trace_stream is not None

            tracer_error = False
            pkg_output_lines: list[str] = []
            analyzer = StraceAnalyzer(
                max_events=500,
                wrapper_expected=True,
                expected_ecosystem=eco,
                expected_script=inner_script,
            )

            def _reader() -> None:
                nonlocal tracer_error
                for line in trace_stream:  # type: ignore[union-attr]
                    if line.lstrip().startswith("strace:") and any(k in line for k in ("Operation not permitted", "ptrace", "Can't stat", "No such file")):
                        tracer_error = True
                    analyzer.feed_line(line, max(0, int((time.monotonic() - t0) * 1000)))

            def _out_reader() -> None:
                if not has_sep_stderr or getattr(proc, "stdout", None) is None:
                    return
                for line in proc.stdout:  # type: ignore[union-attr]
                    if len(pkg_output_lines) < 200:
                        pkg_output_lines.append(strip_control_chars(line.rstrip(), single_line=True)[:256])

            rt = threading.Thread(target=_reader, daemon=True)
            ot = threading.Thread(target=_out_reader, daemon=True)
            rt.start()
            ot.start()
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                subprocess.run([docker_bin, "kill", sbx_name], capture_output=True, timeout=10, check=False)
                proc.wait(timeout=5)
            rt.join(timeout=3)
            ot.join(timeout=2)
            trace_summary = analyzer.finalize()
            events.extend(trace_summary["events"])
            pkg_output_text = "\n".join(pkg_output_lines)
            if tracer_error or (not timed_out and not events and proc.returncode not in (0, None)):
                pkg["analysis_status"] = "incomplete"
                pkg["trace_degraded"] = True
                pkg["evidence_loss_reason"] = "EH-4: Sandbox tracer stopped early or produced no trace events."
                pkg["incomplete_reason"] = "EH-4: Sandbox tracer stopped early or produced no trace events; marking incomplete."
            elif not timed_out and eco == "npm" and proc.returncode not in (0, None):
                pkg["analysis_status"] = "incomplete"
                if "ENOTCACHED" in pkg_output_text:
                    pkg["incomplete_reason"] = (
                        "EH-4: Offline npm install failed inside sandbox (ENOTCACHED — missing or uncached dependency archive); "
                        "package runtime import did not execute."
                    )
                else:
                    pkg["incomplete_reason"] = (
                        f"EH-4: Offline npm install/import exited with status {proc.returncode}; runtime coverage is incomplete."
                    )

            # 5. Collect sink event log (sink-owned container, unreadable/unwritable by sandbox user, SEC-7)
            cp_sink = subprocess.run(
                [docker_bin, "cp", f"{sink_name}:/var/log/pkgcage/sink_events.jsonl", str(sink_log_host)],
                capture_output=True,
                timeout=10,
                check=False,
            )
            if cp_sink.returncode == 0 and sink_log_host.is_file():
                for line in sink_log_host.read_text(encoding="utf-8", errors="replace").splitlines():
                    try:
                        sink_events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        except (OSError, subprocess.SubprocessError) as exc:
            pkg["analysis_status"] = "incomplete"
            pkg["incomplete_reason"] = f"EH-4: Docker sandbox run failed ({type(exc).__name__}); marking incomplete."
            return None, [], canary_records, sink_events
        finally:
            if created_sbx:
                subprocess.run([docker_bin, "rm", "-f", sbx_name], capture_output=True, timeout=10, check=False)
                _unregister_resource(container_id=sbx_name)
            if created_sink:
                subprocess.run([docker_bin, "rm", "-f", sink_name], capture_output=True, timeout=10, check=False)
                _unregister_resource(container_id=sink_name)
            if created_net:
                subprocess.run([docker_bin, "network", "rm", net_name], capture_output=True, timeout=10, check=False)
                _unregister_resource(network_id=net_name)

    duration_ms = max(1, int((time.monotonic() - t0) * 1000))
    pkg["sandboxed"] = True
    pkg["sandbox_duration_ms"] = duration_ms
    if timed_out:
        pkg["analysis_status"] = "incomplete"
        pkg["trace_degraded"] = True
        pkg["evidence_loss_reason"] = f"EH-5: Sandbox timed out after {timeout_s}s; trace may be incomplete."
        pkg["incomplete_reason"] = f"EH-5: Sandbox timed out after {timeout_s}s; partial findings preserved."

    extra_findings = summarize_sandbox_observations(
        pkg, events, sink_events, canary_records, next_finding_id, trace_context=trace_summary
    )
    run = {
        "package_id": pkg["id"],
        "image": sbx_image,
        "phase": f"install + import {pkg['name']}",
        "status": "timed_out" if timed_out else "completed",
        "duration_ms": duration_ms,
        "limits": {
            "user": "sandbox (uid 10001)",
            "memory": "512 MB",
            "cpus": "1.0",
            "pids": 128,
            "cap_drop": "ALL",
            "network": "internal (sink-only)",
            "timeout_s": timeout_s,
        },
        "events": events,
        "diagnostics": (trace_summary or {}).get("diagnostics", {}),
    }
    return run, extra_findings, canary_records, sink_events


def run_sandbox_stage(
    pkg: dict[str, Any],
    static_findings: list[dict[str, Any]],
    next_finding_id,
    *,
    no_sandbox: bool = False,
    archive_path: Path | None = None,
    docker_available: bool | None = None,
    timeout_s: int = SANDBOX_TIMEOUT_S,
    dep_archives: list[Path] | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (sandbox_run, extra_findings, canaries, sink_events) for a queued package."""
    meta = pkg.get("raw_meta") or {}
    os_list = pkg.get("os") or []

    # EC-8: package targets another OS (e.g., darwin-only on linux runner)
    if os_list and "linux" not in os_list and not meta.get("force_linux"):
        pkg["analysis_status"] = "incomplete"
        pkg["incomplete_reason"] = (
            f"EC-8: Target operating system ({', '.join(os_list)}) does not match linux runner; sandbox skipped. "
            "Static analysis completed."
        )
        pkg["sandboxed"] = False
        pkg["sandbox_duration_ms"] = None
        return None, [], [], []

    if no_sandbox:
        pkg["analysis_status"] = "incomplete"
        pkg["incomplete_reason"] = "FR-3: Sandbox skipped via --no-sandbox flag."
        pkg["sandboxed"] = False
        pkg["sandbox_duration_ms"] = None
        return None, [], [], []

    fixture_sbx = meta.get("sandbox_fixture")
    limits = {
        "user": "sandbox (uid 10001)",
        "memory": "512 MB",
        "cpus": "1.0",
        "pids": 128,
        "cap_drop": "ALL",
        "network": "internal (sink-only)",
        "timeout_s": timeout_s,
    }
    image = (
        "ghcr.io/pkgcage/node@sha256:9f84b2...e31c"
        if pkg["ecosystem"] == "npm"
        else "ghcr.io/pkgcage/python@sha256:4c21a9...77b0"
    )

    extra_findings: list[dict[str, Any]] = []
    canaries: list[dict[str, Any]] = []
    sink_events: list[dict[str, Any]] = []

    if fixture_sbx:
        pkg["sandboxed"] = True
        pkg["sandbox_duration_ms"] = int(fixture_sbx.get("duration_ms", 42000))
        events = list(fixture_sbx.get("events", []))
        canaries = list(fixture_sbx.get("canaries", []))
        sink_events = list(fixture_sbx.get("sink_log", []))
        for fd in fixture_sbx.get("findings", []):
            extra_findings.append({
                "id": next_finding_id(),
                "package_id": pkg["id"],
                "rule_id": fd["rule_id"],
                "signal_key": fd["signal_key"],
                "stage": fd.get("stage", "sandbox"),
                "title": fd["title"],
                "points": int(fd["points"]),
                "forces_score": fd.get("forces_score"),
                "evidence": fd["evidence"],
                "suggested_action": fd["suggested_action"],
            })
        run = {
            "package_id": pkg["id"],
            "image": image,
            "phase": fixture_sbx.get("phase", f"install + import {pkg['name']}"),
            "status": fixture_sbx.get("status", "completed"),
            "duration_ms": pkg["sandbox_duration_ms"],
            "limits": limits,
            "events": events,
        }
        return run, extra_findings, canaries, sink_events

    docker_detail: str | None = None
    if docker_available is None:
        docker_info = probe_docker()
        docker_available = bool(docker_info["available"])
        if not docker_available and docker_info.get("mode") in ("images_missing", "sandbox_probe_failed"):
            docker_detail = str(docker_info.get("detail") or "")

    # Real Docker sandbox execution when daemon is ready and archive was fetched
    if docker_available and archive_path and archive_path.is_file() and pkg["ecosystem"] in ("npm", "pypi"):
        return run_docker_sandbox(pkg, archive_path, next_finding_id, timeout_s=timeout_s, dep_archives=dep_archives)

    # For real user-uploaded lockfiles without Docker, never execute package code on host (EH-4 / SEC-1).
    if pkg.get("has_install_script") or (archive_path is not None and not docker_available and len(static_findings) > 0):
        pkg["analysis_status"] = "incomplete"
        if docker_detail:
            pkg["incomplete_reason"] = (
                f"EH-4: Package requires sandbox execution, but Docker sandbox is not ready ({docker_detail}). "
                "No package code was run on the host (SEC-1)."
            )
        else:
            pkg["incomplete_reason"] = (
                "EH-4: Package requires sandbox execution, but Docker daemon is unavailable. "
                "No package code was run on the host (SEC-1)."
            )
        pkg["sandboxed"] = False
        pkg["sandbox_duration_ms"] = None
        return None, [], [], []

    pkg["sandboxed"] = False
    pkg["sandbox_duration_ms"] = None
    return None, [], [], []
