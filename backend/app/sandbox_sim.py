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
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .config import SANDBOX_TIMEOUT_S
from .validation import strip_control_chars

_ACTIVE_LOCK = threading.Lock()
_ACTIVE_CONTAINERS: set[str] = set()
_ACTIVE_NETWORKS: set[str] = set()

_STRACE_EXECVE_RE = re.compile(r'^(\d+\s+)?(\d{2}:\d{2}:\d{2}\.\d+\s+)?execve\("([^"]+)",\s*(\[[^\]]*\])')
_STRACE_OPEN_RE = re.compile(r'^(\d+\s+)?(\d{2}:\d{2}:\d{2}\.\d+\s+)?open(?:at)?\([^,]+,\s*"([^"]+)"')
_STRACE_CONNECT_RE = re.compile(r'^(\d+\s+)?(\d{2}:\d{2}:\d{2}\.\d+\s+)?connect\([^,]+,\s*\{([^}]+)\}')

_CRED_PATH_HINTS = (".env", ".aws/credentials", ".ssh/id_", ".npmrc", ".pypirc", ".kube/config", ".netrc")
_SENSITIVE_SHELL_BINS = ("/bin/sh", "/bin/bash", "/usr/bin/curl", "/usr/bin/wget", "/usr/bin/nc", "/bin/nc")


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


def probe_docker() -> dict[str, Any]:
    """Check if Docker CLI & daemon are reachable without executing any package code."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {
            "available": False,
            "mode": "inert_simulation",
            "detail": "Docker CLI not found on host; untrusted package code is never executed on host (SEC-1 / EH-4).",
        }
    try:
        res = subprocess.run(
            [docker_bin, "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return {
                "available": True,
                "mode": "docker_ready",
                "version": res.stdout.strip(),
                "detail": f"Docker daemon {res.stdout.strip()} available for isolated sandbox containers.",
            }
    except (OSError, subprocess.SubprocessError):
        pass
    return {
        "available": False,
        "mode": "inert_simulation",
        "detail": "Docker CLI present but daemon unavailable; falling back to safe static-only / inert simulation mode.",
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


def build_canary_bundle(package_id: str) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Generate unique per-run canary values for env, .env, and ~/.aws/credentials (FR-20)."""
    suffix = secrets.token_hex(4).upper()
    aws_key = f"AKIAIOSFODNN{suffix}"
    aws_secret = f"pkgcageCanarySecret/{secrets.token_hex(8)}"
    api_tok = f"pkc_canary_{secrets.token_hex(6)}"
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


def parse_strace_line(line: str, t_ms: int) -> dict[str, Any] | None:
    """Parse one line of strace (-f -tt -e trace=process,file,network) into a report event (FR-19)."""
    raw = strip_control_chars(line.strip(), single_line=True)
    if not raw:
        return None
    pid = 1
    pid_m = re.match(r"^(\d+)\s+(.*)$", raw)
    if pid_m:
        pid = int(pid_m.group(1))

    m_exec = _STRACE_EXECVE_RE.match(raw)
    if m_exec:
        binary = m_exec.group(3)
        args = m_exec.group(4)[:140]
        flag = "warn" if any(binary.endswith(b) or b in binary for b in _SENSITIVE_SHELL_BINS) else "normal"
        return {"t_ms": t_ms, "pid": pid, "syscall": "execve", "detail": f"{binary} {args}", "flag": flag}

    m_open = _STRACE_OPEN_RE.match(raw)
    if m_open:
        fpath = m_open.group(3)
        is_cred = any(hint in fpath for hint in _CRED_PATH_HINTS)
        if not is_cred:
            return None  # Keep event stream focused on relevant file opens
        return {"t_ms": t_ms, "pid": pid, "syscall": "openat", "detail": f"Opened credential/canary path: {fpath}", "flag": "warn"}

    m_conn = _STRACE_CONNECT_RE.match(raw)
    if m_conn:
        sock = m_conn.group(3)
        if "AF_UNIX" in sock or "AF_NETLINK" in sock:
            return None
        return {"t_ms": t_ms, "pid": pid, "syscall": "connect", "detail": f"Outbound socket connect({sock[:120]})", "flag": "warn"}

    return None


def summarize_sandbox_observations(
    pkg: dict[str, Any],
    events: list[dict[str, Any]],
    sink_events: list[dict[str, Any]],
    canaries: list[dict[str, Any]],
    next_finding_id,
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

    cred_reads = [e for e in events if e["syscall"] == "openat" and e["flag"] == "warn"]
    net_attempts = [e for e in events if e["syscall"] == "connect"] + [
        {"detail": f"{s.get('protocol')} -> {s.get('destination')}"} for s in sink_events
    ]
    shell_spawns = [e for e in events if e["syscall"] == "execve" and e["flag"] == "warn"]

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
    return findings


def run_docker_sandbox(
    pkg: dict[str, Any],
    archive_path: Path,
    next_finding_id,
    *,
    timeout_s: int = SANDBOX_TIMEOUT_S,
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

            # 3. Create locked-down non-root Sandbox container (SEC-2..SEC-4, AUTH-8)
            pkg_arg = archive_path.name
            if eco == "npm":
                cmd = (
                    f"strace -f -tt -e trace=process,file,network sh -c "
                    f"'npm install --offline --no-audit --no-fund /work/{pkg_arg} && "
                    f"node -e \"require(Object.keys(require(\\\"/work/node_modules/.package-lock.json\\\").packages||{{}})[1] || \\\"{pkg['name']}\\\")\"'"
                )
            else:
                mod_name = pkg["name"].replace("-", "_")
                cmd = (
                    f"strace -f -tt -e trace=process,file,network sh -c "
                    f"'pip install --no-index --no-deps --user /work/{pkg_arg} && "
                    f"python3 -c \"import {mod_name}\"'"
                )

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
                    "-e", f"AWS_ACCESS_KEY_ID={canaries_map['AWS_ACCESS_KEY_ID']}",
                    "-e", f"AWS_SECRET_ACCESS_KEY={canaries_map['AWS_SECRET_ACCESS_KEY']}",
                    "-e", f"PKGCAGE_API_TOKEN={canaries_map['PKGCAGE_API_TOKEN']}",
                    sbx_image,
                    "sh", "-c", cmd,
                ],
                capture_output=True,
                check=True,
                timeout=15,
            )
            created_sbx = True
            _register_resource(container_id=sbx_name)

            # Copy package archive + canary files into container (no host bind mounts, SEC-3)
            subprocess.run([docker_bin, "cp", str(archive_path), f"{sbx_name}:/work/{pkg_arg}"], capture_output=True, check=True, timeout=15)
            subprocess.run([docker_bin, "cp", str(dotenv_file), f"{sbx_name}:/work/.env"], capture_output=True, check=True, timeout=10)
            subprocess.run([docker_bin, "cp", str(aws_creds_file), f"{sbx_name}:/home/sandbox/.aws/credentials"], capture_output=True, check=True, timeout=10)

            # 4. Run container and stream trace lines with 120s timeout (EH-5, AT-12)
            proc = subprocess.Popen(
                [docker_bin, "start", "-a", sbx_name],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
            )
            assert proc.stdout is not None

            def _reader() -> None:
                for line in proc.stdout:  # type: ignore[union-attr]
                    ev = parse_strace_line(line, max(0, int((time.monotonic() - t0) * 1000)))
                    if ev and len(events) < 500:
                        events.append(ev)

            rt = threading.Thread(target=_reader, daemon=True)
            rt.start()
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                subprocess.run([docker_bin, "kill", sbx_name], capture_output=True, timeout=10, check=False)
                proc.wait(timeout=5)
            rt.join(timeout=3)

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
        pkg["incomplete_reason"] = f"EH-5: Sandbox timed out after {timeout_s}s; partial findings preserved."

    extra_findings = summarize_sandbox_observations(pkg, events, sink_events, canary_records, next_finding_id)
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

    if docker_available is None:
        docker_available = bool(probe_docker()["available"])

    # Real Docker sandbox execution when daemon is ready and archive was fetched
    if docker_available and archive_path and archive_path.is_file() and pkg["ecosystem"] in ("npm", "pypi"):
        return run_docker_sandbox(pkg, archive_path, next_finding_id, timeout_s=timeout_s)

    # For real user-uploaded lockfiles without Docker, never execute package code on host (EH-4 / SEC-1).
    if pkg.get("has_install_script") or (archive_path is not None and not docker_available and len(static_findings) > 0):
        pkg["analysis_status"] = "incomplete"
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
