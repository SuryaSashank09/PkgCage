"""Registry metadata & archive fetcher with safe extraction (SRS FR-5, FR-9..12, VR-7, VR-8, EH-3, EC-7, AUTH-3, DR-3).

Security & reliability invariants:
- Never executes any package code or install script while fetching or unpacking (SEC-1).
- Enforces 15s request timeout and 2 retries with increasing delay (EH-3).
- Sends optional GITHUB_TOKEN ONLY to api.github.com (AUTH-3), never to registries or sandboxes.
- Enforces VR-7 archive limits (100 MB packed, 500 MB unpacked, 10,000 files) and VR-8 path/link checks
  before writing any byte to disk (AT-10).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import stat
import tarfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from .cache import DiskCache
from .config import TOOL_VERSION
from .validation import ValidationError, strip_control_chars, validate_archive_entry

REQUEST_TIMEOUT_S = 15
RETRY_DELAYS_S = (0.5, 1.5)
MAX_PACKED_BYTES = 100 * 1024 * 1024
MAX_UNPACKED_BYTES = 500 * 1024 * 1024
MAX_ARCHIVE_FILES = 10_000
MAX_SOURCE_FILE_BYTES = 512 * 1024
MAX_SOURCE_FILES_PER_PKG = 120

_EXT_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".rs": "rust",
    ".go": "go",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
}


class ArchiveSafetyError(ValueError):
    """Raised when an archive violates VR-8 (path traversal, escaping symlink, device node)."""


class ArchiveLimitError(ValueError):
    """Raised when an archive violates VR-7 (packed size, unpacked size, or file count)."""


class RegistryNotFoundError(LookupError):
    """Raised when package or version is not found on registry (EC-7)."""


class RegistryUnavailableError(RuntimeError):
    """Raised when registry/API fails or rate-limits past retries (EH-3)."""


def _http_get_bytes(url: str, *, headers: dict[str, str] | None = None, max_bytes: int = MAX_PACKED_BYTES) -> bytes:
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http"):
        raise RegistryUnavailableError(f"Unsupported URL scheme for fetch: {parsed.scheme!r}")
    req_headers = {"User-Agent": f"PkgCage/{TOOL_VERSION}", **(headers or {})}
    # Never send Authorization to non-GitHub hosts (AUTH-3, DR-3)
    if (parsed.hostname or "").lower() != "api.github.com":
        req_headers.pop("Authorization", None)

    last_exc: Exception | None = None
    attempts = 1 + len(RETRY_DELAYS_S)
    for idx in range(attempts):
        try:
            req = Request(url, headers=req_headers, method="GET")
            with urlopen(req, timeout=REQUEST_TIMEOUT_S) as resp:
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit() and int(cl) > max_bytes:
                    raise ArchiveLimitError(f"VR-7: Packed archive Content-Length ({int(cl)} bytes) exceeds {max_bytes} byte limit.")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ArchiveLimitError(f"VR-7: Archive download exceeds {max_bytes} byte packed limit.")
                    chunks.append(chunk)
                return b"".join(chunks)
        except HTTPError as exc:
            if exc.code == 404:
                raise RegistryNotFoundError(f"EC-7: Resource not found (HTTP 404): {url}") from exc
            last_exc = exc
            if exc.code in (429, 500, 502, 503, 504) and idx < len(RETRY_DELAYS_S):
                time.sleep(RETRY_DELAYS_S[idx])
                continue
            raise RegistryUnavailableError(f"EH-3: HTTP {exc.code} from {parsed.hostname}") from exc
        except (URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if idx < len(RETRY_DELAYS_S):
                time.sleep(RETRY_DELAYS_S[idx])
                continue
            raise RegistryUnavailableError(f"EH-3: Network/timeout error reaching {parsed.hostname}: {type(exc).__name__}") from exc
    raise RegistryUnavailableError(f"EH-3: Failed after retries: {last_exc}")


def _http_get_json(url: str, *, headers: dict[str, str] | None = None) -> dict[str, Any]:
    raw = _http_get_bytes(url, headers={"Accept": "application/json", **(headers or {})}, max_bytes=25 * 1024 * 1024)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistryUnavailableError(f"Malformed JSON from {url}") from exc
    if not isinstance(data, dict):
        raise RegistryUnavailableError(f"Expected JSON object from {url}")
    return data


def _age_hours_from_iso(ts_str: str | None) -> float | None:
    if not ts_str or not isinstance(ts_str, str):
        return None
    try:
        norm = ts_str.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        hours = (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0
        return round(max(0.0, hours), 2)
    except ValueError:
        return None


def _extract_github_repo(repo_raw: Any) -> str | None:
    url = ""
    if isinstance(repo_raw, dict):
        url = str(repo_raw.get("url") or "")
    elif isinstance(repo_raw, str):
        url = repo_raw
    if not url:
        return None
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/|$)", url)
    return m.group(1) if m else None


def _query_github_repo_info(owner_repo: str, ecosystem: str) -> dict[str, Any]:
    """Query GitHub REST API for star count and manifest package name (FR-11, AUTH-3)."""
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        repo_data = _http_get_json(f"https://api.github.com/repos/{owner_repo}", headers=headers)
    except (RegistryNotFoundError, RegistryUnavailableError):
        return {}

    out: dict[str, Any] = {
        "repository": f"https://github.com/{owner_repo}",
    }
    stars = repo_data.get("stargazers_count")
    if isinstance(stars, int):
        out["repo_stars"] = stars
    default_branch = str(repo_data.get("default_branch") or "main")
    if isinstance(stars, int) and stars > 1000:
        manifest_file = "package.json" if ecosystem == "npm" else "pyproject.toml"
        try:
            content_obj = _http_get_json(
                f"https://api.github.com/repos/{owner_repo}/contents/{manifest_file}?ref={quote(default_branch, safe='')}",
                headers=headers,
            )
            b64_content = str(content_obj.get("content") or "")
            if b64_content:
                decoded = base64.b64decode(b64_content).decode("utf-8", errors="replace")
                if ecosystem == "npm":
                    pkg_json = json.loads(decoded)
                    if isinstance(pkg_json, dict) and isinstance(pkg_json.get("name"), str):
                        out["repo_manifest_name"] = pkg_json["name"]
                else:
                    m = re.search(r'(?m)^\s*name\s*=\s*["\']([^"\']+)["\']', decoded)
                    if m:
                        out["repo_manifest_name"] = m.group(1)
        except Exception:
            pass
    return out


def fetch_npm_metadata(name: str, version: str) -> dict[str, Any]:
    encoded = quote(name, safe="@/")
    # Scoped npm names use %2f in registry URL
    if name.startswith("@"):
        encoded = quote(name, safe="")
    packument = _http_get_json(f"https://registry.npmjs.org/{encoded}")
    versions = packument.get("versions") or {}
    if version not in versions or not isinstance(versions[version], dict):
        raise RegistryNotFoundError(f"EC-7: npm version {name}@{version} not found on registry.")
    ver_obj = versions[version]
    times = packument.get("time") or {}
    published_at = times.get(version)

    pub_user = ver_obj.get("_npmUser")
    publisher = pub_user.get("name") if isinstance(pub_user, dict) else None
    prev_publishers: list[str] = []
    for v_name, v_data in versions.items():
        if v_name == version or not isinstance(v_data, dict):
            continue
        u = v_data.get("_npmUser")
        if isinstance(u, dict) and isinstance(u.get("name"), str) and u["name"] not in prev_publishers:
            prev_publishers.append(u["name"])

    dist = ver_obj.get("dist") or {}
    scripts = ver_obj.get("scripts") or {}
    has_install_script = any(k in scripts for k in ("preinstall", "install", "postinstall", "prepare"))
    meta: dict[str, Any] = {
        "published_at": published_at,
        "age_hours": _age_hours_from_iso(published_at),
        "publisher": publisher,
        "previous_publishers": prev_publishers,
        "dist_url": dist.get("tarball"),
        "registry_integrity": dist.get("integrity"),
        "registry_shasum": dist.get("shasum"),
        "has_install_script": has_install_script,
        "os": ver_obj.get("os") if isinstance(ver_obj.get("os"), list) else None,
        "main_entry": ver_obj.get("main") or "index.js",
    }
    gh_repo = _extract_github_repo(ver_obj.get("repository") or packument.get("repository"))
    if gh_repo:
        meta.update(_query_github_repo_info(gh_repo, "npm"))
    return meta


def fetch_pypi_metadata(name: str, version: str) -> dict[str, Any]:
    norm = quote(name, safe="")
    ver_q = quote(version, safe="")
    ver_data = _http_get_json(f"https://pypi.org/pypi/{norm}/{ver_q}/json")
    info = ver_data.get("info") or {}
    urls = ver_data.get("urls") or []

    # Prefer wheel for safe static inspection; fallback to sdist
    chosen: dict[str, Any] | None = None
    has_install_script = False
    for u in urls:
        if isinstance(u, dict) and u.get("packagetype") == "bdist_wheel":
            chosen = u
            break
    if chosen is None and urls:
        chosen = urls[0] if isinstance(urls[0], dict) else None
        if chosen and chosen.get("packagetype") == "sdist":
            has_install_script = True

    published_at = chosen.get("upload_time_iso_8601") if chosen else None
    publisher = info.get("author") or info.get("maintainer") or None

    # Fetch top-level package JSON to compare prior publishers if exposed
    prev_publishers: list[str] = []
    try:
        pkg_data = _http_get_json(f"https://pypi.org/pypi/{norm}/json")
        pkg_author = (pkg_data.get("info") or {}).get("author")
        if isinstance(pkg_author, str) and pkg_author.strip():
            prev_publishers.append(pkg_author.strip())
    except RegistryUnavailableError:
        pass

    requires_dist = info.get("requires_dist") if isinstance(info.get("requires_dist"), list) else []
    digests = (chosen.get("digests") or {}) if chosen else {}
    proj_urls = info.get("project_urls") or {}
    repo_candidate = (
        proj_urls.get("Source")
        or proj_urls.get("Repository")
        or proj_urls.get("Homepage")
        or info.get("home_page")
    )
    meta: dict[str, Any] = {
        "published_at": published_at,
        "age_hours": _age_hours_from_iso(published_at),
        "publisher": publisher,
        "previous_publishers": prev_publishers,
        "dist_url": chosen.get("url") if chosen else None,
        "registry_sha256": digests.get("sha256"),
        "has_install_script": has_install_script,
        "requires_dist": [str(r) for r in requires_dist[:80]],
    }
    gh_repo = _extract_github_repo(repo_candidate)
    if gh_repo:
        meta.update(_query_github_repo_info(gh_repo, "pypi"))
    return meta


def verify_archive_digest(archive_bytes: bytes, *, expected_integrity: str | None = None, registry_integrity: str | None = None, registry_sha256: str | None = None, registry_shasum: str | None = None) -> tuple[str, bool, str | None]:
    """Verify downloaded archive bytes against lockfile/registry digest.

    Returns (computed_sha256_prefixed, matched_ok, mismatch_detail).
    """
    computed_sha256_hex = hashlib.sha256(archive_bytes).hexdigest()
    computed_sha256_prefixed = f"sha256:{computed_sha256_hex}"
    computed_sha512_b64 = "sha512-" + base64.b64encode(hashlib.sha512(archive_bytes).digest()).decode("ascii")
    computed_sha256_b64 = "sha256-" + base64.b64encode(hashlib.sha256(archive_bytes).digest()).decode("ascii")
    computed_sha1_hex = hashlib.sha1(archive_bytes).hexdigest()  # noqa: S324 (only for legacy npm shasum comparison)

    def _check_one(spec: str, label: str) -> str | None:
        s = spec.strip()
        if s.startswith("sha512-"):
            if s != computed_sha512_b64:
                return f"{label} sha512 mismatch (expected {s[:24]}..., got {computed_sha512_b64[:24]}...)"
            return None
        if s.startswith("sha256-"):
            if s != computed_sha256_b64:
                return f"{label} sha256 mismatch (expected {s[:24]}..., got {computed_sha256_b64[:24]}...)"
            return None
        if s.startswith("sha256:"):
            if s.lower() != computed_sha256_prefixed.lower():
                return f"{label} sha256 mismatch (expected {s[:24]}..., got {computed_sha256_prefixed[:24]}...)"
            return None
        if s.startswith("sha512:"):
            exp = "sha512:" + hashlib.sha512(archive_bytes).hexdigest()
            if s.lower() != exp.lower():
                return f"{label} sha512 mismatch"
            return None
        return None

    for spec, lbl in (
        (expected_integrity, "Lockfile integrity"),
        (registry_integrity, "Registry integrity"),
    ):
        if spec:
            err = _check_one(spec, lbl)
            if err:
                return computed_sha256_prefixed, False, err

    if registry_sha256 and registry_sha256.lower() != computed_sha256_hex.lower():
        return computed_sha256_prefixed, False, f"PyPI sha256 mismatch (expected {registry_sha256[:16]}..., got {computed_sha256_hex[:16]}...)"
    if registry_shasum and registry_shasum.lower() != computed_sha1_hex.lower():
        return computed_sha256_prefixed, False, "npm shasum mismatch"
    return computed_sha256_prefixed, True, None


def safe_extract_archive(archive_bytes: bytes, filename_hint: str, dest_dir: Path) -> list[Path]:
    """Safely unpack tar/tgz/zip/whl bytes to dest_dir enforcing VR-7 and VR-8 (AT-10).

    Validates EVERY entry before writing ANY file to disk so a malicious '../' or escaping
    symlink entry writes nothing outside (or even inside) dest_dir.
    """
    if len(archive_bytes) > MAX_PACKED_BYTES:
        raise ArchiveLimitError(f"VR-7: Packed archive exceeds {MAX_PACKED_BYTES} bytes.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    root_resolved = dest_dir.resolve()
    low = (filename_hint or "").lower()

    if low.endswith((".whl", ".zip")) or archive_bytes[:4] == b"PK\x03\x04":
        return _safe_extract_zip(archive_bytes, root_resolved)
    return _safe_extract_tar(archive_bytes, root_resolved)


def _check_link_target(member_name: str, linkname: str, root_resolved: Path) -> None:
    if not linkname or linkname.startswith("/") or ":" in linkname:
        raise ArchiveSafetyError(f"VR-8: Archive link {member_name!r} targets unsafe absolute/drive path {linkname!r}.")
    try:
        validate_archive_entry(linkname.lstrip("./") or "x")
    except ValidationError as exc:
        raise ArchiveSafetyError(str(exc)) from exc
    parent_rel = posixpath.dirname(member_name.replace("\\", "/"))
    joined = posixpath.normpath(posixpath.join(parent_rel, linkname.replace("\\", "/")))
    if joined == ".." or joined.startswith("../") or joined.startswith("/"):
        raise ArchiveSafetyError(f"VR-8: Archive link {member_name!r} escapes root via {linkname!r}.")
    target_resolved = (root_resolved / joined).resolve()
    if root_resolved != target_resolved and root_resolved not in target_resolved.parents:
        raise ArchiveSafetyError(f"VR-8: Archive link {member_name!r} resolves outside extraction directory.")


def _safe_extract_tar(archive_bytes: bytes, root_resolved: Path) -> list[Path]:
    try:
        tf = tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*")
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ArchiveLimitError(f"EH-6: Unreadable tar archive: {type(exc).__name__}") from exc

    with tf:
        members = tf.getmembers()
        if len(members) > MAX_ARCHIVE_FILES:
            raise ArchiveLimitError(f"VR-7: Archive contains {len(members)} entries (> {MAX_ARCHIVE_FILES} limit).")

        total_unpacked = 0
        validated: list[tuple[tarfile.TarInfo, Path]] = []
        for m in members:
            clean_name = m.name.lstrip("./") if m.name not in ("", ".", "./") else ""
            if not clean_name and m.isdir():
                continue
            try:
                validate_archive_entry(m.name)
            except ValidationError as exc:
                raise ArchiveSafetyError(str(exc)) from exc
            if m.isdev() or m.ischr() or m.isblk() or m.isfifo():
                raise ArchiveSafetyError(f"VR-8: Archive contains forbidden device/FIFO entry: {m.name!r}")
            if m.issym() or m.islnk():
                _check_link_target(m.name, m.linkname, root_resolved)
                raise ArchiveSafetyError(f"VR-8: Archive symlink/hardlink rejected for safety: {m.name!r} -> {m.linkname!r}")
            if not (m.isfile() or m.isdir()):
                raise ArchiveSafetyError(f"VR-8: Unsupported archive entry type for {m.name!r}")
            total_unpacked += max(0, int(m.size))
            if total_unpacked > MAX_UNPACKED_BYTES:
                raise ArchiveLimitError(f"VR-7: Unpacked size exceeds {MAX_UNPACKED_BYTES} byte limit.")
            out_path = (root_resolved / clean_name).resolve()
            if root_resolved != out_path and root_resolved not in out_path.parents:
                raise ArchiveSafetyError(f"VR-8: Path resolves outside target folder: {m.name!r}")
            validated.append((m, out_path))

        extracted: list[Path] = []
        for m, out_path in validated:
            if m.isdir():
                out_path.mkdir(parents=True, exist_ok=True)
                continue
            out_path.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(m)
            if src is None:
                continue
            with src, open(out_path, "wb") as dst:
                shutil.copyfileobj(src, dst, length=65536)
            extracted.append(out_path)
        return extracted


def _safe_extract_zip(archive_bytes: bytes, root_resolved: Path) -> list[Path]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(archive_bytes), mode="r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveLimitError(f"EH-6: Unreadable zip/wheel archive: {type(exc).__name__}") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_FILES:
            raise ArchiveLimitError(f"VR-7: Archive contains {len(infos)} entries (> {MAX_ARCHIVE_FILES} limit).")
        total_unpacked = 0
        validated: list[tuple[zipfile.ZipInfo, Path]] = []
        for info in infos:
            if info.is_dir():
                if info.filename in ("", ".", "./"):
                    continue
                try:
                    validate_archive_entry(info.filename.rstrip("/"))
                except ValidationError as exc:
                    raise ArchiveSafetyError(str(exc)) from exc
                out_path = (root_resolved / info.filename.rstrip("/")).resolve()
                if root_resolved != out_path and root_resolved not in out_path.parents:
                    raise ArchiveSafetyError(f"VR-8: Zip directory escapes target folder: {info.filename!r}")
                validated.append((info, out_path))
                continue

            try:
                validate_archive_entry(info.filename)
            except ValidationError as exc:
                raise ArchiveSafetyError(str(exc)) from exc
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise ArchiveSafetyError(f"VR-8: Zip symlink rejected: {info.filename!r}")
            if unix_mode in (stat.S_IFCHR, stat.S_IFBLK, stat.S_IFIFO, stat.S_IFSOCK):
                raise ArchiveSafetyError(f"VR-8: Zip device/FIFO entry rejected: {info.filename!r}")
            total_unpacked += max(0, int(info.file_size))
            if total_unpacked > MAX_UNPACKED_BYTES:
                raise ArchiveLimitError(f"VR-7: Unpacked size exceeds {MAX_UNPACKED_BYTES} byte limit.")
            out_path = (root_resolved / info.filename).resolve()
            if root_resolved != out_path and root_resolved not in out_path.parents:
                raise ArchiveSafetyError(f"VR-8: Zip path escapes target folder: {info.filename!r}")
            validated.append((info, out_path))

        extracted: list[Path] = []
        for info, out_path in validated:
            if info.is_dir():
                out_path.mkdir(parents=True, exist_ok=True)
                continue
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(out_path, "wb") as dst:
                shutil.copyfileobj(src, dst, length=65536)
            extracted.append(out_path)
        return extracted


def collect_source_files(unpacked_dir: Path) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Collect parseable source files from unpacked package directory without executing them (FR-13, EC-9).

    Returns ([(rel_path, language, text), ...], skipped_unparseable_files).
    """
    collected: list[tuple[str, str, str]] = []
    skipped: list[str] = []
    for path in sorted(unpacked_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = strip_control_chars(path.relative_to(unpacked_dir).as_posix(), single_line=True)
        ext = path.suffix.lower()
        lang = _EXT_LANG.get(ext)
        if not lang:
            continue
        try:
            size = path.stat().st_size
            if size == 0 or size > MAX_SOURCE_FILE_BYTES:
                if size > MAX_SOURCE_FILE_BYTES:
                    skipped.append(f"{rel} (exceeds {MAX_SOURCE_FILE_BYTES} bytes)")
                continue
            raw = path.read_bytes()
            if b"\x00" in raw[:4096]:
                skipped.append(f"{rel} (binary data, EC-9)")
                continue
            text = raw.decode("utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            skipped.append(f"{rel} (non-UTF8/unreadable, EC-9)")
            continue
        collected.append((rel, lang, text))
        if len(collected) >= MAX_SOURCE_FILES_PER_PKG:
            break
    return collected, skipped


def fetch_and_prepare_package(
    pkg: dict[str, Any],
    *,
    cache: DiskCache,
    work_dir: Path,
    next_finding_id,
) -> dict[str, Any]:
    """Fetch live registry metadata & archive for npm/PyPI, verify hashes, and safely unpack.

    Returns dict with keys: archive_path, unpacked_dir, archive_hash, source_files, skipped_files, findings.
    """
    eco = pkg["ecosystem"]
    name = pkg["name"]
    version = pkg["version"]
    findings: list[dict[str, Any]] = []

    if eco not in ("npm", "pypi"):
        return {"archive_path": None, "unpacked_dir": None, "archive_hash": None, "source_files": [], "skipped_files": [], "findings": []}

    meta = cache.get_metadata(eco, name, version)
    if meta is None:
        try:
            meta = fetch_npm_metadata(name, version) if eco == "npm" else fetch_pypi_metadata(name, version)
            cache.put_metadata(eco, name, version, meta)
        except RegistryNotFoundError as exc:
            pkg["analysis_status"] = "incomplete"
            pkg["incomplete_reason"] = str(exc)
            return {"archive_path": None, "unpacked_dir": None, "archive_hash": None, "source_files": [], "skipped_files": [], "findings": []}
        except RegistryUnavailableError as exc:
            pkg["analysis_status"] = "incomplete"
            pkg["incomplete_reason"] = str(exc)
            return {"archive_path": None, "unpacked_dir": None, "archive_hash": None, "source_files": [], "skipped_files": [], "findings": []}

    # Merge registry metadata onto pkg for reputation & sandbox stages
    raw_meta = pkg.setdefault("raw_meta", {})
    for k in ("published_at", "age_hours", "publisher", "previous_publishers", "repository", "repo_stars", "repo_manifest_name", "main_entry"):
        if meta.get(k) is not None and k not in raw_meta:
            raw_meta[k] = meta[k]
    if meta.get("has_install_script"):
        pkg["has_install_script"] = True
    if meta.get("os") and not pkg.get("os"):
        pkg["os"] = meta["os"]
    if meta.get("requires_dist") and not raw_meta.get("requires_dist"):
        raw_meta["requires_dist"] = meta["requires_dist"]

    dist_url = meta.get("dist_url")
    if not dist_url:
        pkg["analysis_status"] = "incomplete"
        pkg["incomplete_reason"] = f"EC-7: No downloadable archive URL found for {name}@{version}."
        return {"archive_path": None, "unpacked_dir": None, "archive_hash": None, "source_files": [], "skipped_files": [], "findings": []}

    # Download archive bytes (with local archive cache by URL+version if available)
    archive_cache_path = cache.archives_dir / f"{hashlib.sha256(f'{eco}:{name}:{version}:{dist_url}'.encode()).hexdigest()}.bin"
    archive_bytes: bytes | None = None
    if archive_cache_path.is_file():
        try:
            archive_bytes = archive_cache_path.read_bytes()
        except OSError:
            archive_bytes = None

    if archive_bytes is None:
        try:
            archive_bytes = _http_get_bytes(dist_url, max_bytes=MAX_PACKED_BYTES)
            try:
                archive_cache_path.write_bytes(archive_bytes)
            except OSError:
                pass
        except (ArchiveLimitError, RegistryNotFoundError, RegistryUnavailableError) as exc:
            pkg["analysis_status"] = "incomplete"
            pkg["incomplete_reason"] = str(exc)
            return {"archive_path": None, "unpacked_dir": None, "archive_hash": None, "source_files": [], "skipped_files": [], "findings": []}

    archive_hash, hash_ok, mismatch_msg = verify_archive_digest(
        archive_bytes,
        expected_integrity=pkg.get("integrity"),
        registry_integrity=meta.get("registry_integrity"),
        registry_sha256=meta.get("registry_sha256"),
        registry_shasum=meta.get("registry_shasum"),
    )
    if not pkg.get("integrity"):
        pkg["integrity"] = archive_hash

    if not hash_ok:
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "INT-HASH-MISMATCH",
            "signal_key": "hash_mismatch",
            "stage": "integrity",
            "title": "Downloaded archive digest does not match lockfile/registry integrity",
            "points": 100,
            "forces_score": 100,
            "evidence": {
                "summary": mismatch_msg or "Archive digest verification failed.",
                "file": None,
                "line": None,
                "snippet": strip_control_chars(dist_url, single_line=True),
            },
            "suggested_action": "Block immediately; archive contents do not match the expected cryptographic digest (BR-8).",
        })

    # Write archive inside temp work_dir for optional Docker copy-in, then safely extract
    pkg_slug = re.sub(r"[^A-Za-z0-9._-]", "_", f"{eco}_{name}_{version}")[:80]
    ext = ".whl" if str(dist_url).lower().endswith(".whl") else (".zip" if str(dist_url).lower().endswith(".zip") else ".tgz")
    archive_path = work_dir / f"{pkg_slug}{ext}"
    archive_path.write_bytes(archive_bytes)
    unpacked_dir = work_dir / f"{pkg_slug}_src"

    try:
        safe_extract_archive(archive_bytes, str(dist_url), unpacked_dir)
    except ArchiveSafetyError as exc:
        if unpacked_dir.exists():
            shutil.rmtree(unpacked_dir, ignore_errors=True)
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "INT-ARCHIVE-TRAVERSAL",
            "signal_key": "archive_traversal",
            "stage": "integrity",
            "title": "Malicious archive entry rejected (VR-8 path traversal / escaping link)",
            "points": 65,
            "forces_score": None,
            "evidence": {
                "summary": str(exc),
                "file": None,
                "line": None,
                "snippet": strip_control_chars(dist_url, single_line=True),
            },
            "suggested_action": "Reject package immediately; archive attempted path traversal or unsafe link extraction.",
        })
        return {
            "archive_path": None,
            "unpacked_dir": None,
            "archive_hash": archive_hash,
            "source_files": [],
            "skipped_files": [],
            "findings": findings,
        }
    except ArchiveLimitError as exc:
        if unpacked_dir.exists():
            shutil.rmtree(unpacked_dir, ignore_errors=True)
        pkg["analysis_status"] = "incomplete"
        pkg["incomplete_reason"] = str(exc)
        return {
            "archive_path": None,
            "unpacked_dir": None,
            "archive_hash": archive_hash,
            "source_files": [],
            "skipped_files": [],
            "findings": findings,
        }

    # Detect install scripts in unpacked package.json if lockfile didn't record hasInstallScript
    pkg_json_path = unpacked_dir / "package" / "package.json"
    if not pkg_json_path.is_file():
        pkg_json_path = unpacked_dir / "package.json"
    if eco == "npm" and pkg_json_path.is_file():
        try:
            pj = json.loads(pkg_json_path.read_text(encoding="utf-8"))
            if isinstance(pj, dict):
                scripts = pj.get("scripts") or {}
                if isinstance(scripts, dict) and any(k in scripts for k in ("preinstall", "install", "postinstall", "prepare")):
                    pkg["has_install_script"] = True
                if isinstance(pj.get("main"), str):
                    raw_meta["main_entry"] = pj["main"]
        except (OSError, json.JSONDecodeError):
            pass

    source_files, skipped_files = collect_source_files(unpacked_dir)
    return {
        "archive_path": archive_path,
        "unpacked_dir": unpacked_dir,
        "archive_hash": archive_hash,
        "source_files": source_files,
        "skipped_files": skipped_files,
        "findings": findings,
    }
