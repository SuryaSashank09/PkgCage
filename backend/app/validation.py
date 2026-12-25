"""Input validation, normalization, and sanitization (SRS VR-1..VR-8, EC-5, EC-6, SEC-9)."""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Any

from .config import MAX_ALLOWLIST_DAYS, MAX_SNIPPET_CHARS, THRESHOLD_SCORES

# Full ANSI CSI/OSC escapes, C0/C1 controls, and Unicode bidi override chars (SEC-9, EC-11)
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_SINGLE_LINE_CTRL_RE = re.compile(r"[\r\n]+")

_NPM_SCOPED_RE = re.compile(r"^@[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*\Z")
_NPM_PLAIN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\Z")
_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z")
# Support PEP 440 epochs ('!'), local ('+'), pre/post/dev tags, and npm semver
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.!+_-]{0,63}\Z")

_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
_DIGEST_PATTERNS = (
    re.compile(r"^sha512-[A-Za-z0-9+/]{86}==\Z"),
    re.compile(r"^sha256-[A-Za-z0-9+/]{43}=\Z"),
    re.compile(r"^sha256:[a-fA-F0-9]{64}\Z"),
    re.compile(r"^sha512:[a-fA-F0-9]{128}\Z"),
)


class ValidationError(ValueError):
    """Raised on VR-1..VR-6 input or configuration violations (exit code 2)."""

    def __init__(self, message: str, *, line: int | None = None, field: str | None = None):
        super().__init__(message)
        self.line = line
        self.field = field


def strip_control_chars(text: str, *, single_line: bool = False) -> str:
    """Remove ANSI escapes, C0/C1 controls, bidi overrides, and GitHub workflow commands (SEC-9, EC-11)."""
    cleaned = _ANSI_RE.sub("", text or "")
    cleaned = _CONTROL_RE.sub("", cleaned)
    if single_line:
        cleaned = _SINGLE_LINE_CTRL_RE.sub(" ", cleaned)
    # Neutralize any run of 2+ colons so no '::' workflow command survives
    cleaned = re.sub(r":{2,}", ": ", cleaned)
    return cleaned


def truncate_snippet(text: str | None, limit: int = MAX_SNIPPET_CHARS) -> str | None:
    """Enforce FR-16 snippet length bound (<=200 chars)."""
    if text is None:
        return None
    cleaned = strip_control_chars(str(text)).strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


def normalize_pypi_name(name: str) -> str:
    """PEP 503 normalization: lowercase and collapse [-_.] runs to '-' (EC-6)."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def validate_package_name(ecosystem: str, name: str) -> str:
    """VR-5: validate ecosystem naming rules; never interpolate into shell strings."""
    if not isinstance(name, str):
        raise ValidationError(f"Invalid {ecosystem} package name type.", field="name")
    cleaned = name.strip()
    if not cleaned:
        raise ValidationError(f"Empty {ecosystem} package name.", field="name")
    if ecosystem == "npm":
        if len(cleaned) > 214:
            raise ValidationError(f"npm package name exceeds 214 characters: {cleaned[:40]!r}.", field="name")
        if cleaned != cleaned.lower():
            raise ValidationError(f"Invalid npm package name (must be lowercase): {cleaned!r}.", field="name")
        matched = _NPM_SCOPED_RE.match(cleaned) if cleaned.startswith("@") else _NPM_PLAIN_RE.match(cleaned)
        if not matched:
            raise ValidationError(f"Invalid npm package name: {cleaned!r}.", field="name")
        return cleaned
    if ecosystem == "pypi":
        if len(cleaned) > 256 or not _PYPI_NAME_RE.match(cleaned):
            raise ValidationError(f"Invalid PyPI package name: {cleaned!r}.", field="name")
        return cleaned
    if ecosystem in ("cargo", "rubygems", "go", "maven", "composer"):
        if len(cleaned) > 256 or any(c.isspace() or c in ";|&$`><\"'\\" for c in cleaned):
            raise ValidationError(f"Invalid {ecosystem} package name: {cleaned!r}.", field="name")
        return cleaned
    raise ValidationError(f"Unsupported ecosystem: {ecosystem!r}.", field="ecosystem")


def validate_version(version: str) -> str:
    if not isinstance(version, str):
        raise ValidationError("Package version must be a string.", field="version")
    cleaned = version.strip()
    if not cleaned or not _VERSION_RE.match(cleaned):
        raise ValidationError(f"Invalid package version: {cleaned!r}.", field="version")
    return cleaned


def validate_integrity_digest(integrity: str) -> str:
    if not isinstance(integrity, str):
        raise ValidationError("Integrity digest must be a string.", field="integrity")
    cleaned = integrity.strip()
    if not any(p.match(cleaned) for p in _DIGEST_PATTERNS):
        raise ValidationError(
            "Allowlist integrity must be a valid sha512-<88 b64>, sha256-<44 b64>, sha256:<64 hex>, or sha512:<128 hex> digest.",
            field="integrity",
        )
    return cleaned


def validate_archive_entry(entry_path: str) -> None:
    """VR-8: reject absolute paths, '..' traversal, colons/ADS, URL schemes, control chars, or Windows reserved names."""
    if not isinstance(entry_path, str) or not entry_path.strip() or _CONTROL_RE.search(entry_path):
        raise ValidationError(f"Invalid archive entry path: {entry_path!r}")
    normalized = entry_path.replace("\\", "/")
    if normalized.startswith("/") or ":" in normalized or "://" in normalized:
        raise ValidationError(f"Archive entry uses unsafe absolute/drive/scheme path: {entry_path!r}")
    for seg in normalized.split("/"):
        if not seg:
            continue
        stripped = seg.rstrip(" .")
        if stripped in ("", "..") and seg != ".":
            raise ValidationError(f"Archive entry escapes target folder via '..' or trailing dots: {entry_path!r}")
        stem = stripped.split(".", 1)[0].upper()
        if stem in _WIN_RESERVED:
            raise ValidationError(f"Archive entry uses reserved device name: {entry_path!r}")


def validate_npm_install_path(lock_key: str) -> str | None:
    """Validate an npm v2/v3 lockfile node_modules path strictly against traversal or injection."""
    if not isinstance(lock_key, str) or not lock_key or lock_key != lock_key.strip():
        return None
    normalized = lock_key.replace("\\", "/")
    if normalized != lock_key or normalized.startswith("/") or normalized.endswith("/"):
        return None
    try:
        validate_archive_entry(normalized)
    except ValidationError:
        return None

    segs = normalized.split("/")
    i = 0
    count = 0
    while i < len(segs):
        if segs[i] != "node_modules":
            return None
        i += 1
        if i >= len(segs):
            return None
        seg = segs[i]
        if seg.startswith("@"):
            if i + 1 >= len(segs):
                return None
            pkg_name = f"{seg}/{segs[i + 1]}"
            i += 2
        else:
            pkg_name = seg
            i += 1
        try:
            validate_package_name("npm", pkg_name)
        except ValidationError:
            return None
        count += 1
    return normalized if count > 0 else None


def validate_allowlist_entry(entry: dict[str, Any], *, today: date | None = None, check_expiry: bool = True) -> dict[str, str]:
    """VR-6 & BR-6: strict type/schema check, full digest check, and max 90-day expiry window."""
    if not isinstance(entry, dict):
        raise ValidationError("Allowlist entry must be an object.", field="allowlist")
    allowed_keys = {"ecosystem", "name", "version", "integrity", "reason", "approver", "expiry"}
    unknown = set(entry.keys()) - allowed_keys
    if unknown:
        raise ValidationError(f"Unknown allowlist key(s): {', '.join(sorted(unknown))}", field="allowlist")

    for k in allowed_keys:
        if k not in entry or not isinstance(entry[k], str):
            raise ValidationError(f"Allowlist entry field '{k}' must be a non-empty string.", field="allowlist")

    ecosystem = entry["ecosystem"].strip().lower()
    name = validate_package_name(ecosystem, entry["name"])
    version = validate_version(entry["version"])
    integrity = validate_integrity_digest(entry["integrity"])

    reason = strip_control_chars(entry["reason"].strip(), single_line=True)[:300]
    approver = strip_control_chars(entry["approver"].strip(), single_line=True)[:80]
    if not reason or not approver:
        raise ValidationError("Allowlist reason and approver must remain non-empty after sanitization.", field="allowlist")

    expiry_str = entry["expiry"].strip()
    try:
        expiry_date = datetime.strptime(expiry_str, "%Y-%m-%d").date()
    except ValueError as exc:
        raise ValidationError("Allowlist expiry must use YYYY-MM-DD format.", field="expiry") from exc

    if check_expiry:
        ref_today = today or datetime.now(timezone.utc).date()
        delta = (expiry_date - ref_today).days
        if delta < 0:
            raise ValidationError(f"Allowlist expiry {expiry_date.isoformat()} is already in the past.", field="expiry")
        if delta > MAX_ALLOWLIST_DAYS:
            raise ValidationError(
                f"Allowlist expiry {expiry_date.isoformat()} is {delta} days ahead; maximum allowed is {MAX_ALLOWLIST_DAYS} days (BR-6).",
                field="expiry",
            )

    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "integrity": integrity,
        "reason": reason,
        "approver": approver,
        "expiry": expiry_date.isoformat(),
    }


def validate_policy(raw: dict[str, Any]) -> dict[str, Any]:
    """VR-6: validate configuration keys and types strictly."""
    if not isinstance(raw, dict):
        raise ValidationError("Configuration must be a JSON object.", field="configuration")
    allowed_keys = {"threshold", "private_name_patterns", "allow_incomplete", "source_branch", "allowlist"}
    unknown = set(raw.keys()) - allowed_keys
    if unknown:
        raise ValidationError(f"Unknown configuration key(s): {', '.join(sorted(unknown))}", field="configuration")

    threshold = raw.get("threshold", "high")
    if not isinstance(threshold, str) or threshold.strip().lower() not in THRESHOLD_SCORES:
        raise ValidationError(
            f"Invalid threshold {threshold!r}; expected critical, high, or medium.", field="threshold"
        )
    threshold = threshold.strip().lower()

    patterns = raw.get("private_name_patterns", [])
    if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
        raise ValidationError("private_name_patterns must be a list of strings.", field="private_name_patterns")

    allow_incomplete = raw.get("allow_incomplete", False)
    if not isinstance(allow_incomplete, bool):
        raise ValidationError("allow_incomplete must be a boolean.", field="allow_incomplete")

    raw_branch = raw.get("source_branch", "main")
    if not isinstance(raw_branch, str):
        raise ValidationError("source_branch must be a string.", field="source_branch")
    source_branch = strip_control_chars(raw_branch.strip(), single_line=True) or "main"

    raw_allowlist = raw.get("allowlist", [])
    if not isinstance(raw_allowlist, list):
        raise ValidationError("allowlist must be a list of entries.", field="allowlist")
    allowlist = [validate_allowlist_entry(e) for e in raw_allowlist]

    return {
        "threshold": threshold,
        "private_name_patterns": [strip_control_chars(p.strip(), single_line=True) for p in patterns if p.strip()],
        "allow_incomplete": allow_incomplete,
        "source_branch": source_branch,
        "allowlist": allowlist,
    }
