"""CycloneDX 1.5 JSON SBOM generator (SRS FR-6).

Produces lowercase hex digests per CycloneDX 1.5 spec, URL-encodes purl versions,
handles EC-3 duplicate name+version sources cleanly, and deduplicates dependsOn lists.
"""

from __future__ import annotations

import base64
import binascii
import uuid
from typing import Any
from urllib.parse import quote

from .config import TOOL_NAME, TOOL_VERSION


_PURL_TYPE_MAP = {
    "npm": "npm",
    "pypi": "pypi",
    "cargo": "cargo",
    "go": "golang",
    "maven": "maven",
    "rubygems": "gem",
    "composer": "composer",
}


def _purl(pkg: dict[str, Any]) -> str | None:
    if not isinstance(pkg, dict):
        return None
    raw_eco = pkg.get("ecosystem")
    raw_eco_str = raw_eco.strip().lower() if isinstance(raw_eco, str) and raw_eco.strip() else "npm"
    eco = _PURL_TYPE_MAP.get(raw_eco_str, raw_eco_str)
    if not eco or not all(ch.isalnum() or ch in "+.-" for ch in eco):
        return None

    raw_name = pkg.get("name")
    norm_name = pkg.get("normalized_name")
    if eco == "pypi":
        name_val = norm_name if isinstance(norm_name, str) and norm_name.strip() else raw_name
    else:
        name_val = raw_name

    if not isinstance(name_val, str):
        return None
    name = name_val.strip()
    if not name or any(ord(ch) < 32 or ch.isspace() for ch in name):
        return None

    raw_ver = pkg.get("version")
    ver_str = str(raw_ver).strip() if raw_ver is not None else ""
    if ver_str and any(ord(ch) < 32 for ch in ver_str):
        ver_str = ""
    ver_suffix = f"@{quote(ver_str, safe='')}" if ver_str else ""

    if eco == "npm" and (name.startswith("@") or "/" in name):
        if not name.startswith("@") or "/" not in name:
            return None
        scope, pkg_name = name.split("/", 1)
        if not scope or scope == "@" or not pkg_name or "/" in pkg_name:
            return None
        base = f"pkg:npm/{quote(scope, safe='')}/{quote(pkg_name, safe='')}{ver_suffix}"
    elif eco == "maven":
        if ":" in name:
            gid, aid = name.split(":", 1)
            if not gid or not aid or ":" in aid or "/" in gid or "/" in aid:
                return None
            base = f"pkg:maven/{quote(gid, safe='')}/{quote(aid, safe='')}{ver_suffix}"
        else:
            if "/" in name:
                return None
            base = f"pkg:maven/{quote(name, safe='')}{ver_suffix}"
    elif eco in ("golang", "composer") and "/" in name:
        segments = name.split("/")
        if any(not seg for seg in segments):
            return None
        parts = "/".join(quote(seg, safe="") for seg in segments)
        base = f"pkg:{eco}/{parts}{ver_suffix}"
    else:
        if "/" in name:
            return None
        base = f"pkg:{eco}/{quote(name, safe='')}{ver_suffix}"

    # Disambiguate EC-3 duplicate name+version entries from different sources
    if "#alt-" in str(pkg.get("id", "")):
        repo_q = quote(str(pkg.get("source") or "alt"), safe="")
        return f"{base}?repository_url={repo_q}"
    return base


def _parse_cdx_hash(integ: str) -> dict[str, str] | None:
    s = (integ or "").strip()
    if s.startswith("sha512-"):
        try:
            raw = base64.b64decode(s[7:], validate=True)
            if len(raw) == 64:
                return {"alg": "SHA-512", "content": raw.hex()}
        except (binascii.Error, ValueError):
            return None
    if s.startswith("sha256-"):
        try:
            raw = base64.b64decode(s[7:], validate=True)
            if len(raw) == 32:
                return {"alg": "SHA-256", "content": raw.hex()}
        except (binascii.Error, ValueError):
            return None
    if s.startswith("sha256:") and len(s[7:]) == 64:
        return {"alg": "SHA-256", "content": s[7:].lower()}
    if s.startswith("sha512:") and len(s[7:]) == 128:
        return {"alg": "SHA-512", "content": s[7:].lower()}
    return None


def build_sbom(report: dict[str, Any]) -> dict[str, Any]:
    scan = report["scan"]
    project = scan["project_name"]
    packages = report.get("packages") or []
    edges = report.get("edges") or []

    id_to_purl: dict[str, str] = {}
    components = []
    for p in packages:
        if not isinstance(p, dict):
            continue
        ref = _purl(p)
        if not ref:
            continue
        pkg_id = p.get("id")
        if pkg_id is not None:
            id_to_purl[pkg_id] = ref
        raw_name = str(p.get("name") or "").strip() if isinstance(p.get("name"), str) else ""
        norm_name = str(p.get("normalized_name") or "").strip() if isinstance(p.get("normalized_name"), str) else ""
        comp_name = raw_name or norm_name
        ver_val = str(p.get("version") or "unknown").strip() or "unknown"
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": ref,
            "name": comp_name,
            "version": ver_val,
            "purl": ref,
        }
        eco_str = (p.get("ecosystem") or "").strip().lower() if isinstance(p.get("ecosystem"), str) else ""
        if eco_str == "npm" and comp_name.startswith("@") and "/" in comp_name:
            comp["group"], comp["name"] = comp_name.split("/", 1)
        elif eco_str == "maven" and ":" in comp_name:
            comp["group"], comp["name"] = comp_name.split(":", 1)
        if p.get("integrity"):
            h = _parse_cdx_hash(str(p["integrity"]))
            if h:
                comp["hashes"] = [h]
        components.append(comp)

    dep_map: dict[str, list[str]] = {}
    dep_seen: dict[str, set[str]] = {}
    for e in edges:
        if e.get("cycle") or e["from"] == "unknown":
            continue
        src = project if e["from"] == project else id_to_purl.get(e["from"])
        dst = id_to_purl.get(e["to"])
        if not src or not dst:
            continue
        seen = dep_seen.setdefault(src, set())
        if dst not in seen:
            seen.add(dst)
            dep_map.setdefault(src, []).append(dst)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": scan["ended_at"],
            "tools": [{"vendor": "PkgCage", "name": TOOL_NAME, "version": TOOL_VERSION}],
            "component": {
                "type": "application",
                "bom-ref": project,
                "name": project,
                "version": str(scan.get("project_version") or "1.0.0"),
            },
        },
        "components": components,
        "dependencies": [{"ref": k, "dependsOn": v} for k, v in dep_map.items()],
    }
