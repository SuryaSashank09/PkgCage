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


def _purl(pkg: dict[str, Any]) -> str:
    eco = "pypi" if pkg["ecosystem"] == "pypi" else "npm"
    name = pkg.get("normalized_name") if eco == "pypi" else pkg["name"]
    ver = quote(str(pkg["version"]), safe="")
    if eco == "npm" and name.startswith("@") and "/" in name:
        scope, pkg_name = name.split("/", 1)
        base = f"pkg:npm/{quote(scope, safe='')}/{quote(pkg_name, safe='')}@{ver}"
    else:
        base = f"pkg:{eco}/{quote(name or pkg['name'], safe='')}@{ver}"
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

    id_to_purl = {p["id"]: _purl(p) for p in packages}
    components = []
    for p in packages:
        ref = id_to_purl[p["id"]]
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": ref,
            "name": p["name"],
            "version": p["version"],
            "purl": ref,
        }
        if p["ecosystem"] == "npm" and p["name"].startswith("@") and "/" in p["name"]:
            comp["group"], comp["name"] = p["name"].split("/", 1)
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
