"""Multi-ecosystem Reputation Analyzer (npm, PyPI, Cargo, Go, Maven, RubyGems, Composer).

Implements:
- True Damerau-Levenshtein typosquatting (FR-8)
- Unicode homoglyph / confusable detection (REP-HOMOGLYPH)
- Combosquatting detection (-api, -utils, -auth, -sdk, -secure, internal-, etc.)
- Maven groupId & Go namespace impersonation checks
- Release age (<72h, FR-9), publisher change (FR-10), starjacking/repo mismatch (FR-11)
- URL-parsed dependency confusion (FR-12)
- Proxy / Git-tag divergence (REP-TAG-DIVERGENCE)
"""

from __future__ import annotations

import fnmatch
import math
from typing import Any
from urllib.parse import urlparse

from .popular_packages import POPULAR_BY_ECOSYSTEM
from .validation import normalize_pypi_name, strip_control_chars

_PUBLIC_HOSTS = {
    "registry.npmjs.org", "registry.yarnpkg.com",
    "pypi.org", "files.pythonhosted.org", "test.pypi.org",
    "crates.io", "static.crates.io",
    "proxy.golang.org", "sum.golang.org",
    "repo.maven.apache.org", "repo1.maven.org",
    "rubygems.org",
    "repo.packagist.org", "packagist.org",
}

# Common Cyrillic & Greek visual confusables used in homoglyph package attacks
_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X", "ο": "o", "а": "a", "ν": "v", "ρ": "p",
}

_COMBO_SUFFIXES = (
    "-js", "-node", "-api", "-utils", "-util", "-core", "-sdk", "-py", "-rs",
    "-sys", "-helper", "-helpers", "-auth", "-secure", "-fix", "-plus", "-pro",
    "-rails", "-ruby", "-laravel", "-plugin", "-client", "-go", "-v2", "-official",
)
_COMBO_PREFIXES = ("internal-", "dev-", "secure-", "my-", "py-", "node-", "go-", "real-")


def damerau_levenshtein(a: str, b: str) -> int:
    """True Damerau-Levenshtein distance (supports transposition + edits without OSA restriction)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if not la:
        return lb
    if not lb:
        return la
    maxdist = la + lb
    d = [[maxdist] * (lb + 2)]
    d.append([maxdist, *range(lb + 1)])
    for i in range(1, la + 1):
        d.append([maxdist, i, *([0] * lb)])
    da: dict[str, int] = {}
    for i in range(1, la + 1):
        db = 0
        for j in range(1, lb + 1):
            i1 = da.get(b[j - 1], 0)
            j1 = db
            cost = 0 if a[i - 1] == b[j - 1] else 1
            if cost == 0:
                db = j
            d[i + 1][j + 1] = min(
                d[i][j] + cost,
                d[i + 1][j] + 1,
                d[i][j + 1] + 1,
                d[i1][j1] + (i - i1 - 1) + 1 + (j - j1 - 1),
            )
        da[a[i - 1]] = i
    return d[la + 1][lb + 1]


def _normalize_for_eco(ecosystem: str, name: str) -> str:
    eco = (ecosystem or "npm").lower()
    raw = (name or "").strip()
    if eco in ("pypi", "cargo", "rubygems"):
        return normalize_pypi_name(raw)
    return raw.lower()


def detect_homoglyph(ecosystem: str, name: str) -> tuple[str, str] | None:
    """Detect mixed-script confusable characters (e.g. Cyrillic 'о' inside 'lоdash')."""
    if not any(ch in _CONFUSABLES for ch in name):
        return None
    skeleton = "".join(_CONFUSABLES.get(ch, ch) for ch in name)
    popular = POPULAR_BY_ECOSYSTEM.get(ecosystem, set())
    norm_skel = _normalize_for_eco(ecosystem, skeleton)
    if norm_skel in popular:
        return (norm_skel, "exact_popular_homoglyph")
    return (skeleton, "mixed_script_confusable")


def find_similar_popular(ecosystem: str, name: str) -> tuple[str, int] | None:
    """FR-8: distance 1, or distance 2 for popular target names >= 8 chars; never flag popular-list members."""
    eco = (ecosystem or "npm").lower()
    popular = POPULAR_BY_ECOSYSTEM.get(eco, set())
    norm = _normalize_for_eco(eco, name)
    if norm in popular:
        return None
    # Also check exact raw lowercase match
    if name.strip().lower() in popular:
        return None

    # For Maven (groupId:artifactId), compare artifactId brandjacking separately if groupId differs
    if eco == "maven" and ":" in norm:
        gid, aid = norm.split(":", 1)
        for cand in sorted(popular):
            if ":" not in cand:
                continue
            cgid, caid = cand.split(":", 1)
            if aid == caid and gid != cgid:
                return (cand, 1)
            if gid == cgid and 1 <= damerau_levenshtein(aid, caid) <= (2 if len(caid) >= 8 else 1):
                return (cand, damerau_levenshtein(aid, caid))
        return None

    # For Go modules, compare repo segment too (e.g. github.com/boltdb-go/bolt vs github.com/boltdb/bolt)
    best: tuple[str, int] | None = None
    for candidate in sorted(popular):
        cand_norm = _normalize_for_eco(eco, candidate)
        if norm == cand_norm:
            return None
        if eco == "cargo" and norm == cand_norm.replace("-", ""):
            return (candidate, 1)
        if eco == "go":
            # Drop /vN suffix mismatch or org hyphenation
            base_n = norm.rsplit("/", 1)[-1]
            base_c = cand_norm.rsplit("/", 1)[-1]
            if base_n == base_c and norm != cand_norm and damerau_levenshtein(norm, cand_norm) <= 4:
                return (candidate, damerau_levenshtein(norm, cand_norm))
        limit = 2 if len(cand_norm) >= 8 else 1
        if abs(len(cand_norm) - len(norm)) > limit:
            continue
        dist = damerau_levenshtein(norm, cand_norm)
        if 1 <= dist <= limit:
            if best is None or dist < best[1]:
                best = (candidate, dist)
    return best


def find_combosquat(ecosystem: str, name: str) -> str | None:
    """Detect combosquatting (e.g. colorama-api, lodash-secure, internal-requests) without flagging real popular libs."""
    eco = (ecosystem or "npm").lower()
    popular = POPULAR_BY_ECOSYSTEM.get(eco, set())
    norm = _normalize_for_eco(eco, name)
    if norm in popular or name.strip().lower() in popular:
        return None
    if eco in ("go", "maven"):
        return None
    # Extract base package after scope/vendor for composer/npm
    target_part = norm.split("/", 1)[-1] if "/" in norm else norm
    if target_part in popular:
        return None
    for suf in _COMBO_SUFFIXES:
        if target_part.endswith(suf):
            stem = target_part[: -len(suf)]
            if len(stem) >= 4 and (stem in popular or any(_normalize_for_eco(eco, p) == stem for p in popular)):
                return stem
    for pre in _COMBO_PREFIXES:
        if target_part.startswith(pre):
            stem = target_part[len(pre):]
            if len(stem) >= 4 and (stem in popular or any(_normalize_for_eco(eco, p) == stem for p in popular)):
                return stem
    return None


def check_dependency_confusion(ecosystem: str, name: str, source: str, private_patterns: list[str]) -> str | None:
    """FR-12: match private pattern resolving from a verified public registry hostname (no substring spoof)."""
    raw_src = (source or "").strip()
    if not raw_src or raw_src == "unspecified-source":
        return None
    parsed = urlparse(raw_src if "://" in raw_src else f"https://{raw_src}")
    host = (parsed.hostname or "").lower()
    is_public = host in _PUBLIC_HOSTS or host.endswith(".registry.npmjs.org")
    if not is_public:
        return None

    norm_name = _normalize_for_eco(ecosystem, name)
    for pat in private_patterns:
        norm_pat = _normalize_for_eco(ecosystem, pat)
        if fnmatch.fnmatch(norm_name, norm_pat) or fnmatch.fnmatch(name.lower(), pat.lower()):
            return pat
    return None


def analyze_reputation(pkg: dict[str, Any], private_patterns: list[str], next_finding_id) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    meta = pkg.get("raw_meta") or {}
    eco = (pkg.get("ecosystem") or "npm").lower()
    name = pkg["name"]

    popular = POPULAR_BY_ECOSYSTEM.get(eco, set())
    norm = _normalize_for_eco(eco, name)
    pkg_meta: dict[str, Any] = {"popular_list_member": (norm in popular or name.lower() in popular)}

    # 1. Unicode Homoglyph / Confusable (REP-HOMOGLYPH)
    homo = detect_homoglyph(eco, name)
    if homo:
        skel, kind = homo
        pkg_meta["homoglyph_skeleton"] = skel
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "REP-HOMOGLYPH",
            "signal_key": "homoglyph_name",
            "stage": "reputation",
            "title": f'Unicode homoglyph/confusable characters resemble "{skel}"',
            "points": 35,
            "forces_score": None,
            "evidence": {
                "summary": f'Package name contains mixed-script confusable characters ({kind}) mapping to "{skel}".',
                "file": None,
                "line": None,
                "snippet": name,
            },
            "suggested_action": f'Verify every character in "{name}" — likely visual impersonation of "{skel}".',
        })

    # 2. Damerau-Levenshtein Typosquat (FR-8)
    sim = find_similar_popular(eco, name) if not homo else None
    if sim:
        target, dist = sim
        pkg_meta["similar_to"] = target
        pkg_meta["dl_distance"] = dist
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "REP-SIMILAR-NAME",
            "signal_key": "similar_name",
            "stage": "reputation",
            "title": f'Name closely resembles popular package "{target}"',
            "points": 25,
            "forces_score": None,
            "evidence": {
                "summary": f'Damerau-Levenshtein / namespace distance {dist} from popular package "{target}" (FR-8).',
                "file": "package.json" if eco == "npm" else None,
                "line": meta.get("line"),
                "snippet": f"{name}@{pkg['version']}",
            },
            "suggested_action": f'Confirm the dependency name is intentional; replace with "{target}" if misspelled.',
        })

    # 3. Combosquatting (only if not already flagged as typosquat/homoglyph)
    combo = find_combosquat(eco, name) if (not homo and not sim) else None
    if combo:
        pkg_meta["combosquat_of"] = combo
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "REP-COMBOSQUAT",
            "signal_key": "combosquat_name",
            "stage": "reputation",
            "title": f'Possible combosquatting around popular package "{combo}"',
            "points": 18,
            "forces_score": None,
            "evidence": {
                "summary": f'Combines popular package name "{combo}" with a common wrapper/impersonation prefix or suffix.',
                "file": None,
                "line": None,
                "snippet": name,
            },
            "suggested_action": f'Verify this package is legitimately maintained and distinct from "{combo}".',
        })

    # 4. Dependency confusion (FR-12)
    matched_pat = check_dependency_confusion(eco, name, pkg.get("source", ""), private_patterns)
    if matched_pat:
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "REP-DEP-CONFUSION",
            "signal_key": "dependency_confusion",
            "stage": "reputation",
            "title": f'Private pattern "{matched_pat}" resolved from public registry',
            "points": 45,
            "forces_score": None,
            "evidence": {
                "summary": f'Matches private_name_patterns "{matched_pat}" but resolved from {pkg.get("source")} (FR-12).',
                "file": None,
                "line": meta.get("line"),
                "snippet": f'"{name}": resolved from {pkg.get("source")}',
            },
            "suggested_action": "Pin this namespace to your private registry so public registries cannot satisfy it.",
        })

    # 5. Proxy / Git-tag divergence (Go proxy / Composer fork hijack)
    if meta.get("tag_divergence") is True:
        findings.append({
            "id": next_finding_id(),
            "package_id": pkg["id"],
            "rule_id": "REP-TAG-DIVERGENCE",
            "signal_key": "tag_divergence",
            "stage": "reputation",
            "title": "Cached registry artifact diverges from current Git tag",
            "points": 40,
            "forces_score": None,
            "evidence": {
                "summary": "Module checksum in registry cache/proxy does not match the upstream repository tag (possible tag-rewrite evasion).",
                "file": None,
                "line": None,
                "snippet": f"{name}@{pkg['version']}",
            },
            "suggested_action": "Audit the exact archive fetched from the registry proxy rather than trusting GitHub source view.",
        })

    # 6. New release (<72h, FR-9)
    age_h = meta.get("age_hours")
    if isinstance(age_h, (int, float)) and not isinstance(age_h, bool) and math.isfinite(age_h) and age_h >= 0:
        pkg_meta["age_hours"] = age_h
        if isinstance(meta.get("published_at"), str):
            pkg_meta["published_at"] = strip_control_chars(meta["published_at"], single_line=True)
        if age_h < 72:
            findings.append({
                "id": next_finding_id(),
                "package_id": pkg["id"],
                "rule_id": "REP-NEW-RELEASE",
                "signal_key": "new_release",
                "stage": "reputation",
                "title": f"Very recent release ({age_h:.1f} hours old)",
                "points": 10,
                "forces_score": None,
                "evidence": {
                    "summary": f"Published {age_h:.1f} hours before scan (<72h threshold, FR-9).",
                    "file": None,
                    "line": None,
                    "snippet": None,
                },
                "suggested_action": "Wait for community adoption or pin a previously vetted version.",
            })

    # 7. Publisher change (FR-10)
    pub = meta.get("publisher")
    prev_pubs = meta.get("previous_publishers")
    if isinstance(pub, str) and pub.strip():
        clean_pub = strip_control_chars(pub.strip(), single_line=True)
        pkg_meta["publisher"] = clean_pub
        if isinstance(prev_pubs, list) and all(isinstance(x, str) for x in prev_pubs):
            clean_prev = [strip_control_chars(x.strip(), single_line=True) for x in prev_pubs if x.strip()]
            pkg_meta["previous_publishers"] = clean_prev
            if clean_prev and clean_pub not in clean_prev:
                findings.append({
                    "id": next_finding_id(),
                    "package_id": pkg["id"],
                    "rule_id": "REP-PUBLISHER-CHANGE",
                    "signal_key": "publisher_change",
                    "stage": "reputation",
                    "title": "Published by a previously unseen account",
                    "points": 15,
                    "forces_score": None,
                    "evidence": {
                        "summary": f'Publisher "{clean_pub}" published none of the previous versions ({", ".join(clean_prev)}) (FR-10).',
                        "file": None,
                        "line": None,
                        "snippet": None,
                    },
                    "suggested_action": "Verify maintainer handoff on the upstream repository before approving.",
                })

    # 8. Repository mismatch (>1,000 stars, FR-11)
    stars = meta.get("repo_stars")
    repo = meta.get("repository")
    repo_manifest = meta.get("repo_manifest_name")
    if isinstance(repo, str) and repo.strip():
        pkg_meta["repository"] = strip_control_chars(repo.strip(), single_line=True)
    if isinstance(stars, int) and not isinstance(stars, bool) and stars >= 0:
        pkg_meta["repo_stars"] = stars
    if isinstance(repo_manifest, str) and repo_manifest.strip():
        clean_manifest = strip_control_chars(repo_manifest.strip(), single_line=True)
        pkg_meta["repo_manifest_name"] = clean_manifest
        same_name = (
            _normalize_for_eco(eco, clean_manifest) == norm
            if eco in ("pypi", "cargo", "rubygems")
            else clean_manifest.lower() == name.lower()
        )
        if isinstance(stars, int) and not isinstance(stars, bool) and stars > 1000 and not same_name:
            findings.append({
                "id": next_finding_id(),
                "package_id": pkg["id"],
                "rule_id": "REP-REPO-MISMATCH",
                "signal_key": "repo_mismatch",
                "stage": "reputation",
                "title": f'Linked repository manifest declares "{clean_manifest}"',
                "points": 15,
                "forces_score": None,
                "evidence": {
                    "summary": f'Links to {pkg_meta.get("repository", "repository")} ({stars:,} stars) whose manifest declares "{clean_manifest}", not "{name}" (FR-11).',
                    "file": None,
                    "line": None,
                    "snippet": f'"repository": "{pkg_meta.get("repository", "")}"',
                },
                "suggested_action": "Inspect source archive directly — repository metadata appears spoofed.",
            })

    pkg["metadata"] = pkg_meta
    return findings
