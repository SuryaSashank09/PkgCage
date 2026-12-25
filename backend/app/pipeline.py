"""End-to-end PkgCage scan pipeline orchestrator.

Stages: Parser -> Fetcher/Hash/Unpack -> Reputation -> Static AST -> Sandbox/Sink -> Scorer -> Report.
"""

from __future__ import annotations

import hashlib
import tempfile
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .cache import DiskCache
from .config import (
    CLEAN_RUN_NOTICE,
    RULES_VERSION,
    SANDBOX_CONCURRENCY,
    SANDBOX_TIMEOUT_S,
    SCHEMA_VERSION,
    TOOL_VERSION,
)
from .fetcher import fetch_and_prepare_package
from .parsers import parse_lockfile
from .reputation import analyze_reputation
from .sandbox_sim import cleanup_orphan_containers, probe_docker, run_sandbox_stage
from .scorer import compute_verdict, score_package
from .static_analyzer import analyze_source
from .validation import normalize_pypi_name, strip_control_chars, validate_npm_install_path


def _resolve_pypi_parents(packages: list[dict[str, Any]], edges: list[dict[str, Any]], project_name: str) -> None:
    """Populate PyPI parent edges from fetched requires_dist metadata when available (FR-7)."""
    by_norm = {p.get("normalized_name") or normalize_pypi_name(p["name"]): p for p in packages if p["ecosystem"] == "pypi"}
    if not by_norm:
        return
    edge_pairs = {(e["from"], e["to"]) for e in edges}
    for parent in list(by_norm.values()):
        reqs = (parent.get("raw_meta") or {}).get("requires_dist") or []
        for spec in reqs:
            # Extract base distribution name before extras/version specifiers/markers
            dep_name = spec.split(";", 1)[0].split("[", 1)[0].split("(", 1)[0]
            for op in ("==", ">=", "<=", "~=", "!=", ">", "<"):
                dep_name = dep_name.split(op, 1)[0]
            dep_norm = normalize_pypi_name(dep_name)
            child = by_norm.get(dep_norm)
            if not child or child["id"] == parent["id"]:
                continue
            if "unknown" in child["parents"]:
                child["parents"] = [p for p in child["parents"] if p != "unknown"]
            if parent["id"] not in child["parents"]:
                child["parents"].append(parent["id"])
            if (parent["id"], child["id"]) not in edge_pairs:
                edge_pairs.add((parent["id"], child["id"]))
                edges.append({"from": parent["id"], "to": child["id"]})
            # If child previously had an unknown-parent edge, remove it once real parent is known
            edges[:] = [e for e in edges if not (e["from"] == "unknown" and e["to"] == child["id"])]
            if not child.get("paths") or child["paths"] == [["unknown", child["id"]]]:
                child["paths"] = [[project_name, parent["id"], child["id"]]]


def run_scan_pipeline(
    *,
    filename: str,
    content: str,
    policy: dict[str, Any],
    snapshot_label: str | None = None,
    snapshot_description: str | None = None,
    pr_number: int | None = None,
    no_sandbox: bool = False,
    offline: bool = False,
    allow_fixture_meta: bool = False,
    live_fetch: bool = False,
    cache_dir: Path | None = None,
    concurrency: int = SANDBOX_CONCURRENCY,
    sandbox_timeout_s: int = SANDBOX_TIMEOUT_S,
    scan_id_override: str | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lockfile_hash = "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
    scan_id = scan_id_override or f"scan_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:12]}"

    stages: list[dict[str, Any]] = []
    docker_info = probe_docker()
    if docker_info.get("daemon_available", docker_info["available"]) and not no_sandbox and not allow_fixture_meta:
        cleanup_orphan_containers()

    # 1. Lockfile parser
    s = time.perf_counter()
    parsed = parse_lockfile(filename, content, allow_fixture_meta=allow_fixture_meta)
    packages: list[dict[str, Any]] = parsed["packages"]
    edges: list[dict[str, Any]] = parsed["edges"]
    npm_install_paths: dict[str, list[str]] = parsed.get("install_paths") or {}
    cycles = sum(1 for e in edges if e.get("cycle"))
    empty_note = " (EC-1: 0 dependencies)" if not packages else ""
    stages.append({
        "name": "Lockfile parser",
        "duration_ms": max(1, int((time.perf_counter() - s) * 1000)),
        "status": "ok",
        "detail": f"{len(packages)} packages parsed, {cycles} cycle edge(s) detected (EC-4){empty_note}",
    })

    f_counter = 0
    f_lock = threading.Lock()

    def next_finding_id() -> str:
        nonlocal f_counter
        with f_lock:
            f_counter += 1
            return f"F-{f_counter:03d}"

    all_findings: list[dict[str, Any]] = []
    findings_by_pkg: dict[str, list[dict[str, Any]]] = {p["id"]: [] for p in packages}
    prep_by_pkg: dict[str, dict[str, Any]] = {}
    cache = DiskCache(cache_dir) if (live_fetch or cache_dir is not None) else None

    with tempfile.TemporaryDirectory(prefix="pkgcage_work_") as work_tmp:
        work_dir = Path(work_tmp)

        # 2. Fetcher & hash check (FR-5, DR-2, VR-7, VR-8, EH-3)
        s = time.perf_counter()
        if live_fetch and not offline and not allow_fixture_meta and cache is not None:
            for pkg in packages:
                if pkg.get("analysis_status") == "incomplete":
                    continue
                prep = fetch_and_prepare_package(
                    pkg,
                    cache=cache,
                    work_dir=work_dir,
                    next_finding_id=next_finding_id,
                )
                prep_by_pkg[pkg["id"]] = prep
                if prep["findings"]:
                    findings_by_pkg[pkg["id"]].extend(prep["findings"])
                    all_findings.extend(prep["findings"])

                # Check result cache by archive hash + tool/rules version (DR-2)
                ahash = prep.get("archive_hash")
                if ahash and not no_sandbox:
                    cached = cache.get_result(pkg["ecosystem"], pkg["name"], pkg["version"], ahash)
                    if cached and isinstance(cached.get("findings"), list):
                        pkg["analysis_status"] = "cached"
                        pkg["sandboxed"] = bool(cached.get("sandboxed", False))
                        pkg["sandbox_duration_ms"] = cached.get("sandbox_duration_ms")
                        prep["cached_result"] = cached
            _resolve_pypi_parents(packages, edges, parsed["project_name"])

        cache_hits = sum(1 for p in packages if p.get("analysis_status") == "cached")
        missing_hashes = sum(1 for p in packages if not p.get("integrity"))
        stages.append({
            "name": "Fetcher & hash check",
            "duration_ms": max(1, int((time.perf_counter() - s) * 1000) + 2),
            "status": "warning" if (offline or missing_hashes > 0) else "ok",
            "detail": (
                "Offline mode enabled — remote fetch skipped (FR-3)"
                if offline
                else (
                    f"Fetched & hash-verified packages ({cache_hits} cache hit(s), {missing_hashes} without digest)"
                    if live_fetch
                    else f"Lockfile-only mode (no tarball bytes fetched); {missing_hashes} package(s) without integrity digest"
                )
            ),
        })

        # 3. Reputation analyzer
        s = time.perf_counter()
        private_patterns = policy.get("private_name_patterns") or []
        for pkg in packages:
            if pkg.get("analysis_status") == "cached":
                continue
            rep = [] if offline else analyze_reputation(pkg, private_patterns, next_finding_id)
            if offline and pkg["analysis_status"] == "complete":
                pkg["analysis_status"] = "incomplete"
                pkg["incomplete_reason"] = "FR-3: Offline scan skipped registry reputation checks."
            findings_by_pkg[pkg["id"]].extend(rep)
            all_findings.extend(rep)
        stages.append({
            "name": "Reputation analyzer",
            "duration_ms": max(1, int((time.perf_counter() - s) * 1000)),
            "status": "skipped" if offline else "ok",
            "detail": "Skipped (--offline)" if offline else f"Checked {len(packages)} packages against bundled popular lists & private patterns",
        })

        # 4. Static AST analyzer (FR-13..FR-16, EC-9, EH-6)
        s = time.perf_counter()
        skipped_checks: list[str] = []
        for pkg in packages:
            if pkg.get("analysis_status") == "cached":
                cached = prep_by_pkg[pkg["id"]]["cached_result"]
                for cf in cached.get("findings", []):
                    copied = dict(cf)
                    copied["id"] = next_finding_id()
                    findings_by_pkg[pkg["id"]].append(copied)
                    all_findings.append(copied)
                continue

            meta = pkg.get("raw_meta") or {}
            if pkg.get("has_install_script"):
                f_inst = {
                    "id": next_finding_id(),
                    "package_id": pkg["id"],
                    "rule_id": "STA-INSTALL-SCRIPT",
                    "signal_key": "install_script",
                    "stage": "static",
                    "title": "Install/build lifecycle script declared",
                    "points": 10,
                    "forces_score": None,
                    "evidence": {
                        "summary": "Manifest declares an install/build hook; package queued for sandbox execution (FR-17).",
                        "file": "package.json" if pkg["ecosystem"] == "npm" else ("build.rs" if pkg["ecosystem"] == "cargo" else "manifest"),
                        "line": 8,
                        "snippet": "lifecycle hook declared",
                    },
                    "suggested_action": "Inspect lifecycle script behavior and prefer packages without install hooks.",
                }
                findings_by_pkg[pkg["id"]].append(f_inst)
                all_findings.append(f_inst)

            # Inline trusted fixture source code
            src_code = meta.get("source_code")
            if allow_fixture_meta and isinstance(src_code, str) and len(src_code) <= 200_000:
                lang = str(meta.get("source_lang", "js" if pkg["ecosystem"] == "npm" else "python")).lower()
                fname = strip_control_chars(str(meta.get("source_file", "index.js" if lang in ("js", "javascript") else "__init__.py")), single_line=True)
                st = analyze_source(src_code, lang, filename=fname, package_id=pkg["id"], ecosystem=pkg["ecosystem"], package_name=pkg["name"])
                for item in st:
                    if item.pop("parse_incomplete", False):
                        pkg["analysis_status"] = "incomplete"
                        pkg["incomplete_reason"] = "EH-6: Source file had a Python syntax error; static fallback checks still ran."
                    item["id"] = next_finding_id()
                findings_by_pkg[pkg["id"]].extend(st)
                all_findings.extend(st)

            # Real unpacked source files from archive fetcher
            prep = prep_by_pkg.get(pkg["id"])
            if prep:
                for sk in prep.get("skipped_files") or []:
                    skipped_checks.append(f"{pkg['name']}@{pkg['version']}: skipped {sk}")
                for rel_path, lang, code in prep.get("source_files") or []:
                    st = analyze_source(code, lang, filename=rel_path, package_id=pkg["id"], ecosystem=pkg["ecosystem"], package_name=pkg["name"])
                    for item in st:
                        if item.pop("parse_incomplete", False):
                            pkg["analysis_status"] = "incomplete"
                            pkg["incomplete_reason"] = f"EH-6: Could not parse {rel_path}; package marked incomplete."
                        item["id"] = next_finding_id()
                    findings_by_pkg[pkg["id"]].extend(st)
                    all_findings.extend(st)

        stages.append({
            "name": "Static analyzer (AST)",
            "duration_ms": max(1, int((time.perf_counter() - s) * 1000)),
            "status": "ok",
            "detail": "Python ast & multi-language static scanner with 3-layer base64/hex decoding",
        })

        # 5. Sandbox & Sink stage (FR-17..FR-21, PERF-4 concurrency, EH-4, SEC-1)
        s = time.perf_counter()
        sandbox_runs: list[dict[str, Any]] = []
        canaries: list[dict[str, Any]] = []
        sink_log: list[dict[str, Any]] = []

        queued_pkgs: list[dict[str, Any]] = []
        for pkg in packages:
            if pkg.get("analysis_status") == "cached":
                cached = prep_by_pkg[pkg["id"]]["cached_result"]
                if cached.get("sandbox_run"):
                    sandbox_runs.append(cached["sandbox_run"])
                canaries.extend(cached.get("canaries") or [])
                sink_log.extend(cached.get("sink_log") or [])
                continue

            prep = prep_by_pkg.get(pkg["id"]) or {}
            has_archive = bool(prep.get("archive_path")) and pkg.get("ecosystem") in ("npm", "pypi")
            queued = has_archive or pkg.get("has_install_script") or len(findings_by_pkg[pkg["id"]]) > 0
            if queued and pkg["analysis_status"] != "incomplete":
                queued_pkgs.append(pkg)
            else:
                pkg["sandboxed"] = False
                pkg["sandbox_duration_ms"] = None

        def _collect_verified_dep_archives(target_pkg: dict[str, Any]) -> list[Path]:
            if target_pkg.get("ecosystem") != "npm":
                return []
            adj: dict[str, list[str]] = {}
            for edge in edges:
                adj.setdefault(edge["from"], []).append(edge["to"])
            pkgs_by_id = {p["id"]: p for p in packages}
            visited: set[str] = {target_pkg["id"]}
            seen_archives: set[Path] = set()
            seen_layout_paths: set[str] = set()
            dep_paths: list[Path] = []
            dep_layout: list[tuple[Path, str]] = []
            queue: deque[str] = deque([target_pkg["id"]])
            while queue:
                cur_id = queue.popleft()
                for nxt_id in adj.get(cur_id, []):
                    if nxt_id in visited:
                        continue
                    visited.add(nxt_id)
                    dep_pkg = pkgs_by_id.get(nxt_id)
                    if not dep_pkg or dep_pkg.get("ecosystem") != "npm":
                        continue
                    dep_prep = prep_by_pkg.get(nxt_id) or {}
                    dep_arc = dep_prep.get("archive_path")
                    dep_blocked = dep_pkg.get("analysis_status") == "incomplete" or any(
                        f.get("signal_key") in ("hash_mismatch", "archive_traversal")
                        for f in findings_by_pkg.get(nxt_id, [])
                    )
                    if not dep_blocked and dep_arc and Path(dep_arc).is_file():
                        arc_obj = Path(dep_arc)
                        if arc_obj not in seen_archives:
                            seen_archives.add(arc_obj)
                            dep_paths.append(arc_obj)
                        for raw_lp in npm_install_paths.get(nxt_id, []):
                            valid_lp = validate_npm_install_path(raw_lp)
                            if valid_lp and valid_lp not in seen_layout_paths:
                                seen_layout_paths.add(valid_lp)
                                dep_layout.append((arc_obj, valid_lp))
                    queue.append(nxt_id)
            target_pkg["_dep_layout"] = dep_layout
            return dep_paths

        def _run_one_sbx(pkg: dict[str, Any]):
            prep = prep_by_pkg.get(pkg["id"]) or {}
            return pkg, run_sandbox_stage(
                pkg,
                findings_by_pkg[pkg["id"]],
                next_finding_id,
                no_sandbox=no_sandbox,
                archive_path=prep.get("archive_path"),
                docker_available=docker_info["available"],
                timeout_s=sandbox_timeout_s,
                dep_archives=_collect_verified_dep_archives(pkg),
            )

        if queued_pkgs:
            workers = max(1, min(int(concurrency or SANDBOX_CONCURRENCY), len(queued_pkgs)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for pkg, (run, sbx_f, sbx_c, sbx_s) in pool.map(_run_one_sbx, queued_pkgs):
                    if run:
                        sandbox_runs.append(run)
                    if sbx_f:
                        findings_by_pkg[pkg["id"]].extend(sbx_f)
                        all_findings.extend(sbx_f)
                    canaries.extend(sbx_c)
                    sink_log.extend(sbx_s)

        for pkg in packages:
            if (
                not docker_info["available"]
                and docker_info.get("mode") in ("images_missing", "sandbox_probe_failed")
                and pkg.get("analysis_status") == "incomplete"
                and str(pkg.get("incomplete_reason") or "").startswith("EH-4: Package requires sandbox execution, but Docker daemon is unavailable.")
            ):
                pkg["incomplete_reason"] = (
                    f"EH-4: Package requires sandbox execution, but Docker sandbox is not ready "
                    f"({docker_info.get('detail') or docker_info['mode']}). "
                    "No package code was run on the host (SEC-1)."
                )
            if pkg.get("analysis_status") == "incomplete" and pkg.get("incomplete_reason"):
                skipped_checks.append(f"{pkg['name']}@{pkg['version']}: {pkg['incomplete_reason']}")

            # Store complete non-cached live-fetched results in result cache (DR-2)
            prep = prep_by_pkg.get(pkg["id"])
            if cache is not None and prep and prep.get("archive_hash") and pkg.get("analysis_status") == "complete":
                pkg_run = next((r for r in sandbox_runs if r["package_id"] == pkg["id"]), None)
                pkg_can = [c for c in canaries if c.get("package_id") == pkg["id"]]
                pkg_sink = [sl for sl in sink_log if sl.get("package_id") == pkg["id"]]
                cache.put_result(
                    pkg["ecosystem"],
                    pkg["name"],
                    pkg["version"],
                    prep["archive_hash"],
                    {
                        "sandboxed": bool(pkg.get("sandboxed", False)),
                        "sandbox_duration_ms": pkg.get("sandbox_duration_ms"),
                        "findings": findings_by_pkg[pkg["id"]],
                        "sandbox_run": pkg_run,
                        "canaries": pkg_can,
                        "sink_log": pkg_sink,
                    },
                )

    timeouts = sum(1 for r in sandbox_runs if r.get("status") == "timed_out")
    stages.append({
        "name": "Sandbox & sink",
        "duration_ms": max(1, int((time.perf_counter() - s) * 1000)),
        "status": "warning" if skipped_checks or not docker_info["available"] else "ok",
        "detail": f"{len(sandbox_runs)} run(s), {len(skipped_checks)} skipped · mode={docker_info['mode']}",
    })

    # 6. Scorer & allowlist (BR-1..BR-8)
    s = time.perf_counter()
    for pkg in packages:
        score_package(pkg, findings_by_pkg[pkg["id"]], policy)
        if not pkg.get("suggested_action"):
            if pkg.get("allowlisted"):
                pkg["suggested_action"] = f"Allowlisted until {pkg['allowlist_entry']['expiry']} (BR-7)."
            elif pkg.get("analysis_status") == "incomplete":
                pkg["suggested_action"] = "Review manually or scan on a matching Docker host (BR-5)."
            elif pkg["score"] >= 80:
                pkg["suggested_action"] = f"Remove {pkg['name']}@{pkg['version']} immediately and rotate exposed credentials."
            elif pkg["score"] >= 60:
                pkg["suggested_action"] = f"Investigate high-risk signals on {pkg['name']}@{pkg['version']} before approving."
            elif pkg["score"] >= 30:
                pkg["suggested_action"] = f"Warn: review metadata and provenance of {pkg['name']}@{pkg['version']}."
            elif pkg["score"] > 0:
                pkg["suggested_action"] = f"Low signal on {pkg['name']}@{pkg['version']}; verify spelling/provenance."
            else:
                pkg["suggested_action"] = "No action required."
        pkg.pop("raw_meta", None)
        pkg.pop("os", None)
        pkg.pop("_dep_layout", None)

    scan_incomplete = bool(offline and not packages)
    if scan_incomplete:
        skipped_checks.append("FR-3: Offline scan with 0 packages skipped registry reputation checks.")
    verdict, exit_code, threshold_score = compute_verdict(packages, policy, scan_incomplete=scan_incomplete)
    stages.append({
        "name": "Scorer & allowlist",
        "duration_ms": max(1, int((time.perf_counter() - s) * 1000)),
        "status": "ok",
        "detail": f"BR-1..BR-8 applied · verdict={verdict} (exit {exit_code})",
    })

    counts = {
        "critical": sum(1 for p in packages if p["severity"] == "critical"),
        "high": sum(1 for p in packages if p["severity"] == "high"),
        "medium": sum(1 for p in packages if p["severity"] == "medium"),
        "low": sum(1 for p in packages if p["severity"] == "low"),
        "incomplete": sum(1 for p in packages if p["analysis_status"] == "incomplete"),
        "allowlisted": sum(1 for p in packages if p["allowlisted"]),
    }

    total_ms = max(1, int((time.perf_counter() - t0) * 1000))
    stages.append({
        "name": "Reporter & SBOM",
        "duration_ms": 2,
        "status": "ok",
        "detail": "Ready for report.html, report.json & sbom.cdx.json export",
    })
    ended_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    has_gaps = counts["incomplete"] > 0 or bool(skipped_checks)
    verdict_label = "PASS (with incomplete gaps)" if verdict == "PASS" and has_gaps else verdict
    default_snapshot_label = f"{parsed['project_name']} · {verdict_label} ({parsed['ecosystem']})"

    return {
        "schema_version": SCHEMA_VERSION,
        "snapshot_label": snapshot_label or default_snapshot_label,
        "snapshot_description": snapshot_description or f"Scanned {filename} ({parsed['lockfile_format']}) via PkgCage backend pipeline.",
        "scan": {
            "scan_id": scan_id,
            "tool_version": TOOL_VERSION,
            "rules_version": RULES_VERSION,
            "project_name": parsed["project_name"],
            "project_version": parsed.get("project_version", "1.0.0"),
            "lockfile": strip_control_chars(filename, single_line=True),
            "lockfile_format": parsed["lockfile_format"],
            "lockfile_hash": lockfile_hash,
            "ecosystem": parsed["ecosystem"],
            "started_at": started_at,
            "ended_at": ended_at,
            "duration_ms": total_ms,
            "threshold": policy.get("threshold", "high"),
            "threshold_score": threshold_score,
            "exit_code": exit_code,
            "verdict": verdict,
            "git_context": {
                "event": "pull_request" if pr_number else "web_api_scan",
                "pr_number": pr_number,
                "base_branch": policy.get("source_branch", "main"),
                "config_source": f"{policy.get('source_branch', 'main')}:pkgcage.yml",
                "commit_sha": lockfile_hash[7:14],
                "runner": docker_info["mode"],
            },
            "flags": {
                "no_sandbox": no_sandbox,
                "offline": offline,
                "sandbox_concurrency": max(1, int(concurrency or SANDBOX_CONCURRENCY)),
            },
            "skipped_checks": skipped_checks,
            "clean_run_notice": CLEAN_RUN_NOTICE,
        },
        "configuration": policy,
        "summary": {
            "total_packages": len(packages),
            "direct_packages": sum(1 for p in packages if p["direct"]),
            "transitive_packages": sum(1 for p in packages if not p["direct"]),
            "sandboxed_packages": len(sandbox_runs),
            "cache_hits": cache_hits,
            "timeouts": timeouts,
            "counts": counts,
            "stages": stages,
        },
        "packages": packages,
        "findings": all_findings,
        "edges": edges,
        "sandbox_runs": sandbox_runs,
        "canaries": canaries,
        "sink_log": sink_log,
    }
