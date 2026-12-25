"""PkgCage Command-Line Interface (SRS FR-1..FR-4, FR-22, FR-24, VR-1..VR-6, EH-1..EH-8, SEC-9).

Usage:
  pkgcage scan <lockfile> [--config pkgcage.yml] [--fail-on critical|high|medium]
                          [--output-dir pkgcage-report] [--no-sandbox] [--offline]
                          [--no-live-fetch] [--concurrency 2] [--verbose]
  pkgcage benchmark
  pkgcage cleanup
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from pathlib import Path
from typing import Any

from .benchmark import run_benchmark
from .config import (
    EXIT_BAD_INPUT,
    EXIT_FAIL,
    EXIT_INCOMPLETE,
    EXIT_PASS,
    MAX_LOCKFILE_BYTES,
    SANDBOX_CONCURRENCY,
    THRESHOLD_SCORES,
)
from .config_loader import load_config_file, resolve_base_branch_config
from .html_exporter import export_offline_html
from .pipeline import run_scan_pipeline
from .sandbox_sim import cleanup_orphan_containers
from .sbom import build_sbom
from .validation import ValidationError, strip_control_chars


def _safe_print(msg: str, *, stream=None) -> None:
    target = stream or sys.stdout
    print(strip_control_chars(msg), file=target)


def _display_verdict(report: dict[str, Any]) -> str:
    """Return a clear verdict label distinguishing clean PASS from policy-allowed incomplete PASS (SEC-F8)."""
    scan = report["scan"]
    verdict = strip_control_chars(str(scan["verdict"]), single_line=True)
    counts = (report.get("summary") or {}).get("counts") or {}
    has_gaps = int(counts.get("incomplete", 0) or 0) > 0 or bool(scan.get("skipped_checks"))
    if verdict == "PASS" and has_gaps:
        return "PASS (with incomplete gaps — allowed by policy)"
    return verdict


def _format_job_summary(report: dict[str, Any]) -> str:
    scan = report["scan"]
    sm = report["summary"]
    counts = sm["counts"]
    lines = [
        f"## PkgCage Scan Summary — `{_display_verdict(report)}`",
        "",
        f"- **Project:** `{strip_control_chars(scan['project_name'], single_line=True)}` (`{strip_control_chars(scan['lockfile'], single_line=True)}`)",
        f"- **Threshold:** `{scan['threshold']}` (exit `{scan['exit_code']}`) · **Duration:** `{scan['duration_ms']} ms`",
        f"- **Packages:** {sm['total_packages']} total ({sm['direct_packages']} direct, {sm['transitive_packages']} transitive, {sm['sandboxed_packages']} sandboxed)",
        f"- **Severity counts:** Critical={counts['critical']} | High={counts['high']} | Medium={counts['medium']} | Low={counts['low']} | Incomplete={counts['incomplete']} | Allowlisted={counts['allowlisted']}",
    ]
    failing = [
        p for p in report["packages"]
        if not p.get("allowlisted") and p.get("score", 0) >= scan.get("threshold_score", 60)
    ]
    if failing:
        lines.append("")
        lines.append("### Failing Packages")
        for p in failing[:15]:
            name = strip_control_chars(f"{p['name']}@{p['version']}", single_line=True)
            lines.append(f"- **{name}** — score `{p['score']}` ({p['severity']}) · {strip_control_chars(p.get('suggested_action', ''), single_line=True)}")
    if scan.get("skipped_checks"):
        lines.append("")
        lines.append("### Skipped / Incomplete Checks")
        for sk in scan["skipped_checks"][:15]:
            lines.append(f"- {strip_control_chars(sk, single_line=True)}")
    return "\n".join(lines) + "\n"


def _write_github_integrations(report: dict[str, Any], out_dir: Path) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as f:
                f.write(_format_job_summary(report))
        except OSError:
            pass
    output_path = os.environ.get("GITHUB_OUTPUT", "").strip()
    if output_path:
        try:
            verdict = strip_control_chars(report["scan"]["verdict"], single_line=True)
            rpath = strip_control_chars(str(out_dir.resolve()), single_line=True)
            with open(output_path, "a", encoding="utf-8") as f:
                f.write(f"verdict={verdict}\n")
                f.write(f"report-path={rpath}\n")
        except OSError:
            pass


def _cmd_scan(args: argparse.Namespace) -> int:
    def _on_sig(signum, frame):  # noqa: ARG001
        cleanup_orphan_containers()
        sys.exit(EXIT_INCOMPLETE)

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_sig)
            except (OSError, ValueError):
                pass

    lock_path = Path(args.lockfile)
    # VR-1: Exists, is a regular file, <= 20 MB, valid UTF-8
    if not lock_path.exists() or not lock_path.is_file():
        _safe_print(
            f"Error (VR-1): Lockfile {args.lockfile!r} does not exist or is not a regular file. Provide a valid lockfile path.",
            stream=sys.stderr,
        )
        return EXIT_BAD_INPUT
    try:
        size = lock_path.stat().st_size
    except OSError as exc:
        _safe_print(f"Error (VR-1): Cannot stat lockfile {args.lockfile!r}: {exc}", stream=sys.stderr)
        return EXIT_BAD_INPUT
    if size > MAX_LOCKFILE_BYTES:
        _safe_print(f"Error (VR-1): Lockfile {args.lockfile!r} exceeds 20 MB limit ({size} bytes).", stream=sys.stderr)
        return EXIT_BAD_INPUT
    try:
        content = lock_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        _safe_print(f"Error (VR-1): Lockfile {args.lockfile!r} is not readable UTF-8: {exc}", stream=sys.stderr)
        return EXIT_BAD_INPUT

    try:
        trusted_base_cfg = getattr(args, "trusted_base_config", None)
        no_local_cfg = bool(getattr(args, "no_local_config", False))
        base_ref_env = os.environ.get("GITHUB_BASE_REF", "").strip()
        is_pr_context = no_local_cfg or (args.pr_number is not None) or bool(base_ref_env)

        if trusted_base_cfg:
            base_ref = (args.base_branch or base_ref_env).strip()
            policy, _ = resolve_base_branch_config(trusted_base_cfg, base_ref)
        else:
            policy = load_config_file(args.config, allow_cwd_default=not is_pr_context)

        if args.fail_on:
            thr = args.fail_on.strip().lower()
            if thr not in THRESHOLD_SCORES:
                raise ValidationError(f"Invalid --fail-on value {args.fail_on!r}; choose critical, high, or medium.", field="fail-on")
            policy["threshold"] = thr
        if args.base_branch and not trusted_base_cfg:
            policy["source_branch"] = strip_control_chars(args.base_branch.strip(), single_line=True) or "main"
        if args.allow_incomplete:
            policy["allow_incomplete"] = True
        if args.concurrency < 1 or args.concurrency > 16:
            raise ValidationError("--concurrency must be between 1 and 16.", field="concurrency")

        report = run_scan_pipeline(
            filename=lock_path.name,
            content=content,
            policy=policy,
            pr_number=args.pr_number,
            no_sandbox=bool(args.no_sandbox),
            offline=bool(args.offline),
            live_fetch=not bool(args.no_live_fetch) and not bool(args.offline),
            concurrency=args.concurrency,
        )
    except ValidationError as exc:
        line_info = f" (line {exc.line})" if exc.line else ""
        field_info = f" [field: {exc.field}]" if exc.field else ""
        _safe_print(f"Validation error{line_info}{field_info}: {exc}", stream=sys.stderr)
        return EXIT_BAD_INPUT

    # Write report.json, sbom.cdx.json, report.html (FR-22, EH-8)
    out_dir = Path(args.output_dir)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        (out_dir / "sbom.cdx.json").write_text(json.dumps(build_sbom(report), indent=2, ensure_ascii=False), encoding="utf-8")
        (out_dir / "report.html").write_text(export_offline_html(report), encoding="utf-8")
    except OSError as exc:
        _safe_print(f"Error (EH-8): Failed to write reports to {out_dir}: {exc}", stream=sys.stderr)
        return EXIT_INCOMPLETE

    _write_github_integrations(report, out_dir)

    scan = report["scan"]
    counts = report["summary"]["counts"]
    _safe_print(
        f"PkgCage {_display_verdict(report)} (exit {scan['exit_code']}) | "
        f"packages={report['summary']['total_packages']} | "
        f"critical={counts['critical']} high={counts['high']} medium={counts['medium']} "
        f"low={counts['low']} incomplete={counts['incomplete']} allowlisted={counts['allowlisted']} | "
        f"reports={out_dir}"
    )

    if args.verbose:
        for p in report["packages"]:
            _safe_print(
                f"  - {p['ecosystem']}:{p['name']}@{p['version']} "
                f"score={p['score']} ({p['severity']}) status={p['analysis_status']}"
                + (" [allowlisted]" if p.get("allowlisted") else "")
            )
            for fid in p.get("finding_ids") or []:
                fnd = next((x for x in report["findings"] if x["id"] == fid), None)
                if fnd:
                    _safe_print(f"      [{fnd['rule_id']}] (+{fnd['points']}) {fnd['title']}")

    return int(scan["exit_code"])


def _cmd_benchmark() -> int:
    res = run_benchmark()
    _safe_print(json.dumps({"metrics": res["metrics"], "confusion_matrix": res["confusion_matrix"]}, indent=2))
    return EXIT_PASS if res["metrics"].get("meets_perf8") else EXIT_FAIL


def _cmd_cleanup() -> int:
    removed = cleanup_orphan_containers()
    _safe_print(f"Removed {removed['containers']} container(s) and {removed['networks']} network(s).")
    return EXIT_PASS


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pkgcage", description="Zero-CVE behavioral supply chain security scanner")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a lockfile (package-lock.json, requirements.txt, etc.)")
    scan_p.add_argument("lockfile", help="Path to lockfile")
    scan_p.add_argument("--config", default=None, help="Path to pkgcage.yml configuration file")
    scan_p.add_argument("--trusted-base-config", default=None, help="Relative config path resolved strictly from origin/<base-branch> (AUTH-6)")
    scan_p.add_argument("--no-local-config", action="store_true", help="Never implicitly read ./pkgcage.yml from CWD (AUTH-6 PR isolation)")
    scan_p.add_argument("--fail-on", choices=["critical", "high", "medium"], default=None, help="Severity threshold")
    scan_p.add_argument("--output-dir", default="pkgcage-report", help="Directory for report.html, report.json, sbom.cdx.json")
    scan_p.add_argument("--no-sandbox", action="store_true", help="Skip Docker sandbox execution (marks queued packages incomplete)")
    scan_p.add_argument("--offline", action="store_true", help="Disable live registry/GitHub lookups (marks affected packages incomplete)")
    scan_p.add_argument("--no-live-fetch", action="store_true", help="Analyze lockfile structure/reputation locally without downloading tarballs")
    scan_p.add_argument("--concurrency", type=int, default=SANDBOX_CONCURRENCY, help="Max concurrent sandbox containers")
    scan_p.add_argument("--verbose", action="store_true", help="Print per-package logs (secrets & control chars stripped)")
    scan_p.add_argument("--pr-number", type=int, default=None, help="Optional pull request number")
    scan_p.add_argument("--base-branch", default=None, help="Base branch name for config provenance")
    scan_p.add_argument("--allow-incomplete", action="store_true", help="Do not fail on incomplete packages")

    sub.add_parser("benchmark", help="Run the 60-case multi-ecosystem PERF-8 benchmark")
    sub.add_parser("cleanup", help="Clean up any leftover PkgCage Docker containers and networks")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_BAD_INPUT if exc.code != 0 else EXIT_PASS

    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "benchmark":
        return _cmd_benchmark()
    if args.command == "cleanup":
        return _cmd_cleanup()
    return EXIT_BAD_INPUT


if __name__ == "__main__":
    sys.exit(main())
