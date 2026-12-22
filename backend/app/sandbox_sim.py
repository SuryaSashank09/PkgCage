"""Docker availability probe & inert sandbox trace collector (SRS FR-17..FR-21, EH-4, SEC-1).

NEVER executes untrusted package code on the host process (SEC-1).
When Docker is absent in local/demo environments, real lockfile metadata and static AST
still run normally, while sandbox traces for inert fixtures are clearly labeled as
`inert_simulation` (and real unverified packages with install scripts are marked
incomplete per EH-4 / BR-5 unless `--no-sandbox` demo simulation is requested).
"""

from __future__ import annotations

import base64
import shutil
import subprocess
from typing import Any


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


def run_sandbox_stage(
    pkg: dict[str, Any],
    static_findings: list[dict[str, Any]],
    next_finding_id,
    *,
    no_sandbox: bool = False,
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
        "timeout_s": 120,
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

    # For real user-uploaded lockfiles without Docker, never execute package code on host (EH-4 / SEC-1).
    if pkg.get("has_install_script"):
        pkg["analysis_status"] = "incomplete"
        pkg["incomplete_reason"] = (
            "EH-4: Package declares an install script, but Docker daemon is unavailable for isolated execution. "
            "No package code was run on the host (SEC-1)."
        )
        pkg["sandboxed"] = False
        pkg["sandbox_duration_ms"] = None
        return None, [], [], []

    # Static-only queued package with no install script
    pkg["sandboxed"] = False
    pkg["sandbox_duration_ms"] = None
    return None, [], [], []


def encode_canary_variants(value: str) -> dict[str, str]:
    """Compute exact encodings searched by the Sink (FR-21)."""
    from urllib.parse import quote

    raw = value.encode("utf-8")
    return {
        "plain": value,
        "base64": base64.b64encode(raw).decode("ascii"),
        "hex": raw.hex(),
        "url_encoded": quote(value, safe=""),
    }
