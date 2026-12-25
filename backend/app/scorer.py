"""Deterministic scorer and gate engine (SRS BR-1..BR-8, FR-4)."""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any

from .config import (
    BR3_EXEMPT_REPUTATION,
    EXIT_FAIL,
    EXIT_INCOMPLETE,
    EXIT_PASS,
    FORCED_CRITICAL_SIGNALS,
    MAX_ALLOWLIST_DAYS,
    THRESHOLD_SCORES,
)


def severity_for_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def _is_entry_active(entry: dict[str, str], today: date) -> bool:
    """Enforce BR-6 expiry window at scan/scoring time (C2)."""
    exp_str = entry.get("expiry", "")
    try:
        exp_date = datetime.strptime(exp_str, "%Y-%m-%d").date()
    except ValueError:
        return False
    delta = (exp_date - today).days
    return 0 <= delta <= MAX_ALLOWLIST_DAYS


def match_allowlist(pkg: dict[str, Any], allowlist: list[dict[str, str]], *, today: date | None = None) -> dict[str, str] | None:
    """BR-6: exact match on ecosystem, name, version, AND integrity hash, plus active expiry."""
    if not pkg.get("integrity"):
        return None
    ref_today = today or datetime.now(timezone.utc).date()
    for entry in allowlist:
        if not _is_entry_active(entry, ref_today):
            continue
        if (
            entry.get("ecosystem") == pkg["ecosystem"]
            and entry.get("name") == pkg["name"]
            and entry.get("version") == pkg["version"]
            and entry.get("integrity") == pkg["integrity"]
        ):
            return entry
    return None


def score_package(pkg: dict[str, Any], findings: list[dict[str, Any]], policy: dict[str, Any], *, today: date | None = None) -> None:
    """Apply BR-1..BR-8 in place with non-negative point clamping (C1, L1)."""
    seen_signals: dict[str, int] = {}
    forced_100 = False
    forced_reasons: list[str] = []

    for f in findings:
        key = f.get("signal_key") or f["rule_id"]
        if f.get("forces_score") == 100 or key in FORCED_CRITICAL_SIGNALS:
            forced_100 = True
            forced_reasons.append(f["rule_id"])
        pts = max(0, int(f.get("points", 0)))
        # BR-1: each matched signal counted once (keep highest weight if duplicates share signal_key)
        seen_signals[key] = max(seen_signals.get(key, 0), pts)

    raw_score = sum(seen_signals.values())
    score_rule_note = None
    allowlist_blocked = False
    allowlist_blocked_reason = None

    if forced_100:
        score = 100
        allowlist_blocked = True
        allowlist_blocked_reason = "BR-8: A canary leak or integrity hash mismatch cannot be allowlisted."
        score_rule_note = f"Forced to 100 (Critical) by {', '.join(forced_reasons)}. Cannot be allowlisted (BR-8)."
    else:
        non_zero = [f for f in findings if max(0, int(f.get("points", 0))) > 0]
        only_non_confusion_reputation = bool(non_zero) and all(
            f["stage"] == "reputation" and f.get("signal_key") not in BR3_EXEMPT_REPUTATION
            for f in non_zero
        )
        if only_non_confusion_reputation and raw_score > 59:
            score = 59
            score_rule_note = (
                f"BR-3 applied: only non-confusion reputation signals matched (raw {raw_score} capped at 59, Medium)."
            )
        else:
            score = max(0, min(100, raw_score))
            if any(f.get("signal_key") in BR3_EXEMPT_REPUTATION for f in non_zero):
                score_rule_note = "Dependency confusion is exempt from the BR-3 reputation-only cap of 59."

    severity = severity_for_score(score)
    allow_entry = None if allowlist_blocked else match_allowlist(pkg, policy.get("allowlist") or [], today=today)
    allowlisted = allow_entry is not None
    if allowlisted:
        score_rule_note = (
            f"Allowlisted in {policy.get('source_branch', 'main')}:pkgcage.yml — stays visible in report and excluded only from the CI gate (BR-7)."
        )

    pkg["score"] = score
    pkg["raw_score"] = raw_score
    pkg["severity"] = severity
    pkg["score_rule_note"] = score_rule_note
    pkg["allowlisted"] = allowlisted
    if allow_entry:
        pkg["allowlist_entry"] = allow_entry
    pkg["allowlist_blocked"] = allowlist_blocked
    pkg["allowlist_blocked_reason"] = allowlist_blocked_reason
    pkg["finding_ids"] = [f["id"] for f in findings]


def compute_verdict(packages: list[dict[str, Any]], policy: dict[str, Any], *, scan_incomplete: bool = False) -> tuple[str, int, int]:
    """Return (verdict, exit_code, threshold_score) per FR-4, BR-4, BR-5."""
    threshold = policy.get("threshold", "high")
    threshold_score = THRESHOLD_SCORES.get(threshold, 60)

    failing = [p for p in packages if not p.get("allowlisted") and p.get("score", 0) >= threshold_score]
    incomplete = scan_incomplete or any(p.get("analysis_status") == "incomplete" for p in packages)
    evidence_degraded = any(p.get("trace_degraded") for p in packages)

    if failing:
        return "FAIL", EXIT_FAIL, threshold_score
    if evidence_degraded:
        return "INCOMPLETE", EXIT_INCOMPLETE, threshold_score
    if incomplete and not policy.get("allow_incomplete", False):
        return "INCOMPLETE", EXIT_INCOMPLETE, threshold_score
    return "PASS", EXIT_PASS, threshold_score
