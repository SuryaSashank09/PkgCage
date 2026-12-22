"""Thread-safe file-backed scan history & policy store (no database server).

Uses unique temp files + fsync + atomic replace, strict ID validation, and locked
read-modify-write methods for allowlist mutations (H9, M8).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any

from .config import DEFAULT_POLICY, POLICY_FILE, SCANS_DIR
from .validation import ValidationError, validate_allowlist_entry, validate_policy

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,80}\Z")


class FileStore:
    def __init__(self, scans_dir: Path = SCANS_DIR, policy_file: Path = POLICY_FILE):
        self.scans_dir = scans_dir
        self.policy_file = policy_file
        self._lock = threading.Lock()
        self.scans_dir.mkdir(parents=True, exist_ok=True)
        self.policy_file.parent.mkdir(parents=True, exist_ok=True)

    def _atomic_write(self, target: Path, data: Any) -> None:
        payload = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp_", suffix=".json")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, target)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def _scan_path(self, scan_id: str) -> Path:
        if not _SAFE_ID_RE.match(scan_id or ""):
            raise ValidationError(f"Invalid scan ID: {scan_id!r}.")
        return self.scans_dir / f"{scan_id}.json"

    def _read_policy_unlocked(self) -> dict[str, Any]:
        if not self.policy_file.is_file():
            self._atomic_write(self.policy_file, DEFAULT_POLICY)
            return json.loads(json.dumps(DEFAULT_POLICY))
        return json.loads(self.policy_file.read_text(encoding="utf-8"))

    def get_policy(self) -> dict[str, Any]:
        with self._lock:
            return self._read_policy_unlocked()

    def save_policy(self, raw_policy: dict[str, Any]) -> dict[str, Any]:
        validated = validate_policy(raw_policy)
        with self._lock:
            self._atomic_write(self.policy_file, validated)
        return validated

    def add_allowlist_entry(self, raw_entry: dict[str, Any]) -> dict[str, Any]:
        """Locked atomic allowlist addition (fixes H9 TOCTOU race and allows existing expired entries to coexist until removed)."""
        entry = validate_allowlist_entry(raw_entry, check_expiry=True)
        with self._lock:
            policy = self._read_policy_unlocked()
            al = policy.get("allowlist") or []
            al = [
                a for a in al
                if not (
                    a.get("ecosystem") == entry["ecosystem"]
                    and a.get("name") == entry["name"]
                    and a.get("version") == entry["version"]
                    and a.get("integrity") == entry["integrity"]
                )
            ]
            al.append(entry)
            policy["allowlist"] = al
            self._atomic_write(self.policy_file, policy)
            return policy

    def remove_allowlist_entry(self, idx: int) -> tuple[dict[str, str], dict[str, Any]]:
        """Locked atomic allowlist removal — works even if an entry has expired (C2)."""
        with self._lock:
            policy = self._read_policy_unlocked()
            al = policy.get("allowlist") or []
            if idx < 0 or idx >= len(al):
                raise IndexError("Allowlist entry index out of range.")
            removed = al.pop(idx)
            policy["allowlist"] = al
            self._atomic_write(self.policy_file, policy)
            return removed, policy

    def count_scans(self) -> int:
        with self._lock:
            return sum(1 for _ in self.scans_dir.glob("*.json"))

    def save_scan(self, report: dict[str, Any]) -> dict[str, Any]:
        scan_id = report["scan"]["scan_id"]
        path = self._scan_path(scan_id)
        with self._lock:
            self._atomic_write(path, report)
        return report

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        path = self._scan_path(scan_id)
        with self._lock:
            if not path.is_file():
                return None
            return json.loads(path.read_text(encoding="utf-8"))

    def delete_scan(self, scan_id: str) -> bool:
        path = self._scan_path(scan_id)
        with self._lock:
            if not path.is_file():
                return False
            path.unlink()
            return True

    def list_scans(self) -> list[dict[str, Any]]:
        with self._lock:
            items: list[dict[str, Any]] = []
            for p in self.scans_dir.glob("*.json"):
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    s = data["scan"]
                    sm = data["summary"]
                    items.append({
                        "scan_id": s["scan_id"],
                        "snapshot_label": data.get("snapshot_label") or f"{s['project_name']} ({s['lockfile']})",
                        "project_name": s["project_name"],
                        "lockfile": s["lockfile"],
                        "lockfile_format": s["lockfile_format"],
                        "ecosystem": s["ecosystem"],
                        "started_at": s["started_at"],
                        "ended_at": s["ended_at"],
                        "duration_ms": s["duration_ms"],
                        "verdict": s["verdict"],
                        "exit_code": s["exit_code"],
                        "threshold": s["threshold"],
                        "total_packages": sm["total_packages"],
                        "counts": sm["counts"],
                        "findings_count": len(data.get("findings") or []),
                        "sandboxed_packages": sm.get("sandboxed_packages", 0),
                    })
                except (OSError, KeyError, json.JSONDecodeError):
                    continue
            items.sort(key=lambda x: x["started_at"], reverse=True)
            return items

    def diff_scans(self, base_id: str, head_id: str) -> dict[str, Any]:
        """Compare two scans (PR delta workflow per SAD Scalability step 3)."""
        base = self.get_scan(base_id)
        head = self.get_scan(head_id)
        if not base or not head:
            raise ValidationError("Both base and head scan IDs must exist.")
        base_map = {p["id"]: p for p in base.get("packages") or []}
        head_map = {p["id"]: p for p in head.get("packages") or []}

        added = [
            {"id": pid, "name": p["name"], "version": p["version"], "score": p["score"], "severity": p["severity"], "analysis_status": p["analysis_status"]}
            for pid, p in head_map.items()
            if pid not in base_map
        ]
        removed = [
            {"id": pid, "name": p["name"], "version": p["version"], "score": p["score"], "severity": p["severity"], "analysis_status": p["analysis_status"]}
            for pid, p in base_map.items()
            if pid not in head_map
        ]
        changed = []
        for pid, hp in head_map.items():
            if pid in base_map:
                bp = base_map[pid]
                if bp["score"] != hp["score"] or bp["analysis_status"] != hp["analysis_status"] or bp["allowlisted"] != hp["allowlisted"]:
                    changed.append({
                        "id": pid,
                        "name": hp["name"],
                        "version": hp["version"],
                        "base_score": bp["score"],
                        "head_score": hp["score"],
                        "delta": hp["score"] - bp["score"],
                        "base_severity": bp["severity"],
                        "head_severity": hp["severity"],
                        "base_status": bp["analysis_status"],
                        "head_status": hp["analysis_status"],
                        "base_allowlisted": bp["allowlisted"],
                        "head_allowlisted": hp["allowlisted"],
                    })

        added.sort(key=lambda x: -x["score"])
        removed.sort(key=lambda x: -x["score"])
        changed.sort(key=lambda x: -abs(x["delta"]))
        return {
            "base": {"scan_id": base["scan"]["scan_id"], "verdict": base["scan"]["verdict"], "exit_code": base["scan"]["exit_code"], "total_packages": len(base_map)},
            "head": {"scan_id": head["scan"]["scan_id"], "verdict": head["scan"]["verdict"], "exit_code": head["scan"]["exit_code"], "total_packages": len(head_map)},
            "added": added,
            "removed": removed,
            "changed": changed,
        }
