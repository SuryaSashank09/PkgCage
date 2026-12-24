"""Result and metadata disk cache (SRS DR-2, PERF-5, PERF-7, SAD Storage).

- Metadata cache expires after 24 hours (86,400 seconds).
- Result cache is keyed by (ecosystem, name, version, archive_hash, tool_version, rules_version).
- Never writes real secrets or tokens to disk (DR-4).
- Uses atomic temp-file writes to avoid partial/corrupt cache files.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from .config import RULES_VERSION, TOOL_VERSION

METADATA_TTL_SECONDS = 24 * 3600


def default_cache_dir() -> Path:
    env = os.environ.get("PKGCAGE_CACHE_DIR", "").strip()
    if env:
        return Path(env)
    return Path.home() / ".cache" / "pkgcage"


class DiskCache:
    """Thread/process-safe JSON file cache under ~/.cache/pkgcage/."""

    def __init__(self, root: Path | None = None, metadata_ttl_s: int = METADATA_TTL_SECONDS):
        self.root = root or default_cache_dir()
        self.metadata_ttl_s = metadata_ttl_s
        self.meta_dir = self.root / "meta"
        self.results_dir = self.root / "results"
        self.archives_dir = self.root / "archives"
        for d in (self.meta_dir, self.results_dir, self.archives_dir):
            d.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _key_hash(*parts: str) -> str:
        joined = "\x00".join(str(p) for p in parts)
        return hashlib.sha256(joined.encode("utf-8")).hexdigest()

    @staticmethod
    def _atomic_write_json(target: Path, data: Any) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".cache_tmp_", suffix=".json")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, target)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    @staticmethod
    def _read_json(target: Path) -> dict[str, Any] | None:
        if not target.is_file():
            return None
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError):
            return None

    def get_metadata(self, ecosystem: str, name: str, version: str) -> dict[str, Any] | None:
        key = self._key_hash("meta", ecosystem.lower(), name, version)
        path = self.meta_dir / f"{key}.json"
        data = self._read_json(path)
        if not data:
            return None
        fetched_at = data.get("fetched_at")
        if not isinstance(fetched_at, (int, float)):
            return None
        if (time.time() - float(fetched_at)) > self.metadata_ttl_s:
            return None
        meta = data.get("metadata")
        return meta if isinstance(meta, dict) else None

    def put_metadata(self, ecosystem: str, name: str, version: str, metadata: dict[str, Any]) -> None:
        key = self._key_hash("meta", ecosystem.lower(), name, version)
        path = self.meta_dir / f"{key}.json"
        self._atomic_write_json(
            path,
            {
                "ecosystem": ecosystem.lower(),
                "name": name,
                "version": version,
                "fetched_at": time.time(),
                "metadata": metadata,
            },
        )

    def result_key(self, ecosystem: str, name: str, version: str, archive_hash: str) -> str:
        return self._key_hash(
            "result",
            ecosystem.lower(),
            name,
            version,
            archive_hash,
            TOOL_VERSION,
            RULES_VERSION,
        )

    def get_result(self, ecosystem: str, name: str, version: str, archive_hash: str) -> dict[str, Any] | None:
        if not archive_hash:
            return None
        key = self.result_key(ecosystem, name, version, archive_hash)
        path = self.results_dir / f"{key}.json"
        return self._read_json(path)

    def put_result(self, ecosystem: str, name: str, version: str, archive_hash: str, result: dict[str, Any]) -> None:
        if not archive_hash:
            return
        key = self.result_key(ecosystem, name, version, archive_hash)
        path = self.results_dir / f"{key}.json"
        self._atomic_write_json(
            path,
            {
                "ecosystem": ecosystem.lower(),
                "name": name,
                "version": version,
                "archive_hash": archive_hash,
                "tool_version": TOOL_VERSION,
                "rules_version": RULES_VERSION,
                "cached_at": time.time(),
                **result,
            },
        )
