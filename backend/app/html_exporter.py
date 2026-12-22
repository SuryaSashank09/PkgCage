"""Single-file offline report.html exporter (SRS FR-22, SEC-8)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_TEMPLATE_PATH = Path(__file__).resolve().parent.parent.parent / "report.html"
# Flexible match independent of attribute ordering/whitespace
_DATA_SCRIPT_RE = re.compile(
    r'(<script\b[^>]*\bid=["\']pkgcage-data["\'][^>]*>)([\s\S]*?)(</script>)',
    re.IGNORECASE,
)


def _safe_json_for_script(obj: Any) -> str:
    """Escape '<', '>', '&', and JS line separators so untrusted strings cannot break out of <script> (SEC-8, AT-11)."""
    raw = json.dumps(obj, indent=2, ensure_ascii=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def export_offline_html(report: dict[str, Any]) -> str:
    if _TEMPLATE_PATH.is_file():
        template = _TEMPLATE_PATH.read_text(encoding="utf-8")
        safe_payload = _safe_json_for_script([report])
        updated, count = _DATA_SCRIPT_RE.subn(
            lambda m: f"{m.group(1)}\n{safe_payload}\n  {m.group(3)}",
            template,
            count=1,
        )
        if count == 1:
            return updated
    safe_payload = _safe_json_for_script(report)
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<title>PkgCage Report</title></head><body><pre>"
        + safe_payload
        + "</pre></body></html>"
    )
