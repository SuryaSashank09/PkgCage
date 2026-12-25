"""PkgCage Backend HTTP REST API Server (Python stdlib, zero external dependencies).

Endpoints:
  GET    /api/v1/health
  GET    /api/v1/ecosystems
  GET    /api/v1/benchmarks
  GET    /api/v1/fixtures
  POST   /api/v1/auth/register
  POST   /api/v1/auth/login
  POST   /api/v1/auth/logout
  GET    /api/v1/auth/me
  PUT    /api/v1/auth/profile
  POST   /api/v1/auth/password
  POST   /api/v1/auth/api-keys
  DELETE /api/v1/auth/api-keys/<key_id>
  GET    /api/v1/team
  GET    /api/v1/audit
  GET    /api/v1/scans
  POST   /api/v1/scans                    (body: {filename, content, fixture_id?, no_sandbox?, offline?})
  GET    /api/v1/scans/diff?base=ID&head=ID
  GET    /api/v1/scans/<id>
  DELETE /api/v1/scans/<id>
  GET    /api/v1/scans/<id>/export/<json|sbom|html>
  POST   /api/v1/analyze/snippet          (body: {language, filename, code})
  GET    /api/v1/analyze/typosquat?ecosystem=npm&name=lodah
  GET    /api/v1/policy
  PUT    /api/v1/policy
  POST   /api/v1/policy/allowlist
  DELETE /api/v1/policy/allowlist/<index>

Security controls:
- Strict CORS origin allowlist, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy.
- PBKDF2-HMAC-SHA256 passwords (210k rounds) & SHA-256-hashed session/API tokens.
- Per-IP sliding-window rate limit (120 req/min) & socket timeout (15s).
- Max request body enforcement (22 MB) & JSON Content-Type CSRF guard.
- Sanitized structured audit logging (strips control chars, never logs secrets per SEC-9 / DR-4).
- Zero telemetry (DR-3).
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

# Ensure backend package resolves when invoked from any cwd
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.auth import AuthStore
from app.benchmark import run_benchmark
from app.config import (
    ALLOWED_ORIGINS,
    EXIT_BAD_INPUT,
    MAX_REQUEST_BYTES,
    RULES_VERSION,
    SCHEMA_VERSION,
    SECURITY_HEADERS,
    TOOL_VERSION,
)
from app.fixtures import SNIPPET_SAMPLES, get_fixture_catalog
from app.html_exporter import export_offline_html
from app.pipeline import run_scan_pipeline
from app.popular_packages import ECOSYSTEM_META, POPULAR_BY_ECOSYSTEM
from app.reputation import damerau_levenshtein, find_similar_popular
from app.sandbox_sim import probe_docker
from app.sbom import build_sbom
from app.static_analyzer import analyze_source, decode_literals_recursive
from app.store import FileStore
from app.validation import (
    ValidationError,
    normalize_pypi_name,
    strip_control_chars,
)


class RateLimiter:
    def __init__(self, max_requests: int = 120, window_s: float = 60.0, max_ips: int = 2048):
        self.max_requests = max_requests
        self.window_s = window_s
        self.max_ips = max_ips
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._calls = 0

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            self._calls += 1
            # Periodically evict stale IP buckets to prevent unbounded memory growth (H9)
            if self._calls % 100 == 0 or len(self._hits) > self.max_ips:
                stale = [k for k, dq in self._hits.items() if not dq or (now - dq[-1] > self.window_s)]
                for k in stale:
                    del self._hits[k]
                if len(self._hits) > self.max_ips:
                    return False
            dq = self._hits[ip]
            while dq and now - dq[0] > self.window_s:
                dq.popleft()
            if len(dq) >= self.max_requests:
                return False
            dq.append(now)
            return True


STORE = FileStore()
AUTH = AuthStore()
LIMITER = RateLimiter()


def seed_demo_scans_if_empty(store: FileStore) -> None:
    """Populate initial inert Demo Plan scans once so the platform opens with rich real data."""
    if store.list_scans():
        return
    policy = store.get_policy()
    catalog = {f["id"]: f for f in get_fixture_catalog()}
    for fid, sid, pr_num in [
        ("demo-npm-fail", "scan_demo_pr42_fail", 42),
        ("demo-npm-pass", "scan_demo_pr42_pass", 42),
        ("demo-pypi-import", "scan_demo_pypi_req", None),
    ]:
        fx = catalog[fid]
        report = run_scan_pipeline(
            filename=fx["filename"],
            content=fx["content"],
            policy=policy,
            snapshot_label=fx["label"],
            snapshot_description=fx["description"],
            pr_number=pr_num,
            allow_fixture_meta=True,
            scan_id_override=sid,
        )
        store.save_scan(report)


def _log(level: str, event: str, **fields: Any) -> None:
    rec = {"level": level, "event": strip_control_chars(event), "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    for k, v in fields.items():
        rec[k] = strip_control_chars(str(v))
    print(json.dumps(rec), flush=True)


class PkgCageHandler(BaseHTTPRequestHandler):
    server_version = f"PkgCage/{TOOL_VERSION}"
    timeout = 15  # Mitigate slowloris stalled connections (H9)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # Use structured JSON audit logging instead

    def _apply_cors(self) -> None:
        origin = self.headers.get("Origin", "")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def _bearer_token(self) -> str | None:
        hdr = self.headers.get("Authorization") or ""
        if hdr.lower().startswith("bearer "):
            return hdr[7:].strip()
        return None

    def _current_user(self) -> dict[str, Any] | None:
        return AUTH.resolve_user(self._bearer_token())

    def _require_user(self) -> dict[str, Any] | None:
        u = self._current_user()
        if not u:
            self._send_error_json(401, "unauthorized", "Sign in required for this endpoint.")
            return None
        return u

    def _require_role(self, allowed_roles: tuple[str, ...] | set[str]) -> dict[str, Any] | None:
        u = self._require_user()
        if not u:
            return None
        if u.get("role") not in allowed_roles:
            self._send_error_json(403, "forbidden", "Insufficient permissions for this operation.")
            return None
        return u

    def _guard_csrf_origin(self) -> bool:
        """Reject cross-site browser mutations via Origin and Sec-Fetch-Site without breaking CLI/API clients."""
        origin = (self.headers.get("Origin") or "").strip()
        if origin and origin not in ALLOWED_ORIGINS:
            self._send_error_json(403, "forbidden", "Untrusted request Origin for state-changing operation.")
            return False
        sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch_site == "cross-site":
            self._send_error_json(403, "forbidden", "Cross-site state-changing requests are forbidden.")
            return False
        return True

    def _send_headers(self, status: int, content_type: str, length: int, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self._apply_cors()
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()

    def _send_json(self, status: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_headers(status, "application/json; charset=utf-8", len(body), extra_headers)
        self.wfile.write(body)

    def _send_error_json(self, status: int, code: str, message: str, **details: Any) -> None:
        payload: dict[str, Any] = {"error": code, "message": strip_control_chars(message)}
        if details:
            payload.update(details)
        self._send_json(status, payload)

    def _read_json_body(self) -> dict[str, Any]:
        # Require JSON Content-Type to prevent cross-origin simple-request CSRF (H1)
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            raise ValidationError("Content-Type header must be application/json.")
        if self.headers.get("Transfer-Encoding"):
            raise ValidationError("Transfer-Encoding is not supported; send a single Content-Length.")
        cl_values = self.headers.get_all("Content-Length") or []
        if len(cl_values) != 1 or not cl_values[0].isascii() or not cl_values[0].isdigit():
            raise ValidationError("Provide exactly one valid numeric Content-Length header.")
        length = int(cl_values[0])
        if length <= 0 or length > MAX_REQUEST_BYTES:
            raise ValidationError(f"Request body must be between 1 and {MAX_REQUEST_BYTES} bytes.")
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValidationError("Incomplete request body received.")
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(f"Malformed JSON request body: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValidationError("JSON request body must be an object.")
        return parsed

    def _guard_rate_limit(self) -> bool:
        ip = self.client_address[0] if self.client_address else "unknown"
        if not LIMITER.allow(ip):
            self._send_error_json(429, "rate_limited", "Too many requests; retry shortly.")
            return False
        return True

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_headers(204, "text/plain", 0)

    def do_GET(self) -> None:  # noqa: N802
        if not self._guard_rate_limit():
            return
        parsed = urlparse(self.path)
        path = unquote(parsed.path).rstrip("/")
        qs = parse_qs(parsed.query)

        try:
            if path == "/api/v1/health":
                self._send_json(200, {
                    "status": "ok",
                    "tool_version": TOOL_VERSION,
                    "rules_version": RULES_VERSION,
                    "schema_version": SCHEMA_VERSION,
                    "docker": probe_docker(),
                    "telemetry": False,
                    "stored_scans": STORE.count_scans(),
                    "ecosystems": len(ECOSYSTEM_META),
                })
                return

            if path == "/api/v1/ecosystems":
                self._send_json(200, {"ecosystems": ECOSYSTEM_META})
                return

            if path == "/api/v1/benchmarks":
                self._send_json(200, run_benchmark())
                return

            if path == "/api/v1/auth/me":
                u = self._require_user()
                if u:
                    self._send_json(200, {"user": u})
                return

            if path == "/api/v1/team":
                if not self._require_user():
                    return
                self._send_json(200, {"members": AUTH.list_team()})
                return

            if path == "/api/v1/audit":
                if not self._require_user():
                    return
                self._send_json(200, {"events": AUTH.list_audit()})
                return

            if path == "/api/v1/fixtures":
                self._send_json(200, {
                    "fixtures": get_fixture_catalog(),
                    "snippet_samples": SNIPPET_SAMPLES,
                })
                return

            if path == "/api/v1/scans":
                self._send_json(200, {"scans": STORE.list_scans()})
                return

            if path == "/api/v1/scans/diff":
                base_id = (qs.get("base") or [""])[0]
                head_id = (qs.get("head") or [""])[0]
                if not base_id or not head_id:
                    self._send_error_json(400, "bad_request", "Query parameters 'base' and 'head' are required.")
                    return
                self._send_json(200, STORE.diff_scans(base_id, head_id))
                return

            if path.startswith("/api/v1/scans/"):
                parts = path[len("/api/v1/scans/"):].split("/")
                scan_id = parts[0]
                report = STORE.get_scan(scan_id)
                if not report:
                    self._send_error_json(404, "not_found", f"Scan '{scan_id}' not found.")
                    return
                if len(parts) == 1:
                    self._send_json(200, report)
                    return
                if len(parts) == 3 and parts[1] == "export":
                    fmt = parts[2].lower()
                    if fmt == "json":
                        self._send_json(
                            200,
                            report,
                            {"Content-Disposition": f'attachment; filename="{scan_id}.report.json"'},
                        )
                        return
                    if fmt == "sbom":
                        self._send_json(
                            200,
                            build_sbom(report),
                            {"Content-Disposition": f'attachment; filename="{scan_id}.sbom.cdx.json"'},
                        )
                        return
                    if fmt == "html":
                        html_bytes = export_offline_html(report).encode("utf-8")
                        self._send_headers(
                            200,
                            "text/html; charset=utf-8",
                            len(html_bytes),
                            {
                                "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'",
                                "Content-Disposition": f'attachment; filename="{scan_id}.report.html"',
                            },
                        )
                        self.wfile.write(html_bytes)
                        return
                self._send_error_json(404, "not_found", "Unknown export format. Use json, sbom, or html.")
                return

            if path == "/api/v1/policy":
                self._send_json(200, STORE.get_policy())
                return

            if path == "/api/v1/analyze/typosquat":
                eco = ((qs.get("ecosystem") or ["npm"])[0]).lower()
                name = (qs.get("name") or [""])[0].strip()
                if eco not in POPULAR_BY_ECOSYSTEM or not name or len(name) > 256:
                    self._send_error_json(400, "bad_request", f"Provide ecosystem ({'|'.join(POPULAR_BY_ECOSYSTEM)}) and package name (<=256 chars).")
                    return
                popular = sorted(POPULAR_BY_ECOSYSTEM[eco])
                norm = normalize_pypi_name(name) if eco in ("pypi", "cargo", "rubygems") else name.lower()
                match = find_similar_popular(eco, name)
                ranked = sorted(
                    ({"package": p, "distance": damerau_levenshtein(norm, p)} for p in popular),
                    key=lambda x: (x["distance"], x["package"]),
                )[:5]
                self._send_json(200, {
                    "ecosystem": eco,
                    "input": name,
                    "normalized": norm,
                    "on_popular_list": norm in popular,
                    "flagged": match is not None,
                    "match": {"target": match[0], "distance": match[1], "points": 25} if match else None,
                    "nearest": ranked,
                })
                return

            self._send_error_json(404, "not_found", f"Endpoint not found: {path}")
        except ValidationError as exc:
            self._send_error_json(400, "validation_error", str(exc), exit_code=EXIT_BAD_INPUT, line=exc.line, field=exc.field)
        except Exception as exc:  # noqa: BLE001
            _log("error", "unhandled_get_error", path=path, detail=type(exc).__name__)
            self._send_error_json(500, "internal_error", "Unexpected server error while handling request.")

    def do_POST(self) -> None:  # noqa: N802
        if not self._guard_rate_limit():
            return
        if not self._guard_csrf_origin():
            return
        path = unquote(urlparse(self.path).path).rstrip("/")
        try:
            body = self._read_json_body()

            if path == "/api/v1/auth/register":
                user, token = AUTH.register(
                    name=str(body.get("name") or ""),
                    email=str(body.get("email") or ""),
                    password=str(body.get("password") or ""),
                    org=str(body.get("org") or ""),
                    role=str(body.get("role") or "developer"),
                )
                self._send_json(201, {"user": user, "token": token})
                return

            if path == "/api/v1/auth/login":
                ip = self.client_address[0] if self.client_address else "local"
                user, token = AUTH.login(
                    email=str(body.get("email") or ""),
                    password=str(body.get("password") or ""),
                    client_ip=ip,
                )
                self._send_json(200, {"user": user, "token": token})
                return

            if path == "/api/v1/auth/logout":
                u = self._current_user()
                AUTH.logout(self._bearer_token(), actor=u["email"] if u else "anonymous")
                self._send_json(200, {"ok": True})
                return

            if path == "/api/v1/auth/password":
                u = self._require_user()
                if not u:
                    return
                AUTH.change_password(u["id"], str(body.get("current_password") or ""), str(body.get("new_password") or ""))
                self._send_json(200, {"ok": True})
                return

            if path == "/api/v1/auth/api-keys":
                u = self._require_user()
                if not u:
                    return
                meta, raw_key = AUTH.create_api_key(u["id"], str(body.get("label") or "CI Scanner Token"))
                self._send_json(201, {"api_key": meta, "token": raw_key})
                return

            if path == "/api/v1/scans":
                u = self._require_user()
                if not u:
                    return
                fixture_id = body.get("fixture_id")
                label = None
                desc = None
                is_trusted_fixture = False
                if fixture_id:
                    fx_map = {f["id"]: f for f in get_fixture_catalog()}
                    fx = fx_map.get(str(fixture_id))
                    if not fx:
                        raise ValidationError(f"Unknown fixture_id: {fixture_id!r}.")
                    filename = fx["filename"]
                    content = fx["content"]
                    label = fx["label"]
                    desc = fx["description"]
                    is_trusted_fixture = True
                else:
                    filename = strip_control_chars(str(body.get("filename") or "package-lock.json").strip(), single_line=True)
                    content = body.get("content")
                    if not isinstance(content, str) or not content.strip():
                        raise ValidationError("Lockfile content must be a non-empty UTF-8 string.")
                    label = strip_control_chars(str(body.get("label") or "").strip(), single_line=True) or None

                no_sbx = body.get("no_sandbox", False)
                off_mode = body.get("offline", False)
                live_fetch = body.get("live_fetch", not is_trusted_fixture and not off_mode)
                if not isinstance(no_sbx, bool) or not isinstance(off_mode, bool) or not isinstance(live_fetch, bool):
                    raise ValidationError("Flags 'no_sandbox', 'offline', and 'live_fetch' must be booleans.")

                policy = STORE.get_policy()
                report = run_scan_pipeline(
                    filename=filename,
                    content=content,
                    policy=policy,
                    snapshot_label=label,
                    snapshot_description=desc,
                    no_sandbox=no_sbx,
                    offline=off_mode,
                    allow_fixture_meta=is_trusted_fixture,
                    live_fetch=live_fetch,
                )
                STORE.save_scan(report)
                AUTH.record_audit(u["email"], "scan_completed", f"{report['scan']['scan_id']} · {report['scan']['verdict']} (exit {report['scan']['exit_code']})")
                _log("info", "scan_completed", scan_id=report["scan"]["scan_id"], verdict=report["scan"]["verdict"], exit_code=report["scan"]["exit_code"], actor=u["email"])
                self._send_json(201, report)
                return

            if path == "/api/v1/analyze/snippet":
                raw_lang = str(body.get("language") or "python").strip().lower()
                allowed_langs = {
                    "python": "python", "py": "python", "python3": "python",
                    "javascript": "javascript", "js": "javascript", "node": "javascript", "typescript": "javascript", "ts": "javascript",
                    "rust": "rust", "cargo": "rust",
                    "go": "go", "golang": "go",
                    "java": "java", "maven": "java",
                    "ruby": "ruby", "rubygems": "ruby",
                    "php": "php", "composer": "php",
                }
                if raw_lang not in allowed_langs:
                    raise ValidationError(f"Unsupported language {raw_lang!r}; use python, javascript, rust, go, java, ruby, or php.")
                lang = allowed_langs[raw_lang]
                filename = strip_control_chars(str(body.get("filename") or f"module.{lang}"), single_line=True)
                code = body.get("code")
                if not isinstance(code, str) or not code.strip():
                    raise ValidationError("Provide non-empty source code to analyze.")
                if len(code) > 200_000:
                    raise ValidationError("Snippet exceeds 200 KB analyzer limit.")
                decoded = decode_literals_recursive(code)
                findings = analyze_source(code, lang, filename=filename, package_id="snippet", _decoded_layers=decoded)
                points = min(100, sum({f["signal_key"]: max(0, f["points"]) for f in findings}.values()))
                self._send_json(200, {
                    "language": lang,
                    "filename": filename,
                    "decoded_layers": decoded,
                    "findings": findings,
                    "estimated_score": points,
                    "note": "Analyzed statically without executing any code (FR-13, SEC-1).",
                })
                return

            if path == "/api/v1/policy/allowlist":
                u = self._require_role({"maintainer", "security_reviewer"})
                if not u:
                    return
                saved = STORE.add_allowlist_entry(body)
                AUTH.record_audit(u["email"], "allowlist_added", f"count={len(saved.get('allowlist') or [])}")
                _log("info", "allowlist_added", count=len(saved.get("allowlist") or []), actor=u["email"])
                self._send_json(201, saved)
                return

            self._send_error_json(404, "not_found", f"Endpoint not found: {path}")
        except ValidationError as exc:
            self._send_error_json(400, "validation_error", str(exc), exit_code=EXIT_BAD_INPUT, line=exc.line, field=exc.field)
        except Exception as exc:  # noqa: BLE001
            _log("error", "unhandled_post_error", path=path, detail=type(exc).__name__)
            self._send_error_json(500, "internal_error", "Unexpected server error while processing request.")

    def do_PUT(self) -> None:  # noqa: N802
        if not self._guard_rate_limit():
            return
        if not self._guard_csrf_origin():
            return
        path = unquote(urlparse(self.path).path).rstrip("/")
        try:
            body = self._read_json_body()
            if path == "/api/v1/auth/profile":
                u = self._require_user()
                if not u:
                    return
                updated = AUTH.update_profile(
                    u["id"],
                    name=body.get("name") if "name" in body else None,
                    org=body.get("org") if "org" in body else None,
                )
                self._send_json(200, {"user": updated})
                return

            if path == "/api/v1/policy":
                u = self._require_role({"maintainer", "security_reviewer"})
                if not u:
                    return
                saved = STORE.save_policy(body)
                AUTH.record_audit(u["email"], "policy_updated", f"threshold={saved['threshold']}, allow_incomplete={saved['allow_incomplete']}")
                _log("info", "policy_updated", threshold=saved["threshold"], allow_incomplete=saved["allow_incomplete"], actor=u["email"])
                self._send_json(200, saved)
                return
            self._send_error_json(404, "not_found", f"Endpoint not found: {path}")
        except ValidationError as exc:
            self._send_error_json(400, "validation_error", str(exc), exit_code=EXIT_BAD_INPUT, field=exc.field)
        except Exception as exc:  # noqa: BLE001
            _log("error", "unhandled_put_error", path=path, detail=type(exc).__name__)
            self._send_error_json(500, "internal_error", "Unexpected server error while updating resource.")

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._guard_rate_limit():
            return
        if not self._guard_csrf_origin():
            return
        path = unquote(urlparse(self.path).path).rstrip("/")
        try:
            if path.startswith("/api/v1/auth/api-keys/"):
                u = self._require_user()
                if not u:
                    return
                key_id = path[len("/api/v1/auth/api-keys/"):]
                AUTH.revoke_api_key(u["id"], key_id)
                self._send_json(200, {"revoked": key_id})
                return

            if path.startswith("/api/v1/scans/"):
                u = self._require_role({"maintainer", "security_reviewer"})
                if not u:
                    return
                scan_id = path[len("/api/v1/scans/"):]
                ok = STORE.delete_scan(scan_id)
                if not ok:
                    self._send_error_json(404, "not_found", f"Scan '{scan_id}' not found.")
                    return
                AUTH.record_audit(u["email"], "scan_deleted", f"Deleted scan {scan_id}")
                _log("info", "scan_deleted", scan_id=scan_id, actor=u["email"])
                self._send_json(200, {"deleted": scan_id})
                return

            if path.startswith("/api/v1/policy/allowlist/"):
                u = self._require_role({"maintainer", "security_reviewer"})
                if not u:
                    return
                idx_str = path[len("/api/v1/policy/allowlist/"):]
                try:
                    idx = int(idx_str)
                except ValueError as exc:
                    raise ValidationError("Allowlist index must be an integer.") from exc
                try:
                    removed, saved = STORE.remove_allowlist_entry(idx)
                except IndexError:
                    self._send_error_json(404, "not_found", "Allowlist entry index out of range.")
                    return
                AUTH.record_audit(u["email"], "allowlist_removed", f"{removed.get('ecosystem')}:{removed.get('name')}@{removed.get('version')}")
                _log("info", "allowlist_removed", name=f"{removed.get('ecosystem')}:{removed.get('name')}@{removed.get('version')}", actor=u["email"])
                self._send_json(200, saved)
                return

            self._send_error_json(404, "not_found", f"Endpoint not found: {path}")
        except ValidationError as exc:
            self._send_error_json(400, "validation_error", str(exc), exit_code=EXIT_BAD_INPUT)
        except Exception as exc:  # noqa: BLE001
            _log("error", "unhandled_delete_error", path=path, detail=type(exc).__name__)
            self._send_error_json(500, "internal_error", "Unexpected server error while deleting resource.")


def create_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    seed_demo_scans_if_empty(STORE)
    return ThreadingHTTPServer((host, port), PkgCageHandler)


def main() -> None:
    host = os.environ.get("PKGCAGE_HOST", "127.0.0.1")
    port = int(os.environ.get("PKGCAGE_PORT", "8000"))
    server = create_server(host, port)
    _log("info", "backend_started", host=host, port=port, version=TOOL_VERSION)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _log("info", "backend_stopping")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
