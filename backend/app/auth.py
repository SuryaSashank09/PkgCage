"""Real authentication, RBAC sessions, API keys, and audit log (Python stdlib only).

Security properties:
- Passwords hashed with PBKDF2-HMAC-SHA256 (210,000 iterations, unique 16-byte random salt).
- Constant-time comparisons via hmac.compare_digest.
- Opaque 256-bit cryptographically random session tokens (stored as SHA-256 hash only).
- API keys prefixed `pkc_` (stored as SHA-256 hash only; raw key shown once at creation).
- Role-based access control matching the PkgCage SRS role matrix:
    developer | maintainer | security_reviewer
- Account lockout / brute-force throttling on login attempts (per email+IP window).
- Append-only sanitized audit log (SEC-9 control-char stripping, no secrets logged per DR-4).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import DATA_DIR
from .validation import ValidationError, strip_control_chars

AUTH_FILE = DATA_DIR / "users.json"
SESSIONS_FILE = DATA_DIR / "sessions.json"
AUDIT_FILE = DATA_DIR / "audit.json"

PBKDF2_ITERATIONS = 210_000
SESSION_TTL_SECONDS = 7 * 24 * 3600  # 7 days
MAX_FAILED_LOGINS = 8
LOCKOUT_WINDOW_S = 300

VALID_ROLES = {"developer", "maintainer", "security_reviewer"}
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[A-Za-z]{2,24}\Z")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return digest.hex(), salt.hex()


def verify_password(password: str, expected_hash_hex: str, salt_hex: str) -> bool:
    actual_hex, _ = hash_password(password, salt_hex)
    return hmac.compare_digest(actual_hex, expected_hash_hex)


def validate_email(email: str) -> str:
    if not isinstance(email, str):
        raise ValidationError("Email must be a string.", field="email")
    cleaned = email.strip().lower()
    if len(cleaned) > 254 or not _EMAIL_RE.match(cleaned):
        raise ValidationError("Provide a valid email address.", field="email")
    return cleaned


def validate_password_strength(password: str) -> str:
    if not isinstance(password, str) or len(password) < 8:
        raise ValidationError("Password must be at least 8 characters long.", field="password")
    if len(password) > 128:
        raise ValidationError("Password must be 128 characters or fewer.", field="password")
    has_letter = any(c.isalpha() for c in password)
    has_digit_or_sym = any(not c.isalpha() for c in password)
    if not (has_letter and has_digit_or_sym):
        raise ValidationError("Password must include both letters and at least one number or symbol.", field="password")
    return password


class AuthStore:
    def __init__(self, auth_file: Path = AUTH_FILE, sessions_file: Path = SESSIONS_FILE, audit_file: Path = AUDIT_FILE):
        self.auth_file = auth_file
        self.sessions_file = sessions_file
        self.audit_file = audit_file
        self._lock = threading.Lock()
        self._failed_attempts: dict[str, list[float]] = {}
        for f in (self.auth_file, self.sessions_file, self.audit_file):
            f.parent.mkdir(parents=True, exist_ok=True)
        self._seed_demo_account_if_empty()

    def _atomic_write(self, target: Path, data: Any) -> None:
        payload = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".auth_tmp_", suffix=".json")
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

    def _read_json(self, target: Path, default: Any) -> Any:
        if not target.is_file():
            return default
        try:
            return json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return default

    def _seed_demo_account_if_empty(self) -> None:
        with self._lock:
            users = self._read_json(self.auth_file, [])
            if users:
                return
            pw_hash, salt = hash_password("PkgCage!2026")
            demo_user = {
                "id": "usr_demo_lead",
                "name": "Maya Patel",
                "email": "maya@pkgcage.local",
                "role": "maintainer",
                "org": "Acme Security",
                "password_hash": pw_hash,
                "salt": salt,
                "created_at": _now_iso(),
                "api_keys": [],
            }
            pw_hash2, salt2 = hash_password("Review!2026")
            rev_user = {
                "id": "usr_demo_sec",
                "name": "Arjun Mehta",
                "email": "security@pkgcage.local",
                "role": "security_reviewer",
                "org": "Acme Security",
                "password_hash": pw_hash2,
                "salt": salt2,
                "created_at": _now_iso(),
                "api_keys": [],
            }
            self._atomic_write(self.auth_file, [demo_user, rev_user])
            self._atomic_write(self.sessions_file, {})
            self._atomic_write(self.audit_file, [
                {"ts": _now_iso(), "actor": "system", "action": "workspace_initialized", "detail": "Seeded local demo workspace with zero external telemetry (DR-3)."}
            ])

    @staticmethod
    def public_user(u: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": u["id"],
            "name": u["name"],
            "email": u["email"],
            "role": u["role"],
            "org": u.get("org", "Personal Workspace"),
            "created_at": u["created_at"],
            "api_keys": [
                {"id": k["id"], "label": k["label"], "prefix": k["prefix"], "created_at": k["created_at"]}
                for k in (u.get("api_keys") or [])
            ],
        }

    def record_audit(self, actor: str, action: str, detail: str) -> None:
        with self._lock:
            logs = self._read_json(self.audit_file, [])
            logs.insert(0, {
                "ts": _now_iso(),
                "actor": strip_control_chars(actor, single_line=True)[:80],
                "action": strip_control_chars(action, single_line=True)[:60],
                "detail": strip_control_chars(detail, single_line=True)[:240],
            })
            # Keep last 250 entries
            self._atomic_write(self.audit_file, logs[:250])

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            logs = self._read_json(self.audit_file, [])
            return logs[: max(1, min(250, limit))]

    def list_team(self) -> list[dict[str, Any]]:
        with self._lock:
            users = self._read_json(self.auth_file, [])
            return [self.public_user(u) for u in users]

    def register(self, *, name: str, email: str, password: str, org: str = "", role: str = "developer") -> tuple[dict[str, Any], str]:
        clean_name = strip_control_chars((name or "").strip(), single_line=True)[:80]
        if not clean_name:
            raise ValidationError("Full name is required.", field="name")
        clean_email = validate_email(email)
        clean_pw = validate_password_strength(password)
        clean_org = strip_control_chars((org or "Personal Workspace").strip(), single_line=True)[:80] or "Personal Workspace"
        # Self-signup defaults to developer unless explicitly one of the allowed workspace roles
        clean_role = role if role in ("developer", "security_reviewer") else "developer"

        with self._lock:
            users = self._read_json(self.auth_file, [])
            if any(u["email"] == clean_email for u in users):
                raise ValidationError("An account with that email already exists.", field="email")
            pw_hash, salt = hash_password(clean_pw)
            user = {
                "id": f"usr_{secrets.token_hex(6)}",
                "name": clean_name,
                "email": clean_email,
                "role": clean_role,
                "org": clean_org,
                "password_hash": pw_hash,
                "salt": salt,
                "created_at": _now_iso(),
                "api_keys": [],
            }
            users.append(user)
            self._atomic_write(self.auth_file, users)
            raw_token = self._create_session_unlocked(user["id"])
        self.record_audit(clean_email, "user_registered", f"Created {clean_role} account in {clean_org}.")
        return self.public_user(user), raw_token

    def login(self, *, email: str, password: str, client_ip: str = "local") -> tuple[dict[str, Any], str]:
        clean_email = (email or "").strip().lower()
        key = f"{client_ip}:{clean_email}"
        now = time.monotonic()

        with self._lock:
            fails = [t for t in self._failed_attempts.get(key, []) if now - t < LOCKOUT_WINDOW_S]
            self._failed_attempts[key] = fails
            if len(fails) >= MAX_FAILED_LOGINS:
                raise ValidationError("Too many failed sign-in attempts. Wait 5 minutes before retrying.", field="email")

            users = self._read_json(self.auth_file, [])
            user = next((u for u in users if u["email"] == clean_email), None)
            if not user or not verify_password(str(password or ""), user["password_hash"], user["salt"]):
                fails.append(now)
                self._failed_attempts[key] = fails
                raise ValidationError("Invalid email or password.", field="password")

            self._failed_attempts.pop(key, None)
            raw_token = self._create_session_unlocked(user["id"])
        self.record_audit(clean_email, "user_signed_in", f"Authenticated session started ({user['role']}).")
        return self.public_user(user), raw_token

    def _create_session_unlocked(self, user_id: str) -> str:
        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(raw_token)
        sessions = self._read_json(self.sessions_file, {})
        now_s = time.time()
        # Prune expired sessions
        sessions = {k: v for k, v in sessions.items() if v.get("exp", 0) > now_s}
        sessions[token_hash] = {"user_id": user_id, "exp": now_s + SESSION_TTL_SECONDS, "created_at": _now_iso()}
        self._atomic_write(self.sessions_file, sessions)
        return raw_token

    def resolve_user(self, raw_token: str | None) -> dict[str, Any] | None:
        if not raw_token or len(raw_token) < 16:
            return None
        token_hash = _hash_token(raw_token.strip())
        now_s = time.time()
        with self._lock:
            # Support both session tokens and pkc_ API keys
            if raw_token.startswith("pkc_"):
                users = self._read_json(self.auth_file, [])
                for u in users:
                    for k in u.get("api_keys") or []:
                        if hmac.compare_digest(k["hash"], token_hash):
                            return self.public_user(u)
                return None

            sessions = self._read_json(self.sessions_file, {})
            sess = sessions.get(token_hash)
            if not sess or sess.get("exp", 0) <= now_s:
                return None
            users = self._read_json(self.auth_file, [])
            user = next((u for u in users if u["id"] == sess["user_id"]), None)
            return self.public_user(user) if user else None

    def logout(self, raw_token: str | None, actor: str = "unknown") -> None:
        if not raw_token:
            return
        token_hash = _hash_token(raw_token.strip())
        with self._lock:
            sessions = self._read_json(self.sessions_file, {})
            if token_hash in sessions:
                del sessions[token_hash]
                self._atomic_write(self.sessions_file, sessions)
        self.record_audit(actor, "user_signed_out", "Session token revoked.")

    def update_profile(self, user_id: str, *, name: str | None = None, org: str | None = None) -> dict[str, Any]:
        with self._lock:
            users = self._read_json(self.auth_file, [])
            user = next((u for u in users if u["id"] == user_id), None)
            if not user:
                raise ValidationError("User not found.")
            if name is not None:
                cleaned = strip_control_chars(name.strip(), single_line=True)[:80]
                if not cleaned:
                    raise ValidationError("Name cannot be empty.", field="name")
                user["name"] = cleaned
            if org is not None:
                user["org"] = strip_control_chars(org.strip(), single_line=True)[:80] or "Personal Workspace"
            self._atomic_write(self.auth_file, users)
            email = user["email"]
            pub = self.public_user(user)
        self.record_audit(email, "profile_updated", "Updated workspace profile metadata.")
        return pub

    def change_password(self, user_id: str, current_password: str, new_password: str) -> None:
        clean_new = validate_password_strength(new_password)
        with self._lock:
            users = self._read_json(self.auth_file, [])
            user = next((u for u in users if u["id"] == user_id), None)
            if not user:
                raise ValidationError("User not found.")
            if not verify_password(str(current_password or ""), user["password_hash"], user["salt"]):
                raise ValidationError("Current password is incorrect.", field="current_password")
            pw_hash, salt = hash_password(clean_new)
            user["password_hash"] = pw_hash
            user["salt"] = salt
            self._atomic_write(self.auth_file, users)
            email = user["email"]
        self.record_audit(email, "password_changed", "Account password updated with fresh PBKDF2 salt.")

    def create_api_key(self, user_id: str, label: str) -> tuple[dict[str, str], str]:
        clean_label = strip_control_chars((label or "CI Scanner Token").strip(), single_line=True)[:60] or "CI Scanner Token"
        raw_key = "pkc_" + secrets.token_urlsafe(28)
        key_hash = _hash_token(raw_key)
        meta = {
            "id": f"key_{secrets.token_hex(4)}",
            "label": clean_label,
            "prefix": raw_key[:12] + "…",
            "hash": key_hash,
            "created_at": _now_iso(),
        }
        with self._lock:
            users = self._read_json(self.auth_file, [])
            user = next((u for u in users if u["id"] == user_id), None)
            if not user:
                raise ValidationError("User not found.")
            keys = user.get("api_keys") or []
            if len(keys) >= 10:
                raise ValidationError("Maximum 10 API keys per user.")
            keys.append(meta)
            user["api_keys"] = keys
            self._atomic_write(self.auth_file, users)
            email = user["email"]
        self.record_audit(email, "api_key_created", f"Created API token '{clean_label}' ({meta['prefix']}).")
        return {k: v for k, v in meta.items() if k != "hash"}, raw_key

    def revoke_api_key(self, user_id: str, key_id: str) -> None:
        with self._lock:
            users = self._read_json(self.auth_file, [])
            user = next((u for u in users if u["id"] == user_id), None)
            if not user:
                raise ValidationError("User not found.")
            before = len(user.get("api_keys") or [])
            user["api_keys"] = [k for k in (user.get("api_keys") or []) if k["id"] != key_id]
            if len(user["api_keys"]) == before:
                raise ValidationError("API key not found.")
            self._atomic_write(self.auth_file, users)
            email = user["email"]
        self.record_audit(email, "api_key_revoked", f"Revoked API token {key_id}.")
