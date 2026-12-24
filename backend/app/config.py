"""PkgCage backend configuration and security constants.

All numeric limits and weights trace directly to the PkgCage SRS (v0.1, 22 Dec 2026).
"""

from pathlib import Path

TOOL_NAME = "pkgcage"
TOOL_VERSION = "0.3.0"
RULES_VERSION = "2026.12.22"
SCHEMA_VERSION = "1.0.0"

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
SCANS_DIR = DATA_DIR / "scans"
POLICY_FILE = DATA_DIR / "policy.json"

# Validation limits (SRS VR-1, VR-2, VR-7)
MAX_LOCKFILE_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_DEPENDENCIES = 1000
MAX_REQUEST_BYTES = 22 * 1024 * 1024
MAX_SNIPPET_CHARS = 200  # FR-16
MAX_DECODE_LAYERS = 3    # FR-14
MAX_ALLOWLIST_DAYS = 90  # BR-6
SANDBOX_TIMEOUT_S = 120  # EH-5
SANDBOX_CONCURRENCY = 2  # PERF-4

# Severity thresholds (BR-2, BR-4)
THRESHOLD_SCORES = {
    "critical": 80,
    "high": 60,
    "medium": 30,
}

# Business rules signal weights (SRS Business Rules table + multi-ecosystem PSIRT tuning)
SIGNAL_WEIGHTS = {
    "canary_leak": 100,             # Forces score 100, BR-8 blocks allowlist
    "hash_mismatch": 100,           # Forces score 100, BR-8 blocks allowlist
    "reverse_shell": 80,            # Critical standalone
    "download_and_exec": 75,        # curl|sh, wget|bash, powershell -enc
    "cred_read_and_outbound": 70,
    "destructive_impact": 65,       # rm -rf /, protestware wipes, CI-gated droppers
    "trojan_source_bidi": 60,       # Invisible Unicode bidi overrides in source
    "decoded_exec": 45,
    "archive_traversal": 65,
    "dependency_confusion": 45,     # Exempt from BR-3 cap
    "tag_divergence": 40,           # Go proxy / Git tag mismatch
    "homoglyph_name": 35,           # Cyrillic/Greek confusable lookalike characters
    "sensitive_target": 35,         # Wallets, Discord, SSH, kubeconfig, CI tokens
    "unexpected_shell_or_net": 30,
    "similar_name": 25,
    "combosquat_name": 18,          # <popular>-utils/-api/-auth/-sdk/-secure
    "publisher_change": 15,
    "repo_mismatch": 15,
    "install_script": 10,
    "new_release": 10,
}

FORCED_CRITICAL_SIGNALS = {"canary_leak", "hash_mismatch"}
BR3_EXEMPT_REPUTATION = {"dependency_confusion", "homoglyph_name", "tag_divergence"}

# Exit codes (FR-4)
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_BAD_INPUT = 2
EXIT_INCOMPLETE = 3

# Default base-branch configuration (AUTH-6, BR-4, BR-5)
DEFAULT_POLICY = {
    "threshold": "high",
    "private_name_patterns": ["@acme/*", "acme-internal-*"],
    "allow_incomplete": False,
    "source_branch": "main",
    "allowlist": [
        {
            "ecosystem": "npm",
            "name": "esbuild",
            "version": "0.24.0",
            "integrity": "sha512-SA/kTJf+MAoikemHGyW3x2E+rBs2CJIs0dyx6KV2u5z/ZUAGc0rBfJhAftl5RIuYcpENSJKWD4AYBSxRO7nsGA==",
            "reason": "Expected platform binary download helper verified against official release checksum",
            "approver": "@sec-team/maya-patel",
            "expiry": "2027-02-15",
        }
    ],
}

CLEAN_RUN_NOTICE = (
    "A clean sandbox run does not prove safety. Packages may delay execution past the 120s timeout, "
    "detect container environments, or exfiltrate over encrypted HTTPS (bodies are not decrypted in MVP)."
)

# Allowed CORS origins for separated frontend dev server
ALLOWED_ORIGINS = {
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
}

# Hardened API response headers
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}
