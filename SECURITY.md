# Security Policy

PkgCage treats every analyzed package, lockfile, metadata field, and HTTP request as hostile.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately with:
1. Affected file, endpoint, or analyzer rule.
2. Minimal inert reproduction steps (no destructive payloads or real secrets).
3. Potential impact (e.g., sandbox escape, XSS in `report.html`, auth bypass, parser DoS, false negative evasion).

## Security Controls Built In

- **No untrusted host execution (`SEC-1`, `EH-4`):** Uploaded lockfiles and snippets are parsed purely as data; untrusted `_pkgcage_fixture` metadata is ignored.
- **Cryptographic authentication:** Salted `PBKDF2-HMAC-SHA256` (`210,000` rounds, 16-byte random salt), constant-time verification (`hmac.compare_digest`), SHA-256-hashed 256-bit session tokens & `pkc_` API keys, and brute-force login lockout.
- **Browser & API hardening:** Strict CSP (`default-src 'none'` on exported offline `report.html`; `default-src 'self'` on frontend), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, JSON `Content-Type` CSRF guard, rate limiting (`120 req/min`), and strict path-traversal guards.
- **Sanitization & privacy (`SEC-8`, `SEC-9`, `DR-3`):** Full HTML escaping, `\u003c`-escaped JSON embedding, ANSI/control/bidi stripping, and zero telemetry.

## Known MVP Limitations (`EC-10`)

- Without a running Docker daemon, install-hook packages are marked `incomplete` rather than executed on the host; synthetic demo fixtures use clearly labeled inert simulations.
- A clean static or sandbox run does not prove safety against time-bombed, container-aware, or encrypted HTTPS payloads (HTTPS bodies are not decrypted in the MVP).
