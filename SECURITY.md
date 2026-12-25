# Security Policy

PkgCage treats every analyzed package archive, lockfile, registry metadata response, and HTTP request as hostile.


## Supported Versions

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

---

## Threat Model & Sandbox Boundaries

1. **No Untrusted Code Execution on Host (`SEC-1`, `EH-4`):**
   - Uploaded lockfiles, snippets, and source files inside packages are parsed strictly as data using Python `ast` and lexical inspection.
   - Untrusted `_pkgcage_fixture` payloads on uploads are ignored (`C1`).
   - When Docker or required sandbox images are missing/unusable (`probe_docker()`), queued packages are marked `INCOMPLETE` (exit `3`) rather than executed on the host.
2. **Restricted Container Isolation (`SEC-2`–`SEC-7`):**
   - Runs as non-root `10001:10001` with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--memory=512m`, `--cpus=1.0`, `--pids-limit=128`, `120s` timeout (`EH-5`), zero host bind mounts (`docker cp` only), and no Docker socket access.
   - Attached exclusively to an `--internal` (`gateway_mode_ipv4=isolated`) Docker network shared with the root-isolated Sink container (`pkgcage/sink:latest`), whose `/var/log/pkgcage/` event log cannot be read or tampered with by UID `10001`.
   - Containers and internal networks are destroyed in `finally` / `cleanup_orphan_containers()`.
3. **Supply-Chain Staging & Image Hygiene (`SEC-10`, `VR-7`, `VR-8`):**
   - Verified npm dependency archives are unpacked via `safe_extract_archive()` (rejecting `..` traversal, symlinks, hardlinks, FIFOs, devices, and zip bombs) into validated lockfile paths (`validate_npm_install_path`) without executing dependency install scripts (`--ignore-scripts` semantics).
   - Tampered/hash-mismatched archives (`INT-HASH-MISMATCH`) force score `100` (`BR-8`) and are never staged into sandboxes or allowlisted.
   - Docker base images in `images/*.Dockerfile` are pinned by multi-arch `@sha256:...` digests; external GitHub Actions in `.github/workflows/*.yml` and `action.yml` are pinned by 40-character commit SHAs.
4. **Canary, API, HTML & CI/CD Hardening:**
   - Ephemeral synthetic decoy tokens (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `PKGCAGE_API_TOKEN`) are generated with `secrets.choice` per run with zero `"canary"` / `"pkgcage"` / `AKIAIOSFODNN` markers (`SEC-F5`).
   - API mutations require Bearer authentication (`PBKDF2-HMAC-SHA256`, opaque hashed sessions, `pkc_` API keys), RBAC checks (`developer` vs `maintainer`/`security_reviewer`), `Origin` / `Sec-Fetch-Site` / JSON `Content-Type` CSRF checks, rate limiting (`120 req/min`), and audit logging (`AUTH.record_audit`).
   - Pull-request workflows use `pull_request` (`contents: read`) and resolve `pkgcage.yml` strictly from `origin/$GITHUB_BASE_REF` (`AUTH-6`).
   - Offline `report.html` enforces `default-src 'none'` CSP with `<`, `>`, `&`, `\u2028`, `\u2029` escaping (`SEC-8`, `AT-11`) and control/ANSI/bidi stripping (`SEC-9`).

---

## Known Limitations & What PkgCage Does NOT Guarantee (`EC-10`)

- **Clean Runs Do Not Prove Safety:** Malware may sleep past the `120s` sandbox timeout, detect container indicators, target triggers outside install/import, or exfiltrate over encrypted TLS (`443`), where the Sink records SNI/attempts without decrypting TLS payload bodies.
- **Container Kernel Sharing:** Docker containers share the host Linux kernel; run untrusted real-world malware on disposable CI runners rather than privileged production hosts.
- **Ecosystem Parity:** Only **npm** and **PyPI** support archive download, static source inspection, and Docker sandbox execution. Cargo, Go, Maven, RubyGems, and Composer perform lockfile/SBOM/reputation checks only.
- **JavaScript Static Scope:** Uses lexical parsing and pattern heuristics without a Node Babel AST dependency.
- **Synthetic Benchmark Disclaimer:** A 100% score on the 60-case benchmark does **not** prove detection performance against real-world novel malware.
- **Local Demo Credentials:** Seeded accounts (`maya@pkgcage.local`, `security@pkgcage.local`) are for localhost evaluation only; change or remove local auth files (`backend/data/`) before any shared deployment.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, share privately with maintainers:
1. Affected file, endpoint, or analyzer/sandbox mechanism.
2. Minimal inert reproduction steps (no destructive payloads or real credentials).
3. Impact description (e.g., sandbox escape, RBAC/CSRF bypass, XSS in `report.html`, traversal, or false-negative evasion).
