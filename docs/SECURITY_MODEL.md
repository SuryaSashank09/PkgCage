# Security Model & Threat Controls — PkgCage

## 1. Three Trust Zones

| Zone | Contents | Security Invariant |
| --- | --- | --- |
| **Zone 1: Host Process** | CLI, API server, parsers, fetcher, static analyzers, scorer, `GITHUB_TOKEN` | Reads package code strictly as data; **never executes** package code (`SEC-1`) |
| **Zone 2: Sandbox Container** | Single package under test + planted canary tokens | Non-root (`10001:10001`), `--cap-drop=ALL`, `no-new-privileges`, `512m` RAM, `1.0` CPU, `128` PIDs, no bind mounts (`SEC-3`), no Docker socket, destroyed after use (`SEC-6`), 120s timeout (`EH-5`) |
| **Zone 3: Sink Container** | Fake DNS (`53/udp`), HTTP (`80/tcp`), TLS probe (`443/tcp`) | Shares `--internal` network with sandbox; records all traffic and forwards nothing (`SEC-5`); logs inaccessible to sandbox user (`SEC-7`) |

## 2. Key Security Controls Implemented

- **Archive Traversal & Bomb Protection (`VR-7`, `VR-8`, `AT-10`):** Validates every tar/zip entry (`..`, absolute paths, drive letters, escaping symlinks/hardlinks, device/FIFO nodes) in memory before extraction, plus 100 MB packed / 500 MB unpacked / 10,000 file caps.
- **Credential & Token Isolation (`AUTH-3`, `AUTH-8`, `DR-4`):** `GITHUB_TOKEN` is stripped on non-`api.github.com` requests and never injected into sandbox containers. Real secrets are never written to reports, logs, or caches.
- **Pull-Request Governance (`AUTH-4`–`AUTH-6`, `AT-9`):** Uses `pull_request` (never `pull_request_target`) with `contents: read` and checks out `pkgcage.yml` from `origin/$GITHUB_BASE_REF` so PRs cannot allowlist their own malicious packages.
- **XSS, Log Injection & CSRF Defense (`SEC-8`, `SEC-9`, `EC-11`):** Escapes `<`, `>`, `&`, `\u2028`, `\u2029` in offline `report.html` (`default-src 'none'`), strips ANSI/control/bidi/`::` sequences from outputs/logs, enforces `Content-Type: application/json` + CORS allowlist + rate limiting on the REST API.
- **Fail-Closed Gate Semantics (`BR-5`, `BR-8`):** Incomplete scans exit `3` (never marked safe). Canary leaks and integrity hash mismatches force score `100` and cannot be allowlisted.

## 3. Known Limitations

- **Host Kernel Sharing:** Docker containers share the Linux host kernel; CI scans should run on disposable runners.
- **Encrypted HTTPS Payloads:** In the MVP, TLS traffic on port `443` is detected via secret read + connection attempt + SNI rather than TLS MITM decryption (`EC-10` notice in every report).
- **Delayed / Sandbox-Aware Payloads:** Packages that sleep past 120s or evade containers are flagged via static/reputation layers and the mandatory `EC-10` caveat.
- **Windows Dev Host:** Live Docker execution requires a Linux/Docker host; without Docker, queued packages safely report `incomplete` (exit `3`).
