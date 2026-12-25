# System Architecture Document — PkgCage

## 1. Architectural Overview

PkgCage separates **data-only host analysis** from **isolated container execution** and provides one unified scanning pipeline (`backend/app/pipeline.py`) shared by the CLI (`backend/cli.py`), GitHub Actions composite action (`action.yml`), and separated Web Platform (`backend/server.py` + `frontend/`).

```text
Lockfile ──► [1. Lockfile Parser] ──► Dependency Graph + CycloneDX 1.5 SBOM
                   │
                   ▼
             [2. Fetcher & Cache] ──► Digest Check + Safe Unpack (VR-7 / VR-8)
                   │
                   ▼
             [3. Reputation Analyzer] ──► DL Typosquat, Homoglyph, Dep Confusion
                   │
                   ▼
             [4. Static AST Analyzer] ──► Python ast + Lexical JS/Multi-lang + 3-Layer Decode
                   │
                   ▼ (queued: install hook, archive present, or prior findings)
             [5. Docker Sandbox + Sink] ──► Non-root strace + Multi-version staged_nm + Canary Sink
                   │
                   ▼
             [6. Deterministic Scorer] ──► BR-1..BR-8 Verdict (exit 0 / 1 / 2 / 3)
                   │
                   ▼
             [7. Reporter & Gate] ──► report.json + report.html (CSP) + sbom.cdx.json
```

---

## 2. Core Backend Modules

- **Parsers & Validation (`backend/app/parsers.py`, `backend/app/validation.py`):**
  - Parses `package-lock.json` v2/v3, strictly pinned `requirements.txt`, and 5 secondary lockfiles (`Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`, `pom.xml`) with iterative DFS cycle detection (`EC-4`).
  - Records validated nested `node_modules` installation paths (`validate_npm_install_path`) while rejecting path-traversal keys.
- **Registry Fetcher & Cache (`backend/app/fetcher.py`, `backend/app/cache.py`):**
  - Fetches npm/PyPI metadata and tarballs/wheels, verifies SRI/SHA digests (`INT-HASH-MISMATCH` forces score `100`), safely unpacks archives in memory before writing (`VR-7`/`VR-8`), strips `GITHUB_TOKEN` on non-GitHub hosts (`AUTH-3`), and caches metadata/results under `~/.cache/pkgcage/`.
- **Reputation & Static Analyzers (`backend/app/reputation.py`, `backend/app/static_analyzer.py`):**
  - Computes Damerau-Levenshtein distances, homoglyph skeletons, combosquats, URL-parsed dependency confusion, age/publisher signals, and GitHub repo checks.
  - Inspects Python files via built-in `ast`, JavaScript/Rust/Go/Java/Ruby/PHP lexically without executing code, and recursively decodes up to 3 layers of base64/hex literals.
- **Docker Readiness, Sandbox Runner & Canary Sink (`backend/app/sandbox_sim.py`, `backend/app/sink_server.py`):**
  - **`probe_docker()`:** Checks CLI availability, Docker daemon connectivity, local existence of all 3 digest-pinned images (`pkgcage/sink:latest`, `pkgcage/node-sandbox:latest`, `pkgcage/python-sandbox:latest`) without auto-pulling, and restricted container `strace` startup.
  - **Multi-Version npm Dependency Staging (`_stage_npm_node_modules_layout`):** Unpacks verified dependency archives (`VR-7`/`VR-8`) into their exact lockfile `node_modules` structure under `/work/staged_nm` without executing dependency install scripts (`--ignore-scripts` semantics); copies staged dependencies to `/work/node_modules` as UID `10001` before running only the target package. Keeps `/work/deps/*.tgz` fallback for single-version direct calls and marks genuinely missing dependencies (`ENOTCACHED`) as `INCOMPLETE`.
  - **Trace & Canary Monitoring:** Streams `strace -f -tt` into `StraceAnalyzer` (reconciling `[pid N]` / bare PIDs, `clone`/`fork`/`vfork` ancestry, `unfinished`/`resumed` stitching, interrupted syscalls, bounded retention buckets, and exact canonical wrapper matching). Generates random marker-free decoy canaries (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `PKGCAGE_API_TOKEN`) monitored in `plain`, `base64`, `hex`, and `url_encoded` forms by `SinkRecorder` (`sink_server.py`).
- **Deterministic Scorer & Exporters (`backend/app/scorer.py`, `backend/app/sbom.py`, `backend/app/html_exporter.py`, `backend/app/schema_validator.py`):**
  - Applies `BR-1`..`BR-8`; enforces `trace_degraded` → `INCOMPLETE` (`exit 3`, unbypassable even under `allow_incomplete=True`), exports valid CycloneDX 1.5 SBOMs (`_purl` skips missing/malformed package names safely), and embeds CSP-hardened offline HTML using root [report.html](../report.html) validated against root [report.schema.json](../report.schema.json).

---

## 3. Authentication, Authorization & Persistence (`backend/server.py`, `backend/app/auth.py`, `backend/app/store.py`)

- **Authentication:** `AuthStore` hashes passwords with salted `PBKDF2-HMAC-SHA256` (`210,000` rounds) and issues opaque SHA-256-hashed 256-bit Bearer session tokens and `pkc_` API keys with brute-force lockout.
- **RBAC & CSRF:** All scan/policy/allowlist mutations (`POST /api/v1/scans`, `DELETE /api/v1/scans/<id>`, `PUT /api/v1/policy`, `POST /api/v1/policy/allowlist`, `DELETE /api/v1/policy/allowlist/<idx>`) require valid Bearer auth. Self-registration strictly assigns `developer` (can create scans); policy/allowlist updates and scan deletions require `maintainer` or `security_reviewer`. State-changing requests enforce `Content-Type: application/json` plus `Origin` and `Sec-Fetch-Site` checks.
- **Audit Log & Storage:** Policy edits, allowlist mutations, and scan deletions record structured entries in `AUTH.record_audit()`. Runtime users, sessions, policies, audit logs, and scan JSONs persist atomically under ignored `backend/data/`.

---

## 4. Technology Stack & CI/CD

- **Backend & CLI:** Python `3.11+` stdlib only (`backend/server.py` `:8000`, `backend/cli.py`).
- **Frontend:** Hardened Node.js `20+` static HTTP server (`frontend/server.js` `:5173`) serving zero-CDN ES modules (`frontend/js/*.js`) + sample landing preview (`frontend/data/sample_report.json`).
- **Containers & GitHub Actions:** Digest-pinned Debian Bookworm images (`images/*.Dockerfile`), SHA-pinned GitHub Actions in `.github/workflows/{ci,pkgcage-pr,sandbox}.yml` and `action.yml`, with strict `origin/$GITHUB_BASE_REF` policy isolation (`AUTH-6`).
