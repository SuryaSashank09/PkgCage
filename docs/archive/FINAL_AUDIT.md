# PkgCage — Repository Audit (`FINAL_AUDIT.md`)

> **Historical Archive Notice:** Written on **2026-12-23** before security hardening (`SEC-F1`–`SEC-F9`), SBOM hardening, Docker image pinning, and multi-version npm staging. Kept in `docs/archive/` for reference; see [../FINAL_TEST_RESULTS.md](../FINAL_TEST_RESULTS.md) and [../ARCHITECTURE.md](../ARCHITECTURE.md) for current state.

**Date:** 2026-12-23  
**Repository:** `PkgCage` (`v0.3.0`)

---

## 1. Implemented Features (Verified in Code)

### Core Detection & Scoring Pipeline
- **Lockfile Parsing (`backend/app/parsers.py`)**:
  - `package-lock.json` v2 and v3 (`npm`), strictly pinned `requirements.txt` (`pypi` with `--hash=`, comments, markers, line continuations, PEP 503 deduplication `EC-6`), plus `Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`, and `pom.xml`.
  - Records name, version, ecosystem, source, integrity hash, direct/transitive status, parents, shortest paths (`FR-7`), iterative DFS cycle detection (`EC-4`), and marks unsupported local/VCS/missing-source entries `incomplete` (`VR-4`).
- **SBOM & Reports (`backend/app/sbom.py`, `backend/app/html_exporter.py`, `report.schema.json`)**:
  - CycloneDX 1.5 JSON SBOM generator with lowercase hex digests, URL-encoded `purl` versions, duplicate-source disambiguation (`EC-3`), and deduplicated `dependsOn` edges.
  - Self-contained offline `report.html` exporter with strict CSP (`default-src 'none'`) and safe `<script id="pkgcage-data">` JSON escaping (`<`, `>`, `&`, `\u2028`, `\u2029` per `SEC-8` / `AT-11`).
- **Reputation Analysis (`backend/app/reputation.py`, `backend/app/popular_packages.py`)**:
  - True Damerau-Levenshtein typosquatting (`FR-8`), Unicode homoglyph/confusable detection (`REP-HOMOGLYPH`), combosquatting (`REP-COMBOSQUAT`), URL-parsed dependency confusion (`FR-12`), release age `<72h` (`FR-9`), publisher change (`FR-10`), GitHub repo star/manifest mismatch (`FR-11`), and proxy/Git-tag divergence (`REP-TAG-DIVERGENCE`).
- **Static Analyzer (`backend/app/static_analyzer.py`)**:
  - Python built-in `ast` analysis (resolves import aliases, `getattr(__builtins__, 'exec')`, `__import__('os').system`, `os.environ[...]`), JS static analysis (`eval`, `Function`, `vm.runIn*Context`, `child_process`, `Buffer.from(..., 'base64')`, `process.env`), and multi-language checks for Rust/Go/Java/Ruby/PHP.
  - Recursive 3-layer base64 and hex literal decoding (`FR-14`) with DoS bounds (`_MAX_DECODED_ITEMS = 40`, `_MAX_DECODED_BYTES = 128 KB`).
  - Cross-language rules for Trojan Source bidi overrides, `curl|sh`/`powershell -enc` droppers, reverse shells, destructive wipes, and credential/wallet targeting with official SDK dampening.
- **Deterministic Scorer (`backend/app/scorer.py`)**:
  - Implements `BR-1`..`BR-8`: single-count per `signal_key`, score cap 100, Critical (`80-100`), High (`60-79`), Medium (`30-59`), Low (`0-29`), `BR-3` reputation-only cap at `59`, `BR-5` incomplete gate (`exit 3` unless `allow_incomplete: true`), `BR-6` exact allowlist match with `<=90`-day expiry checked at scan time, `BR-7` visibility, and `BR-8` blocking allowlist on `canary_leak` / `hash_mismatch`.
- **Fetcher, Cache, Sink, Sandbox, CLI & GitHub Action (`cache.py`, `fetcher.py`, `sink_server.py`, `sandbox_sim.py`, `cli.py`, `config_loader.py`, `action.yml`, `images/*.Dockerfile`)**:
  - 24h metadata cache + hash/version-keyed result cache (`DR-2`).
  - Live npm/PyPI/GitHub fetcher with 15s timeout & 2 retries (`EH-3`), `GITHUB_TOKEN` host-isolation (`AUTH-3`), digest verification, and pre-extraction `VR-7`/`VR-8` archive safety checks (`AT-10`).
  - Standalone fake DNS + HTTP + TLS-probe Sink (`FR-21` plain/base64/hex/url-encoded canary matching), `strace` parser, orphan container cleanup (`EH-7`), and locked-down Docker runner (`SEC-2..SEC-7`).
  - CLI (`pkgcage scan|benchmark|cleanup`) and composite GitHub Action (`action.yml`) with base-branch config loading (`AUTH-6`).
- **Separated Web Platform (`backend/server.py`, `frontend/`)**:
  - REST API with PBKDF2-SHA256 auth, RBAC, `pkc_` API keys, rate limiting, CSRF content-type guard, and zero-CDN ES module frontend connecting to live backend endpoints.

---

## 2. Partially Implemented / Misaligned Features Found in Audit

1. **`report.schema.json` Drift vs. `pipeline.py` & Multi-Ecosystem Output (`Broken Schema Validation`)**:
   - `pipeline.py` outputs `scan.project_version` (line 277) and `reputation.py` emits `metadata.combosquat_of` / `metadata.homoglyph_skeleton` / `sink_log.canary_name`, while `report.schema.json` sets `"additionalProperties": false` without those properties.
   - `report.schema.json` restricts `ecosystem` to `["npm", "pypi"]` and `lockfile_format` to 3 strings, whereas `parsers.py` supports 7 ecosystems.
   - No automated schema validation check was running in `backend/tests/`.
2. **JavaScript AST Parsing (`@babel/parser` vs. Regex)**:
   - PRD/SRS/SAD specify Node.js `@babel/parser` for JS AST analysis, while `@babel/parser` is not installed in the zero-dependency repo (`node_modules/` absent).
   - `static_analyzer.py` uses regex patterns for JS; dynamic obfuscations like `window['ev' + 'al'](...)`, `const fn = eval; fn(...)`, or `http.request(...)` / `fetch(...)` without literal credential regex matches can be missed or mis-lined unless JS parsing handles them cleanly (and uses `@babel/parser` if installed, or Node/token AST fallback).
3. **Demo Suite Coverage (`Priority 3`)**:
   - `fixtures.py` `demo-pypi-import` only contains plain `requirements.txt` without an inert PyPI import-time leak (`AT-6`), so running that fixture in the UI shows `PASS` or `VR-4` rather than demonstrating `AT-6` import-time Python leak detection.
   - No standalone deterministic `demo/` lockfile/package showcase covering all 8 required scenarios (benign, typosquat, base64 payload, fake AWS credential read, HTTP canary exfil, DNS canary exfil, PyPI import-time leak, suspicious install script) runnable via CLI and UI.
4. **GitHub Actions Workflow Pinning & PR Scan Workflow (`Priority 6`)**:
   - `action.yml` and `.github/workflows/ci.yml` exist, but there is no dedicated pull-request security scan workflow demonstrating `pkgcage` gating PRs with minimal `contents: read` permissions.
5. **Frontend Live-Scan Visibility (`Priority 5`)**:
   - Frontend `views.js` Scanner Studio works against `/api/v1/scans`, but does not expose `live_fetch` option clearly or pre-check/display the deterministic demo scenarios cleanly, and `views.js` Policy allowlist dropdown only lists `npm` and `pypi`.

---

## 3. Broken Features Identified

- **JSON Schema validation failure on generated reports**: Because `report.schema.json` forbids `scan.project_version`, `metadata.combosquat_of`, `metadata.homoglyph_skeleton`, `canaries[].canary_name` / `sink_log[].canary_name`, and non-npm/pypi ecosystems (`additionalProperties: false`), `report.json` produced by `run_scan_pipeline()` fails strict validation against `report.schema.json`.
- **`demo-pypi-import` fixture mismatch**: Described as `"PyPI · Import Leak"` (`AT-6`), yet `requirements.txt` has no import-time leak trace/snippet attached in `fixtures.py` / `parsers.py`.

---

## 4. Missing Features

- **JSON Schema validator utility/test** verifying every generated `report.json` against `report.schema.json` (`DR-1`).
- **Deterministic 8-scenario synthetic demo suite (`demo/`)** + one-command runner for judges (`DEMO_GUIDE.md`).
- **Dedicated PR security gate workflow** (`.github/workflows/pkgcage-pr.yml`) invoking `./action.yml`.
- **Submission documentation pack**: `FINAL_TEST_RESULTS.md`, `DEMO_GUIDE.md`, `SETUP_GUIDE.md`, `FEATURE_MATRIX.md`, `docs/BRD.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY_MODEL.md`.

---

## 5. Security & Environment Concerns

- **Docker absent on current Windows host**: `docker` CLI is not installed on this development machine. Live container isolation (`--internal` network blocking host/cloud metadata `169.254.169.254`, `strace` streaming inside Linux container, 120s container kill, `AT-7`, `AT-12`, `AT-13`) **must** be verified on a real Linux Docker host and must **never** be claimed verified on Windows.
- **Unverified `report.schema.json` drift**: Must be fixed and enforced by automated tests.
- **JS static analyzer string-concatenation/alias evasion**: Must handle `window['ev' + 'al']` / `globalThis['eval']` / aliased `eval` / `http.request` cleanly without executing code (`SEC-1`).

---

## 6. Tests Required

1. Strict `report.schema.json` validation against real `run_scan_pipeline()` outputs (`NPM_FAIL_LOCKFILE`, `NPM_PASS_LOCKFILE`, `PYPI_SAMPLE_REQUIREMENTS`, and multi-ecosystem scans).
2. JS AST/evasion tests (string-concatenated `eval`, `Function(...)`, `Buffer.from` hex/base64, `child_process`, `process.env`, `fetch`/`http.request`).
3. All 8 deterministic synthetic demo scenarios (benign PASS + 7 malicious/behavioral scenarios FAIL with exact evidence and exit codes).
4. Live `backend/server.py` + `frontend/server.js` HTTP startup and end-to-end API/export checks (`report.json`, `report.html`, `sbom.cdx.json`).
5. CLI exit codes (`0`, `1`, `2`, `3`), `--config`, `--fail-on`, `--output-dir`, `--offline`, `--no-sandbox`, `--concurrency`, `--verbose`, `benchmark`, `cleanup`.
