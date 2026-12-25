# PkgCage — Capabilities & Requirements Matrix (`docs/reference/FEATURE_MATRIX.md`)

## 1. Ecosystem Analysis Parity

Only **npm** and **PyPI** receive full archive download, integrity verification, source static inspection, and isolated Docker sandbox analysis. Five additional ecosystems receive lockfile parsing, CycloneDX 1.5 SBOM export, and name-based reputation checks only:

| Ecosystem | Lockfile Parsing & Graph | Live Package Fetching & Hash Check | Static Source Inspection | Dynamic Docker Sandbox |
| --- | --- | --- | --- | --- |
| **npm** (`package-lock.json` v2/v3) | Full (direct + transitive, cycles, nested `node_modules` paths) | Full (npm packument + tarball SRI/SHA verify + `VR-8` unpack) | Full (lexical JS rules + 3-layer base64/hex decoder) | Full (`pkgcage/node-sandbox:latest`, multi-version `staged_nm`, `strace`, Sink) |
| **PyPI** (`requirements.txt` pinned `==`) | Full (`--hash=`, markers, line continuations, PEP 503 dedup) | Full (PyPI JSON + wheel/tgz SHA256 verify + `VR-8` unpack) | Full (Python `ast` walker + 3-layer base64/hex decoder) | Full (`pkgcage/python-sandbox:latest`, offline `pip install`, `strace`, Sink) |
| **Cargo** (`Cargo.lock`) | Partial (TOML lockfile parsing + SBOM) | Not supported | Not supported | Not supported |
| **Go Modules** (`go.sum`) | Partial (`go.sum` parsing + SBOM) | Not supported | Not supported | Not supported |
| **Maven** (`pom.xml`) | Partial (XML dependencies + SBOM) | Not supported | Not supported | Not supported |
| **RubyGems** (`Gemfile.lock`) | Partial (`GEM` spec parsing + SBOM) | Not supported | Not supported | Not supported |
| **Composer** (`composer.lock`) | Partial (`packages` JSON parsing + SBOM) | Not supported | Not supported | Not supported |

*(Secondary ecosystems still support name-based typosquatting, homoglyphs, combosquatting, and dependency-confusion checks; their `frontend/` tables show `"Source not read"` / `"Name checked only"` / `"Not run"` rather than claiming clean verification.)*

---

## 2. Requirements Traceability

| Req ID | Capability | Implementation | Verification Status |
| --- | --- | --- | --- |
| `FR-1`, `FR-5` | Parse `package-lock.json` v2/v3 & pinned `requirements.txt` (+ 5 secondary lockfiles) | `backend/app/parsers.py`, `backend/app/validation.py` | Verified (`unittest`) |
| `FR-2`–`FR-4` | CLI options (`--config`, `--trusted-base-config`, `--fail-on`, `--output-dir`, `--no-sandbox`, `--offline`, `--no-live-fetch`, `--allow-incomplete`), exit codes `0`–`3` | `backend/app/cli.py`, `backend/app/config_loader.py` | Verified (`unittest` + CLI checks) |
| `FR-6` | CycloneDX 1.5 JSON SBOM with hex hashes, encoded `purl`s, safe missing-name skipping | `backend/app/sbom.py`, `backend/app/schema_validator.py` | Verified (`unittest`) |
| `FR-7` | Dependency paths from root + multi-version npm install path resolution | `backend/app/parsers.py`, `backend/app/pipeline.py` | Verified (`unittest` + Docker test) |
| `FR-8`–`FR-12` | DL typosquatting, homoglyphs, combosquats, release age, publisher change, starjacking, dep confusion | `backend/app/reputation.py`, `backend/app/fetcher.py` | Verified (`unittest`, mocked HTTP for registries) |
| `FR-13`–`FR-16` | Non-executing Python `ast` + lexical JS + 3-layer b64/hex decode, `<=200` char snippets | `backend/app/static_analyzer.py` | Verified (`unittest`; regex JS fallback without `@babel/parser`) |
| `FR-17`–`FR-21` | Docker readiness probe, multi-version npm staging, `strace` child-PID/ancestry analyzer, marker-free canaries, Sink recorder | `backend/app/sandbox_sim.py`, `backend/app/sink_server.py`, `images/*.Dockerfile` | Verified (`unittest`, mocked & live Docker `29.10.2` isolated container runs) |
| `FR-22`–`FR-24` | `report.html` (CSP), `report.json` (`report.schema.json`), `sbom.cdx.json`, SHA-pinned GitHub Action + base-branch policy isolation | `backend/app/html_exporter.py`, `action.yml`, `.github/workflows/pkgcage-pr.yml` | Verified locally (`unittest`, PyYAML); remote GitHub runner pending push |
| `BR-1`–`BR-8` | Single-count scoring, `BR-3` cap `59`, `BR-5` `INCOMPLETE` gate (`trace_degraded` unbypassable), `BR-6` `<=90d` allowlist, `BR-8` lock | `backend/app/scorer.py`, `backend/app/validation.py` | Verified (`unittest`) |
| `VR-1`–`VR-8` | Size/encoding limits, 1000-dep cap, `==` pin check, `VR-4` incomplete, `VR-6` strict YAML keys, `VR-7`/`VR-8` archive & `node_modules` path safety | `backend/app/validation.py`, `backend/app/fetcher.py` | Verified (`unittest`) |
| `SEC-1`–`SEC-10` | No host execution, hardened container flags, internal network, CSP/HTML escape, RBAC/CSRF/audit log, digest/SHA pinning | `backend/app/sandbox_sim.py`, `backend/app/auth.py`, `backend/server.py`, `images/*.Dockerfile`, `.github/workflows/*.yml` | Verified (`unittest`, `probe_docker()`, live Docker container tests) |
| `PERF-8` | `>=90%` detection, `<=5%` FPR on synthetic benchmark corpus | `backend/app/benchmark.py` | Verified (`100.0%` detection, `0.0%` FPR across 60 synthetic cases) |
