# PkgCage — Verification & Test Summary

**Repository:** `PkgCage`  
**Verification Scope:** Local Windows host with Docker Desktop (`pkgcage/sink:latest`, `pkgcage/node-sandbox:latest`, `pkgcage/python-sandbox:latest`)

---

## 1. Automated Unit & Integration Test Suites

| Check | Command | Expected Scope | Notes |
| --- | --- | --- | --- |
| Python bytecode compile | `python -m compileall -q backend` | All Python modules under `backend/` | Verifies syntax across backend and CLI |
| Backend unit & integration tests | `python -m unittest discover -s backend/tests -v` | `backend/tests/` (`62` tests across core, security, SBOM, auth, parser, sandbox, and Docker tests) | Real Docker subtests run when Docker Engine + sandbox images are available |
| Frontend JavaScript syntax | `node --check frontend/server.js` & `frontend/js/*.js` | Web server + 15 client JS modules | Syntax check without running browser DOM tests |

---

## 2. Live Docker Readiness & End-to-End Sandbox Verification

| Check | Command | What It Verifies |
| --- | --- | --- |
| Sandbox image readiness probe | `probe_docker()` in `backend/app/sandbox_sim.py` | Verifies Docker daemon connectivity, local image presence (`pkgcage/sink:latest`, `pkgcage/node-sandbox:latest`, `pkgcage/python-sandbox:latest`), and restricted container startup |
| End-to-end Docker sandbox suite | `python scripts/sandbox_e2e.py` | Runs 4 synthetic fixtures inside isolated `--network=internal` Docker containers with `strace` + HTTP/DNS sink monitoring: `npm-malicious-postinstall`, `npm-benign`, `pypi-malicious-import`, `pypi-benign` |
| Multi-version npm sandbox isolation | Covered inside `backend/tests/` | Verifies nested `node_modules` staging, digest checks, `--ignore-scripts` dependency staging, and offline isolation |

---

## 3. CLI Sanity & Report / SBOM Schema Validation

- **Limited Mode CLI (`--no-sandbox --no-live-fetch`)**: Verified against `demo/benign/package-lock.json` and `demo/malicious/package-lock.json`; confirms `skipped_checks` / `INCOMPLETE` behavior when sandbox execution is disabled.
- **Schema & Sample Artifact Validation**:
  - `examples/reports/report.json` and `frontend/data/sample_report.json` validate against [report.schema.json](../report.schema.json) via `backend/app/schema_validator.py`.
  - `examples/reports/sbom.cdx.json` validates as CycloneDX 1.5 JSON via `validate_cyclonedx_sbom`.
  - [report.html](../report.html) remains at the repository root as the runtime HTML export template for `backend/app/html_exporter.py`.

---

## 4. Synthetic Accuracy Benchmark (`PERF-8`)

Run via:

```bash
python backend/cli.py benchmark
```

- Evaluates **60 synthetic package fixtures** (`30` malicious, `30` benign) against static/metadata/reputation heuristics and expected score thresholds.
- **Honest Interpretation:** High precision/recall on these `60` fixtures reflects regression stability on known synthetic test cases only; it does **not** constitute a statistical measure of detection accuracy against novel or real-world malware in the wild.

---

## 5. Checks Not Run on Remote Cloud Runners

- **GitHub Actions Workflows** (`.github/workflows/ci.yml`, `.github/workflows/pkgcage-pr.yml`, `.github/workflows/sandbox.yml`) and `action.yml` have had their YAML syntax, pinned `actions/*` commit SHAs, and base-branch policy-isolation unit logic verified locally. Full workflow execution on hosted GitHub Ubuntu runners has **not** run until changes are pushed to GitHub.

---

## 6. Known Limitations

- **Ecosystem Parity:** Deep lockfile/manifest parsing covers 7 ecosystems (`npm`, `PyPI`, `Cargo`, `Go`, `Maven`, `RubyGems`, `Composer`); live registry fetch/hash verification, AST static inspection, and Docker sandbox analysis are currently implemented for **npm** and **PyPI** only. See [FEATURE_MATRIX.md](reference/FEATURE_MATRIX.md).
- **Incomplete Offline Lockfiles:** Simplified lockfiles without full transitive tarball metadata (such as `demo/benign/package-lock.json` when transitive Express dependencies are not listed) intentionally trigger `INCOMPLETE` rather than fabricating a clean `PASS`.
- **Encrypted HTTPS Inspection:** The container TLS sink captures SNI hostnames without TLS interception (`MITM`) decryption.
- **Browser UI Tests:** Frontend modules are syntax-checked (`node --check`), without an automated headless browser E2E test suite.
