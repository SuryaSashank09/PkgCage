# PkgCage — Automated Open-Source Package Malware & Dependency Attack Detector

**AICUXORA 2027 · Problem Statement ID 4: Software Supply Chain Security**

**PkgCage** is a behavioral software supply chain security scanner that detects malicious open-source dependencies—typosquats, dependency confusion, compromised maintainer releases, obfuscated droppers, and credential/canary exfiltration—before packages reach production, without relying solely on published CVE advisories.

The unified backend pipeline powers the **CLI (`backend/cli.py`)**, the **GitHub Actions security gate (`action.yml`)**, and the **Web Dashboard (`backend/server.py` + `frontend/`)**, using **zero third-party Python or Node.js runtime dependencies**.

---

## Features & Supported Ecosystems

| Ecosystem | Lockfile Parsing, Graph & CycloneDX SBOM | Registry Fetch, Integrity Verification & Static Source Inspection | Isolated Docker Sandbox & Canary Sink |
| --- | --- | --- | --- |
| **npm** (`package-lock.json` v2/v3) | Full (direct + transitive, cycle-safe paths, nested `node_modules`) | Full (npm packument + tarball SRI/digest check, `VR-8` safe unpack, lexical JS analyzer + 3-layer base64/hex decoder) | Full (`pkgcage/node-sandbox:latest`, multi-version `node_modules` pre-staging, `postinstall` + `require()` + `strace`) |
| **PyPI** (`requirements.txt` strictly pinned `==`) | Full (env markers, `--hash=`, line continuations, PEP 503 dedup) | Full (PyPI JSON + wheel/tarball digest verify, `VR-8` safe unpack, Python built-in `ast` + 3-layer decoder) | Full (`pkgcage/python-sandbox:latest`, offline `pip install` + module import + `strace`) |
| **Cargo** (`Cargo.lock`), **Go** (`go.sum`), **Maven** (`pom.xml`), **RubyGems** (`Gemfile.lock`), **Composer** (`composer.lock`) | Partial (lockfile parsing, graph & CycloneDX 1.5 PURL/SBOM) | Partial (typosquatting, homoglyphs, combosquatting & dependency-confusion name checks only; no archive download or AST parsing) | Not supported in sandbox |

Additional core capabilities:
- **Reputation & Namespace Analysis (`FR-8`–`FR-12`):** Damerau-Levenshtein distance, Unicode homoglyph skeletons, combosquatting, URL-parsed dependency confusion, release age `<72h`, publisher rotation, and GitHub repository star/manifest checks (capped at `59` Medium for non-confusion reputation signals via `BR-3`).
- **Deterministic Risk Scorer (`BR-1`–`BR-8`):** Single-count per signal key (`0–100`), Critical `80–100`, High `60–79`, Medium `30–59`, Low `0–29`; canary leaks and hash mismatches force score `100` (`BR-8` blocks allowlisting); time-bounded (`<= 90` days) integrity-pinned allowlists.
- **Reports & Exports (`FR-22`, `DR-1`):** Schema-validated `report.json` (`report.schema.json`), CycloneDX 1.5 `sbom.cdx.json` with lowercase hex hashes, and single-file CSP-hardened offline `report.html`.

---

## Architecture & Pipeline Data Flow

```text
Lockfile Upload / CLI / PR
  │
  ▼
[1. Lockfile Parser]          parsers.py          -> Packages, edges, cycles, npm install paths
  │
  ▼
[2. Registry Fetcher]         fetcher.py + cache  -> Archive download, SRI/SHA digest verify, VR-8 safe unpack
  │
  ▼
[3. Reputation Analyzer]      reputation.py       -> Typosquat, homoglyph, dep confusion, age/maintainer checks
  │
  ▼
[4. Static Analyzer]          static_analyzer.py  -> Python ast + JS/multi-lang lexical rules + 3-layer decoder
  │
  ▼
[5. Docker Sandbox & Sink]    sandbox_sim.py      -> Non-root container + internal sink network + strace -f + canaries
  │                           sink_server.py      -> Isolated UDP DNS (53), HTTP (80), TLS SNI probe (443)
  ▼
[6. Deterministic Scorer]     scorer.py           -> BR-1..BR-8 scoring, allowlist check, PASS / FAIL / INCOMPLETE verdict
  │
  ▼
[7. Exporter & CI Gate]       sbom.py / html_exporter.py / cli.py / server.py
```

### Technology Stack
- **Backend:** Python 3.11+ standard library only (`http.server`, `ast`, `json`, `tarfile`, `zipfile`, `hashlib`, `secrets`, `subprocess`, `threading`).
- **Frontend:** Vanilla ES modules SPA + vendored GSAP/Lenis (`frontend/`), served by a hardened Node.js 20+ static HTTP server (`frontend/server.js`) with zero remote CDNs.
- **Sandbox Runtime (Full Mode):** Docker Engine + Debian Bookworm containers running `strace`, Node.js 22 / Python 3.12 (`images/*.Dockerfile` with pinned base digests), and the isolated Sink recorder (`backend/app/sink_server.py`).

---

## Repository Structure

```text
├── action.yml                    # Composite GitHub Action (AUTH-6 base-branch policy isolation)
├── pyproject.toml                # Package metadata & `pkgcage` console entrypoint
├── pyrightconfig.json            # Type-checking config for backend/
├── report.schema.json            # Draft 2020-12 JSON Schema for report.json (required at root)
├── report.html                   # Offline report template (required at root)
├── start.ps1                     # Windows PowerShell launcher (backend :8000 + frontend :5173)
├── backend/
│   ├── cli.py                    # CLI runner (`python backend/cli.py ...`)
│   ├── server.py                 # Hardened stdlib REST API (:8000) + PBKDF2-SHA256 auth/RBAC/CSRF
│   ├── app/                      # Core scanning, sandbox, sink, scoring & export modules
│   └── tests/                    # test_pkgcage.py & test_backend_completion.py
├── frontend/                     # SPA UI (:5173) + data/sample_report.json (no build step required)
├── images/                       # Digest-pinned Dockerfiles: sink, node, python
├── scripts/                      # sandbox_e2e.py (harmless live Docker container E2E suite)
├── demo/                         # Deterministic 8-scenario demo runner + benign/malicious lockfiles
├── examples/reports/             # Sample outputs (report.json, sbom.cdx.json)
├── design/                       # DESIGN.md, INVENTORY.md, REVIEWS.md, directions & screenshots
└── docs/                         # ARCHITECTURE.md, BRD.md, SECURITY_MODEL.md, FINAL_TEST_RESULTS.md,
                                  # guides/ (SETUP, DEMO, RUN_ME_FIRST), reference/, archive/
```

---

## Prerequisites & Installation

- **Required (All Modes):** Python **3.11+** (`3.12` supported) and Node.js **20+** (`22` tested), plus **Git**.
- **Optional (Full Dynamic Sandbox Mode):** **Docker Engine** / **Docker Desktop** with built `pkgcage/*:latest` images.
- **Zero external `pip` or `npm` dependencies** are needed.

```bash
git clone https://github.com/SuryaSashank09/PkgCage.git
cd PkgCage

# Optional: register the `pkgcage` console command cleanly
pip install -e .
```

---

## Starting the Web Application

### Windows (PowerShell)
```powershell
.\start.ps1
```
*(Starts the API on `127.0.0.1:8000` and the frontend on `127.0.0.1:5173` automatically.)*

### Linux / macOS (Two Terminals)
```bash
# Terminal 1 — Backend REST API
python3 backend/server.py

# Terminal 2 — Frontend Static Server
node frontend/server.js
```

Optional server environment overrides (defaults shown):
- Backend: `PKGCAGE_HOST=127.0.0.1`, `PKGCAGE_PORT=8000`
- Frontend: `FRONTEND_HOST=127.0.0.1`, `FRONTEND_PORT=5173`, `PKGCAGE_API_ORIGIN="http://127.0.0.1:8000 http://localhost:8000"`
- Optional GitHub star/manifest lookups: `GITHUB_TOKEN` (never sent to npm or PyPI hosts; `AUTH-3`).

### Website & Health Endpoints
- **Web Dashboard:** **http://127.0.0.1:5173**
- **Backend Health Check:** **http://127.0.0.1:8000/api/v1/health** (reports `status`, `daemon_available`, `images_ready`, `sandbox_ready`, `missing_images`, `mode`, `stored_scans`)

Local seeded demo accounts (for localhost demos only—change/disable before any non-local exposure):
- Maintainer: `maya@pkgcage.local` / `PkgCage!2026` (can create scans, update policy, manage allowlist, delete scans)
- Security Reviewer: `security@pkgcage.local` / `Review!2026` (can update policy, manage allowlist, delete scans)

Public self-registration via `/api/v1/auth/register` always assigns the `developer` role (can create scans, cannot weaken policy or delete scans).

---

## Execution Modes: Full Mode vs. Limited Mode

### Full Mode (Docker Available & Images Built)
PkgCage executes each queued npm/PyPI archive inside a fresh isolated non-root container (`pkgcage/node-sandbox:latest` or `pkgcage/python-sandbox:latest`) paired with a Sink container (`pkgcage/sink:latest`).

1. **Build the 3 digest-pinned sandbox images:**
   ```bash
   docker build -f images/sink.Dockerfile -t pkgcage/sink:latest .
   docker build -f images/node.Dockerfile -t pkgcage/node-sandbox:latest .
   docker build -f images/python.Dockerfile -t pkgcage/python-sandbox:latest .
   ```
2. **Verify Docker & restricted container readiness:**
   ```bash
   python -c "import sys, json; sys.path.insert(0, 'backend'); from app.sandbox_sim import probe_docker; print(json.dumps(probe_docker(), indent=2))"
   ```
   Confirm `"available": true` and `"mode": "docker_ready"`.
3. **Run the sandboxed scan (requires complete dependency entries in `package-lock.json` and internet access for host tarball fetch, or local cache hits):**
   ```bash
   python backend/cli.py scan path/to/package-lock.json --output-dir pkgcage-report --verbose
   ```
4. **Verify live isolated Docker detection (harmless synthetic archives):**
   ```bash
   python scripts/sandbox_e2e.py
   ```
5. **Clean up leftover labeled Docker resources if a run was interrupted:**
   ```bash
   python backend/cli.py cleanup
   ```

### Limited Mode (Docker Unavailable or `--no-sandbox`)
When Docker is absent, images are not built (`mode: "images_missing"`), or `--no-sandbox` is passed:
- Lockfile parsing, CycloneDX SBOM export, reputation/typosquat checks, and static AST/lexical analysis still run.
- **PkgCage never executes untrusted packages on the host (`SEC-1`).**
- Packages requiring sandbox execution (e.g., install hooks or static credential/network signals) are explicitly marked **`INCOMPLETE` (exit code `3`)**.
- Dynamic analysis is **never** fabricated or falsely reported as a verified pass. Even when policy sets `allow_incomplete: true`, CLI and GitHub Actions summaries display **`PASS (with incomplete gaps — allowed by policy)`**, while degraded/uncertain `strace` runs (`trace_degraded`) always fail as **`INCOMPLETE` (exit code `3`)**.

---

## Running Scans & the Synthetic Demo

### Web UI Lockfile Scan
1. Open **http://127.0.0.1:5173** and sign in (`maya@pkgcage.local` / `PkgCage!2026`).
2. Open **Scanner Studio**, upload a `package-lock.json` or pinned `requirements.txt`, choose scan options, and run.
3. Inspect findings, dependency paths, SBOM export, and sandbox/sink diagnostics in **Report Explorer**.

### CLI Usage Examples
```bash
# Static + reputation scan without host tarball downloads (PASS if benign & complete)
python backend/cli.py scan demo/benign/package-lock.json --config demo/pkgcage.yml --no-live-fetch --output-dir pkgcage-report-benign --verbose

# Offline scan allowing non-degraded incomplete gaps (exit 0, clearly labeled with incomplete gaps)
python backend/cli.py scan demo/benign/package-lock.json --offline --allow-incomplete --output-dir pkgcage-report-offline

# Explicit flag reference:
# --config <path> | --trusted-base-config <relpath> | --no-local-config | --fail-on critical|high|medium
# --output-dir <dir> | --no-sandbox | --offline | --no-live-fetch | --concurrency 1..16
# --allow-incomplete | --pr-number <N> | --base-branch <ref> | --verbose
```

### 8-Scenario Deterministic Demo Suite
```bash
python demo/run_demo.py
```
Generates schema-validated reports in `demo/out/` (`benign/`, `malicious-npm/`, `malicious-pypi/`) covering typosquatting, 2-layer base64 payloads, fake credential reads, localhost HTTP/DNS canary leaks, and PyPI import-time exfiltration.

---

## Running Verification Tests & Benchmark

```bash
# 1. Python bytecode check
python -m compileall -q backend

# 2. Full backend test suite (unit, adversarial evasion, RBAC/CSRF API, SBOM, strace, multi-version npm)
python -m unittest discover -s backend/tests -v

# 3. 60-case synthetic benchmark
python backend/cli.py benchmark

# 4. Frontend JS syntax checks (bash / macOS / Linux)
node --check frontend/server.js
for f in frontend/js/*.js; do node --check "$f"; done
```

On Windows PowerShell:
```powershell
node --check frontend/server.js
Get-ChildItem frontend/js/*.js | ForEach-Object { node --check $_.FullName }
```

### Honest Benchmark Interpretation
The 60-case multi-ecosystem suite (`python backend/cli.py benchmark`, defined in `backend/app/benchmark.py`) evaluates **synthetic, inert test cases** across 7 ecosystems against PkgCage's static and reputation analyzers (`PERF-8` target: `>= 90%` detection, `<= 5%` false positive rate). **A 100% score on these synthetic cases measures regression consistency on modeled patterns—it is not proof of real-world malware detection accuracy against novel threats in the wild.**

---

## Security Architecture & Sandbox Controls

- **Container Isolation (`SEC-2`–`SEC-7`):** `--user 10001:10001` non-root, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--memory=512m`, `--cpus=1.0`, `--pids-limit=128`, `--network <internal>` (`--internal` + `gateway_mode_ipv4=isolated` routed only to Sink DNS/HTTP), no host bind mounts or Docker socket mounts, `120s` timeout, and automatic orphan container cleanup (`backend/app/sandbox_sim.py`).
- **Safe Dependency Pre-Staging (`--ignore-scripts` semantics):** Lockfile-verified npm dependencies are validated against path traversal/symlinks (`validate_npm_install_path`, `VR-8`) and statically unpacked into `/work/staged_nm` without executing dependency install scripts; only the target package executes inside the container.
- **Canary Decoys (`SEC-5` / `FR-20`):** Cryptographically random, marker-free decoy credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `PKGCAGE_API_TOKEN`) matched in `plain`, `base64`, `hex`, and `url_encoded` forms by the sink-owned recorder.
- **API & CI Hardening:** Mandatory Bearer tokens and RBAC checks (`developer` vs `maintainer`/`security_reviewer`) on scan/policy/allowlist mutations; `Origin` and `Sec-Fetch-Site` CSRF enforcement; audit logging (`AUTH.record_audit`); base-branch-only config resolution in `action.yml`; SHA-pinned GitHub Actions; digest-pinned Docker base images.

---

## Troubleshooting

- **`ENOTCACHED` during live Docker scan of `demo/benign/package-lock.json`:** [demo/benign/package-lock.json](demo/benign/package-lock.json) is intentionally simplified (only `express` and `lodash` are listed, omitting Express's 31 direct dependencies and transitive tree). In offline sandbox mode, PkgCage rightly refuses unverified/missing archives and marks Express `INCOMPLETE`. Use `--no-live-fetch` for that demo lockfile or supply a complete `npm install --package-lock-only` lockfile for live Docker execution.
- **`mode: "images_missing"` even though Docker is running:** Docker Engine is reachable, but `pkgcage/sink:latest`, `pkgcage/node-sandbox:latest`, or `pkgcage/python-sandbox:latest` has not been built locally yet. Run the three `docker build` commands above.
- **Web UI returns `401` / `403` on scan or policy actions:** Mutation endpoints require authentication (`401`); changing policy, managing the allowlist, or deleting scans requires `maintainer` or `security_reviewer` role (`403`).
- **`trace_degraded` stays `INCOMPLETE` with `--allow-incomplete`:** Intentional security behavior (`BR-5`)—lost or malformed `strace` telemetry cannot be silently bypassed to `PASS`.
- **Port `8000` or `5173` already in use:** Stop existing processes or set `PKGCAGE_PORT` / `FRONTEND_PORT` (and `PKGCAGE_API_ORIGIN` if the API port changes).

---

## Known Limitations

- Sandbox runtime analysis supports **npm** and **PyPI** only; Cargo, Go, Maven, RubyGems, and Composer perform lockfile, SBOM, and reputation checks only.
- Static JavaScript analysis uses lexical comment stripping + structural heuristics rather than a Node Babel AST dependency.
- The Sink records HTTPS connection attempts and TLS SNI hostnames on port `443`, but does **not** decrypt TLS payload bodies.
- Sandbox execution enforces a `120s` timeout and shares the host Linux kernel; delayed or VM/container-evasive payloads may avoid runtime triggers.

---

## GitHub Actions Integration

PkgCage includes SHA-pinned CI/CD workflows under [.github/workflows/](.github/workflows) and the reusable composite action [action.yml](action.yml):
- **[pkgcage-pr.yml](.github/workflows/pkgcage-pr.yml):** Runs on `pull_request` (`contents: read`), fetches `origin/$GITHUB_BASE_REF`, detects `package-lock.json` or `requirements.txt`, and invokes [action.yml](action.yml) with `--trusted-base-config` and `--no-local-config` (`AUTH-6` prevents PR head `pkgcage.yml` tampering).
- **[ci.yml](.github/workflows/ci.yml):** Compiles backend Python, runs the full `unittest` suite, checks the `PERF-8` benchmark gate, and syntax-checks `frontend/server.js` + `frontend/js/*.js`.
- **[sandbox.yml](.github/workflows/sandbox.yml):** Builds all 3 digest-pinned Docker images, verifies `--cap-drop=ALL` `strace` & `--internal` network isolation, and runs `python scripts/sandbox_e2e.py`.

---

## Contributing & Documentation Index

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

- [CONTRIBUTING.md](CONTRIBUTING.md) — Teammate onboarding (Limited & Full modes) & PR checklist
- [SECURITY.md](SECURITY.md) — Threat model, sandbox boundaries & vulnerability reporting
- [Setup & Deployment Guide](docs/guides/SETUP_GUIDE.md) — Detailed setup & branch protection instructions
- [Demo Guide](docs/guides/DEMO_GUIDE.md) — Guided judge walkthrough scenarios
- [Non-Developer Quickstart](docs/guides/RUN_ME_FIRST.txt) — Plain-text Windows/macOS/Linux launch notes
- [Capabilities & Feature Matrix](docs/reference/FEATURE_MATRIX.md) — Ecosystem parity & SRS/PRD traceability
- [Latest Test & Verification Results](docs/FINAL_TEST_RESULTS.md) — Suite counts, Docker E2E & benchmark summary
- [Sample Outputs](examples/reports/report.json) · [Sample SBOM](examples/reports/sbom.cdx.json) · [Design System](design/DESIGN.md)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/BRD.md](docs/BRD.md) · [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)
- [Historical Audit Archive](docs/archive/FINAL_AUDIT.md)
- **License:** [MIT](LICENSE)
