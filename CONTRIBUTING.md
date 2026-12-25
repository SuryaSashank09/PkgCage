# Contributing to PkgCage

Thank you for contributing to **PkgCage**. Zero external pip or npm packages are required to run tests or launch the platform locally.

---

## 1. Teammate Onboarding — Limited Mode (Git + Python + Node.js Only)

If you only have **Git**, **Python 3.11+**, and **Node.js 20+**:

### Clone & Optional CLI Install
```bash
git clone https://github.com/SuryaSashank09/PkgCage.git
cd PkgCage

# Optional: install `pkgcage` CLI entrypoint (or run `python backend/cli.py ...` directly)
pip install -e .
```

### Start Backend & Frontend
- **Windows (PowerShell):**
  ```powershell
  .\start.ps1
  ```
- **Linux / macOS (two terminals):**
  ```bash
  # Terminal 1 (API on http://127.0.0.1:8000)
  python3 backend/server.py

  # Terminal 2 (UI on http://127.0.0.1:5173)
  node frontend/server.js
  ```

Open **http://127.0.0.1:5173** (health check at **http://127.0.0.1:8000/api/v1/health**).
Seeded local demo credentials for triggering live scans or viewing policy settings: `maya@pkgcage.local` / `PkgCage!2026` (`maintainer`) or `security@pkgcage.local` / `Review!2026` (`security_reviewer`).

### Run a Basic Scan Without Docker
```bash
python backend/cli.py scan demo/benign/package-lock.json --config demo/pkgcage.yml --no-sandbox --no-live-fetch --output-dir pkgcage-report-benign --verbose
```

### Why Some Results Are Marked `INCOMPLETE` (Exit Code `3`)
Without Docker, PkgCage **never executes untrusted package code on your host**. Any package that declares lifecycle scripts (`preinstall`/`install`/`postinstall`) or static risk signals requiring behavioral confirmation is marked `INCOMPLETE` (`BR-5` / `EH-4`, exit `3`), and the scan cannot silently pass unless `--allow-incomplete` is explicitly configured (while degraded/uncertain sandbox traces always stay `INCOMPLETE`).

---

## 2. Teammate Onboarding — Full Mode (With Docker)

If **Docker Engine** is installed and running:

1. **Build the three sandbox images from repository root** (base images are digest-pinned in `images/*.Dockerfile`):
   ```bash
   docker build -f images/sink.Dockerfile -t pkgcage/sink:latest .
   docker build -f images/node.Dockerfile -t pkgcage/node-sandbox:latest .
   docker build -f images/python.Dockerfile -t pkgcage/python-sandbox:latest .
   ```
2. **Verify Docker & restricted container readiness** (must report `"mode": "docker_ready"` and `"available": true`):
   ```bash
   python -c "import sys, json; sys.path.insert(0, 'backend'); from app.sandbox_sim import probe_docker; print(json.dumps(probe_docker(), indent=2))"
   ```
3. **Run the live container E2E test suite** (synthetic harmless packages only):
   ```bash
   python scripts/sandbox_e2e.py
   ```
4. **Run a CLI scan with sandbox enabled** (requires internet to fetch packages on the host before running offline inside Docker, plus a complete `package-lock.json` containing all transitive dependency archives):
   ```bash
   python backend/cli.py scan package-lock.json --output-dir pkgcage-report --verbose
   ```
5. **Clean up any interrupted container/network resources if needed:**
   ```bash
   python backend/cli.py cleanup
   ```

---

## 3. Running Tests, Benchmarks & Syntax Checks

```bash
# Python bytecode compile check
python -m compileall -q backend

# Full backend unit, security, RBAC/CSRF, SBOM, strace, and API integration tests
python -m unittest discover -s backend/tests -v

# 60-case synthetic multi-ecosystem benchmark (must meet PERF-8: >=90% detection, <=5% FPR)
python backend/cli.py benchmark

# Frontend ES module syntax check (Linux/macOS bash)
node --check frontend/server.js
for f in frontend/js/*.js; do node --check "$f"; done
```

On Windows PowerShell:
```powershell
node --check frontend/server.js
Get-ChildItem frontend/js/*.js | ForEach-Object { node --check $_.FullName }
```

---

## 4. Adding Detection Rules or Ecosystems

1. **Never include working malware** — all test and benchmark fixtures must remain 100% synthetic and harmless outside a sandbox.
2. Add popular-package baselines in `backend/app/popular_packages.py` (include benign false-positive test cases such as native builders, crypto SDKs, or official tooling).
3. Add rules in `backend/app/reputation.py` or `backend/app/static_analyzer.py` and register weights in `backend/app/config.py`.
4. Add both a malicious **and** a benign regression test to `backend/app/benchmark.py` and `backend/tests/`.
5. Ensure dynamic strings rendered in `frontend/` pass through `esc()` and exported HTML embeds JSON via `_safe_json_for_script()`.

---

For advanced deployment, CLI installation (`pip install -e .`), and branch-protection notes, see [Setup & Deployment Guide](docs/guides/SETUP_GUIDE.md). Ecosystem support boundaries are listed in [Capabilities Matrix](docs/reference/FEATURE_MATRIX.md).

---

## 5. Pull Request Checklist

- [ ] No files from `backend/data/`, `.env`, `demo/out/`, `PKGCAGE_COMPLETE_TECHNICAL_AUDIT.md`, or personal local paths staged
- [ ] `python -m compileall -q backend` passes with exit code `0`
- [ ] `python -m unittest discover -s backend/tests -v` passes all tests
- [ ] `python backend/cli.py benchmark` meets `PERF-8` (`>= 90%` detection, `<= 5%` FPR)
- [ ] `node --check` passes on `frontend/server.js` and all `frontend/js/*.js` modules
- [ ] Zero third-party remote CDNs/fonts added to `frontend/` or `report.html`
- [ ] `git diff --check` reports no whitespace errors
