# PkgCage — Demonstration Guide (`docs/guides/DEMO_GUIDE.md`)

All demonstration artifacts are **100% synthetic and harmless**: they never touch real user credentials and never transmit data to external servers.

---

## Demo 1: One-Command 8-Scenario End-to-End Suite

Runs all 8 required scenarios and writes schema-validated reports to `demo/out/`:
1. **Benign package** (`lodash@4.17.21`) → `score=0 (low)` → **PASS (`exit 0`)**
2. **Typosquatted package** (`lodah@4.17.21`, DL=1 from `lodash`) → `REP-SIMILAR-NAME`
3. **Encoded 2-layer Base64 payload** (`b64-dropper@1.0.0`) → `STA-DECODED-EXEC` (`score=85`, Critical)
4. **Fake AWS credential read** (`aws-cred-reader@1.0.0`) → `STA-SENSITIVE-TARGET`
5. **HTTP canary exfiltration** (`http-canary-exfil@1.0.0`) → live localhost HTTP Sink capture (`base64`) → `SBX-CANARY-LEAK` (`score=100`, Critical, `BR-8`)
6. **DNS canary exfiltration** (`dns-canary-exfil@1.0.0`) → live localhost UDP DNS Sink capture (`hex`) → `SBX-CANARY-LEAK` (`score=100`, Critical, `BR-8`)
7. **PyPI import-time leak** (`reqeusts==2.32.3`, `AT-6`) → hex payload + `PKGCAGE_API_TOKEN` leak on import → `score=100`, Critical → **FAIL (`exit 1`)**
8. **Suspicious install script** (`postinstall-curl@1.0.0`) → `STA-INSTALL-SCRIPT` + `STA-DOWNLOAD-EXEC` (`curl ... | sh`) → `score=100`, Critical

```powershell
cd PkgCage
python demo/run_demo.py
```

Inspect generated offline HTML reports in any browser:
- `demo/out/benign/report.html`
- `demo/out/malicious-npm/report.html`
- `demo/out/malicious-pypi/report.html`

---

## Demo 2: CLI Benign vs. Malicious Execution

### Benign Scan (`--no-live-fetch` metadata/reputation mode — Expected: `PASS`, exit `0`)
```powershell
python backend/cli.py scan demo/benign/package-lock.json --config demo/pkgcage.yml --no-live-fetch --output-dir pkgcage-report-benign --verbose
echo $LASTEXITCODE   # 0
```
*(Note: `demo/benign/package-lock.json` is an intentionally simplified 2-entry fixture omitting Express's 31 real direct dependencies; running it in live-fetch Docker mode rightly stops at `ENOTCACHED` → `INCOMPLETE` unless a complete `npm install --package-lock-only` lockfile is scanned.)*

### Malicious Scan (Expected: `INCOMPLETE` or `FAIL` depending on `--no-sandbox` / Docker)
```powershell
# With live PyPI fixture in Web UI / API or offline lockfile check:
python backend/cli.py scan demo/malicious/package-lock.json --config demo/pkgcage.yml --no-live-fetch --output-dir pkgcage-report-malicious --verbose
echo $LASTEXITCODE   # 3 (incomplete without Docker, never marked safe per BR-5)
```

### Benchmark Gate (`PERF-8`: `>=90%` detection, `<=5%` FPR)
```powershell
python backend/cli.py benchmark
```

---

## Demo 3: Interactive Web Dashboard Walkthrough

1. Start both servers:
   ```powershell
   .\start.ps1
   ```
2. Open **http://127.0.0.1:5173** and sign in with `maya@pkgcage.local` / `PkgCage!2026` (or click **Try Live Demo**).
3. **Command Center (`#overview`)**: View KPI metrics, recent scans, and the Three Trust Zones architecture diagram.
4. **Report Explorer (`#report`)**:
   - Select **PR #42 · Fail (npm)** → shows `FAIL (exit 1)`, `lodah@4.17.21` (`100 Critical`, `BR-8` allowlist-blocked), dependency path `acme-web-app → express-session-kit → lodah`, 2-layer decoded payload, and HTTP/DNS canary leak evidence.
   - Switch to **PR #42 · Pass (npm)** → shows `PASS (exit 0)` with allowlisted `esbuild@0.24.0` still visible (`BR-7`).
   - Switch to **PyPI · Import Leak (requirements.txt)** → shows `reqeusts==2.32.3` (`100 Critical`, `AT-6` import-time leak).
   - Export `Offline report.html`, `report.json`, and `sbom.cdx.json`.
5. **History & Diff (`#history`)**: Compare `scan_demo_pr42_fail` vs. `scan_demo_pr42_pass` to show `lodah` removed.
6. **Sandbox & Sink (`#sandbox`)** & **Static & Typosquat Lab (`#lab`)**: Inspect canary matches, `strace` timeline, and live static decoding across 7 languages.
