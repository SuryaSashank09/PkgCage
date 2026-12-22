# PkgCage — Software Supply Chain Security Platform

**Zero-CVE behavioral supply chain security** for **7 programming ecosystems**: **npm**, **PyPI**, **Cargo (Rust)**, **Go Modules**, **Maven (Java)**, **RubyGems**, and **Composer (PHP)**.

Built with **strictly separated `backend/` and `frontend/` folders**, zero third-party runtime dependencies, hardened local authentication (PBKDF2-SHA256 + RBAC + API keys + audit log), a live 60-case multi-ecosystem benchmark suite, and full traceability to the PkgCage PRD, SRS, and System Architecture Document.

---

## Key Highlights

- **Zero-CVE Behavioral Detection:** Spots typosquats (true Damerau-Levenshtein), Unicode homoglyphs, combosquats, dependency confusion, starjacking, proxy/Git-tag divergence, multi-layer base64/hex payload execution, `curl|sh` download-and-execute, reverse shells, destructive wipes, Trojan Source bidi overrides, and credential/wallet/CI secret theft.
- **7 Ecosystems Supported:** Parses `package-lock.json` v2/v3, pinned `requirements.txt`, `Cargo.lock`, `go.sum`, `pom.xml`, `Gemfile.lock`, and `composer.lock`.
- **Benchmarked & Tuned (`PERF-8`):** Evaluates 60 real-world-inspired inert cases (30 malicious, 30 benign including notorious FP triggers like `esbuild`, `sharp`, `openssl-sys`, `nokogiri`, `boto3`, `dotenv`, `phpdotenv`, `junit`, `base64`, `rimraf`) with **100.0% detection rate** and **0.0% false positive rate** (`F1: 100.0%`).
- **Full Website & Auth Platform:** Public landing site with interactive threat preview, pricing, docs, security model, split-panel Sign In / Sign Up (`PBKDF2-HMAC-SHA256`, 210,000 rounds, salted), brute-force lockout, RBAC (`developer` / `maintainer` / `security_reviewer`), `pkc_` CI API keys, and append-only sanitized audit log.
- **Interactive Security Workspace:** Command Center, Scanner Studio, Report Explorer (layered SVG dependency graph + evidence drawer + offline `report.html`/`report.json`/`sbom.cdx.json` export), PR History & Diff, Sandbox & Sink Monitor, Policy & Allowlist (`BR-6` / `BR-8`), Static & Typosquat Lab (7 languages), Benchmark Suite, Team & Audit Log, and Account Settings.
- **Zero External Runtime Dependencies:** Runs cleanly using only Python 3 stdlib + Node.js stdlib — zero supply-chain bloat, zero CDN requests, zero telemetry (`DR-3`).

---

## Repository Structure

```
├── backend/                     # Python 3 stdlib REST API & detection engine (:8000)
│   ├── server.py                # Hardened HTTP server (CORS, CSP, CSRF, rate limit, audit log)
│   ├── app/
│   │   ├── auth.py              # Salted PBKDF2-SHA256 auth, sessions, pkc_ API keys, RBAC & audit log
│   │   ├── benchmark.py         # 60-case 7-ecosystem benchmark corpus & metrics engine
│   │   ├── config.py            # SRS limits, signal weights, exit codes, security headers
│   │   ├── popular_packages.py  # Verified popular lists & benign SDK/build-hook dampening sets
│   │   ├── validation.py        # VR-1..VR-8, EC-5/EC-6 normalization, ANSI/bidi sanitization
│   │   ├── parsers.py           # 7 lockfile parsers + iterative DFS cycle detection (EC-4)
│   │   ├── reputation.py        # True DL, homoglyphs, combosquats, dep confusion, tag divergence
│   │   ├── static_analyzer.py   # Python `ast` + JS + Rust/Go/Java/Ruby/PHP + 3-layer decoder
│   │   ├── sandbox_sim.py       # Docker daemon probe (EH-4) + inert simulation (SEC-1)
│   │   ├── scorer.py            # BR-1..BR-8 scorer, BR-3 cap (59), BR-6 expiry, BR-8 lock
│   │   ├── sbom.py              # CycloneDX 1.5 JSON exporter (hex digests, encoded purls)
│   │   ├── html_exporter.py     # Self-contained offline report.html exporter (SEC-8 CSP)
│   │   ├── store.py             # Atomic temp-file JSON store for scans, policy & PR diff
│   │   ├── fixtures.py          # Inert PRD Demo Plan & acceptance criteria fixtures
│   │   └── pipeline.py          # End-to-end multi-stage scan orchestrator
│   └── tests/test_pkgcage.py    # Unit, adversarial evasion, auth & API integration suite (16 tests)
│
├── frontend/                    # Separate zero-dependency ES Modules web app (:5173)
│   ├── server.js                # Hardened static HTTP server (strict CSP, URI/traversal protection)
│   ├── index.html               # Accessible SPA shell (zero CDN/remote assets)
│   ├── styles/                  # tokens.css, layout.css, components.css, marketing.css
│   └── js/                      # api.js, utils.js, graph.js, drawer.js, views.js,
│                                # public_views.js, workspace_extra.js, app.js
│
├── .github/workflows/ci.yml     # GitHub Actions CI (tests, benchmark gate, JS syntax)
├── .gitignore                   # Excludes backend/data/ (users, sessions, scans), caches & secrets
├── .gitattributes               # Consistent cross-platform line endings
├── pyrightconfig.json           # IDE import root configuration for backend/
├── SECURITY.md                  # Threat model, controls & responsible disclosure
├── CONTRIBUTING.md              # Local dev, testing & rule contribution guide
├── LICENSE                      # MIT License
├── start.ps1                    # One-command Windows launcher for backend + frontend
├── report.html                  # Standalone single-file offline report artifact (FR-22)
├── report.json                  # Sample report JSON matching schema 1.0.0
├── report.schema.json           # Versioned JSON Schema Draft 2020-12 (DR-1)
└── sbom.cdx.json                # Sample CycloneDX 1.5 SBOM
```

---

## Quick Start

### Option 1 — One command (Windows PowerShell)
```powershell
.\start.ps1
```

### Option 2 — Two separate terminals
```powershell
# Terminal 1 — Backend API (http://127.0.0.1:8000)
python backend/server.py

# Terminal 2 — Frontend UI (http://127.0.0.1:5173)
node frontend/server.js
```

Open **http://127.0.0.1:5173** in your browser.

### Seeded Local Demo Accounts
*(Generated locally in `backend/data/users.json` on first boot — excluded from git via `.gitignore`.)*

| Role | Email | Password |
| --- | --- | --- |
| Maintainer | `maya@pkgcage.local` | `PkgCage!2026` |
| Security Reviewer | `security@pkgcage.local` | `Review!2026` |

You can also register a new account from **#signup**.

---

## Tests & Benchmark

```powershell
# Full backend unit, evasion, multi-ecosystem & API integration suite (16 tests)
python -m unittest discover -s backend/tests -v

# Live 60-case multi-ecosystem benchmark
python -c "import sys, json; sys.path.insert(0, 'backend'); from app.benchmark import run_benchmark; print(json.dumps(run_benchmark()['metrics'], indent=2))"

# Frontend JS syntax check
node --check frontend/server.js
```

---

## REST API Contract (`http://127.0.0.1:8000/api/v1`)

| Method | Endpoint | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/health` | Public | Version, ecosystem count, Docker status, telemetry (`false`) |
| `GET` | `/api/v1/ecosystems` | Public | Supported ecosystems metadata & top-package counts |
| `GET` | `/api/v1/benchmarks` | Public | Live 60-case 7-ecosystem detection & FPR benchmark |
| `GET` | `/api/v1/fixtures` | Public | Inert Demo Plan lockfile & static snippet samples |
| `POST` | `/api/v1/auth/register` / `login` / `logout` | Public | Salted PBKDF2-SHA256 auth & 256-bit session tokens |
| `GET/PUT` | `/api/v1/auth/me` / `profile` | Bearer | Current session profile & updates |
| `POST` | `/api/v1/auth/password` | Bearer | Password rotation with fresh random salt |
| `POST/DEL` | `/api/v1/auth/api-keys[/<id>]` | Bearer | Issue/revoke `pkc_` CI scanner tokens |
| `GET` | `/api/v1/team` / `audit` | Bearer | RBAC roster & sanitized append-only audit log |
| `GET/POST` | `/api/v1/scans` | Optional | List or run lockfile scans across all 7 ecosystems |
| `GET` | `/api/v1/scans/diff?base=&head=` | Optional | PR delta comparison (added, removed, score/status changed) |
| `GET/DEL` | `/api/v1/scans/<id>` | Optional | Retrieve or delete a stored scan |
| `GET` | `/api/v1/scans/<id>/export/<json\|sbom\|html>` | Optional | Download `report.json`, CycloneDX SBOM, or offline `report.html` |
| `POST` | `/api/v1/analyze/snippet` | Optional | Static analysis across 7 languages with 3-layer decoding |
| `GET` | `/api/v1/analyze/typosquat?ecosystem=&name=` | Optional | True Damerau-Levenshtein & namespace check |
| `GET/PUT` | `/api/v1/policy` | Optional | Gate threshold, private patterns, `allow_incomplete` |
| `POST/DEL` | `/api/v1/policy/allowlist[/<idx>]` | Optional | Add/remove `BR-6` allowlist entries (`≤90`-day expiry) |

---

## Security Disclaimer

This MVP runs cleanly without Docker by marking real install-hook packages `incomplete` (`EH-4`) and executing synthetic Demo Plan traces in clearly labeled inert simulation mode. Never execute untrusted package code on the host (`SEC-1`). See [SECURITY.md](SECURITY.md) for full details.

## License

MIT — see [LICENSE](LICENSE).
