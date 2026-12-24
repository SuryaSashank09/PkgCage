# PkgCage — Automated Open-Source Package Malware & Dependency Attack Detector

**AICUXORA 2027 · Problem Statement ID 4: Software Supply Chain Security**

**Zero-CVE behavioral supply chain security** for **npm**, **PyPI**, **Cargo**, **Go Modules**, **Maven**, **RubyGems**, and **Composer**, with a backend that has zero third-party runtime dependencies.

---

## Overview

Advisory scanners only flag vulnerabilities that have already been discovered and assigned a CVE. Newly published malicious packages—typosquats, dependency-confusion packages, hijacked maintainer releases, and obfuscated install/import payloads—pass CVE checks untouched.

**PkgCage** runs a unified multi-stage behavioral pipeline across both the **CLI (`pkgcage scan`)**, **GitHub Actions (`action.yml`)**, and the **Web Platform (`backend/` + `frontend/`)**:

`Lockfile → Dependency Parser → Dependency Graph & CycloneDX 1.5 SBOM → Registry Fetcher & Hash/Archive Verifier → Reputation Analyzer → Multi-Language Static AST & 3-Layer Decoder → Docker + strace Sandbox & Fake DNS/HTTP Canary Sink → Deterministic Risk Scorer (BR-1..BR-8) → report.html / report.json / sbom.cdx.json + CI Gate`

---

## Key Capabilities

- **Dependency Graph & SBOM (`FR-1`, `FR-5`–`FR-7`):** Parses `package-lock.json` v2/v3, strictly pinned `requirements.txt`, `Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`, and `pom.xml`. Builds iterative cycle-safe dependency graphs (`EC-4`) and valid CycloneDX 1.5 JSON SBOMs with lowercase hex digests.
- **Reputation & Namespace Analysis (`FR-8`–`FR-12`):** True Damerau-Levenshtein typosquatting, Unicode homoglyphs, combosquatting, URL-parsed dependency confusion, release age `<72h`, publisher changes, proxy/tag divergence, and GitHub star/manifest mismatch checks.
- **Static Analysis & 3-Layer Decoder (`FR-13`–`FR-16`):** Python built-in `ast` analysis + JavaScript/Rust/Go/Java/Ruby/PHP static scanning with recursive 3-layer base64/hex literal decoding (`SEC-1`: never executes analyzed code on host).
- **Isolated Docker Sandbox + Fake DNS/HTTP Sink (`FR-17`–`FR-21`, `SEC-2`–`SEC-7`):** Non-root (`10001:10001`), `--cap-drop=ALL`, `no-new-privileges`, `512m` RAM, `1.0` CPU, `128` PIDs, no bind mounts, `--internal` Docker network with `strace` streaming, 120s timeout, orphan cleanup, and fake DNS/HTTP/TLS-probe Sink matching `plain`, `base64`, `hex`, and `url_encoded` canary secrets. On hosts without Docker, safely marks queued packages `incomplete` (`EH-4`, exit `3`).
- **Deterministic Risk Scoring (`BR-1`–`BR-8`):** Single-count signals, 0–100 cap, reputation-only cap at `59` (Medium), forced `100` (Critical, non-allowlistable) on canary leaks and hash mismatches, `<=90`-day integrity-pinned allowlists.
- **60-Case Benchmark (`PERF-8`):** **100.0% detection rate** (`30/30` TP), **0.0% false positive rate** (`0/30` FP), **100.0% F1** across all 7 ecosystems.

---

## Repository Layout

```
├── action.yml                    # Composite GitHub Action (AUTH-6 base-branch config + DR-5 artifacts)
├── pyproject.toml                # Package metadata & `pkgcage` console entrypoint
├── report.schema.json            # Draft 2020-12 JSON Schema for report.json (DR-1)
├── start.ps1                     # Windows one-command launcher (backend :8000 + frontend :5173)
├── backend/
│   ├── cli.py                    # CLI wrapper (`python backend/cli.py ...`)
│   ├── server.py                 # Hardened Python stdlib REST API (:8000)
│   ├── app/
│   │   ├── cache.py              # 24h metadata cache + hash/version-keyed result cache (DR-2)
│   │   ├── cli.py                # `pkgcage scan | benchmark | cleanup`
│   │   ├── config_loader.py      # Zero-dependency `pkgcage.yml` / JSON loader (VR-6)
│   │   ├── fetcher.py            # npm/PyPI/GitHub fetcher, digest check, VR-7/VR-8 safe unpacker
│   │   ├── parsers.py            # 7 lockfile parsers + iterative DFS cycle detection
│   │   ├── pipeline.py           # End-to-end scan orchestrator
│   │   ├── reputation.py         # Typosquatting, homoglyphs, dep confusion, metadata checks
│   │   ├── sandbox_sim.py        # Docker + strace runner, canary planter, orphan cleanup, inert sim
│   │   ├── sink_server.py        # Fake UDP DNS + HTTP + TLS-probe canary sink
│   │   ├── static_analyzer.py    # Python ast + JS/Rust/Go/Java/Ruby/PHP + 3-layer decoder
│   │   ├── scorer.py             # BR-1..BR-8 scorer & exit-code verdict engine
│   │   ├── sbom.py               # CycloneDX 1.5 JSON exporter
│   │   ├── html_exporter.py      # Single-file CSP-hardened offline report.html exporter
│   │   ├── schema_validator.py   # report.schema.json & CycloneDX 1.5 validator
│   │   ├── auth.py / store.py    # PBKDF2-SHA256 auth, RBAC, pkc_ API keys & atomic JSON store
│   │   └── benchmark.py / fixtures.py
│   └── tests/
│       ├── test_pkgcage.py       # 16 core, adversarial evasion, auth & API integration tests
│       └── test_backend_completion.py  # 8 cache, VR-8, sink, strace, CLI, schema & demo tests
├── frontend/                     # ES modules SPA, no build step (:5173). GSAP and Lenis are vendored
├── images/                       # sink.Dockerfile, node.Dockerfile, python.Dockerfile
├── demo/                         # Deterministic 8-scenario harmless synthetic attack showcase
└── docs/                         # BRD.md, ARCHITECTURE.md, SECURITY_MODEL.md
```

---

## Quick Start

### 1. Start the Web Platform
```powershell
# Option A (Windows PowerShell)
.\start.ps1

# Option B (Two terminals)
python backend/server.py   # http://127.0.0.1:8000
node frontend/server.js    # http://127.0.0.1:5173
```
Open **http://127.0.0.1:5173** (Seeded local demo accounts: `maya@pkgcage.local` / `PkgCage!2026`, `security@pkgcage.local` / `Review!2026`).

### 2. Run the CLI
```powershell
python backend/cli.py scan demo/benign/package-lock.json --config demo/pkgcage.yml --no-live-fetch --output-dir pkgcage-report --verbose
python backend/cli.py benchmark
python backend/cli.py cleanup
```

### 3. Run the 8-Scenario Synthetic Demo
```powershell
python demo/run_demo.py
```

### 4. Run All Verification Checks
```powershell
python -m compileall -q backend
python -m unittest discover -s backend/tests -v
python backend/cli.py benchmark
node --check frontend/server.js
```

---

## Documentation Index

- [FINAL_AUDIT.md](FINAL_AUDIT.md) — Complete codebase audit & gap resolution log
- [FINAL_TEST_RESULTS.md](FINAL_TEST_RESULTS.md) — Exact executed tests, passed vs. mocked vs. Linux/Docker-pending checks
- [DEMO_GUIDE.md](DEMO_GUIDE.md) — Step-by-step live judge demonstration (benign, 8 malicious scenarios, Web UI)
- [SETUP_GUIDE.md](SETUP_GUIDE.md) — Local, Docker, and GitHub Actions setup instructions
- [FEATURE_MATRIX.md](FEATURE_MATRIX.md) — PRD/SRS requirements traceability matrix
- [docs/BRD.md](docs/BRD.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)

## License

MIT — see [LICENSE](LICENSE).
