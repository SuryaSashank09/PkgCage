# System Architecture Document — PkgCage

## 1. Architectural Overview

PkgCage separates **data-only host analysis** from **isolated container execution** and provides a unified scanning pipeline (`backend/app/pipeline.py`) consumed by both the CLI (`backend/cli.py`), GitHub Action (`action.yml`), and separated Web Platform (`backend/server.py` + `frontend/`).

```
Lockfile ──► [1. Lockfile Parser] ──► Dependency Graph + CycloneDX 1.5 SBOM
                   │
                   ▼
             [2. Fetcher & Cache] ──► Digest Check + Safe Unpack (VR-7 / VR-8)
                   │
                   ▼
             [3. Reputation Analyzer] ──► DL Typosquat, Homoglyph, Dep Confusion
                   │
                   ▼
             [4. Static AST Analyzer] ──► Python ast + JS/Multi-lang + 3-Layer Decode
                   │
                   ▼ (queued: install script or prior findings)
             [5. Docker Sandbox + Sink] ──► Non-root strace + Canary DNS/HTTP Sink
                   │
                   ▼
             [6. Deterministic Scorer] ──► BR-1..BR-8 Verdict (exit 0/1/2/3)
                   │
                   ▼
             [7. Reporter] ──► report.json + report.html (CSP) + sbom.cdx.json
```

## 2. Core Modules

- **Parsers (`backend/app/parsers.py`):** Supports `package-lock.json` v2/v3, pinned `requirements.txt`, `Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`, and `pom.xml` with iterative DFS cycle detection (`EC-4`).
- **Cache (`backend/app/cache.py`):** File-backed JSON cache under `~/.cache/pkgcage/` (24h metadata TTL; archive-hash + tool/rules-version keyed results).
- **Fetcher (`backend/app/fetcher.py`):** Queries npm, PyPI, and GitHub APIs (15s timeout, 2 retries), verifies integrity hashes, and performs pre-extraction `VR-7`/`VR-8` checks before writing files.
- **Static Analyzer (`backend/app/static_analyzer.py`):** Non-executing Python `ast` walker + JS/Rust/Go/Java/Ruby/PHP scanner + 3-layer base64/hex decoder.
- **Sandbox & Sink (`backend/app/sandbox_sim.py`, `backend/app/sink_server.py`):** Isolated `--internal` Docker network connecting one non-root sandbox container (`strace`) to the fake DNS/HTTP/TLS Sink container; falls back to `incomplete` (`EH-4`) when Docker is unavailable.
- **Scorer & Exporters (`backend/app/scorer.py`, `backend/app/sbom.py`, `backend/app/html_exporter.py`):** Deterministic `BR-1`..`BR-8` engine, CycloneDX 1.5 exporter, and single-file offline `report.html`.
- **Web Platform (`backend/server.py`, `frontend/`):** Python stdlib REST API (`:8000`) + zero-CDN ES Modules SPA (`:5173`).

## 3. Technology Stack

- **Backend & CLI:** Python 3.11+ standard library (zero external runtime dependencies)
- **Frontend:** Vanilla ES Modules + HTML/CSS + inline SVG dependency graph (Node.js stdlib static server)
- **Sandbox Images:** `python:3.12-slim-bookworm` + `node:22-bookworm-slim` with `strace` (`images/*.Dockerfile`)
- **CI/CD:** GitHub Actions composite action (`action.yml`)
