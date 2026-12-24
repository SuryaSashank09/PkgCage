# PkgCage — Requirements & Feature Matrix (`FEATURE_MATRIX.md`)

| Req ID | Capability | Implementation | Status |
| --- | --- | --- | --- |
| `FR-1`, `FR-5` | Parse `package-lock.json` v2/v3 & pinned `requirements.txt` (+ 5 extra ecosystems) | `backend/app/parsers.py` | Verified (`unittest`) |
| `FR-2`–`FR-4` | CLI options (`--config`, `--fail-on`, `--output-dir`, `--no-sandbox`, `--offline`), exit codes `0`–`3` | `backend/app/cli.py`, `backend/app/config_loader.py` | Verified (`unittest`) |
| `FR-6` | CycloneDX 1.5 JSON SBOM with hex hashes & encoded `purl`s | `backend/app/sbom.py`, `backend/app/schema_validator.py` | Verified (`unittest`) |
| `FR-7` | Dependency paths from root (`unknown` fallback + PyPI `requires_dist`) | `backend/app/parsers.py`, `backend/app/pipeline.py` | Verified (`unittest`) |
| `FR-8`–`FR-12` | True DL typosquatting, homoglyphs, combosquats, release age, publisher change, starjacking, dep confusion | `backend/app/reputation.py`, `backend/app/fetcher.py` | Verified (`unittest`, mocked HTTP for live APIs) |
| `FR-13`–`FR-16` | Non-executing Python `ast` + JS + 5 languages, 3-layer b64/hex decode, `<=200` char snippets | `backend/app/static_analyzer.py` | Verified (`unittest`, regex JS fallback without `@babel/parser`) |
| `FR-17`–`FR-21` | Sandbox queue, install+import, `strace` parser, canary planting, 4-encoding Sink matching | `backend/app/sandbox_sim.py`, `backend/app/sink_server.py`, `images/*.Dockerfile` | Sink/strace verified locally; live Docker run requires Linux/Docker host |
| `FR-22`–`FR-24` | `report.html` (offline CSP), `report.json` (`report.schema.json`), `sbom.cdx.json`, GitHub Action + summary | `backend/app/html_exporter.py`, `action.yml`, `.github/workflows/pkgcage-pr.yml` | Reports & summary verified locally; Action workflow requires GitHub runner |
| `BR-1`–`BR-8` | Single-count scoring, thresholds, BR-3 cap `59`, BR-5 incomplete gate, BR-6 `<=90d` allowlist, BR-8 lock | `backend/app/scorer.py`, `backend/app/validation.py` | Verified (`unittest`) |
| `VR-1`–`VR-8` | File size/encoding, 1000-dep cap, `==` pin check, VR-4 incomplete, VR-6 config validation, VR-7/VR-8 archive safety | `backend/app/validation.py`, `backend/app/fetcher.py` | Verified (`unittest`) |
| `SEC-1`–`SEC-10` | No host execution, hardened container flags, internal net, CSP escaping, control-char strip | `backend/app/sandbox_sim.py`, `backend/app/html_exporter.py`, `backend/server.py` | Host/CSP/sanitization verified; container isolation requires Linux/Docker host |
| `PERF-8` | `>=90%` detection, `<=5%` FPR on benchmark corpus | `backend/app/benchmark.py` | Verified (`100.0%` detection, `0.0%` FPR across 60 cases) |
