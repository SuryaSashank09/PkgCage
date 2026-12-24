# PkgCage — Final Test & Verification Results (`FINAL_TEST_RESULTS.md`)

**Verification Date:** 2026-12-23  
**Host Environment:** Windows 11 (`Python 3.11.7`, `Node.js v22.21.0`, Docker CLI **not installed** on host)

---

## 1. Passed Checks (Directly Executed After Final Code Edit)

| Check / Suite | Command | Result | Scope & Notes |
| --- | --- | --- | --- |
| Python bytecode compile | `python -m compileall -q backend` | **PASSED** (exit `0`) | All backend modules & tests compiled cleanly |
| Full backend unit & integration suite | `python -m unittest discover -s backend/tests -v` | **PASSED** (`24/24` tests, `4.780s`) | Zero failures, zero skipped assertions |
| 60-case multi-ecosystem benchmark (`PERF-8`) | `python backend/cli.py benchmark` | **PASSED** (exit `0`) | `TP=30`, `TN=30`, `FP=0`, `FN=0`, Detection `100.0%`, FPR `0.0%`, F1 `100.0%` |
| Frontend JS syntax validation | `node --check frontend/server.js` + all `frontend/js/*.js` | **PASSED** (exit `0`) | Verified `server.js` and all 8 frontend ES modules |
| 8-scenario deterministic demo suite | `python demo/run_demo.py` | **PASSED** | Benign `PASS (exit 0)`, Malicious npm `FAIL (exit 1)`, Malicious PyPI `FAIL (exit 1)`; all 3 reports passed `report.schema.json` & CycloneDX 1.5 validation |
| CLI benign scan (`VR-1`, `FR-22`) | `python backend/cli.py scan demo/benign/package-lock.json --config demo/pkgcage.yml --no-live-fetch --output-dir demo/out/cli-benign` | **PASSED** (exit `0`) | Generated `report.json`, `report.html`, `sbom.cdx.json` passing schema validation |
| Live HTTP backend + frontend integration probe | Started `backend/server.py` (`:8000`) & `frontend/server.js` (`:5173`) | **PASSED** | Verified `GET /`, `GET /js/app.js`, `GET /api/v1/health`, `POST /api/v1/scans` (`demo-pypi-import` -> `FAIL`), `GET /export/{json,sbom,html}`, `DELETE /api/v1/scans/<id>` |

---

## 2. Tests Using Controlled Local Mocks / Real Localhost Sockets

To remain deterministic and safe (`SEC-1` / offline test isolation), the following tests in `backend/tests/test_backend_completion.py` and `demo/run_demo.py` used controlled inputs instead of public internet registries:
- **`test_live_fetch_pipeline_static_unpack_and_cache_reuse`**: Patched `app.fetcher._http_get_bytes` to serve in-memory `.tgz` archives, npm packument JSON, and GitHub repo JSON (`5200` stars). Archive hashing, `VR-8` safe extraction, static AST/JS analysis, reputation checks, and disk caching all ran with real file I/O.
- **`test_auth3_token_never_sent_to_registries`**: Patched `app.fetcher.urlopen` to inspect outgoing HTTP headers and verify `GITHUB_TOKEN` is stripped for `registry.npmjs.org` and sent only to `api.github.com`.
- **`test_sink_dns_http_canary_detection_and_strace_parser` & `demo/run_demo.py`**: Ran **real UDP DNS and HTTP servers** (`start_sink_services` on `127.0.0.1` ephemeral ports) receiving real UDP DNS packets and HTTP POST requests containing hex/base64 canary tokens; `strace` lines were tested via `parse_strace_line`.

---

## 3. Failed Checks

- **None** in the final run (`0` failures, `0` errors).

---

## 4. Skipped Checks

- **None** (`0` skipped tests in `unittest`).

---

## 5. Requires Linux / Docker Host Verification (Not Executed on Windows Host)

Because `docker` is not installed on this Windows machine, the following controls were implemented and code-reviewed, **not** executed in a live Linux Docker daemon:
1. Building `images/sink.Dockerfile`, `images/node.Dockerfile`, and `images/python.Dockerfile`.
2. `AT-5` / `AT-6` / `AT-7` / `AT-12` / `AT-13`: Live container execution via `run_docker_sandbox()` in `backend/app/sandbox_sim.py` (including verifying inside a real `--internal` Docker network on `ubuntu-latest` that external IPs, host services, and cloud metadata `169.254.169.254` are unreachable).
3. Live `strace -f -tt` process/file/network capture from inside a non-root container (`uid 10001`) and `120s` container kill enforcement.
4. GitHub Actions pull-request workflow execution on GitHub-hosted `ubuntu-latest` runners (`.github/workflows/pkgcage-pr.yml` and `./action.yml`).
