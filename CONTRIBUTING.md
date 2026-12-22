# Contributing to PkgCage

Thank you for contributing to PkgCage!

## Local Setup

Requirements: **Python 3.12+** and **Node.js 20+**. Zero third-party runtime installs are needed.

```powershell
# Start both backend (:8000) and frontend (:5173)
.\start.ps1
```

## Running Tests & Benchmarks

```powershell
# Backend unit, security, multi-ecosystem parser & API integration tests
python -m unittest discover -s backend/tests -v

# 60-case 7-ecosystem detection/FPR benchmark (must meet PERF-8: >=90% detection, <=5% FPR)
python -c "import sys, json; sys.path.insert(0, 'backend'); from app.benchmark import run_benchmark; r=run_benchmark(); print(json.dumps(r['metrics'])); assert r['metrics']['meets_perf8']"

# Frontend JS syntax check
node --check frontend/server.js frontend/js/app.js frontend/js/views.js frontend/js/public_views.js frontend/js/workspace_extra.js frontend/js/graph.js frontend/js/drawer.js frontend/js/api.js frontend/js/utils.js
```

## Adding Detection Rules or Ecosystems

1. **Never include working malware** — all test/benchmark fixtures must be inert and harmless outside a sandbox.
2. Add popular-package baselines in `backend/app/popular_packages.py` (include benign FP triggers such as native builders, crypto libraries, or official SDKs).
3. Add rules in `backend/app/reputation.py` or `backend/app/static_analyzer.py` and document signal weights in `backend/app/config.py`.
4. Add both a malicious **and** a benign regression case to `backend/app/benchmark.py` and `backend/tests/test_pkgcage.py`.
5. Ensure all dynamic strings rendered in `frontend/` pass through `esc()`.

## Pull Request Checklist

- [ ] No runtime files from `backend/data/` or secrets staged
- [ ] All unit & API integration tests pass
- [ ] Multi-ecosystem benchmark maintains `≥ 90%` detection and `≤ 5%` FPR
- [ ] Zero third-party remote CDNs/fonts added to `frontend/` or `report.html`
