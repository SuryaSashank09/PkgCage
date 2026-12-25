# PkgCage — Setup & Deployment Guide (`docs/guides/SETUP_GUIDE.md`)

---

## 1. Prerequisites

- **Python 3.11+** (tested on Python 3.11.7 and CI Python 3.12)
- **Node.js 20+** (for the separated frontend static server; tested on Node.js v22.21.0)
- **Docker** (optional for Limited Mode static/lockfile UI & CLI scans; **required** for Full Mode live dynamic sandbox execution)
- **Zero third-party pip/npm runtime packages required**

---

## 2. Local Installation & Server Startup

```powershell
git clone https://github.com/SuryaSashank09/PkgCage.git
cd PkgCage
```

### Start Web Platform (Windows)
```powershell
.\start.ps1
```
Or start each server separately:
```powershell
python backend/server.py   # API on http://127.0.0.1:8000
node frontend/server.js    # UI  on http://127.0.0.1:5173
```

### Install CLI (`pkgcage` command)
```bash
pip install -e .
pkgcage --help
```
Or run directly without installing:
```bash
python backend/cli.py scan package-lock.json
```

---

## 3. Building Docker Sandbox Images (Linux / Docker Host)

```bash
docker build -f images/sink.Dockerfile -t pkgcage/sink:latest .
docker build -f images/node.Dockerfile -t pkgcage/node-sandbox:latest .
docker build -f images/python.Dockerfile -t pkgcage/python-sandbox:latest .
```

Verify isolation on the target Linux runner (`AT-7` check):
- Confirm `docker network create --internal` blocks outbound internet IPs and `169.254.169.254` cloud metadata endpoints.
- Confirm `pkgcage cleanup` removes any leftover labeled containers/networks (`EH-7`).

---

## 4. GitHub Actions CI/CD Setup (`AUTH-4`–`AUTH-7`)

1. Copy `.github/workflows/pkgcage-pr.yml` (already included in the repository) to your target repository.
2. Ensure workflow permissions remain `contents: read` and event remains `pull_request` (never `pull_request_target`).
3. Add a `.github/CODEOWNERS` rule requiring Security Reviewer approval for `pkgcage.yml` and `.github/workflows/` (`AUTH-7`).
4. In GitHub **Repository Settings → Branches → Branch protection rules**, require the `PkgCage Dependency Security Gate` status check before merging to `main`.
5. GitHub Actions in this repository (`actions/checkout`, `actions/setup-python`, `actions/setup-node`, `actions/upload-artifact`) are pinned to verified 40-character commit SHAs; keep all external action references SHA-pinned in production environments.
