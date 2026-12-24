# Phase 0 inventory

Baseline: commit `f6a722c`, branch `redesign`. Every row must still work after the redesign. "Used by" names the existing file.

## Routes and views

The app is one page with hash routes. Unknown hashes go to `#home`. Workspace routes without a session show the login page.

| Route | Access | View | Controls that must survive |
| --- | --- | --- | --- |
| `#home` | Public | Landing | Nav links, sign in / get started (or open workspace when signed in), 5 preview tabs, links to benchmarks, signup, login, security, docs |
| `#login` | Public | Sign in form | Email, password, show/hide password, submit, inline error, 2 demo account fill buttons, link to signup |
| `#signup` | Public | Register form | Name, organization, email, password with strength meter, show/hide, role select, submit, inline error, link to login |
| `#docs` | Public | CLI exit codes, GitHub Action, REST API table | Static |
| `#security` | Public | Security architecture and limits | Static |
| `#benchmarks` | Public and workspace | Benchmark scorecard | Rerun button, 8 ecosystem chips, 5 outcome chips, confusion matrix, per ecosystem breakdown, 60 case table, empty filter state |
| `#overview` | Workspace | Command center | 3 action buttons, 4 metric buttons that navigate, recent scans table (row and button open), history link, trust zone diagram, empty state |
| `#scanner` | Workspace | Scan input | 4 demo fixtures, file upload (`.json`, `.txt`, 20 MB cap), filename, label, content, `--no-sandbox`, `--offline`, submit, inline validation error with line and field |
| `#report` | Workspace | Scan report | 3 exports (HTML, JSON, SBOM), clean run notice, 7 count filters, 7 chips, search, package table, row opens evidence drawer, no scan state |
| `#report` graph | Workspace | Dependency graph | All / flagged / direct modes, zoom in, zoom out, fit, drag to pan, click or Enter/Space on a node, path readout with clear, cycle and unknown parent edges, empty state |
| `#history` | Workspace | Scan history and diff | Base and head selects, compare, diff result (added, removed, changed, none, same scan warning, error), open, delete with confirm, under two scans state |
| `#sandbox` | Workspace | Sandbox evidence | Mode banner (simulation or Docker), trust zones, canary table, sink log table, package select, trace list, empty states |
| `#policy` | Workspace | Policy and allowlist | Threshold, private patterns, allow incomplete, save; allowlist form (ecosystem, name, version, integrity, reason, approver, expiry up to 90 days); remove with confirm; scoring rules table; errors |
| `#lab` | Workspace | Static and name lab | Name check form (7 ecosystems) with result; code form (7 languages) with sample buttons, decoded layers, findings; errors |
| `#team` | Workspace | Members and audit log | Members table, audit table, loading, error |
| `#account` | Workspace | Profile, password, API keys | Profile save, sign out, password change with error, key create (shown once), revoke with confirm, empty state |

## Shared pieces

| Piece | Behavior to keep |
| --- | --- |
| Evidence drawer | Opens from table or graph. Focus trap, Escape, backdrop and button close, focus returns to the trigger, background inert. Shows score proof, allowlist state, incomplete reason, action, dependency path, highlight in graph, findings with snippets and decoded layers, trace, canaries, metadata, allowlist form (score 30+ with an integrity hash, never for canary leak or hash mismatch) |
| Workspace shell | Sidebar with 10 sections and public site link, account button, API status, active scan select, new scan button, mobile menu with overlay |
| Feedback | Toast, screen reader live region, skip link, backend offline screen |

## API calls

Base is `http://<host>:8000`. JSON in and out. The session token goes in `Authorization: Bearer`. Client timeout is 30 s.

| Method and path | Payload | Used by |
| --- | --- | --- |
| `GET /api/v1/health` | none | boot |
| `GET /api/v1/ecosystems` | none | boot, landing |
| `GET /api/v1/benchmarks` | none | boot, benchmarks |
| `GET /api/v1/fixtures` | none | boot, scanner, lab |
| `POST /api/v1/auth/register` | `name, org, email, password, role` | signup |
| `POST /api/v1/auth/login` | `email, password` | login |
| `POST /api/v1/auth/logout` | `{}` | account |
| `GET /api/v1/auth/me` | none, bearer | boot, account |
| `PUT /api/v1/auth/profile` | `name, org`, bearer | account |
| `POST /api/v1/auth/password` | `current_password, new_password`, bearer | account |
| `POST /api/v1/auth/api-keys` | `label`, bearer | account |
| `DELETE /api/v1/auth/api-keys/<id>` | none, bearer | account |
| `GET /api/v1/team`, `GET /api/v1/audit` | none, bearer | team |
| `GET /api/v1/scans` | none | shell, history |
| `POST /api/v1/scans` | `fixture_id` or `filename, content, label`; plus `no_sandbox, offline` | scanner |
| `GET /api/v1/scans/<id>` | none | report |
| `DELETE /api/v1/scans/<id>` | none | history |
| `GET /api/v1/scans/diff?base=&head=` | query | history |
| `GET /api/v1/scans/<id>/export/<json, sbom, html>` | none | report |
| `POST /api/v1/analyze/snippet` | `language, filename, code` | lab |
| `GET /api/v1/analyze/typosquat?ecosystem=&name=` | query | lab |
| `GET /api/v1/policy`, `PUT /api/v1/policy` | full policy | policy |
| `POST /api/v1/policy/allowlist` | `ecosystem, name, version, integrity, reason, approver, expiry` | policy, drawer |
| `DELETE /api/v1/policy/allowlist/<index>` | none | policy |

## Security constraints

- Frontend CSP, sent by `frontend/server.js` and repeated in `index.html`: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' http://127.0.0.1:8000 http://localhost:8000; base-uri 'none'; form-action 'none'`, plus `frame-ancestors 'none'` in the header. Fonts must come from the same origin.
- Every dynamic string goes through `esc()`.
- The API allows 120 requests a minute for each IP and accepts only listed origins on ports 5173 and 8000.

## Recorded sandbox run

Source: `e2e.log` from GitHub Actions run [51513372938](https://github.com/SuryaSashank09/PkgCage/actions/runs/51513372938), 24 Dec 2026, on commit `f6a722c`. Copied verbatim:

```text
=== npm-malicious-postinstall (expected=malicious) ===
run_status: completed | incomplete_reason: None
events (1):
  {"t_ms": 776, "pid": 1, "syscall": "execve", "detail": "/usr/bin/sh [\"sh\", \"-c\", \"npm install --offline --no-audit\"...]", "flag": "warn"}
canary_hits (1):
  {"timestamp_ms": 2096, "package_id": "npm:pkgcage-e2e-mal-npm@1.0.0", "protocol": "HTTP", "destination": "collector.invalid/collect", "detail": "POST /collect (36 bytes)", "canary_match": true, "action": "recorded_and_dropped", "encoding": "plain", "canary_name": "AWS_SECRET_ACCESS_KEY"}
findings: [{"rule_id": "SBX-CANARY-LEAK", "signal_key": "canary_leak", "points": 100}]
result: PASS (detected=True)
```

What this log does and does not show:

- It does not contain an event for reading the key. The test package reads an environment variable, which makes no system call to trace. The proof is that the planted value arrived at the sink.
- It does not contain a scan verdict. `result: PASS` means the test passed. A FAIL verdict follows from the scoring rule that sets a canary leak to 100.
- The two timestamps come from different clocks, so no elapsed time may be calculated from them.

## Baseline checks

- Backend unit tests pass. All frontend modules pass `node --check`.
- All 16 views render at 1440 and 360 px. The only console error is a missing `favicon.ico`.
