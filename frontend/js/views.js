/**
 * Modular View Renderers for the PkgCage Full Web Platform.
 * Every view strictly escapes untrusted content via esc() (SEC-8) and uses live ctx.rerender().
 */

import { api, downloadExport } from "./api.js";
import { openPackageDrawer } from "./drawer.js";
import { mountGraph } from "./graph.js";
import {
  RULE_SPECS,
  computeCounts,
  esc,
  fmtDate,
  fmtDuration,
  pkgBadgesHtml,
  sevColorVar,
  showToast,
  verdictBadgeHtml,
} from "./utils.js";

const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
const safeSev = s => (["critical", "high", "medium", "low"].includes(s) ? s : "low");
const safeFlag = f => (["normal", "warn", "critical"].includes(f) ? f : "normal");
const clampScore = n => Math.max(0, Math.min(100, Number(n) || 0));

function utcDateOffset(days) {
  return new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
}

function trustZonesSvg() {
  return `
  <svg viewBox="0 0 920 210" width="100%" style="max-width:920px;display:block;margin:0 auto" role="img" aria-label="PkgCage three trust zones: Host CLI, Sandbox container, and fake DNS/HTTP Sink on an internal Docker network">
    <defs>
      <marker id="tz-a" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 1L10 5L0 9z" fill="#64748b"/></marker>
      <marker id="tz-c" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 1L10 5L0 9z" fill="#f87171"/></marker>
    </defs>
    <rect x="14" y="38" width="146" height="128" rx="10" fill="#152036" stroke="#3b5075" stroke-width="1.5"/>
    <text x="87" y="62" text-anchor="middle" fill="#94a3b8" font-size="10.5" font-weight="700">PUBLIC APIS</text>
    <text x="87" y="88" text-anchor="middle" fill="#f8fafc" font-size="12.5" font-weight="600">npm Registry</text>
    <text x="87" y="110" text-anchor="middle" fill="#f8fafc" font-size="12.5" font-weight="600">PyPI JSON API</text>
    <text x="87" y="132" text-anchor="middle" fill="#f8fafc" font-size="12.5" font-weight="600">GitHub REST API</text>
    <text x="87" y="152" text-anchor="middle" fill="#64748b" font-size="10">No telemetry (DR-3)</text>

    <rect x="200" y="20" width="230" height="164" rx="10" fill="#11192b" stroke="#38bdf8" stroke-width="1.5"/>
    <text x="315" y="44" text-anchor="middle" fill="#38bdf8" font-size="10.5" font-weight="700">ZONE 1 · HOST / BACKEND</text>
    <text x="315" y="68" text-anchor="middle" fill="#f8fafc" font-size="12">Parser &amp; Hash Checker</text>
    <text x="315" y="90" text-anchor="middle" fill="#f8fafc" font-size="12">Reputation + Python ast</text>
    <text x="315" y="112" text-anchor="middle" fill="#f8fafc" font-size="12">Sandbox Runner &amp; Canaries</text>
    <text x="315" y="134" text-anchor="middle" fill="#f8fafc" font-size="12">Scorer (BR-1..8) &amp; SBOM</text>
    <rect x="220" y="148" width="190" height="24" rx="5" fill="rgba(56,189,248,0.12)" stroke="rgba(56,189,248,0.35)"/>
    <text x="315" y="164" text-anchor="middle" fill="#bae6fd" font-size="10.5">Never executes package code</text>

    <rect x="470" y="12" width="436" height="184" rx="12" fill="rgba(239,68,68,0.04)" stroke="#f87171" stroke-width="1.5" stroke-dasharray="6 4"/>
    <text x="688" y="32" text-anchor="middle" fill="#f87171" font-size="10.5" font-weight="700">INTERNAL DOCKER NETWORK · NO INTERNET ROUTE</text>

    <rect x="490" y="48" width="196" height="132" rx="10" fill="#152036" stroke="#fb923c" stroke-width="1.5"/>
    <text x="588" y="70" text-anchor="middle" fill="#fb923c" font-size="10.5" font-weight="700">ZONE 2 · SANDBOX</text>
    <text x="588" y="93" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">1 Package + strace</text>
    <text x="588" y="114" text-anchor="middle" fill="#94a3b8" font-size="11">non-root · cap_drop=ALL</text>
    <text x="588" y="132" text-anchor="middle" fill="#94a3b8" font-size="11">512 MB · 1 CPU · 128 PIDs</text>
    <text x="588" y="150" text-anchor="middle" fill="#94a3b8" font-size="11">no bind mounts · 120s max</text>
    <text x="588" y="168" text-anchor="middle" fill="#cbd5e1" font-size="10.5">Canaries: env, .env, .aws</text>

    <rect x="724" y="48" width="162" height="132" rx="10" fill="#152036" stroke="#4ade80" stroke-width="1.5"/>
    <text x="805" y="70" text-anchor="middle" fill="#4ade80" font-size="10.5" font-weight="700">ZONE 3 · SINK</text>
    <text x="805" y="94" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">Fake DNS &amp; HTTP</text>
    <text x="805" y="116" text-anchor="middle" fill="#94a3b8" font-size="11">dnslib + http.server</text>
    <text x="805" y="134" text-anchor="middle" fill="#94a3b8" font-size="11">plain / b64 / hex / url</text>
    <text x="805" y="152" text-anchor="middle" fill="#94a3b8" font-size="11">Canary matcher</text>
    <text x="805" y="169" text-anchor="middle" fill="#86efac" font-size="10.5">Forwards nothing</text>

    <line x1="160" y1="102" x2="198" y2="102" stroke="#64748b" stroke-width="1.8" marker-end="url(#tz-a)"/>
    <line x1="430" y1="84" x2="488" y2="84" stroke="#64748b" stroke-width="1.8" marker-end="url(#tz-a)"/>
    <line x1="488" y1="140" x2="430" y2="140" stroke="#f87171" stroke-width="1.8" marker-end="url(#tz-c)"/>
    <line x1="686" y1="114" x2="722" y2="114" stroke="#f87171" stroke-width="1.8" marker-end="url(#tz-c)"/>
  </svg>`;
}

// 1. Command Center
export function renderOverview(root, ctx) {
  const { health, scans, activeReport, navigate, openScan } = ctx;
  const totalScans = scans.length;
  const failedScans = scans.filter(s => s.verdict === "FAIL").length;
  const passedScans = scans.filter(s => s.verdict === "PASS").length;
  const activeCrit = activeReport ? computeCounts(activeReport).critical : 0;

  root.innerHTML = `
    <div class="stack">
      <section class="hero-banner">
        <div>
          <span class="badge b-allowlisted mono" style="margin-bottom:8px">Zero-CVE Behavioral Gate · npm &amp; PyPI</span>
          <h2 class="hero-title">Catch malicious install &amp; import behavior before it ships</h2>
          <p class="hero-desc">
            PkgCage validates lockfiles, flags typosquats and dependency confusion, decodes multi-layer obfuscated payloads statically,
            traces risky packages in isolated containers with planted canary secrets, and gates CI with deterministic rules.
          </p>
        </div>
        <div class="hero-actions">
          <button type="button" class="btn btn-primary" id="ov-go-scanner">Run a Lockfile Scan</button>
          <button type="button" class="btn" id="ov-go-report">Inspect Active Report</button>
          <button type="button" class="btn" id="ov-go-lab">Static AST Lab</button>
        </div>
      </section>

      <section class="kpi-grid" aria-label="Platform metrics">
        <button type="button" class="kpi-card" data-nav="history">
          <span class="kpi-label">Stored Scans</span>
          <span class="kpi-value">${esc(totalScans)}</span>
          <span class="kpi-foot">${esc(failedScans)} fail · ${esc(passedScans)} pass</span>
        </button>
        <button type="button" class="kpi-card" data-nav="report">
          <span class="kpi-label">Active Critical</span>
          <span class="kpi-value c-crit">${esc(activeCrit)}</span>
          <span class="kpi-foot">${esc(activeReport ? activeReport.scan.project_name : "No active scan")}</span>
        </button>
        <button type="button" class="kpi-card" data-nav="sandbox">
          <span class="kpi-label">Host Sandbox</span>
          <span class="kpi-value mono" style="font-size:17px;padding-top:5px">${esc(health?.docker?.available ? "DOCKER" : "SIMULATION")}</span>
          <span class="kpi-foot">${esc(health?.docker?.available ? "Isolated containers ready" : "Host execution blocked (SEC-1)")}</span>
        </button>
        <button type="button" class="kpi-card" data-nav="policy">
          <span class="kpi-label">Current Policy</span>
          <span class="kpi-value mono" style="font-size:20px;padding-top:4px">${esc((ctx.policy?.threshold || "high").toUpperCase())}</span>
          <span class="kpi-foot">${esc((ctx.policy?.allowlist || []).length)} allowlist rule(s) · applies to new scans</span>
        </button>
      </section>

      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Recent Lockfile Scans</h2>
            <div class="panel-sub">Persisted in backend/data/scans/ (atomic JSON store, no external DB server)</div>
          </div>
          <button type="button" class="btn btn-sm" data-nav="history">Compare / History &rarr;</button>
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>Scan / Project</th><th>Format</th><th>Verdict</th><th>Packages</th><th>Severity Breakdown</th><th>Action</th></tr>
            </thead>
            <tbody>
              ${scans.length ? scans.slice(0, 6).map(s => `
                <tr class="clickable" data-open-scan="${esc(s.scan_id)}">
                  <td>
                    <div class="pkg-name">${esc(s.snapshot_label)}</div>
                    <div class="sub-text mono">${esc(s.scan_id)} · ${esc(fmtDate(s.started_at))}</div>
                  </td>
                  <td class="mono" style="font-size:12px">${esc(s.lockfile_format)}</td>
                  <td><span class="badge ${s.verdict === "FAIL" ? "b-critical" : s.verdict === "PASS" ? "b-low" : "b-incomplete"}">${esc(s.verdict)} (exit ${esc(s.exit_code)})</span></td>
                  <td class="mono">${esc(s.total_packages)}</td>
                  <td>
                    <div class="badge-row">
                      ${s.counts?.critical ? `<span class="badge b-critical">C:${esc(s.counts.critical)}</span>` : ""}
                      ${s.counts?.high ? `<span class="badge b-high">H:${esc(s.counts.high)}</span>` : ""}
                      ${s.counts?.medium ? `<span class="badge b-medium">M:${esc(s.counts.medium)}</span>` : ""}
                      <span class="badge b-low">L:${esc(s.counts?.low ?? 0)}</span>
                      ${s.counts?.incomplete ? `<span class="badge b-incomplete">Inc:${esc(s.counts.incomplete)}</span>` : ""}
                    </div>
                  </td>
                  <td><button type="button" class="btn btn-sm" aria-label="Open scan ${esc(s.snapshot_label)}">Open</button></td>
                </tr>
              `).join("") : `<tr><td colspan="6" class="empty-state">No scans stored yet. Launch a scan in <strong>Scanner Studio</strong>.</td></tr>`}
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Architecture: Three Trust Zones</h2>
            <div class="panel-sub">Strictly separated backend (Python API) &amp; frontend (zero-CDN ES modules)</div>
          </div>
          <span class="badge b-neutral mono">SEC-1 &ndash; SEC-10</span>
        </div>
        <div class="panel-body" style="background:#09101f">${trustZonesSvg()}</div>
      </section>
    </div>
  `;

  root.querySelector("#ov-go-scanner").addEventListener("click", () => navigate("scanner"));
  root.querySelector("#ov-go-report").addEventListener("click", () => navigate("report"));
  root.querySelector("#ov-go-lab").addEventListener("click", () => navigate("lab"));
  root.querySelectorAll("[data-nav]").forEach(el => el.addEventListener("click", () => navigate(el.getAttribute("data-nav"))));
  root.querySelectorAll("[data-open-scan]").forEach(tr =>
    tr.addEventListener("click", () => openScan(tr.getAttribute("data-open-scan"), "report"))
  );
}

// 2. Scanner Studio
export function renderScanner(root, ctx) {
  const fixtures = ctx.fixtures || [];
  let activeFixtureId = null;

  root.innerHTML = `
    <div class="stack">
      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Inert Demo Fixtures (PRD Demo Plan &amp; Acceptance Criteria)</h2>
            <div class="panel-sub">Selecting a fixture runs the trusted built-in inert scenario; manual uploads ignore fixture metadata (C1).</div>
          </div>
        </div>
        <div class="panel-body">
          <div class="grid-2">
            ${fixtures.map(fx => `
              <button type="button" class="fixture-card" data-fixture-id="${esc(fx.id)}">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
                  <strong>${esc(fx.label)}</strong>
                  <span class="badge b-neutral mono">${esc(fx.ecosystem)}</span>
                </div>
                <p>${esc(fx.description)}</p>
              </button>
            `).join("")}
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Upload or Paste Lockfile</h2>
            <div class="panel-sub">Accepts <code>package-lock.json</code> (v2/v3) and pinned <code>requirements.txt</code> (VR-1..VR-4, max 20 MB)</div>
          </div>
          <div>
            <input id="lockfile-upload" type="file" accept=".json,.txt" hidden>
            <button type="button" class="btn btn-sm" id="upload-btn">Upload Local File</button>
          </div>
        </div>
        <form id="scan-form" class="panel-body stack" style="gap:12px">
          <div class="form-row">
            <div class="field">
              <label for="sf-filename">Filename</label>
              <input id="sf-filename" class="input-text mono" value="package-lock.json" required>
            </div>
            <div class="field">
              <label for="sf-label">Scan Label (optional)</label>
              <input id="sf-label" class="input-text" placeholder="e.g. PR #43 · Dependency update">
            </div>
            <div class="field" style="justify-content:flex-end">
              <div style="display:flex;gap:14px;padding-bottom:6px;flex-wrap:wrap">
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer"><input id="sf-nosbx" type="checkbox"> <code>--no-sandbox</code></label>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer"><input id="sf-offline" type="checkbox"> <code>--offline</code></label>
              </div>
            </div>
          </div>
          <div class="field">
            <label for="sf-content">Lockfile Content</label>
            <textarea id="sf-content" class="input-textarea" required placeholder='Paste package-lock.json v2/v3 JSON or pinned requirements.txt (pkg==1.2.3)...'></textarea>
          </div>
          <div id="scan-error" class="card card-crit" hidden role="alert"></div>
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <button type="submit" class="btn btn-primary" id="run-scan-btn">Run PkgCage Scan</button>
            <span class="sub-text">Files are parsed as pure data; no package code executes on the host (SEC-1).</span>
          </div>
        </form>
      </section>
    </div>
  `;

  const errBox = root.querySelector("#scan-error");
  const contentEl = root.querySelector("#sf-content");
  const nameEl = root.querySelector("#sf-filename");
  const labelEl = root.querySelector("#sf-label");

  if (fixtures[0]) {
    activeFixtureId = fixtures[0].id;
    nameEl.value = fixtures[0].filename;
    labelEl.value = fixtures[0].label;
    contentEl.value = fixtures[0].content;
  }

  contentEl.addEventListener("input", () => {
    activeFixtureId = null; // Manual edits run as untrusted user input
    errBox.hidden = true;
  });

  root.querySelectorAll("[data-fixture-id]").forEach(btn => {
    btn.addEventListener("click", () => {
      const fx = fixtures.find(f => f.id === btn.getAttribute("data-fixture-id"));
      if (!fx) return;
      activeFixtureId = fx.id;
      errBox.hidden = true;
      nameEl.value = fx.filename;
      labelEl.value = fx.label;
      contentEl.value = fx.content;
      showToast(`Loaded fixture: ${fx.label}`);
    });
  });

  root.querySelector("#upload-btn").addEventListener("click", () => root.querySelector("#lockfile-upload").click());
  root.querySelector("#lockfile-upload").addEventListener("change", e => {
    const file = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      errBox.hidden = false;
      errBox.innerHTML = `<strong>File exceeds 20 MB limit (VR-1)</strong><div class="sub-text" style="color:#fecaca;margin-top:4px">${esc(file.name)} is ${(file.size / 1048576).toFixed(1)} MB.</div>`;
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      activeFixtureId = null;
      errBox.hidden = true;
      nameEl.value = file.name;
      labelEl.value = "";
      contentEl.value = String(reader.result);
      showToast(`Loaded ${file.name}`);
    };
    reader.onerror = () => {
      errBox.hidden = false;
      errBox.textContent = `Could not read ${file.name}.`;
    };
    reader.readAsText(file);
  });

  root.querySelector("#scan-form").addEventListener("submit", async e => {
    e.preventDefault();
    const submitBtn = root.querySelector("#run-scan-btn");
    errBox.hidden = true;
    const rawContent = contentEl.value;
    if (!rawContent.trim()) {
      errBox.hidden = false;
      errBox.textContent = "Lockfile content cannot be empty.";
      return;
    }
    submitBtn.disabled = true;
    submitBtn.textContent = "Scanning...";
    try {
      const payload = activeFixtureId
        ? {
            fixture_id: activeFixtureId,
            no_sandbox: root.querySelector("#sf-nosbx").checked,
            offline: root.querySelector("#sf-offline").checked,
          }
        : {
            filename: nameEl.value.trim(),
            label: labelEl.value.trim() || undefined,
            content: rawContent,
            no_sandbox: root.querySelector("#sf-nosbx").checked,
            offline: root.querySelector("#sf-offline").checked,
          };
      const result = await api.createScan(payload);
      await ctx.refreshScans(result.scan.scan_id);
      showToast(`Scan complete: ${result.scan.verdict} (exit ${result.scan.exit_code})`);
      ctx.navigate("report");
    } catch (err) {
      errBox.hidden = false;
      const isValidation = err.status === 400;
      const meta = [
        err.payload?.line ? `Line ${err.payload.line}` : null,
        err.payload?.field ? `Field: ${err.payload.field}` : null,
      ].filter(Boolean).join(" · ");
      errBox.innerHTML = `<strong>${isValidation ? "Validation Error (exit code 2)" : "Scan Request Failed"}</strong>
        <div class="sub-text" style="color:#fecaca;margin-top:4px">${esc(err.message)}${meta ? ` <span class="mono">(${esc(meta)})</span>` : ""}</div>`;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Run PkgCage Scan";
    }
  });
}

// 3. Report Explorer
export function renderReport(root, ctx) {
  const report = ctx.activeReport;
  if (!report) {
    root.innerHTML = `<div class="panel empty-state">No scan selected. Run a scan in <strong>Scanner Studio</strong>.</div>`;
    return;
  }
  const c = computeCounts(report);
  const s = report.scan;
  const vCls = s.verdict === "FAIL" ? "fail" : s.verdict === "PASS" ? "pass" : "incomplete";

  // Pre-index findings by package_id so search matches rules, titles, snippets, and decoded layers!
  const findingTextByPkg = new Map();
  for (const f of report.findings || []) {
    const prev = findingTextByPkg.get(f.package_id) || "";
    const parts = [
      f.rule_id,
      f.title,
      f.evidence?.summary,
      f.evidence?.snippet,
      ...(f.evidence?.decoded_layers || []),
    ].filter(Boolean).join(" ");
    findingTextByPkg.set(f.package_id, `${prev} ${parts}`.toLowerCase());
  }

  let sevFilter = "all";
  let search = "";

  root.innerHTML = `
    <div class="stack">
      <section class="verdict-card ${vCls}">
        <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:14px;align-items:flex-start">
          <div style="display:flex;gap:14px;align-items:center;flex:1 1 360px">
            ${verdictBadgeHtml(s.verdict, s.exit_code)}
            <div>
              <h2 style="margin:0;font-size:17px">${esc(report.snapshot_label || s.project_name)}</h2>
              <p class="sub-text" style="margin:4px 0 0">${esc(report.snapshot_description || "")}</p>
            </div>
          </div>
          <div class="badge-row">
            <button type="button" class="btn btn-sm" data-export="html">Offline report.html</button>
            <button type="button" class="btn btn-sm" data-export="json">report.json</button>
            <button type="button" class="btn btn-sm" data-export="sbom">sbom.cdx.json</button>
          </div>
        </div>
        <div class="kv-grid" style="padding-top:10px;border-top:1px solid var(--border);grid-template-columns:repeat(auto-fit,minmax(170px,1fr))">
          <div><div class="kpi-label">Scan ID</div><div class="mono" style="font-size:12px">${esc(s.scan_id)}</div></div>
          <div><div class="kpi-label">Lockfile</div><div class="mono" style="font-size:12px">${esc(s.lockfile_format)}</div></div>
          <div><div class="kpi-label">Threshold</div><div class="mono" style="font-size:12px">${esc((s.threshold || "high").toUpperCase())} (${esc(s.threshold_score ?? 60)}+)</div></div>
          <div><div class="kpi-label">Duration / Cache</div><div class="mono" style="font-size:12px">${esc(fmtDuration(s.duration_ms))} · ${esc(report.summary?.cache_hits ?? 0)}/${esc(c.total)} hits</div></div>
          <div><div class="kpi-label">Runner / Mode</div><div class="mono" style="font-size:12px">${esc(s.git_context?.runner || "unknown")}</div></div>
        </div>
      </section>

      <div class="notice-bar" role="note">
        <div><strong>EC-10 Caveat:</strong> ${esc(s.clean_run_notice)}</div>
      </div>

      <section class="kpi-grid" id="rep-kpis" aria-label="Package counts by severity and status (allowlisted and incomplete overlap severity bands)"></section>

      <section class="panel" id="rep-graph-panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Dependency Graph</h2>
            <div class="panel-sub">Click any package node to highlight its path from root (FR-7) and open evidence</div>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <button type="button" class="btn btn-sm btn-active" aria-pressed="true" data-gmode="all">All nodes</button>
            <button type="button" class="btn btn-sm" aria-pressed="false" data-gmode="flagged">Flagged &amp; paths</button>
            <button type="button" class="btn btn-sm" aria-pressed="false" data-gmode="direct">Direct only</button>
            <button type="button" class="btn btn-sm" id="dg-zoom-in" aria-label="Zoom in">+</button>
            <button type="button" class="btn btn-sm" id="dg-zoom-out" aria-label="Zoom out">&minus;</button>
            <button type="button" class="btn btn-sm" id="dg-fit">Fit</button>
          </div>
        </div>
        <div class="graph-wrap" id="dep-graph-wrap">
          <svg id="dep-graph-svg" class="graph-svg" role="group" aria-label="Interactive dependency graph"></svg>
          <div id="dep-path-toast" class="path-toast" hidden></div>
        </div>
      </section>

      <section class="panel">
        <div class="filter-bar">
          <div class="chip-group" id="rep-chips"></div>
          <input id="rep-search" type="search" class="input-text search-input" placeholder="Search package, rule, snippet...">
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>Package</th><th>Score</th><th>Severity / Status</th><th>Role</th><th>Signals</th><th>Inspect</th></tr>
            </thead>
            <tbody id="rep-tbody"></tbody>
          </table>
        </div>
      </section>
    </div>
  `;

  root.querySelectorAll("[data-export]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const fmt = btn.getAttribute("data-export");
      try {
        await downloadExport(s.scan_id, fmt);
        showToast(`Downloaded ${fmt.toUpperCase()} export`);
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  let graphApi = null;
  const openDrawer = (pkgId, el) => openPackageDrawer(report, pkgId, el, {
    onAllowlist: async entry => {
      await api.addAllowlist(entry);
      await ctx.refreshPolicy();
    },
    onHighlightGraph: id => graphApi && graphApi.highlight(id),
  });

  graphApi = mountGraph(root.querySelector("#rep-graph-panel"), report, { onSelectPkg: openDrawer });

  const kpiItems = [
    ["all", "Total", c.total, ""],
    ["critical", "Critical", c.critical, "c-crit"],
    ["high", "High", c.high, "c-high"],
    ["medium", "Medium", c.medium, "c-med"],
    ["low", "Low", c.low, "c-low"],
    ["incomplete", "Incomplete*", c.incomplete, "c-inc"],
    ["allowlisted", "Allowlisted*", c.allowlisted, "c-allow"],
  ];
  const kpiBox = root.querySelector("#rep-kpis");
  kpiBox.innerHTML = kpiItems.map(([k, lbl, val, cls]) => `
    <button type="button" class="kpi-card" data-k="${k}" aria-pressed="${sevFilter === k}">
      <span class="kpi-label">${lbl}</span>
      <span class="kpi-value ${cls}">${esc(val)}</span>
    </button>
  `).join("");
  const chipBox = root.querySelector("#rep-chips");
  chipBox.innerHTML = kpiItems.map(([k, lbl, val]) =>
    `<button type="button" class="chip" data-c="${k}" aria-pressed="${sevFilter === k}">${lbl} (${val})</button>`
  ).join("");

  function syncFilterButtons() {
    kpiBox.querySelectorAll("[data-k]").forEach(b => {
      const on = b.getAttribute("data-k") === sevFilter;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
    chipBox.querySelectorAll("[data-c]").forEach(b => {
      b.setAttribute("aria-pressed", String(b.getAttribute("data-c") === sevFilter));
    });
  }

  kpiBox.querySelectorAll("[data-k]").forEach(b => b.addEventListener("click", () => {
    sevFilter = b.getAttribute("data-k");
    syncFilterButtons();
    renderRows();
  }));
  chipBox.querySelectorAll("[data-c]").forEach(b => b.addEventListener("click", () => {
    sevFilter = b.getAttribute("data-c");
    syncFilterButtons();
    renderRows();
  }));

  function renderRows() {
    const q = search.trim().toLowerCase();
    const list = (report.packages || []).filter(p => {
      if (sevFilter === "incomplete" && p.analysis_status !== "incomplete") return false;
      else if (sevFilter === "allowlisted" && !p.allowlisted) return false;
      else if (sevFilter !== "all" && sevFilter !== "incomplete" && sevFilter !== "allowlisted" && p.severity !== sevFilter) return false;
      if (q) {
        const hay = `${p.name} ${p.version} ${p.description || ""} ${p.incomplete_reason || ""} ${findingTextByPkg.get(p.id) || ""}`.toLowerCase();
        return hay.includes(q);
      }
      return true;
    }).sort((a, b) => clampScore(b.score) - clampScore(a.score) || a.name.localeCompare(b.name));

    const tb = root.querySelector("#rep-tbody");
    tb.innerHTML = list.length ? list.map(p => {
      const pct = clampScore(p.score);
      const capLabel = p.allowlist_blocked ? `raw ${p.raw_score} → forced 100` : (p.raw_score > pct ? (pct === 59 ? `raw ${p.raw_score} (BR-3 cap)` : `raw ${p.raw_score} (max 100)`) : "");
      return `
        <tr class="clickable" data-pid="${esc(p.id)}">
          <td>
            <div class="pkg-name">${esc(p.name)}<span style="color:var(--fg-subtle);font-weight:400">@${esc(p.version)}</span></div>
            <div class="sub-text">${esc(p.description || "")}</div>
          </td>
          <td>
            <div class="score-pill"><span>${esc(pct)}</span><span class="score-bar"><span style="width:${pct}%;background:${sevColorVar(safeSev(p.severity))}"></span></span></div>
            ${capLabel ? `<div class="sub-text mono">${esc(capLabel)}</div>` : ""}
          </td>
          <td><div class="badge-row">${pkgBadgesHtml(p)}</div></td>
          <td><span class="badge b-neutral">${p.direct ? "Direct" : "Transitive"}</span></td>
          <td class="sub-text">${esc((p.finding_ids || []).length)} finding(s)${p.sandboxed ? " · sandboxed" : ""}${p.cycle_note ? " · cycle" : ""}</td>
          <td><button type="button" class="btn btn-sm" aria-label="Inspect ${esc(p.name)}@${esc(p.version)}">Inspect</button></td>
        </tr>
      `;
    }).join("") : `<tr><td colspan="6" class="empty-state">No packages match this filter.</td></tr>`;

    tb.querySelectorAll("[data-pid]").forEach(tr => {
      const id = tr.getAttribute("data-pid");
      tr.addEventListener("click", () => openDrawer(id, tr.querySelector("button") || tr));
    });
  }

  root.querySelector("#rep-search").addEventListener("input", e => { search = e.target.value; renderRows(); });
  syncFilterButtons();
  renderRows();
}

// 4. History & PR Diff
export function renderHistory(root, ctx) {
  const scans = ctx.scans || [];
  const opts = scans.map(s => `<option value="${esc(s.scan_id)}">${esc(s.snapshot_label)} (${esc(s.verdict)})</option>`).join("");
  const canDiff = scans.length >= 2;
  root.innerHTML = `
    <div class="stack">
      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Compare Two Scans (PR Delta Analysis)</h2>
            <div class="panel-sub">Shows added, removed, and score/status-changed packages between base and head lockfiles</div>
          </div>
        </div>
        <div class="panel-body stack" style="gap:12px">
          <div class="form-row">
            <div class="field"><label for="diff-base">Base scan</label><select id="diff-base" class="input-select" style="max-width:none" ${canDiff ? "" : "disabled"}>${opts}</select></div>
            <div class="field"><label for="diff-head">Head scan</label><select id="diff-head" class="input-select" style="max-width:none" ${canDiff ? "" : "disabled"}>${opts}</select></div>
            <div class="field" style="justify-content:flex-end"><button type="button" class="btn btn-primary" id="run-diff-btn" ${canDiff ? "" : "disabled"}>Compare Scans</button></div>
          </div>
          ${canDiff ? "" : `<div class="sub-text">Store at least two scans to run a PR delta comparison.</div>`}
          <div id="diff-result"></div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2 class="panel-title">All Stored Scans (${scans.length})</h2></div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Label / ID</th><th>Format</th><th>Verdict</th><th>Packages</th><th>Findings</th><th>Actions</th></tr></thead>
            <tbody>
              ${scans.length ? scans.map(s => `
                <tr>
                  <td><div class="pkg-name">${esc(s.snapshot_label)}</div><div class="sub-text mono">${esc(s.scan_id)} · ${esc(fmtDate(s.started_at))}</div></td>
                  <td class="mono" style="font-size:12px">${esc(s.lockfile_format)}</td>
                  <td><span class="badge ${s.verdict === "FAIL" ? "b-critical" : s.verdict === "PASS" ? "b-low" : "b-incomplete"}">${esc(s.verdict)} (exit ${esc(s.exit_code)})</span></td>
                  <td class="mono">${esc(s.total_packages)}</td>
                  <td class="mono">${esc(s.findings_count)}</td>
                  <td>
                    <div style="display:flex;gap:6px">
                      <button type="button" class="btn btn-sm" data-view-scan="${esc(s.scan_id)}" aria-label="Open scan ${esc(s.snapshot_label)}">Open</button>
                      <button type="button" class="btn btn-sm btn-danger" data-del-scan="${esc(s.scan_id)}" aria-label="Delete scan ${esc(s.snapshot_label)}">Delete</button>
                    </div>
                  </td>
                </tr>
              `).join("") : `<tr><td colspan="6" class="empty-state">No scans stored yet.</td></tr>`}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `;

  if (canDiff) {
    root.querySelector("#diff-base").value = scans[0].scan_id;
    root.querySelector("#diff-head").value = scans[1].scan_id;
  }

  root.querySelector("#run-diff-btn").addEventListener("click", async () => {
    const base = root.querySelector("#diff-base").value;
    const head = root.querySelector("#diff-head").value;
    const out = root.querySelector("#diff-result");
    if (!base || !head) return;
    if (base === head) {
      out.innerHTML = `<div class="card card-med">Select two different scans to compare.</div>`;
      return;
    }
    try {
      const d = await api.diffScans(base, head);
      out.innerHTML = `
        <div class="sub-text mono">Base: ${esc(d.base.verdict)} (exit ${esc(d.base.exit_code)}, ${esc(d.base.total_packages)} pkgs) &rarr; Head: ${esc(d.head.verdict)} (exit ${esc(d.head.exit_code)}, ${esc(d.head.total_packages)} pkgs)</div>
        <div class="grid-3">
          <div class="card"><div class="kpi-label">Added in Head</div><div class="kpi-value c-high">${d.added.length}</div></div>
          <div class="card"><div class="kpi-label">Removed from Base</div><div class="kpi-value c-low">${d.removed.length}</div></div>
          <div class="card"><div class="kpi-label">Score / Status Changed</div><div class="kpi-value c-med">${d.changed.length}</div></div>
        </div>
        ${(d.added.length || d.removed.length || d.changed.length) ? `
          <div class="table-scroll" style="margin-top:8px">
            <table>
              <thead><tr><th>Change</th><th>Package</th><th>Score</th><th>Detail</th></tr></thead>
              <tbody>
                ${d.added.map(p => `<tr><td class="diff-added">+ Added</td><td class="pkg-name">${esc(p.name)}@${esc(p.version)}</td><td class="mono">${esc(p.score)}</td><td><span class="badge b-${safeSev(p.severity)}">${esc(p.severity)}</span></td></tr>`).join("")}
                ${d.removed.map(p => `<tr><td class="diff-removed">&minus; Removed</td><td class="pkg-name">${esc(p.name)}@${esc(p.version)}</td><td class="mono">${esc(p.score)}</td><td><span class="badge b-${safeSev(p.severity)}">${esc(p.severity)}</span></td></tr>`).join("")}
                ${d.changed.map(p => `<tr><td class="c-med" style="font-weight:700">&Delta; Changed</td><td class="pkg-name">${esc(p.name)}@${esc(p.version)}</td><td class="mono">${esc(p.base_score)} &rarr; ${esc(p.head_score)} (${p.delta >= 0 ? "+" : ""}${esc(p.delta)})</td><td class="sub-text mono">${esc(p.base_status || "")}${p.head_status && p.head_status !== p.base_status ? ` → ${esc(p.head_status)}` : ""}${p.base_allowlisted !== p.head_allowlisted ? ` · allowlist ${p.head_allowlisted ? "added" : "removed"}` : ""}</td></tr>`).join("")}
              </tbody>
            </table>
          </div>
        ` : `<div class="sub-text" style="margin-top:8px">No package additions, removals, or score/status changes between these two scans.</div>`}
      `;
    } catch (err) {
      out.innerHTML = `<div class="card card-crit">${esc(err.message)}</div>`;
    }
  });

  root.querySelectorAll("[data-view-scan]").forEach(b =>
    b.addEventListener("click", () => ctx.openScan(b.getAttribute("data-view-scan"), "report"))
  );
  root.querySelectorAll("[data-del-scan]").forEach(b =>
    b.addEventListener("click", async () => {
      const id = b.getAttribute("data-del-scan");
      if (!window.confirm(`Delete scan "${id}" permanently?`)) return;
      b.disabled = true;
      try {
        await api.deleteScan(id);
        showToast(`Deleted ${id}`);
        await ctx.refreshScans();
        ctx.rerender();
      } catch (err) {
        showToast(err.message);
        b.disabled = false;
      }
    })
  );
}

// 5. Sandbox & Sink
export function renderSandbox(root, ctx) {
  const r = ctx.activeReport;
  const docker = ctx.health?.docker || {};
  const scanMode = r?.scan?.git_context?.runner || "unknown";
  const isSim = scanMode === "inert_simulation" || !docker.available;
  const runs = (r && r.sandbox_runs) || [];
  const canaries = (r && r.canaries) || [];
  const sink = (r && r.sink_log) || [];

  root.innerHTML = `
    <div class="stack">
      <div class="card ${isSim ? "card-med" : "card-low"}">
        <strong>${r ? `Active Scan Mode: ${esc(scanMode)}` : "No Active Scan"} &middot; Host Docker: ${esc(docker.available ? "Available" : "Unavailable")}</strong>
        <div class="sub-text" style="margin-top:3px">
          ${isSim
            ? "Traces below are inert synthetic fixture simulations — untrusted package code is never executed on the host (SEC-1 / EH-4)."
            : esc(docker.detail || "Isolated Docker containers available.")}
        </div>
      </div>

      <section class="panel">
        <div class="panel-head"><h2 class="panel-title">Three Trust Zones</h2><span class="badge b-neutral mono">SEC-1 &ndash; SEC-7</span></div>
        <div class="panel-body" style="background:#09101f">${trustZonesSvg()}</div>
      </section>

      <div class="grid-2">
        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Planted Canaries (FR-20 / FR-21)</h2>${isSim ? `<span class="badge b-medium">Simulated</span>` : ""}</div>
          <div class="table-scroll">
            <table>
              <thead><tr><th>Canary</th><th>Package</th><th>Status</th></tr></thead>
              <tbody>
                ${canaries.length ? canaries.map(c => `
                  <tr>
                    <td><div class="mono" style="font-weight:600">${esc(c.name)}</div><div class="sub-text mono">${esc(c.value)}</div></td>
                    <td class="mono" style="font-size:12px">${esc((c.package_id || "").replace(/^(npm:|pypi:)/, ""))}</td>
                    <td>${c.matched ? `<span class="badge b-critical">Leaked (${esc((c.encodings || []).join(", "))})</span>` : `<span class="badge b-low">Not leaked</span>`}</td>
                  </tr>
                `).join("") : `<tr><td colspan="3" class="empty-state">${r ? "No canaries planted in the active scan." : "No scan selected."}</td></tr>`}
              </tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Sink Traffic Log</h2>${isSim ? `<span class="badge b-medium">Simulated</span>` : ""}</div>
          <div class="table-scroll">
            <table>
              <thead><tr><th>Proto</th><th>Destination / Detail</th><th>Match</th></tr></thead>
              <tbody>
                ${sink.length ? sink.map(e => `
                  <tr>
                    <td><span class="badge b-neutral mono">${esc(e.protocol)}</span></td>
                    <td><div class="mono" style="font-weight:600;font-size:12px">${esc(e.destination)}</div><div class="sub-text mono">${esc(e.detail)}</div></td>
                    <td>${e.canary_match ? `<span class="badge b-critical">${esc(e.encoding)}</span>` : `<span class="badge b-neutral">logged</span>`}</td>
                  </tr>
                `).join("") : `<tr><td colspan="3" class="empty-state">${r ? "No DNS/HTTP traffic recorded in the active scan." : "No scan selected."}</td></tr>`}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <section class="panel">
        <div class="panel-head">
          <h2 class="panel-title">Per-Package <code>strace</code> Events</h2>
          <select id="sbx-pkg-sel" class="input-select" ${runs.length ? "" : "disabled"}>
            ${runs.length ? runs.map(rn => `<option value="${esc(rn.package_id)}">${esc((rn.package_id || "").replace(/^(npm:|pypi:)/, ""))}</option>`).join("") : `<option value="">None</option>`}
          </select>
        </div>
        <div class="panel-body" id="sbx-trace-body"></div>
      </section>
    </div>
  `;

  function showRun(pid) {
    const body = root.querySelector("#sbx-trace-body");
    const run = runs.find(x => x.package_id === pid) || runs[0];
    if (!run) { body.innerHTML = `<div class="empty-state">No sandbox runs in the active scan.</div>`; return; }
    body.innerHTML = `
      <div class="card" style="margin-bottom:10px">
        <div class="sub-text mono">Image: ${esc(run.image || "—")} · Status: ${esc(run.status || "—")} · Duration: ${esc(fmtDuration(run.duration_ms))}</div>
      </div>
      <div class="trace-list">
        ${(run.events || []).map(ev => `
          <div class="trace-line ${safeFlag(ev.flag)}">
            <span style="color:var(--fg-subtle)">+${esc(ev.t_ms)}ms</span>
            <span style="color:var(--fg-subtle)">pid:${esc(ev.pid || "-")}</span>
            <span style="font-weight:700;color:${ev.flag === "critical" ? "var(--crit)" : ev.flag === "warn" ? "var(--med)" : "var(--accent)"}">${esc(ev.syscall)}</span>
            <span class="trace-detail">${esc(ev.detail)}</span>
          </div>
        `).join("")}
      </div>
    `;
  }
  const sel = root.querySelector("#sbx-pkg-sel");
  if (sel) sel.addEventListener("change", () => showRun(sel.value));
  showRun(runs[0]?.package_id);
}

// 6. Policy & Allowlist
export function renderPolicy(root, ctx) {
  const p = ctx.policy || { threshold: "high", private_name_patterns: [], allow_incomplete: false, source_branch: "main", allowlist: [] };

  root.innerHTML = `
    <div class="stack">
      <div class="notice-bar" role="note">
        <div><strong>BR-8 Policy Rule:</strong> Canary leaks and integrity hash mismatches can <strong>never</strong> be allowlisted — even if added here, the scorer forces score 100 and fails CI. Policy updates apply to new scans (re-run existing scans to see updated verdicts).</div>
      </div>
      <div class="grid-2">
        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Gate Configuration (<code>pkgcage.yml</code>)</h2><span class="badge b-neutral mono">AUTH-6</span></div>
          <form id="policy-form" class="panel-body stack" style="gap:12px">
            <div class="field">
              <label for="pol-threshold">Fail Threshold (BR-4)</label>
              <select id="pol-threshold" class="input-select" style="max-width:none">
                <option value="critical" ${p.threshold === "critical" ? "selected" : ""}>critical (80+)</option>
                <option value="high" ${p.threshold === "high" ? "selected" : ""}>high (60+ · default)</option>
                <option value="medium" ${p.threshold === "medium" ? "selected" : ""}>medium (30+)</option>
              </select>
            </div>
            <div class="field">
              <label for="pol-patterns">Private Name Patterns (comma-separated, FR-12)</label>
              <input id="pol-patterns" class="input-text mono" value="${esc((p.private_name_patterns || []).join(", "))}">
            </div>
            <label style="display:flex;gap:8px;align-items:center;cursor:pointer">
              <input id="pol-inc" type="checkbox" ${p.allow_incomplete ? "checked" : ""}>
              <span>Allow incomplete scans to pass CI (<code>allow_incomplete: true</code>, BR-5)</span>
            </label>
            <div id="pol-error" class="card card-crit" hidden role="alert"></div>
            <div><button type="submit" id="pol-submit" class="btn btn-primary">Save Policy</button></div>
          </form>
        </section>

        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Add Allowlist Entry (BR-6 / BR-8)</h2></div>
          <form id="allow-form" class="panel-body stack" style="gap:10px">
            <div class="form-row">
              <div class="field"><label for="al-eco">Ecosystem</label><select id="al-eco" class="input-select" style="max-width:none"><option value="npm">npm</option><option value="pypi">pypi</option><option value="cargo">cargo</option><option value="go">go</option><option value="maven">maven</option><option value="rubygems">rubygems</option><option value="composer">composer</option></select></div>
              <div class="field"><label for="al-name">Package Name</label><input id="al-name" class="input-text mono" required placeholder="esbuild"></div>
              <div class="field"><label for="al-ver">Version</label><input id="al-ver" class="input-text mono" required placeholder="0.24.0"></div>
            </div>
            <div class="field"><label for="al-integ">Integrity Hash (full sha512-/sha256-/sha256:/sha512: digest)</label><input id="al-integ" class="input-text mono" required placeholder="sha512-..."></div>
            <div class="field"><label for="al-reason">Reason</label><input id="al-reason" class="input-text" required placeholder="Reviewed justification"></div>
            <div class="form-row">
              <div class="field"><label for="al-approver">Approver</label><input id="al-approver" class="input-text mono" required placeholder="@sec-team/owner"></div>
              <div class="field"><label for="al-expiry">Expiry (&le;90 days)</label><input id="al-expiry" type="date" class="input-text mono" required min="${utcDateOffset(0)}" max="${utcDateOffset(90)}" value="${utcDateOffset(30)}"></div>
            </div>
            <div id="al-error" class="card card-crit" hidden role="alert"></div>
            <div><button type="submit" id="al-submit" class="btn btn-primary">Validate &amp; Add Entry</button></div>
          </form>
        </section>
      </div>

      <section class="panel">
        <div class="panel-head"><h2 class="panel-title">Active Allowlist Entries (${(p.allowlist || []).length})</h2></div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Package</th><th>Integrity</th><th>Reason</th><th>Approver</th><th>Expiry</th><th>Remove</th></tr></thead>
            <tbody>
              ${(p.allowlist || []).length ? p.allowlist.map((a, i) => `
                <tr>
                  <td class="mono" style="font-weight:600">${esc(a.ecosystem)}:${esc(a.name)}@${esc(a.version)}</td>
                  <td class="mono" style="font-size:11px;max-width:200px;overflow-wrap:anywhere">${esc(a.integrity)}</td>
                  <td>${esc(a.reason)}</td>
                  <td class="mono" style="font-size:12px">${esc(a.approver)}</td>
                  <td class="mono" style="font-size:12px">${esc(a.expiry)}</td>
                  <td><button type="button" class="btn btn-sm btn-danger" data-rm-al="${i}">Remove</button></td>
                </tr>
              `).join("") : `<tr><td colspan="6" class="empty-state">No allowlist entries configured.</td></tr>`}
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2 class="panel-title">SRS Scoring Rules Reference</h2><span class="badge b-neutral mono">BR-1 &ndash; BR-8</span></div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Signal</th><th>Points</th><th>Rule Note</th></tr></thead>
            <tbody>${RULE_SPECS.map(rs => `<tr><td>${esc(rs.label)}</td><td class="mono" style="font-weight:700">${esc(rs.points)}</td><td class="sub-text">${esc(rs.note)}</td></tr>`).join("")}</tbody>
          </table>
        </div>
      </section>
    </div>
  `;

  root.querySelector("#policy-form").addEventListener("submit", async e => {
    e.preventDefault();
    const btn = root.querySelector("#pol-submit");
    const errBox = root.querySelector("#pol-error");
    errBox.hidden = true;
    btn.disabled = true;
    try {
      await api.savePolicy({
        ...p,
        threshold: root.querySelector("#pol-threshold").value,
        private_name_patterns: root.querySelector("#pol-patterns").value.split(",").map(s => s.trim()).filter(Boolean),
        allow_incomplete: root.querySelector("#pol-inc").checked,
      });
      await ctx.refreshPolicy();
      showToast("Policy saved — re-run scans to apply");
      ctx.rerender();
    } catch (err) {
      errBox.hidden = false;
      errBox.textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  });

  root.querySelector("#allow-form").addEventListener("submit", async e => {
    e.preventDefault();
    const btn = root.querySelector("#al-submit");
    const errBox = root.querySelector("#al-error");
    errBox.hidden = true;
    btn.disabled = true;
    try {
      await api.addAllowlist({
        ecosystem: root.querySelector("#al-eco").value,
        name: root.querySelector("#al-name").value.trim(),
        version: root.querySelector("#al-ver").value.trim(),
        integrity: root.querySelector("#al-integ").value.trim(),
        reason: root.querySelector("#al-reason").value.trim(),
        approver: root.querySelector("#al-approver").value.trim(),
        expiry: root.querySelector("#al-expiry").value,
      });
      await ctx.refreshPolicy();
      showToast("Allowlist entry added");
      ctx.rerender();
    } catch (err) {
      errBox.hidden = false;
      errBox.textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  });

  root.querySelectorAll("[data-rm-al]").forEach(b =>
    b.addEventListener("click", async () => {
      if (!window.confirm("Remove this allowlist entry?")) return;
      b.disabled = true;
      try {
        await api.removeAllowlist(Number(b.getAttribute("data-rm-al")));
        await ctx.refreshPolicy();
        showToast("Allowlist entry removed");
        ctx.rerender();
      } catch (err) {
        showToast(err.message);
        b.disabled = false;
      }
    })
  );
}

// 7. Static AST & Typosquat Lab
export function renderLab(root, ctx) {
  const samples = ctx.snippetSamples || {};
  root.innerHTML = `
    <div class="stack">
      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Typosquatting Detector (True Damerau-Levenshtein &middot; FR-8)</h2>
            <div class="panel-sub">Test any package name against the bundled npm &amp; PyPI popular-package lists</div>
          </div>
        </div>
        <form id="typo-form" class="panel-body stack" style="gap:12px">
          <div class="form-row">
            <div class="field"><label for="ty-eco">Ecosystem</label><select id="ty-eco" class="input-select" style="max-width:none"><option value="npm">npm (JS/TS)</option><option value="pypi">PyPI (Python)</option><option value="cargo">Cargo (Rust)</option><option value="go">Go Modules</option><option value="maven">Maven (Java)</option><option value="rubygems">RubyGems</option><option value="composer">Composer (PHP)</option></select></div>
            <div class="field"><label for="ty-name">Package Name</label><input id="ty-name" class="input-text mono" value="lodah" required></div>
            <div class="field" style="justify-content:flex-end"><button type="submit" id="ty-submit" class="btn btn-primary">Check Similarity</button></div>
          </div>
          <div id="typo-result"></div>
        </form>
      </section>

      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 class="panel-title">Static Code Analyzer (Python <code>ast</code> &amp; JS &middot; FR-13..FR-16)</h2>
            <div class="panel-sub">Decodes up to 3 base64/hex literal layers without executing a single line of code</div>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            ${Object.entries(samples).map(([k, s]) => `<button type="button" class="btn btn-sm" data-sample="${esc(k)}">${esc(s.label)}</button>`).join("")}
          </div>
        </div>
        <form id="snip-form" class="panel-body stack" style="gap:12px">
          <div class="form-row">
            <div class="field"><label for="sn-lang">Language</label><select id="sn-lang" class="input-select" style="max-width:none"><option value="python">Python (built-in ast)</option><option value="javascript">JavaScript / TypeScript</option><option value="rust">Rust (Cargo / build.rs)</option><option value="go">Go (init() / exec)</option><option value="java">Java (Maven / static {})</option><option value="ruby">Ruby (extconf.rb / eval)</option><option value="php">PHP (Composer / eval)</option></select></div>
            <div class="field"><label for="sn-file">Filename</label><input id="sn-file" class="input-text mono" value="module.py"></div>
          </div>
          <div class="field"><label for="sn-code">Source Code</label><textarea id="sn-code" class="input-textarea" style="min-height:170px" required></textarea></div>
          <div><button type="submit" id="sn-submit" class="btn btn-primary">Analyze Statically</button></div>
          <div id="snip-result"></div>
        </form>
      </section>
    </div>
  `;

  const firstSample = Object.values(samples)[0];
  if (firstSample) {
    root.querySelector("#sn-lang").value = firstSample.language;
    root.querySelector("#sn-file").value = firstSample.filename;
    root.querySelector("#sn-code").value = firstSample.code;
  }
  root.querySelector("#sn-lang").addEventListener("change", e => {
    const ext = { python: "module.py", javascript: "index.js", rust: "build.rs", go: "init.go", java: "Loader.java", ruby: "extconf.rb", php: "helpers.php" }[e.target.value] || "source.txt";
    root.querySelector("#sn-file").value = ext;
    root.querySelector("#snip-result").innerHTML = "";
  });
  root.querySelectorAll("[data-sample]").forEach(btn => {
    btn.addEventListener("click", () => {
      const s = samples[btn.getAttribute("data-sample")];
      if (!s) return;
      root.querySelector("#sn-lang").value = s.language;
      root.querySelector("#sn-file").value = s.filename;
      root.querySelector("#sn-code").value = s.code;
      root.querySelector("#snip-result").innerHTML = "";
    });
  });

  root.querySelector("#typo-form").addEventListener("submit", async e => {
    e.preventDefault();
    const out = root.querySelector("#typo-result");
    const btn = root.querySelector("#ty-submit");
    const name = root.querySelector("#ty-name").value.trim();
    if (!name) { out.innerHTML = `<div class="card card-crit">Enter a package name.</div>`; return; }
    btn.disabled = true;
    try {
      const res = await api.checkTyposquat(root.querySelector("#ty-eco").value, name);
      out.innerHTML = `
        <div class="card ${res.flagged ? "card-med" : "card-low"}">
          <strong>${res.flagged ? `FLAGGED (+25 pts) — resembles "${esc(res.match.target)}" (distance ${esc(res.match.distance)})` : res.on_popular_list ? "Not flagged — exact member of bundled popular-package list (FR-8)" : "No close typosquat match found"}</strong>
          <div class="sub-text mono" style="margin-top:6px">Normalized: ${esc(res.normalized)} · Nearest: ${(res.nearest || []).map(n => `${esc(n.package)} (${esc(n.distance)})`).join(", ")}</div>
        </div>
      `;
    } catch (err) {
      out.innerHTML = `<div class="card card-crit">${esc(err.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  });

  root.querySelector("#snip-form").addEventListener("submit", async e => {
    e.preventDefault();
    const out = root.querySelector("#snip-result");
    const btn = root.querySelector("#sn-submit");
    const code = root.querySelector("#sn-code").value;
    if (!code.trim()) { out.innerHTML = `<div class="card card-crit">Enter source code to analyze.</div>`; return; }
    btn.disabled = true;
    btn.textContent = "Analyzing...";
    try {
      const res = await api.analyzeSnippet({
        language: root.querySelector("#sn-lang").value,
        filename: root.querySelector("#sn-file").value.trim(),
        code,
      });
      const findings = res.findings || [];
      const layers = res.decoded_layers || [];
      out.innerHTML = `
        <div class="stack" style="gap:10px">
          <div class="card ${findings.length ? "" : "card-low"}">
            <strong>Estimated static score: <span class="mono">${esc(res.estimated_score)}</span></strong> · ${esc(findings.length)} finding(s) · ${esc(layers.length)} decoded layer(s)
            <div class="sub-text" style="margin-top:3px">${esc(res.note || "")}${findings.length ? "" : " Clean static scan does not prove safety (EC-10)."}</div>
          </div>
          ${layers.slice(0, 6).map(l => `<pre class="snippet" style="border-color:var(--med-border);color:#fde68a">Layer ${esc(l.layer)} (${esc(l.encoding)}): ${esc(String(l.decoded).slice(0, 300))}</pre>`).join("")}
          ${findings.map(f => `
            <div class="card">
              <div style="display:flex;justify-content:space-between"><span class="mono" style="font-weight:700">${esc(f.rule_id)}</span><span class="mono">+${esc(f.points)} pts</span></div>
              <div style="font-weight:600;margin-top:4px">${esc(f.title)}</div>
              <div class="sub-text">${esc(f.evidence?.summary || "")} (${esc(f.evidence?.file || "")}${f.evidence?.line ? `:${esc(f.evidence.line)}` : ""})</div>
              ${f.evidence?.snippet ? `<pre class="snippet">${esc(f.evidence.snippet)}</pre>` : ""}
            </div>
          `).join("")}
        </div>
      `;
    } catch (err) {
      out.innerHTML = `<div class="card card-crit">${esc(err.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Analyze Statically";
    }
  });
}
