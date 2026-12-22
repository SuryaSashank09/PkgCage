/**
 * Additional Workspace Views:
 *   - Benchmark Suite (#benchmarks — 60-case 7-ecosystem live scorecard)
 *   - Team & Audit Log (#team — RBAC roster + append-only sanitized trail)
 *   - Account & API Keys (#account — profile, PBKDF2 password change, pkc_ API tokens)
 */

import { api } from "./api.js";
import { publicFooter, publicNavbar } from "./public_views.js";
import { esc, fmtDate, showToast } from "./utils.js";

export function renderBenchmarks(root, ctx, { publicMode = false } = {}) {
  const b = ctx.benchmark;
  if (!b) {
    root.innerHTML = `<div class="card">Loading benchmark suite...</div>`;
    return;
  }
  const m = b.metrics;
  const cm = b.confusion_matrix;
  let ecoFilter = "all";
  let outFilter = "all";

  const inner = `
    <div class="stack">
      <div class="hero-banner">
        <div>
          <span class="badge ${m.meets_perf8 ? "b-low" : "b-critical"} mono" style="margin-bottom:8px">
            ${m.meets_perf8 ? "PASSES SRS PERF-8 TARGET" : "BELOW PERF-8 TARGET"} (≥90% Detection, ≤5% FPR)
          </span>
          <h2 class="hero-title">Multi-Ecosystem Benchmark Scorecard (${b.total_cases} Packages)</h2>
          <p class="hero-desc">Live evaluation across npm, PyPI, Cargo, Go, Maven, RubyGems, and Composer using real-world documented attack signatures and notorious benign false-positive triggers (inert synthetic corpus).</p>
        </div>
        <button type="button" class="btn btn-primary" id="bm-rerun">Re-run Live Benchmark</button>
      </div>

      <section class="kpi-grid">
        <div class="kpi-card"><span class="kpi-label">Detection Rate</span><span class="kpi-value c-low">${esc(m.detection_rate)}%</span><span class="kpi-foot">${cm.tp}/${b.malicious_cases} malicious caught</span></div>
        <div class="kpi-card"><span class="kpi-label">False Positive Rate</span><span class="kpi-value c-allow">${esc(m.false_positive_rate)}%</span><span class="kpi-foot">${cm.fp}/${b.benign_cases} benign flagged</span></div>
        <div class="kpi-card"><span class="kpi-label">Precision</span><span class="kpi-value">${esc(m.precision)}%</span><span class="kpi-foot">Threshold: ${esc(b.threshold_score)}+</span></div>
        <div class="kpi-card"><span class="kpi-label">F1 Score</span><span class="kpi-value">${esc(m.f1_score)}%</span><span class="kpi-foot">Balanced accuracy</span></div>
      </section>

      <div class="grid-2">
        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Confusion Matrix</h2></div>
          <div class="panel-body cm-grid">
            <div class="cm-cell tp"><div class="cm-num c-low">${cm.tp}</div><div class="sub-text">True Positives (Malicious caught)</div></div>
            <div class="cm-cell fp"><div class="cm-num c-med">${cm.fp}</div><div class="sub-text">False Positives (Benign flagged)</div></div>
            <div class="cm-cell fn"><div class="cm-num c-crit">${cm.fn}</div><div class="sub-text">False Negatives (Missed)</div></div>
            <div class="cm-cell tn"><div class="cm-num c-allow">${cm.tn}</div><div class="sub-text">True Negatives (Benign passed)</div></div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Per-Ecosystem Breakdown</h2></div>
          <div class="panel-body stack" style="gap:10px">
            ${Object.entries(b.by_ecosystem).map(([eco, st]) => {
              const okPct = Math.round(((st.tp + st.tn) / Math.max(1, st.total)) * 100);
              return `<div class="stage-row" style="margin:0">
                <div class="mono" style="font-weight:700">${esc(eco)}</div>
                <div class="stage-track"><div class="stage-fill" style="width:${okPct}%;background:${okPct === 100 ? "var(--low-strong)" : "var(--med-strong)"}"></div></div>
                <div class="mono" style="text-align:right;font-size:12px">${st.tp + st.tn}/${st.total} (${okPct}%)</div>
              </div>`;
            }).join("")}
          </div>
        </section>
      </div>

      <section class="panel">
        <div class="filter-bar">
          <div class="chip-group" id="bm-eco-chips">
            ${["all", ...Object.keys(b.by_ecosystem)].map(e => `<button type="button" class="chip" data-bm-eco="${esc(e)}" aria-pressed="${e === "all"}">${esc(e)}</button>`).join("")}
          </div>
          <div class="chip-group" id="bm-out-chips">
            ${["all", "TP", "TN", "FP", "FN"].map(o => `<button type="button" class="chip" data-bm-out="${o}" aria-pressed="${o === "all"}">${o}</button>`).join("")}
          </div>
        </div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Ecosystem</th><th>Package</th><th>Scenario / Category</th><th>Score</th><th>Outcome</th><th>Triggered Rules</th></tr></thead>
            <tbody id="bm-tbody"></tbody>
          </table>
        </div>
      </section>
    </div>
  `;

  root.innerHTML = publicMode
    ? `<div class="public-shell">${publicNavbar("benchmarks", ctx.user)}<main class="pub-main pub-container" style="padding-top:36px;padding-bottom:60px">${inner}</main>${publicFooter()}</div>`
    : inner;

  function renderCases() {
    const list = b.cases.filter(c => (ecoFilter === "all" || c.ecosystem === ecoFilter) && (outFilter === "all" || c.outcome === outFilter));
    root.querySelector("#bm-tbody").innerHTML = list.length ? list.map(c => `
      <tr>
        <td><span class="badge b-neutral mono">${esc(c.ecosystem)}</span></td>
        <td class="pkg-name">${esc(c.name)}@${esc(c.version)}</td>
        <td class="sub-text" style="color:var(--fg)">${esc(c.category)}</td>
        <td class="mono" style="font-weight:700">${esc(c.score)}</td>
        <td><span class="badge ${c.outcome === "TP" || c.outcome === "TN" ? "b-low" : c.outcome === "FP" ? "b-medium" : "b-critical"}">${esc(c.outcome)}</span></td>
        <td class="mono" style="font-size:11px;color:var(--fg-muted)">${esc(c.rules.join(", ") || "—")}</td>
      </tr>
    `).join("") : `<tr><td colspan="6" class="empty-state">No benchmark cases match this filter.</td></tr>`;
  }

  root.querySelectorAll("[data-bm-eco]").forEach(btn => btn.addEventListener("click", () => {
    ecoFilter = btn.getAttribute("data-bm-eco");
    root.querySelectorAll("[data-bm-eco]").forEach(x => x.setAttribute("aria-pressed", String(x === btn)));
    renderCases();
  }));
  root.querySelectorAll("[data-bm-out]").forEach(btn => btn.addEventListener("click", () => {
    outFilter = btn.getAttribute("data-bm-out");
    root.querySelectorAll("[data-bm-out]").forEach(x => x.setAttribute("aria-pressed", String(x === btn)));
    renderCases();
  }));
  root.querySelector("#bm-rerun").addEventListener("click", async e => {
    e.target.disabled = true;
    e.target.textContent = "Running...";
    try {
      await ctx.refreshBenchmark();
      showToast("Benchmark re-evaluated live");
      ctx.rerender();
    } catch (err) {
      showToast(err.message);
      e.target.disabled = false;
      e.target.textContent = "Re-run Live Benchmark";
    }
  });
  renderCases();
}

export async function renderTeam(root, ctx) {
  if (!ctx.user) {
    root.innerHTML = `<div class="card card-med">Sign in to view workspace members and the security audit log. <a href="#login" style="color:var(--accent)">Sign in</a></div>`;
    return;
  }
  root.innerHTML = `<div class="card sub-text">Loading team roster &amp; audit trail...</div>`;
  try {
    const [teamRes, auditRes] = await Promise.all([api.team(), api.audit()]);
    const members = teamRes.members || [];
    const events = auditRes.events || [];
    root.innerHTML = `
      <div class="stack">
        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Workspace Team &amp; RBAC Roles (${members.length})</h2><span class="badge b-neutral mono">SRS Role Matrix</span></div>
          <div class="table-scroll">
            <table>
              <thead><tr><th>Member</th><th>Email</th><th>Organization</th><th>Role</th><th>Joined</th></tr></thead>
              <tbody>
                ${members.map(m => `
                  <tr>
                    <td style="font-weight:600">${esc(m.name)}</td>
                    <td class="mono" style="font-size:12px">${esc(m.email)}</td>
                    <td>${esc(m.org)}</td>
                    <td><span class="badge b-allowlisted mono">${esc(m.role)}</span></td>
                    <td class="sub-text mono">${esc(fmtDate(m.created_at))}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Append-Only Security Audit Log</h2><span class="badge b-neutral mono">SEC-9 Sanitized</span></div>
          <div class="table-scroll">
            <table>
              <thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Detail</th></tr></thead>
              <tbody>
                ${events.map(ev => `
                  <tr>
                    <td class="mono" style="font-size:11.5px;white-space:nowrap">${esc(fmtDate(ev.ts))}</td>
                    <td class="mono" style="font-size:12px">${esc(ev.actor)}</td>
                    <td><span class="badge b-neutral mono">${esc(ev.action)}</span></td>
                    <td class="sub-text" style="color:var(--fg)">${esc(ev.detail)}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    `;
  } catch (err) {
    root.innerHTML = `<div class="card card-crit">${esc(err.message)}</div>`;
  }
}

export function renderAccount(root, ctx) {
  const u = ctx.user;
  if (!u) {
    root.innerHTML = `<div class="card card-med">Sign in to manage your account and API keys. <a href="#login" style="color:var(--accent)">Sign in</a></div>`;
    return;
  }
  root.innerHTML = `
    <div class="stack">
      <div class="grid-2">
        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Profile Settings</h2><span class="badge b-allowlisted mono">${esc(u.role)}</span></div>
          <form id="prof-form" class="panel-body stack" style="gap:12px">
            <div class="field"><label for="pr-name">Full Name</label><input id="pr-name" class="input-text" value="${esc(u.name)}" required></div>
            <div class="field"><label for="pr-email">Email</label><input id="pr-email" class="input-text mono" value="${esc(u.email)}" disabled></div>
            <div class="field"><label for="pr-org">Organization</label><input id="pr-org" class="input-text" value="${esc(u.org || "")}"></div>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <button type="submit" class="btn btn-primary" id="pr-save">Save Profile</button>
              <button type="button" class="btn btn-danger" id="acc-logout">Sign Out</button>
            </div>
          </form>
        </section>

        <section class="panel">
          <div class="panel-head"><h2 class="panel-title">Change Password</h2><span class="badge b-neutral mono">PBKDF2-SHA256</span></div>
          <form id="pw-form" class="panel-body stack" style="gap:12px">
            <div class="field"><label for="pw-cur">Current Password</label><input id="pw-cur" type="password" class="input-text" required></div>
            <div class="field"><label for="pw-new">New Password</label><input id="pw-new" type="password" class="input-text" required placeholder="Min 8 chars, letters + number/symbol"></div>
            <div id="pw-msg" class="card card-crit" hidden role="alert"></div>
            <div><button type="submit" class="btn btn-primary" id="pw-save">Update Password</button></div>
          </form>
        </section>
      </div>

      <section class="panel">
        <div class="panel-head"><h2 class="panel-title">CI Scanner API Keys (<code>pkc_</code>)</h2><span class="panel-sub">Hashed with SHA-256 at rest · shown once on creation</span></div>
        <div class="panel-body stack" style="gap:14px">
          <form id="key-form" style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end">
            <div class="field" style="flex:1 1 240px"><label for="key-label">Token Label</label><input id="key-label" class="input-text" placeholder="GitHub Actions Runner" required></div>
            <button type="submit" class="btn btn-primary">Generate API Key</button>
          </form>
          <div id="new-key-box" class="card card-low" hidden></div>
          <div class="table-scroll">
            <table>
              <thead><tr><th>Label</th><th>Prefix</th><th>Created</th><th>Action</th></tr></thead>
              <tbody>
                ${(u.api_keys || []).length ? u.api_keys.map(k => `
                  <tr>
                    <td style="font-weight:600">${esc(k.label)}</td>
                    <td class="mono">${esc(k.prefix)}</td>
                    <td class="sub-text mono">${esc(fmtDate(k.created_at))}</td>
                    <td><button type="button" class="btn btn-sm btn-danger" data-rev-key="${esc(k.id)}">Revoke</button></td>
                  </tr>
                `).join("") : `<tr><td colspan="4" class="empty-state">No API keys created yet.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  `;

  root.querySelector("#prof-form").addEventListener("submit", async e => {
    e.preventDefault();
    try {
      const res = await api.updateProfile({ name: root.querySelector("#pr-name").value.trim(), org: root.querySelector("#pr-org").value.trim() });
      ctx.setUser(res.user);
      showToast("Profile updated");
    } catch (err) { showToast(err.message); }
  });
  root.querySelector("#acc-logout").addEventListener("click", () => ctx.logout());

  root.querySelector("#pw-form").addEventListener("submit", async e => {
    e.preventDefault();
    const box = root.querySelector("#pw-msg");
    box.hidden = true;
    try {
      await api.changePassword({ current_password: root.querySelector("#pw-cur").value, new_password: root.querySelector("#pw-new").value });
      root.querySelector("#pw-form").reset();
      showToast("Password changed securely");
    } catch (err) {
      box.hidden = false;
      box.textContent = err.message;
    }
  });

  root.querySelector("#key-form").addEventListener("submit", async e => {
    e.preventDefault();
    try {
      const res = await api.createApiKey(root.querySelector("#key-label").value.trim());
      const box = root.querySelector("#new-key-box");
      box.hidden = false;
      box.innerHTML = `<strong>Copy your new API key now (shown once only):</strong><pre class="snippet">${esc(res.token)}</pre>`;
      const me = await api.me();
      ctx.setUser(me.user);
      showToast("API key generated");
    } catch (err) { showToast(err.message); }
  });

  root.querySelectorAll("[data-rev-key]").forEach(b => b.addEventListener("click", async () => {
    if (!window.confirm("Revoke this API key immediately?")) return;
    try {
      await api.revokeApiKey(b.getAttribute("data-rev-key"));
      const me = await api.me();
      ctx.setUser(me.user);
      ctx.rerender();
      showToast("API key revoked");
    } catch (err) { showToast(err.message); }
  }));
}
