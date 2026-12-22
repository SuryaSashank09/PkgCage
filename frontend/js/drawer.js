/**
 * Slide-over Package Evidence Drawer (BR-1..BR-8, FR-7, FR-16, FR-23, SEC-8).
 * Hardened: focus trap, inert background, BR-8 defense-in-depth, inline errors,
 * safe focus restore, and race-safe allowlist submission.
 */

import { esc, fmtDuration, pkgBadgesHtml, showToast } from "./utils.js";

let lastFocus = null;
let openPkgToken = null;

function utcDateOffset(days) {
  return new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
}

function handleTrap(e) {
  if (e.key !== "Tab") return;
  const drawer = document.getElementById("drawer");
  if (!drawer || !drawer.classList.contains("open")) return;
  const focusable = drawer.querySelectorAll(
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
  );
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
}

export function openPackageDrawer(report, pkgId, triggerEl, { onAllowlist, onHighlightGraph } = {}) {
  const pkg = (report.packages || []).find(p => p.id === pkgId);
  if (!pkg) return;
  lastFocus = triggerEl || document.activeElement;
  const token = Symbol(pkgId);
  openPkgToken = token;

  const findings = (report.findings || []).filter(f => f.package_id === pkg.id);
  const run = (report.sandbox_runs || []).find(s => s.package_id === pkg.id);
  const canaries = (report.canaries || []).filter(c => c.package_id === pkg.id);
  const m = pkg.metadata || {};

  // Defense-in-depth BR-8 check from findings list as well as package flag
  const br8Locked = Boolean(
    pkg.allowlist_blocked ||
    findings.some(f => f.forces_score === 100 || f.signal_key === "canary_leak" || f.signal_key === "hash_mismatch")
  );

  document.getElementById("drawer-badges").innerHTML = pkgBadgesHtml(pkg);
  document.getElementById("drawer-title").textContent = `${pkg.name}@${pkg.version}`;
  document.getElementById("drawer-subtitle").textContent =
    `${pkg.ecosystem} · ${pkg.direct ? "Direct dependency" : "Transitive dependency"} · ${pkg.analysis_status}`;

  const pathsHtml = (pkg.paths && pkg.paths.length)
    ? pkg.paths.map(path =>
      `<div class="path-chain">${path.map((hop, idx) =>
        `<span class="path-hop ${idx === path.length - 1 ? "leaf" : ""}">${esc(hop.replace(/^(npm:|pypi:)/, ""))}</span>${idx < path.length - 1 ? '<span style="color:var(--fg-subtle)">&rarr;</span>' : ""}`
      ).join("")}</div>`
    ).join("")
    : `<div class="sub-text">Root package (no upstream parent).</div>`;

  const allowBlock = br8Locked
    ? `<div class="card card-crit"><strong>Allowlist Blocked (BR-8)</strong><div class="sub-text" style="color:#fecaca;margin-top:4px">${esc(pkg.allowlist_blocked_reason || "Canary leaks and integrity hash mismatches cannot be allowlisted.")}</div></div>`
    : pkg.allowlisted && pkg.allowlist_entry
    ? `<div class="card card-accent"><strong>Allowlisted in Policy (BR-7)</strong>
        <div class="kv-grid" style="margin-top:8px">
          <div class="kv-k">Approver</div><div class="kv-v mono">${esc(pkg.allowlist_entry.approver)}</div>
          <div class="kv-k">Expiry</div><div class="kv-v mono">${esc(pkg.allowlist_entry.expiry)}</div>
          <div class="kv-k">Reason</div><div class="kv-v">${esc(pkg.allowlist_entry.reason)}</div>
        </div></div>`
    : "";

  const incBlock = pkg.analysis_status === "incomplete"
    ? `<div class="card card-inc"><strong>Incomplete Analysis (BR-5)</strong><div class="sub-text" style="color:#e9d5ff;margin-top:4px">${esc(pkg.incomplete_reason || "A required stage did not finish.")}</div></div>`
    : "";

  const allowFormHtml = (() => {
    if (br8Locked || pkg.allowlisted || (Number(pkg.score) || 0) < 30 || !onAllowlist) return "";
    if (!pkg.integrity) {
      return `<div class="d-section"><h3>Allowlist Unavailable (BR-6)</h3><div class="card sub-text">A pinned integrity hash is required to allowlist a package version.</div></div>`;
    }
    return `<div class="d-section">
        <h3>Add Reviewed Allowlist Entry (BR-6, max 90 days)</h3>
        <form id="drawer-allow-form" class="card stack" style="gap:10px">
          <div class="field"><label for="da-reason">Justification</label><input id="da-reason" class="input-text" required placeholder="Why this package version is safe"></div>
          <div class="form-row">
            <div class="field"><label for="da-approver">Approver</label><input id="da-approver" class="input-text mono" required value="@sec-team/reviewer"></div>
            <div class="field"><label for="da-expiry">Expiry (YYYY-MM-DD)</label><input id="da-expiry" type="date" class="input-text mono" required min="${utcDateOffset(0)}" max="${utcDateOffset(90)}" value="${utcDateOffset(30)}"></div>
          </div>
          <div id="da-error" class="card card-crit" hidden role="alert"></div>
          <div><button type="submit" id="da-submit" class="btn btn-primary btn-sm">Approve &amp; Add to Policy</button></div>
        </form>
      </div>`;
  })();

  const safeStage = st => (["reputation", "static", "sandbox", "integrity"].includes(st) ? st : "reputation");
  const safeFlag = fl => (["normal", "warn", "critical"].includes(fl) ? fl : "normal");
  const safeSev = sv => (["critical", "high", "medium", "low"].includes(sv) ? sv : "low");

  const findingsHtml = findings.length
    ? findings.map(f => `
      <div class="card stack" style="gap:6px">
        <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;align-items:center">
          <div class="badge-row">
            <span class="badge b-stage-${safeStage(f.stage)}">${esc(f.stage)}</span>
            <span class="mono" style="font-size:12px;font-weight:700">${esc(f.rule_id)}</span>
          </div>
          <span class="mono" style="font-weight:700">${f.forces_score ? `Score &rarr; ${esc(f.forces_score)}` : `+${esc(f.points)} pts`}</span>
        </div>
        <div style="font-weight:600;font-size:13px">${esc(f.title)}</div>
        <div class="sub-text">${esc(f.evidence?.summary || "")}</div>
        ${f.evidence?.file ? `<div class="mono" style="font-size:11.5px;color:var(--accent)">${esc(f.evidence.file)}${f.evidence.line ? `:${esc(f.evidence.line)}` : ""}</div>` : ""}
        ${f.evidence?.snippet ? `<pre class="snippet">${esc(f.evidence.snippet)}</pre>` : ""}
        ${(f.evidence?.decoded_layers || []).map(l => `<pre class="snippet" style="border-color:var(--med-border);color:#fde68a">${esc(l)}</pre>`).join("")}
        <div class="sub-text"><strong style="color:var(--fg)">Action:</strong> ${esc(f.suggested_action || "")}</div>
      </div>
    `).join("")
    : `<div class="card sub-text">No findings recorded. ${esc(report.scan.clean_run_notice)}</div>`;

  document.getElementById("drawer-body").innerHTML = `
    <div class="d-section">
      <h3>Risk Score &amp; Rule Proof (BR-1 &ndash; BR-3)</h3>
      <div class="card" style="display:flex;align-items:center;gap:14px">
        <div class="score-dial ${safeSev(pkg.severity)}">${esc(Math.max(0, Math.min(100, Number(pkg.score) || 0)))}</div>
        <div>
          <div style="font-weight:700">${esc((pkg.severity || "low").toUpperCase())} &middot; Raw sum: <span class="mono">${esc(pkg.raw_score ?? pkg.score)}</span></div>
          <div class="sub-text">${esc(pkg.score_rule_note || "Sum of matched signals, each counted once, capped at 100.")}</div>
        </div>
      </div>
    </div>
    ${allowBlock}
    ${incBlock}
    <div class="d-section">
      <h3>Suggested Action</h3>
      <div class="card" style="font-size:13px">${esc(pkg.suggested_action || "No action required.")}</div>
    </div>
    <div class="d-section">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
        <h3 style="margin:0">Dependency Path from Root (FR-7)</h3>
        ${onHighlightGraph ? `<button type="button" class="btn btn-sm" id="drawer-hl-btn">Highlight in graph</button>` : ""}
      </div>
      <div class="card">${pathsHtml}${pkg.cycle_note ? `<div class="sub-text" style="color:var(--med);margin-top:8px">${esc(pkg.cycle_note)}</div>` : ""}</div>
    </div>
    <div class="d-section">
      <h3>Findings &amp; Evidence (${findings.length})</h3>
      <div class="stack" style="gap:10px">${findingsHtml}</div>
    </div>
    ${run ? `
      <div class="d-section">
        <h3>Sandbox strace Timeline (${esc(fmtDuration(run.duration_ms))})</h3>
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
        ${canaries.length ? `<div class="sub-text" style="margin-top:6px">Canaries: ${canaries.map(c => `<span class="mono">${esc(c.name)}</span> (${c.matched ? `<strong class="c-crit">LEAKED ${esc((c.encodings || []).join("/"))}</strong>` : "not leaked"})`).join(", ")}</div>` : ""}
      </div>
    ` : ""}
    <div class="d-section">
      <h3>Package Metadata (Escaped Text &middot; SEC-8)</h3>
      <div class="card">
        <div class="kv-grid">
          <div class="kv-k">Description</div><div class="kv-v">${esc(pkg.description || "—")}</div>
          <div class="kv-k">Source</div><div class="kv-v mono">${esc(pkg.source)}</div>
          <div class="kv-k">Integrity</div><div class="kv-v mono" style="font-size:11.5px">${esc(pkg.integrity || "none")}</div>
          ${m.publisher ? `<div class="kv-k">Publisher</div><div class="kv-v mono">${esc(m.publisher)}</div>` : ""}
          ${m.similar_to ? `<div class="kv-k">Similar to</div><div class="kv-v mono">${esc(m.similar_to)} (distance ${esc(m.dl_distance)})</div>` : ""}
          ${m.repository ? `<div class="kv-k">Repository</div><div class="kv-v mono">${esc(m.repository)} (${esc(m.repo_stars ?? 0)} stars)</div>` : ""}
          ${pkg.normalized_name ? `<div class="kv-k">Normalized (EC-6)</div><div class="kv-v mono">${esc(pkg.normalized_name)}</div>` : ""}
        </div>
      </div>
    </div>
    ${allowFormHtml}
  `;

  const hlBtn = document.getElementById("drawer-hl-btn");
  if (hlBtn) hlBtn.addEventListener("click", () => {
    closePackageDrawer();
    onHighlightGraph(pkg.id);
  });

  const form = document.getElementById("drawer-allow-form");
  if (form) {
    form.addEventListener("submit", async e => {
      e.preventDefault();
      const errBox = document.getElementById("da-error");
      const subBtn = document.getElementById("da-submit");
      errBox.hidden = true;
      const reason = document.getElementById("da-reason").value.trim();
      const approver = document.getElementById("da-approver").value.trim();
      const expiry = document.getElementById("da-expiry").value;
      if (!reason || !approver) {
        errBox.hidden = false;
        errBox.textContent = "Reason and approver cannot be blank.";
        return;
      }
      subBtn.disabled = true;
      subBtn.textContent = "Saving...";
      try {
        await onAllowlist({
          ecosystem: pkg.ecosystem,
          name: pkg.name,
          version: pkg.version,
          integrity: pkg.integrity,
          reason,
          approver,
          expiry,
        });
        showToast(`Allowlisted ${pkg.name}@${pkg.version} — re-run scan to apply updated gate.`);
        if (openPkgToken === token) closePackageDrawer();
      } catch (err) {
        errBox.hidden = false;
        errBox.textContent = err.message;
      } finally {
        subBtn.disabled = false;
        subBtn.textContent = "Approve & Add to Policy";
      }
    });
  }

  const shell = document.querySelector(".app-shell");
  if (shell) shell.setAttribute("inert", "");
  document.getElementById("drawer").classList.add("open");
  document.getElementById("drawer").setAttribute("aria-hidden", "false");
  document.getElementById("drawer-backdrop").classList.add("open");
  document.getElementById("drawer-backdrop").setAttribute("aria-hidden", "false");
  document.addEventListener("keydown", handleTrap);
  document.getElementById("drawer-close").focus();
}

export function closePackageDrawer() {
  const d = document.getElementById("drawer");
  if (!d || !d.classList.contains("open")) return;
  openPkgToken = null;
  document.removeEventListener("keydown", handleTrap);
  const shell = document.querySelector(".app-shell");
  if (shell) shell.removeAttribute("inert");
  d.classList.remove("open");
  d.setAttribute("aria-hidden", "true");
  document.getElementById("drawer-backdrop").classList.remove("open");
  document.getElementById("drawer-backdrop").setAttribute("aria-hidden", "true");
  if (lastFocus && document.contains(lastFocus) && typeof lastFocus.focus === "function") {
    lastFocus.focus();
  }
}
