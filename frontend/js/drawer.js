/**
 * Evidence drawer for one package. Traps focus, makes the page behind it inert,
 * and returns focus to the control that opened it.
 */

import { findingHtml, isSimulated, scoreRuleHtml, traceHtml } from "./report_ui.js";
import { clampScore, clearFields, esc, markField, markHtml, plain, pkgBadgesHtml, showToast } from "./utils.js";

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
  const sink = (report.sink_log || []).filter(e => e.package_id === pkg.id && e.canary_match);
  const m = pkg.metadata || {}, sim = isSimulated(report), incomplete = pkg.analysis_status === "incomplete";

  // Checked against the findings as well as the package flag, so one wrong flag can't open the form.
  const locked = Boolean(pkg.allowlist_blocked || findings.some(f => f.forces_score === 100 || f.signal_key === "canary_leak" || f.signal_key === "hash_mismatch"));

  document.getElementById("drawer-badges").innerHTML = pkgBadgesHtml(pkg);
  document.getElementById("drawer-title").textContent = `${pkg.name}@${pkg.version}`;
  document.getElementById("drawer-subtitle").textContent = `${pkg.ecosystem}, ${pkg.direct ? "direct" : "transitive"} dependency`;

  const paths = pkg.paths?.length
    ? pkg.paths.map(path => `<p class="path-chain">${path.map((hop, i) => `<span class="${i === path.length - 1 ? "strong" : ""}">${esc(hop.replace(/^(npm:|pypi:)/, ""))}</span>`).join('<span class="muted" aria-label="pulls in">&rarr;</span>')}</p>`).join("")
    : `<p class="muted">Nothing else pulled it in.</p>`;

  const allowed = locked
    ? `<div class="alert"><strong>This can't be allowlisted</strong>${esc(plain(pkg.allowlist_blocked_reason || "A leaked key or a hash mismatch always fails."))}</div>`
    : pkg.allowlisted && pkg.allowlist_entry
      ? `<div class="note stack-s"><p>${markHtml("allow", "Allowlisted")} It stays in the report but doesn't fail the scan.</p><dl class="kv"><dt>Approved by</dt><dd>${esc(pkg.allowlist_entry.approver)}</dd><dt>Expires</dt><dd>${esc(pkg.allowlist_entry.expiry)}</dd><dt>Reason</dt><dd>${esc(pkg.allowlist_entry.reason)}</dd></dl></div>` : "";

  let allowForm = "";
  if (!locked && !pkg.allowlisted && clampScore(pkg.score) >= 30 && onAllowlist) {
    allowForm = !pkg.integrity
      ? `<section><h3>Allow this version</h3><p class="note">The lockfile has no hash for this package, so it can't be allowlisted.</p></section>`
      : `<section><h3>Allow this version</h3>
        <form id="drawer-allow-form" class="sheet sheet-body stack-s">
          <div class="field"><label for="da-reason">Why is it safe?</label><input id="da-reason" class="input" required></div>
          <div class="fields"><div class="field"><label for="da-approver">Approved by</label><input id="da-approver" class="input" required value="@sec-team/reviewer"></div>
            <div class="field"><label for="da-expiry">Expires, 90 days at most</label><input id="da-expiry" type="date" class="input" required min="${utcDateOffset(0)}" max="${utcDateOffset(90)}" value="${utcDateOffset(30)}"></div></div>
          <div id="da-error" class="alert" hidden role="alert"></div>
          <div><button type="submit" id="da-submit" class="btn btn-primary">Add to allowlist</button></div>
        </form></section>`;
  }

  document.getElementById("drawer-body").innerHTML = `
    ${incomplete ? `<div class="gap"><strong>Not fully checked. This is not a pass</strong>${esc(plain(pkg.incomplete_reason || "A required check didn't finish."))}</div>` : ""}
    <section><h3>Score ${clampScore(pkg.score)}${incomplete ? " so far" : ""}</h3><div class="sheet sheet-body">${scoreRuleHtml(report, pkg, findings)}</div></section>
    <section><h3>What to do</h3><p>${esc(plain(pkg.suggested_action || "Nothing right now."))}</p></section>
    ${allowed}
    <section><h3>Evidence</h3><div class="ev-list">${findings.length ? findings.map(f => findingHtml(f, sim)).join("") : `<p class="note">No rule matched. ${esc(plain(report.scan.clean_run_notice))}</p>`}</div></section>
    ${sink.length ? `<section><h3>What reached the sink</h3><div class="ev-list">${sink.map(e => `<div class="ev"><div class="ev-main"><dl class="kv"><dt>Destination</dt><dd class="mono">${esc(e.destination)}</dd><dt>Request</dt><dd class="mono">${esc(e.detail)}</dd><dt>Fake key</dt><dd><span class="canary">${esc(e.canary_name || "Matched")}</span>, sent as ${esc(e.encoding)}</dd></dl></div><div class="ev-src ${sim ? "" : "logged"}"><b>${sim ? "Simulated" : "Sink"}</b><span>${esc(e.protocol)}, ${esc(e.timestamp_ms)} ms</span></div></div>`).join("")}</div></section>` : ""}
    ${run ? `<section><h3>System calls</h3>${traceHtml(run.events, sim)}
      ${canaries.length ? `<p class="small muted keys">Fake keys: ${canaries.map(c => `<span class="mono">${esc(c.name)}</span> ${c.matched ? "leaked" : "not seen at the sink"}`).join(", ")}.</p>` : ""}</section>`
      : `<section><h3>Sandbox</h3><p class="note">This package didn't run in the sandbox.</p></section>`}
    <section><div class="row between"><h3>Pulled in by</h3>${onHighlightGraph ? `<button type="button" class="btn btn-s" id="drawer-hl-btn">Show in graph</button>` : ""}</div>${paths}${pkg.cycle_note ? `<p class="small muted">${esc(plain(pkg.cycle_note))}</p>` : ""}</section>
    <section><h3>Package details</h3><dl class="kv">
      <dt>Description</dt><dd>${esc(pkg.description || "None")}</dd>
      <dt>Source</dt><dd class="mono">${esc(pkg.source)}</dd>
      <dt>Hash</dt><dd class="mono">${esc(pkg.integrity || "None in the lockfile")}</dd>
      ${m.publisher ? `<dt>Publisher</dt><dd>${esc(m.publisher)}</dd>` : ""}
      ${m.similar_to ? `<dt>Looks like</dt><dd>${esc(m.similar_to)}, ${esc(m.dl_distance)} ${Number(m.dl_distance) === 1 ? "edit" : "edits"} away</dd>` : ""}
      ${m.repository ? `<dt>Repository</dt><dd class="mono">${esc(m.repository)} (${esc(m.repo_stars ?? 0)} stars)</dd>` : ""}
      ${pkg.normalized_name && pkg.normalized_name !== pkg.name ? `<dt>Compared as</dt><dd class="mono">${esc(pkg.normalized_name)}</dd>` : ""}
    </dl></section>
    ${allowForm}`;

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
      clearFields(form);
      const reason = document.getElementById("da-reason").value.trim();
      const approver = document.getElementById("da-approver").value.trim();
      const expiry = document.getElementById("da-expiry").value;
      if (!reason || !approver) {
        errBox.hidden = false;
        errBox.innerHTML = "<strong>Add a reason and an approver</strong>Both are kept with the exception.";
        markField(document.getElementById(reason ? "da-approver" : "da-reason"), "da-error");
        return;
      }
      subBtn.disabled = true;
      subBtn.textContent = "Adding";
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
        showToast(`${pkg.name}@${pkg.version} added. Scan again to apply it`);
        if (openPkgToken === token) closePackageDrawer();
      } catch (err) {
        errBox.hidden = false;
        errBox.innerHTML = `<strong>It wasn't added</strong>${esc(plain(err.message))}`;
        if (err.payload?.field === "expiry") markField(document.getElementById("da-expiry"), "da-error");
      } finally {
        subBtn.disabled = false;
        subBtn.textContent = "Add to allowlist";
      }
    });
  }

  document.getElementById("app-root").setAttribute("inert", "");
  document.documentElement.classList.add("drawer-open");
  document.getElementById("drawer-body").scrollTop = 0;
  document.getElementById("drawer").classList.add("open");
  document.getElementById("drawer").setAttribute("aria-hidden", "false");
  document.getElementById("drawer-backdrop").classList.add("open");
  document.addEventListener("keydown", handleTrap);
  document.getElementById("drawer-close").focus();
}

export function closePackageDrawer() {
  const d = document.getElementById("drawer");
  if (!d || !d.classList.contains("open")) return;
  openPkgToken = null;
  document.removeEventListener("keydown", handleTrap);
  document.getElementById("app-root").removeAttribute("inert");
  document.documentElement.classList.remove("drawer-open");
  d.classList.remove("open");
  d.setAttribute("aria-hidden", "true");
  document.getElementById("drawer-backdrop").classList.remove("open");
  if (lastFocus && document.contains(lastFocus) && typeof lastFocus.focus === "function") {
    lastFocus.focus();
  }
}
