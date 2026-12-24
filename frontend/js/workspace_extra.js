/** Benchmark, team and account views. */

import { api } from "./api.js";
import { bindNav, publicFooter, publicNavbar } from "./shell.js";
import { clearFields, esc, fmtDate, markField, markHtml, showToast } from "./utils.js";

const OUTCOMES = { TP: ["low", "Caught"], TN: ["low", "Correctly passed"], FP: ["medium", "Wrongly flagged"], FN: ["critical", "Missed"] };
const errorHtml = (title, err) => `<section class="sheet empty"><h2>${title}</h2><p role="alert">${esc(err.message)}</p><button type="button" class="btn btn-primary" data-retry>Try again</button></section>`;

export function renderBenchmarks(root, ctx, { publicMode = false } = {}) {
  const b = ctx.benchmark;
  const wrap = inner => (publicMode
    ? `<div class="public-shell">${publicNavbar("benchmarks", ctx.user)}<main id="main" tabindex="-1" class="wrap page"><div class="page-head"><h1>Benchmark</h1><p>A synthetic test set, written for PkgCage. It shows that the rules do what they say. It doesn't predict how many real attacks they would catch.</p></div>${inner}</main>${publicFooter()}</div>` : inner);
  if (!b) {
    root.innerHTML = wrap(ctx.loadError ? errorHtml("The benchmark didn't load", ctx.loadError) : `<div class="skel" role="status" aria-label="Loading the benchmark"><i></i><i></i><i></i><i></i></div>`);
    if (publicMode) bindNav(root);
    root.querySelector("[data-retry]")?.addEventListener("click", ctx.retry);
    return;
  }
  const m = b.metrics, cm = b.confusion_matrix;
  let eco = "all", out = "all";
  root.innerHTML = wrap(`
    <div class="stack">
      ${publicMode ? "" : `<div class="note">A synthetic test set, written for PkgCage. It checks the rules. It doesn't predict how many real attacks they would catch.</div>`}
      <section class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">${esc(b.total_cases)} made up packages</h2><p class="sheet-note">A package counts as flagged at a score of ${esc(b.threshold_score)} or more. The project's own target is at least 90% caught and at most 5% wrongly flagged. ${m.meets_perf8 ? "This run meets it." : "This run misses it."}</p></div><button type="button" class="btn btn-primary" id="bm-rerun">Run again</button></div>
        <div class="table-scroll"><table class="matrix"><thead><tr><th scope="col"></th><th scope="col">Flagged</th><th scope="col">Not flagged</th></tr></thead><tbody>
          <tr><th scope="row">${esc(b.malicious_cases)} malicious</th><td><span class="num">${esc(cm.tp)}</span> caught</td><td><span class="num">${esc(cm.fn)}</span> missed</td></tr>
          <tr><th scope="row">${esc(b.benign_cases)} harmless</th><td><span class="num">${esc(cm.fp)}</span> wrongly flagged</td><td><span class="num">${esc(cm.tn)}</span> correctly passed</td></tr></tbody></table></div>
        <div class="sheet-body"><dl class="facts"><div><dt>Caught, on this set</dt><dd>${esc(m.detection_rate)}%</dd></div><div><dt>Wrongly flagged, on this set</dt><dd>${esc(m.false_positive_rate)}%</dd></div><div><dt>Precision</dt><dd>${esc(m.precision)}%</dd></div><div><dt>F1 score</dt><dd>${esc(m.f1_score)}%</dd></div></dl></div></section>
      <section class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">By ecosystem</h2><p class="sheet-note">The test set hands PkgCage the source code and registry data for every package. A real scan gets those for npm and PyPI only. The other five are checked by name, so expect it to catch far less there.</p></div></div><div class="sheet-body eco-bars">
        ${Object.entries(b.by_ecosystem).map(([k, s]) => { const ok = s.tp + s.tn; return `<div><span>${esc(k)}</span><span class="bar" aria-hidden="true"><i style="width:${Math.round((ok / Math.max(1, s.total)) * 100)}%"></i></span><span>${ok} of ${esc(s.total)} correct</span></div>`; }).join("")}</div></section>
      <section class="sheet"><div class="sheet-head stack-s">
          <div class="filters" role="group" aria-label="Ecosystem">${["all", ...Object.keys(b.by_ecosystem)].map(e => `<button type="button" class="filter" data-bm-eco="${esc(e)}" aria-pressed="${e === "all"}">${e === "all" ? "All ecosystems" : esc(e)}</button>`).join("")}</div>
          <div class="filters" role="group" aria-label="Outcome">${["all", "TP", "TN", "FP", "FN"].map(o => `<button type="button" class="filter" data-bm-out="${o}" aria-pressed="${o === "all"}">${o === "all" ? "All outcomes" : OUTCOMES[o][1]}</button>`).join("")}</div></div>
        <div class="table-scroll"><table class="restack"><thead><tr><th scope="col">Package</th><th scope="col">Score</th><th scope="col">Outcome</th><th scope="col">Ecosystem</th><th scope="col">Scenario</th><th scope="col">Rules</th></tr></thead><tbody id="bm-tbody"></tbody></table></div></section>
    </div>`);
  if (publicMode) bindNav(root);

  const rows = () => {
    const list = b.cases.filter(c => (eco === "all" || c.ecosystem === eco) && (out === "all" || c.outcome === out));
    root.querySelector("#bm-tbody").innerHTML = list.length ? list.map(c => `<tr><td class="pkg wrap-any">${esc(c.name)}<span class="pkg-v">@${esc(c.version)}</span></td><td><span class="num">${esc(c.score)}</span></td><td class="m-full">${markHtml(...(OUTCOMES[c.outcome] || ["incomplete", c.outcome]))}</td><td data-l="Ecosystem">${esc(c.ecosystem)}</td><td data-l="Scenario">${esc(c.category)}</td><td data-l="Rules" class="mono wrap-any">${c.rules.length ? c.rules.map(esc).join("<br>") : `<span class="muted">None</span>`}</td></tr>`).join("")
      : `<tr><td colspan="6" class="empty">No packages match these filters.</td></tr>`;
  };
  const bind = (attr, set) => root.querySelectorAll(`[${attr}]`).forEach(btn => btn.addEventListener("click", () => {
    set(btn.getAttribute(attr));
    root.querySelectorAll(`[${attr}]`).forEach(x => x.setAttribute("aria-pressed", String(x === btn)));
    rows();
  }));
  bind("data-bm-eco", v => { eco = v; });
  bind("data-bm-out", v => { out = v; });
  root.querySelector("#bm-rerun").addEventListener("click", async e => {
    const btn = e.currentTarget;
    btn.disabled = true; btn.textContent = "Running";
    try { await ctx.refreshBenchmark(); showToast("Benchmark finished"); if (ctx.alive()) ctx.rerender("#bm-rerun"); }
    catch (err) { showToast(`The benchmark didn't run. ${err.message}`, true); btn.disabled = false; btn.textContent = "Run again"; }
  });
  rows();
}

export async function renderTeam(root, ctx) {
  root.innerHTML = `<div class="stack"><div class="skel" role="status" aria-label="Loading the team"><i></i><i></i><i></i></div><div class="skel"><i></i><i></i><i></i><i></i></div></div>`;
  try {
    const [team, audit] = await Promise.all([api.team(), api.audit()]);
    if (!ctx.alive()) return;
    const members = team.members || [], events = audit.events || [];
    root.innerHTML = `
      <div class="stack">
        <section class="sheet"><div class="sheet-head"><h2 class="sheet-title">Members</h2><span class="muted">${members.length}</span></div>
          <div class="table-scroll"><table class="restack"><thead><tr><th scope="col">Name</th><th scope="col">Role</th><th scope="col">Organization</th><th scope="col">Email</th><th scope="col">Joined</th></tr></thead><tbody>
            ${members.length ? members.map(m => `<tr><td class="m-full pkg">${esc(m.name)}</td><td data-l="Role">${esc(String(m.role).replace(/_/g, " "))}</td><td data-l="Organization">${esc(m.org)}</td><td data-l="Email" class="wrap-any">${esc(m.email)}</td><td data-l="Joined">${esc(fmtDate(m.created_at))}</td></tr>`).join("") : `<tr><td colspan="5" class="empty">No members yet.</td></tr>`}</tbody></table></div></section>
        <section class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">Security log</h2><p class="sheet-note">Sign-ins, scans, policy changes and key changes.</p></div></div>
          <div class="table-scroll"><table class="restack"><thead><tr><th scope="col">Action</th><th scope="col">Who</th><th scope="col">Detail</th><th scope="col">When</th></tr></thead><tbody id="log-rows">
            ${events.length ? events.map(e => `<tr><td class="m-full mono">${esc(e.action)}</td><td data-l="Who" class="wrap-any">${esc(e.actor)}</td><td data-l="Detail" class="wrap-any">${esc(e.detail)}</td><td data-l="When">${esc(fmtDate(e.ts))}</td></tr>`).join("") : `<tr><td colspan="4" class="empty">Nothing logged yet.</td></tr>`}</tbody></table></div>
          ${events.length > 15 ? `<div class="sample-more"><button type="button" class="btn" id="log-more" aria-expanded="false">Show all ${events.length} events</button></div>` : ""}</section>
      </div>`;
    const rows = [...root.querySelectorAll("#log-rows tr")], more = root.querySelector("#log-more");
    const fold = shut => rows.forEach((r, i) => { r.hidden = shut && i >= 15; });
    if (more) {
      fold(true);
      more.addEventListener("click", () => {
        const open = more.getAttribute("aria-expanded") !== "true";
        fold(!open);
        more.setAttribute("aria-expanded", String(open));
        more.textContent = open ? "Show fewer" : `Show all ${events.length} events`;
      });
    }
  } catch (err) {
    if (!ctx.alive()) return;
    root.innerHTML = errorHtml("The team page didn't load", err);
    root.querySelector("[data-retry]").addEventListener("click", ctx.rerender);
  }
}

export function renderAccount(root, ctx) {
  const u = ctx.user, keys = u.api_keys || [];
  root.innerHTML = `
    <div class="stack">
      <div class="cols">
        <form id="prof-form" class="sheet"><div class="sheet-head"><h2 class="sheet-title">Profile</h2><span class="muted">${esc(String(u.role).replace(/_/g, " "))}</span></div><div class="sheet-body stack-s">
          <div class="field"><label for="pr-name">Full name</label><input id="pr-name" class="input" value="${esc(u.name)}" required autocomplete="name"></div>
          <div class="field"><label for="pr-email">Email</label><input id="pr-email" class="input" value="${esc(u.email)}" disabled></div>
          <div class="field"><label for="pr-org">Organization</label><input id="pr-org" class="input" value="${esc(u.org || "")}" autocomplete="organization"></div>
          <div id="pr-msg" class="alert" hidden role="alert"></div>
          <div class="row"><button type="submit" class="btn btn-primary" id="pr-save">Save profile</button><button type="button" class="btn" id="acc-logout">Sign out</button></div></div></form>
        <form id="pw-form" class="sheet"><div class="sheet-head"><h2 class="sheet-title">Password</h2></div><div class="sheet-body stack-s">
          <div class="field"><label for="pw-cur">Current password</label><input id="pw-cur" type="password" class="input" required autocomplete="current-password"></div>
          <div class="field"><label for="pw-new">New password</label><input id="pw-new" type="password" class="input" required autocomplete="new-password" aria-describedby="pw-h"><span class="hint" id="pw-h">At least 8 characters, with letters and a number or symbol.</span></div>
          <div id="pw-msg" class="alert" hidden role="alert"></div>
          <div><button type="submit" class="btn btn-primary" id="pw-save">Change password</button></div></div></form>
      </div>
      <section class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">API keys</h2><p class="sheet-note">For scanners that call the API. Each key is shown once.</p></div></div>
        <div class="sheet-body stack-s">
          <form id="key-form" class="fields"><div class="field"><label for="key-label">Key name</label><input id="key-label" class="input" placeholder="Build server" required></div><div><button type="submit" class="btn btn-primary">Create key</button></div></form>
          <div id="key-msg" class="alert" hidden role="alert"></div><div id="new-key-box" class="note" hidden></div></div>
        <div class="table-scroll"><table class="restack"><thead><tr><th scope="col">Name</th><th scope="col">Starts with</th><th scope="col">Created</th><th scope="col"><span class="sr-only">Revoke</span></th></tr></thead><tbody>
          ${keys.length ? keys.map(k => `<tr><td class="m-full pkg">${esc(k.label)}</td><td data-l="Starts with" class="mono">${esc(k.prefix)}</td><td data-l="Created">${esc(fmtDate(k.created_at))}</td><td class="m-full"><button type="button" class="btn btn-s btn-danger" data-rev-key="${esc(k.id)}" aria-label="Revoke ${esc(k.label)}">Revoke</button></td></tr>`).join("") : `<tr><td colspan="4" class="empty">No API keys yet.</td></tr>`}</tbody></table></div></section>
    </div>`;

  const $ = s => root.querySelector(s);
  const show = (box, title, err, input) => { box.hidden = false; box.innerHTML = `<strong>${title}</strong>${esc(err.message)}`; markField(input, box.id); };
  $("#prof-form").addEventListener("submit", async e => {
    e.preventDefault();
    $("#pr-msg").hidden = true;
    clearFields(root);
    try {
      const res = await api.updateProfile({ name: $("#pr-name").value.trim(), org: $("#pr-org").value.trim() });
      ctx.setUser(res.user);
      showToast("Profile saved");
      if (ctx.alive()) ctx.rerender("#pr-save");
    } catch (err) { show($("#pr-msg"), "Your profile wasn't saved", err, err.status === 400 ? $("#pr-name") : null); }
  });
  $("#acc-logout").addEventListener("click", () => ctx.logout());
  $("#pw-form").addEventListener("submit", async e => {
    e.preventDefault();
    $("#pw-msg").hidden = true;
    clearFields(root);
    try {
      await api.changePassword({ current_password: $("#pw-cur").value, new_password: $("#pw-new").value });
      $("#pw-form").reset();
      showToast("Password changed");
    } catch (err) { show($("#pw-msg"), "Your password wasn't changed", err, err.payload?.field === "current_password" ? $("#pw-cur") : err.status === 400 ? $("#pw-new") : null); }
  });
  $("#key-form").addEventListener("submit", async e => {
    e.preventDefault();
    $("#key-msg").hidden = true;
    clearFields(root);
    try {
      const res = await api.createApiKey($("#key-label").value.trim());
      const me = await api.me();
      ctx.setUser(me.user);
      if (!ctx.alive()) return showToast("API key created. Open Account to manage it");
      ctx.rerender();
      const box = document.getElementById("new-key-box");
      box.hidden = false;
      box.innerHTML = `<strong>Copy this key now. You won't see it again.</strong><pre class="snippet" tabindex="0">${esc(res.token)}</pre>`;
      box.querySelector("pre").focus();
      showToast("API key created");
    } catch (err) { if (ctx.alive()) show($("#key-msg"), "The key wasn't created", err, err.status === 400 ? $("#key-label") : null); }
  });
  root.querySelectorAll("[data-rev-key]").forEach(b => b.addEventListener("click", async () => {
    if (!window.confirm("Revoke this key? Anything using it stops working.")) return;
    b.disabled = true;
    try {
      await api.revokeApiKey(b.dataset.revKey);
      const me = await api.me();
      ctx.setUser(me.user);
      if (ctx.alive()) ctx.rerender("#key-label");
      showToast("API key revoked");
    } catch (err) { showToast(`The key wasn't revoked. ${err.message}`, true); b.disabled = false; }
  }));
}
