/** Workspace views. Every string from the API goes through esc(). */

import { api, downloadExport } from "./api.js";
import { openPackageDrawer } from "./drawer.js";
import { mountGraph } from "./graph.js";
import { zonesHtml } from "./public_views.js";
import { bindPause, createScene, pauseHtml } from "./scene.js";
import { byScore, censusHtml, filtersHtml, findingHtml, isQuiet, isSimulated, matches, packageRowsHtml, packageTableHtml, sandboxRan, skippedLine, sourceRead, traceHtml, verdictHtml } from "./report_ui.js";
import { RULE_SPECS, announce, clearFields, computeCounts, esc, fmtDate, fmtDuration, markField, markHtml, plain, safeSev, scanName, scanTitle, showToast, verdictMark } from "./utils.js";

const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
const ECOSYSTEMS = [["npm", "npm"], ["pypi", "PyPI"], ["cargo", "Cargo"], ["go", "Go"], ["maven", "Maven"], ["rubygems", "RubyGems"], ["composer", "Composer"]];
const LANGUAGES = [["python", "Python", "module.py"], ["javascript", "JavaScript or TypeScript", "index.js"], ["rust", "Rust", "build.rs"], ["go", "Go", "init.go"], ["java", "Java", "Loader.java"], ["ruby", "Ruby", "extconf.rb"], ["php", "PHP", "helpers.php"]];

const options = (list, sel) => list.map(([v, l]) => `<option value="${esc(v)}" ${v === sel ? "selected" : ""}>${esc(l)}</option>`).join("");
const dateIn = days => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
const shortId = id => esc(String(id || "").replace(/^(npm|pypi):/, ""));
const alertHtml = (title, detail) => `<div class="alert" role="alert"><strong>${esc(title)}</strong>${esc(plain(detail))}</div>`;
const showAlert = (box, title, detail, input) => { box.hidden = false; box.innerHTML = `<strong>${esc(title)}</strong>${esc(plain(detail))}`; markField(input, box.id); };

function countsHtml(c = {}) {
  const parts = ["critical", "high", "medium", "incomplete"].filter(k => c[k]).map(k => markHtml(k, `${c[k]} ${k}`));
  return `<div class="row">${parts.join("") || `<span class="muted">Nothing above low</span>`}</div>`;
}

function noScan(ctx, root, title, text) {
  root.innerHTML = `<section class="sheet empty"><h2>${title}</h2><p>${text}</p><button type="button" class="btn btn-primary" id="go-scan">Scan a lockfile</button></section>`;
  root.querySelector("#go-scan").addEventListener("click", () => ctx.navigate("scanner"));
}

// Overview
const RESULT_NOTE = { parcel: "Red is what reached your limit", unchecked: "Pink is what wasn't fully checked", cleared: "Nothing reached your limit" };
const resultShape = rep => rep.scan.verdict === "FAIL" ? "parcel" : rep.scan.verdict === "PASS" && !computeCounts(rep).incomplete && rep.packages.every(p => sourceRead(rep, p)) ? "cleared" : "unchecked";

export function renderOverview(root, ctx) {
  const { health, scans, activeReport: rep, navigate, openScan } = ctx;
  const docker = health?.docker?.available, allow = (ctx.policy?.allowlist || []).length;
  const fails = scans.filter(s => s.verdict === "FAIL").length, passes = scans.filter(s => s.verdict === "PASS").length;
  const top = rep ? [...rep.packages].filter(p => p.score > 0 || p.analysis_status === "incomplete").sort(byScore).slice(0, 4) : [];
  const tile = (nav, label, value, foot) => `<button type="button" class="tile" data-nav="${nav}"><span class="small">${label}</span><b>${esc(value)}</b><span class="small muted">${esc(foot)}</span></button>`;

  root.innerHTML = `
    <div class="stack">
      ${rep ? `
        <div class="result">${verdictHtml(rep, `<button type="button" class="btn" id="ov-go-report">Open report</button>`)}<div class="result-stage"><canvas aria-hidden="true"></canvas><div class="result-foot"><p class="small">${RESULT_NOTE[resultShape(rep)]}</p>${pauseHtml()}</div></div></div>
        <section class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">${esc(scanName(rep.snapshot_label || rep.scan.project_name))}</h2><p class="sheet-note">One block for each package. ${esc(fmtDate(rep.scan.started_at))}. ${isSimulated(rep) ? "The sandbox part is simulated" : sandboxRan(rep) ? "Some packages ran in the sandbox" : "No package ran in the sandbox"}</p></div></div>
          <div class="sheet-body">${censusHtml(rep, true)}</div>
          ${top.length ? packageTableHtml("ov-rows") : ""}</section>`
      : `<section class="sheet empty"><h2>No scans yet</h2><p>Scan a lockfile to see what its packages do before you install them.</p><button type="button" class="btn" id="ov-go-report">Open report</button></section>`}

      <div class="ov-grid">
      <section class="sheet">
        <div class="sheet-head"><h2 class="sheet-title">Recent scans</h2><button type="button" class="btn btn-s" data-nav="history">History and compare</button></div>
        ${scanTable(scans.slice(0, 6), s => `<button type="button" class="btn btn-s" aria-label="Open ${esc(scanTitle(s))}">Open</button>`, true)}
      </section>
      <section class="sheet setup" aria-label="Setup">
        ${tile("history", "Stored scans", scans.length, `${fails} failed, ${passes} passed`)}
        ${tile("report", "Critical in this scan", rep ? computeCounts(rep).critical : 0, rep ? rep.scan.project_name : "No scan selected")}
        ${tile("sandbox", "Sandbox", docker ? "Ready" : "Not available", docker ? "See where package code can run" : "Docker isn't running, so packages don't run")}
        ${tile("policy", "Limit", { critical: "80", high: "60", medium: "30" }[ctx.policy?.threshold] || "60", `${allow} allowlisted ${allow === 1 ? "package" : "packages"}. Applies to new scans`)}
        <div class="setup-go"><button type="button" class="btn btn-primary" id="ov-go-scanner">Scan a lockfile</button><button type="button" class="btn" id="ov-go-lab">Try a name or code</button></div>
      </section>
      </div>
    </div>`;

  root.querySelector("#ov-go-scanner").addEventListener("click", () => navigate("scanner"));
  root.querySelector("#ov-go-report").addEventListener("click", () => navigate("report"));
  root.querySelector("#ov-go-lab").addEventListener("click", () => navigate("lab"));
  root.querySelectorAll("[data-nav]").forEach(el => el.addEventListener("click", () => navigate(el.dataset.nav)));
  root.querySelectorAll("[data-scan]").forEach(tr => { tr.classList.add("go"); tr.addEventListener("click", () => openScan(tr.dataset.scan, "report")); });
  if (top.length) {
    const rows = root.querySelector("#ov-rows");
    rows.innerHTML = packageRowsHtml(rep, top);
    rows.addEventListener("click", e => { const tr = e.target.closest("[data-pid]"); if (tr) drawerFor(rep, ctx)(tr.dataset.pid, tr.querySelector("button")); });
  }
  if (!rep) return null;
  const scene = createScene(root.querySelector(".result canvas"), [resultShape(rep)], { count: 7000, pointerTarget: root.querySelector(".result-stage") });
  scene.set({ scale: 1.24 });
  bindPause(root, [scene]);
  return () => scene.destroy();
}

function scanTable(scans, actions, brief = false) {
  return `<div class="table-scroll"><table class="restack">
    <thead><tr><th scope="col">Scan</th><th scope="col">Verdict</th><th scope="col">Packages</th><th scope="col">Found</th>${brief ? "" : `<th scope="col">Lockfile</th>`}<th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
    <tbody>${scans.length ? scans.map(s => `
      <tr data-scan="${esc(s.scan_id)}" class="${s.verdict === "INCOMPLETE" ? "is-gap" : ""}">
        <td class="m-full"><div class="pkg wrap-any">${esc(scanName(s.snapshot_label))}</div>${brief ? "" : `<div class="muted tiny mono wrap-any">${esc(s.scan_id)}</div>`}<div class="muted">${esc(fmtDate(s.started_at))}</div></td>
        <td data-l="Verdict"><div>${verdictMark(s.verdict)}<div class="muted nowrap">Exit code ${esc(s.exit_code)}</div></div></td>
        <td data-l="Packages">${esc(s.total_packages)}</td>
        <td data-l="Found">${countsHtml(s.counts)}</td>
        ${brief ? "" : `<td data-l="Lockfile">${esc(s.lockfile_format)}</td>`}
        <td class="m-full">${actions(s)}</td>
      </tr>`).join("") : `<tr><td colspan="6" class="empty">No scans stored yet.</td></tr>`}</tbody></table></div>`;
}

// Scan a lockfile
export function renderScanner(root, ctx) {
  const fixtures = ctx.fixtures || [];
  let fixtureId = null;
  root.innerHTML = `
    <div class="stack">
      <form id="scan-form" class="sheet" novalidate>
        <div class="sheet-head"><div><h2 class="sheet-title">Your lockfile</h2><p class="sheet-note">Seven formats, up to 20 MB. For Python, pin every version, like requests==2.32.3.</p></div>
          <div><input id="lockfile-upload" type="file" accept=".json,.txt,.lock,.mod,.sum,.xml" hidden><button type="button" class="btn" id="upload-btn">Choose a file</button></div></div>
        <div class="sheet-body stack">
          <div class="fields">
            <div class="field"><label for="sf-filename">Filename</label><input id="sf-filename" class="input mono" value="package-lock.json" required></div>
            <div class="field"><label for="sf-label">Label <span class="muted">(optional)</span></label><input id="sf-label" class="input" placeholder="PR 43, dependency update"></div>
          </div>
          <div class="field"><label for="sf-content">Contents</label><textarea id="sf-content" class="input" required spellcheck="false"></textarea><span class="hint" id="sf-source"></span></div>
          <div>
            <label class="check"><input id="sf-nosbx" type="checkbox"><span>Skip the sandbox. npm and PyPI packages are marked incomplete.</span></label>
            <label class="check"><input id="sf-offline" type="checkbox"><span>Stay offline. Registry and reputation checks don't run, so packages are marked incomplete.</span></label>
          </div>
          <div id="scan-error" class="alert" hidden role="alert"></div>
          <div id="scan-live" class="result-stage" hidden aria-hidden="true"><canvas></canvas></div>
          <div class="row"><button type="submit" class="btn btn-primary" id="run-scan-btn">Scan</button><span id="scan-status" class="small muted" aria-hidden="true"></span></div>
        </div>
      </form>
      <section class="sheet">
        <div class="sheet-head"><div><h2 class="sheet-title">Or start from a demo</h2><p class="sheet-note">The findings are scripted and the sandbox results are simulated.</p></div></div>
        <div class="demo-list">${fixtures.length ? fixtures.map(f => `<button type="button" data-fixture-id="${esc(f.id)}" aria-pressed="false"><b>${esc(scanName(f.label))}</b><span class="muted">${esc(plain(f.description))}</span></button>`).join("") : `<p class="sheet-body muted">No demos on this server.</p>`}</div>
      </section>
    </div>`;

  const $ = s => root.querySelector(s);
  const err = $("#scan-error"), content = $("#sf-content"), name = $("#sf-filename"), label = $("#sf-label"), source = $("#sf-source"), status = $("#scan-status");
  const setSource = (id, text) => {
    fixtureId = id; source.textContent = text; err.hidden = true;
    clearFields(root);
    root.querySelectorAll("[data-fixture-id]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.fixtureId === id)));
  };
  const loadFixture = f => { name.value = f.filename; label.value = scanName(f.label); content.value = f.content; setSource(f.id, "Demo contents. Edit them and they are scanned as your own file."); };
  if (fixtures[0]) loadFixture(fixtures[0]);

  // An edited demo is a new file, so it loses the demo's name.
  content.addEventListener("input", () => {
    const f = fixtures.find(x => x.id === fixtureId);
    if (f && label.value === scanName(f.label)) label.value = "";
    setSource(null, "");
  });
  root.querySelectorAll("[data-fixture-id]").forEach(b => b.addEventListener("click", () => {
    const f = fixtures.find(x => x.id === b.dataset.fixtureId);
    if (!f) return;
    loadFixture(f);
    showToast(`${scanName(f.label)} loaded`);
    $("#run-scan-btn").focus();
  }));
  $("#upload-btn").addEventListener("click", () => $("#lockfile-upload").click());
  $("#lockfile-upload").addEventListener("change", e => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) return showAlert(err, "That file is too large", `${file.name} is ${(file.size / 1048576).toFixed(1)} MB. The limit is 20 MB.`);
    const reader = new FileReader();
    reader.onload = () => { name.value = file.name; label.value = ""; content.value = String(reader.result); setSource(null, `Loaded from ${file.name}`); showToast(`${file.name} loaded`); };
    reader.onerror = () => showAlert(err, "That file couldn't be read", `Check that ${file.name} still exists, then choose it again.`);
    reader.readAsText(file);
  });

  $("#scan-form").addEventListener("submit", async e => {
    e.preventDefault();
    err.hidden = true;
    clearFields(root);
    const bad = (title, detail, input = content) => showAlert(err, title, detail, input);
    if (!content.value.trim()) return bad("There's nothing to scan", "Paste a lockfile or choose a file.");
    const btn = $("#run-scan-btn"), flags = { no_sandbox: $("#sf-nosbx").checked, offline: $("#sf-offline").checked };
    const payload = fixtureId ? { fixture_id: fixtureId, ...flags } : { filename: name.value.trim(), label: label.value.trim() || undefined, content: content.value, ...flags };
    btn.disabled = true;
    const t0 = Date.now();
    // The clock is for the eye. Screen readers hear the start, every 30 seconds, and the end.
    const show = () => {
      const s = Math.round((Date.now() - t0) / 1000);
      status.textContent = `Scan running, ${s} s. Each package in the sandbox can take up to 2 minutes.`;
      if (s % 30 === 0) announce(s ? `Still scanning, ${s} seconds` : "Scan running");
    };
    show();
    const timer = setInterval(show, 1000);
    // Quick scans never get this far, so nothing flashes.
    let scene = null;
    const live = $("#scan-live"), late = setTimeout(() => {
      if (!ctx.alive()) return;
      live.hidden = false;
      scene = createScene(live.querySelector("canvas"), ["unchecked"], { count: 7000 });
      scene.set({ scale: 1.08 });
    }, 700);
    try {
      const res = await api.createScan(payload);
      await ctx.refreshScans(res.scan.scan_id);
      const v = { FAIL: "failed", PASS: "passed" }[res.scan.verdict] || "is incomplete";
      showToast(`Scan finished. It ${v}`);
      if (ctx.alive()) ctx.navigate("report");
    } catch (x) {
      if (!ctx.alive()) return showToast(`The scan stopped: ${plain(x.message)}`, true);
      const where = [x.payload?.line && `Line ${x.payload.line}`, x.payload?.field && `Field ${x.payload.field}`].filter(Boolean).join(", ");
      if (x.status === 400) bad("The lockfile can't be read", `${x.message}${where ? ` (${where})` : ""} Fix it and scan again.`, /unsupported|filename|recogni[sz]ed/i.test(x.message) ? name : content);
      else if (x.timeout) showAlert(err, "No answer yet", "The scan may still finish. Look for it in History in a few minutes.");
      else showAlert(err, "The scan didn't run", x.message);
    } finally {
      clearInterval(timer); clearTimeout(late); scene?.destroy();
      live.hidden = true;
      if (scene) live.replaceChildren(document.createElement("canvas"));
      if (ctx.alive()) { btn.disabled = false; status.textContent = ""; }
    }
  });
}

function drawerFor(report, ctx, graph) {
  return (pkgId, el) => openPackageDrawer(report, pkgId, el, {
    onAllowlist: async entry => { await api.addAllowlist(entry); await ctx.refreshPolicy(); },
    onHighlightGraph: graph ? id => { graph()?.highlight(id); document.getElementById("rep-graph-panel")?.scrollIntoView({ block: "start" }); } : undefined,
  });
}

// Report
export function renderReport(root, ctx) {
  const rep = ctx.activeReport;
  if (!rep) return noScan(ctx, root, "No report to show", "Scan a lockfile, or open an earlier scan from History.");
  const s = rep.scan, text = new Map();
  for (const f of rep.findings || []) {
    text.set(f.package_id, `${text.get(f.package_id) || ""} ${[f.rule_id, f.title, f.evidence?.summary, f.evidence?.snippet, ...(f.evidence?.decoded_layers || [])].filter(Boolean).join(" ")}`.toLowerCase());
  }
  let filter = "all", search = "", folded = true;
  const seg = (m, l, on) => `<button type="button" class="btn btn-s" aria-pressed="${on}" data-gmode="${m}">${l}</button>`;

  root.innerHTML = `
    <div class="stack">
      ${verdictHtml(rep, `<button type="button" class="btn" data-export="html">HTML report</button><button type="button" class="btn" data-export="json">JSON</button><button type="button" class="btn" data-export="sbom">SBOM</button>`)}
      ${isSimulated(rep) ? `<div class="gap"><strong>The sandbox results are simulated</strong>No package ran. They come from a demo script that ships with PkgCage.</div>` : ""}
      <section class="sheet">
        <div class="sheet-head"><div><h2 class="sheet-title">${esc(scanName(rep.snapshot_label || s.project_name))}</h2><p class="sheet-note">${esc(plain(rep.snapshot_description || ""))}</p></div></div>
        <div class="sheet-body stack">
          ${censusHtml(rep)}
          <dl class="facts">
            <div><dt>Scan ID</dt><dd class="mono">${esc(s.scan_id)}</dd></div><div><dt>Lockfile</dt><dd>${esc(s.lockfile_format)}</dd></div>
            <div><dt>Limit</dt><dd>${esc(s.threshold_score ?? 60)}, ${esc(s.threshold || "high")}</dd></div><div><dt>Took</dt><dd>${esc(fmtDuration(s.duration_ms))}, ${esc(rep.summary?.cache_hits ?? 0)} from cache</dd></div>
            <div><dt>Sandbox</dt><dd>${isSimulated(rep) ? "Simulated" : sandboxRan(rep) ? esc(String(s.git_context?.runner || "Unknown").replace(/_/g, " ")) : "Didn't run"}</dd></div>
          </dl>
          <p class="small muted">${esc(plain(s.clean_run_notice))}</p>
        </div>
      </section>

      <section class="sheet">
        <div class="sheet-head"><div class="filters" id="rep-filters" role="group" aria-label="Filter packages">${filtersHtml(rep, filter)}</div>
          <div class="field search"><label for="rep-search" class="sr-only">Search packages, rules and code</label><input id="rep-search" type="search" class="input" placeholder="Search name, rule or code"></div></div>
        <p class="sr-only" id="rep-count" role="status"></p>
        ${packageTableHtml("rep-tbody")}
      </section>

      <section class="sheet" id="rep-graph-panel">
        <div class="sheet-head"><div><h2 class="sheet-title">What pulled in what</h2><p class="sheet-note">Choose a package to trace its path and open its evidence. Drag or use the arrows to move.</p></div>
          <div class="row">${seg("all", "All", true)}${seg("flagged", "Flagged", false)}${seg("direct", "Direct", false)}
            <button type="button" class="btn btn-s" id="dg-zoom-in" aria-label="Zoom in">+</button><button type="button" class="btn btn-s" id="dg-zoom-out" aria-label="Zoom out">&minus;</button><button type="button" class="btn btn-s" id="dg-fit">Fit</button>
            ${[["1,0", "left", "&larr;"], ["0,1", "up", "&uarr;"], ["0,-1", "down", "&darr;"], ["-1,0", "right", "&rarr;"]].map(([d, l, a]) => `<button type="button" class="btn btn-s" data-pan="${d}" aria-label="Move ${l}">${a}</button>`).join("")}</div></div>
        <div class="graph-wrap" id="dep-graph-wrap"><svg id="dep-graph-svg" class="graph-svg" role="group" aria-label="Dependency graph"></svg><div id="dep-path-toast" class="path-note" hidden></div></div>
      </section>
    </div>`;

  root.querySelectorAll("[data-export]").forEach(b => b.addEventListener("click", async () => {
    b.disabled = true;
    try { await downloadExport(s.scan_id, b.dataset.export); showToast(`${b.textContent} downloaded`); }
    catch (x) { showToast(`The download failed. ${x.message}`, true); }
    finally { b.disabled = false; }
  }));

  let graph = null;
  const open = drawerFor(rep, ctx, () => graph);
  graph = mountGraph(root.querySelector("#rep-graph-panel"), rep, { onSelectPkg: open });

  const body = root.querySelector("#rep-tbody"), box = root.querySelector("#rep-filters");
  const rows = () => {
    const q = search.trim().toLowerCase();
    const list = (rep.packages || []).filter(p => matches(p, filter) && (!q || `${p.name} ${p.version} ${p.description || ""} ${p.incomplete_reason || ""} ${text.get(p.id) || ""}`.toLowerCase().includes(q))).sort(byScore);
    const quiet = list.filter(isQuiet), fold = folded && !q && filter === "all" && quiet.length > 3 && quiet.length < list.length;
    body.innerHTML = packageRowsHtml(rep, fold ? list.filter(p => !isQuiet(p)) : list)
      + (fold ? `<tr><td colspan="6" class="m-full"><div class="row"><button type="button" class="btn btn-s" data-unfold>Show ${quiet.length} packages with no findings</button><span class="muted">${skippedLine(rep, quiet)}</span></div></td></tr>` : "");
    root.querySelector("#rep-count").textContent = `${list.length} packages shown`;
  };
  box.addEventListener("click", e => {
    const b = e.target.closest("[data-f]");
    if (!b) return;
    filter = b.dataset.f; folded = false;
    box.querySelectorAll("[data-f]").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
    rows();
  });
  body.addEventListener("click", e => {
    if (!e.target.closest("[data-unfold]")) return;
    const at = body.querySelectorAll("[data-pid]").length;
    folded = false; rows();
    body.querySelectorAll("[data-pid] button")[at]?.focus();
  });
  body.addEventListener("click", e => { const tr = e.target.closest("[data-pid]"); if (tr) open(tr.dataset.pid, tr.querySelector("button")); });
  root.querySelector("#rep-search").addEventListener("input", e => { search = e.target.value; rows(); });
  rows();
}

// History
export function renderHistory(root, ctx) {
  const scans = ctx.scans || [], can = scans.length >= 2;
  const opts = scans.map(s => `<option value="${esc(s.scan_id)}">${esc(scanTitle(s))}</option>`).join("");
  root.innerHTML = `
    <div class="stack">
      <section class="sheet">
        <div class="sheet-head"><div><h2 class="sheet-title">Compare two scans</h2><p class="sheet-note">${can ? "See which packages were added, removed or scored differently." : "You need at least two scans to compare."}</p></div></div>
        <div class="sheet-body stack">
          <div class="fields">
            <div class="field"><label for="diff-base">Before</label><select id="diff-base" class="input" ${can ? "" : "disabled"}>${opts}</select></div>
            <div class="field"><label for="diff-head">After</label><select id="diff-head" class="input" ${can ? "" : "disabled"}>${opts}</select></div>
            <div><button type="button" class="btn btn-primary" id="run-diff-btn" ${can ? "" : "disabled"}>Compare</button></div>
          </div>
          <div id="diff-result" aria-live="polite"></div>
        </div>
      </section>
      <section class="sheet"><div class="sheet-head"><h2 class="sheet-title">All scans</h2><span class="muted">${scans.length}</span></div>
        ${scanTable(scans, s => `<div class="row"><button type="button" class="btn btn-s" data-view="${esc(s.scan_id)}" aria-label="Open ${esc(scanTitle(s))}">Open</button><button type="button" class="btn btn-s btn-danger" data-del="${esc(s.scan_id)}" aria-label="Delete ${esc(scanTitle(s))}">Delete</button></div>`)}
      </section>
    </div>`;
  const $ = s => root.querySelector(s);
  if (can) { $("#diff-base").value = scans[1].scan_id; $("#diff-head").value = scans[0].scan_id; }

  $("#run-diff-btn").addEventListener("click", async () => {
    const base = $("#diff-base").value, head = $("#diff-head").value, out = $("#diff-result"), btn = $("#run-diff-btn");
    if (!base || !head) return;
    if (base === head) { out.innerHTML = alertHtml("Those are the same scan", "Choose a different scan for Before or After."); return; }
    btn.disabled = true;
    out.innerHTML = `<div class="skel" role="status" aria-label="Comparing"><i></i><i></i></div>`;
    try {
      const d = await api.diffScans(base, head);
      const row = (kind, p, score, detail) => `<tr><td class="m-full strong">${kind}</td><td data-l="Package" class="wrap-any">${esc(p.name)}@${esc(p.version)}</td><td data-l="Score">${score}</td><td data-l="Status">${detail}</td></tr>`;
      const list = [
        ...d.added.map(p => row("+ Added", p, esc(p.score), markHtml(safeSev(p.severity)))),
        ...d.removed.map(p => row("&minus; Removed", p, esc(p.score), markHtml(safeSev(p.severity)))),
        ...d.changed.map(p => row("&ne; Changed", p, `${esc(p.base_score)} to ${esc(p.head_score)} (${p.delta >= 0 ? "+" : ""}${esc(p.delta)})`,
          `<span>${esc(p.base_status || "")}${p.head_status && p.head_status !== p.base_status ? ` to ${esc(p.head_status)}` : ""}${p.base_allowlisted !== p.head_allowlisted ? `, ${p.head_allowlisted ? "added to" : "removed from"} the allowlist` : ""}</span>`)),
      ];
      const side = (l, x) => `<div><div class="small muted">${l}</div>${verdictMark(x.verdict)}<div class="small muted">${esc(x.total_packages)} packages</div></div>`;
      out.innerHTML = `<div class="stack-s"><div class="row diff-sides">${side("Before", d.base)}${side("After", d.head)}<p>${d.added.length} added, ${d.removed.length} removed, ${d.changed.length} changed</p></div>
        ${list.length ? `<div class="table-scroll"><table class="restack"><thead><tr><th scope="col">Change</th><th scope="col">Package</th><th scope="col">Score</th><th scope="col">Status</th></tr></thead><tbody>${list.join("")}</tbody></table></div>` : `<p class="note">Same packages, same scores.</p>`}</div>`;
    } catch (x) { out.innerHTML = alertHtml("The scans couldn't be compared", x.message); }
    finally { btn.disabled = false; }
  });

  root.querySelectorAll("[data-view]").forEach(b => b.addEventListener("click", () => ctx.openScan(b.dataset.view, "report")));
  root.querySelectorAll("[data-del]").forEach(b => b.addEventListener("click", async () => {
    const s = scans.find(x => x.scan_id === b.dataset.del);
    if (!window.confirm(`Delete "${s ? scanTitle(s) : b.dataset.del}"? This can't be undone.`)) return;
    b.disabled = true;
    try {
      await api.deleteScan(b.dataset.del);
      showToast("Scan deleted");
      await ctx.refreshScans();
      if (ctx.alive()) ctx.rerender();
    } catch (x) { showToast(`The scan wasn't deleted. ${x.message}`, true); b.disabled = false; }
  }));
}

// Sandbox
export function renderSandbox(root, ctx) {
  const r = ctx.activeReport, docker = ctx.health?.docker || {};
  const sim = r && isSimulated(r), runs = r?.sandbox_runs || [], keys = r?.canaries || [], sinkLog = r?.sink_log || [];
  const src = `<div class="ev-src ${sim ? "" : "logged"}">`;
  root.innerHTML = `
    <div class="stack">
      ${!r ? `<div class="note"><strong>No scan selected</strong><br>Scan a lockfile to see sandbox evidence here.</div>`
        : sim ? `<div class="gap"><strong>These results are simulated</strong>No package ran for this scan. ${docker.available ? "" : "Docker isn't running on this machine."}</div>`
        : !sandboxRan(r) ? `<div class="gap"><strong>No package ran for this scan</strong>${docker.available ? "The sandbox was skipped, or no package needed it." : "Docker isn't running on this machine."} That isn't a clean result.</div>`
        : !docker.available ? `<div class="note"><strong>Recorded earlier</strong><br>These packages ran while Docker was available. It isn't running now.</div>`
        : `<div class="note"><strong>Docker is running</strong><br>${esc(plain(docker.detail || "Packages run in closed containers."))}</div>`}
      <section class="sheet"><div class="sheet-head"><h2 class="sheet-title">What the sink received</h2></div><div class="sheet-body">
        ${sinkLog.length ? `<ol class="ev-list">${sinkLog.map(e => `<li class="ev"><div class="ev-main"><dl class="kv"><dt>Destination</dt><dd class="mono">${esc(e.destination)}</dd><dt>Request</dt><dd class="mono">${esc(e.detail)}</dd><dt>Fake key</dt><dd>${e.canary_match ? `<span class="canary">${esc(e.canary_name || "Matched")}</span>, sent as ${esc(e.encoding)}` : "No match"}</dd><dt>Action</dt><dd>${esc(plain(e.action))}</dd></dl></div>${src}<b>${sim ? "Simulated" : "Sink"}</b><span>${esc(e.protocol)}, ${esc(e.timestamp_ms)} ms</span></div></li>`).join("")}</ol>`
          : `<p class="muted">${!r ? "No scan selected." : runs.length ? "The sandbox ran and the sink received nothing." : "No package ran in the sandbox, so there is nothing to show. That isn't a clean result."}</p>`}</div></section>
      <section class="sheet"><div class="sheet-head"><h2 class="sheet-title">Fake keys planted</h2></div>
        <div class="table-scroll"><table class="restack"><thead><tr><th scope="col">Key</th><th scope="col">Package</th><th scope="col">Result</th></tr></thead><tbody>
          ${keys.length ? keys.map(c => `<tr><td class="m-full"><span class="canary">${esc(c.name)}</span><div class="mono tiny muted wrap-any">${esc(c.value)}</div></td><td data-l="Package" class="wrap-any">${shortId(c.package_id)}</td><td data-l="Result">${c.matched ? markHtml("critical", `Leaked as ${(c.encodings || []).join(" and ")}`) : "Not seen at the sink"}</td></tr>`).join("")
            : `<tr><td colspan="3" class="empty">${r ? "No keys were planted in this scan." : "No scan selected."}</td></tr>`}</tbody></table></div></section>
      <section class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">System calls</h2><p class="sheet-note">Tracing is partial. Lines from child processes aren't recorded yet, so a missing line doesn't mean nothing happened.</p></div>
        <div class="field"><label for="sbx-pkg-sel" class="sr-only">Package</label><select id="sbx-pkg-sel" class="input" ${runs.length ? "" : "disabled"}>${runs.length ? runs.map(x => `<option value="${esc(x.package_id)}">${shortId(x.package_id)}</option>`).join("") : `<option value="">No packages</option>`}</select></div></div>
        <div class="sheet-body" id="sbx-trace-body"></div></section>
      <section class="sheet"><div class="sheet-head"><h2 class="sheet-title">Where package code can run</h2></div><div class="sheet-body">${zonesHtml()}</div></section>
    </div>`;
  const body = root.querySelector("#sbx-trace-body"), sel = root.querySelector("#sbx-pkg-sel");
  const show = id => {
    const run = runs.find(x => x.package_id === id) || runs[0];
    if (!run) { body.innerHTML = `<p class="muted">${r ? "No package ran in the sandbox for this scan." : "No scan selected."}</p>`; return; }
    body.innerHTML = `<div class="stack"><dl class="facts"><div><dt>Status</dt><dd>${esc(run.status || "Unknown")}</dd></div><div><dt>Took</dt><dd>${esc(fmtDuration(run.duration_ms))}${sim ? ", simulated" : ""}</dd></div><div><dt>Image</dt><dd class="mono">${esc(run.image || "Unknown")}</dd></div></dl>${traceHtml(run.events, sim)}</div>`;
  };
  sel.addEventListener("change", () => show(sel.value));
  show(runs[0]?.package_id);
}

// Policy
export function renderPolicy(root, ctx) {
  const p = ctx.policy || { threshold: "high", private_name_patterns: [], allow_incomplete: false, source_branch: "main", allowlist: [] };
  const list = p.allowlist || [];
  root.innerHTML = `
    <div class="stack">
      <div class="cols">
        <form id="policy-form" class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">When a scan fails</h2><p class="sheet-note">Changes apply to new scans.</p></div></div>
          <div class="sheet-body stack">
            <div class="field"><label for="pol-threshold">Limit</label><select id="pol-threshold" class="input">${options([["critical", "80, only critical packages fail"], ["high", "60, high and critical fail (default)"], ["medium", "30, medium and above fail"]], p.threshold)}</select></div>
            <div class="field"><label for="pol-patterns">Private package names</label><input id="pol-patterns" class="input mono" value="${esc((p.private_name_patterns || []).join(", "))}" aria-describedby="pol-h"><span class="hint" id="pol-h">Separate with commas. Use * as a wildcard, like @acme/*.</span></div>
            <label class="check"><input id="pol-inc" type="checkbox" ${p.allow_incomplete ? "checked" : ""}><span>Let incomplete scans pass. They stay marked as incomplete in the report.</span></label>
            <div id="pol-error" class="alert" hidden role="alert"></div>
            <div><button type="submit" id="pol-submit" class="btn btn-primary">Save policy</button></div>
          </div></form>
        <form id="allow-form" class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">Allow a reviewed package</h2><p class="sheet-note">One exact version, for up to 90 days. Leaked keys and hash mismatches still fail.</p></div></div>
          <div class="sheet-body stack">
            <div class="fields">
              <div class="field"><label for="al-eco">Ecosystem</label><select id="al-eco" class="input">${options(ECOSYSTEMS)}</select></div>
              <div class="field"><label for="al-name">Package</label><input id="al-name" class="input mono" required placeholder="esbuild"></div>
              <div class="field"><label for="al-ver">Version</label><input id="al-ver" class="input mono" required placeholder="0.24.0"></div>
            </div>
            <div class="field"><label for="al-integ">Integrity hash</label><input id="al-integ" class="input mono" required placeholder="sha512-..." aria-describedby="al-h"><span class="hint" id="al-h">Copy the full hash from your lockfile.</span></div>
            <div class="field"><label for="al-reason">Reason</label><input id="al-reason" class="input" required></div>
            <div class="fields">
              <div class="field"><label for="al-approver">Approved by</label><input id="al-approver" class="input" required placeholder="@sec-team/name"></div>
              <div class="field"><label for="al-expiry">Expires</label><input id="al-expiry" type="date" class="input" required min="${dateIn(0)}" max="${dateIn(90)}" value="${dateIn(30)}"></div>
            </div>
            <div id="al-error" class="alert" hidden role="alert"></div>
            <div><button type="submit" id="al-submit" class="btn btn-primary">Add to allowlist</button></div>
          </div></form>
      </div>
      <section class="sheet"><div class="sheet-head"><h2 class="sheet-title">Allowlist</h2><span class="muted">${list.length}</span></div>
        <div class="table-scroll"><table class="restack"><thead><tr><th scope="col">Package</th><th scope="col">Reason</th><th scope="col">Approved by</th><th scope="col">Expires</th><th scope="col">Hash</th><th scope="col"><span class="sr-only">Remove</span></th></tr></thead><tbody>
          ${list.length ? list.map((a, i) => `<tr><td class="m-full pkg wrap-any">${esc(a.ecosystem)}:${esc(a.name)}@${esc(a.version)}</td><td data-l="Reason">${esc(a.reason)}</td><td data-l="Approved by">${esc(a.approver)}</td><td data-l="Expires" class="nowrap">${esc(a.expiry)}</td><td data-l="Hash"><div class="row row-tight"><span class="mono small nowrap" title="${esc(a.integrity)}">${esc(String(a.integrity).slice(0, 19))}&hellip;</span><button type="button" class="btn btn-s" data-copy-al="${i}" aria-label="Copy the hash of ${esc(a.name)}">Copy</button></div></td><td class="m-full"><button type="button" class="btn btn-s btn-danger" data-rm-al="${i}" aria-label="Remove ${esc(a.name)}">Remove</button></td></tr>`).join("")
            : `<tr><td colspan="6" class="empty">Nothing is allowlisted.</td></tr>`}</tbody></table></div></section>
      <section class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">How packages are scored</h2><p class="sheet-note">Points add up to 100 at most. Each kind of signal counts once. Reputation alone stops at 59, except where noted.</p></div></div>
        <div class="table-scroll"><table class="restack"><thead><tr><th scope="col">Signal</th><th scope="col">Points</th><th scope="col">Note</th></tr></thead><tbody>${RULE_SPECS.map(x => `<tr><td class="m-full">${esc(x.label)}</td><td data-l="Points" class="strong">${esc(x.points)}</td><td data-l="Note" class="muted">${esc(x.note)}</td></tr>`).join("")}</tbody></table></div></section>
    </div>`;

  const $ = s => root.querySelector(s);
  const submit = (form, button, box, title, done, fields, work) => $(form).addEventListener("submit", async e => {
    e.preventDefault();
    const btn = $(button), errBox = $(box);
    errBox.hidden = true; btn.disabled = true; clearFields(root);
    try { await work(); await ctx.refreshPolicy(); showToast(done); if (ctx.alive()) ctx.rerender(button); }
    catch (x) { showAlert(errBox, title, x.message, $(fields[x.payload?.field] || "#none")); }
    finally { btn.disabled = false; }
  });
  submit("#policy-form", "#pol-submit", "#pol-error", "The policy wasn't saved", "Policy saved. It applies to new scans", { threshold: "#pol-threshold", private_name_patterns: "#pol-patterns", allow_incomplete: "#pol-inc" }, () => api.savePolicy({
    ...p, threshold: $("#pol-threshold").value, private_name_patterns: $("#pol-patterns").value.split(",").map(s => s.trim()).filter(Boolean), allow_incomplete: $("#pol-inc").checked,
  }));
  submit("#allow-form", "#al-submit", "#al-error", "The package wasn't added", "Added to the allowlist", { ecosystem: "#al-eco", name: "#al-name", version: "#al-ver", integrity: "#al-integ", expiry: "#al-expiry" }, () => api.addAllowlist({
    ecosystem: $("#al-eco").value, name: $("#al-name").value.trim(), version: $("#al-ver").value.trim(), integrity: $("#al-integ").value.trim(),
    reason: $("#al-reason").value.trim(), approver: $("#al-approver").value.trim(), expiry: $("#al-expiry").value,
  }));
  root.querySelectorAll("[data-copy-al]").forEach(b => b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(list[Number(b.dataset.copyAl)].integrity); showToast("Hash copied"); }
    catch { showToast("Couldn't copy the hash. Your browser blocked it.", true); }
  }));
  root.querySelectorAll("[data-rm-al]").forEach(b => b.addEventListener("click", async () => {
    const a = list[Number(b.dataset.rmAl)];
    if (!window.confirm(`Remove ${a.name}@${a.version} from the allowlist?`)) return;
    b.disabled = true;
    try { await api.removeAllowlist(Number(b.dataset.rmAl)); await ctx.refreshPolicy(); showToast("Removed from the allowlist"); if (ctx.alive()) ctx.rerender(); }
    catch (x) { showToast(`It wasn't removed. ${x.message}`, true); b.disabled = false; }
  }));
}

// Lab
const LAB_EMPTY = `<p class="muted">The result shows up here.</p>`;
export function renderLab(root, ctx) {
  const samples = ctx.snippetSamples || {};
  root.innerHTML = `
    <div class="stack">
      <form id="typo-form" class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">Is this name a lookalike?</h2><p class="sheet-note">Compares the name with a bundled list of popular packages.</p></div></div>
        <div class="sheet-body lab-grid"><div class="fields">
          <div class="field"><label for="ty-eco">Ecosystem</label><select id="ty-eco" class="input">${options(ECOSYSTEMS)}</select></div>
          <div class="field"><label for="ty-name">Package name</label><input id="ty-name" class="input mono" value="lodah" required></div>
          <div><button type="submit" id="ty-submit" class="btn btn-primary">Check name</button></div></div>
          <div id="typo-result" class="lab-out" aria-live="polite">${LAB_EMPTY}</div></div></form>
      <form id="snip-form" class="sheet"><div class="sheet-head"><div><h2 class="sheet-title">What does this code hide?</h2><p class="sheet-note">Decodes up to three layers. The code is read, never run.</p></div>
          <div class="row">${Object.entries(samples).map(([k, s]) => `<button type="button" class="btn btn-s" data-sample="${esc(k)}">${esc(plain(s.label))}</button>`).join("")}</div></div>
        <div class="sheet-body lab-grid"><div class="stack"><div class="fields">
          <div class="field"><label for="sn-lang">Language</label><select id="sn-lang" class="input">${options(LANGUAGES)}</select></div>
          <div class="field"><label for="sn-file">Filename</label><input id="sn-file" class="input mono" value="module.py"></div></div>
          <div class="field"><label for="sn-code">Code</label><textarea id="sn-code" class="input" required spellcheck="false"></textarea></div>
          <div><button type="submit" id="sn-submit" class="btn btn-primary">Check code</button></div></div>
          <div id="snip-result" class="lab-out" aria-live="polite">${LAB_EMPTY}</div></div></form>
    </div>`;
  const $ = s => root.querySelector(s);
  const load = s => { $("#sn-lang").value = s.language; $("#sn-file").value = s.filename; $("#sn-code").value = s.code; $("#snip-result").innerHTML = LAB_EMPTY; };
  const first = Object.values(samples)[0];
  if (first) load(first);
  $("#sn-lang").addEventListener("change", e => { $("#sn-file").value = LANGUAGES.find(l => l[0] === e.target.value)?.[2] || "source.txt"; $("#snip-result").innerHTML = LAB_EMPTY; });
  root.querySelectorAll("[data-sample]").forEach(b => b.addEventListener("click", () => samples[b.dataset.sample] && load(samples[b.dataset.sample])));

  $("#typo-form").addEventListener("submit", async e => {
    e.preventDefault();
    const out = $("#typo-result"), btn = $("#ty-submit"), name = $("#ty-name").value.trim();
    clearFields(root);
    if (!name) { out.innerHTML = alertHtml("Enter a package name", "The name field is empty."); markField($("#ty-name"), "typo-result"); return; }
    btn.disabled = true;
    try {
      const r = await api.checkTyposquat($("#ty-eco").value, name);
      const near = (r.nearest || []).map(n => `${esc(n.package)} (${esc(n.distance)})`).join(", ");
      out.innerHTML = `<div class="note stack-s"><p class="strong">${r.flagged ? `${markHtml("medium", "Lookalike")} One small change from "${esc(r.match.target)}". Adds 25 points.` : r.on_popular_list ? "This is the popular package itself." : "No close match in the list. That doesn't make it safe."}</p><p class="muted">Compared as <code>${esc(r.normalized)}</code>${near ? `. Nearest, with edits needed: ${near}` : ""}</p></div>`
        .replace("One small change from", Number(r.match?.distance) === 1 ? "One edit away from" : "Close to");
    } catch (x) { out.innerHTML = alertHtml("The name wasn't checked", x.message); }
    finally { btn.disabled = false; }
  });

  $("#snip-form").addEventListener("submit", async e => {
    e.preventDefault();
    const out = $("#snip-result"), btn = $("#sn-submit"), code = $("#sn-code").value;
    clearFields(root);
    if (!code.trim()) { out.innerHTML = alertHtml("There's no code to check", "Paste some code or load a sample."); markField($("#sn-code"), "snip-result"); return; }
    btn.disabled = true;
    out.innerHTML = `<div class="skel" role="status" aria-label="Checking the code"><i></i><i></i></div>`;
    try {
      const r = await api.analyzeSnippet({ language: $("#sn-lang").value, filename: $("#sn-file").value.trim(), code });
      const found = r.findings || [], layers = r.decoded_layers || [];
      out.innerHTML = `<div class="stack-s">
        <div class="note"><p><span class="num">${esc(r.estimated_score)}</span> estimated score. ${found.length} ${found.length === 1 ? "finding" : "findings"}, ${layers.length} decoded ${layers.length === 1 ? "layer" : "layers"}.</p><p class="muted">${esc(plain(r.note || ""))}${found.length ? "" : " No finding doesn't mean the code is safe."}</p></div>
        ${layers.slice(0, 6).map(l => `<div><p class="small">Layer ${esc(l.layer)}, ${esc(l.encoding)}</p><pre class="snippet snippet-decoded">${esc(String(l.decoded).slice(0, 300))}</pre></div>`).join("")}
        ${found.map(f => findingHtml(f)).join("")}</div>`;
    } catch (x) { out.innerHTML = alertHtml("The code wasn't checked", x.message); }
    finally { btn.disabled = false; }
  });
}
