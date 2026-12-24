/**
 * App controller: routes, session, and the workspace shell.
 * Public pages render without the backend. Workspace pages wait for it.
 */

import { API_BASE, api, getToken, setToken } from "./api.js";
import { closePackageDrawer } from "./drawer.js";
import { renderEcosystems, renderLanding } from "./landing.js";
import { renderAuthPage, renderDocs, renderSecurityPage } from "./public_views.js";
import { BRAND } from "./shell.js";
import { themeSwitchHtml } from "./theme.js";
import { announce, esc, markSvg, scanTitle, showToast } from "./utils.js";
import { renderHistory, renderLab, renderOverview, renderPolicy, renderReport, renderSandbox, renderScanner } from "./views.js";
import { renderAccount, renderBenchmarks, renderTeam } from "./workspace_extra.js";

const PUBLIC = {
  home: ["PkgCage: test packages before you trust them", renderLanding],
  login: ["Sign in, PkgCage", (r, c) => renderAuthPage(r, c, "login")],
  signup: ["Create an account, PkgCage", (r, c) => renderAuthPage(r, c, "signup")],
  docs: ["Docs, PkgCage", renderDocs],
  security: ["Security, PkgCage", renderSecurityPage],
};
const WORKSPACE = {
  overview: ["Overview", "Your latest scan and what needs attention", renderOverview],
  scanner: ["Scan a lockfile", "Files are read as data. Nothing in them runs on this machine", renderScanner],
  report: ["Report", "Every package, its score and the evidence behind it", renderReport],
  history: ["History", "Open past scans or compare two", renderHistory],
  sandbox: ["Sandbox", "What the packages did, and what the sink received", renderSandbox],
  policy: ["Policy", "The limit, private names and reviewed exceptions", renderPolicy],
  lab: ["Lab", "Try a package name or a piece of code", renderLab],
  benchmarks: ["Benchmark", "How the rules do on a synthetic test set", renderBenchmarks],
  team: ["Team", "Members and the security log", renderTeam],
  account: ["Account", "Your profile, password and API keys", renderAccount],
};
const NAV = [["Scan", ["overview", "scanner", "report", "history"]], ["Investigate", ["sandbox", "lab", "benchmarks"]], ["Manage", ["policy", "team", "account"]]];

const state = {
  route: "home", user: null, health: null, ecosystems: [], benchmark: null, scans: [],
  activeScanId: null, activeReport: null, policy: null, fixtures: [], snippetSamples: {},
  loadError: null, pendingRoute: null, sessionEnded: false,
};

const appRoot = () => document.getElementById("app-root");
let scanReqSeq = 0, renderSeq = 0, shellMounted = false, cleanup = null, dataReady = null, firstRender = true;

function mountWorkspaceShell() {
  const u = state.user, docker = state.health?.docker?.available;
  appRoot().innerHTML = `
    <div class="app-shell">
      <aside class="sidebar" id="sidebar" aria-label="Workspace">
        <div class="row between"><a href="#home" class="brand">${BRAND}</a><button type="button" class="btn menu-btn" id="sidebar-close">Close</button></div>
        <nav class="nav-list" aria-label="Sections">
          ${NAV.map(([label, routes]) => `<div class="nav-label">${label}</div>${routes.map(r => `<a href="#${r}" class="nav-item" data-route="${r}">${WORKSPACE[r][0]}</a>`).join("")}`).join("")}
        </nav>
        <div class="sidebar-footer">
          <div class="api-status">${markSvg(docker ? "low" : "incomplete")}<div>${docker ? "Docker is ready" : "Docker isn't available"}<small>${docker ? "npm and PyPI packages can run in the sandbox" : "Packages can't run in the sandbox"}</small></div></div>
          <button type="button" class="user-chip" id="sidebar-user-btn">${esc(u?.name || "Guest")}<small>${esc([u?.role?.replace(/_/g, " "), u?.org].filter(Boolean).join(", "))}</small></button>
        </div>
      </aside>
      <div class="main-col">
        <header class="topbar">
          <button type="button" class="btn menu-btn" id="mobile-menu-btn" aria-expanded="false" aria-controls="sidebar">Menu</button>
          <div class="topbar-title"><h1 class="page-title" id="page-title" tabindex="-1"></h1><p class="page-subtitle" id="page-subtitle"></p></div>
          <div class="topbar-actions">
            ${themeSwitchHtml()}
            <select id="global-scan-select" class="input" aria-label="Active scan"></select>
            <button type="button" class="btn btn-primary" id="quick-scan-btn">New scan</button>
          </div>
        </header>
        <main id="main" class="workspace" tabindex="-1"><div id="view-root"></div></main>
      </div>
    </div>
    <div id="sidebar-overlay" class="sidebar-overlay"></div>`;

  document.getElementById("quick-scan-btn").addEventListener("click", () => navigate("scanner"));
  document.getElementById("sidebar-user-btn").addEventListener("click", () => navigate("account"));
  document.getElementById("global-scan-select").addEventListener("change", e => {
    if (e.target.value) switchScan(e.target.value);
  });
  document.getElementById("mobile-menu-btn").addEventListener("click", () => toggleMenu());
  document.getElementById("sidebar-overlay").addEventListener("click", () => toggleMenu(false));
  document.getElementById("sidebar-close").addEventListener("click", () => toggleMenu(false));
  shellMounted = true;
  updateScanSelect();
}

function toggleMenu(open) {
  const bar = document.getElementById("sidebar"), btn = document.getElementById("mobile-menu-btn");
  if (!bar) return;
  const was = bar.classList.contains("open"), next = open ?? !was;
  bar.classList.toggle("open", next);
  document.getElementById("sidebar-overlay").classList.toggle("open", next);
  document.querySelector(".main-col").inert = next;
  btn.setAttribute("aria-expanded", String(next));
  if (next) bar.querySelector(".nav-item.active, .nav-item")?.focus();
  else if (was) btn.focus();
}

function updateScanSelect() {
  const sel = document.getElementById("global-scan-select");
  if (!sel) return;
  sel.disabled = !state.scans.length;
  sel.innerHTML = state.scans.length
    ? state.scans.map(s => `<option value="${esc(s.scan_id)}" ${s.scan_id === state.activeScanId ? "selected" : ""}>${esc(scanTitle(s))}</option>`).join("")
    : `<option value="">No scans yet</option>`;
}

async function refreshScans(selectId = null) {
  const mySeq = ++scanReqSeq;
  const res = await api.listScans();
  if (mySeq !== scanReqSeq) return;
  state.scans = res.scans || [];
  let nextId = selectId || state.activeScanId;
  if (!nextId || !state.scans.some(s => s.scan_id === nextId)) nextId = state.scans[0]?.scan_id || null;
  const report = nextId ? await api.getScan(nextId) : null;
  if (mySeq !== scanReqSeq) return;
  state.activeScanId = nextId;
  state.activeReport = report;
  updateScanSelect();
}

async function refreshPolicy() { state.policy = await api.getPolicy(); }
async function refreshBenchmark() { state.benchmark = await api.benchmarks(); }

async function openScan(scanId, targetRoute = "report") {
  const mySeq = ++scanReqSeq, startRoute = state.route;
  try {
    const report = await api.getScan(scanId);
    if (mySeq !== scanReqSeq) return;
    state.activeScanId = scanId;
    state.activeReport = report;
    updateScanSelect();
    if (state.route === startRoute || state.route === targetRoute) navigate(targetRoute);
  } catch (err) {
    if (mySeq !== scanReqSeq) return;
    updateScanSelect();
    showToast(`That scan didn't open. ${err.message}`, true);
  }
}

/** The picker changes the scan in place. It never moves the page or the focus. */
async function switchScan(scanId) {
  const mySeq = ++scanReqSeq;
  try {
    const report = await api.getScan(scanId);
    if (mySeq !== scanReqSeq) return;
    state.activeScanId = scanId;
    state.activeReport = report;
    if (["overview", "report", "sandbox"].includes(state.route)) render(false);
    announce(`Showing ${scanTitle(state.scans.find(s => s.scan_id === scanId) || {})}`);
  } catch (err) {
    if (mySeq !== scanReqSeq) return;
    updateScanSelect();
    showToast(`That scan didn't open. ${err.message}`, true);
  }
}

/** Load everything the workspace needs, so it opens complete. */
async function prepareWorkspace(user) {
  await loadData();
  if (state.loadError) throw state.loadError;
  await Promise.all([refreshScans(), refreshPolicy()]);
  state.user = user;
  shellMounted = false;
}
function enterWorkspace() {
  const to = state.pendingRoute || "overview";
  state.pendingRoute = null;
  state.sessionEnded = false;
  navigate(to);
}

async function logout() {
  try { await api.logout(); } catch { /* the local token is removed either way */ }
  setToken("");
  Object.assign(state, { user: null, sessionEnded: false, scans: [], activeScanId: null, activeReport: null, policy: null, pendingRoute: null });
  shellMounted = false;
  showToast("Signed out");
  navigate("home");
}

function getCtx() {
  const seq = renderSeq;
  return {
    ...state, navigate, openScan, refreshScans, refreshPolicy, refreshBenchmark, prepareWorkspace, enterWorkspace, logout, retry,
    alive: () => seq === renderSeq,
    setUser: u => { state.user = u; shellMounted = false; },
    /** Redraw, then put focus back on the control that caused it. */
    rerender: focus => {
      render(false);
      const el = (focus && document.querySelector(focus)) || document.getElementById("page-title") || document.getElementById("main");
      el?.focus({ preventScroll: el.id === "page-title" || el.id === "main" });
    },
  };
}

function navigate(route) {
  closePackageDrawer();
  let r = PUBLIC[route] || WORKSPACE[route] ? route : "home";
  if (WORKSPACE[r] && r !== "benchmarks" && !state.user) {
    state.pendingRoute = r;
    r = "login";
    announce("Sign in to open this page");
  } else if (r !== "login" && r !== "signup") state.pendingRoute = null;
  state.route = r;
  if (window.location.hash !== `#${r}`) {
    if (route === r) window.location.hash = `#${r}`;
    else window.history.replaceState(null, "", `#${r}`);
  }
  render(true);
}

function render(moved) {
  renderSeq++;
  cleanup?.();
  cleanup = null;
  const r = state.route, ctx = getCtx();
  if (moved) window.scrollTo(0, 0);

  if (PUBLIC[r] || !state.user) {
    shellMounted = false;
    document.title = PUBLIC[r]?.[0] || `${WORKSPACE[r][0]}, PkgCage`;
    cleanup = (PUBLIC[r]?.[1] || ((root, c) => renderBenchmarks(root, c, { publicMode: true })))(appRoot(), ctx) || null;
    if (typeof cleanup?.then === "function") cleanup = null;
    if (moved && !firstRender) document.getElementById("main")?.focus({ preventScroll: true });
  } else {
    const [title, subtitle, view] = WORKSPACE[r];
    if (!shellMounted) mountWorkspaceShell();
    if (document.getElementById("sidebar").classList.contains("open")) toggleMenu(false);
    document.title = `${title}, PkgCage`;
    document.querySelectorAll(".nav-item").forEach(el => {
      const cur = el.dataset.route === r;
      el.classList.toggle("active", cur);
      if (cur) el.setAttribute("aria-current", "page"); else el.removeAttribute("aria-current");
    });
    document.getElementById("page-title").textContent = title;
    document.getElementById("page-subtitle").textContent = subtitle;
    const stop = view(document.getElementById("view-root"), ctx);
    cleanup = typeof stop === "function" ? stop : null;
    if (moved && !firstRender) document.getElementById("page-title").focus({ preventScroll: true });
    announce(`${title} opened`);
  }
  firstRender = false;
}

function loadData() {
  dataReady ||= (async () => {
    state.loadError = null;
    try {
      state.health = await api.health();
      const [eco, bench, fx] = await Promise.all([api.ecosystems(), api.benchmarks(), api.fixtures()]);
      state.ecosystems = eco.ecosystems || [];
      state.benchmark = bench;
      state.fixtures = fx.fixtures || [];
      state.snippetSamples = fx.snippet_samples || {};
    } catch (err) {
      state.loadError = err;
      dataReady = null;
    }
  })();
  return dataReady;
}

async function restoreSession() {
  if (!getToken()) return;
  try {
    const me = await api.me();
    await Promise.all([refreshScans(), refreshPolicy()]);
    state.user = me.user;
  } catch (err) {
    // Only a rejected token ends the session. A busy or unreachable server doesn't.
    if (err.status !== 401) { state.loadError = err; return; }
    setToken("");
    state.sessionEnded = true;
  }
}

function renderOffline(err) {
  document.title = "Workspace not loaded, PkgCage";
  appRoot().innerHTML = `
    <main class="wrap page" id="main" tabindex="-1"><a href="#home" class="brand">${BRAND}</a>
      <div class="page-head"><h1>${err.status ? "Your workspace didn't load" : "The backend isn't answering"}</h1><p>${esc(err.message)}</p></div>
      <div class="stack-s">${err.status ? "" : `<p>Start it from the project folder:</p><pre class="snippet">python backend/server.py</pre>`}<div><button type="button" class="btn btn-primary" id="retry">Try again</button></div></div>
    </main>`;
  document.getElementById("retry").addEventListener("click", retry);
}

async function retry() { await start(); }

async function start() {
  state.loadError = null;
  const hash = window.location.hash.replace(/^#/, "");
  const wantsWorkspace = Boolean(WORKSPACE[hash]) || (!hash && getToken());
  if (!wantsWorkspace) navigate(hash || "home");
  else if (!getToken()) navigate(hash);
  else appRoot().innerHTML = `<main class="wrap page" id="main"><span class="brand">${BRAND}</span><div class="skel" role="status" aria-label="Opening your workspace"><i></i><i></i><i></i><i></i><i></i></div></main>`;

  await Promise.all([loadData(), restoreSession()]);
  const route = state.route;
  if (wantsWorkspace && state.sessionEnded) return navigate(hash || "overview");
  if (wantsWorkspace && getToken()) {
    if (state.loadError) return renderOffline(state.loadError);
    return navigate(hash || "overview");
  }
  if (route === "benchmarks") return render(false);
  if (route === "home") renderEcosystems(appRoot(), state.ecosystems);
  if (state.user) document.querySelectorAll('a[href="#login"]').forEach(a => { a.href = "#overview"; a.textContent = "Workspace"; });
}

document.getElementById("drawer-close").addEventListener("click", closePackageDrawer);
document.getElementById("drawer-backdrop").addEventListener("click", closePackageDrawer);
document.getElementById("skip-link").addEventListener("click", () => document.getElementById("main")?.focus());
document.addEventListener("keydown", e => {
  if (e.key !== "Escape") return;
  if (document.getElementById("sidebar")?.classList.contains("open")) toggleMenu(false);
  closePackageDrawer();
});
window.addEventListener("hashchange", () => {
  const h = window.location.hash.replace(/^#/, "") || "home";
  if (h !== state.route) navigate(h);
});
start();
