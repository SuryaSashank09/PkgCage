/**
 * PkgCage Unified Application Controller.
 * Cleanly separates the Public Website (#home, #login, #signup, #docs, #security, public #benchmarks)
 * from the Authenticated Workspace (#overview, #scanner, #report, #history, #sandbox, #policy, #lab, #benchmarks, #team, #account).
 */

import { API_BASE, api, getToken, setToken } from "./api.js";
import { closePackageDrawer } from "./drawer.js";
import { renderAuthPage, renderDocs, renderLanding, renderSecurityPage } from "./public_views.js";
import { announce, esc, showToast } from "./utils.js";
import {
  renderHistory,
  renderLab,
  renderOverview,
  renderPolicy,
  renderReport,
  renderSandbox,
  renderScanner,
} from "./views.js";
import { renderAccount, renderBenchmarks, renderTeam } from "./workspace_extra.js";

const PUBLIC_ROUTES = new Set(["home", "login", "signup", "docs", "security"]);
const WORKSPACE_META = {
  overview: ["Command Center", "Behavioral software supply chain security across 7 ecosystems"],
  scanner: ["Scanner Studio", "Scan npm, PyPI, Cargo, Go, Maven, RubyGems & Composer lockfiles"],
  report: ["Report Explorer", "Interactive dependency graph, severity filters, evidence drawer & offline export"],
  history: ["History & Diff", "Compare base vs head lockfiles and review persisted scans"],
  sandbox: ["Sandbox & Sink", "Three trust zones, planted canary secrets, sink traffic & strace events"],
  policy: ["Policy & Allowlist", "Manage base-branch pkgcage.yml thresholds, private patterns & BR-6 allowlists"],
  lab: ["Static & Typosquat Lab", "Test any package name or source snippet across all 7 languages"],
  benchmarks: ["Benchmark Suite", "Live 60-case detection & false positive scorecard across 7 ecosystems"],
  team: ["Team & Audit Log", "Workspace RBAC members and sanitized append-only security trail"],
  account: ["Account & API Keys", "Profile settings, PBKDF2 password rotation & pkc_ CI tokens"],
};

const state = {
  route: "home",
  user: null,
  health: null,
  ecosystems: [],
  benchmark: null,
  scans: [],
  activeScanId: null,
  activeReport: null,
  policy: null,
  fixtures: [],
  snippetSamples: {},
};

let scanReqSeq = 0;
let shellMounted = false;

function mountWorkspaceShell() {
  const appRoot = document.getElementById("app-root");
  const u = state.user;
  const initials = (u?.name || "G").split(/\s+/).map(s => s[0]).join("").slice(0, 2).toUpperCase();
  const apiOnline = Boolean(state.health);
  const apiLabel = !apiOnline ? "API Offline" : (state.health.docker?.available ? "API · Docker Ready" : "API · Safe Sim");

  appRoot.innerHTML = `
    <div class="app-shell">
      <aside class="sidebar" id="sidebar" aria-label="Workspace navigation">
        <div class="sidebar-brand">
          <div class="brand-logo" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 6v6c0 5 3.4 9.7 8 10 4.6-.3 8-5 8-10V6l-8-4Z"/><path d="M9 12h6M12 9v6"/></svg>
          </div>
          <div>
            <div class="brand-name">PkgCage</div>
            <div class="brand-tag">${esc(u?.org || "Supply Chain Gate")}</div>
          </div>
        </div>

        <nav class="nav-list" aria-label="Workspace sections">
          <div class="nav-section-label">Operations</div>
          <a href="#overview" class="nav-item" data-route="overview"><span>Command Center</span></a>
          <a href="#scanner" class="nav-item" data-route="scanner"><span>Scanner Studio</span></a>
          <a href="#report" class="nav-item" data-route="report"><span>Report Explorer</span></a>
          <a href="#history" class="nav-item" data-route="history"><span>History &amp; Diff</span></a>

          <div class="nav-section-label">Security &amp; Validation</div>
          <a href="#sandbox" class="nav-item" data-route="sandbox"><span>Sandbox &amp; Sink</span></a>
          <a href="#policy" class="nav-item" data-route="policy"><span>Policy &amp; Allowlist</span></a>
          <a href="#lab" class="nav-item" data-route="lab"><span>Static &amp; Typosquat Lab</span></a>
          <a href="#benchmarks" class="nav-item" data-route="benchmarks"><span>Benchmark Suite</span></a>

          <div class="nav-section-label">Workspace</div>
          <a href="#team" class="nav-item" data-route="team"><span>Team &amp; Audit Log</span></a>
          <a href="#account" class="nav-item" data-route="account"><span>Account &amp; API Keys</span></a>
          <a href="#home" class="nav-item" data-route="home"><span>&larr; Public Site</span></a>
        </nav>

        <div class="sidebar-footer">
          <button type="button" class="user-chip" id="sidebar-user-btn">
            <span class="user-avatar">${esc(initials)}</span>
            <div style="min-width:0;flex:1">
              <div class="status-title" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(u?.name || "Guest")}</div>
              <div class="status-sub mono">${esc(u?.role || "viewer")}</div>
            </div>
          </button>
          <div class="status-box">
            <span class="status-dot ${apiOnline ? "online" : "offline"}"></span>
            <div style="min-width:0">
              <div class="status-title">${esc(apiLabel)}</div>
              <div class="status-sub mono">${esc(API_BASE.replace(/^https?:\/\//, "") || window.location.host)}</div>
            </div>
          </div>
        </div>
      </aside>

      <div class="main-col">
        <header class="topbar">
          <div class="topbar-left">
            <button type="button" class="icon-btn mobile-menu-btn" id="mobile-menu-btn" aria-label="Toggle navigation menu" aria-expanded="false">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
            </button>
            <div style="min-width:0">
              <h1 class="page-title" id="page-title">Command Center</h1>
              <p class="page-subtitle" id="page-subtitle"></p>
            </div>
          </div>
          <div class="topbar-actions">
            <select id="global-scan-select" class="input-select" aria-label="Select active scan"></select>
            <button type="button" class="btn btn-primary" id="quick-scan-btn">+ New Scan</button>
          </div>
        </header>
        <main id="workspace" class="workspace"><div id="view-root"></div></main>
      </div>
    </div>
    <div id="sidebar-overlay" class="sidebar-overlay" aria-hidden="true"></div>
  `;

  document.getElementById("quick-scan-btn").addEventListener("click", () => navigate("scanner"));
  document.getElementById("sidebar-user-btn").addEventListener("click", () => navigate("account"));
  document.getElementById("global-scan-select").addEventListener("change", e => {
    if (e.target.value) openScan(e.target.value, state.route === "overview" ? "report" : state.route);
  });

  const menuBtn = document.getElementById("mobile-menu-btn");
  const sidebar = document.getElementById("sidebar");
  const overlay = document.getElementById("sidebar-overlay");
  const toggleMenu = open => {
    sidebar.classList.toggle("open", open);
    overlay.classList.toggle("open", open);
    menuBtn.setAttribute("aria-expanded", String(open));
  };
  menuBtn.addEventListener("click", () => toggleMenu(!sidebar.classList.contains("open")));
  overlay.addEventListener("click", () => toggleMenu(false));

  shellMounted = true;
  updateScanSelect();
}

function updateScanSelect() {
  const sel = document.getElementById("global-scan-select");
  if (!sel) return;
  sel.innerHTML = state.scans.length
    ? state.scans.map(s => `<option value="${esc(s.scan_id)}" ${s.scan_id === state.activeScanId ? "selected" : ""}>${esc(s.snapshot_label)}</option>`).join("")
    : `<option value="">No scans yet</option>`;
}

async function refreshScans(selectId = null) {
  const mySeq = ++scanReqSeq;
  const res = await api.listScans();
  if (mySeq !== scanReqSeq) return;
  state.scans = res.scans || [];
  let nextId = selectId || state.activeScanId;
  if (!nextId || !state.scans.some(s => s.scan_id === nextId)) nextId = state.scans[0]?.scan_id || null;
  if (nextId) {
    const report = await api.getScan(nextId);
    if (mySeq !== scanReqSeq) return;
    state.activeScanId = nextId;
    state.activeReport = report;
  } else {
    state.activeScanId = null;
    state.activeReport = null;
  }
  updateScanSelect();
}

async function refreshPolicy() {
  state.policy = await api.getPolicy();
}

async function refreshBenchmark() {
  state.benchmark = await api.benchmarks();
}

async function openScan(scanId, targetRoute = "report") {
  const mySeq = ++scanReqSeq;
  const startRoute = state.route;
  try {
    const report = await api.getScan(scanId);
    if (mySeq !== scanReqSeq) return;
    state.activeScanId = scanId;
    state.activeReport = report;
    updateScanSelect();
    if (state.route === startRoute || state.route === targetRoute) navigate(targetRoute);
  } catch (err) {
    if (mySeq !== scanReqSeq) return;
    showToast(err.message);
  }
}

async function onAuthSuccess(user) {
  state.user = user;
  shellMounted = false;
  await Promise.all([refreshScans(), refreshPolicy(), refreshBenchmark()]);
  navigate("overview");
}

async function logout() {
  try { await api.logout(); } catch { /* ignore */ }
  setToken("");
  state.user = null;
  shellMounted = false;
  showToast("Signed out safely");
  navigate("home");
}

function getCtx() {
  return {
    ...state,
    navigate,
    openScan,
    refreshScans,
    refreshPolicy,
    refreshBenchmark,
    onAuthSuccess,
    logout,
    setUser: u => { state.user = u; shellMounted = false; },
    rerender: () => renderCurrentRoute(),
  };
}

function navigate(route) {
  closePackageDrawer();
  const r = (PUBLIC_ROUTES.has(route) || WORKSPACE_META[route]) ? route : "home";
  // Protect workspace routes by redirecting to login when unauthenticated
  if (!PUBLIC_ROUTES.has(r) && r !== "benchmarks" && !state.user) {
    state.route = "login";
    if (window.location.hash !== "#login") window.location.hash = "#login";
    shellMounted = false;
    renderAuthPage(document.getElementById("app-root"), getCtx(), "login");
    announce("Sign in required to access workspace");
    return;
  }
  state.route = r;
  if (window.location.hash !== `#${r}`) window.location.hash = `#${r}`;
  renderCurrentRoute();
}

function renderCurrentRoute() {
  const appRoot = document.getElementById("app-root");
  const ctx = getCtx();
  const r = state.route;

  if (r === "home") { shellMounted = false; return renderLanding(appRoot, ctx); }
  if (r === "login") { shellMounted = false; return renderAuthPage(appRoot, ctx, "login"); }
  if (r === "signup") { shellMounted = false; return renderAuthPage(appRoot, ctx, "signup"); }
  if (r === "docs") { shellMounted = false; return renderDocs(appRoot, ctx); }
  if (r === "security") { shellMounted = false; return renderSecurityPage(appRoot, ctx); }
  if (r === "benchmarks" && !state.user) { shellMounted = false; return renderBenchmarks(appRoot, ctx, { publicMode: true }); }

  if (!shellMounted) mountWorkspaceShell();
  document.querySelectorAll(".nav-item").forEach(el => {
    const cur = el.getAttribute("data-route") === r;
    el.classList.toggle("active", cur);
    if (cur) el.setAttribute("aria-current", "page");
    else el.removeAttribute("aria-current");
  });
  const [title, subtitle] = WORKSPACE_META[r] || WORKSPACE_META.overview;
  document.getElementById("page-title").textContent = title;
  document.getElementById("page-subtitle").textContent = subtitle;
  document.getElementById("sidebar").classList.remove("open");
  document.getElementById("sidebar-overlay").classList.remove("open");

  const viewRoot = document.getElementById("view-root");
  if (r === "overview") renderOverview(viewRoot, ctx);
  else if (r === "scanner") renderScanner(viewRoot, ctx);
  else if (r === "report") renderReport(viewRoot, ctx);
  else if (r === "history") renderHistory(viewRoot, ctx);
  else if (r === "sandbox") renderSandbox(viewRoot, ctx);
  else if (r === "policy") renderPolicy(viewRoot, ctx);
  else if (r === "lab") renderLab(viewRoot, ctx);
  else if (r === "benchmarks") renderBenchmarks(viewRoot, ctx, { publicMode: false });
  else if (r === "team") renderTeam(viewRoot, ctx);
  else if (r === "account") renderAccount(viewRoot, ctx);
  announce(`Opened ${title}`);
}

async function boot() {
  document.getElementById("drawer-close").addEventListener("click", closePackageDrawer);
  document.getElementById("drawer-backdrop").addEventListener("click", closePackageDrawer);
  document.addEventListener("keydown", e => { if (e.key === "Escape") closePackageDrawer(); });
  window.addEventListener("hashchange", () => {
    const h = window.location.hash.replace(/^#/, "");
    if (h && h !== state.route) navigate(h);
  });

  try {
    state.health = await api.health();
    const [ecoRes, bmRes, fxRes] = await Promise.all([api.ecosystems(), api.benchmarks(), api.fixtures()]);
    state.ecosystems = ecoRes.ecosystems || [];
    state.benchmark = bmRes;
    state.fixtures = fxRes.fixtures || [];
    state.snippetSamples = fxRes.snippet_samples || {};

    if (getToken()) {
      try {
        const me = await api.me();
        state.user = me.user;
        await Promise.all([refreshScans(), refreshPolicy()]);
      } catch {
        setToken("");
        state.user = null;
      }
    }
  } catch (err) {
    document.getElementById("app-root").innerHTML = `
      <div class="pub-container" style="padding-top:60px">
        <div class="card card-crit">
          <h1 style="margin:0 0 8px;font-size:20px">PkgCage Backend Offline</h1>
          <p class="sub-text" style="color:#fecaca">${esc(err.message)}</p>
          <p class="sub-text" style="margin-top:10px">Start the platform with <code>.\\start.ps1</code> (or <code>python backend/server.py</code>) and refresh this page.</p>
        </div>
      </div>`;
    return;
  }

  const initial = window.location.hash.replace(/^#/, "") || (state.user ? "overview" : "home");
  navigate(initial);
}

boot();
