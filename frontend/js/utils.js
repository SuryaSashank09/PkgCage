/**
 * Security & formatting utilities for the PkgCage frontend.
 * All dynamic strings inserted into HTML MUST pass through esc() (SRS SEC-8 / AT-11).
 */

export function esc(val) {
  if (val === null || val === undefined) return "";
  return String(val)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function fmtDuration(ms) {
  if (ms === null || ms === undefined) return "—";
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  return `${m}m ${String(Math.round(s % 60)).padStart(2, "0")}s`;
}

export function fmtDate(iso) {
  if (!iso) return "—";
  return iso.replace("T", " ").replace("Z", " UTC");
}

const MARKS = {
  critical: ["Critical", '<path d="M5 1h6l4 4v6l-4 4H5l-4-4V5z" fill="currentColor"/>'],
  high: ["High", '<path d="M8 1l7.5 14H.5z" fill="currentColor"/>'],
  medium: ["Medium", '<path d="M8 1.2L14.8 8 8 14.8 1.2 8z" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M8 1.2V14.8L1.2 8z" fill="currentColor"/>'],
  low: ["Low", '<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="2"/>'],
  incomplete: ["Incomplete", '<path d="M1.5 5V1.5H5M11 1.5h3.5V5M14.5 11v3.5H11M5 14.5H1.5V11M4 12l8-8" fill="none" stroke="currentColor" stroke-width="2"/>'],
  allow: ["Allowlisted", '<path d="M1 2h8l6 6-6 6H1z" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="4.6" cy="8" r="1.5" fill="currentColor"/>'],
  all: ["All", '<path d="M1 3h14M1 8h14M1 13h14" stroke="currentColor" stroke-width="2"/>'],
};
export const safeSev = s => (["critical", "high", "medium", "low"].includes(s) ? s : "low");
export const clampScore = n => Math.max(0, Math.min(100, Number(n) || 0));

/** Shape for a state. Always shown next to a text label. */
export function markSvg(kind) {
  const m = MARKS[kind] || MARKS.low;
  return `<svg class="k-${MARKS[kind] ? kind : "low"}" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">${m[1]}</svg>`;
}
export function markHtml(kind, label) {
  return `<span class="mark">${markSvg(kind)}${esc(label || (MARKS[kind] || MARKS.low)[0])}</span>`;
}

/** Backend text carries requirement numbers such as "BR-7". They mean nothing to a reader, so drop them. */
export function plain(val) {
  if (val === null || val === undefined) return "";
  const code = "(?:EC|EH|FR|BR|VR|SEC|AT|DR|AUTH|PERF)-\\d+(?:\\.\\.(?:[A-Z]+-)?\\d+)?";
  return String(val)
    .replace(new RegExp(`\\s*\\((?:${code}[\\s,/&]*)+\\)`, "g"), "")
    .replace(new RegExp(`${code}(?: applied)?(?: \\(([^)]*)\\))?:\\s*`, "g"), (m, inner) => (inner ? `${inner[0].toUpperCase()}${inner.slice(1)}: ` : ""))
    .replace(new RegExp(`${code}\\s?`, "g"), "")
    .replace(/,\s*\)/g, ")").replace(/ in MVP\b/g, "")
    .trim();
}

/** Demo and default scan names end in a verdict that can differ from the scan's own. The verdict has its own column. */
const DEMO_NAMES = { "PR #42 · Fail (npm)": "Demo PR 42, first version", "PR #42 · Pass (npm)": "Demo PR 42, cleaned up" };
export const scanName = label => DEMO_NAMES[label] || plain(label).replace(/ · (?:fail|pass|incomplete) \((\w+)\)$/i, ", $1");

export function pkgBadgesHtml(pkg) {
  const sev = safeSev(pkg.severity), name = sev[0].toUpperCase() + sev.slice(1);
  if (pkg.analysis_status === "incomplete") {
    return `${markHtml("incomplete")} <span class="small">${esc(name)} so far, not a pass</span>`;
  }
  return `${markHtml(sev)}${pkg.allowlisted ? ` ${markHtml("allow")}` : ""}`;
}

export function verdictMark(verdict) {
  return verdict === "FAIL" ? markHtml("critical", "Fail") : verdict === "PASS" ? markHtml("low", "Pass") : markHtml("incomplete");
}

export function computeCounts(report) {
  const pkgs = (report && report.packages) || [];
  return {
    total: pkgs.length,
    critical: pkgs.filter(p => p.severity === "critical").length,
    high: pkgs.filter(p => p.severity === "high").length,
    medium: pkgs.filter(p => p.severity === "medium").length,
    low: pkgs.filter(p => p.severity === "low").length,
    incomplete: pkgs.filter(p => p.analysis_status === "incomplete").length,
    allowlisted: pkgs.filter(p => p.allowlisted).length,
  };
}

const shortTime = iso => { const d = new Date(iso); return isNaN(d) ? "" : `${d.toLocaleString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" })} ${iso.slice(11, 19)}`; };
/** Name, verdict and time (UTC), so two scans of the same project can be told apart. */
export const scanTitle = s => `${scanName(s.snapshot_label)}, ${String(s.verdict || "").toLowerCase()}, ${shortTime(String(s.started_at || ""))}`;

/** Ties an error box to the field at fault and moves focus there. */
export function markField(input, boxId) {
  if (!input) return;
  input.dataset.hint ??= input.getAttribute("aria-describedby") || "";
  input.setAttribute("aria-invalid", "true");
  input.setAttribute("aria-describedby", `${boxId} ${input.dataset.hint}`.trim());
  input.focus();
}
export function clearFields(root) {
  root.querySelectorAll("[aria-invalid]").forEach(i => {
    i.removeAttribute("aria-invalid");
    if (i.dataset.hint) i.setAttribute("aria-describedby", i.dataset.hint); else i.removeAttribute("aria-describedby");
  });
}

let toastTimer = null;
/** Failures stay on screen longer than confirmations. */
export function showToast(msg, failed = false) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), failed ? 10000 : 2800);
}

export function announce(msg) {
  const el = document.getElementById("live-region");
  if (el) el.textContent = msg;
}

export const RULE_SPECS = [
  ["Planted key found in captured traffic", "Sets score to 100", "Can never be allowlisted"],
  ["Archive hash doesn't match the lockfile", "Sets score to 100", "Can never be allowlisted"],
  ["Opens a remote shell", "80", "Source code"],
  ["Downloads a script and runs it", "75", "Source code"],
  ["Reads credentials and tries to connect out", "70", "Source code or sandbox"],
  ["Deletes or damages files", "65", "Source code"],
  ["Archive writes outside its own folder", "65", "Source code"],
  ["Hidden text direction characters in the code", "60", "Source code"],
  ["Runs code it decoded first", "45", "Source code"],
  ["Private package name found in a public registry", "45", "Reputation. Not capped at 59"],
  ["Published version differs from its Git tag", "40", "In the benchmark only. Real scans don't check this yet"],
  ["Name uses lookalike letters from another alphabet", "35", "Reputation. Not capped at 59"],
  ["Looks for wallets, SSH keys or CI tokens", "35", "Source code"],
  ["Shell or network use during install or import", "30", "Source code or sandbox. PkgCage's own install command can set this off"],
  ["Name close to a popular package", "25", "Reputation"],
  ["Popular name with a word added, like -utils", "18", "Reputation"],
  ["Publisher changed", "15", "Reputation, npm and PyPI"],
  ["Repository doesn't match the package", "15", "Reputation, for repositories over 1,000 stars"],
  ["Has an install script", "10", "Source code"],
  ["Released in the last 72 hours", "10", "Reputation, npm and PyPI"],
].map(([label, points, note]) => ({ label, points, note }));
