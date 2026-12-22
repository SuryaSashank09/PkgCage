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

export function sevColorVar(sev) {
  if (sev === "critical") return "var(--crit-strong)";
  if (sev === "high") return "var(--high-strong)";
  if (sev === "medium") return "var(--med-strong)";
  return "var(--low-strong)";
}

export function sevGlyph(pkg) {
  if (pkg.allowlisted) return "[A]";
  if (pkg.analysis_status === "incomplete") return "[?]";
  if (pkg.severity === "critical") return "[!]";
  if (pkg.severity === "high") return "[H]";
  if (pkg.severity === "medium") return "[M]";
  return "[ok]";
}

export function pkgBadgesHtml(pkg) {
  const out = [];
  const cap = pkg.severity.charAt(0).toUpperCase() + pkg.severity.slice(1);
  const sym = pkg.severity === "critical" ? "!" : pkg.severity === "high" ? "H" : pkg.severity === "medium" ? "M" : "ok";
  out.push(`<span class="badge b-${esc(pkg.severity)}"><span class="mono" aria-hidden="true">[${sym}]</span>${esc(cap)}</span>`);
  if (pkg.allowlisted) out.push(`<span class="badge b-allowlisted">Allowlisted</span>`);
  if (pkg.analysis_status === "incomplete") out.push(`<span class="badge b-incomplete">Incomplete</span>`);
  return out.join(" ");
}

export function verdictBadgeHtml(verdict, exitCode) {
  const cls = verdict === "FAIL" ? "fail" : verdict === "PASS" ? "pass" : "incomplete";
  return `<div class="verdict-badge ${cls}"><strong>${esc(verdict)}</strong><span>exit ${esc(exitCode)}</span></div>`;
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

let toastTimer = null;
export function showToast(msg) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2800);
}

export function announce(msg) {
  const el = document.getElementById("live-region");
  if (el) el.textContent = msg;
}

export const RULE_SPECS = [
  { key: "canary_leak", label: "Canary found in captured traffic", points: "Force 100", note: "BR-8: not allowlistable" },
  { key: "hash_mismatch", label: "Integrity hash mismatch", points: "Force 100", note: "BR-8: not allowlistable" },
  { key: "cred_read_and_outbound", label: "Credential/canary read + outbound connection attempt", points: "70", note: "Sandbox / Static" },
  { key: "decoded_exec", label: "Dynamic execution of a decoded payload", points: "45", note: "Static AST" },
  { key: "dependency_confusion", label: "Dependency confusion", points: "45", note: "Exempt from BR-3 cap" },
  { key: "unexpected_shell_or_net", label: "Unexpected shell or network activity during install/import", points: "30", note: "Sandbox / Static" },
  { key: "similar_name", label: "Similar name (Damerau-Levenshtein)", points: "25", note: "FR-8" },
  { key: "publisher_change", label: "Publisher change", points: "15", note: "FR-10" },
  { key: "repo_mismatch", label: "Repository mismatch (>1,000 stars)", points: "15", note: "FR-11" },
  { key: "install_script", label: "Install script present", points: "10", note: "Triggers sandbox (FR-17)" },
  { key: "new_release", label: "New release (<72 hours)", points: "10", note: "FR-9" },
];
