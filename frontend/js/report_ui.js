/** Report pieces shared by the workspace, the landing page sample and the evidence drawer. */

import { clampScore, computeCounts, esc, markHtml, markSvg, plain, pkgBadgesHtml, safeSev } from "./utils.js";

export const isIncomplete = p => p.analysis_status === "incomplete";
export const sandboxRan = report => (report?.sandbox_runs || []).length > 0;
/** Replayed demo runs carry a shortened image digest ("...") that a real container run never has. This holds even while Docker is running. */
export const isSimulated = report => (report?.sandbox_runs || []).some(r => String(r.image).includes("..."));
export const gateOf = report => Number(report?.scan?.threshold_score ?? 60);

/** Archives are downloaded for npm and PyPI only, and not at all when the scan read just the lockfile. */
const fetched = pkg => ["npm", "pypi"].includes(pkg.ecosystem);
export const sourceRead = (report, pkg) => fetched(pkg) && !(report.summary?.stages || []).some(s => /no tarball bytes/i.test(s.detail || ""));

const list = names => names.length < 3 ? names.join(" and ") : `${names.slice(0, 2).join(", ")} and ${names.length - 2} more`;

export function verdictHtml(report, actions = "") {
  const s = report.scan, c = computeCounts(report), gate = gateOf(report);
  const over = (report.packages || []).filter(p => clampScore(p.score) >= gate && !p.allowlisted);
  const inc = (report.packages || []).filter(isIncomplete);
  const incText = inc.length ? `${inc.length} ${inc.length === 1 ? "package was" : "packages were"} not fully checked: ${list(inc.map(p => p.name))}.` : "";
  const all = report.packages || [], unread = all.filter(p => !sourceRead(report, p)).length, unrun = all.filter(p => !p.sandboxed).length;
  const some = n => (n === all.length ? "any package" : `${n} of ${all.length} packages`);
  const skipped = [unread && `PkgCage didn't read the source of ${some(unread)}.`, unrun && `It didn't run ${some(unrun)} in the sandbox.`].filter(Boolean).join(" ");
  const title = s.verdict === "FAIL" ? "Fail" : s.verdict === "PASS" ? "Pass" : "Incomplete";
  const body = s.verdict === "FAIL"
    ? `${over.length ? `${list(over.map(p => `${p.name} (${clampScore(p.score)})`))} reached the limit of ${gate}. Remove or replace ${over.length === 1 ? "it" : "them"} before merging.` : `A finding reached the limit of ${gate}.`} ${incText}`
    : s.verdict === "PASS"
      ? `No package reached the limit of ${gate}. ${skipped || "This doesn't prove they are safe: code can wait, or behave differently in a container."}`
      : `No package reached the limit of ${gate}, but this is not a pass. ${incText}`;
  const cls = s.verdict === "FAIL" ? "v-fail" : s.verdict === "PASS" ? "v-pass" : "v-incomplete";
  return `
    <section class="verdict ${cls}" aria-label="Verdict">
      <div><h2>${title}, ${c.total} ${c.total === 1 ? "package" : "packages"} scanned</h2><p>${esc(body)}</p></div>
      ${actions ? `<div class="row">${actions}</div>` : ""}
    </section>
    ${s.verdict === "PASS" && inc.length ? `<div class="gap"><strong>Passed by policy, with gaps</strong>${esc(incText)} Your policy allows incomplete packages.</div>` : ""}`;
}

export const FILTERS = [["all", "All"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["incomplete", "Incomplete"], ["allowlisted", "Allowlisted"]];

export const matches = (p, f) => f === "all" || (f === "incomplete" ? isIncomplete(p) : f === "allowlisted" ? p.allowlisted : p.severity === f);

/** One mark per package, so the bar keeps its meaning at any size. */
export function censusHtml(report, legend = false) {
  const c = computeCounts(report);
  const state = p => (isIncomplete(p) ? "incomplete" : safeSev(p.severity));
  const n = Object.fromEntries(["critical", "high", "medium", "incomplete", "low"].map(k => [k, (report.packages || []).filter(p => state(p) === k).length]));
  const label = Object.entries(n).filter(e => e[1]).map(([k, v]) => `${v} ${k}`).join(", ");
  const segs = c.total <= 80
    ? Object.entries(n).flatMap(([k, v]) => Array.from({ length: v }, () => `<i class="k-${k}" style="flex:1"></i>`)).join("")
    : Object.entries(n).filter(e => e[1]).map(([k, v]) => `<i class="k-${k}" style="flex:${v}"></i>`).join("");
  const bar = `<div class="census-bar" role="img" aria-label="${esc(label)}">${segs}</div>`;
  return legend ? `<div class="stack-s">${bar}<div class="row">${Object.entries(n).filter(e => e[1]).map(([k, v]) => markHtml(k, `${v} ${k}`)).join("")}</div></div>` : bar;
}

export function filtersHtml(report, active) {
  const c = computeCounts(report);
  return FILTERS.map(([k, l]) => {
    const v = k === "all" ? c.total : c[k];
    return `<button type="button" class="filter" data-f="${k}" aria-pressed="${k === active}">${markSvg(k === "allowlisted" ? "allow" : k)}${l} <b>${esc(v)}</b></button>`;
  }).join("");
}

export function byScore(a, b) {
  return clampScore(b.score) - clampScore(a.score) || isIncomplete(b) - isIncomplete(a) || a.name.localeCompare(b.name);
}

function stageText(report, pkg, stage) {
  if (stage === "sandbox" && !pkg.sandboxed) return "Not run";
  if (stage === "static" && !sourceRead(report, pkg)) return "Source not read";
  if (stage === "reputation" && report.scan.flags?.offline) return "Not run";
  if (stage === "reputation" && !fetched(pkg)) return "Name checked only";
  if (stage === "static" && isIncomplete(pkg)) return "Not confirmed";
  return "No finding";
}

/** Nothing found, nothing run, nothing pending. These rows can fold into one. */
export const isQuiet = p => !(p.finding_ids || []).length && !p.sandboxed && !isIncomplete(p) && !p.allowlisted;

/** The checks that didn't happen, in one line. */
export function skippedLine(report, pkgs) {
  const off = report.scan.flags?.offline, read = pkgs.every(p => sourceRead(report, p));
  return [off && "Reputation not checked.", !read && "Source not read.", "Sandbox not run."].filter(Boolean).join(" ");
}

function stageCell(report, pkg, stage) {
  const own = (report.findings || []).filter(f => f.package_id === pkg.id && (stage === "reputation" ? ["reputation", "integrity"].includes(f.stage) : f.stage === stage));
  if (own.length) return `<div class="mono rules">${own.map(f => `<div>${esc(f.rule_id)}</div>`).join("")}</div>`;
  return `<span class="muted">${stageText(report, pkg, stage)}</span>`;
}

export function packageTableHtml(tbodyId) {
  return `
    <div class="table-scroll"><table class="restack">
      <caption class="sr-only">Packages, highest score first</caption>
      <thead><tr><th scope="col">Package</th><th scope="col">Score</th><th scope="col">Status</th><th scope="col">Reputation</th><th scope="col">Static</th><th scope="col">Sandbox</th></tr></thead>
      <tbody id="${tbodyId}"></tbody>
    </table></div>`;
}

export function packageRowsHtml(report, pkgs) {
  if (!pkgs.length) return `<tr><td colspan="6" class="empty">No packages match. Clear the search or choose All.</td></tr>`;
  return pkgs.map(p => {
    const score = clampScore(p.score), raw = Number(p.raw_score);
    const cap = raw > score ? (score === 59 ? `${raw} before the reputation cap` : `${raw} before the 100 limit`) : "";
    const quiet = isQuiet(p);
    const m = quiet ? ' class="m-hide"' : "";
    return `
      <tr class="go${isIncomplete(p) ? " is-gap" : ""}" data-pid="${esc(p.id)}">
        <td><button type="button" class="link-btn pkg">${esc(p.name)}<span class="pkg-v">@${esc(p.version)}</span></button>
          <div class="muted">${p.direct ? "Direct" : "Transitive"}${p.cycle_note ? ", in a cycle" : ""}</div></td>
        <td><span class="num">${score}</span>${cap ? `<div class="muted tiny">${esc(cap)}</div>` : ""}</td>
        <td class="m-full"><div class="row">${pkgBadgesHtml(p)}</div>${quiet ? `<div class="muted m-only">${skippedLine(report, [p])}</div>` : ""}</td>
        <td data-l="Reputation"${m}>${stageCell(report, p, "reputation")}</td>
        <td data-l="Static"${m}>${stageCell(report, p, "static")}</td>
        <td data-l="Sandbox"${m}>${stageCell(report, p, "sandbox")}</td>
      </tr>`;
  }).join("");
}

/** 0 to 100 scale with each signal's points and the policy limit. */
export function scoreRuleHtml(report, pkg, findings) {
  const gate = gateOf(report), score = clampScore(pkg.score), forced = findings.find(f => f.forces_score);
  const seen = new Set(), parts = [];
  for (const f of findings) { if (seen.has(f.signal_key) || f.forces_score) continue; seen.add(f.signal_key); parts.push([f.rule_id, Number(f.points) || 0]); }
  let at = 0, segs = "";
  if (forced) segs = `<i style="width:${gate}%"></i><i class="past" style="width:${100 - gate}%"></i>`;
  else for (const [, pts] of parts) {
    const end = Math.min(score, at + pts);
    if (end <= at) break;
    if (at < gate && end > gate) segs += `<i style="width:${gate - at}%"></i><i class="past" style="width:${end - gate}%"></i>`;
    else segs += `<i class="${at >= gate ? "past" : ""}" style="width:${end - at}%"></i>`;
    at = end;
  }
  const how = forced ? `${forced.rule_id} sets the score to ${forced.forces_score}, whatever else was found.`
    : parts.length ? `${parts.map(([r, p]) => `${r} ${p}`).join(" + ")}${Number(pkg.raw_score) > score ? ` = ${pkg.raw_score}, limited to ${score}` : ` = ${score}`}.` : "No rule matched.";
  return `
    <div class="rule" role="img" aria-label="Score ${score} of 100. The limit is ${gate}.">
      <div class="rule-track">${segs}</div>
      <div class="rule-gate${gate > 60 ? " flip" : ""}" style="left:${gate}%"><span>Limit ${gate}</span></div>
      <div class="rule-ends"><span>0</span><span>100</span></div>
    </div>
    <p class="small wrap-any">${esc(how)}</p>
    ${pkg.score_rule_note ? `<p class="small muted">${esc(plain(pkg.score_rule_note))}</p>` : ""}`;
}

export function traceHtml(events, simulated) {
  if (!events?.length) return `<div class="gap"><strong>No trace lines</strong>The sandbox ran, but recorded no system calls.</div>`;
  return `<ol class="ev-list">${events.map(ev => `
    <li class="ev"><div class="ev-main mono small wrap-any"><b>${esc(ev.syscall)}</b> ${esc(ev.detail)}${ev.flag === "critical" ? `<div>${markHtml("critical", "Flagged")}</div>` : ev.flag === "warn" ? `<div>${markHtml("medium", "Worth checking")}</div>` : ""}</div>
      <div class="ev-src ${simulated ? "" : "logged"}"><b>${simulated ? "Simulated" : "Trace"}</b><span>${esc(ev.t_ms)} ms${ev.pid ? `, pid ${esc(ev.pid)}` : ""}</span></div></li>`).join("")}</ol>`;
}

export function findingHtml(f, simulated = false) {
  const ev = f.evidence || {}, sim = simulated && f.stage === "sandbox";
  return `<div class="ev"><div class="ev-main stack-s">
      <div><p class="strong">${esc(plain(f.title))}</p><p class="small muted">${esc(plain(ev.summary || ""))}</p></div>
      ${ev.file ? `<p class="mono small wrap-any">${esc(ev.file)}${ev.line ? `, line ${esc(ev.line)}` : ""}</p>` : ""}
      ${ev.snippet ? `<pre class="snippet">${esc(ev.snippet)}</pre>` : ""}
      ${(ev.decoded_layers || []).map(l => `<pre class="snippet snippet-decoded">${esc(l)}</pre>`).join("")}
      ${f.suggested_action ? `<p class="small"><b>Do this:</b> ${esc(plain(f.suggested_action))}</p>` : ""}
    </div><div class="ev-src ${sim ? "" : "logged"}"><b>${sim ? "Simulated" : esc((f.stage || "static").replace(/^./, c => c.toUpperCase()))}</b><span class="mono">${esc(f.rule_id)}</span><span>${f.forces_score ? `Sets ${esc(f.forces_score)}` : `${clampScore(f.points)} points`}</span></div></div>`;
}
