/** Landing page. The scroll story follows one recorded sandbox run, step by step. */

import { openPackageDrawer } from "./drawer.js";
import { byScore, censusHtml, packageRowsHtml, packageTableHtml, verdictHtml } from "./report_ui.js";
import { bindPause, createScene, motionOff, pauseHtml, reducedMotion } from "./scene.js";
import { ARROW, bindNav, publicFooter, publicNavbar } from "./shell.js";
import { esc, showToast } from "./utils.js";

const RUN_URL = "https://github.com/SuryaSashank09/PkgCage/actions/runs/51513372938";
const SHAPE_ORDER = ["parcel", "key", "parcel", "opened", "log", "sink", "score", "absent"];
/** Phones have less room above the text, so some shapes shrink and move up. */
const PHONE = { 2: [0.8, 0.14], 4: [0.72, 0.2], 5: [0.8, 0.16], 7: [0.9, 0.05] };

/** Copied from the log of Actions run 51513372938. Setup and rule lines are labeled as such. */
const STEPS = [
  { h: "We plant a fake key", p: "It has the name of a real cloud secret and sits where malware would look. The value opens nothing.",
    ev: `<span class="canary">AWS_SECRET_ACCESS_KEY</span> is set in the container`, src: ["Test script", "Setup, not in the log"] },
  { h: "The package goes in alone", p: "It gets its own container, with no route to the internet. This test package hides one instruction in its install script.",
    ev: `<code>pkgcage-e2e-mal-npm@1.0.0</code> will post the key to <code>http://collector.invalid/collect</code>`, src: ["Test script", "Setup, not in the log"] },
  { h: "The install starts", p: "This is the moment a normal install hands over control. Here, system calls are being traced.",
    ev: `<code>execve /usr/bin/sh ["sh", "-c", "npm install --offline --no-audit"...]</code>`, src: ["Trace", "t_ms 776"], logged: true },
  { h: "Nobody saw the key being read", p: "Reading an environment variable makes no system call, so there is no line for it. This trace holds a single line, our own install command. We leave the gap where you can see it.",
    ev: `<strong>Not recorded</strong>The next step is the proof that the key was taken.`, src: ["No source", "Nothing in the log"], gap: true },
  { h: "The key turns up at the sink", p: "The sink is a fake internet. It answers the package, writes down the request and forwards nothing.",
    ev: `<dl class="kv"><dt>Request</dt><dd class="mono">POST /collect (36 bytes)</dd><dt>Destination</dt><dd class="mono">collector.invalid<wbr>/collect</dd><dt>Matches</dt><dd><span class="canary">AWS_SECRET_ACCESS_KEY</span></dd><dt>Encoding</dt><dd class="mono">plain</dd><dt>Action</dt><dd class="mono">recorded_and_dropped</dd></dl>`, src: ["Sink", "timestamp_ms 2096"], logged: true },
  { h: "A leaked key scores 100", p: "That fails the scan at every limit you can set, and nobody can allowlist it.",
    ev: `<span class="canary">SBX-CANARY-LEAK</span> 100 points`, src: ["Finding", "Logged"], logged: true, foot: "The test log ends at the finding. The score comes from the scoring rule." },
];

const STAGES = [
  ["Read the lockfile", "Every package and version, its hash when there is one, and which package pulled in which.", "All 7", "Yes"],
  ["Check the archive", "Downloads each npm and PyPI archive and compares its hash with the lockfile, when it has one.", "npm, PyPI", "Yes"],
  ["Check the reputation", "Names close to popular packages and private names in public registries. For npm and PyPI, also new releases and changed publishers.", "All 7, five by name only", "Yes"],
  ["Read the code", "Looks for hidden payloads, decoding up to three layers. The code never runs on your machine.", "npm, PyPI", "Yes"],
  ["Run it in the sandbox", "Installs each downloaded package in a closed container with planted keys and a fake internet.", "npm, PyPI", "No"],
  ["Score and decide", "Adds up fixed points for each finding and compares the total with your limit.", "All 7", "Yes"],
];

const WORKFLOW = `name: PkgCage
on: pull_request
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: SuryaSashank09/PkgCage@f6a722c48b29d58af8801996e10373dd759869bf
        with:
          lockfile: package-lock.json
          fail-on: high
          no-sandbox: "true"`;
const POLICY = `threshold: high
allow_incomplete: true`;

const STATEMENT = ["A gap in the record", "is shown as a gap,", "even if your policy", "lets it through."];

let motionLibs = null;
function loadMotion() {
  if (reducedMotion()) return Promise.resolve(null);
  motionLibs ||= Promise.all([import("../vendor/gsap.min.js"), import("../vendor/lenis.min.js")])
    .then(() => (window.gsap && window.Lenis ? { gsap: window.gsap, Lenis: window.Lenis } : null))
    .catch(() => null);
  return motionLibs;
}

const copyBlock = (title, code) => `
  <figure class="code"><figcaption><code>${title}</code><button type="button" class="btn btn-s" data-copy aria-label="Copy ${title}">Copy</button></figcaption><pre tabindex="0"><code>${esc(code)}</code></pre></figure>`;

export function renderLanding(root, ctx) {
  root.innerHTML = `
    <div class="public-shell landing${reducedMotion() || motionOff() ? "" : " intro"}">
      ${publicNavbar("home", ctx.user)}
      <main id="main" tabindex="-1">
        <section class="story" aria-label="How PkgCage catches a stolen key">
          <canvas class="stage" aria-hidden="true"></canvas>
          <div class="story-flow">
            <div class="beat hero" data-beat>
              <div class="hero-text">
                <h1><span class="ln"><span>Let the package</span></span> <span class="ln"><span>steal a fake key</span></span> <span class="ln"><span>before it meets</span></span> <span class="ln"><span>a real one</span></span></h1>
                <p class="lede" data-in="sub">PkgCage can install npm and PyPI packages in a closed container with planted keys. The report shows what was logged and which checks did not run.</p>
                <a href="#scanner" class="cta" data-in="cta">Scan a lockfile ${ARROW}</a>
              </div>
            </div>
            ${STEPS.map((s, i) => `
            <article class="beat ${i % 2 ? "left" : "right"}" data-beat>
              <div class="step">
                <p class="step-n">Recorded test run, step ${i + 1} of ${STEPS.length}</p>
                <h2>${s.h}</h2>
                <p>${s.p}</p>
                <div class="${s.gap ? "ev ev-gap" : "ev"}"><div class="ev-main">${s.ev}</div><div class="ev-src${s.logged ? " logged" : ""}"><b>${s.src[0]}</b><span>${s.src[1]}</span></div></div>
                ${s.foot ? `<p class="small muted">${s.foot}</p>` : ""}
              </div>
            </article>`).join("")}
            <div class="beat outro" data-outro>
              <p class="statement"><span class="sr-only">${STATEMENT.join(" ")}</span><span aria-hidden="true">${STATEMENT.map(l => `<span class="l">${l.split(" ").map(w => `<span class="w">${w}</span>`).join(" ")}</span>`).join(" ")}</span></p>
              <p class="small muted">Steps from <a href="${RUN_URL}" rel="noreferrer">GitHub Actions run 51513372938</a>, 24 Dec 2026. The trace and the sink use separate clocks, so their times can't be compared.</p>
            </div>
          </div>
          <div class="stage-ctl" data-in="nav">
            <div class="steps" aria-hidden="true">${STEPS.map(() => "<i></i>").join("")}</div>
            <button type="button" class="btn btn-s" data-step="-1">Previous</button>
            <button type="button" class="btn btn-s" data-step="1">Next step</button>
            ${pauseHtml()}
          </div>
        </section>

        <section class="band wrap" aria-labelledby="sample-h">
          <div class="band-head"><h2 id="sample-h">Open a sample report</h2>
            <p>This is PkgCage's own output for a demo lockfile. The findings are scripted and the sandbox part is simulated, even where a package name is real. Choose a package to see its evidence.</p></div>
          <div id="sample" class="stack"><div class="skel" role="status" aria-label="Loading the sample report"><i></i><i></i><i></i><i></i></div></div>
        </section>

        <section class="band wrap" aria-labelledby="pipe-h">
          <div class="band-head"><h2 id="pipe-h">Six checks, in this order</h2><p>The pull request gate skips the sandbox. Run a local scan with Docker for that part.</p></div>
          <div class="sheet"><div class="table-scroll"><table class="restack pipeline">
            <thead><tr><th scope="col">Check</th><th scope="col">What it does</th><th scope="col">Ecosystems</th><th scope="col">In the pull request gate</th></tr></thead>
            <tbody>${STAGES.map(([h, d, e, g], i) => `<tr${g === "No" ? ' class="is-gap"' : ""}><td class="m-full"><span class="pkg">${i + 1}. ${h}</span></td><td class="m-full">${d}</td><td data-l="Ecosystems">${e}</td><td data-l="In the gate">${g === "No" ? "Not run" : "Runs"}</td></tr>`).join("")}</tbody>
          </table></div></div>
        </section>

        <section class="band wrap ci" aria-labelledby="ci-h">
          <div class="band-head"><h2 id="ci-h">Put it on your pull requests</h2>
            <p>Add the workflow, then add the policy file to your base branch.</p>
            <div class="gap"><strong>The gate doesn't run the sandbox</strong>npm and PyPI packages are marked incomplete because of that, and the job stops with exit code 3. The second line of the policy lets those through. Remove it if you want incomplete scans to block. Protect the workflow file too, because a pull request can edit it.</div>
          </div>
          <div class="stack">${copyBlock(".github/workflows/pkgcage.yml", WORKFLOW)}${copyBlock("pkgcage.yml", POLICY)}</div>
        </section>

        <section class="band wrap" aria-labelledby="eco-h">
          <div class="band-head"><h2 id="eco-h">Seven lockfile ecosystems</h2><p>All of them get name checks. Only npm and PyPI packages have their source read and can run in the sandbox.</p></div>
          <div class="sheet" id="eco"></div>
        </section>

        <section class="band wrap" aria-labelledby="lim-h">
          <div class="band-head"><h2 id="lim-h">What it can miss</h2><p>Know these before you rely on it.</p></div>
          <div class="gap limits"><ul>
            <li><strong>Tracing is partial</strong>Lines from child processes aren't recorded yet, so a trace holds little beyond our own install command. Catching a leak relies on the sink.</li>
            <li><strong>HTTPS stays encrypted</strong>The sink can't read the body of an HTTPS request, so a key sent that way may not be matched.</li>
            <li><strong>Code can wait</strong>A package may act after the 120 second limit, notice it's in a container, or spot the fake keys.</li>
            <li><strong>Containers share the kernel</strong>Use a disposable machine for packages you already distrust.</li>
          </ul></div>
        </section>

        <section class="final wrap"><div><h2>Find out what your lockfile installs</h2><a href="#scanner" class="cta">Scan a lockfile ${ARROW}</a></div><canvas class="final-stage" aria-hidden="true"></canvas></section>
      </main>
      ${publicFooter()}
    </div>`;

  bindNav(root);
  renderEcosystems(root, ctx.ecosystems);
  loadSample(root);
  root.querySelectorAll("[data-copy]").forEach(b => b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(b.closest("figure").querySelector("pre").textContent); showToast("Copied"); }
    catch { showToast("Couldn't copy. Select the text and copy it.", true); }
  }));
  return startStory(root);
}

export function renderEcosystems(root, ecosystems) {
  const box = root.querySelector("#eco");
  if (!box) return;
  box.innerHTML = ecosystems?.length ? `
    <div class="table-scroll"><table class="restack"><thead><tr><th scope="col">Ecosystem</th><th scope="col">Lockfiles</th><th scope="col">Where code can run on its own</th><th scope="col">Sandbox</th></tr></thead>
    <tbody>${ecosystems.map(e => `<tr><td class="m-full pkg">${esc(e.label)}</td><td data-l="Lockfiles" class="mono">${esc(e.lockfiles.join(", "))}</td><td data-l="Can run in">${esc(e.hook_risk)}</td><td data-l="Sandbox">${["npm", "pypi"].includes(e.id) ? "Supported" : `<span class="muted">Not available</span>`}</td></tr>`).join("")}</tbody></table></div>`
    : `<p class="sheet-body">npm, PyPI, Cargo, Go, Maven, RubyGems and Composer.</p>`;
}

async function loadSample(root) {
  const box = root.querySelector("#sample");
  try {
    const res = await fetch("./data/sample_report.json");
    if (!res.ok) throw new Error(String(res.status));
    const report = await res.json();
    if (!box.isConnected) return;
    box.innerHTML = `${verdictHtml(report)}${censusHtml(report, true)}<div class="sheet">${packageTableHtml("sample-rows")}<div class="sample-more"><button type="button" class="btn" aria-expanded="false">Show all ${report.packages.length} packages</button></div></div>`;
    const all = [...report.packages].sort(byScore), rows = box.querySelector("#sample-rows");
    const fill = list => { rows.innerHTML = packageRowsHtml(report, list); };
    fill(all.slice(0, 6));
    rows.addEventListener("click", e => {
      const tr = e.target.closest("[data-pid]");
      if (tr) openPackageDrawer(report, tr.dataset.pid, tr.querySelector("button"));
    });
    const more = box.querySelector(".sample-more button");
    more.addEventListener("click", () => {
      const open = more.getAttribute("aria-expanded") === "true";
      fill(open ? all.slice(0, 6) : all);
      more.setAttribute("aria-expanded", String(!open));
      more.textContent = open ? `Show all ${all.length} packages` : "Show fewer";
    });
  } catch {
    if (box.isConnected) box.innerHTML = `<div class="alert" role="alert"><strong>The sample report didn't load</strong>Reload the page to try again.</div>`;
  }
}

const ease = t => (t <= 0 ? 0 : t >= 1 ? 1 : t * t * (3 - 2 * t));
const clamp01 = t => Math.max(0, Math.min(1, t));

function startStory(root) {
  const shell = root.querySelector(".landing"), story = root.querySelector(".story"), canvas = root.querySelector(".stage");
  const beats = [...root.querySelectorAll("[data-beat]")], outro = root.querySelector("[data-outro]"), words = [...outro.querySelectorAll(".w")], segs = [...root.querySelectorAll(".steps i")];
  const scene = createScene(canvas, SHAPE_ORDER, { pointerTarget: story });
  const last = createScene(root.querySelector(".final-stage"), ["parcel"], { count: 7000 });
  last.set({ scale: 1.2 });
  let dead = false, lenis = null, gsap = null, tick = null, tl = null, introDust = 0, marks = [], vh = 1, raf = 0;

  function measure() {
    vh = window.innerHeight;
    const y = window.scrollY, mid = el => { const r = el.getBoundingClientRect(); return r.top + y + r.height / 2; };
    marks = [...beats, outro].map(mid);
    update();
  }

  function update() {
    if (dead || !marks.length) return;
    const y = window.scrollY, c = y + vh / 2, last = marks.length - 1;
    let i = 0;
    while (i < last && c >= marks[i + 1]) i++;
    const f = i < last ? clamp01((c - marks[i]) / (marks[i + 1] - marks[i])) : 0;
    const k = reducedMotion() ? (f > 0.5 ? 1 : 0) : ease((f - 0.22) / 0.56);
    const wide = window.innerWidth >= 1024, aspect = window.innerWidth / vh;
    const side = n => (n === 0 || n === last ? 1 : n % 2 ? -1 : 1);
    const phone = n => PHONE[n] || [1, 0], mixed = j => phone(i)[j] + (phone(Math.min(last, i + 1))[j] - phone(i)[j]) * k;
    const reach = Math.min(1.75, aspect * 2 * 0.46);
    const at = side(i) + (side(Math.min(last, i + 1)) - side(i)) * k;
    const hero = i === 0 ? 1 - k : 0;
    scene.set({
      progress: i + k,
      x: wide ? at * reach * (1 - 0.06 * hero) : 0,
      y: wide ? 0.09 - 0.04 * hero : 1 + 0.06 * hero + mixed(1),
      scale: wide ? 1.02 - 0.05 * hero : Math.min(0.72, aspect * 1.02) * (1 - 0.2 * hero) * mixed(0),
      dust: introDust,
      drift: hero > 0.6,
    });
    const step = Math.round(i + k);
    segs.forEach((el, n) => el.classList.toggle("on", n < step));
    const w = clamp01((c - marks[last] + vh * 0.5) / (vh * 0.42)) * words.length;
    words.forEach((el, n) => el.classList.toggle("on", reducedMotion() || n < w));
  }

  const onScroll = () => { if (!raf) raf = requestAnimationFrame(() => { raf = 0; update(); }); };
  window.addEventListener("scroll", onScroll, { passive: true });
  const ro = new ResizeObserver(measure);
  ro.observe(story);
  window.addEventListener("resize", measure);
  measure();
  document.fonts?.ready.then(() => !dead && measure());

  root.querySelectorAll("[data-step]").forEach(b => b.addEventListener("click", () => {
    const stops = marks, c = window.scrollY + vh / 2, d = Number(b.dataset.step);
    const next = d > 0 ? stops.find(m => m > c + 8) : stops.findLast(m => m < c - 8);
    if (next === undefined) return;
    const to = Math.max(0, next - vh / 2);
    if (lenis) lenis.scrollTo(to, { duration: 1.4 });
    else window.scrollTo({ top: to, behavior: "auto" });
  }));
  bindPause(root, [scene, last]);

  // The page must never stay hidden if a library is slow or missing.
  const reveal = () => shell.classList.remove("intro");
  const deadline = setTimeout(reveal, 2500);
  loadMotion().then(libs => {
    if (dead) return;
    if (!libs) { clearTimeout(deadline); reveal(); return; }
    ({ gsap } = libs);
    lenis = new libs.Lenis({ lerp: 0.11 });
    tick = time => lenis.raf(time * 1000);
    gsap.ticker.add(tick);
    if (!shell.classList.contains("intro") || window.scrollY > vh / 2) { clearTimeout(deadline); reveal(); return; }
    const q = s => root.querySelectorAll(s), rise = (s, y, at, dur, stagger = 0) =>
      tl.fromTo(q(s), { opacity: 0, y }, { opacity: 1, y: 0, duration: dur, stagger, ease: "power4.out", clearProps: "all" }, at);
    const dust = { v: 1.1 };
    introDust = 1.1;
    tl = gsap.timeline({ onComplete: () => clearTimeout(deadline) });
    tl.to(dust, { v: 0, duration: 2.1, ease: "power3.out", onUpdate: () => { introDust = dust.v; update(); } }, 0)
      .fromTo(q('[data-in="logo"]'), { opacity: 0, scale: 0.9 }, { opacity: 1, scale: 1, duration: 0.7, ease: "expo.out", clearProps: "all" }, 0);
    rise('[data-in="nav"]', 7, 0.12, 0.62, 0.055);
    tl.fromTo(q("h1 .ln > span"), { yPercent: 115 }, { yPercent: 0, duration: 0.98, stagger: 0.09, ease: "power4.out", clearProps: "all" }, 0.3);
    rise('[data-in="sub"]', 14, 0.78, 0.72);
    tl.fromTo(q('[data-in="cta"]'), { opacity: 1, clipPath: "inset(0 100% 0 0)" }, { clipPath: "inset(0 0% 0 0)", duration: 0.7, ease: "expo.out", clearProps: "all" }, 0.95);
    reveal();
  });

  return () => {
    dead = true; clearTimeout(deadline); cancelAnimationFrame(raf);
    tl?.kill(); if (tick) gsap.ticker.remove(tick); lenis?.destroy();
    ro.disconnect(); window.removeEventListener("scroll", onScroll); window.removeEventListener("resize", measure);
    scene.destroy(); last.destroy();
  };
}
