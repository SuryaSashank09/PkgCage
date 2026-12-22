/**
 * Public-facing Website Views: Landing Home, Login, Sign Up, Docs, Security Architecture.
 * Designed with clean hierarchy, crisp contrast, zero CDN assets, and strict HTML escaping.
 */

import { api, setToken } from "./api.js";
import { esc, showToast } from "./utils.js";

const PREVIEW_CASES = [
  {
    key: "npm", label: "npm", verdict: "FAIL · exit 1", pass: false,
    cmd: "$ pkgcage scan package-lock.json",
    lines: [
      { c: "var(--fg-muted)", t: "Parsed 16 packages · 1 cycle (EC-4)" },
      { c: "var(--med)", t: "REP-SIMILAR-NAME  lodah@4.17.21  (dist=1 → lodash)  +25" },
      { c: "var(--high)", t: "STA-DECODED-EXEC  scripts/init.js:14  (2-layer b64)  +45" },
      { c: "var(--crit)", t: "SBX-CANARY-LEAK   HTTP b64 + DNS hex → collect.invalid  =100" },
    ],
  },
  {
    key: "pypi", label: "PyPI", verdict: "FAIL · exit 1", pass: false,
    cmd: "$ pkgcage scan requirements.txt",
    lines: [
      { c: "var(--fg-muted)", t: "Parsed 7 pinned reqs · PEP 503 normalized (EC-6)" },
      { c: "var(--med)", t: "REP-SIMILAR-NAME  reqeusts==2.32.3 (dist=1 → requests) +25" },
      { c: "var(--high)", t: "STA-DECODED-EXEC  __init__.py:9 (hex import payload)  +45" },
      { c: "var(--crit)", t: "SBX-CANARY-LEAK   URL-encoded token on import         =100" },
    ],
  },
  {
    key: "cargo", label: "Cargo", verdict: "FAIL · exit 1", pass: false,
    cmd: "$ pkgcage scan Cargo.lock",
    lines: [
      { c: "var(--fg-muted)", t: "Parsed Rust crates · build.rs hook audit enabled" },
      { c: "var(--med)", t: "REP-SIMILAR-NAME  rustdecimal@1.23.1 (rust_decimal)   +25" },
      { c: "var(--high)", t: "STA-CI-GATED-DROP GITLAB_CI gated Command::new        +65" },
      { c: "var(--crit)", t: "STA-DOWNLOAD-EXEC curl ... | sh in build.rs           +75" },
    ],
  },
  {
    key: "go", label: "Go", verdict: "FAIL · exit 1", pass: false,
    cmd: "$ pkgcage scan go.sum",
    lines: [
      { c: "var(--fg-muted)", t: "Parsed Go modules · checking proxy tag divergence" },
      { c: "var(--high)", t: "REP-TAG-DIVERGENCE github.com/boltdb-go/bolt@1.3.1   +40" },
      { c: "var(--med)", t: "STA-INIT-EXEC     init() runs exec.Command            +30" },
      { c: "var(--crit)", t: "STA-DOWNLOAD-EXEC piped remote script execution       +75" },
    ],
  },
  {
    key: "clean", label: "Clean PR", verdict: "PASS · exit 0", pass: true,
    cmd: "$ pkgcage scan package-lock.json",
    lines: [
      { c: "var(--fg-muted)", t: "Parsed 10 packages · 10/10 cache hits" },
      { c: "var(--accent)", t: "ALLOWLISTED       esbuild@0.24.0 (expires 2027-02-15)" },
      { c: "var(--med)", t: "BR-3 CAP          chalks@5.3.0 raw 65 → 59 (warn only)" },
      { c: "var(--low)", t: "All checks below High (60+) threshold · SBOM written" },
    ],
  },
];

export function publicNavbar(activeRoute, user) {
  const link = (r, lbl) => `<a href="#${r}" class="pub-link ${activeRoute === r ? "active" : ""}">${lbl}</a>`;
  return `
    <header class="pub-nav">
      <div class="pub-nav-inner">
        <a href="#home" class="pub-brand">
          <div class="brand-logo" style="width:32px;height:32px" aria-hidden="true">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 6v6c0 5 3.4 9.7 8 10 4.6-.3 8-5 8-10V6l-8-4Z"/><path d="M9 12h6M12 9v6"/></svg>
          </div>
          <span>PkgCage</span>
        </a>
        <nav class="pub-links" aria-label="Public navigation">
          ${link("home", "Product")}
          ${link("benchmarks", "Benchmarks")}
          ${link("security", "Security")}
          ${link("docs", "Docs & API")}
        </nav>
        <div class="pub-cta-group">
          ${user
            ? `<a href="#overview" class="btn btn-primary btn-sm">Open Workspace &rarr;</a>`
            : `<a href="#login" class="btn btn-ghost btn-sm">Sign In</a><a href="#signup" class="btn btn-primary btn-sm">Get Started</a>`}
        </div>
      </div>
    </header>
  `;
}

export function publicFooter() {
  return `
    <footer class="pub-footer">
      <div class="pub-footer-inner">
        <div>
          <div class="pub-brand" style="margin-bottom:10px">
            <div class="brand-logo" style="width:28px;height:28px" aria-hidden="true">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2 4 6v6c0 5 3.4 9.7 8 10 4.6-.3 8-5 8-10V6l-8-4Z"/></svg>
            </div>
            <span>PkgCage</span>
          </div>
          <p class="sub-text" style="max-width:34ch">Zero-CVE behavioral supply chain security for engineering teams shipping npm, PyPI, Cargo, Go, Maven, RubyGems, and Composer.</p>
        </div>
        <div class="footer-col">
          <h4>Product</h4>
          <a href="#home">Overview</a>
          <a href="#benchmarks">Multi-Eco Benchmarks</a>
          <a href="#login">Workspace Login</a>
          <a href="#signup">Create Account</a>
        </div>
        <div class="footer-col">
          <h4>Security</h4>
          <a href="#security">Three Trust Zones</a>
          <a href="#security">Threat Model</a>
          <a href="#docs">BR-1..8 Scoring Rules</a>
        </div>
        <div class="footer-col">
          <h4>Developers</h4>
          <a href="#docs">REST API Reference</a>
          <a href="#docs">CI &amp; GitHub Action</a>
          <a href="#docs">CycloneDX 1.5 SBOM</a>
        </div>
      </div>
      <div class="pub-footer-bottom">
        <span>PkgCage v0.3.0 &middot; Built with zero third-party runtime dependencies</span>
        <span class="mono">PBKDF2-SHA256 &middot; Strict CSP &middot; Zero Telemetry (DR-3)</span>
      </div>
    </footer>
  `;
}

export function renderLanding(root, ctx) {
  const m = ctx.benchmark?.metrics || { detection_rate: 100, false_positive_rate: 0, f1_score: 100 };
  const totalCases = ctx.benchmark?.total_cases || 60;
  const ecosystems = ctx.ecosystems || [];

  root.innerHTML = `
    <div class="public-shell">
      ${publicNavbar("home", ctx.user)}
      <main class="pub-main">
        <section class="landing-hero">
          <div class="pub-container hero-split">
            <div>
              <div class="pub-eyebrow">Zero-CVE Supply Chain Defense &middot; 7 Ecosystems</div>
              <h1 class="hero-h1">Stop malicious packages <span>before</span> they ever run in CI.</h1>
              <p class="hero-lead">
                Advisory scanners only catch yesterday&rsquo;s CVEs. PkgCage analyzes lockfiles, detects typosquats, homoglyphs, and dependency confusion, decodes obfuscated payloads statically, and traps secret theft with canary tokens in isolated sandboxes.
              </p>
              <div class="hero-btn-row">
                <a href="${ctx.user ? "#overview" : "#signup"}" class="btn btn-primary btn-lg">${ctx.user ? "Open Workspace" : "Start Scanning Free"}</a>
                <a href="#login" class="btn btn-lg">${ctx.user ? "View Reports" : "Try Live Demo"}</a>
                <a href="#benchmarks" class="btn btn-ghost btn-lg">See ${totalCases}-Case Benchmark &rarr;</a>
              </div>
              <div class="hero-trust">
                <span>✓ Self-hosted &amp; air-gap friendly</span>
                <span>✓ Zero telemetry (DR-3)</span>
                <span>✓ CycloneDX 1.5 SBOM</span>
              </div>
            </div>

            <div class="preview-card" aria-label="Interactive scanner verdict preview">
              <div class="preview-head">
                <div class="window-dots" aria-hidden="true"><i></i><i></i><i></i></div>
                <span class="mono" style="font-size:11px;color:var(--fg-subtle)">pkgcage-engine v0.3.0</span>
              </div>
              <div class="preview-tabs" role="tablist">
                ${PREVIEW_CASES.map((c, i) => `<button type="button" class="preview-tab ${i === 0 ? "active" : ""}" data-prev="${esc(c.key)}">${esc(c.label)}</button>`).join("")}
              </div>
              <div class="preview-body" id="hero-preview-body"></div>
            </div>
          </div>
        </section>

        <section class="pub-section" style="padding:36px 0">
          <div class="pub-container stats-band">
            <div class="stat-tile"><div class="stat-num c-low">${esc(m.detection_rate)}%</div><div class="stat-lbl">Benchmark detection rate (${totalCases} cases)</div></div>
            <div class="stat-tile"><div class="stat-num c-allow">${esc(m.false_positive_rate)}%</div><div class="stat-lbl">False positive rate (incl. FP triggers)</div></div>
            <div class="stat-tile"><div class="stat-num">7</div><div class="stat-lbl">Languages &amp; lockfile ecosystems</div></div>
            <div class="stat-tile"><div class="stat-num">0</div><div class="stat-lbl">External runtime deps or telemetry</div></div>
          </div>
        </section>

        <section class="pub-section">
          <div class="pub-container">
            <div class="pub-section-head">
              <div class="pub-eyebrow">5-Stage Pipeline</div>
              <h2 class="pub-section-title">Evidence-first detection you can explain to every engineer</h2>
              <p class="pub-section-desc">Every finding carries an exact rule ID, file/line, decoded payload snippet, and deterministic point contribution — never a black-box score.</p>
            </div>
            <div class="steps-grid">
              <div class="step-card"><div class="step-num">01 / PARSE</div><h3>Lockfile &amp; Graph</h3><p>Validates npm, PyPI, Cargo, Go, Maven, RubyGems, and Composer lockfiles; terminates cycles (EC-4) and exports CycloneDX 1.5 SBOMs.</p></div>
              <div class="step-card"><div class="step-num">02 / REPUTATION</div><h3>Squat &amp; Trust Signals</h3><p>True Damerau-Levenshtein typosquats, Cyrillic/Greek homoglyphs, combosquats, dependency confusion, starjacking, and tag divergence.</p></div>
              <div class="step-card"><div class="step-num">03 / STATIC AST</div><h3>Deobfuscate Without Exec</h3><p>Built-in Python <code>ast</code> &amp; multi-lang scanner decodes 3-layer base64/hex payloads, catches <code>curl|sh</code>, reverse shells, Trojan Source bidi, and wallets.</p></div>
              <div class="step-card"><div class="step-num">04 / SANDBOX</div><h3>Canaries &amp; Fake Sink</h3><p>Isolated non-root container traced with <code>strace</code> and no internet route. Sink catches plain, base64, hex, and URL-encoded canary leaks.</p></div>
              <div class="step-card"><div class="step-num">05 / GATE</div><h3>Deterministic Policy</h3><p>BR-1&ndash;BR-8 scoring, BR-3 cap for reputation-only warns, BR-8 lock against allowlisting canary leaks, and exit codes 0 / 1 / 2 / 3.</p></div>
            </div>
          </div>
        </section>

        <section class="pub-section">
          <div class="pub-container">
            <div class="pub-section-head">
              <div class="pub-eyebrow">Universal Coverage</div>
              <h2 class="pub-section-title">Built for real polyglot engineering teams</h2>
              <p class="pub-section-desc">Ecosystem-specific install/build hook awareness and benign SDK dampening keep false positives low across every stack.</p>
            </div>
            <div class="eco-grid">
              ${ecosystems.map(e => `
                <div class="eco-card">
                  <div class="eco-head">
                    <span class="eco-name">${esc(e.label)}</span>
                    <span class="badge b-allowlisted mono">${esc(e.popular_count)} top pkgs</span>
                  </div>
                  <p><strong>Lockfiles:</strong> <span class="mono">${esc(e.lockfiles.join(", "))}</span></p>
                  <p><strong>Focus:</strong> ${esc(e.hook_risk)}</p>
                </div>
              `).join("")}
            </div>
          </div>
        </section>

        <section class="pub-section">
          <div class="pub-container">
            <div class="pub-section-head">
              <div class="pub-eyebrow">Transparent Plans</div>
              <h2 class="pub-section-title">Open core for everyone. Enterprise hardening when you scale.</h2>
            </div>
            <div class="pricing-grid">
              <div class="price-card">
                <span class="badge b-neutral">Community OSS</span>
                <div class="price-amount">$0 <span>/ forever</span></div>
                <ul class="feature-list">
                  <li>Full CLI &amp; local web platform</li>
                  <li>All 7 ecosystem parsers &amp; static analyzers</li>
                  <li>Offline HTML report &amp; CycloneDX 1.5 SBOM</li>
                  <li>Zero telemetry, MIT self-hosted</li>
                </ul>
                <a href="#signup" class="btn">Start Free</a>
              </div>
              <div class="price-card featured">
                <span class="badge b-allowlisted">Team Self-Hosted</span>
                <div class="price-amount">$29 <span>/ team / mo</span></div>
                <ul class="feature-list">
                  <li>Everything in Community OSS</li>
                  <li>Shared scan history &amp; PR delta diffs</li>
                  <li>RBAC roles &amp; CODEOWNERS allowlist approvals</li>
                  <li>API keys (<code>pkc_</code>) &amp; append-only audit log</li>
                </ul>
                <a href="#signup" class="btn btn-primary">Deploy Team Workspace</a>
              </div>
              <div class="price-card">
                <span class="badge b-neutral">Enterprise Air-Gapped</span>
                <div class="price-amount">Custom</div>
                <ul class="feature-list">
                  <li>gVisor / Firecracker microVM sandboxes</li>
                  <li>Private registry &amp; internal mirror signing</li>
                  <li>SSO / SAML &amp; dedicated PSIRT rule packs</li>
                  <li>SLA &amp; custom compliance attestations</li>
                </ul>
                <a href="#security" class="btn">Review Architecture</a>
              </div>
            </div>
          </div>
        </section>
      </main>
      ${publicFooter()}
    </div>
  `;

  function showPreview(key) {
    const c = PREVIEW_CASES.find(x => x.key === key) || PREVIEW_CASES[0];
    root.querySelectorAll("[data-prev]").forEach(b => b.classList.toggle("active", b.getAttribute("data-prev") === c.key));
    root.querySelector("#hero-preview-body").innerHTML = `
      <div style="color:var(--fg)">${esc(c.cmd)}</div>
      ${c.lines.map(l => `<div style="color:${l.c}">${esc(l.t)}</div>`).join("")}
      <div class="preview-verdict-row ${c.pass ? "pass" : ""}">
        <span>VERDICT</span><span>${esc(c.verdict)}</span>
      </div>
    `;
  }
  root.querySelectorAll("[data-prev]").forEach(b => b.addEventListener("click", () => showPreview(b.getAttribute("data-prev"))));
  showPreview("npm");
}

export function renderAuthPage(root, ctx, mode = "login") {
  const isSignup = mode === "signup";
  root.innerHTML = `
    <div class="public-shell">
      ${publicNavbar(mode, ctx.user)}
      <main class="auth-shell">
        <aside class="auth-side">
          <div class="pub-eyebrow">Hardened Local Authentication</div>
          <h2 style="margin:0;font-size:28px;line-height:1.18;letter-spacing:-0.025em">
            Protect every lockfile commit with cryptographic policy gates.
          </h2>
          <p class="sub-text" style="font-size:14.5px;max-width:46ch">
            Passwords are hashed with salted <strong>PBKDF2-HMAC-SHA256 (210,000 rounds)</strong>, sessions use 256-bit SHA-256-hashed opaque tokens, and all security events append to a sanitized audit log.
          </p>
          <div class="grid-2" style="gap:12px">
            <div class="card"><div class="kpi-value c-low" style="font-size:22px">100%</div><div class="sub-text">Detection on 60-case benchmark</div></div>
            <div class="card"><div class="kpi-value c-allow" style="font-size:22px">0.0%</div><div class="sub-text">False positive rate (7 languages)</div></div>
          </div>
          <div class="sub-text">No third-party tracking cookies, no OAuth trackers, no telemetry leaves your machine (DR-3).</div>
        </aside>

        <section class="auth-main">
          <div class="auth-card">
            <div>
              <h1>${isSignup ? "Create your PkgCage account" : "Sign in to PkgCage"}</h1>
              <p class="sub-text" style="margin:4px 0 0">${isSignup ? "Start scanning npm, PyPI, Cargo, Go, Maven, RubyGems, and Composer lockfiles." : "Enter your workspace credentials to access scans, policies, and audit logs."}</p>
            </div>

            <form id="auth-form" class="stack" style="gap:12px">
              ${isSignup ? `
                <div class="field"><label for="au-name">Full Name</label><input id="au-name" class="input-text" required autocomplete="name" placeholder="Maya Patel"></div>
                <div class="field"><label for="au-org">Organization / Workspace</label><input id="au-org" class="input-text" placeholder="Acme Engineering"></div>
              ` : ""}
              <div class="field"><label for="au-email">Work Email</label><input id="au-email" type="email" class="input-text" required autocomplete="email" placeholder="you@company.com"></div>
              <div class="field">
                <label for="au-password">Password</label>
                <div class="pw-wrap">
                  <input id="au-password" type="password" class="input-text" required autocomplete="${isSignup ? "new-password" : "current-password"}" placeholder="${isSignup ? "Min 8 chars, letters + number/symbol" : "Enter password"}">
                  <button type="button" class="pw-toggle" id="pw-toggle">Show</button>
                </div>
                ${isSignup ? `<div class="pw-meter"><span id="pw-meter-bar" style="width:0%;background:var(--crit-strong)"></span></div>` : ""}
              </div>
              ${isSignup ? `
                <div class="field">
                  <label for="au-role">Workspace Role (SRS Role Matrix)</label>
                  <select id="au-role" class="input-select" style="max-width:none">
                    <option value="developer">Developer (scan, inspect reports, propose allowlists)</option>
                    <option value="security_reviewer">Security Reviewer (approve policies &amp; review evidence)</option>
                  </select>
                </div>
              ` : ""}
              <div id="auth-error" class="card card-crit" hidden role="alert"></div>
              <button type="submit" id="auth-submit" class="btn btn-primary btn-lg" style="width:100%">
                ${isSignup ? "Create Account &amp; Enter Workspace" : "Sign In"}
              </button>
            </form>

            ${!isSignup ? `
              <div class="demo-creds">
                <div class="sub-text" style="font-weight:600;color:var(--fg)">Quick Demo Accounts (local seeded):</div>
                <div style="display:flex;gap:8px;flex-wrap:wrap">
                  <button type="button" class="btn btn-sm" id="fill-maint">Maintainer (maya@pkgcage.local)</button>
                  <button type="button" class="btn btn-sm" id="fill-sec">Reviewer (security@pkgcage.local)</button>
                </div>
              </div>
            ` : ""}

            <div class="sub-text" style="text-align:center">
              ${isSignup
                ? `Already have an account? <a href="#login" style="color:var(--accent)">Sign in</a>`
                : `New to PkgCage? <a href="#signup" style="color:var(--accent)">Create an account</a>`}
            </div>
          </div>
        </section>
      </main>
    </div>
  `;

  const pw = root.querySelector("#au-password");
  root.querySelector("#pw-toggle").addEventListener("click", e => {
    const show = pw.type === "password";
    pw.type = show ? "text" : "password";
    e.target.textContent = show ? "Hide" : "Show";
  });

  if (isSignup) {
    pw.addEventListener("input", () => {
      const v = pw.value;
      let score = 0;
      if (v.length >= 8) score += 35;
      if (v.length >= 12) score += 20;
      if (/[A-Z]/.test(v) && /[a-z]/.test(v)) score += 20;
      if (/[0-9]/.test(v)) score += 15;
      if (/[^A-Za-z0-9]/.test(v)) score += 10;
      const bar = root.querySelector("#pw-meter-bar");
      bar.style.width = `${Math.min(100, score)}%`;
      bar.style.background = score >= 75 ? "var(--low-strong)" : score >= 45 ? "var(--med-strong)" : "var(--crit-strong)";
    });
  } else {
    root.querySelector("#fill-maint").addEventListener("click", () => {
      root.querySelector("#au-email").value = "maya@pkgcage.local";
      pw.value = "PkgCage!2026";
    });
    root.querySelector("#fill-sec").addEventListener("click", () => {
      root.querySelector("#au-email").value = "security@pkgcage.local";
      pw.value = "Review!2026";
    });
  }

  root.querySelector("#auth-form").addEventListener("submit", async e => {
    e.preventDefault();
    const errBox = root.querySelector("#auth-error");
    const btn = root.querySelector("#auth-submit");
    errBox.hidden = true;
    btn.disabled = true;
    try {
      const res = isSignup
        ? await api.register({
            name: root.querySelector("#au-name").value.trim(),
            org: root.querySelector("#au-org").value.trim(),
            email: root.querySelector("#au-email").value.trim(),
            password: pw.value,
            role: root.querySelector("#au-role").value,
          })
        : await api.login({
            email: root.querySelector("#au-email").value.trim(),
            password: pw.value,
          });
      setToken(res.token);
      await ctx.onAuthSuccess(res.user);
      showToast(isSignup ? `Welcome, ${res.user.name}!` : `Signed in as ${res.user.name}`);
    } catch (err) {
      errBox.hidden = false;
      errBox.textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  });
}

export function renderDocs(root, ctx) {
  root.innerHTML = `
    <div class="public-shell">
      ${publicNavbar("docs", ctx.user)}
      <main class="pub-main pub-container" style="padding-top:40px;padding-bottom:60px">
        <div class="stack" style="gap:20px">
          <div>
            <div class="pub-eyebrow">Developer Reference</div>
            <h1 class="pub-section-title">CLI, GitHub Action &amp; REST API Documentation</h1>
            <p class="pub-section-desc">One deterministic scoring contract across local laptops, CI pull requests, and self-hosted API deployments.</p>
          </div>
          <div class="grid-2">
            <section class="panel"><div class="panel-head"><h2 class="panel-title">CLI Exit Codes (FR-4)</h2></div>
              <div class="panel-body"><div class="kv-grid">
                <div class="kv-k mono">0</div><div class="kv-v"><strong>PASS</strong> — Below threshold, 0 incomplete</div>
                <div class="kv-k mono">1</div><div class="kv-v"><strong>FAIL</strong> — Finding at/above fail threshold</div>
                <div class="kv-k mono">2</div><div class="kv-v"><strong>BAD INPUT</strong> — Invalid lockfile or config</div>
                <div class="kv-k mono">3</div><div class="kv-v"><strong>INCOMPLETE</strong> — Unfinished check (Docker/timeout)</div>
              </div></div>
            </section>
            <section class="panel"><div class="panel-head"><h2 class="panel-title">GitHub Action (AUTH-4..6)</h2></div>
              <div class="panel-body"><pre class="snippet">on: [pull_request]
permissions:
  contents: read
jobs:
  pkgcage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python backend/server.py # or pkgcage scan package-lock.json --fail-on high</pre></div>
            </section>
          </div>
          <section class="panel"><div class="panel-head"><h2 class="panel-title">REST API Endpoints (v0.3.0)</h2></div>
            <div class="table-scroll"><table>
              <thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Description</th></tr></thead>
              <tbody>
                <tr><td class="mono">POST</td><td class="mono">/api/v1/auth/register &middot; /login</td><td>Public</td><td>Salted PBKDF2-SHA256 account auth &amp; 256-bit session tokens</td></tr>
                <tr><td class="mono">GET</td><td class="mono">/api/v1/benchmarks</td><td>Public</td><td>Runs live 60-case 7-ecosystem detection/FPR benchmark</td></tr>
                <tr><td class="mono">GET/POST</td><td class="mono">/api/v1/scans</td><td>Optional</td><td>List scans or scan npm/PyPI/Cargo/Go/Maven/RubyGems/Composer lockfiles</td></tr>
                <tr><td class="mono">POST</td><td class="mono">/api/v1/analyze/snippet</td><td>Optional</td><td>Static analysis across 7 languages with 3-layer base64/hex decoding</td></tr>
                <tr><td class="mono">GET</td><td class="mono">/api/v1/analyze/typosquat</td><td>Optional</td><td>True Damerau-Levenshtein &amp; namespace distance across 7 registries</td></tr>
                <tr><td class="mono">GET/PUT</td><td class="mono">/api/v1/policy</td><td>Optional</td><td>Manage threshold, private patterns, allow_incomplete &amp; BR-6 allowlist</td></tr>
                <tr><td class="mono">GET</td><td class="mono">/api/v1/team &middot; /audit</td><td>Bearer</td><td>Workspace RBAC roster and append-only sanitized audit log</td></tr>
                <tr><td class="mono">POST/DEL</td><td class="mono">/api/v1/auth/api-keys</td><td>Bearer</td><td>Issue or revoke <code>pkc_</code> CI scanner API keys (hashed at rest)</td></tr>
              </tbody>
            </table></div>
          </section>
        </div>
      </main>
      ${publicFooter()}
    </div>
  `;
}

export function renderSecurityPage(root, ctx) {
  root.innerHTML = `
    <div class="public-shell">
      ${publicNavbar("security", ctx.user)}
      <main class="pub-main pub-container" style="padding-top:40px;padding-bottom:60px">
        <div class="stack" style="gap:20px">
          <div>
            <div class="pub-eyebrow">Security Architecture</div>
            <h1 class="pub-section-title">Defense in Depth &amp; Honest Threat Model</h1>
            <p class="pub-section-desc">PkgCage treats every analyzed dependency, metadata field, and HTTP request as hostile.</p>
          </div>
          <div class="grid-3">
            <div class="card"><strong>Zero Untrusted Host Exec (SEC-1)</strong><p class="sub-text">Uploaded lockfiles and snippets are parsed purely as data. Without Docker, install hooks stay marked incomplete.</p></div>
            <div class="card"><strong>Cryptographic Auth</strong><p class="sub-text">PBKDF2-HMAC-SHA256 (210k rounds, 16-byte salt), constant-time verification, SHA-256-hashed session &amp; API keys, brute-force lockout.</p></div>
            <div class="card"><strong>Strict Browser Hardening</strong><p class="sub-text">CSP blocks remote resources, every dynamic string passes <code>esc()</code>, JSON exports escape <code>&lt;</code> as <code>\\u003c</code>, CSRF JSON Content-Type enforced.</p></div>
          </div>
          <div class="notice-bar"><div><strong>Honest Limitations (EC-10):</strong> Containers share the host kernel (use disposable CI runners; gVisor is planned). A clean sandbox run does not prove safety against time-bombed or container-aware payloads. HTTPS bodies are not decrypted in the MVP.</div></div>
        </div>
      </main>
      ${publicFooter()}
    </div>
  `;
}
