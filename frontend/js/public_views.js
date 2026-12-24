/** Public pages other than the landing page: sign in, sign up, docs and security. */

import { api, setToken } from "./api.js";
import { bindPause, createScene, motionOff, pauseHtml, reducedMotion } from "./scene.js";
import { ARROW, bindNav, publicFooter, publicNavbar } from "./shell.js";
import { clearFields, esc, markField, showToast } from "./utils.js";

export { publicFooter, publicNavbar } from "./shell.js";

export function renderAuthPage(root, ctx, mode = "login") {
  const isSignup = mode === "signup";
  root.innerHTML = `
    <div class="public-shell auth">
      <canvas class="stage" aria-hidden="true"></canvas>
      ${publicNavbar(mode, ctx.user)}
      <main id="main" tabindex="-1"><div class="auth-panel">
        <h1>${isSignup ? "Create an account" : "Sign in"}</h1>
        <p>${ctx.sessionEnded ? "Your session ended. Sign in again to carry on." : ctx.pendingRoute ? "Sign in to continue. We'll take you where you were going." : isSignup ? "Your account stays on this PkgCage server." : "Open your scans, policy and audit log."}</p>
        <form id="auth-form" novalidate>
          ${isSignup ? `
          <div class="field"><label for="au-name">Full name</label><input id="au-name" class="input" required autocomplete="name"></div>
          <div class="field"><label for="au-org">Organization <span class="muted">(optional)</span></label><input id="au-org" class="input" autocomplete="organization"></div>` : ""}
          <div class="field"><label for="au-email">Email</label><input id="au-email" type="email" class="input" required autocomplete="email"></div>
          <div class="field"><label for="au-password">Password</label>
            <div class="pw"><input id="au-password" type="password" class="input" required autocomplete="${isSignup ? "new-password" : "current-password"}" ${isSignup ? 'aria-describedby="pw-hint"' : ""}><button type="button" id="pw-toggle"><b>Show</b><span class="sr-only"> password</span></button></div>
            ${isSignup ? `<div class="meter" id="pw-meter" aria-hidden="true"><i></i><i></i><i></i><i></i></div><p class="hint" id="pw-hint">At least 8 characters, with letters and a number or symbol. <span id="pw-word" aria-live="polite"></span></p>` : ""}
          </div>
          ${isSignup ? `
          <div class="field"><label for="au-role">Role</label><select id="au-role" class="input" aria-describedby="role-h"><option value="developer">Developer</option><option value="security_reviewer">Security reviewer</option></select><p class="hint" id="role-h">Shown on the team page. It doesn't limit what you can do.</p></div>` : ""}
          <div id="auth-error" class="alert" hidden role="alert"></div>
          <button type="submit" id="auth-submit" class="cta"><span>${isSignup ? "Create account" : "Sign in"}</span> ${ARROW}</button>
        </form>
        ${isSignup ? "" : `
        <div class="demo"><p class="small">Trying it out? Fill in a demo account that comes with this server.</p>
          <div class="row"><button type="button" class="btn" id="fill-maint">Maintainer</button><button type="button" class="btn" id="fill-sec">Security reviewer</button></div></div>`}
        <p class="auth-alt">${isSignup ? `Already have an account? <a href="#login">Sign in</a>` : `New here? <a href="#signup">Create an account</a>`}</p>
      </div></main>
      <div class="auth-ctl">${pauseHtml()}</div>
    </div>`;

  bindNav(root);
  const $ = s => root.querySelector(s);
  const shell = $(".auth"), pw = $("#au-password"), errBox = $("#auth-error"), btn = $("#auth-submit"), label = btn.querySelector("span");

  // The planted key. It turns slowly, opens under the cursor and breaks up once you are in.
  const scene = createScene($(".stage"), ["key"], { pointerTarget: shell });
  bindPause(root, [scene]);
  let dead = false, raf = 0;
  const place = () => {
    const wide = window.innerWidth >= 1024, aspect = window.innerWidth / window.innerHeight;
    scene.set({ x: wide ? Math.min(1.7, aspect * 0.92) : 0, y: wide ? 0 : 1.2, scale: wide ? Math.min(1.15, aspect * 0.66) : Math.min(0.62, aspect * 1.1) });
  };
  place();
  window.addEventListener("resize", place);
  const glide = (from, to, ms) => new Promise(done => {
    if (reducedMotion() || motionOff() || !scene.live) { scene.set({ dust: to }); return done(); }
    const t0 = performance.now();
    const stop = setTimeout(done, ms + 120);
    const step = now => {
      const t = Math.min(1, (now - t0) / ms), k = 1 - Math.pow(1 - t, 3);
      scene.set({ dust: from + (to - from) * k });
      if (t < 1 && !dead) raf = requestAnimationFrame(step); else { clearTimeout(stop); done(); }
    };
    raf = requestAnimationFrame(step);
  });
  if (!reducedMotion() && !motionOff()) glide(1.1, 0, 1500);

  $("#pw-toggle").addEventListener("click", e => {
    const show = pw.type === "password";
    pw.type = show ? "text" : "password";
    e.currentTarget.querySelector("b").textContent = show ? "Hide" : "Show";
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
      const level = !v ? 0 : score >= 90 ? 4 : score >= 75 ? 3 : score >= 45 ? 2 : 1;
      root.querySelectorAll("#pw-meter i").forEach((el, i) => el.classList.toggle("on", i < level));
      $("#pw-word").textContent = ["", "Weak.", "Fair.", "Good.", "Strong."][level];
    });
  } else {
    const fill = (email, pass) => { $("#au-email").value = email; pw.value = pass; clear(); btn.focus(); };
    $("#fill-maint").addEventListener("click", () => fill("maya@pkgcage.local", "PkgCage!2026"));
    $("#fill-sec").addEventListener("click", () => fill("security@pkgcage.local", "Review!2026"));
  }

  const clear = () => { errBox.hidden = true; clearFields(root); };
  const fail = (title, detail, input) => {
    errBox.hidden = false;
    errBox.innerHTML = `<strong>${esc(title)}</strong>${esc(detail)}`;
    markField(input, "auth-error");
  };

  $("#auth-form").addEventListener("submit", async e => {
    e.preventDefault();
    clear();
    const name = $("#au-name"), email = $("#au-email");
    if (name && !name.value.trim()) return fail("Enter your name", "It appears next to your scans and approvals.", name);
    if (!email.value.trim() || !email.checkValidity()) return fail("Check your email", "It should look like name@example.com.", email);
    if (!pw.value) return fail("Enter your password", "The password field is empty.", pw);
    btn.disabled = true;
    label.textContent = isSignup ? "Creating account" : "Signing in";
    try {
      const res = isSignup
        ? await api.register({ name: name.value.trim(), org: $("#au-org").value.trim(), email: email.value.trim(), password: pw.value, role: $("#au-role").value })
        : await api.login({ email: email.value.trim(), password: pw.value });
      setToken(res.token);
      await Promise.all([ctx.prepareWorkspace(res.user), glide(0, 1.25, 700)]);
      showToast(isSignup ? `Account created for ${res.user.name}` : `Signed in as ${res.user.name}`);
      if (!dead) ctx.enterWorkspace();
    } catch (err) {
      if (dead) return;
      scene.set({ dust: 0 });
      fail(isSignup ? "Your account wasn't created" : "You're not signed in", err.message);
      btn.disabled = false;
      label.textContent = isSignup ? "Create account" : "Sign in";
    }
  });

  return () => { dead = true; cancelAnimationFrame(raf); window.removeEventListener("resize", place); scene.destroy(); };
}

const page = (active, ctx, title, lede, body) => `
  <div class="public-shell">${publicNavbar(active, ctx.user)}
    <main id="main" tabindex="-1" class="wrap page"><div class="page-head"><h1>${title}</h1><p>${lede}</p></div><div class="doc">${body}</div></main>
    ${publicFooter()}</div>`;

const table = (head, rows) => `<div class="sheet"><div class="table-scroll"><table class="restack"><thead><tr>${head.map(h => `<th scope="col">${h}</th>`).join("")}</tr></thead><tbody>${rows.map(r => `<tr>${r.map((c, i) => `<td${i === 0 ? ' class="m-full"' : ` data-l="${head[i]}"`}>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div></div>`;

export function renderDocs(root, ctx) {
  const code = s => `<code>${esc(s)}</code>`;
  root.innerHTML = page("docs", ctx, "Docs", "Run PkgCage from the command line, in a pull request, or over HTTP.", `
    <section><h2>Command line</h2>
      <pre class="snippet">python backend/cli.py scan package-lock.json --fail-on high</pre>
      <p class="small muted">Add <code>--no-sandbox</code> to skip Docker. npm and PyPI packages are then marked incomplete.</p></section>
    <section><h2>Exit codes</h2>${table(["Code", "Result", "Meaning"], [
      ["<span class=\"num\">0</span>", "Pass", "No package reached your limit, and nothing incomplete is blocking."],
      ["<span class=\"num\">1</span>", "Fail", "At least one package reached your limit."],
      ["<span class=\"num\">2</span>", "Bad input", "The lockfile or the policy file isn't valid. The message names the line or field."],
      ["<span class=\"num\">3</span>", "Incomplete", "A required check didn't finish. This is not a pass."],
    ])}</section>
    <section><h2>GitHub Action</h2>
      <p>The <a href="#home">overview page</a> has a workflow and a policy file you can copy. The policy is read from your base branch. If there isn't one there, the copy in the pull request is used, so add it to the base branch first. Protect the workflow file as well, because its <code>fail-on</code> value replaces the limit in the policy.</p></section>
    <section><h2>HTTP API</h2>${table(["Path", "Method", "Session token", "What it does"], [
      [code("/api/v1/auth/register"), "POST", "Not needed", "Create an account and get a session token."],
      [code("/api/v1/auth/login"), "POST", "Not needed", "Sign in and get a session token."],
      [code("/api/v1/scans"), "GET, POST", "Optional", "List scans, or scan a lockfile."],
      [code("/api/v1/analyze/snippet"), "POST", "Optional", "Check a piece of source code without running it."],
      [code("/api/v1/analyze/typosquat"), "GET", "Optional", "Compare a package name with popular packages."],
      [code("/api/v1/policy"), "GET, PUT", "Optional", "Read or change the limit, private names and allowlist."],
      [code("/api/v1/benchmarks"), "GET", "Not needed", "Run the synthetic benchmark."],
      [`${code("/api/v1/team")} and ${code("/api/v1/audit")}`, "GET", "Required", "List members and security events."],
      [code("/api/v1/auth/api-keys"), "POST, DELETE", "Required", "Create or revoke an API key."],
    ])}</section>`);
  bindNav(root);
}

export function renderSecurityPage(root, ctx) {
  root.innerHTML = page("security", ctx, "Security", "PkgCage treats every package, field and request as hostile. This is what it does about that, and where it stops.", `
    <section><h2>Where package code can run</h2>${zonesHtml()}</section>
    <section><h2>How your account is protected</h2>${table(["Part", "Protection"], [
      ["Passwords", "Hashed with PBKDF2-HMAC-SHA256, 210,000 rounds and a random salt for each account."],
      ["Sessions and API keys", "Only a SHA-256 hash is stored. An API key is shown once."],
      ["Sign in attempts", "Repeated failures lock the email and address pair for a while."],
      ["This website", "Loads no outside scripts, fonts or images. Text from packages is escaped before it is shown."],
    ])}</section>
    <section><h2>Known limits</h2><div class="gap limits"><ul>
      <li><strong>Tracing is partial</strong>Lines from child processes aren't recorded yet, so a trace holds little beyond PkgCage's own install command. Catching a leak relies on the sink.</li>
      <li><strong>HTTPS stays encrypted</strong>The sink can't read the body of an HTTPS request.</li>
      <li><strong>Containers share the kernel</strong>Use a disposable machine for packages you already distrust.</li>
      <li><strong>A clean run isn't proof</strong>Code can wait past the 120 second limit, notice it's in a container, or spot the fake keys.</li>
      <li><strong>Roles are only labels</strong>Anyone who can reach the server can change the policy, signed in or not. Keep it on your own machine.</li>
      <li><strong>Five ecosystems get name checks only</strong>Source code is read for npm and PyPI. Cargo, Go, Maven, RubyGems and Composer packages are checked by name.</li>
    </ul></div></section>`);
  bindNav(root);
}

export function zonesHtml() {
  return `
    <div class="zones">
      <div class="zone"><h3>Your machine</h3><ul><li>Reads the lockfile and archives as data</li><li>Checks names, hashes and source code</li><li>Never runs package code</li></ul></div>
      <div class="zone-net"><p>Internal Docker network, with no route to the internet. npm and PyPI only.</p>
        <div class="zone"><h3>Sandbox</h3><ul><li>One package per container, not as root</li><li>512 MB, 1 CPU, 128 processes, 120 seconds</li><li><span class="canary">Fake keys</span> in the usual places</li></ul></div>
        <div class="zone"><h3>Sink</h3><ul><li>Answers DNS and HTTP</li><li>Looks for the fake keys as plain, base64, hex or URL text</li><li>Forwards nothing</li></ul></div>
      </div>
    </div>`;
}
