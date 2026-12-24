/**
 * The PkgCage particle stage, in plain WebGL.
 * One point cloud moves through a list of shapes. The cursor is a lens: points inside
 * it move to its rim, so what the package holds becomes visible.
 */

import { SHAPES } from "./shapes.js";

const VERT = `
attribute vec3 aA, aB; attribute float aCa, aCb; attribute vec4 aR;
uniform float uMix, uDust, uYaw, uPitch, uDist, uSize, uTime, uLens, uLensR, uStar, uCoreA, uCoreB;
uniform vec2 uOff, uView, uCur;
uniform vec3 uC0, uC1, uC2, uC3, uC4;
varying vec4 vC; varying float vSoft;
vec3 pick(float c) { return c < .5 ? uC0 : c < 1.5 ? uC1 : c < 2.5 ? uC2 : c < 3.5 ? uC3 : uC4; }
void main() {
  float t = clamp(uMix * 1.55 - aR.x * .55, 0., 1.);
  t = t * t * (3. - 2. * t);
  vec3 p = mix(aA, aB, t);
  float mid = sin(t * 3.14159);
  p += mid * .42 * vec3(sin(aR.y * 40. + p.y * 3.), cos(aR.z * 40. + p.x * 3.), sin(aR.w * 40. + p.x * 2.));
  p += .012 * vec3(sin(uTime * .9 + aR.y * 60.), cos(uTime * .7 + aR.z * 60.), sin(uTime * .8 + aR.w * 60.)) * (1. - uStar);
  float dust = uDust * (.35 + aR.x);
  vec3 dir = normalize(aR.yzw - .5 + .0001);
  p += dir * dust * dust * 9. + vec3(0., dust * .5, 0.);
  float cy = cos(uYaw), sy = sin(uYaw), cp = cos(uPitch), sp = sin(uPitch);
  p = vec3(cy * p.x + sy * p.z, p.y, cy * p.z - sy * p.x);
  p = vec3(p.x, cp * p.y - sp * p.z, sp * p.y + cp * p.z);
  float cls = mix(aCa, aCb, step(.5, t));
  float s = uDist / max(.2, uDist - p.z);
  vec2 q = p.xy * s;
  vec2 d = q - uCur; float l = length(d);
  float red = step(.5, cls);
  float inside = uLens * (1. - smoothstep(uLensR * .97, uLensR, l)) * (1. - uStar);
  float core = red * mix(uCoreA * step(length(aA), .62), uCoreB * step(length(aB), .62), t);
  q = mix(q, uCur + d / max(l, .001) * uLensR * (1. + (aR.y - .5) * .05), inside * (1. - core));
  gl_Position = vec4((q + uOff) / uView, 0., 1.);
  float cls2 = aR.w > .955 ? 2.6 : (.75 + aR.w * .55);
  float depth = clamp(.5 + p.z * .26, 0., 1.);
  gl_PointSize = clamp(uSize * cls2 * s * (1. + dust * 1.4) * (1. + core * inside * .5), 1., uSize * 7.);
  vSoft = aR.w > .955 ? 1. : clamp(dust, 0., 1.);
  float a = mix(.34, 1., depth) * (aR.w > .955 ? .32 : 1.) * (1. - smoothstep(.55, 1.25, dust));
  a *= mix(1., .5, core * (1. - inside) * (1. - uDust));
  if (uStar > .5) { a = .16 + aR.x * .4; vSoft = 0.; gl_PointSize = uSize * (.5 + aR.y * .7); }
  vC = vec4(mix(pick(aCa), pick(aCb), smoothstep(.3, .7, t)), a);
}`;

const FRAG = `
precision mediump float; varying vec4 vC; varying float vSoft; uniform float uLight;
void main() {
  float d = length(gl_PointCoord - .5) * 2.;
  float a = vC.a * (1. - smoothstep(mix(.62, .0, vSoft), 1., d));
  if (a < .01) discard;
  gl_FragColor = uLight > .5 ? vec4(vC.rgb * a, a) : vec4(vC.rgb * a, a * .35);
}`;

const THEMES = {
  dark: { bg: [0.02, 0.027, 0.025], c: [[0.8, 0.86, 0.84], [1, 0.17, 0.13], [0.98, 0.83, 0.22], [0.96, 0.5, 0.7], [0.98, 0.83, 0.22]] },
  light: { bg: [0.847, 0.878, 0.867], c: [[0.07, 0.12, 0.11], [0.77, 0.07, 0.07], [0.85, 0.68, 0], [0.6, 0.13, 0.38], [0.2, 0.17, 0.02]] },
};
const SPIN = { parcel: 1, unchecked: 1, cleared: 1, opened: 1 };
const holds = name => name === "parcel" || name === "unchecked" || name === "cleared";
/** Wide shapes are drawn a little smaller so they stay inside their half of the stage. */
const FIT = { opened: 0.84, log: 0.88, sink: 0.94, key: 0.96, absent: 0.9 };
const PITCH = { parcel: 0.42, unchecked: 0.42, cleared: 0.42, opened: 0.4, sink: 0.5 };
const STARS = 420;

export const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const MOTION_KEY = "pkgcage_motion";
export const motionOff = () => { try { return localStorage.getItem(MOTION_KEY) === "off"; } catch { return false; } };
export const pauseHtml = () => (reducedMotion() ? "" : `<button type="button" class="btn btn-s" data-pause>${motionOff() ? "Play motion" : "Pause motion"}</button>`);
/** One saved choice for every scene, on every page. */
export function bindPause(root, scenes) {
  root.querySelector("[data-pause]")?.addEventListener("click", e => {
    const off = !motionOff();
    try { localStorage.setItem(MOTION_KEY, off ? "off" : "on"); } catch { /* storage blocked */ }
    e.currentTarget.textContent = off ? "Play motion" : "Pause motion";
    scenes.forEach(s => s.setPaused(off));
  });
}
export const currentTheme = () => {
  const t = document.documentElement.dataset.theme;
  return t === "light" || t === "dark" ? t : window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
};

function compile(gl) {
  const prog = gl.createProgram();
  for (const [type, src] of [[gl.VERTEX_SHADER, VERT], [gl.FRAGMENT_SHADER, FRAG]]) {
    const s = gl.createShader(type);
    gl.shaderSource(s, src); gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s) || "shader");
    gl.attachShader(prog, s);
  }
  gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) throw new Error("program link");
  return prog;
}

/** Draws one still frame without WebGL. */
function flat(canvas, clouds, st) {
  const g = canvas.getContext("2d");
  if (!g) return;
  const th = THEMES[currentTheme()], css = c => `rgb(${c.map(v => Math.round(v * 255)).join(",")})`;
  g.fillStyle = css(th.bg); g.fillRect(0, 0, canvas.width, canvas.height);
  const c = clouds[Math.round(st.progress)], u = canvas.height / (2 * st.viewH);
  const sy = Math.sin(0.55), cy = Math.cos(0.55), p = Math.min(1.8, Math.max(1, canvas.width / 900));
  for (let i = 0; i < c.col.length; i += 2) {
    const x = c.pos[i * 3], y = c.pos[i * 3 + 1], z = c.pos[i * 3 + 2];
    g.fillStyle = css(th.c[c.col[i]]);
    g.fillRect(canvas.width / 2 + (cy * x + sy * z + st.x) * u, canvas.height / 2 - (y * 0.92 - z * 0.3 + st.y) * u, p, p);
  }
}

export function createScene(canvas, names, { count, pointerTarget = canvas, onError } = {}) {
  const small = Math.min(window.innerWidth, window.innerHeight) < 600;
  const n = count || (small ? 7000 : 14000);
  const clouds = names.map(k => SHAPES[k](n));
  const st = {
    progress: 0, x: 0, y: 0, scale: 1, dust: 0, viewH: 2, drift: true,
    paused: motionOff(), visible: true, yaw: 0.55, t: 0, lens: 0, lensOn: 0, cx: 0, cy: 0, px: 0, py: 0, last: 0, seen: -9,
  };
  let gl = null;
  try { gl = canvas.getContext("webgl", { antialias: false, alpha: false, powerPreference: "high-performance" }); } catch { gl = null; }

  let prog, U, A, bufs, rnd, star, raf = 0, dead = false;
  function init() {
    prog = compile(gl); gl.useProgram(prog);
    U = new Proxy({}, { get: (o, k) => (k in o ? o[k] : (o[k] = gl.getUniformLocation(prog, k))) });
    A = Object.fromEntries(["aA", "aB", "aCa", "aCb", "aR"].map(k => [k, gl.getAttribLocation(prog, k)]));
    const buf = data => { const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW); return b; };
    bufs = clouds.map(c => ({ pos: buf(c.pos), col: buf(c.col) }));
    const m = Math.max(n, STARS), r = new Float32Array(m * 4);
    for (let i = 0; i < r.length; i++) r[i] = Math.random();
    rnd = buf(r);
    const sp = new Float32Array(STARS * 3);
    for (let i = 0; i < STARS; i++) { sp[i * 3] = (Math.random() - 0.5) * 14; sp[i * 3 + 1] = (Math.random() - 0.5) * 7; sp[i * 3 + 2] = -1 - Math.random() * 4; }
    star = { pos: buf(sp), col: buf(new Float32Array(STARS)) };
    Object.values(A).forEach(a => a >= 0 && gl.enableVertexAttribArray(a));
    gl.enable(gl.BLEND);
  }
  if (gl) { try { init(); } catch (err) { gl = null; onError?.(err); } }

  function resize() {
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const w = Math.round(canvas.clientWidth * dpr), h = Math.round(canvas.clientHeight * dpr);
    if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
  }

  function attr(loc, b, size) { if (loc < 0) return; gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0); }

  function draw(now = performance.now()) {
    if (dead || !canvas.clientWidth) return;
    resize();
    if (!gl) return flat(canvas, clouds, st);
    const dt = Math.min(0.05, (now - st.last) / 1000 || 0); st.last = now;
    const still = st.paused || reducedMotion();
    if (!still) st.t += dt;
    const p = Math.max(0, Math.min(names.length - 1, st.progress)), i = Math.min(names.length - 2, Math.floor(p)), one = names.length === 1;
    const a = one ? 0 : i, b = one ? 0 : i + 1, f = one ? 0 : p - i;
    const near = names[f > 0.5 ? b : a];
    const w = (SPIN[names[a]] || 0) * (1 - f) + (SPIN[names[b]] || 0) * f;
    const spin = ((st.t * 0.32 + 0.55 + Math.PI) % (Math.PI * 2)) - Math.PI, sway = Math.sin(st.t * 0.55) * 0.36;
    st.yaw = still && st.t === 0 ? 0.55 * w : spin * w + sway * (1 - w);
    const pitch = (PITCH[names[a]] ?? 0.06) * (1 - f) + (PITCH[names[b]] ?? 0.06) * f;

    const size = st.scale * ((FIT[names[a]] ?? 1) * (1 - f) + (FIT[names[b]] ?? 1) * f);
    const aspect = canvas.width / canvas.height, vh = st.viewH / size, vw = vh * aspect;
    // Lens: quick to open, slow to close. It wanders until a pointer arrives.
    const idle = now / 1000 - st.seen > 4;
    let tx = (st.px * vw) - st.x / size, ty = (st.py * vh) - st.y / size, want = st.lensOn;
    if (idle && st.drift && !still && holds(near)) { tx = Math.sin(st.t * 0.62) * 0.2; ty = Math.sin(st.t * 0.93 + 1) * 0.12; want = 1; }
    else if (idle && still && holds(near) && st.drift) { tx = 0.05; ty = 0; want = 1; st.lens = 1; st.cx = tx; st.cy = ty; }
    st.lens += (want - st.lens) * (want > st.lens ? 0.24 : 0.06);
    st.cx += (tx - st.cx) * 0.2; st.cy += (ty - st.cy) * 0.2;

    const theme = currentTheme(), T = THEMES[theme], L = theme === "light";
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.clearColor(T.bg[0], T.bg[1], T.bg[2], 1); gl.clear(gl.COLOR_BUFFER_BIT);
    gl.blendFunc(gl.ONE, L ? gl.ONE_MINUS_SRC_ALPHA : gl.ONE);
    gl.uniform1f(U.uLight, L ? 1 : 0);
    T.c.forEach((c, k) => gl.uniform3fv(U[`uC${k}`], c));
    gl.uniform2f(U.uView, vw, vh);
    gl.uniform1f(U.uTime, st.t);
    const unit = canvas.height / 900;

    gl.uniform1f(U.uCoreA, 0); gl.uniform1f(U.uCoreB, 0); gl.uniform1f(U.uStar, 1); gl.uniform1f(U.uDust, 0); gl.uniform1f(U.uMix, 0); gl.uniform1f(U.uLens, 0);
    gl.uniform1f(U.uYaw, st.yaw * 0.04); gl.uniform1f(U.uPitch, p * 0.05); gl.uniform1f(U.uDist, 6);
    gl.uniform1f(U.uSize, 2.5 * unit); gl.uniform2f(U.uOff, 0, 0);
    attr(A.aA, star.pos, 3); attr(A.aB, star.pos, 3); attr(A.aCa, star.col, 1); attr(A.aCb, star.col, 1); attr(A.aR, rnd, 4);
    gl.drawArrays(gl.POINTS, 0, STARS);

    gl.uniform1f(U.uStar, 0); gl.uniform1f(U.uDust, st.dust); gl.uniform1f(U.uMix, f);
    gl.uniform1f(U.uYaw, st.yaw); gl.uniform1f(U.uPitch, pitch); gl.uniform1f(U.uDist, 5.2);
    gl.uniform1f(U.uSize, (L ? 3.5 : 3.7) * unit * Math.sqrt(size) * (small ? 1.25 : 1)); gl.uniform2f(U.uOff, st.x / size, st.y / size);
    gl.uniform2f(U.uCur, st.cx, st.cy); gl.uniform1f(U.uLens, st.lens); gl.uniform1f(U.uLensR, 0.44);
    gl.uniform1f(U.uCoreA, holds(names[a]) ? 1 : 0); gl.uniform1f(U.uCoreB, holds(names[b]) ? 1 : 0);
    attr(A.aA, bufs[a].pos, 3); attr(A.aB, bufs[b].pos, 3); attr(A.aCa, bufs[a].col, 1); attr(A.aCb, bufs[b].col, 1);
    gl.drawArrays(gl.POINTS, 0, n);
  }

  const onMove = e => {
    const r = canvas.getBoundingClientRect();
    st.px = ((e.clientX - r.left) / r.width) * 2 - 1; st.py = 1 - ((e.clientY - r.top) / r.height) * 2;
    st.lensOn = 1; st.seen = performance.now() / 1000;
    if (st.paused || reducedMotion()) kick();
  };
  const onLeave = () => { st.lensOn = 0; };
  pointerTarget.addEventListener("pointermove", onMove, { passive: true });
  pointerTarget.addEventListener("pointerleave", onLeave);

  let quiet = 0;
  function loop(now) {
    raf = 0;
    if (dead || !st.visible || document.hidden) return;
    draw(now);
    if (gl && ((!st.paused && !reducedMotion()) || quiet-- > 0)) raf = requestAnimationFrame(loop);
  }
  /** Redraw now. When motion is off, runs just long enough for the lens to settle. */
  function kick() { quiet = 40; if (!raf && !dead) raf = requestAnimationFrame(loop); }

  const io = new IntersectionObserver(es => { st.visible = es[0].isIntersecting; if (st.visible) kick(); });
  io.observe(canvas);
  const mo = new MutationObserver(kick);
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  const mq = window.matchMedia("(prefers-color-scheme: light)");
  mq.addEventListener("change", kick);
  document.addEventListener("visibilitychange", kick);
  window.addEventListener("resize", kick);
  const lost = e => e.preventDefault();
  const restored = () => { try { init(); kick(); } catch { gl = null; } };
  canvas.addEventListener("webglcontextlost", lost);
  canvas.addEventListener("webglcontextrestored", restored);
  kick();

  return {
    state: st, kick, live: Boolean(gl),
    set(next) { Object.assign(st, next); if (st.paused || reducedMotion() || !gl) kick(); },
    setPaused(v) { st.paused = v; kick(); },
    destroy() {
      dead = true; cancelAnimationFrame(raf); io.disconnect(); mo.disconnect();
      mq.removeEventListener("change", kick);
      document.removeEventListener("visibilitychange", kick);
      window.removeEventListener("resize", kick);
      pointerTarget.removeEventListener("pointermove", onMove);
      pointerTarget.removeEventListener("pointerleave", onLeave);
      canvas.removeEventListener("webglcontextrestored", restored);
      gl?.getExtension("WEBGL_lose_context")?.loseContext();
    },
  };
}
