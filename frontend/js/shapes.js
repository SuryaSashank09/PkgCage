/**
 * Point cloud shapes for the PkgCage stage. Each builder returns n points as
 * { pos: xyz, col: class } where class 0 is ink, 1 payload red, 2 canary yellow, 3 gap pink, 4 the edge of the key.
 */

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function cloud(n, seed, fn) {
  const r = rng(seed);
  const pos = new Float32Array(n * 3);
  const col = new Float32Array(n);
  for (let i = 0; i < n; i++) {
    const p = fn(r, i / n, i);
    pos[i * 3] = p[0]; pos[i * 3 + 1] = p[1]; pos[i * 3 + 2] = p[2]; col[i] = p[3] || 0;
  }
  return { pos, col };
}

const W = 1.12, H = 0.82, D = 0.94;
const jit = (r, a) => (r() + r() - 1) * a;

function payload(r, scale = 1) {
  const u = r() * 2 - 1, a = r() * Math.PI * 2, s = Math.sqrt(1 - u * u);
  const spike = 0.24 + 0.13 * Math.pow(Math.abs(Math.sin(a * 3) * Math.cos(u * 6)), 2);
  const k = spike * scale * (r() < 0.75 ? 1 : r());
  return [s * Math.cos(a) * k, u * k, s * Math.sin(a) * k, 1];
}

function boxEdge(r, skipTop) {
  const j = 0.011;
  const pick = r() * (4 * W + 4 * D + 4 * H);
  const sx = r() < 0.5 ? -1 : 1, sy = skipTop ? (r() < 0.6 ? -1 : 1) : (r() < 0.5 ? -1 : 1), sz = r() < 0.5 ? -1 : 1;
  const t = r() * 2 - 1;
  if (pick < 4 * W) return [t * W + jit(r, j), sy * H + jit(r, j), sz * D + jit(r, j)];
  if (pick < 4 * W + 4 * D) return [sx * W + jit(r, j), sy * H + jit(r, j), t * D + jit(r, j)];
  return [sx * W + jit(r, j), t * H + jit(r, j), sz * D + jit(r, j)];
}

function boxFace(r, topOpen) {
  const a = r() * 2 - 1, b = r() * 2 - 1, f = r();
  if (f < 0.3) return [a * W, b * H, r() < 0.5 ? D : -D];
  if (f < 0.56) return [r() < 0.5 ? W : -W, b * H, a * D];
  return [a * W, topOpen || r() < 0.35 ? -H : H, b * D];
}

function label(r) {
  // Shipping label with a barcode, on the front face
  const x0 = 0.16, x1 = 0.92, y0 = -0.62, y1 = -0.1, f = r();
  if (f < 0.4) {
    const t = r(), s = Math.floor(r() * 4);
    const p = s === 0 ? [x0 + t * (x1 - x0), y0] : s === 1 ? [x0 + t * (x1 - x0), y1] : s === 2 ? [x0, y0 + t * (y1 - y0)] : [x1, y0 + t * (y1 - y0)];
    return [p[0], p[1], D + 0.01];
  }
  const bars = [0.08, 0.13, 0.22, 0.27, 0.31, 0.42, 0.5, 0.54, 0.63, 0.72, 0.77, 0.88, 0.93];
  return [x0 + bars[Math.floor(r() * bars.length)] * (x1 - x0), y0 + 0.1 + r() * (y1 - y0 - 0.2), D + 0.01];
}

/** inside: class of the payload points, or null for a package with nothing in it. */
function box(n, inside) {
  return cloud(n, 11, (r, t) => {
    if (t < 0.13) { const p = payload(r); if (inside === null) return boxFace(r); p[3] = inside; return p; }
    if (t < 0.45) return boxEdge(r);
    if (t < 0.54) return label(r);
    if (t < 0.65) { // Tape along the seam
      const side = r() < 0.5 ? -0.13 : 0.13, x = r() < 0.6 ? side + jit(r, 0.008) : (r() * 2 - 1) * 0.13;
      const f = r();
      if (f < 0.6) return [x, H + 0.008, (r() * 2 - 1) * D];
      return [x, H - r() * 0.42, f < 0.8 ? D + 0.008 : -D - 0.008];
    }
    return boxFace(r);
  });
}

export const parcel = n => box(n, 1);
export const unchecked = n => box(n, 3);
export const cleared = n => box(n, null);

export function opened(n) {
  return cloud(n, 12, (r, t) => {
    if (t < 0.24) { // Payload leaving through the open top
      const k = Math.pow(r(), 0.8), a = r() * Math.PI * 2 + k * 5, w = 0.1 + k * k * 0.75;
      if (r() < 0.3) return payload(r, 0.8);
      return [Math.cos(a) * w * Math.sqrt(r()), -0.1 + k * 1.95, Math.sin(a) * w * Math.sqrt(r()), 1];
    }
    if (t < 0.5) return boxEdge(r, true);
    if (t < 0.72) { // Four flaps, folded outward
      const side = Math.floor(r() * 4), u = r() * 2 - 1, edge = r() < 0.45;
      const v = edge && r() < 0.6 ? 1 : r(), uu = edge && v !== 1 ? Math.sign(u) : u;
      const out = v * 0.62, up = v * 0.36;
      if (side === 0) return [W + out, H + up, uu * D];
      if (side === 1) return [-W - out, H + up, uu * D];
      if (side === 2) return [uu * W, H + up * 0.6, D + out];
      return [uu * W, H + up * 0.6, -D - out];
    }
    return boxFace(r, true);
  });
}

function keyPoint(r, outline) {
  const z = (r() < 0.5 ? -1 : 1) * 0.085;
  const f = r();
  if (f < 0.5) {
    const a = r() * Math.PI * 2;
    const k = outline ? (r() < 0.62 ? 0.62 : 0.34) : Math.sqrt(0.34 * 0.34 + r() * (0.62 * 0.62 - 0.34 * 0.34));
    return [-1.02 + Math.cos(a) * k, Math.sin(a) * k, outline ? jit(r, 0.085) : z];
  }
  const parts = [[-0.42, 1.42, -0.1, 0.1, 3], [0.72, 0.9, -0.46, -0.1, 1], [1.12, 1.42, -0.54, -0.1, 1.4]];
  let q = r() * 5.4, k = 0;
  while (k < 2 && q > parts[k][4]) { q -= parts[k][4]; k++; }
  const [x0, x1, y0, y1] = parts[k];
  if (!outline) return [x0 + r() * (x1 - x0), y0 + r() * (y1 - y0), z];
  const P = x1 - x0, Q = y1 - y0, e = r() * 2 * (P + Q);
  const p = e < P ? [x0 + e, y0] : e < 2 * P ? [x0 + e - P, y1] : e < 2 * P + Q ? [x0, y0 + e - 2 * P] : [x1, y0 + e - 2 * P - Q];
  return [p[0], p[1], jit(r, 0.085)];
}

export function key(n) {
  return cloud(n, 13, (r, t) => {
    const edge = t < 0.46, p = keyPoint(r, edge);
    return [p[0], p[1], p[2], edge ? 4 : 2];
  });
}

/** One point on a dashed rectangle, half width L and half height h. */
function dashed(r, L, h, depth, spread) {
  const per = 4 * (L + h), dash = per / Math.round(per / 0.3);
  const e = Math.floor((r() * per) / dash) * dash + r() * dash * 0.58;
  const p = e < 2 * L ? [-L + e, h] : e < 2 * L + 2 * h ? [L, h - (e - 2 * L)] : e < 4 * L + 2 * h ? [L - (e - 2 * L - 2 * h), -h] : [-L, -h + (e - 4 * L - 2 * h)];
  return [p[0] + jit(r, spread), p[1] + jit(r, spread), jit(r, depth)];
}

/** Points an outline has no use for drop out of view, so its dashes keep their color. */
const away = r => [(r() - 0.5) * 9, -24 - r() * 6, (r() - 0.5) * 2, 3];

/** The recorded trace: one line, then the place kept for what wasn't recorded. */
export function log(n) {
  const words = [[-1.62, -1.2], [-1.1, -0.42], [-0.32, 0.06], [0.16, 0.98], [1.08, 1.62]];
  return cloud(n, 14, (r, t) => {
    if (t < 0.4) {
      const w = words[Math.min(4, Math.floor(r() * 5.6))];
      return [w[0] + r() * (w[1] - w[0]), 0.92 + (r() - 0.5) * 0.17, jit(r, 0.07), 0];
    }
    if (t > 0.62) return away(r);
    const p = dashed(r, 1.62, 0.66, 0.2, 0.024);
    return [p[0], p[1] - 0.24, p[2], 3];
  });
}

/** Nothing but the outline of a missing record. */
export function absent(n) {
  return cloud(n, 17, (r, t) => { if (t > 0.34) return away(r); const p = dashed(r, 1.6, 0.94, 0.3, 0.03); return [p[0], p[1], p[2], 3]; });
}

export function sink(n) {
  return cloud(n, 15, (r, t) => {
    if (t < 0.2) { // The key, on its way down
      const edge = r() < 0.5, p = keyPoint(r, edge), a = -1.05, s = 0.4;
      return [(p[0] * Math.cos(a) - p[1] * Math.sin(a)) * s, (p[0] * Math.sin(a) + p[1] * Math.cos(a)) * s + 0.62, p[2] * s, edge ? 4 : 2];
    }
    const lip = t < 0.32, k = lip ? 1 : Math.pow(r(), 0.75);
    const rad = 0.1 + 1.5 * Math.pow(k, 2.1);
    const turns = Math.round(k * 26) / 26, kk = r() < 0.7 && !lip ? turns : k;
    const R = lip ? rad + jit(r, 0.02) : 0.1 + 1.5 * Math.pow(kk, 2.1);
    const a = r() * Math.PI * 2;
    return [Math.cos(a) * R, -1.12 + kk * 1.3, Math.sin(a) * R, 0];
  });
}

export function score(n) {
  const c = document.createElement("canvas"); c.width = 360; c.height = 170;
  const g = c.getContext("2d", { willReadFrequently: true });
  g.font = '600 178px "Archivo", "Arial Narrow", sans-serif'; g.textAlign = "center"; g.textBaseline = "middle";
  g.fillText("100", 180, 94);
  const d = g.getImageData(0, 0, 360, 170).data, fill = [], rim = [];
  const on = (x, y) => d[(y * 360 + x) * 4 + 3] > 120;
  for (let y = 1; y < 169; y++) for (let x = 1; x < 359; x++) {
    if (!on(x, y)) continue;
    fill.push([x, y]);
    if (!on(x - 1, y) || !on(x + 1, y) || !on(x, y - 1) || !on(x, y + 1)) rim.push([x, y]);
  }
  return cloud(n, 16, (r, t) => {
    const list = t < 0.42 ? rim : fill, q = list[Math.floor(r() * list.length)] || [180, 85];
    return [(q[0] + r() - 180) / 100, (85 - q[1] - r()) / 100, t < 0.42 ? jit(r, 0.16) : (r() < 0.5 ? 0.16 : -0.16), 1];
  });
}

export const SHAPES = { parcel, unchecked, cleared, key, opened, log, sink, score, absent };
