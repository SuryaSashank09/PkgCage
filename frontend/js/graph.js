/**
 * Zero-dependency layered SVG dependency graph engine for PkgCage.
 * Hardened: proper self-loops, no 5-column cap, enqueues 'unknown' parent,
 * safe highlight dimming, focus preservation on re-render, and EC-1 empty state.
 */

import { clampScore, esc, markSvg, safeSev } from "./utils.js";

export function mountGraph(containerEl, report, options = {}) {
  if (!containerEl || !report) return null;
  const state = {
    mode: options.mode || "all",
    highlightedId: options.highlightedId || null,
    view: { tx: 0, ty: 0, scale: 1 },
    bounds: { w: 960, h: 390 },
    pos: new Map(),
  };
  const onSelectPkg = options.onSelectPkg || (() => {});

  const wrap = containerEl.querySelector("#dep-graph-wrap");
  const svg = containerEl.querySelector("#dep-graph-svg");
  const pathToast = containerEl.querySelector("#dep-path-toast");
  if (!wrap || !svg) return null;

  function applyTransform() {
    const vp = svg.querySelector("#dep-graph-vp");
    if (vp) vp.setAttribute("transform", `translate(${state.view.tx},${state.view.ty}) scale(${state.view.scale})`);
  }

  function fit() {
    const w = wrap.clientWidth || 900;
    const h = wrap.clientHeight || 390;
    const sx = (w - 24) / state.bounds.w;
    const sy = (h - 24) / state.bounds.h;
    const scale = Math.max(0.28, Math.min(1.05, Math.min(sx, sy)));
    state.view = {
      scale,
      tx: (w - state.bounds.w * scale) / 2,
      ty: (h - state.bounds.h * scale) / 2,
    };
    applyTransform();
  }

  /** Opening view: labels stay readable. Fit shows everything at once. */
  function home() {
    const w = wrap.clientWidth || 900, one = state.bounds.w <= w;
    wrap.style.height = `${Math.round(Math.max(320, Math.min(720, state.bounds.h)))}px`;
    const h = wrap.clientHeight;
    state.view = { scale: 1, tx: one ? (w - state.bounds.w) / 2 : 0, ty: state.bounds.h <= h ? (h - state.bounds.h) / 2 : Math.min(0, h / 2 - (state.pos.get(report.scan.project_name)?.y ?? 0) - 23) };
    applyTransform();
  }

  function pan(dx, dy) { state.view.tx += dx; state.view.ty += dy; applyTransform(); }

  function zoom(by) {
    const v = state.view, next = Math.max(0.28, Math.min(2.2, v.scale * by)), k = next / v.scale;
    const cx = wrap.clientWidth / 2, cy = wrap.clientHeight / 2;
    state.view = { scale: next, tx: cx - (cx - v.tx) * k, ty: cy - (cy - v.ty) * k };
    applyTransform();
  }

  /** Bring a node into view when the keyboard reaches it. */
  function reveal(id) {
    const p = state.pos.get(id), { scale, tx, ty } = state.view;
    if (!p) return;
    const x = p.x * scale + tx, y = p.y * scale + ty, w = 196 * scale, h = 46 * scale, m = 12;
    const dx = x < m ? m - x : x + w > wrap.clientWidth - m ? wrap.clientWidth - m - x - w : 0;
    const dy = y < m ? m - y : y + h > wrap.clientHeight - m ? wrap.clientHeight - m - y - h : 0;
    if (dx || dy) pan(dx, dy);
  }

  function showPath(pkgId) {
    const pkg = (report.packages || []).find(p => p.id === pkgId);
    if (!pkg || !pathToast) return;
    const p0 = (pkg.paths && pkg.paths[0]) || [pkg.name];
    pathToast.innerHTML = `
      <span class="muted">Pulled in by</span>
      <span class="mono">${p0.map(h => esc(h.replace(/^(npm:|pypi:)/, ""))).join(" &rarr; ")}</span>
      <button type="button" class="btn btn-s" id="dep-clear-path">Clear</button>
    `;
    pathToast.hidden = false;
    const cb = pathToast.querySelector("#dep-clear-path");
    if (cb) cb.addEventListener("click", () => {
      state.highlightedId = null;
      pathToast.hidden = true;
      render();
    });
  }

  function render() {
    const packages = report.packages || [];
    if (!packages.length) {
      svg.innerHTML = `<text x="50%" y="50%" text-anchor="middle" font-size="14">This lockfile has no packages.</text>`;
      return;
    }

    const rootId = report.scan.project_name;
    const pkgMap = new Map(packages.map(p => [p.id, p]));
    const allEdges = report.edges || [];
    const hasUnknown = allEdges.some(e => e.from === "unknown");

    let visible = new Set([rootId]);
    if (hasUnknown) visible.add("unknown");
    packages.forEach(p => visible.add(p.id));

    if (state.mode === "direct") {
      visible = new Set([rootId]);
      packages.filter(p => p.direct).forEach(p => visible.add(p.id));
    } else if (state.mode === "flagged") {
      visible = new Set([rootId]);
      const rev = new Map();
      allEdges.forEach(e => {
        if (e.cycle) return;
        if (!rev.has(e.to)) rev.set(e.to, []);
        rev.get(e.to).push(e.from);
      });
      packages
        .filter(p => p.score > 0 || p.allowlisted || p.analysis_status === "incomplete")
        .forEach(fp => {
          const stack = [fp.id];
          while (stack.length) {
            const cur = stack.pop();
            if (visible.has(cur)) continue;
            visible.add(cur);
            (rev.get(cur) || []).forEach(par => stack.push(par));
          }
        });
    }

    // Clear highlight cleanly if filtered out so graph doesn't dim all visible nodes
    if (state.highlightedId && !visible.has(state.highlightedId)) {
      state.highlightedId = null;
      if (pathToast) pathToast.hidden = true;
    }

    const edges = allEdges.filter(e => visible.has(e.from) && visible.has(e.to));
    const depth = new Map([[rootId, 0]]);
    const q = [rootId];
    if (visible.has("unknown")) {
      depth.set("unknown", 1);
      q.push("unknown");
    }
    while (q.length) {
      const cur = q.shift();
      const d = depth.get(cur);
      edges.forEach(e => {
        if (e.cycle || e.from !== cur) return;
        if (!depth.has(e.to)) {
          depth.set(e.to, d + 1);
          q.push(e.to);
        }
      });
    }
    visible.forEach(id => { if (!depth.has(id)) depth.set(id, 2); });

    const layers = new Map();
    visible.forEach(id => {
      const d = depth.get(id);
      if (!layers.has(d)) layers.set(d, []);
      layers.get(d).push(id);
    });
    layers.forEach(arr => {
      arr.sort((a, b) => {
        const pa = pkgMap.get(a), pb = pkgMap.get(b);
        const sa = pa ? (Number(pa.score) || 0) + (pa.analysis_status === "incomplete" ? 15 : 0) : -1;
        const sb = pb ? (Number(pb.score) || 0) + (pb.analysis_status === "incomplete" ? 15 : 0) : -1;
        return sb - sa || a.localeCompare(b);
      });
    });

    const rowGap = 64, nodeW = 196, nodeH = 46, padX = 24, padY = 24;
    const sortedDepths = Array.from(layers.keys()).sort((a, b) => a - b);
    const room = ((wrap.clientWidth || 900) - padX * 2 - nodeW) / Math.max(1, sortedDepths.length - 1);
    const colGap = Math.max(248, Math.min(400, room));
    const maxRows = Math.max(1, ...Array.from(layers.values()).map(a => a.length));
    const totalW = (sortedDepths.length - 1) * colGap + nodeW + padX * 2;
    const totalH = maxRows * rowGap + padY * 2 + (edges.some(e => e.cycle) ? 20 : 0);
    state.bounds = { w: totalW, h: totalH };

    const pos = state.pos = new Map();
    sortedDepths.forEach((d, ci) => {
      const arr = layers.get(d);
      const startY = (totalH - arr.length * rowGap) / 2 + (rowGap - nodeH) / 2;
      arr.forEach((id, ri) => pos.set(id, { x: padX + ci * colGap, y: startY + ri * rowGap }));
    });

    const hasActiveHighlight = Boolean(state.highlightedId && visible.has(state.highlightedId));
    const hiNodes = new Set();
    const hiEdges = new Set();
    if (hasActiveHighlight) {
      const rev = new Map();
      edges.forEach(e => {
        if (e.cycle) return;
        if (!rev.has(e.to)) rev.set(e.to, []);
        rev.get(e.to).push(e.from);
      });
      const st = [state.highlightedId];
      while (st.length) {
        const cur = st.pop();
        if (hiNodes.has(cur)) continue;
        hiNodes.add(cur);
        (rev.get(cur) || []).forEach(par => {
          hiEdges.add(JSON.stringify([par, cur]));
          st.push(par);
        });
      }
    }

    const edgeSvg = edges.map(e => {
      const a = pos.get(e.from), b = pos.get(e.to);
      if (!a || !b) return "";
      const isHi = hiEdges.has(JSON.stringify([e.from, e.to]));
      const dim = hasActiveHighlight && !isHi;
      if (e.cycle && e.from === e.to) {
        const sx = a.x + nodeW, sy = a.y + 12;
        return `<path d="M ${sx} ${sy} C ${sx + 38} ${sy - 22}, ${sx + 38} ${sy + 42}, ${sx} ${sy + 22}" fill="none" stroke="var(--m-medium)" stroke-width="1.8" stroke-dasharray="5 4" opacity="${dim ? 0.25 : 0.92}" marker-end="url(#dg-cycle)"/>
          <text x="${sx + 34}" y="${sy + 14}" fill="var(--ink)" font-size="12">Cycle</text>`;
      }
      if (e.cycle) {
        const sx = a.x + nodeW / 2, sy = a.y + nodeH, tx = b.x + nodeW / 2, ty = b.y + nodeH;
        const my = Math.max(sy, ty) + 28;
        return `<path d="M ${sx} ${sy} Q ${(sx + tx) / 2} ${my} ${tx} ${ty}" fill="none" stroke="var(--m-medium)" stroke-width="1.8" stroke-dasharray="5 4" opacity="${dim ? 0.25 : 0.92}" marker-end="url(#dg-cycle)"/>
          <text x="${(sx + tx) / 2}" y="${my - 3}" text-anchor="middle" fill="var(--ink)" font-size="12" opacity="${dim ? 0.4 : 1}">Cycle</text>`;
      }
      const x1 = a.x + nodeW, y1 = a.y + nodeH / 2, x2 = b.x, y2 = b.y + nodeH / 2, cx = (x1 + x2) / 2;
      const stroke = isHi ? "var(--ink)" : (e.unknown_parent ? "var(--gap-edge)" : "var(--edge)");
      return `<path d="M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="${isHi ? 2.6 : 1.5}" ${e.unknown_parent ? 'stroke-dasharray="4 3"' : ""} opacity="${dim ? 0.2 : 0.92}" marker-end="url(#${isHi ? "dg-hi" : "dg-arr"})"/>`;
    }).join("");

    const nodeSvg = Array.from(visible).map(id => {
      const p = pos.get(id);
      const pkg = pkgMap.get(id);
      const isRoot = id === rootId;
      const isUnk = id === "unknown";
      const isHi = hiNodes.has(id);
      const dim = hasActiveHighlight && !isHi;
      let fill = "var(--sheet)", stroke = "var(--edge)", dash = "", kind = "", sub = "var(--ink-2)", text = "var(--ink)", l1 = id, l2 = report.scan.lockfile_format;
      if (isRoot) {
        fill = "var(--ink)"; stroke = "var(--ink)"; text = "var(--board)"; sub = "var(--board)";
        l1 = id.length > 20 ? `${id.slice(0, 19)}…` : id;
      } else if (isUnk) {
        kind = "incomplete"; l1 = "Unknown parent"; l2 = "Not in the lockfile";
      } else if (pkg) {
        l1 = pkg.name.length > 18 ? `${pkg.name.slice(0, 17)}…` : pkg.name;
        l2 = `Score ${clampScore(pkg.score)}${pkg.analysis_status === "incomplete" ? " so far" : ""}`;
        kind = pkg.analysis_status === "incomplete" ? "incomplete" : pkg.allowlisted ? "allow" : safeSev(pkg.severity);
        if (["critical", "high"].includes(kind)) stroke = `var(--m-${kind})`;
      }
      if (kind === "incomplete") { fill = "var(--gap)"; stroke = "var(--gap-edge)"; text = sub = "var(--on-gap)"; dash = 'stroke-dasharray="5 4"'; }
      const interactive = pkg ? `tabindex="0" role="button" data-node-id="${esc(pkg.id)}" aria-label="${esc(`${pkg.name} ${pkg.version}, score ${pkg.score}, ${pkg.analysis_status === "incomplete" ? "incomplete" : pkg.severity}`)}"` : "";
      return `
        <g class="graph-node" transform="translate(${p.x},${p.y})" opacity="${dim ? 0.35 : 1}" ${interactive}>
          <rect class="g-box" width="${nodeW}" height="${nodeH}" rx="4" fill="${fill}" stroke="${isHi ? "var(--ink)" : stroke}" stroke-width="${isHi ? 3 : 1.5}" ${dash}/>
          ${kind ? markSvg(kind).replace("<svg ", '<svg x="12" y="15" ') : ""}
          <text x="${kind ? 36 : 14}" y="20" style="fill:${text}" font-size="13" font-weight="600">${esc(l1)}</text>
          <text x="${kind ? 36 : 14}" y="36" style="fill:${sub}" font-size="12">${esc(l2)}</text>
        </g>
      `;
    }).join("");

    svg.innerHTML = `
      <defs>
        <marker id="dg-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 1L10 5L0 9z" fill="var(--edge)"/></marker>
        <marker id="dg-hi" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 1L10 5L0 9z" fill="var(--ink)"/></marker>
        <marker id="dg-cycle" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 1L10 5L0 9z" fill="var(--ink)"/></marker>
      </defs>
      <g id="dep-graph-vp" transform="translate(${state.view.tx},${state.view.ty}) scale(${state.view.scale})">
        ${edgeSvg}
        ${nodeSvg}
      </g>
    `;

    svg.querySelectorAll("[data-node-id]").forEach(node => {
      const id = node.getAttribute("data-node-id");
      const select = () => {
        state.highlightedId = id;
        render();
        showPath(id);
        // Re-query the newly rendered node so drawer focus return never targets a detached node
        const freshNode = Array.from(svg.querySelectorAll("[data-node-id]")).find(el => el.getAttribute("data-node-id") === id);
        onSelectPkg(id, freshNode || wrap);
      };
      node.addEventListener("focus", () => reveal(id));
      node.addEventListener("click", e => { e.stopPropagation(); select(); });
      node.addEventListener("keydown", e => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(); }
      });
    });
  }

  containerEl.querySelectorAll("[data-gmode]").forEach(btn => {
    btn.addEventListener("click", () => {
      state.mode = btn.getAttribute("data-gmode");
      containerEl.querySelectorAll("[data-gmode]").forEach(b => {
        const active = b === btn;
        b.setAttribute("aria-pressed", String(active));
      });
      render();
      home();
    });
  });

  const zin = containerEl.querySelector("#dg-zoom-in");
  const zout = containerEl.querySelector("#dg-zoom-out");
  const zfit = containerEl.querySelector("#dg-fit");
  if (zin) zin.addEventListener("click", () => zoom(1.18));
  if (zout) zout.addEventListener("click", () => zoom(1 / 1.18));
  if (zfit) zfit.addEventListener("click", fit);
  containerEl.querySelectorAll("[data-pan]").forEach(b => b.addEventListener("click", () => { const [x, y] = b.dataset.pan.split(",").map(Number); pan(x * 120, y * 90); }));

  let drag = null;
  wrap.addEventListener("pointerdown", e => {
    if (e.target.closest("[data-node-id]") || e.target.closest("#dep-path-toast")) return;
    drag = { x: e.clientX, y: e.clientY, tx: state.view.tx, ty: state.view.ty };
    wrap.classList.add("dragging");
    wrap.setPointerCapture(e.pointerId);
  });
  wrap.addEventListener("pointermove", e => {
    if (!drag) return;
    state.view.tx = drag.tx + (e.clientX - drag.x);
    state.view.ty = drag.ty + (e.clientY - drag.y);
    applyTransform();
  });
  const end = () => { drag = null; wrap.classList.remove("dragging"); };
  wrap.addEventListener("pointerup", end);
  wrap.addEventListener("pointercancel", end);

  render();
  home();
  if (state.highlightedId) showPath(state.highlightedId);
  return {
    fit,
    highlight: id => {
      if (state.mode !== "all") {
        state.mode = "all";
        containerEl.querySelectorAll("[data-gmode]").forEach(b => {
          const active = b.getAttribute("data-gmode") === "all";
            b.setAttribute("aria-pressed", String(active));
        });
      }
      state.highlightedId = id;
      render();
      home();
      reveal(id);
      showPath(id);
    },
  };
}
