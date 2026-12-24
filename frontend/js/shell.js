/** Header, footer and mobile menu for the public pages. */

import { themeSwitchHtml } from "./theme.js";

export const BRAND = `<svg viewBox="0 0 28 28" aria-hidden="true"><path d="M1.5 9V1.5H9M19 1.5h7.5V9M26.5 19v7.5H19M9 26.5H1.5V19" fill="none" stroke="currentColor" stroke-width="3"/><path d="M9 9h10v10H9z" fill="var(--red)"/></svg><span>PkgCage</span>`;
export const ARROW = `<svg viewBox="0 0 22 18" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M0 9h20M12.5 1.5 20 9l-7.5 7.5"/></svg>`;

const LINKS = [["home", "Overview"], ["benchmarks", "Benchmark"], ["security", "Security"], ["docs", "Docs"]];

export function publicNavbar(active, user) {
  const links = LINKS.map(([r, l]) => `<a href="#${r}" data-in="nav" ${r === active ? 'aria-current="page"' : ""}>${l}</a>`).join("");
  const account = user ? `<a href="#overview">Workspace</a>` : `<a href="#login" ${active === "login" ? 'aria-current="page"' : ""}>Sign in</a>`;
  return `
    <header class="pub-nav">
      <a href="#home" class="brand" data-in="logo">${BRAND}</a>
      <nav class="pub-links" aria-label="Main">${links}</nav>
      <div class="pub-side"><span data-in="nav">${themeSwitchHtml()}</span><span class="pub-account" data-in="nav">${account}</span></div>
      <button type="button" class="burger" data-menu-open aria-haspopup="dialog"><i></i><i></i><i></i><span class="sr-only">Open menu</span></button>
      <dialog class="pub-menu" aria-label="Menu" data-lenis-prevent>
        <div class="pub-menu-top"><span class="brand">${BRAND}</span><button type="button" class="btn" data-menu-close>Close</button></div>
        <nav aria-label="Main, mobile">${links.replaceAll(' data-in="nav"', "")}${account}</nav>
        <div class="stack-s">${themeSwitchHtml()}<a href="#scanner" class="cta">Scan a lockfile ${ARROW}</a></div>
      </dialog>
    </header>`;
}

export function bindNav(root) {
  const menu = root.querySelector(".pub-menu");
  if (!menu) return;
  root.querySelector("[data-menu-open]").addEventListener("click", () => menu.showModal());
  root.querySelector("[data-menu-close]").addEventListener("click", () => menu.close());
  menu.querySelectorAll("a").forEach(a => a.addEventListener("click", () => menu.close()));
}

export function publicFooter() {
  return `
    <footer class="pub-footer"><div class="wrap">
      <div><span class="brand">${BRAND}</span><p class="small muted">Checks lockfiles before you install them. Runs on your own machine.</p></div>
      <nav aria-label="Footer"><a href="#benchmarks">Benchmark</a><a href="#security">Security</a><a href="#docs">Docs</a><a href="https://github.com/SuryaSashank09/PkgCage" rel="noreferrer">Source on GitHub</a><a href="#login">Sign in</a></nav>
    </div></footer>`;
}
