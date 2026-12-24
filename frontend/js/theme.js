/** Theme choice: auto (follow the system), light or dark. Saved on this device. */

const KEY = "pkgcage_theme";
const OPTIONS = [["auto", "Auto"], ["light", "Light"], ["dark", "Dark"]];

export function getTheme() {
  const t = document.documentElement.dataset.theme;
  return t === "light" || t === "dark" ? t : "auto";
}

export function setTheme(t) {
  if (t === "auto") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = t;
  try { t === "auto" ? localStorage.removeItem(KEY) : localStorage.setItem(KEY, t); } catch { /* storage blocked */ }
  document.querySelectorAll("[data-theme-opt]").forEach(i => { i.checked = i.value === t; });
}

let uid = 0;
export function themeSwitchHtml() {
  const name = `theme-${++uid}`, cur = getTheme();
  return `<fieldset class="theme-switch"><legend class="sr-only">Color theme</legend>${OPTIONS.map(([v, l]) =>
    `<label><input type="radio" name="${name}" value="${v}" data-theme-opt ${v === cur ? "checked" : ""}><span>${l}</span></label>`).join("")}</fieldset>`;
}

document.addEventListener("change", e => {
  if (e.target.matches?.("[data-theme-opt]")) setTheme(e.target.value);
});
