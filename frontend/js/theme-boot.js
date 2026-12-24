// Loaded before the stylesheets so the saved theme applies to the first paint.
(function () {
  try {
    var t = localStorage.getItem("pkgcage_theme");
    if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  } catch (e) { /* storage blocked: follow the system */ }
})();
