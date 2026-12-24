/* Apply saved theme before first paint (CSP-safe external script, no inline JS). */
(function () {
  try {
    if (window.localStorage && localStorage.getItem("ogk_theme") === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    }
  } catch (_) {
    /* ignore storage errors */
  }
})();
