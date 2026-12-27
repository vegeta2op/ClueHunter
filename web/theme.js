/* Runs before the page paints, so a visitor who chose dark never sees a light flash. Light is the default.
 * "ch_theme" is not read: older versions saved "dark" there without the visitor choosing it. */
(() => {
  try {
    if (localStorage.getItem("ch_theme_choice") === "dark") document.documentElement.setAttribute("data-theme", "dark");
  } catch (_) {}
})();
