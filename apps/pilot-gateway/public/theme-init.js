(function () {
  try {
    var t = localStorage.getItem("openride_theme") || "dark";
    var r =
      t === "system"
        ? window.matchMedia("(prefers-color-scheme: light)").matches
          ? "light"
          : "dark"
        : t;
    document.documentElement.setAttribute("data-theme", t);
    document.documentElement.setAttribute("data-resolved-theme", r);
  } catch (e) {}
})();
