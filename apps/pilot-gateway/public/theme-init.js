(function () {
  try {
    var root = document.documentElement;
    var t = localStorage.getItem("openride_theme") || "dark";
    var r =
      t === "system"
        ? window.matchMedia("(prefers-color-scheme: light)").matches
          ? "light"
          : "dark"
        : t;
    root.setAttribute("data-theme", t);
    root.setAttribute("data-resolved-theme", r);
    var d = localStorage.getItem("openride_density") || "comfortable";
    if (d === "compact" || d === "comfortable") {
      root.setAttribute("data-density", d);
    }
    var m = localStorage.getItem("openride_motion") || "auto";
    if (m === "reduced" || m === "auto") {
      root.setAttribute("data-motion", m);
    }
  } catch (e) {}
})();
