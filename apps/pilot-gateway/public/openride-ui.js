(function () {
  const THEME_STORAGE_KEY = "openride_theme";
  const DARK_META = "#070b14";
  const LIGHT_META = "#f8fafc";

  function getStoredTheme() {
    try {
      const v = localStorage.getItem(THEME_STORAGE_KEY);
      return v === "light" || v === "dark" || v === "system" ? v : "dark";
    } catch {
      return "dark";
    }
  }

  function resolveTheme(mode) {
    if (mode === "light" || mode === "dark") return mode;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
      ? "light"
      : "dark";
  }

  function updateThemeColorMeta(resolved) {
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) {
      meta.setAttribute("content", resolved === "light" ? LIGHT_META : DARK_META);
    }
  }

  function updateToggleUI(mode) {
    document.querySelectorAll(".theme-toggle-option[data-theme]").forEach((btn) => {
      const active = btn.getAttribute("data-theme") === mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-checked", active ? "true" : "false");
    });
  }

  function applyTheme(mode) {
    const normalized = mode === "light" || mode === "dark" || mode === "system" ? mode : "dark";
    const resolved = resolveTheme(normalized);
    document.documentElement.setAttribute("data-theme", normalized);
    document.documentElement.setAttribute("data-resolved-theme", resolved);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, normalized);
    } catch {
      // Ignore storage errors in restricted contexts
    }
    updateThemeColorMeta(resolved);
    updateToggleUI(normalized);
  }

  function ensureToastStack() {
    let stack = document.getElementById("orToastStack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "orToastStack";
      stack.className = "or-toast-stack";
      stack.setAttribute("aria-live", "polite");
      document.body.appendChild(stack);
    }
    return stack;
  }

  window.openrideToast = function (message, variant) {
    if (!message) return;
    const stack = ensureToastStack();
    const el = document.createElement("div");
    el.className = `or-toast${variant ? ` or-toast--${variant}` : ""}`;
    el.textContent = String(message);
    stack.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 3400);
  };

  window.openrideCopyText = async function (text, successMsg) {
    const val = String(text || "");
    if (!val) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(val);
      } else {
        const tmp = document.createElement("textarea");
        tmp.value = val;
        tmp.style.position = "fixed";
        tmp.style.opacity = "0";
        document.body.appendChild(tmp);
        tmp.select();
        document.execCommand("copy");
        document.body.removeChild(tmp);
      }
      if (successMsg) window.openrideToast(successMsg, "success");
      return true;
    } catch {
      window.openrideToast("Não foi possível copiar automaticamente.", "error");
      return false;
    }
  };

  // Apply immediately
  applyTheme(getStoredTheme());

  if (window.matchMedia) {
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => {
      if (getStoredTheme() === "system") applyTheme("system");
    };
    if (mq.addEventListener) mq.addEventListener("change", onChange);
  }

  document.addEventListener("DOMContentLoaded", () => {
    updateToggleUI(getStoredTheme());

    document.addEventListener("click", (e) => {
      const target = e.target instanceof Element ? e.target : null;
      if (!target) return;

      const themeBtn = target.closest(".theme-toggle-option[data-theme]");
      if (themeBtn) {
        applyTheme(themeBtn.getAttribute("data-theme"));
        return;
      }

      const menuBtn = target.closest(".or-menu-btn");
      if (menuBtn) {
        const nav = document.getElementById("orMainNav");
        if (nav) {
          const open = nav.classList.toggle("or-nav--open");
          menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
        }
        return;
      }

      const nav = document.getElementById("orMainNav");
      if (nav && nav.classList.contains("or-nav--open") && !target.closest(".or-header")) {
        nav.classList.remove("or-nav--open");
        const btn = document.querySelector(".or-menu-btn");
        if (btn) btn.setAttribute("aria-expanded", "false");
      }
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        const nav = document.getElementById("orMainNav");
        if (nav && nav.classList.contains("or-nav--open")) {
          nav.classList.remove("or-nav--open");
          const btn = document.querySelector(".or-menu-btn");
          if (btn) btn.setAttribute("aria-expanded", "false");
        }
      }
    });

    const supportNav = document.getElementById("navSupportLink");
    if (supportNav && supportNav.classList.contains("hidden")) {
      fetch("/api/public/config")
        .then((r) => r.json())
        .then((cfg) => {
          if (cfg && cfg.supportPixEnabled) {
            supportNav.classList.remove("hidden");
          }
        })
        .catch(() => {});
    }
  });
})();
