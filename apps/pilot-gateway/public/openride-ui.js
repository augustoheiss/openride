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

  window.openrideEscapeHtml = function (value) {
    return String(value ?? "").replace(/[&<>"']/g, (ch) => {
      switch (ch) {
        case "&":
          return "&amp;";
        case "<":
          return "&lt;";
        case ">":
          return "&gt;";
        case '"':
          return "&quot;";
        case "'":
          return "&#39;";
        default:
          return ch;
      }
    });
  };

  window.openrideCopyText = async function (text, successMsg) {
    const val = String(text || "");
    if (!val) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(val);
      } else {
        const container = document.querySelector("dialog[open]") || document.body;
        const tmp = document.createElement("textarea");
        tmp.value = val;
        tmp.setAttribute("readonly", "readonly");
        tmp.style.position = "fixed";
        tmp.style.opacity = "0";
        container.appendChild(tmp);
        tmp.select();
        const copied = document.execCommand("copy");
        container.removeChild(tmp);
        if (!copied) {
          throw new Error("execCommand copy returned false");
        }
      }
      if (successMsg) window.openrideToast(successMsg, "success");
      return true;
    } catch {
      window.openrideToast("Não foi possível copiar automaticamente.", "error");
      return false;
    }
  };

  window.openrideGetPublicConfig = function () {
    if (!window.__openridePublicConfigPromise) {
      window.__openridePublicConfigPromise = fetch("/api/public/config")
        .then((r) => {
          if (!r.ok) {
            window.__openridePublicConfigPromise = null;
            return {};
          }
          return r.json();
        })
        .catch(() => {
          window.__openridePublicConfigPromise = null;
          return {};
        });
    }
    return window.__openridePublicConfigPromise;
  };

  /**
   * 2-step accessible confirmation modal so drivers & passengers never cancel a ride by accident.
   */
  window.openrideConfirmModal = function (opts) {
    const title = String(opts?.title || "Confirmar ação");
    const message = String(opts?.message || "Tem certeza que deseja continuar?");
    const confirmLabel = String(opts?.confirmLabel || "Confirmar");
    const cancelLabel = String(opts?.cancelLabel || "Voltar");
    const danger = opts?.danger !== false;

    return new Promise((resolve) => {
      let dialog = document.getElementById("orConfirmDialog");
      if (!dialog) {
        dialog = document.createElement("dialog");
        dialog.id = "orConfirmDialog";
        dialog.className = "or-dialog";
        dialog.setAttribute("aria-modal", "true");
        dialog.innerHTML = `
          <div class="or-dialog-head">
            <h2 id="orConfirmTitle" style="margin:0;font-size:1.05rem;"></h2>
            <button type="button" class="secondary small" id="orConfirmCloseX" aria-label="Fechar">✕</button>
          </div>
          <p id="orConfirmMessage" class="muted" style="margin:12px 0 18px;line-height:1.5;"></p>
          <div class="or-confirm-actions">
            <button type="button" class="secondary" id="orConfirmCancelBtn"></button>
            <button type="button" id="orConfirmOkBtn"></button>
          </div>
        `;
        document.body.appendChild(dialog);
      }

      const titleEl = dialog.querySelector("#orConfirmTitle");
      const msgEl = dialog.querySelector("#orConfirmMessage");
      const cancelBtn = dialog.querySelector("#orConfirmCancelBtn");
      const okBtn = dialog.querySelector("#orConfirmOkBtn");
      const closeX = dialog.querySelector("#orConfirmCloseX");

      titleEl.textContent = title;
      msgEl.textContent = message;
      cancelBtn.textContent = cancelLabel;
      okBtn.textContent = confirmLabel;
      okBtn.className = danger ? "danger" : "green";

      let settled = false;
      const finish = (val) => {
        if (settled) return;
        settled = true;
        cancelBtn.removeEventListener("click", onCancel);
        closeX.removeEventListener("click", onCancel);
        okBtn.removeEventListener("click", onOk);
        dialog.removeEventListener("cancel", onDialogCancel);
        dialog.removeEventListener("click", onBackdrop);
        if (dialog.open) dialog.close();
        resolve(val);
      };

      const onCancel = () => finish(false);
      const onOk = () => finish(true);
      const onDialogCancel = (ev) => {
        ev.preventDefault();
        finish(false);
      };
      const onBackdrop = (ev) => {
        if (ev.target === dialog) finish(false);
      };

      cancelBtn.addEventListener("click", onCancel);
      closeX.addEventListener("click", onCancel);
      okBtn.addEventListener("click", onOk);
      dialog.addEventListener("cancel", onDialogCancel);
      dialog.addEventListener("click", onBackdrop);

      if (typeof dialog.showModal === "function") {
        if (dialog.open) {
          finish(false);
          return;
        }
        dialog.showModal();
        cancelBtn.focus();
      } else {
        finish(window.confirm(`${title}\n\n${message}`));
      }
    });
  };

  /**
   * Accessible modal with text/password input (replaces native window.prompt(),
   * which breaks on iOS PWA and Instagram/WhatsApp/X in-app WebViews and converts Cancel to null).
   * Resolves to the entered string on Confirm, or null strictly on Cancel/Esc/backdrop.
   */
  window.openridePromptModal = function (opts) {
    const title = String(opts?.title || "Confirmar");
    const message = String(opts?.message || "");
    const inputLabel = String(opts?.inputLabel || "Informe o valor");
    const inputType = String(opts?.inputType || "text");
    const placeholder = String(opts?.placeholder || "");
    const defaultValue = String(opts?.defaultValue || "");
    const confirmLabel = String(opts?.confirmLabel || "Confirmar");
    const cancelLabel = String(opts?.cancelLabel || "Cancelar");
    const danger = opts?.danger === true;
    const minLength = Number(opts?.minLength || 0);

    return new Promise((resolve) => {
      let dialog = document.getElementById("orPromptDialog");
      if (!dialog) {
        dialog = document.createElement("dialog");
        dialog.id = "orPromptDialog";
        dialog.className = "or-dialog";
        dialog.setAttribute("aria-modal", "true");
        dialog.innerHTML = `
          <div class="or-dialog-head">
            <h2 id="orPromptTitle" style="margin:0;font-size:1.05rem;"></h2>
            <button type="button" class="secondary small" id="orPromptCloseX" aria-label="Fechar">✕</button>
          </div>
          <p id="orPromptMessage" class="muted" style="margin:10px 0 12px;line-height:1.5;"></p>
          <label for="orPromptInput" id="orPromptLabel" style="margin-top:4px;"></label>
          <input id="orPromptInput" autocomplete="off" />
          <p id="orPromptError" class="err hidden" style="font-size:0.82rem;margin:6px 0 0;"></p>
          <div class="or-confirm-actions" style="margin-top:16px;">
            <button type="button" class="secondary" id="orPromptCancelBtn"></button>
            <button type="button" id="orPromptOkBtn"></button>
          </div>
        `;
        document.body.appendChild(dialog);
      }

      const titleEl = dialog.querySelector("#orPromptTitle");
      const msgEl = dialog.querySelector("#orPromptMessage");
      const labelEl = dialog.querySelector("#orPromptLabel");
      const inputEl = dialog.querySelector("#orPromptInput");
      const errEl = dialog.querySelector("#orPromptError");
      const cancelBtn = dialog.querySelector("#orPromptCancelBtn");
      const okBtn = dialog.querySelector("#orPromptOkBtn");
      const closeX = dialog.querySelector("#orPromptCloseX");

      titleEl.textContent = title;
      msgEl.textContent = message;
      msgEl.classList.toggle("hidden", !message);
      labelEl.textContent = inputLabel;
      inputEl.type = inputType;
      inputEl.placeholder = placeholder;
      inputEl.value = defaultValue;
      errEl.textContent = "";
      errEl.classList.add("hidden");
      cancelBtn.textContent = cancelLabel;
      okBtn.textContent = confirmLabel;
      okBtn.className = danger ? "danger" : "green";

      let settled = false;
      const finish = (val) => {
        if (settled) return;
        settled = true;
        cancelBtn.removeEventListener("click", onCancel);
        closeX.removeEventListener("click", onCancel);
        okBtn.removeEventListener("click", onOk);
        inputEl.removeEventListener("keydown", onKeyDown);
        dialog.removeEventListener("cancel", onDialogCancel);
        dialog.removeEventListener("click", onBackdrop);
        if (dialog.open) dialog.close();
        resolve(val);
      };

      const onCancel = () => finish(null);
      const onOk = () => {
        const val = inputEl.value;
        if (minLength > 0 && val.trim().length < minLength) {
          errEl.textContent = `Informe pelo menos ${minLength} caracteres para continuar.`;
          errEl.classList.remove("hidden");
          inputEl.focus();
          return;
        }
        finish(val);
      };
      const onKeyDown = (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          onOk();
        }
      };
      const onDialogCancel = (ev) => {
        ev.preventDefault();
        finish(null);
      };
      const onBackdrop = (ev) => {
        if (ev.target === dialog) finish(null);
      };

      cancelBtn.addEventListener("click", onCancel);
      closeX.addEventListener("click", onCancel);
      okBtn.addEventListener("click", onOk);
      inputEl.addEventListener("keydown", onKeyDown);
      dialog.addEventListener("cancel", onDialogCancel);
      dialog.addEventListener("click", onBackdrop);

      if (typeof dialog.showModal === "function") {
        if (dialog.open) {
          finish(null);
          return;
        }
        dialog.showModal();
        setTimeout(() => inputEl.focus(), 20);
      } else {
        const res = window.prompt(`${title}\n\n${message}`, defaultValue);
        finish(res === null ? null : res);
      }
    });
  };

  /**
   * Detects Instagram, Facebook, X/Twitter, LinkedIn, TikTok and WhatsApp in-app WebViews
   * where Google OAuth is blocked by Google's disallowed_useragent policy.
   */
  window.openrideIsInAppWebView = function () {
    const ua = navigator.userAgent || "";
    return /Instagram|FBAN|FBAV|FB_IAB|Twitter|LinkedInApp|TikTok|BytedanceWebview|Line\/|Snapchat|WhatsApp|; wv\)/i.test(
      ua,
    );
  };

  function maybeMountWebViewBanner() {
    if (!window.openrideIsInAppWebView()) return;
    if (document.getElementById("orWebViewBanner")) return;
    const banner = document.createElement("div");
    banner.id = "orWebViewBanner";
    banner.className = "or-webview-banner";
    banner.setAttribute("role", "status");
    banner.innerHTML = `
      <div class="or-webview-banner-inner">
        <span>📱 <strong>Você abriu pelo navegador interno de um app.</strong> Para usar login com Google, GPS ao vivo e notificações sem bloqueios, toque nos <strong>3 pontinhos (⋮)</strong> e escolha <strong>"Abrir no Chrome / Safari"</strong>.</span>
        <div style="display:flex;gap:6px;align-items:center;">
          <button type="button" class="secondary small" id="orWebViewCopyUrlBtn">Copiar link</button>
          <button type="button" class="secondary small" id="orWebViewDismissBtn" aria-label="Fechar aviso">✕</button>
        </div>
      </div>
    `;
    document.body.insertBefore(banner, document.body.firstChild);
    const copyBtn = banner.querySelector("#orWebViewCopyUrlBtn");
    const dismissBtn = banner.querySelector("#orWebViewDismissBtn");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        window.openrideCopyText(window.location.href, "Link copiado! Cole no Chrome ou Safari.");
      });
    }
    if (dismissBtn) {
      dismissBtn.addEventListener("click", () => banner.remove());
    }
  }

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
    maybeMountWebViewBanner();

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
      window.openrideGetPublicConfig().then((cfg) => {
        if (cfg && cfg.supportPixEnabled) {
          supportNav.classList.remove("hidden");
        }
      });
    }

    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
  });
})();
