(function () {
  const THEME_STORAGE_KEY = "openride_theme";
  const DENSITY_STORAGE_KEY = "openride_density";
  const MOTION_STORAGE_KEY = "openride_motion";
  const DARK_META = "#05080f";
  const LIGHT_META = "#f5f6f3";

  function getStoredTheme() {
    try {
      const v = localStorage.getItem(THEME_STORAGE_KEY);
      return v === "light" || v === "dark" || v === "system" ? v : "dark";
    } catch {
      return "dark";
    }
  }

  function getStoredDensity() {
    try {
      const v = localStorage.getItem(DENSITY_STORAGE_KEY);
      return v === "compact" || v === "comfortable" ? v : "comfortable";
    } catch {
      return "comfortable";
    }
  }

  function getStoredMotion() {
    try {
      const v = localStorage.getItem(MOTION_STORAGE_KEY);
      return v === "reduced" || v === "auto" ? v : "auto";
    } catch {
      return "auto";
    }
  }

  function isMotionReduced() {
    if (getStoredMotion() === "reduced") return true;
    return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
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
    document.querySelectorAll(".theme-toggle-option[data-theme], [data-pref-theme]").forEach((btn) => {
      const val = btn.getAttribute("data-theme") || btn.getAttribute("data-pref-theme");
      const active = val === mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-checked", active ? "true" : "false");
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function updatePrefUI() {
    const density = getStoredDensity();
    const motion = getStoredMotion();
    document.querySelectorAll("[data-pref-density]").forEach((btn) => {
      const active = btn.getAttribute("data-pref-density") === density;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
    document.querySelectorAll("[data-pref-motion]").forEach((btn) => {
      const active = btn.getAttribute("data-pref-motion") === motion;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function emitPrefsChanged() {
    try {
      window.dispatchEvent(
        new CustomEvent("openride:prefs", {
          detail: {
            theme: getStoredTheme(),
            resolvedTheme: resolveTheme(getStoredTheme()),
            density: getStoredDensity(),
            motion: getStoredMotion(),
            reducedMotion: isMotionReduced(),
          },
        }),
      );
    } catch {
      // ignore
    }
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
    emitPrefsChanged();
  }

  function applyDensity(density) {
    const normalized = density === "compact" ? "compact" : "comfortable";
    document.documentElement.setAttribute("data-density", normalized);
    try {
      localStorage.setItem(DENSITY_STORAGE_KEY, normalized);
    } catch {
      // Ignore storage errors
    }
    updatePrefUI();
    emitPrefsChanged();
  }

  function applyMotion(motion) {
    const normalized = motion === "reduced" ? "reduced" : "auto";
    document.documentElement.setAttribute("data-motion", normalized);
    try {
      localStorage.setItem(MOTION_STORAGE_KEY, normalized);
    } catch {
      // Ignore storage errors
    }
    updatePrefUI();
    emitPrefsChanged();
  }

  window.openridePrefs = {
    getTheme: getStoredTheme,
    setTheme: applyTheme,
    getDensity: getStoredDensity,
    setDensity: applyDensity,
    getMotion: getStoredMotion,
    setMotion: applyMotion,
    isMotionReduced,
  };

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
  applyDensity(getStoredDensity());
  applyMotion(getStoredMotion());

  function buildCommandItems() {
    const curTheme = getStoredTheme();
    const nextTheme = curTheme === "dark" ? "light" : "dark";
    const curDensity = getStoredDensity();
    const nextDensity = curDensity === "compact" ? "comfortable" : "compact";
    const curMotion = getStoredMotion();
    const nextMotion = curMotion === "reduced" ? "auto" : "reduced";

    return [
      { group: "Navegação Rápida", title: "Início & Vitrine em Movimento", hint: "/", keywords: "home vitrine videos filmes carros", action: () => (location.href = "/") },
      { group: "Navegação Rápida", title: "Pedir Corrida Particular (0% Taxa)", hint: "/book", keywords: "corrida carro motorista agendar", action: () => (location.href = "/book?service=mobility.passenger.private") },
      { group: "Navegação Rápida", title: "Acionar Guincho Plataforma 24h", hint: "/book", keywords: "guincho reboque socorro", action: () => (location.href = "/book?service=roadside.tow_truck") },
      { group: "Navegação Rápida", title: "Carona Solidária (Rateio)", hint: "/book", keywords: "carona viagem rateio", action: () => (location.href = "/book?service=mobility.carpool.cost_share") },
      { group: "Navegação Rápida", title: "Entregas Rápidas & Frete", hint: "/book", keywords: "entrega motoboy frete mudanca", action: () => (location.href = "/book?service=logistics.delivery.moto") },
      { group: "Navegação Rápida", title: "Mapa Vivo da Rede", hint: "/map", keywords: "mapa gps regiao motoristas", action: () => (location.href = "/map") },
      { group: "Navegação Rápida", title: "Cadastrar como Prestador (30s)", hint: "/cadastro", keywords: "motorista prestador cadastro gratis", action: () => (location.href = "/cadastro") },
      { group: "Navegação Rápida", title: "Para Devs & Protocolo Aberto", hint: "/protocolo", keywords: "devs protocolo a2a api codigo aberto", action: () => (location.href = "/protocolo") },
      { group: "Painel & Configurações", title: "Operação: GPS & Turno Ao Vivo", hint: "Operação", keywords: "painel cockpit gps turno online mapa", action: () => (location.href = "/meu-painel?tab=operacao&section=gps") },
      { group: "Painel & Configurações", title: "Operação: Mural & Propostas", hint: "Operação", keywords: "mural pedidos propostas abertas", action: () => (location.href = "/meu-painel?tab=operacao&section=mural") },
      { group: "Painel & Configurações", title: "Operação: Agenda & Corridas", hint: "Operação", keywords: "agenda corridas bloqueio horario", action: () => (location.href = "/meu-painel?tab=operacao&section=agenda") },
      { group: "Painel & Configurações", title: "Carteira: Resumo & Lucro Real (R$/h)", hint: "Carteira", keywords: "carteira dinheiro lucro resumo hora", action: () => (location.href = "/meu-painel?tab=carteira&section=resumo") },
      { group: "Painel & Configurações", title: "Carteira: Custo por Km & Metas", hint: "Carteira", keywords: "cpk combustivel ipva seguro metas", action: () => (location.href = "/meu-painel?tab=carteira&section=cpk") },
      { group: "Painel & Configurações", title: "Carteira: Lançar Custo ou Receita", hint: "Carteira", keywords: "lancar despesa combustivel receita turno", action: () => (location.href = "/meu-painel?tab=carteira&section=lancar") },
      { group: "Painel & Configurações", title: "Alertas: E-mail & WhatsApp", hint: "Alertas", keywords: "alertas email whatsapp raio notificacoes", action: () => (location.href = "/meu-painel?tab=rede&section=canais") },
      { group: "Painel & Configurações", title: "Alertas: Parceiros de Confiança", hint: "Alertas", keywords: "parceiros colegas handoff indicacao", action: () => (location.href = "/meu-painel?tab=rede&section=parceiros") },
      { group: "Painel & Configurações", title: "Alertas: Eventos Ao Vivo", hint: "Alertas", keywords: "eventos ao vivo sse push", action: () => (location.href = "/meu-painel?tab=rede&section=eventos") },
      { group: "Painel & Configurações", title: "Configurações: Tarifas & Regras", hint: "Configurações", keywords: "tarifa preco km minimo cancelamento", action: () => (location.href = "/meu-painel?tab=conta&section=tarifas") },
      { group: "Painel & Configurações", title: "Configurações: Pix & Pagamentos", hint: "Configurações", keywords: "pix cartao stripe mercadopago pagamento", action: () => (location.href = "/meu-painel?tab=conta&section=pagamentos") },
      { group: "Painel & Configurações", title: "Configurações: Veículo & Diferenciais", hint: "Configurações", keywords: "veiculo carro placa modelo cor", action: () => (location.href = "/meu-painel?tab=conta&section=veiculo") },
      { group: "Painel & Configurações", title: "Configurações: Segurança, 2FA & Senha", hint: "Configurações", keywords: "seguranca 2fa totp senha google drive", action: () => (location.href = "/meu-painel?tab=conta&section=seguranca") },
      { group: "Painel & Configurações", title: "Configurações: Aparência & Conforto", hint: "Configurações", keywords: "tema escuro claro densidade movimento", action: () => (location.href = "/meu-painel?tab=conta&section=aparencia") },
      { group: "Painel & Configurações", title: "Privacidade, LGPD & Termos", hint: "/termos", keywords: "lgpd privacidade termos dados", action: () => (location.href = "/termos") },
      {
        group: "Preferências do App",
        title: nextTheme === "light" ? "Alternar para Tema Claro" : "Alternar para Tema Escuro",
        hint: curTheme === "dark" ? "Atual: Escuro" : curTheme === "light" ? "Atual: Claro" : "Atual: Auto",
        keywords: "tema dark light claro escuro",
        action: () => {
          applyTheme(nextTheme);
          window.openrideToast(nextTheme === "light" ? "Tema claro ativado." : "Tema escuro ativado.", "success");
        },
      },
      {
        group: "Preferências do App",
        title: nextDensity === "compact" ? "Ativar Modo Compacto (Alta Densidade)" : "Ativar Modo Confortável",
        hint: curDensity === "compact" ? "Atual: Compacto" : "Atual: Confortável",
        keywords: "densidade compacto confortavel espacamento",
        action: () => {
          applyDensity(nextDensity);
          window.openrideToast(nextDensity === "compact" ? "Densidade compacta ativada." : "Densidade confortável ativada.", "success");
        },
      },
      {
        group: "Preferências do App",
        title: nextMotion === "reduced" ? "Reduzir Movimento & Pausar Vídeos" : "Restaurar Movimento Automático",
        hint: curMotion === "reduced" ? "Atual: Reduzido" : "Atual: Automático",
        keywords: "movimento animacao video pausar acessibilidade",
        action: () => {
          applyMotion(nextMotion);
          window.openrideToast(nextMotion === "reduced" ? "Movimento reduzido ativado." : "Movimento automático restaurado.", "success");
        },
      },
    ];
  }

  function openCommandPalette() {
    let dialog = document.getElementById("orCommandDialog");
    if (!dialog) {
      dialog = document.createElement("dialog");
      dialog.id = "orCommandDialog";
      dialog.className = "or-dialog or-cmd-dialog";
      dialog.setAttribute("aria-label", "Navegação rápida OpenRide");
      dialog.innerHTML = `
        <div class="or-cmd-head">
          <svg class="or-cmd-search-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input id="orCmdInput" class="or-cmd-input" type="search" autocomplete="off" placeholder="Ir para serviço, mapa, configurações ou tema..." aria-label="Buscar comando ou tela" />
          <kbd class="or-kbd">ESC</kbd>
        </div>
        <div id="orCmdList" class="or-cmd-list" role="listbox"></div>
        <div class="or-cmd-foot">
          <span><kbd class="or-kbd">↑↓</kbd> navegar</span>
          <span><kbd class="or-kbd">Enter</kbd> abrir</span>
          <span><kbd class="or-kbd">Ctrl K</kbd> atalho global</span>
        </div>
      `;
      document.body.appendChild(dialog);
      dialog.addEventListener("click", (ev) => {
        if (ev.target === dialog && dialog.open) dialog.close();
      });
    }

    const input = dialog.querySelector("#orCmdInput");
    const list = dialog.querySelector("#orCmdList");
    const items = buildCommandItems();
    let filtered = items.slice();
    let activeIdx = 0;

    function renderList() {
      if (filtered.length === 0) {
        list.innerHTML = `<div class="or-cmd-empty">Nenhum comando encontrado para esta busca.</div>`;
        return;
      }
      let lastGroup = "";
      let html = "";
      filtered.forEach((item, idx) => {
        if (item.group !== lastGroup) {
          lastGroup = item.group;
          html += `<div class="or-cmd-group">${window.openrideEscapeHtml(item.group)}</div>`;
        }
        html += `<button type="button" class="or-cmd-item${idx === activeIdx ? " is-active" : ""}" role="option" aria-selected="${idx === activeIdx ? "true" : "false"}" data-cmd-idx="${idx}">
          <span class="or-cmd-item-title">${window.openrideEscapeHtml(item.title)}</span>
          <span class="or-cmd-item-hint">${window.openrideEscapeHtml(item.hint)}</span>
        </button>`;
      });
      list.innerHTML = html;
    }

    function runIndex(idx) {
      const target = filtered[idx];
      if (!target) return;
      if (dialog.open) dialog.close();
      target.action();
    }

    input.value = "";
    renderList();

    input.oninput = () => {
      const q = input.value.trim().toLowerCase();
      filtered = !q
        ? items.slice()
        : items.filter((it) => `${it.title} ${it.group} ${it.hint} ${it.keywords}`.toLowerCase().includes(q));
      activeIdx = 0;
      renderList();
    };

    input.onkeydown = (ev) => {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        if (filtered.length > 0) {
          activeIdx = (activeIdx + 1) % filtered.length;
          renderList();
          list.querySelector(`[data-cmd-idx="${activeIdx}"]`)?.scrollIntoView({ block: "nearest" });
        }
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        if (filtered.length > 0) {
          activeIdx = (activeIdx - 1 + filtered.length) % filtered.length;
          renderList();
          list.querySelector(`[data-cmd-idx="${activeIdx}"]`)?.scrollIntoView({ block: "nearest" });
        }
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        runIndex(activeIdx);
      }
    };

    list.onclick = (ev) => {
      const btn = ev.target instanceof Element ? ev.target.closest("[data-cmd-idx]") : null;
      if (!btn) return;
      runIndex(Number(btn.getAttribute("data-cmd-idx")));
    };

    if (typeof dialog.showModal === "function") {
      if (!dialog.open) dialog.showModal();
      input.focus();
    }
  }

  window.openrideOpenCommandPalette = openCommandPalette;

  function mountHeaderCommandTrigger() {
    const headerRight = document.querySelector(".or-header-right");
    if (!headerRight || document.getElementById("orCmdTriggerBtn")) return;
    const btn = document.createElement("button");
    btn.id = "orCmdTriggerBtn";
    btn.type = "button";
    btn.className = "or-cmd-trigger";
    btn.setAttribute("aria-label", "Abrir busca rápida e atalhos (Ctrl+K)");
    btn.title = "Navegação rápida e preferências (Ctrl+K)";
    btn.innerHTML = `
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <span class="or-cmd-trigger-label">Ir para</span>
      <kbd class="or-kbd">⌘K</kbd>
    `;
    btn.addEventListener("click", openCommandPalette);
    const themeToggle = headerRight.querySelector(".theme-toggle");
    if (themeToggle) {
      headerRight.insertBefore(btn, themeToggle);
    } else {
      headerRight.appendChild(btn);
    }
  }

  if (window.matchMedia) {
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => {
      if (getStoredTheme() === "system") applyTheme("system");
    };
    if (mq.addEventListener) mq.addEventListener("change", onChange);
  }

  document.addEventListener("DOMContentLoaded", () => {
    updateToggleUI(getStoredTheme());
    updatePrefUI();
    mountHeaderCommandTrigger();
    maybeMountWebViewBanner();

    document.addEventListener("click", (e) => {
      const target = e.target instanceof Element ? e.target : null;
      if (!target) return;

      const themeBtn = target.closest(".theme-toggle-option[data-theme], [data-pref-theme]");
      if (themeBtn) {
        applyTheme(themeBtn.getAttribute("data-theme") || themeBtn.getAttribute("data-pref-theme"));
        return;
      }

      const densityBtn = target.closest("[data-pref-density]");
      if (densityBtn) {
        applyDensity(densityBtn.getAttribute("data-pref-density"));
        return;
      }

      const motionBtn = target.closest("[data-pref-motion]");
      if (motionBtn) {
        applyMotion(motionBtn.getAttribute("data-pref-motion"));
        return;
      }

      const cmdOpenBtn = target.closest("[data-open-command-palette]");
      if (cmdOpenBtn) {
        openCommandPalette();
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
      if ((e.metaKey || e.ctrlKey) && (e.key === "k" || e.key === "K")) {
        e.preventDefault();
        openCommandPalette();
        return;
      }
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
