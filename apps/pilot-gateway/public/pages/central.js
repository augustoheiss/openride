let allLogs = [];
let activeFilter = "all";
let onlineState = { online: false };
let soundEnabled = localStorage.getItem("openride_central_sound") !== "off";
let feedEvt = null;
let vapidPublicKey = null;
let titleFlashTimer = null;
const BASE_TITLE = "OpenRide — Central Ao Vivo (MSN & Logs)";

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeSafeUrl(raw, fallback = "/meu-painel") {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.startsWith("/\\") || /[\r\n\0]/.test(trimmed)) {
    return fallback;
  }
  try {
    const u = new URL(trimmed, location.origin);
    if (u.origin !== location.origin) return fallback;
    return `${u.pathname}${u.search}${u.hash}`;
  } catch {
    return fallback;
  }
}

function uint8ArrayEquals(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function urlBase64ToUint8Array(base64String) {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const rawData = atob(base64);
  const output = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; i++) output[i] = rawData.charCodeAt(i);
  return output;
}

function playMsnSound(isNudge) {
  if (!soundEnabled) return;
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const now = ctx.currentTime;
    const notes = isNudge ? [520, 660, 520, 740, 520] : [587.33, 880];
    notes.forEach((freq, idx) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = isNudge ? "triangle" : "sine";
      osc.frequency.setValueAtTime(freq, now + idx * 0.085);
      gain.gain.setValueAtTime(0.001, now + idx * 0.085);
      gain.gain.exponentialRampToValueAtTime(isNudge ? 0.18 : 0.12, now + idx * 0.085 + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.085 + 0.14);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + idx * 0.085);
      osc.stop(now + idx * 0.085 + 0.15);
    });
    setTimeout(() => ctx.close().catch(() => {}), 800);
  } catch {
    // ignore autoplay restriction before first interaction
  }
}

function triggerMsnNudgeEffect(bannerText) {
  const shell = document.getElementById("centralShell");
  if (shell) {
    shell.classList.remove("msn-shaking");
    void shell.offsetWidth;
    shell.classList.add("msn-shaking");
  }
  playMsnSound(true);
  if (navigator.vibrate) navigator.vibrate([220, 80, 220, 80, 320]);
  flashTabTitle(bannerText || "👋 CHAMANDO ATENÇÃO!");
}

function flashTabTitle(alertTitle) {
  if (titleFlashTimer) clearInterval(titleFlashTimer);
  let toggle = false;
  let ticks = 0;
  titleFlashTimer = setInterval(() => {
    toggle = !toggle;
    document.title = toggle ? alertTitle : BASE_TITLE;
    ticks += 1;
    if (ticks >= 16 || !document.hidden) {
      clearInterval(titleFlashTimer);
      titleFlashTimer = null;
      document.title = BASE_TITLE;
    }
  }, 700);
}

window.addEventListener("focus", () => {
  if (titleFlashTimer) {
    clearInterval(titleFlashTimer);
    titleFlashTimer = null;
  }
  document.title = BASE_TITLE;
});

function updateSoundButton() {
  const btn = document.getElementById("centralSoundBtn");
  if (btn) btn.textContent = soundEnabled ? "🔊 Som ON" : "🔇 Mudo";
}

function toggleCentralSound() {
  soundEnabled = !soundEnabled;
  localStorage.setItem("openride_central_sound", soundEnabled ? "on" : "off");
  updateSoundButton();
  if (soundEnabled) playMsnSound(false);
}

function renderOnlineHeader(state, pushCount) {
  onlineState = state || { online: false };
  const line = document.getElementById("centralStatusLine");
  const btn = document.getElementById("centralOnlineBtn");
  const pushBtn = document.getElementById("centralPushBtn");
  if (onlineState.online) {
    const sinceTxt = onlineState.onlineSinceIso
      ? ` desde ${new Date(onlineState.onlineSinceIso).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" })}`
      : "";
    line.innerHTML = `<span class="status-dot on"></span><strong style="color:#34d399;">Online · Turno Ativo</strong>${escapeHtml(sinceTxt)} <span class="muted">(permanece online mesmo se fechar a aba)</span>`;
    btn.textContent = "⏹ Ficar Offline";
    btn.className = "danger small";
  } else {
    line.innerHTML = `<span class="status-dot off"></span>Offline · clique em Ficar Online para iniciar turno`;
    btn.textContent = "🟢 Ficar Online";
    btn.className = "green small";
  }
  if (pushBtn && typeof pushCount === "number") {
    pushBtn.textContent =
      pushCount > 0 ? `🔔 Push Ativo (${pushCount} disp.)` : "🔔 Ativar Push (Aba Fechada)";
  }
}

function matchesFilter(rec) {
  if (activeFilter === "all") return true;
  if (activeFilter === "rides") {
    return [
      "open_ride_radius",
      "open_ride_model_match",
      "direct_proposal",
      "trusted_network_ride",
      "booking_confirmed",
      "pix_confirmed",
      "boarding_confirmed",
    ].includes(rec.category);
  }
  if (activeFilter === "chat") {
    return rec.category === "chat_message" || rec.category === "nudge";
  }
  if (activeFilter === "shift") {
    return rec.category === "status_online" || rec.category === "status_offline" || rec.category === "kyc_update";
  }
  return true;
}

function renderFeed() {
  const list = document.getElementById("centralFeedList");
  const visible = allLogs.filter(matchesFilter);
  if (visible.length === 0) {
    list.innerHTML = `<div class="muted" style="font-size:0.84rem;text-align:center;padding:28px 10px;">Nenhum registro neste filtro ainda. Assim que chegar um pedido no seu raio, do seu modelo de carro, mensagem ou alerta por e-mail, aparece aqui ao vivo!</div>`;
    return;
  }
  const chNames = {
    central: "Central",
    web_push: "Push Navegador",
    email: "E-mail",
    whatsapp: "WhatsApp",
  };
  list.innerHTML = visible
    .map((rec) => {
      const timeStr = new Date(rec.createdAtIso).toLocaleString("pt-BR", {
        day: "2-digit",
        month: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
      const channels = Array.isArray(rec.channels) ? rec.channels : [];
      const chHtml = channels
        .map((c) => {
          const cls = c === "web_push" ? "push" : c === "email" ? "email" : c === "whatsapp" ? "whatsapp" : "";
          return `<span class="ch-tag ${cls}">${escapeHtml(chNames[c] || c)}</span>`;
        })
        .join("");
      const actionHref = sanitizeSafeUrl(rec.url, "/meu-painel");
      return `
        <div class="log-item cat-${escapeHtml(rec.category)}">
          <div class="log-meta">
            <span>${escapeHtml(timeStr)}</span>
            ${rec.badge ? `<span class="pill" style="font-size:0.68rem;padding:2px 7px;">${escapeHtml(rec.badge)}</span>` : ""}
          </div>
          <div style="font-weight:700;font-size:0.9rem;margin-bottom:3px;">${escapeHtml(rec.title)}</div>
          <div style="font-size:0.83rem;color:var(--text-soft);line-height:1.4;">${escapeHtml(rec.body)}</div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-top:6px;">
            <div class="channel-tags">${chHtml}</div>
            <a href="${escapeHtml(actionHref)}" target="_blank" rel="noopener" style="font-size:0.76rem;color:var(--accent);text-decoration:none;font-weight:700;">Abrir →</a>
          </div>
        </div>
      `;
    })
    .join("");
}

async function toggleCentralOnline() {
  const msg = document.getElementById("centralActionMsg");
  if (onlineState.online) {
    msg.textContent = "Encerrando turno...";
    try {
      const res = await fetch("/api/me/gps/offline", { method: "POST", credentials: "same-origin" });
      if (res.ok) {
        renderOnlineHeader({ online: false });
        msg.textContent = "Você ficou Offline.";
      } else {
        msg.innerHTML = `<span class="err">Não foi possível ficar Offline (HTTP ${res.status}).</span>`;
      }
    } catch {
      msg.innerHTML = `<span class="err">Erro de rede ao encerrar turno.</span>`;
    }
    return;
  }
  if (!("geolocation" in navigator)) {
    msg.innerHTML = `<span class="err">Navegador sem suporte a GPS.</span>`;
    return;
  }
  msg.textContent = "Obtendo GPS para ficar Online...";
  navigator.geolocation.getCurrentPosition(
    async (pos) => {
      try {
        const res = await fetch("/api/me/gps", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            lat: pos.coords.latitude,
            lng: pos.coords.longitude,
            speedKmh: 0,
            headingDeg: 0,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível ficar online.")}</span>`;
          return;
        }
        renderOnlineHeader(data.onlineState || { online: true });
        msg.innerHTML = `<span class="ok">Online! Você continua ativo mesmo se fechar esta aba.</span>`;
      } catch {
        msg.innerHTML = `<span class="err">Erro de rede ao enviar GPS.</span>`;
      }
    },
    (err) => {
      msg.innerHTML = `<span class="err">Permissão de GPS indisponível (${escapeHtml(err.message || "negada")}).</span>`;
    },
    { enableHighAccuracy: true, timeout: 10000 },
  );
}

async function enableCentralWebPush() {
  const msg = document.getElementById("centralActionMsg");
  if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) {
    msg.innerHTML = `<span class="err">Este navegador não suporta Web Push em segundo plano. No iPhone, adicione o site à Tela Inicial primeiro.</span>`;
    return;
  }
  try {
    msg.textContent = "Solicitando permissão de notificações...";
    const perm = await Notification.requestPermission();
    if (perm !== "granted") {
      msg.innerHTML = `<span class="err">Permissão de notificação negada no navegador.</span>`;
      return;
    }
    if (!vapidPublicKey) {
      const r = await fetch("/api/public/push/vapid-key");
      const d = await r.json();
      vapidPublicKey = d.publicKey;
    }
    const expectedKey = urlBase64ToUint8Array(vapidPublicKey);
    const reg = await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (sub) {
      const currentKey = sub.options?.applicationServerKey
        ? new Uint8Array(sub.options.applicationServerKey)
        : null;
      if (!currentKey || !uint8ArrayEquals(currentKey, expectedKey)) {
        await sub.unsubscribe().catch(() => {});
        sub = null;
      }
    }
    if (!sub) {
      sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: expectedKey,
      });
    }
    const saveRes = await fetch("/api/me/push/subscribe", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ subscription: sub.toJSON() }),
    });
    const saveData = await saveRes.json().catch(() => ({}));
    if (!saveRes.ok) {
      msg.innerHTML = `<span class="err">${escapeHtml(saveData.error || "Erro ao registrar Web Push.")}</span>`;
      return;
    }
    renderOnlineHeader(onlineState, saveData.pushSubscriptionsCount);
    msg.innerHTML = `<span class="ok">Notificações Push ativadas! Você receberá alertas mesmo com a aba fechada.</span>`;
    playMsnSound(false);
  } catch (err) {
    msg.innerHTML = `<span class="err">${escapeHtml(err instanceof Error ? err.message : "Erro ao ativar Push.")}</span>`;
  }
}

async function sendCentralTestNudge() {
  const msg = document.getElementById("centralActionMsg");
  msg.textContent = "Disparando alerta de teste...";
  try {
    const res = await fetch("/api/me/push/test", { method: "POST", credentials: "same-origin" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Falha no teste.")}</span>`;
      return;
    }
    msg.innerHTML = `<span class="ok">Teste enviado! (Web Push entregues: ${data.pushSent || 0})</span>`;
  } catch {
    msg.innerHTML = `<span class="err">Erro de rede ao disparar teste.</span>`;
  }
}

document.getElementById("centralOnlineBtn").addEventListener("click", () => { void toggleCentralOnline(); });
document.getElementById("centralPushBtn").addEventListener("click", () => { void enableCentralWebPush(); });
document.getElementById("centralSoundBtn").addEventListener("click", () => { toggleCentralSound(); });
document.getElementById("centralTestBtn").addEventListener("click", () => { void sendCentralTestNudge(); });

document.getElementById("centralFilterBar").addEventListener("click", (ev) => {
  const btn = ev.target instanceof Element ? ev.target.closest("button[data-filter]") : null;
  if (!btn) return;
  activeFilter = btn.getAttribute("data-filter") || "all";
  document.querySelectorAll(".filter-chip").forEach((el) => el.classList.toggle("active", el === btn));
  renderFeed();
});

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.addEventListener("message", (event) => {
    if (event.data?.type === "OPENRIDE_WEB_PUSH" && event.data?.payload?.nudge) {
      triggerMsnNudgeEffect(event.data.payload.title);
    }
  });
}

async function bootstrapCentral() {
  updateSoundButton();
  const res = await fetch("/api/me/live-feed?limit=80", { credentials: "same-origin" });
  if (!res.ok) {
    document.getElementById("centralAuthBox").classList.remove("hidden");
    document.getElementById("centralStatusLine").textContent = "Sessão não autenticada.";
    return;
  }
  const data = await res.json();
  vapidPublicKey = data.vapidPublicKey || null;
  allLogs = data.logs || [];
  document.getElementById("centralToolbar").classList.remove("hidden");
  document.getElementById("centralMain").classList.remove("hidden");
  renderOnlineHeader(data.onlineState, data.pushSubscriptionsCount);
  renderFeed();

  feedEvt = new EventSource("/api/me/live-feed/stream");
  let lastAuthProbeMs = 0;
  feedEvt.onerror = async () => {
    const nowMs = Date.now();
    if (nowMs - lastAuthProbeMs < 5000) return;
    lastAuthProbeMs = nowMs;
    try {
      const meRes = await fetch("/api/auth/me", { credentials: "same-origin" });
      const me = await meRes.json().catch(() => ({}));
      if (!meRes.ok || !me.authenticated) {
        feedEvt?.close();
        feedEvt = null;
        document.getElementById("centralToolbar").classList.add("hidden");
        document.getElementById("centralMain").classList.add("hidden");
        document.getElementById("centralAuthBox").classList.remove("hidden");
        document.getElementById("centralStatusLine").textContent = "Sessão expirada. Faça login novamente.";
      }
    } catch {
      // network hiccup; EventSource retries automatically
    }
  };
  feedEvt.onmessage = (e) => {
    try {
      const ev = JSON.parse(e.data);
      if (ev.onlineState) renderOnlineHeader(ev.onlineState, ev.pushSubscriptionsCount);
      if (ev.type === "snapshot" && Array.isArray(ev.logs)) {
        allLogs = ev.logs;
        renderFeed();
        return;
      }
      if ((ev.type === "log" || ev.type === "nudge") && ev.record) {
        if (!allLogs.some((l) => l.logId === ev.record.logId)) {
          allLogs.unshift(ev.record);
          if (allLogs.length > 200) allLogs.pop();
          renderFeed();
        }
        if (ev.type === "nudge" || ev.record.nudge) {
          triggerMsnNudgeEffect(ev.record.title);
        } else {
          playMsnSound(false);
          flashTabTitle(`🔔 ${ev.record.title}`);
        }
      }
    } catch {
      // ignore malformed event
    }
  };
}

bootstrapCentral();
