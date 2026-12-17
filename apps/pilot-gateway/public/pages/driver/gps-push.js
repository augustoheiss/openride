import { escapeHtml, showSafeBrowserNotification, state } from "./state.js";
import { loadOpenRequests, renderDriverChatMessages } from "./rides-chat.js";
import { loadDashboard } from "./account.js";

export function connectLiveAlerts() {
  if (state.driverEvtSource) state.driverEvtSource.close();
  const sseUrl =
    state.authMode === "cookie"
      ? "/api/me/events"
      : `/api/driver/${encodeURIComponent(state.activeDriverId)}/events?token=${encodeURIComponent(state.legacyToken)}`;

  state.driverEvtSource = new EventSource(sseUrl);
  state.driverEvtSource.onmessage = (e) => {
    const ev = JSON.parse(e.data);
    const list = document.getElementById("liveAlertsList");
    const item = document.createElement("div");
    item.className = "slot";
    item.innerHTML = `<div><span class="tag-ok">[${escapeHtml(ev.phase)}]</span> ${escapeHtml(ev.summary)}</div>`;
    if (list.textContent === "Aguardando eventos...") list.textContent = "";
    list.prepend(item);

    if (ev.phase === "open_request") {
      loadOpenRequests();
      if (ev.data?.status === "OPEN") {
        showSafeBrowserNotification(
          ev.data?.visibility === "direct_only"
            ? "⭐ OpenRide — Proposta Direta Exclusiva!"
            : "OpenRide — Novo Pedido Aberto!",
          { body: ev.summary },
        );
      }
    }
    if (ev.data?.eventType === "nudge") {
      triggerDriverMsnNudge(ev.summary || "👋 Passageiro chamou sua atenção!");
    }
    if (ev.data?.eventType === "chat_message" && ev.data?.message) {
      playDriverMsnSound(false);
      if (state.activeChatBookingId && ev.data.bookingId === state.activeChatBookingId) {
        if (!state.driverChatMessagesCache.some((m) => m.messageId === ev.data.message.messageId)) {
          state.driverChatMessagesCache.push(ev.data.message);
          renderDriverChatMessages();
        }
      } else if (window.openrideToast) {
        window.openrideToast(ev.summary, "info");
      }
    }
    if (ev.phase === "booking_confirmed" || ev.phase === "rejected") {
      loadDashboard();
      if (ev.phase === "booking_confirmed") {
        showSafeBrowserNotification("OpenRide — Atualização de Corrida!", { body: ev.summary });
      }
    }
  };
}

export async function enableBrowserNotifications() {
  if (!("Notification" in window)) return;
  await Notification.requestPermission();
}

export function initDriverGpsMap(baseLoc, agentActive) {
  const lat = baseLoc?.lat ?? -23.5505;
  const lng = baseLoc?.lng ?? -46.6333;
  if (!state.driverGpsMap) {
    state.driverGpsMap = L.map("driverGpsMap", { zoomControl: true }).setView([lat, lng], 13);
    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 19,
      attribution: "&copy; OpenStreetMap contributors",
    }).addTo(state.driverGpsMap);
    state.driverGpsLayer = L.layerGroup().addTo(state.driverGpsMap);
  }
  setTimeout(() => state.driverGpsMap && state.driverGpsMap.invalidateSize(), 80);

  const onlineBtn = document.getElementById("driverLiveGpsBtn");
  const baseBtn = document.getElementById("driverBaseGpsBtn");
  const msg = document.getElementById("driverGpsMsg");
  if (!agentActive) {
    onlineBtn.disabled = true;
    if (baseBtn) baseBtn.disabled = true;
    msg.textContent = "Conclua a verificação CNH + EAR acima para habilitar seu GPS ao vivo no mapa.";
  } else {
    onlineBtn.disabled = false;
    if (baseBtn) baseBtn.disabled = false;
    if (!state.driverIsOnline) {
      msg.textContent = "Pronto! Clique em 'Ficar Online (GPS Ao Vivo)' para iniciar seu turno e aparecer no mapa.";
    }
  }
}

export function renderDriverGpsMarker(lat, lng, accuracy, statusLabel) {
  if (!state.driverGpsMap || !state.driverGpsLayer) return;
  state.driverGpsLayer.clearLayers();
  if (accuracy) {
    L.circle([lat, lng], {
      radius: Math.max(15, Math.min(accuracy, 1200)),
      color: "#34d399",
      weight: 1,
      fillColor: "#34d399",
      fillOpacity: 0.16,
    }).addTo(state.driverGpsLayer);
  }
  const carIcon = L.divIcon({
    className: "",
    html: `<div class="driver-car-pin" title="Seu carro ao vivo">🚗</div>`,
    iconSize: [34, 34],
    iconAnchor: [17, 17],
  });
  L.marker([lat, lng], { icon: carIcon })
    .bindPopup(`<strong>Seu Carro (${escapeHtml(statusLabel)})</strong><br/><code>${lat.toFixed(6)}, ${lng.toFixed(6)}</code>`)
    .addTo(state.driverGpsLayer);
  state.driverGpsMap.setView([lat, lng], 15);
}

export async function pushAuthenticatedDriverGps(lat, lng, speedKmh, headingDeg, accuracy) {
  const pill = document.getElementById("driverGpsStatusPill");
  const msg = document.getElementById("driverGpsMsg");
  const res = await fetch("/api/me/gps", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ lat, lng, speedKmh, headingDeg }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível publicar GPS.")}</span>`;
    return false;
  }
  state.driverIsOnline = true;
  if (state.financeStorageMode === "local_first" && window.OpenRideLocalWallet && state.activeDriverId) {
    window.OpenRideLocalWallet.touchLocalGpsSession(state.activeDriverId, new Date().toISOString()).catch(() => {});
  }
  state.lastDriverCoords = { lat, lng, speedKmh, headingDeg, accuracy };
  if (!state.driverGpsHeartbeatTimer) {
    state.driverGpsHeartbeatTimer = setInterval(() => {
      if (state.driverIsOnline && state.lastDriverCoords) {
        pushAuthenticatedDriverGps(
          state.lastDriverCoords.lat,
          state.lastDriverCoords.lng,
          state.lastDriverCoords.speedKmh,
          state.lastDriverCoords.headingDeg,
          state.lastDriverCoords.accuracy,
        );
      }
    }, 30000);
  }
  const onTrip = data.vehicle?.status === "on_trip";
  const statusLabel = onTrip ? "Online · Em Corrida" : "Online · Turno Ativo";
  pill.className = "pill";
  pill.textContent = statusLabel;
  renderDriverGpsMarker(lat, lng, accuracy, statusLabel);
  const syncedTxt =
    data.syncedActiveBookings && data.syncedActiveBookings.length > 0
      ? ` · sincronizado com corrida ${data.syncedActiveBookings.join(", ")}`
      : "";
  msg.innerHTML = `<span class="ok">${escapeHtml(statusLabel)}</span> · ${lat.toFixed(5)}, ${lng.toFixed(5)} (${Math.round(speedKmh)} km/h${accuracy ? ` · ±${Math.round(accuracy)} m` : ""})${escapeHtml(syncedTxt)}.`;
  return true;
}

export async function stopDriverLiveGps() {
  if (state.driverGpsWatchId !== null) {
    navigator.geolocation.clearWatch(state.driverGpsWatchId);
    state.driverGpsWatchId = null;
  }
  if (state.driverGpsRetryTimer) {
    clearTimeout(state.driverGpsRetryTimer);
    state.driverGpsRetryTimer = null;
  }
  state.driverGpsHighAccuracy = true;
  if (state.driverGpsHeartbeatTimer) {
    clearInterval(state.driverGpsHeartbeatTimer);
    state.driverGpsHeartbeatTimer = null;
  }
  state.driverIsOnline = false;
  state.lastDriverCoords = null;
  state.lastDriverGpsPushMs = 0;
  if (state.authMode === "cookie") {
    await fetch("/api/me/gps/offline", { method: "POST", credentials: "same-origin" }).catch(() => {});
  }
  if (state.financeStorageMode === "local_first" && window.OpenRideLocalWallet && state.activeDriverId) {
    await window.OpenRideLocalWallet.closeLocalGpsSession(state.activeDriverId, new Date().toISOString()).catch(() => {});
  }
  if (state.driverGpsLayer) state.driverGpsLayer.clearLayers();
  const btn = document.getElementById("driverLiveGpsBtn");
  const pill = document.getElementById("driverGpsStatusPill");
  const msg = document.getElementById("driverGpsMsg");
  btn.textContent = "🟢 Ficar Online (GPS Ao Vivo)";
  btn.className = "green small";
  pill.className = "pill demo";
  pill.textContent = "Offline";
  msg.textContent = "Você ficou offline — turno salvo na Carteira e carro removido do mapa.";
}

export function startDriverLiveGpsWatch(opts = {}) {
  const silentAutoResume = Boolean(opts.silentAutoResume);
  const btn = document.getElementById("driverLiveGpsBtn");
  const msg = document.getElementById("driverGpsMsg");

  if (!("geolocation" in navigator)) {
    if (!silentAutoResume) {
      msg.innerHTML = `<span class="err">Navegador sem suporte a GPS.</span>`;
    }
    return;
  }
  if (state.driverGpsWatchId !== null) return;

  if (!silentAutoResume) {
    btn.textContent = "⏳ Conectando GPS...";
    msg.textContent = "Solicitando permissão de GPS do dispositivo...";
  }

  state.driverGpsWatchId = navigator.geolocation.watchPosition(
    async (pos) => {
      const now = Date.now();
      if (now - state.lastDriverGpsPushMs < 4000) return;
      state.lastDriverGpsPushMs = now;

      const lat = pos.coords.latitude;
      const lng = pos.coords.longitude;
      const speedKmh =
        pos.coords.speed !== null && Number.isFinite(pos.coords.speed)
          ? Math.max(0, Math.round(pos.coords.speed * 3.6))
          : 0;
      const headingDeg =
        pos.coords.heading !== null && Number.isFinite(pos.coords.heading)
          ? pos.coords.heading
          : 0;
      const accuracy = Number.isFinite(pos.coords.accuracy) ? pos.coords.accuracy : 25;

      const ok = await pushAuthenticatedDriverGps(lat, lng, speedKmh, headingDeg, accuracy);
      if (ok) {
        state.driverGpsHighAccuracy = true;
        btn.textContent = "⏹ Ficar Offline";
        btn.className = "danger small";
      } else if (!state.driverIsOnline) {
        if (state.driverGpsWatchId !== null) {
          navigator.geolocation.clearWatch(state.driverGpsWatchId);
          state.driverGpsWatchId = null;
        }
        btn.textContent = "🟢 Ficar Online (GPS Ao Vivo)";
        btn.className = "green small";
      }
    },
    (err) => {
      if (state.driverGpsWatchId !== null) {
        navigator.geolocation.clearWatch(state.driverGpsWatchId);
        state.driverGpsWatchId = null;
      }
      // Only abort permanently on PERMISSION_DENIED (code 1);
      // transient POSITION_UNAVAILABLE (2) or TIMEOUT (3) (tunnel/garage) auto-retry!
      if (err && (err.code === 2 || err.code === 3)) {
        state.driverGpsHighAccuracy = err.code === 3 ? false : state.driverGpsHighAccuracy;
        msg.innerHTML = `<span class="ok">${state.driverIsOnline ? "Online · Turno Ativo" : "Aguardando sinal GPS"}</span> — sinal GPS oscilando (túnel/garagem), reconectando automaticamente em 6s...`;
        if (state.driverGpsRetryTimer) clearTimeout(state.driverGpsRetryTimer);
        state.driverGpsRetryTimer = setTimeout(() => {
          state.driverGpsRetryTimer = null;
          if (state.driverIsOnline || !silentAutoResume) {
            startDriverLiveGpsWatch({ silentAutoResume: true });
          }
        }, 6000);
        return;
      }
      if (state.driverIsOnline) {
        btn.textContent = "⏹ Ficar Offline";
        btn.className = "danger small";
        msg.innerHTML = `<span class="ok">Online · Turno Ativo</span> — GPS não pôde ser retomado automaticamente neste dispositivo (${escapeHtml(err.message || "permissão pendente")}). Você continua Online até clicar em Ficar Offline.`;
        return;
      }
      btn.textContent = "🟢 Ficar Online (GPS Ao Vivo)";
      btn.className = "green small";
      const httpsHint =
        location.protocol !== "https:" && location.hostname !== "127.0.0.1" && location.hostname !== "localhost"
          ? " No celular fora de localhost, o navegador exige HTTPS."
          : "";
      msg.innerHTML = `<span class="err">Permissão de GPS indisponível (${escapeHtml(err.message || "negada")}).${httpsHint}</span>`;
    },
    { enableHighAccuracy: state.driverGpsHighAccuracy, maximumAge: 5000, timeout: 15000 },
  );
}

export function restorePersistedOnlineState(onlineState, agentActive) {
  if (!agentActive || !onlineState || !onlineState.online) return;
  state.driverIsOnline = true;
  const btn = document.getElementById("driverLiveGpsBtn");
  const pill = document.getElementById("driverGpsStatusPill");
  const msg = document.getElementById("driverGpsMsg");
  btn.textContent = "⏹ Ficar Offline";
  btn.className = "danger small";
  pill.className = "pill";
  pill.textContent = "Online · Turno Ativo";
  if (typeof onlineState.lastLat === "number" && typeof onlineState.lastLng === "number") {
    state.lastDriverCoords = {
      lat: onlineState.lastLat,
      lng: onlineState.lastLng,
      speedKmh: 0,
      headingDeg: 0,
      accuracy: 30,
    };
    renderDriverGpsMarker(onlineState.lastLat, onlineState.lastLng, 30, "Online · Turno Ativo");
    msg.innerHTML = `<span class="ok">Online · Turno Ativo</span> · retomando GPS ao vivo (${onlineState.lastLat.toFixed(5)}, ${onlineState.lastLng.toFixed(5)})...`;
  } else {
    msg.innerHTML = `<span class="ok">Online · Turno Ativo</span> · retomando GPS ao vivo...`;
  }
  startDriverLiveGpsWatch({ silentAutoResume: true });
}

export function playDriverMsnSound(isNudge) {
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
      gain.gain.exponentialRampToValueAtTime(isNudge ? 0.18 : 0.11, now + idx * 0.085 + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.085 + 0.14);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + idx * 0.085);
      osc.stop(now + idx * 0.085 + 0.15);
    });
    setTimeout(() => ctx.close().catch(() => {}), 800);
  } catch {
    // ignore autoplay block
  }
}

export function triggerDriverMsnNudge(summaryText) {
  document.body.classList.remove("msn-shaking");
  void document.body.offsetWidth;
  document.body.classList.add("msn-shaking");
  playDriverMsnSound(true);
  if (navigator.vibrate) navigator.vibrate([220, 80, 220, 80, 320]);
  if (window.openrideToast) window.openrideToast(summaryText || "👋 Chamando atenção!", "info");
}

export function openLiveCentralWindow() {
  const win = window.open("/central", "openride_central_ao_vivo", "width=460,height=720,resizable=yes,scrollbars=yes");
  if (win) win.focus();
}

export function urlBase64ToUint8Array(base64String) {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const rawData = atob(base64);
  const output = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; i++) output[i] = rawData.charCodeAt(i);
  return output;
}

export function driverUint8Equals(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function renderDriverPushButtonState(count) {
  const btn = document.getElementById("driverWebPushBtn");
  const offBtn = document.getElementById("driverWebPushOffBtn");
  const n = Number(count || 0);
  if (btn) {
    btn.textContent = n > 0 ? `🔔 Push Ativo (${n})` : "🔔 Push (Aba Fechada)";
  }
  if (offBtn) {
    offBtn.classList.toggle("hidden", n <= 0);
  }
}

export async function enableDriverWebPush() {
  const msg = document.getElementById("driverPushStatusMsg");
  if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) {
    if (msg) msg.innerHTML = `<span class="err">Navegador sem suporte a Web Push em segundo plano.</span>`;
    return;
  }
  try {
    if (msg) msg.textContent = "Ativando notificações em segundo plano...";
    const perm = await Notification.requestPermission();
    if (perm !== "granted") {
      if (msg) msg.innerHTML = `<span class="err">Permissão de notificação negada no navegador.</span>`;
      return;
    }
    const keyRes = await fetch("/api/public/push/vapid-key");
    const keyData = await keyRes.json();
    const expectedKey = urlBase64ToUint8Array(keyData.publicKey);
    const reg = await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (sub) {
      const currentKey = sub.options?.applicationServerKey
        ? new Uint8Array(sub.options.applicationServerKey)
        : null;
      if (!currentKey || !driverUint8Equals(currentKey, expectedKey)) {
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
      if (msg) msg.innerHTML = `<span class="err">${escapeHtml(saveData.error || "Erro ao salvar Push.")}</span>`;
      return;
    }
    renderDriverPushButtonState(saveData.pushSubscriptionsCount || 1);
    if (msg) msg.innerHTML = `<span class="ok">Notificações Push ativas! Você receberá alertas de corridas e chat mesmo com a aba fechada.</span>`;
    playDriverMsnSound(false);
  } catch (err) {
    if (msg) msg.innerHTML = `<span class="err">${escapeHtml(err instanceof Error ? err.message : "Erro ao ativar Push.")}</span>`;
  }
}

export async function disableDriverWebPush() {
  const msg = document.getElementById("driverPushStatusMsg");
  try {
    let endpoint = "";
    if ("serviceWorker" in navigator) {
      const reg = await navigator.serviceWorker.getRegistration("/sw.js").catch(() => null);
      const sub = reg ? await reg.pushManager.getSubscription().catch(() => null) : null;
      if (sub) {
        endpoint = sub.endpoint || "";
        await sub.unsubscribe().catch(() => {});
      }
    }
    const res = await fetch("/api/me/push/unsubscribe", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(endpoint ? { endpoint } : {}),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      renderDriverPushButtonState(data.pushSubscriptionsCount || 0);
      if (msg) msg.innerHTML = `<span class="ok">Notificações Push desativadas neste navegador.</span>`;
    }
  } catch {
    if (msg) msg.innerHTML = `<span class="err">Erro ao desativar Push.</span>`;
  }
}

export async function sendDriverBookingNudge() {
  if (!state.activeChatBookingId) return;
  const btn = document.getElementById("driverChatNudgeBtn");
  if (btn) btn.disabled = true;
  try {
    const res = await fetch(`/api/me/bookings/${encodeURIComponent(state.activeChatBookingId)}/nudge`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: "chamou sua atenção na corrida!" }),
    });
    const data = await res.json();
    if (!res.ok) {
      if (window.openrideToast) window.openrideToast(data.error || "Aguarde antes de chamar atenção novamente.", "error");
      return;
    }
    if (data.message && !state.driverChatMessagesCache.some((m) => m.messageId === data.message.messageId)) {
      state.driverChatMessagesCache.push(data.message);
      renderDriverChatMessages();
    }
    if (window.openrideToast) window.openrideToast("👋 Atenção chamada (MSN + Push enviado)!", "success");
  } finally {
    setTimeout(() => {
      if (btn) btn.disabled = false;
    }, 3000);
  }
}

export async function toggleDriverLiveGps() {
  if (state.driverGpsWatchId !== null || state.driverIsOnline) {
    await stopDriverLiveGps();
    return;
  }
  // Start GPS watch FIRST inside user click gesture (critical on mobile Safari/Chrome!)
  startDriverLiveGpsWatch({ silentAutoResume: false });
  const autoOpen = document.getElementById("autoOpenCentralCheck")?.checked === true;
  if (autoOpen) {
    openLiveCentralWindow();
  }
}

export async function sendBasePositionOnline() {
  const lat = state.currentPolicy?.baseLocation?.lat ?? -23.5505;
  const lng = state.currentPolicy?.baseLocation?.lng ?? -46.6333;
  const ok = await pushAuthenticatedDriverGps(lat, lng, 0, 0, 30);
  if (ok) {
    const btn = document.getElementById("driverLiveGpsBtn");
    btn.textContent = "⏹ Ficar Offline";
    btn.className = "danger small";
  }
}

export function initGpsPushListeners() {
  (function initAutoOpenCentralPref() {
    const chk = document.getElementById("autoOpenCentralCheck");
    if (!chk) return;
    // Default OFF on mobile/desktop so clicking "Ficar Online" starts GPS without unexpected popup hijacking
    chk.checked = localStorage.getItem("openride_auto_open_central") === "true";
    chk.addEventListener("change", () => {
      localStorage.setItem("openride_auto_open_central", chk.checked ? "true" : "false");
    });
  })();

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && state.driverIsOnline && state.authMode === "cookie") {
      if (state.driverGpsWatchId === null) {
        startDriverLiveGpsWatch({ silentAutoResume: true });
      } else if (state.lastDriverCoords) {
        pushAuthenticatedDriverGps(
          state.lastDriverCoords.lat,
          state.lastDriverCoords.lng,
          state.lastDriverCoords.speedKmh,
          state.lastDriverCoords.headingDeg,
          state.lastDriverCoords.accuracy,
        );
      }
    }
  });
}
