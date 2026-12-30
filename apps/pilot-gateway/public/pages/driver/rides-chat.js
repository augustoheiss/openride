import { escapeHtml, formatLocalPtBr, runLockedAction, state } from "./state.js";
import { loadDashboard, loadPartnerContacts, loadPeers } from "./account.js";
import { loadWalletSummary } from "./wallet.js";

let driverSafetyCtrl = null;
let activeSafetyBookingId = null;

export async function updateRideStatus(bookingId, status, triggerBtn) {
  let boardingPin = undefined;
  const trk = state.latestTrackingsByBooking.get(bookingId);
  if (
    status === "IN_PROGRESS" &&
    trk?.hasBoardingPin &&
    !trk?.boardingPinVerifiedAtIso &&
    !trk?.passengerBoardingConfirmedAtIso
  ) {
    const entered = window.openridePromptModal
      ? await window.openridePromptModal({
          title: "Validar PIN de Embarque (4 dígitos)",
          message:
            "Peça ao passageiro o código PIN de 4 dígitos exibido na tela dele para iniciar a viagem com segurança:",
          inputLabel: "PIN de 4 dígitos",
          placeholder: "Ex.: 4829",
          confirmLabel: "Validar PIN & Iniciar",
          cancelLabel: "Cancelar",
          minLength: 4,
        })
      : window.prompt("Informe o PIN de embarque de 4 dígitos exibido na tela do passageiro:");
    if (entered === null) return;
    boardingPin = entered.trim();
  }

  return runLockedAction(`status:${bookingId}:${status}`, triggerBtn, async () => {
    const msg = document.getElementById("bookingActionMsg");
    const res = await fetch(`/api/me/bookings/${encodeURIComponent(bookingId)}/status`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        status,
        boardingPin: boardingPin || undefined,
        lat: state.lastDriverCoords?.lat,
        lng: state.lastDriverCoords?.lng,
      }),
    });
    const data = await res.json().catch(() => ({}));
    const statusLabels = {
      EN_ROUTE_PICKUP: "A caminho do embarque",
      ARRIVED_PICKUP: "Cheguei ao local de embarque",
      IN_PROGRESS: "Em andamento",
      COMPLETED: "Concluída",
    };
    const friendlyStatus = statusLabels[status] || status;
    msg.innerHTML = res.ok
      ? `<span class="ok">Status atualizado para ${escapeHtml(friendlyStatus)} (passageiro notificado ao vivo + Web Push)!</span>`
      : `<span class="err">${escapeHtml(data.error || "Falha ao atualizar status.")}</span>`;
    await loadDashboard();
  });
}

export function openDriverSafetyModal(bookingId) {
  activeSafetyBookingId = bookingId;
  const titleEl = document.getElementById("driverSafetyTitle");
  if (titleEl) titleEl.textContent = `Segurança & Gravação — Corrida ${bookingId}`;
  const host = document.getElementById("driverSafetyRecorderHost");
  if (driverSafetyCtrl) {
    driverSafetyCtrl.destroy();
    driverSafetyCtrl = null;
  }
  if (host && window.OpenRideSafetyRecorder && state.activeDriverId) {
    driverSafetyCtrl = window.OpenRideSafetyRecorder.mount({
      container: host,
      driverId: state.activeDriverId,
      bookingId,
      role: "driver",
      nextUrl: "/meu-painel",
    });
  }
  const dlg = document.getElementById("driverSafetyDialog");
  if (dlg && typeof dlg.showModal === "function") dlg.showModal();
}

export function closeDriverSafetyModal() {
  const dlg = document.getElementById("driverSafetyDialog");
  if (dlg && dlg.open) dlg.close();
}

export async function triggerDriverSos() {
  if (!activeSafetyBookingId) return;
  const confirmed = window.openrideConfirmModal
    ? await window.openrideConfirmModal({
        title: "🚨 Acionar Alerta SOS de Emergência?",
        message:
          "Isso registrará um alerta de emergência auditado com suas coordenadas atuais e travará gravações em retenção legal. Em risco imediato, ligue 190.",
        confirmLabel: "Sim, acionar SOS",
        cancelLabel: "Cancelar",
        danger: true,
      })
    : window.confirm("Acionar alerta SOS de emergência nesta corrida?");
  if (!confirmed) return;

  const btn = document.getElementById("driverSosTriggerBtn");
  if (btn) btn.disabled = true;
  try {
    const res = await fetch(
      `/api/me/bookings/${encodeURIComponent(activeSafetyBookingId)}/sos`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          lat: state.lastDriverCoords?.lat,
          lng: state.lastDriverCoords?.lng,
        }),
      },
    );
    const data = await res.json().catch(() => ({}));
    if (window.openrideToast) {
      window.openrideToast(
        res.ok ? "🚨 SOS registrado e gravações protegidas!" : data.error || "Erro ao registrar SOS.",
        res.ok ? "success" : "error",
      );
    }
    await loadDashboard();
  } finally {
    if (btn) btn.disabled = false;
  }
}

export async function sendRealGps(bookingId) {
  const msg = document.getElementById("bookingActionMsg");
  if (!("geolocation" in navigator)) {
    msg.innerHTML = `<span class="err">Navegador sem suporte a GPS.</span>`;
    return;
  }
  msg.textContent = "Obtendo GPS do dispositivo...";
  navigator.geolocation.getCurrentPosition(
    async (pos) => {
      const speedKmh = pos.coords.speed ? Math.round(pos.coords.speed * 3.6) : 32;
      const res = await fetch(`/api/me/bookings/${encodeURIComponent(bookingId)}/location`, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          lat: pos.coords.latitude,
          lng: pos.coords.longitude,
          speedKmh,
        }),
      });
      msg.innerHTML = res.ok
        ? `<span class="ok">Posição GPS real enviada ao passageiro (${pos.coords.latitude.toFixed(5)}, ${pos.coords.longitude.toFixed(5)})!</span>`
        : `<span class="err">Falha ao enviar GPS.</span>`;
    },
    () => {
      msg.innerHTML = `<span class="err">Permissão de GPS negada no navegador.</span>`;
    },
    { enableHighAccuracy: true, timeout: 6000 },
  );
}

export async function advanceOnRoute(bookingId) {
  const msg = document.getElementById("bookingActionMsg");
  const trk = state.latestTrackingsByBooking.get(bookingId);
  if (!trk || trk.pickupLat === undefined || trk.dropoffLat === undefined) {
    msg.innerHTML = `<span class="err">Coordenadas da rota indisponíveis para esta corrida.</span>`;
    return;
  }
  const prevStep = state.simProgressByBooking.get(bookingId) ?? 0;
  const nextStep = Math.min(4, prevStep + 1);
  state.simProgressByBooking.set(bookingId, nextStep);
  const fraction = nextStep / 4;

  const lat = trk.pickupLat + (trk.dropoffLat - trk.pickupLat) * fraction;
  const lng = trk.pickupLng + (trk.dropoffLng - trk.pickupLng) * fraction;

  const res = await fetch(`/api/me/bookings/${encodeURIComponent(bookingId)}/location`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ lat, lng, speedKmh: 42 }),
  });
  msg.innerHTML = res.ok
    ? `<span class="ok">Carro avançou para ${Math.round(fraction * 100)}% da rota (Demo)!</span>`
    : `<span class="err">Falha ao atualizar posição na rota.</span>`;
  await loadDashboard();
}

export async function confirmPaymentReceived(bookingId, triggerBtn) {
  return runLockedAction(`confirmPay:${bookingId}`, triggerBtn, async () => {
    const msg = document.getElementById("bookingActionMsg");
    const res = await fetch(
      `/api/me/bookings/${encodeURIComponent(bookingId)}/confirm-payment-received`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      },
    );
    const data = await res.json().catch(() => ({}));
    msg.innerHTML = res.ok
      ? `<span class="ok">✓ Pagamento da corrida ${escapeHtml(bookingId)} confirmado e exibido ao passageiro!</span>`
      : `<span class="err">${escapeHtml(data.error || "Falha ao confirmar recebimento.")}</span>`;
    if (res.ok && window.openrideToast) {
      window.openrideToast("Pagamento confirmado para o passageiro!", "success");
    }
    await loadDashboard();
  });
}

export async function completeBooking(bookingId, triggerBtn) {
  return runLockedAction(`complete:${bookingId}`, triggerBtn, async () => {
    const msg = document.getElementById("bookingActionMsg");
    const res = await fetch(`/api/me/bookings/${encodeURIComponent(bookingId)}/complete`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const data = await res.json().catch(() => ({}));
    msg.innerHTML = res.ok
      ? `<span class="ok">Corrida ${escapeHtml(bookingId)} CONCLUÍDA e creditada na sua Carteira!</span>`
      : `<span class="err">${escapeHtml(data.error || "Falha ao concluir corrida.")}</span>`;
    await loadDashboard();
    if (res.ok && state.walletLoadedOnce) await loadWalletSummary();
  });
}

export async function cancelDriverBooking(bookingId, isInterruptInProgress, triggerBtn) {
  let reason = "driver_cancelled_from_panel";
  if (isInterruptInProgress) {
    const entered = window.openridePromptModal
      ? await window.openridePromptModal({
          title: "Interromper corrida em andamento",
          message: `Informe obrigatoriamente o motivo da interrupção da corrida ${bookingId} (mínimo 5 caracteres — ficará registrado para segurança de ambos):`,
          inputLabel: "Motivo da interrupção",
          placeholder: "Ex.: Problema mecânico no veículo",
          confirmLabel: "Interromper corrida",
          cancelLabel: "Voltar",
          danger: true,
          minLength: 5,
        })
      : window.prompt(
          `Interrupção de corrida EM ANDAMENTO (${bookingId}). Informe obrigatoriamente o motivo (mín. 5 caracteres):`,
        );
    if (entered === null || entered.trim().length < 5) {
      if (entered !== null && window.openrideToast) {
        window.openrideToast("Informe um motivo válido (mínimo 5 caracteres) para interromper.", "error");
      }
      return;
    }
    reason = entered.trim();
  } else {
    const confirmed = window.openrideConfirmModal
      ? await window.openrideConfirmModal({
          title: "Confirmar cancelamento da corrida",
          message:
            `Tem certeza que deseja cancelar a corrida ${bookingId}? O passageiro será avisado. (No modo Pagar no Embarque via Pix Direto, nenhum valor foi cobrado pelo site; no modo pré-pago via API Pix, o estorno de 100% é disparado automaticamente.)`,
          confirmLabel: "Sim, cancelar corrida",
          cancelLabel: "Voltar e manter corrida",
          danger: true,
        })
      : window.confirm(`Tem certeza que deseja cancelar a corrida ${bookingId}?`);
    if (!confirmed) return;
  }

  return runLockedAction(`cancel:${bookingId}`, triggerBtn, async () => {
    const msg = document.getElementById("bookingActionMsg");
    const res = await fetch(`/api/me/bookings/${encodeURIComponent(bookingId)}/cancel`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        reason,
        lat: state.lastDriverCoords?.lat,
        lng: state.lastDriverCoords?.lng,
      }),
    });
    const data = await res.json().catch(() => ({}));
    msg.innerHTML = res.ok
      ? `<span class="ok">${escapeHtml(data.response?.explanation || "Corrida cancelada.")}</span>`
      : `<span class="err">${escapeHtml(data.error || "Falha ao cancelar.")}</span>`;
    await loadDashboard();
  });
}

export async function openDriverChat(bookingId) {
  state.activeChatBookingId = bookingId;
  state.driverChatMessagesCache = [];
  document.getElementById("driverChatTitle").textContent = `Reserva ${bookingId}`;
  const dlg = document.getElementById("driverChatDialog");
  if (dlg && typeof dlg.showModal === "function") dlg.showModal();
  await loadDriverChatMessages(bookingId);
}

export function closeDriverChat() {
  const dlg = document.getElementById("driverChatDialog");
  if (dlg && dlg.open) dlg.close();
  state.activeChatBookingId = null;
}

export function renderDriverChatMessages() {
  const box = document.getElementById("driverChatMessages");
  if (!box) return;
  if (state.driverChatMessagesCache.length === 0) {
    box.innerHTML = `<div class="muted" style="font-size:0.82rem;">Nenhuma mensagem ainda nesta corrida.</div>`;
    return;
  }
  box.innerHTML = state.driverChatMessagesCache
    .map((m) => {
      const cls = m.senderRole === "driver" ? "me" : "other";
      const ts = new Date(m.createdAtIso).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
      return `<div class="chat-msg ${cls}">
        <div style="font-size:0.72rem;color:var(--muted);margin-bottom:2px;"><strong>${escapeHtml(m.senderName)}</strong> · ${escapeHtml(ts)}</div>
        <div>${escapeHtml(m.body)}</div>
      </div>`;
    })
    .join("");
  box.scrollTop = box.scrollHeight;
}

export async function loadDriverChatMessages(bookingId) {
  try {
    const res = await fetch(`/api/me/bookings/${encodeURIComponent(bookingId)}/chat`, {
      credentials: "same-origin",
    });
    if (!res.ok) return;
    const data = await res.json();
    state.driverChatMessagesCache = data.messages || [];
    renderDriverChatMessages();
  } catch {
    // ignore
  }
}

export async function submitDriverPassengerRecommendation(bookingId) {
  const ratingStr = window.openridePromptModal
    ? await window.openridePromptModal({
        title: "Recomendação anônima sobre o passageiro",
        message: `Informe uma nota de 1 a 5 para a corrida ${bookingId}:`,
        inputLabel: "Nota (1 a 5)",
        inputType: "number",
        defaultValue: "5",
        confirmLabel: "Continuar",
        cancelLabel: "Cancelar",
        minLength: 1,
      })
    : window.prompt(`Recomendação ANÔNIMA sobre o passageiro da corrida ${bookingId} — informe uma nota de 1 a 5:`, "5");
  if (ratingStr === null || !ratingStr.trim()) return;
  const rating = Number(ratingStr);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    if (window.openrideToast) window.openrideToast("Nota inválida (use 1 a 5).", "error");
    return;
  }
  const comment = window.openridePromptModal
    ? await window.openridePromptModal({
        title: "Comentário anônimo",
        message: "Escreva um breve comentário (passará por moderação antes de ser publicado):",
        inputLabel: "Comentário (mínimo 4 caracteres)",
        placeholder: "Ex.: Passageiro pontual e educado",
        confirmLabel: "Enviar recomendação",
        cancelLabel: "Cancelar",
        minLength: 4,
      })
    : window.prompt("Escreva um breve comentário anônimo (será aprovado por um administrador antes de ser publicado):");
  if (comment === null || comment.trim().length < 4) {
    if (comment !== null && window.openrideToast) {
      window.openrideToast("Comentário muito curto (mín. 4 caracteres).", "error");
    }
    return;
  }
  try {
    const res = await fetch(`/api/me/bookings/${encodeURIComponent(bookingId)}/recommendation`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rating, comment: comment.trim() }),
    });
    const data = await res.json().catch(() => ({}));
    if (window.openrideToast) {
      window.openrideToast(
        res.ok ? (data.message || "Recomendação anônima enviada para moderação!") : (data.error || "Falha ao enviar."),
        res.ok ? "success" : "error",
      );
    }
  } catch {
    if (window.openrideToast) window.openrideToast("Erro de rede ao enviar recomendação.", "error");
  }
}

export async function retryRefund(bookingId, triggerBtn) {
  return runLockedAction(`refund:${bookingId}`, triggerBtn, async () => {
    const msg = document.getElementById("bookingActionMsg");
    const res = await fetch(`/api/me/bookings/${encodeURIComponent(bookingId)}/retry-refund`, {
      method: "POST",
      credentials: "same-origin",
    });
    const data = await res.json().catch(() => ({}));
    msg.innerHTML = res.ok
      ? `<span class="ok">Estorno Pix reprocessado com sucesso!</span>`
      : `<span class="err">${escapeHtml(data.error || "Ainda não foi possível concluir o estorno.")}</span>`;
    await loadDashboard();
  });
}

export async function blockWindow() {
  const endpoint =
    state.authMode === "cookie"
      ? "/api/me/block"
      : `/api/driver/${encodeURIComponent(state.activeDriverId)}/block`;
  const headers = { "Content-Type": "application/json" };
  if (state.authMode === "legacy-token") headers.Authorization = `Bearer ${state.legacyToken}`;

  const rawStart = document.getElementById("blkStart").value.trim();
  const rawEnd = document.getElementById("blkEnd").value.trim();
  const startDate = new Date(rawStart);
  const endDate = new Date(rawEnd);
  if (Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime()) || startDate >= endDate) {
    document.getElementById("blockMsg").innerHTML = `<span class="err">Informe um horário de início e fim válidos (início antes do fim).</span>`;
    return;
  }

  const res = await fetch(endpoint, {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: JSON.stringify({
      startAtIso: startDate.toISOString(),
      endAtIso: endDate.toISOString(),
      reason: "folga_manual",
    }),
  });
  const data = await res.json();
  document.getElementById("blockMsg").innerHTML = res.ok
    ? `<span class="ok">Horário bloqueado na sua agenda!</span>`
    : `<span class="err">${escapeHtml(data.reason || data.error || "Erro ao bloquear.")}</span>`;
  await loadDashboard();
}

export async function loadOpenRequests() {
  if (state.authMode !== "cookie") return;
  const list = document.getElementById("openRequestsList");
  if (!list) return;
  const highlightedReqId = new URLSearchParams(location.search).get("request");
  try {
    const res = await fetch("/api/me/open-requests", { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    const items = data.openRequests || [];
    state.openRequestsById = new Map(items.map((r) => [r.requestId, r]));
    if (items.length === 0) {
      list.innerHTML = highlightedReqId
        ? "Nenhum pedido aberto no momento (o pedido do link pode já ter sido fechado)."
        : "Nenhum pedido aberto ou proposta direta no momento.";
      return;
    }
    const anchorSourceLabels = {
      active_ride_dropoff: "ponto final da sua corrida atual",
      live_gps: "seu GPS atual",
      custom_center: "seu ponto central",
      base_location: "sua região base",
    };
    list.innerHTML = items
      .map((r) => {
        const isDirect = r.visibility === "direct_only";
        const isTrustedNet = r.visibility === "trusted_network";
        const minBrl = (r.minPriceCents / 100).toFixed(2);
        const maxBrl = (r.maxPriceCents / 100).toFixed(2);
        const floorBrl = (r.driverMinFloorCents / 100).toFixed(2).replace(".", ",");
        const anchorDesc =
          r.anchorSource === "custom_center" && r.anchorLabel
            ? `ponto central (${r.anchorLabel})`
            : anchorSourceLabels[r.anchorSource] || "sua posição";
        const radarBadgePrefix = r.anchorSource === "custom_center" ? "🎯 " : "✓ ";
        const directPill = isDirect
          ? `<span class="or-direct-badge">⭐ Proposta Direta Exclusiva</span>`
          : isTrustedNet
            ? `<span class="pill" style="font-size:0.72rem;">🤝 Rede de Indicação</span>`
            : "";
        const prefParts = [];
        if (r.preferredVehicleClass) prefParts.push(r.preferredVehicleClass.toUpperCase());
        if (r.preferredVehicleModel) prefParts.push(r.preferredVehicleModel);
        if (Array.isArray(r.preferredFeatures) && r.preferredFeatures.length > 0) {
          prefParts.push(r.preferredFeatures.join(", "));
        }
        const vehPrefBadge =
          prefParts.length > 0
            ? `<div class="muted" style="font-size:0.8rem;margin-top:2px;color:var(--accent);">🚘 Preferência: ${escapeHtml(prefParts.join(" · "))}${r.allowOtherVehiclesInRadius === false ? " (estrito)" : ""}</div>`
            : "";
        const pp = r.passengerProfile || null;
        const paxVerifiedBadge = pp?.verifiedAccount
          ? `<span class="pill" style="font-size:0.7rem;">✓ ${pp.authProvider === "google" ? "Google" : "E-mail Verificado"}</span>`
          : "";
        const paxRatingTxt =
          pp && pp.approvedRatingAvg
            ? ` · ★ ${Number(pp.approvedRatingAvg).toFixed(1)} (${pp.approvedRecommendationsCount} rec.)`
            : "";
        const paxCountTxt =
          pp && typeof pp.totalRequestedRides === "number"
            ? ` (${pp.totalRequestedRides} ${pp.totalRequestedRides === 1 ? "corrida pedida" : "corridas pedidas"} · ${pp.completedRidesCount || 0} concluídas${paxRatingTxt})`
            : typeof r.passengerRequestedRidesCount === "number" && r.passengerRequestedRidesCount > 0
              ? ` (${r.passengerRequestedRidesCount} ${r.passengerRequestedRidesCount === 1 ? "viagem solicitada" : "viagens solicitadas"})`
              : "";
        const paxRecsHtml =
          pp && Array.isArray(pp.anonymousRecommendations) && pp.anonymousRecommendations.length > 0
            ? `<details style="margin-top:4px;font-size:0.79rem;"><summary style="cursor:pointer;color:var(--accent);font-weight:600;">⭐ Ver ${pp.anonymousRecommendations.length} recomendação(ões) anônima(s) sobre o passageiro</summary><div style="margin-top:4px;display:grid;gap:4px;">${pp.anonymousRecommendations
                .map(
                  (rec) =>
                    `<div style="padding:5px 8px;border:1px solid var(--border);border-radius:6px;background:var(--bg);"><strong>${"★".repeat(Math.max(1, Math.min(5, rec.rating || 5)))}</strong> ${escapeHtml(rec.comment)}</div>`,
                )
                .join("")}</div></details>`
            : "";
        const radiusPill = r.withinAlertRadius
          ? `<span class="pill" style="font-size:0.72rem;">${radarBadgePrefix}No seu raio (${r.deadheadKm.toFixed(1).replace(".", ",")} km de ${escapeHtml(anchorDesc)})</span>`
          : `<span class="pill demo" style="font-size:0.72rem;">${r.deadheadKm.toFixed(1).replace(".", ",")} km de ${escapeHtml(anchorDesc)}</span>`;
        const marginBadge = r.belowFloor
          ? `<div style="margin-top:4px;color:var(--amber);font-size:0.82rem;font-weight:600;">⚠ ${escapeHtml(r.floorWarning || `Abaixo do seu piso estimado (R$ ${floorBrl}) — você decide se aceita.`)}</div>`
          : `<div style="margin-top:4px;color:var(--green);font-size:0.82rem;font-weight:600;">✓ Dentro do seu piso (piso estimado R$ ${floorBrl})</div>`;
        const conflictBadge = r.hasScheduleConflict
          ? `<div style="margin-top:4px;color:var(--err, #f87171);font-size:0.82rem;font-weight:600;">⚠ Conflito com um horário já ocupado na sua agenda.</div>`
          : "";
        const reqIdEsc = escapeHtml(r.requestId);
        const isHighlighted = highlightedReqId && r.requestId === highlightedReqId;
        const highlightStyle = isHighlighted
          ? "border:2px solid var(--green);box-shadow:0 0 0 3px rgba(52,211,153,0.22);"
          : isDirect
            ? "border:1.5px solid rgba(245,158,11,0.6);"
            : "";
        const declineBtn = isDirect
          ? `<button type="button" class="danger small" data-openreq-action="decline" data-req-id="${reqIdEsc}">Recusar Proposta</button>`
          : `<button type="button" class="secondary small" data-openreq-action="decline" data-req-id="${reqIdEsc}">Indisponível / Passar</button>`;
        const roleBadgeMap = {
          "mobility.passenger.private": "🚗 Corrida Particular",
          "roadside.tow_truck": "🚛 Guincho 24h",
          "logistics.delivery.moto": "🏍️ Entrega Moto",
          "logistics.delivery.bicycle": "🚲 Entrega Bike",
          "logistics.delivery.car": "📦 Entrega Carro",
          "logistics.freight.light": "🚚 Frete Leve",
          "logistics.moving.heavy": "🚛 Mudança Baú",
        };
        const reqRole = r.serviceRole || "mobility.passenger.private";
        const servicePill = `<span class="or-code-pill">${escapeHtml(roleBadgeMap[reqRole] || reqRole)}</span>`;
        const rp = r.rolePayload && typeof r.rolePayload === "object" ? r.rolePayload : null;
        const roleDetailsParts = [];
        if (rp) {
          const towWeight = rp.targetVehicleWeightKg ?? rp.vehicleWeightKg;
          if (towWeight) roleDetailsParts.push(`Peso: ${towWeight} kg`);
          if (rp.garageHeightCm) roleDetailsParts.push(`Garagem: ${rp.garageHeightCm} cm`);
          if (rp.wheelsLocked || rp.requiresWheelSkates) roleDetailsParts.push("Precisa patins");
          if (rp.needsWinch || rp.requiresWinch) roleDetailsParts.push("Precisa cabo/rampa");
          const pkgWeight = rp.parcelWeightKg ?? rp.packageWeightKg;
          if (pkgWeight) roleDetailsParts.push(`Pacote: ${pkgWeight} kg`);
          if (rp.requiresThermalBag || rp.requiresThermalBox) roleDetailsParts.push("Baú térmico");
          if (rp.fragile) roleDetailsParts.push("Frágil");
          if (rp.cargoWeightKg) roleDetailsParts.push(`Carga: ~${rp.cargoWeightKg} kg`);
          if ((Number(rp.helpersRequested) > 0) || rp.needsHelper) roleDetailsParts.push("Com ajudante");
          if ((Number(rp.stairFlightsCount) > 0) || rp.hasStairs) roleDetailsParts.push("Com escadas");
          if (rp.itemSummary) roleDetailsParts.push(String(rp.itemSummary));
          if (rp.cargoSummary) roleDetailsParts.push(String(rp.cargoSummary));
        }
        const rolePayloadBadge =
          roleDetailsParts.length > 0
            ? `<div class="muted" style="font-size:0.8rem;margin-top:3px;color:var(--accent);">📋 Detalhes do serviço: ${escapeHtml(roleDetailsParts.join(" · "))}</div>`
            : "";
        return `
          <div class="slot" id="openReq-${reqIdEsc}" style="flex-direction:column;align-items:stretch;gap:8px;${highlightStyle}">
            <div>
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                <strong>${servicePill} ${escapeHtml(r.pickup.zoneLabel)} → ${escapeHtml(r.dropoff.zoneLabel)}</strong>
                <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                  ${directPill}
                  ${radiusPill}
                  <span class="pill">R$ ${escapeHtml(minBrl.replace(".", ","))} – R$ ${escapeHtml(maxBrl.replace(".", ","))}</span>
                </div>
              </div>
              ${rolePayloadBadge}
              <div class="muted" style="font-size:0.82rem;margin-top:3px;">
                Passageiro: <strong>${escapeHtml(r.passengerName)}</strong> ${paxVerifiedBadge}${escapeHtml(paxCountTxt)} · ${r.estimatedDistanceKm.toFixed(2).replace(".", ",")} km · ~${r.estimatedDurationMin} min · ${escapeHtml(formatLocalPtBr(r.scheduledAtIso))}
              </div>
              ${paxRecsHtml}
              ${vehPrefBadge}
              ${r.notes ? `<div class="muted" style="font-size:0.81rem;margin-top:2px;">Obs.: ${escapeHtml(r.notes)}</div>` : ""}
              ${marginBadge}
              ${conflictBadge}
            </div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
              <label for="acceptFare-${reqIdEsc}" style="margin:0;font-size:0.82rem;">Aceitar por (R$):</label>
              <input id="acceptFare-${reqIdEsc}" type="number" step="0.50" min="${minBrl}" max="${maxBrl}" value="${maxBrl}" style="width:120px;margin:0;" />
              <button type="button" class="green small" data-openreq-action="accept" data-req-id="${reqIdEsc}">${isDirect ? "Aceitar Proposta Direta" : "Aceitar Corrida Primeiro"}</button>
              <button type="button" class="secondary small" data-openreq-action="handoff" data-req-id="${reqIdEsc}">🤝 Repassar</button>
              ${declineBtn}
            </div>
          </div>
        `;
      })
      .join("");
    if (highlightedReqId) {
      const target = document.getElementById(`openReq-${highlightedReqId}`);
      if (target) target.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  } catch {
    // ignore transient fetch errors
  }
}

export async function acceptOpenRequest(requestId, triggerBtn) {
  return runLockedAction(`accept:${requestId}`, triggerBtn, async () => {
    const msg = document.getElementById("openRequestsMsg");
    const fareInput = document.getElementById(`acceptFare-${requestId}`);
    const acceptedFareCents = Math.round(Number(fareInput?.value || 0) * 100);
    if (!Number.isSafeInteger(acceptedFareCents) || acceptedFareCents <= 0) {
      msg.innerHTML = `<span class="err">Informe um valor válido dentro da faixa.</span>`;
      return;
    }
    msg.textContent = "Confirmando corrida...";
    const res = await fetch(`/api/me/open-requests/${encodeURIComponent(requestId)}/accept`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ acceptedFareCents }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.ok) {
      const contactNote = data.passengerContact ? ` · Contato: ${escapeHtml(data.passengerContact)}` : "";
      const navHtml = data.navigationLinks
        ? `<div class="or-maps-links-row">
            <a class="or-maps-link-btn" href="${escapeHtml(data.navigationLinks.pickupNavigationUrl)}" target="_blank" rel="noopener">📍 Ir até Embarque / GPS (Maps ↗)</a>
            <a class="or-maps-link-btn primary-route" href="${escapeHtml(data.navigationLinks.fullRouteUrl)}" target="_blank" rel="noopener">🗺️ Rota Completa A → B (Maps ↗)</a>
          </div>`
        : "";
      msg.innerHTML = `<span class="ok">Corrida ${escapeHtml(data.bookingId)} aceita (Embarque ${escapeHtml(data.boardingCode)}) por R$ ${(data.acceptedFareCents / 100).toFixed(2).replace(".", ",")}${contactNote}</span>${navHtml}`;
      if (window.openrideToast) window.openrideToast(`Corrida aceita! Embarque ${data.boardingCode}`, "success");
      await loadDashboard();
    } else {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível aceitar este pedido.")}</span>`;
      await loadOpenRequests();
    }
  });
}

export async function declineDirectRequest(requestId, triggerBtn) {
  return runLockedAction(`decline:${requestId}`, triggerBtn, async () => {
    const msg = document.getElementById("openRequestsMsg");
    const res = await fetch(`/api/me/open-requests/${encodeURIComponent(requestId)}/decline`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "Indisponível para este horário/valor no momento." }),
    });
    const data = await res.json().catch(() => ({}));
    msg.innerHTML = res.ok
      ? `<span class="ok">${escapeHtml(
          data.request?.status === "DECLINED"
            ? "Proposta direta recusada. O passageiro foi avisado e pode abrir o pedido para outros motoristas da região."
            : "Solicitação dispensada. O passageiro teve a contagem de motoristas aguardando atualizada em tempo real.",
        )}</span>`
      : `<span class="err">${escapeHtml(data.error || "Erro ao dispensar solicitação.")}</span>`;
    await loadOpenRequests();
  });
}

export async function unblockWindow(slotId, triggerBtn) {
  return runLockedAction(`unblock:${slotId}`, triggerBtn, async () => {
    const msg = document.getElementById("blockMsg");
    const res = await fetch(`/api/me/block/${encodeURIComponent(slotId)}`, {
      method: "DELETE",
      credentials: "same-origin",
    });
    const data = await res.json().catch(() => ({}));
    msg.innerHTML = res.ok
      ? `<span class="ok">Bloqueio removido — horário liberado na agenda!</span>`
      : `<span class="err">${escapeHtml(data.error || "Erro ao remover bloqueio.")}</span>`;
    await loadDashboard();
  });
}

export function renderManualHandoffList(queryText = "") {
  const listEl = document.getElementById("manualHandoffContactsList");
  if (!listEl) return;
  const q = String(queryText || "").trim().toLowerCase();
  const peers = (state.trustedPeers || []).filter((p) => {
    if (!q) return true;
    return `${p.displayName || ""} ${p.agentId || ""}`.toLowerCase().includes(q);
  });
  const contacts = (state.partnerContacts || []).filter((c) => {
    if (!q) return true;
    return `${c.displayName || ""} ${c.category || ""} ${c.notes || ""} ${c.phoneMasked || ""} ${c.phoneE164 || ""}`
      .toLowerCase()
      .includes(q);
  });

  if (peers.length === 0 && contacts.length === 0) {
    listEl.innerHTML = q
      ? `<div class="muted" style="font-size:0.84rem;">Nenhum parceiro ou contato encontrado para "<strong>${escapeHtml(queryText)}</strong>".</div>`
      : `<div class="notice-box" style="font-size:0.84rem;">Você ainda não cadastrou parceiros de confiança nem contatos privados. Clique em <strong>+ Gerenciar Meus Contatos Parceiros</strong> abaixo para cadastrar colegas no seu cofre privado cifrado.</div>`;
    return;
  }

  const parts = [];
  if (peers.length > 0) {
    parts.push(`<div class="muted" style="font-size:0.75rem;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;">Parceiros na Rede OpenRide</div>`);
    for (const p of peers) {
      parts.push(`
        <div class="slot" style="margin:0;">
          <div>
            <strong>${escapeHtml(p.displayName)}</strong>
            <div class="muted" style="font-size:0.76rem;">Rede OpenRide · <code>${escapeHtml(p.agentId)}</code></div>
          </div>
          <button type="button" class="green small" style="margin:0;width:auto;" data-handoff-action="network" data-driver-id="${escapeHtml(p.agentId)}">🤝 Repassar no App</button>
        </div>`);
    }
  }
  if (contacts.length > 0) {
    parts.push(`<div class="muted" style="font-size:0.75rem;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;margin-top:4px;">Meus Contatos Privados (Banco Cifrado)</div>`);
    for (const c of contacts) {
      const cat = c.category ? ` · ${escapeHtml(c.category)}` : "";
      const notes = c.notes ? `<div class="muted" style="font-size:0.74rem;">${escapeHtml(c.notes)}</div>` : "";
      parts.push(`
        <div class="slot" style="margin:0;">
          <div>
            <strong>${escapeHtml(c.displayName)}</strong>
            <div class="muted" style="font-size:0.76rem;"><code>${escapeHtml(c.phoneMasked || c.phoneE164)}</code>${cat}</div>
            ${notes}
          </div>
          <button type="button" class="secondary small" style="margin:0;width:auto;" data-handoff-action="contact" data-contact-id="${escapeHtml(c.contactId)}">📲 Repassar WhatsApp</button>
        </div>`);
    }
  }
  listEl.innerHTML = parts.join("");
}

export async function openManualHandoffModal(requestId) {
  state.activeHandoffRequestId = requestId;
  const req = state.openRequestsById.get(requestId);
  const summaryEl = document.getElementById("manualHandoffSummary");
  const searchEl = document.getElementById("manualHandoffSearchInput");
  const resBox = document.getElementById("manualHandoffResultBox");
  const msgEl = document.getElementById("manualHandoffMsg");
  if (searchEl) searchEl.value = "";
  if (resBox) {
    resBox.classList.add("hidden");
    resBox.innerHTML = "";
  }
  if (msgEl) msgEl.textContent = "";
  if (summaryEl) {
    if (req) {
      const minBrl = (req.minPriceCents / 100).toFixed(2).replace(".", ",");
      const maxBrl = (req.maxPriceCents / 100).toFixed(2).replace(".", ",");
      summaryEl.innerHTML = `<strong>${escapeHtml(req.pickup.zoneLabel)} → ${escapeHtml(req.dropoff.zoneLabel)}</strong> · Faixa: <strong>R$ ${minBrl} – R$ ${maxBrl}</strong><div class="muted" style="font-size:0.76rem;margin-top:3px;">🔒 Proteção LGPD: o telefone do cliente nunca é exposto antes do aceite formal (com placa obrigatória).</div>`;
    } else {
      summaryEl.textContent = `Pedido ${requestId}`;
    }
  }

  const dlg = document.getElementById("manualHandoffDialog");
  if (dlg && typeof dlg.showModal === "function") dlg.showModal();
  await Promise.allSettled([
    (state.trustedPeers || []).length === 0 ? loadPeers() : Promise.resolve(),
    (state.partnerContacts || []).length === 0 ? loadPartnerContacts() : Promise.resolve(),
  ]);
  renderManualHandoffList("");
  searchEl?.focus();
}

export function closeManualHandoffModal() {
  const dlg = document.getElementById("manualHandoffDialog");
  if (dlg && dlg.open) dlg.close();
  state.activeHandoffRequestId = null;
}

export async function executeManualHandoffToDriver(targetDriverId, triggerBtn) {
  const requestId = state.activeHandoffRequestId;
  if (!requestId || !targetDriverId) return;
  return runLockedAction(`handoff-net:${requestId}:${targetDriverId}`, triggerBtn, async () => {
    const msgEl = document.getElementById("manualHandoffMsg");
    if (msgEl) msgEl.textContent = "Repassando pedido para o parceiro na rede OpenRide...";
    const res = await fetch(`/api/me/open-requests/${encodeURIComponent(requestId)}/handoff`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targetDriverId }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
      if (msgEl) msgEl.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível repassar.")}</span>`;
      return;
    }
    if (window.openrideToast) {
      window.openrideToast(`Pedido repassado para ${data.targetDisplayName}!`, "success");
    }
    const boardMsg = document.getElementById("openRequestsMsg");
    if (boardMsg) {
      boardMsg.innerHTML = `<span class="ok">🤝 Pedido repassado para <strong>${escapeHtml(data.targetDisplayName)}</strong> (notificado imediatamente).</span>`;
    }
    closeManualHandoffModal();
    await loadOpenRequests();
  });
}

let lastPrivateHandoffShareText = "";

export function copyLastPrivateHandoffText() {
  if (!lastPrivateHandoffShareText) return;
  if (window.openrideCopyText) {
    window.openrideCopyText(lastPrivateHandoffShareText, "Texto de repasse copiado!");
  }
}

export async function executeManualHandoffToContact(contactId, triggerBtn) {
  const requestId = state.activeHandoffRequestId;
  if (!requestId || !contactId) return;
  return runLockedAction(`handoff-contact:${requestId}:${contactId}`, triggerBtn, async () => {
    const msgEl = document.getElementById("manualHandoffMsg");
    const resBox = document.getElementById("manualHandoffResultBox");
    if (msgEl) msgEl.textContent = "Preparando repasse seguro (LGPD)...";
    const res = await fetch(`/api/me/open-requests/${encodeURIComponent(requestId)}/handoff`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ contactId }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
      if (msgEl) msgEl.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível gerar repasse.")}</span>`;
      return;
    }
    lastPrivateHandoffShareText = String(data.shareText || "");
    if (msgEl) msgEl.innerHTML = `<span class="ok">✓ Repasse pronto para <strong>${escapeHtml(data.contact?.displayName || "contato")}</strong>!</span>`;
    if (resBox) {
      resBox.innerHTML = `
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
          <a class="btn green small" style="margin:0;width:auto;" href="${escapeHtml(data.whatsappUrl)}" target="_blank" rel="noopener">📲 Abrir no WhatsApp para ${escapeHtml(data.contact?.displayName || "Parceiro")} ↗</a>
          <button type="button" class="secondary small" style="margin:0;width:auto;" data-action="copyLastPrivateHandoffText">📋 Copiar Mensagem</button>
        </div>
        <pre class="or-json-viewer" style="max-height:140px;white-space:pre-wrap;font-size:0.78rem;margin:0;">${escapeHtml(lastPrivateHandoffShareText)}</pre>
      `;
      resBox.classList.remove("hidden");
    }
  });
}

export function initRidesChatListeners() {
  document.getElementById("manualHandoffSearchInput")?.addEventListener("input", (ev) => {
    renderManualHandoffList(ev.target?.value || "");
  });
  document.getElementById("driverChatForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeChatBookingId) return;
    const input = document.getElementById("driverChatInput");
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    const res = await fetch(`/api/me/bookings/${encodeURIComponent(state.activeChatBookingId)}/chat`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    const data = await res.json();
    if (res.ok && data.message) {
      if (!state.driverChatMessagesCache.some((m) => m.messageId === data.message.messageId)) {
        state.driverChatMessagesCache.push(data.message);
        renderDriverChatMessages();
      }
    } else if (window.openrideToast) {
      window.openrideToast(data.error || "Erro ao enviar mensagem.", "error");
    }
  });
}
