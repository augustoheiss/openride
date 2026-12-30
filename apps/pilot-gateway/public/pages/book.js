const pathParts = location.pathname.split("/").filter(Boolean);
let activeDriverId = pathParts[0] === "book" && pathParts[1] ? pathParts[1] : null;
let bookingMode = "open";
let availableDrivers = [];
let selectedPickup = null;
let selectedDropoff = null;
let currentOffer = null;
let currentReceipt = null;
let currentDriverVehicle = null;
let currentDriverAvatarUrl = null;
let currentDriverCompletedRides = 0;
let currentLiveStatus = null;
let prevLiveStatus = null;
let currentCancelToken = null;
let currentBoardingPin = null;
let currentShareTrackingUrl = null;
let passengerSafetyRecorderCtrl = null;
let passengerRidesCache = [];
let passengerOpenRequestsCache = [];
let currentOpenRequest = null;
let currentOpenRequestToken = null;
let openRequestEvt = null;
let openRequestWaitTimer = null;
let openRequestPollTimer = null;
let userEditedPrice = false;
let currentPassengerId = "guest_web";
let pendingPaxResetToken = null;
let loggedInPassenger = null;
let passengerRequestedRidesCount = 0;
let requirePassengerAuthFlag = false;
let googleOAuthEnabledFlag = false;
let lastPassengerCoords = null;
let chatMessagesCache = [];
const debounceTimers = { pickup: null, dropoff: null };
const geocodeAborts = { pickup: null, dropoff: null };
const geocodeSeq = { pickup: 0, dropoff: 0 };

// Interactive route preview map (Leaflet + keyless OSM tiles + OSRM road geometry)
let routeMap = null;
let routeLayerGroup = null;
let routePreviewSeq = 0;
let lastRouteCoordinates = null;

// Live tracking map after booking confirmation
let liveRideMap = null;
let liveBaseLayer = null;
let liveBreadcrumbLine = null;
let liveCarMarker = null;
let livePassengerGpsLayer = null;
let passengerGpsWatchId = null;
let liveBookingEvt = null;

function pad2(n) {
  return String(n).padStart(2, "0");
}

function toDatetimeLocalValue(date) {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}T${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

function syncScheduleIsoToLocal(iso) {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return;
  document.getElementById("scheduledAt").value = dt.toISOString();
  document.getElementById("scheduledAtLocal").value = toDatetimeLocalValue(dt);
}

function syncScheduleLocalToIso() {
  const val = document.getElementById("scheduledAtLocal").value;
  if (!val) return;
  const dt = new Date(val);
  if (!Number.isNaN(dt.getTime())) {
    document.getElementById("scheduledAt").value = dt.toISOString();
  }
}

function setQuickSchedule(preset) {
  const now = new Date();
  if (preset === "plus20m") {
    now.setMinutes(now.getMinutes() + 20);
  } else if (preset === "plus2h") {
    now.setHours(now.getHours() + 2);
  } else if (preset === "tomorrow8") {
    now.setDate(now.getDate() + 1);
    now.setHours(8, 0, 0, 0);
  }
  syncScheduleIsoToLocal(now.toISOString());
}

function initSchedulePicker() {
  const defaultDt = new Date(Date.now() + 30 * 60_000);
  syncScheduleIsoToLocal(defaultDt.toISOString());
  document.getElementById("scheduledAtLocal").addEventListener("change", syncScheduleLocalToIso);
}

function deriveBoardingCode(bookingId) {
  const clean = String(bookingId || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  const suffix = clean.slice(-4) || "OPEN";
  return `#${suffix}`;
}

function makeCarIcon() {
  return L.divIcon({
    className: "",
    html: `<div class="car-badge" title="Motorista">🚗</div>`,
    iconSize: [34, 34],
    iconAnchor: [17, 17],
    popupAnchor: [0, -17],
  });
}

async function initLiveRideMap(pickup, dropoff) {
  if (!liveRideMap) {
    liveRideMap = L.map("liveRideMap", { zoomControl: true }).setView(
      [pickup?.lat ?? -23.5505, pickup?.lng ?? -46.6333],
      13,
    );
    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 19,
      attribution: "&copy; OpenStreetMap contributors",
    }).addTo(liveRideMap);
    liveBaseLayer = L.layerGroup().addTo(liveRideMap);
    livePassengerGpsLayer = L.layerGroup().addTo(liveRideMap);
  } else {
    liveBaseLayer.clearLayers();
    if (livePassengerGpsLayer) livePassengerGpsLayer.clearLayers();
    if (liveBreadcrumbLine) {
      liveRideMap.removeLayer(liveBreadcrumbLine);
      liveBreadcrumbLine = null;
    }
    if (liveCarMarker) {
      liveRideMap.removeLayer(liveCarMarker);
      liveCarMarker = null;
    }
  }
  setTimeout(() => liveRideMap && liveRideMap.invalidateSize(), 80);

  if (pickup) {
    L.marker([pickup.lat, pickup.lng], { icon: makePinIcon("A", "#10b981") })
      .bindPopup(`<strong>Embarque (A)</strong><br/>${escapeHtml(pickup.label || pickup.zoneLabel || "Embarque")}`)
      .addTo(liveBaseLayer);
  }
  if (dropoff) {
    L.marker([dropoff.lat, dropoff.lng], { icon: makePinIcon("B", "#f59e0b") })
      .bindPopup(`<strong>Destino (B)</strong><br/>${escapeHtml(dropoff.label || dropoff.zoneLabel || "Destino")}`)
      .addTo(liveBaseLayer);
  }

  let coords = lastRouteCoordinates;
  if ((!coords || coords.length < 2) && pickup && dropoff) {
    try {
      const qs = new URLSearchParams({
        fromLat: String(pickup.lat),
        fromLng: String(pickup.lng),
        toLat: String(dropoff.lat),
        toLng: String(dropoff.lng),
      });
      const r = await fetch(`/api/public/route-preview?${qs.toString()}`);
      const d = await r.json();
      if (r.ok && Array.isArray(d.coordinates) && d.coordinates.length >= 2) {
        coords = d.coordinates;
      }
    } catch {
      // ignore
    }
  }

  if (coords && coords.length >= 2) {
    const line = L.polyline(coords, {
      color: "#38bdf8",
      weight: 5,
      opacity: 0.9,
    }).addTo(liveBaseLayer);
    liveRideMap.fitBounds(line.getBounds(), { padding: [36, 36] });
  } else if (pickup && dropoff) {
    liveRideMap.fitBounds(
      L.latLngBounds([
        [pickup.lat, pickup.lng],
        [dropoff.lat, dropoff.lng],
      ]),
      { padding: [36, 36] },
    );
  }
}

function renderLiveTrackingUpdate(snap) {
  if (snap.eventType === "nudge") {
    triggerPassengerMsnNudge(`👋 ${snap.fromName || "Motorista"} ${snap.message || "chamou sua atenção!"}`);
    return;
  }
  if (snap.eventType === "chat_message" && snap.message) {
    if (!chatMessagesCache.some((m) => m.messageId === snap.message.messageId)) {
      chatMessagesCache.push(snap.message);
      renderPassengerChatMessages();
      if (snap.message.senderRole === "driver") playPassengerMsnSound(false);
    }
    return;
  }
  const previous = currentLiveStatus;
  prevLiveStatus = previous;
  currentLiveStatus = snap.liveStatus || currentLiveStatus;
  if (snap.driverCompletedRidesCount !== undefined && snap.driverCompletedRidesCount !== null) {
    currentDriverCompletedRides = Number(snap.driverCompletedRidesCount || 0);
  }
  if (snap.driverVehicle && (snap.driverVehicle.model || snap.driverVehicle.color || snap.driverVehicle.plate || snap.driverVehicle.year)) {
    currentDriverVehicle = snap.driverVehicle;
    renderBoardingVehicleCheckCard();
    syncPixBoardingGateUi();
    updateSafetyDialogContent();
  }
  if (snap.driverAvatarUrl) {
    currentDriverAvatarUrl = snap.driverAvatarUrl;
    const avImg = document.getElementById("receiptDriverAvatar");
    if (avImg) {
      avImg.src = snap.driverAvatarUrl;
      avImg.classList.remove("hidden");
    }
  }

  // Bilateral payment confirmation & BYOK pre-auth live status badge (Wave 29)
  const payBadge = document.getElementById("paymentConfirmedLiveBadge");
  if (payBadge) {
    const payDone = Boolean(
      snap.paymentConfirmedByDriverAtIso ||
        snap.paymentStatus === "pay_on_pickup_confirmed" ||
        snap.paymentStatus === "paid_pix_api" ||
        snap.paymentStatus === "captured",
    );
    payBadge.textContent =
      snap.paymentStatus === "captured"
        ? "✅ Cobrança capturada no embarque direto na conta do motorista!"
        : "✅ Pagamento confirmado pelo motorista!";
    payBadge.classList.toggle("hidden", !payDone);
  }
  const preauthStatusEl = document.getElementById("byokPreauthStatusText");
  const preauthBtnEl = document.getElementById("byokPreauthCheckoutBtn");
  if (preauthStatusEl && snap.paymentMethod === "card_preauth_byok") {
    if (snap.paymentStatus === "preauth_held") {
      preauthStatusEl.textContent = "🔒 Limite pré-autorizado com sucesso! A cobrança só será capturada quando você informar o PIN no embarque.";
      preauthBtnEl?.classList.add("hidden");
    } else if (snap.paymentStatus === "captured") {
      preauthStatusEl.textContent = "✅ Pré-autorização capturada no embarque direto na conta do motorista.";
      preauthBtnEl?.classList.add("hidden");
    } else if (snap.paymentStatus === "voided") {
      preauthStatusEl.textContent = "🔓 Pré-autorização liberada (void) automaticamente no seu cartão/Google Pay.";
      preauthBtnEl?.classList.add("hidden");
    }
  }

  // Bilateral boarding status badge
  const boardingBtn = document.getElementById("confirmBoardingBtn");
  const boardingBadge = document.getElementById("boardingStatusBadge");
  if (boardingBtn && boardingBadge) {
    const paxOk = Boolean(snap.passengerBoardingConfirmedAtIso);
    const drvOk = Boolean(snap.driverBoardingConfirmedAtIso || snap.liveStatus === "IN_PROGRESS" || snap.liveStatus === "COMPLETED");
    if (paxOk) {
      boardingBtn.disabled = true;
      boardingBtn.textContent = "✓ Embarque Confirmado por Você";
      const gateChk = document.getElementById("pixBoardingConfirmCheck");
      if (gateChk && !gateChk.checked) {
        gateChk.checked = true;
        syncPixBoardingGateUi();
      }
    }
    if (paxOk && drvOk) {
      boardingBadge.innerHTML = `<span class="ok">✓ Embarque confirmado por ambos — Pix liberado no início da viagem com rastreio ativo!</span>`;
    } else if (paxOk) {
      boardingBadge.textContent = "✓ Você confirmou o embarque. Aguardando motorista iniciar a viagem no app.";
    } else if (drvOk) {
      boardingBadge.textContent = "Motorista marcou início da viagem — confirme também o embarque acima se já estiver no veículo.";
    }
  }

  const order = ["CONFIRMED", "EN_ROUTE_PICKUP", "ARRIVED_PICKUP", "IN_PROGRESS", "COMPLETED"];
  const currentIdx = order.indexOf(snap.liveStatus);
  const chips = document.querySelectorAll("#rideStepper .step-chip");
  chips.forEach((chip) => {
    chip.classList.remove("done", "active", "cancelled");
    const stepIdx = order.indexOf(chip.dataset.step);
    if (snap.liveStatus === "CANCELLED") {
      if (stepIdx === 0) chip.classList.add("cancelled");
    } else if (stepIdx < currentIdx) {
      chip.classList.add("done");
    } else if (stepIdx === currentIdx) {
      chip.classList.add(snap.liveStatus === "COMPLETED" ? "done" : "active");
    }
  });

  if (snap.boardingPin) {
    currentBoardingPin = snap.boardingPin;
    const pinEl = document.getElementById("boardingPinBadge");
    if (pinEl) pinEl.textContent = snap.boardingPin;
  }
  if (snap.shareTrackingUrl) {
    currentShareTrackingUrl = snap.shareTrackingUrl;
    document.getElementById("shareLiveLinkBtn")?.classList.remove("hidden");
  }

  const etaEl = document.getElementById("liveEtaBadge");
  if (etaEl) {
    if (snap.dynamicEta) {
      const targetTxt = snap.dynamicEta.target === "pickup" ? "até embarque" : "até destino";
      etaEl.textContent = `⏱ ~${snap.dynamicEta.etaMin} min (${formatBrl(snap.dynamicEta.distanceKm)} km ${targetTxt})`;
      etaEl.classList.remove("hidden");
    } else {
      etaEl.classList.add("hidden");
    }
  }

  const staleEl = document.getElementById("liveGpsStaleBanner");
  if (staleEl) staleEl.classList.toggle("hidden", !snap.gpsStaleWarning);

  const sosBanner = document.getElementById("liveSosBanner");
  const sosDetails = document.getElementById("liveSosDetails");
  if (sosBanner && sosDetails) {
    if (snap.sosAlert) {
      const who = snap.sosAlert.triggeredBy === "driver" ? "Motorista" : "Passageiro";
      sosDetails.textContent = `Acionado por ${who} às ${new Date(snap.sosAlert.triggeredAtIso).toLocaleTimeString("pt-BR")}. Gravações de segurança travadas em retenção legal.`;
      sosBanner.classList.remove("hidden");
    } else {
      sosBanner.classList.add("hidden");
    }
  }

  const banner = document.getElementById("liveStatusBanner");
  const speedTxt =
    snap.driverPosition && snap.driverPosition.speedKmh > 0
      ? ` · ${Math.round(snap.driverPosition.speedKmh)} km/h`
      : "";
  const statusMessages = {
    CONFIRMED: "Reserva confirmada — confira o carro e informe seu PIN ao embarcar.",
    EN_ROUTE_PICKUP: `Motorista a caminho do local de embarque (A)${speedTxt}.`,
    ARRIVED_PICKUP: "Motorista CHEGOU ao ponto de embarque (A)! Confira o veículo e informe seu PIN de 4 dígitos.",
    IN_PROGRESS: `Corrida EM ANDAMENTO — seguindo pela rota até o destino (B)${speedTxt}.`,
    COMPLETED: "Corrida CONCLUÍDA! Obrigado por viajar via OpenRide (0% taxa de plataforma).",
    CANCELLED: "Esta corrida foi cancelada.",
  };
  banner.textContent = statusMessages[snap.liveStatus] || snap.liveStatus;

  if (liveRideMap && Array.isArray(snap.breadcrumbs) && snap.breadcrumbs.length >= 2) {
    const coords = snap.breadcrumbs.map((b) => [b.lat, b.lng]);
    if (!liveBreadcrumbLine) {
      liveBreadcrumbLine = L.polyline(coords, { color: "#10b981", weight: 5, opacity: 0.92 }).addTo(liveRideMap);
    } else {
      liveBreadcrumbLine.setLatLngs(coords);
    }
  }

  const cancelBtn = document.getElementById("cancelRideBtn");
  if (
    snap.liveStatus === "IN_PROGRESS" ||
    snap.liveStatus === "COMPLETED" ||
    snap.liveStatus === "CANCELLED"
  ) {
    cancelBtn.disabled = true;
    cancelBtn.title = "Cancelamento bloqueado após início ou conclusão da corrida.";
  }

  // Show anonymous recommendation card once completed
  const recWrap = document.getElementById("recommendationWrap");
  if (recWrap) {
    recWrap.classList.toggle("hidden", snap.liveStatus !== "COMPLETED");
  }

  // Persistent Safety Shield when driver cancels mid-trip or en route!
  const midRideDriverCancel =
    snap.liveStatus === "CANCELLED" &&
    snap.cancelledBy === "driver" &&
    (Boolean(snap.terminatedEarlyReason) || previous === "IN_PROGRESS" || previous === "EN_ROUTE_PICKUP");
  const safetyAlertEl = document.getElementById("driverCancelSafetyAlert");
  const safetyDetailsEl = document.getElementById("driverCancelSafetyDetails");
  if (midRideDriverCancel && safetyAlertEl && safetyDetailsEl) {
    const reasonTxt = snap.terminatedEarlyReason || snap.cancelReason || "Motivo não especificado";
    const vehParts = currentDriverVehicle
      ? [currentDriverVehicle.model, currentDriverVehicle.year ? String(currentDriverVehicle.year) : null, currentDriverVehicle.color, currentDriverVehicle.plate].filter(Boolean)
      : [];
    safetyDetailsEl.innerHTML =
      `<div><strong>Motivo registrado pelo motorista:</strong> ${escapeHtml(reasonTxt)}</div>` +
      (vehParts.length > 0 ? `<div><strong>Veículo registrado:</strong> ${escapeHtml(vehParts.join(" · "))}</div>` : "");
    safetyAlertEl.classList.remove("hidden");
    // DO NOT wipe localStorage or kill passenger GPS during a mid-ride driver cancellation!
  } else if (snap.liveStatus === "COMPLETED" || snap.liveStatus === "CANCELLED") {
    clearActiveBookingFromStorage();
    if (liveBookingEvt) {
      liveBookingEvt.close();
      liveBookingEvt = null;
    }
    if (passengerGpsWatchId !== null) {
      navigator.geolocation.clearWatch(passengerGpsWatchId);
      passengerGpsWatchId = null;
    }
  }

  if (liveRideMap && snap.driverPosition) {
    const latlng = [snap.driverPosition.lat, snap.driverPosition.lng];
    const popupHtml = `<strong>${escapeHtml(snap.driverDisplayName || "Motorista")}</strong><br/>${escapeHtml(statusMessages[snap.liveStatus] || snap.liveStatus)}`;
    if (!liveCarMarker) {
      liveCarMarker = L.marker(latlng, { icon: makeCarIcon() })
        .bindPopup(popupHtml)
        .addTo(liveRideMap);
    } else {
      liveCarMarker.setLatLng(latlng);
      liveCarMarker.setPopupContent(popupHtml);
    }
  }
}

function dismissPersistentSafetyAlert() {
  const el = document.getElementById("driverCancelSafetyAlert");
  if (el) el.classList.add("hidden");
  clearActiveBookingFromStorage();
  if (liveBookingEvt) {
    liveBookingEvt.close();
    liveBookingEvt = null;
  }
  if (passengerGpsWatchId !== null) {
    navigator.geolocation.clearWatch(passengerGpsWatchId);
    passengerGpsWatchId = null;
  }
}

function connectLiveBookingStream(driverId, bookingId, token) {
  if (liveBookingEvt) {
    liveBookingEvt.close();
    liveBookingEvt = null;
  }
  const connPill = document.getElementById("liveConnPill");
  if (connPill) {
    connPill.className = "pill";
    connPill.innerHTML = `<span class="live-dot" aria-hidden="true"></span> Conectando ao vivo...`;
  }
  const baseUrl = `/api/public/booking-stream/${encodeURIComponent(driverId)}/${encodeURIComponent(bookingId)}`;
  // Prefer HttpOnly passenger cookie session (zero ?token= in URL) when authenticated!
  const url = loggedInPassenger || !token ? baseUrl : `${baseUrl}?token=${encodeURIComponent(token)}`;
  liveBookingEvt = new EventSource(url);
  liveBookingEvt.onopen = () => {
    if (connPill) {
      connPill.className = "pill";
      connPill.innerHTML = `<span class="live-dot" aria-hidden="true"></span> Acompanhamento Ao Vivo`;
    }
  };
  liveBookingEvt.onerror = () => {
    if (connPill && currentLiveStatus !== "COMPLETED" && currentLiveStatus !== "CANCELLED") {
      connPill.className = "pill demo";
      connPill.textContent = "Reconectando sinal ao vivo...";
    }
  };
  liveBookingEvt.onmessage = (e) => {
    try {
      const snap = JSON.parse(e.data);
      renderLiveTrackingUpdate(snap);
    } catch {
      // ignore malformed chunk
    }
  };
}

async function resyncActiveLiveBooking() {
  if (!currentReceipt || (!currentCancelToken && !loggedInPassenger)) return;
  if (currentLiveStatus === "COMPLETED" || currentLiveStatus === "CANCELLED") return;
  try {
    const res = await fetch(
      `/api/public/booking-status/${encodeURIComponent(currentReceipt.providerDriverId)}/${encodeURIComponent(currentReceipt.bookingId)}`,
      {
        credentials: "same-origin",
        headers: !loggedInPassenger && currentCancelToken ? { "x-openride-booking-token": currentCancelToken } : {},
      },
    );
    if (!res.ok) return;
    const snap = await res.json();
    renderLiveTrackingUpdate(snap);
  } catch {
    // ignore transient offline hiccup
  }
}

function ensureRouteMap() {
  const wrap = document.getElementById("routePreviewWrap");
  wrap.classList.remove("hidden");
  if (!routeMap) {
    routeMap = L.map("routeMap", { zoomControl: true }).setView([-23.5505, -46.6333], 12);
    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 19,
      attribution: "&copy; OpenStreetMap contributors",
    }).addTo(routeMap);
    routeLayerGroup = L.layerGroup().addTo(routeMap);
    routeMap.on("click", (ev) => {
      if (!ev?.latlng) return;
      const targetKind = !selectedPickup ? "pickup" : !selectedDropoff ? "dropoff" : null;
      if (targetKind) {
        resolvePointFromMapCoords(targetKind, ev.latlng.lat, ev.latlng.lng);
      }
    });
  }
  setTimeout(() => routeMap && routeMap.invalidateSize(), 60);
}

async function resolvePointFromMapCoords(kind, lat, lng) {
  const coordsQuery = `${Number(lat).toFixed(6)}, ${Number(lng).toFixed(6)}`;
  const badgeEl = document.getElementById(kind === "pickup" ? "pickupResolved" : "dropoffResolved");
  if (badgeEl) badgeEl.textContent = `Ajustando ponto (${Number(lat).toFixed(4)}, ${Number(lng).toFixed(4)})...`;
  try {
    const res = await fetch(`/api/public/geocode?q=${encodeURIComponent(coordsQuery)}`);
    const data = await res.json();
    if (data?.attribution) renderGeocodeAttribution(data.attribution);
    const resolved = (data.places || [])[0] || {
      lat,
      lng,
      label: `Ponto no mapa (${coordsQuery})`,
      zoneLabel: `Ponto (${Number(lat).toFixed(4)}, ${Number(lng).toFixed(4)})`,
      source: "direct-coords",
    };
    setSelectedPlace(kind, { ...resolved, lat: Number(lat), lng: Number(lng) });
  } catch {
    setSelectedPlace(kind, {
      lat: Number(lat),
      lng: Number(lng),
      label: `Ponto no mapa (${coordsQuery})`,
      zoneLabel: `Ponto (${Number(lat).toFixed(4)}, ${Number(lng).toFixed(4)})`,
      source: "direct-coords",
    });
  }
}

function renderGeocodeAttribution(attribution) {
  const el = document.getElementById("geocodeAttributionNote");
  if (!el || !attribution || !attribution.text) return;
  if (attribution.url && isSafeHttpsUrl(attribution.url)) {
    el.innerHTML = `<a href="${escapeHtml(attribution.url)}" target="_blank" rel="noopener noreferrer" style="color:var(--muted);text-decoration:underline;">${escapeHtml(attribution.text)}</a>`;
  } else {
    el.textContent = String(attribution.text);
  }
}

function makePinIcon(letter, bgColor) {
  return L.divIcon({
    className: "",
    html: `<div class="pin-badge" style="background:${bgColor};">${letter}</div>`,
    iconSize: [28, 28],
    iconAnchor: [14, 14],
    popupAnchor: [0, -14],
  });
}

async function updateRoutePreview() {
  if (!selectedPickup && !selectedDropoff) return;
  ensureRouteMap();
  routeLayerGroup.clearLayers();
  const badge = document.getElementById("routeSummaryBadge");

  if (selectedPickup) {
    const pickupMarker = L.marker([selectedPickup.lat, selectedPickup.lng], {
      icon: makePinIcon("A", "#10b981"),
      draggable: true,
    })
      .bindPopup(
        `<strong>Embarque (A)</strong><br/>${escapeHtml(selectedPickup.label || selectedPickup.zoneLabel)}<br/><span style="font-size:0.75rem;opacity:0.8;">Arraste para ajustar o portão</span>`,
      )
      .addTo(routeLayerGroup);
    pickupMarker.on("dragend", (ev) => {
      const pos = ev.target.getLatLng();
      resolvePointFromMapCoords("pickup", pos.lat, pos.lng);
    });
  }

  if (selectedDropoff) {
    const dropoffMarker = L.marker([selectedDropoff.lat, selectedDropoff.lng], {
      icon: makePinIcon("B", "#f59e0b"),
      draggable: true,
    })
      .bindPopup(
        `<strong>Destino (B)</strong><br/>${escapeHtml(selectedDropoff.label || selectedDropoff.zoneLabel)}<br/><span style="font-size:0.75rem;opacity:0.8;">Arraste para ajustar o ponto exato</span>`,
      )
      .addTo(routeLayerGroup);
    dropoffMarker.on("dragend", (ev) => {
      const pos = ev.target.getLatLng();
      resolvePointFromMapCoords("dropoff", pos.lat, pos.lng);
    });
  }

  if (selectedPickup && !selectedDropoff) {
    routeMap.setView([selectedPickup.lat, selectedPickup.lng], 15);
    badge.textContent = "Embarque marcado (A). Informe o destino (B) para ver a rota.";
    return;
  }
  if (!selectedPickup && selectedDropoff) {
    routeMap.setView([selectedDropoff.lat, selectedDropoff.lng], 15);
    badge.textContent = "Destino marcado (B). Informe a origem (A) para ver a rota.";
    return;
  }

  const seq = ++routePreviewSeq;
  badge.textContent = "Traçando rota pelas ruas...";

  try {
    const qs = new URLSearchParams({
      fromLat: String(selectedPickup.lat),
      fromLng: String(selectedPickup.lng),
      toLat: String(selectedDropoff.lat),
      toLng: String(selectedDropoff.lng),
    });
    const res = await fetch(`/api/public/route-preview?${qs.toString()}`);
    const data = await res.json();
    if (seq !== routePreviewSeq) return;

    if (res.ok && data.ok && Array.isArray(data.coordinates) && data.coordinates.length >= 2) {
      lastRouteCoordinates = data.coordinates;
      const isRoadRoute =
        data.provider === "osrm" ||
        data.provider === "tomtom-routing" ||
        data.provider === "geoapify-routing";
      const line = L.polyline(data.coordinates, {
        color: "#38bdf8",
        weight: isRoadRoute ? 5 : 4,
        opacity: 0.92,
        dashArray: isRoadRoute ? undefined : "8 8",
      }).addTo(routeLayerGroup);

      routeMap.fitBounds(line.getBounds(), { padding: [36, 36] });
      const providerTxt =
        data.provider === "osrm"
          ? "Rota pelas ruas (OSRM)"
          : data.provider === "tomtom-routing"
            ? "Rota pelas ruas (TomTom c/ trânsito)"
            : data.provider === "geoapify-routing"
              ? "Rota pelas ruas (Geoapify Free)"
              : "Prévia direta";
      badge.innerHTML = `<strong style="color:var(--accent);">${providerTxt}:</strong> ${formatBrl(data.distanceKm)} km · ~${data.durationMin} min`;
      if (!userEditedPrice && Number.isFinite(data.distanceKm) && data.distanceKm > 0) {
        const suggestedBase = Math.max(15, Math.round((8 + data.distanceKm * 2.6 + data.durationMin * 0.45) / 5) * 5);
        const suggestedMin = Math.max(10, Math.round((suggestedBase * 0.85) / 1));
        const suggestedMax = Math.max(suggestedMin + 5, Math.round((suggestedBase * 1.15) / 1));
        document.getElementById("minPriceBrl").value = String(suggestedMin);
        document.getElementById("maxPriceBrl").value = String(suggestedMax);
        const hint = document.getElementById("priceHintMsg");
        if (hint) {
          hint.textContent = `Sugestão para ${formatBrl(data.distanceKm)} km (~${data.durationMin} min): R$ ${suggestedMin} a R$ ${suggestedMax} — ajuste livremente.`;
        }
      }
      return;
    }
  } catch {
    // fallback straight bounds below
  }

  const fallbackBounds = L.latLngBounds([
    [selectedPickup.lat, selectedPickup.lng],
    [selectedDropoff.lat, selectedDropoff.lng],
  ]);
  routeMap.fitBounds(fallbackBounds, { padding: [36, 36] });
  badge.textContent = "Pontos A e B marcados no mapa.";
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isSafeHttpsUrl(raw) {
  try {
    const u = new URL(String(raw || ""));
    return u.protocol === "https:";
  } catch {
    return false;
  }
}

function formatBrl(value) {
  return Number(value).toFixed(2).replace(".", ",");
}

function setSelectedPlace(kind, place) {
  const inputEl = document.getElementById(kind === "pickup" ? "pickupInput" : "dropoffInput");
  const sugEl = document.getElementById(kind === "pickup" ? "pickupSuggestions" : "dropoffSuggestions");
  const badgeEl = document.getElementById(kind === "pickup" ? "pickupResolved" : "dropoffResolved");

  if (kind === "pickup") selectedPickup = place;
  else selectedDropoff = place;

  inputEl.value = place.label || place.zoneLabel;
  sugEl.innerHTML = "";
  badgeEl.textContent = `✓ ${place.label || place.zoneLabel} (${Number(place.lat).toFixed(4)}, ${Number(place.lng).toFixed(4)})`;
  updateRoutePreview();
}

async function searchPlace(kind) {
  const inputEl = document.getElementById(kind === "pickup" ? "pickupInput" : "dropoffInput");
  const sugEl = document.getElementById(kind === "pickup" ? "pickupSuggestions" : "dropoffSuggestions");
  const q = inputEl.value.trim();
  if (q.length < 2) {
    if (geocodeAborts[kind]) geocodeAborts[kind].abort();
    sugEl.innerHTML = "";
    return [];
  }
  if (geocodeAborts[kind]) geocodeAborts[kind].abort();
  geocodeAborts[kind] = new AbortController();
  const seq = ++geocodeSeq[kind];
  sugEl.innerHTML = `<div class="muted" style="font-size:0.8rem;">Buscando endereço...</div>`;

  let data;
  try {
    const res = await fetch(`/api/public/geocode?q=${encodeURIComponent(q)}`, {
      signal: geocodeAborts[kind].signal,
    });
    if (seq !== geocodeSeq[kind]) return [];
    data = await res.json();
  } catch (err) {
    if (err && err.name === "AbortError") return [];
    if (seq !== geocodeSeq[kind]) return [];
    sugEl.innerHTML = `<div class="muted">Erro de conexão ao buscar endereço. Tente novamente.</div>`;
    return [];
  }
  if (data?.attribution) renderGeocodeAttribution(data.attribution);
  const places = data.places || [];
  sugEl.innerHTML = "";

  if (places.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "Local não encontrado. Tente sem abreviações, informe o CEP, ou clique em 'Maps ↗' e cole lat, lng / link do Google Maps.";
    sugEl.appendChild(empty);
    return [];
  }

  if (places.length === 1 && (places[0].source === "direct-coords" || places[0].source === "maps-url")) {
    setSelectedPlace(kind, places[0]);
    return places;
  }

  for (const p of places) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "suggest-item";
    btn.textContent = `${p.label}${p.state ? " · " + p.state : ""} (${p.lat.toFixed(4)}, ${p.lng.toFixed(4)})`;
    btn.addEventListener("click", () => setSelectedPlace(kind, p));
    sugEl.appendChild(btn);
  }
  return places;
}

function openInGoogleMaps(kind) {
  const inputEl = document.getElementById(kind === "pickup" ? "pickupInput" : "dropoffInput");
  const q = inputEl.value.trim() || "São Paulo, SP";
  window.open(
    `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(q)}`,
    "_blank",
    "noopener",
  );
}

function useMyGpsForPickup() {
  const btn = document.getElementById("pickupGpsBtn");
  const badge = document.getElementById("pickupResolved");
  if (!("geolocation" in navigator)) {
    badge.textContent = "Navegador sem suporte a GPS.";
    return;
  }
  btn.disabled = true;
  btn.textContent = "⏳ GPS...";
  badge.textContent = "Obtendo sua localização GPS atual...";

  navigator.geolocation.getCurrentPosition(
    async (pos) => {
      const lat = pos.coords.latitude;
      const lng = pos.coords.longitude;
      lastPassengerCoords = { lat, lng, accuracy: Math.round(pos.coords.accuracy || 25) };
      const coordsQuery = `${lat.toFixed(6)}, ${lng.toFixed(6)}`;
      try {
        const res = await fetch(`/api/public/geocode?q=${encodeURIComponent(coordsQuery)}`);
        const data = await res.json();
        const resolved = (data.places || [])[0] || {
          lat,
          lng,
          label: `Minha localização GPS (${coordsQuery})`,
          zoneLabel: `GPS (${lat.toFixed(4)}, ${lng.toFixed(4)})`,
          source: "device-gps",
        };
        setSelectedPlace("pickup", resolved);
      } catch {
        setSelectedPlace("pickup", {
          lat,
          lng,
          label: `Minha localização GPS (${coordsQuery})`,
          zoneLabel: `GPS (${lat.toFixed(4)}, ${lng.toFixed(4)})`,
          source: "device-gps",
        });
      } finally {
        btn.disabled = false;
        btn.textContent = "📍 Meu GPS";
      }
    },
    (err) => {
      btn.disabled = false;
      btn.textContent = "📍 Meu GPS";
      const httpsHint =
        location.protocol !== "https:" && location.hostname !== "127.0.0.1" && location.hostname !== "localhost"
          ? " No celular fora de localhost, é necessário HTTPS."
          : "";
      badge.textContent = `GPS indisponível (${err.message || "permissão negada"}).${httpsHint}`;
    },
    { enableHighAccuracy: true, timeout: 10000, maximumAge: 5000 },
  );
}

function togglePassengerLiveGps() {
  const btn = document.getElementById("passengerLiveGpsBtn");
  const msg = document.getElementById("passengerLiveGpsMsg");

  if (passengerGpsWatchId !== null) {
    navigator.geolocation.clearWatch(passengerGpsWatchId);
    passengerGpsWatchId = null;
    if (livePassengerGpsLayer) livePassengerGpsLayer.clearLayers();
    btn.textContent = "📍 Mostrar meu GPS no mapa";
    msg.textContent = "GPS local pausado.";
    return;
  }

  if (!("geolocation" in navigator)) {
    msg.textContent = "Navegador sem suporte a GPS.";
    return;
  }
  if (!liveRideMap || !livePassengerGpsLayer) {
    msg.textContent = "Mapa da corrida ainda carregando...";
    return;
  }

  btn.textContent = "⏳ Ativando GPS...";
  msg.textContent = "Exibindo sua localização apenas no seu navegador...";

  passengerGpsWatchId = navigator.geolocation.watchPosition(
    (pos) => {
      const lat = pos.coords.latitude;
      const lng = pos.coords.longitude;
      const accuracy = Number.isFinite(pos.coords.accuracy) ? Math.round(pos.coords.accuracy) : 25;
      lastPassengerCoords = { lat, lng, accuracy };
      livePassengerGpsLayer.clearLayers();

      L.circle([lat, lng], {
        radius: Math.max(12, Math.min(accuracy, 1000)),
        color: "#38bdf8",
        weight: 1,
        fillColor: "#38bdf8",
        fillOpacity: 0.16,
      }).addTo(livePassengerGpsLayer);

      const dotIcon = L.divIcon({
        className: "",
        html: `<div class="passenger-gps-dot" title="Você (GPS)"></div>`,
        iconSize: [18, 18],
        iconAnchor: [9, 9],
      });
      L.marker([lat, lng], { icon: dotIcon })
        .bindPopup(`<strong>Você está aqui (GPS)</strong><br/>Precisão: ±${accuracy} m`)
        .addTo(livePassengerGpsLayer);

      btn.textContent = "⏹ Ocultar meu GPS";
      msg.textContent = `Você no mapa: ${lat.toFixed(5)}, ${lng.toFixed(5)} (±${accuracy} m · privado).`;
      updateSafetyDialogContent();
    },
    (err) => {
      if (passengerGpsWatchId !== null) {
        navigator.geolocation.clearWatch(passengerGpsWatchId);
        passengerGpsWatchId = null;
      }
      btn.textContent = "📍 Mostrar meu GPS no mapa";
      msg.textContent = `Permissão de GPS indisponível (${err.message || "negada"}).`;
    },
    { enableHighAccuracy: true, maximumAge: 5000, timeout: 10000 },
  );
}

function buildSafetyShareText() {
  const driver = currentReceipt?.providerDisplayName || "Motorista OpenRide";
  const bookingId = currentReceipt?.bookingId || "-";
  const code = deriveBoardingCode(bookingId);
  const orig = selectedPickup?.label || selectedPickup?.zoneLabel || "Embarque";
  const dest = selectedDropoff?.label || selectedDropoff?.zoneLabel || "Destino";
  const vehicleParts = currentDriverVehicle
    ? [currentDriverVehicle.model, currentDriverVehicle.color, currentDriverVehicle.plate].filter(Boolean)
    : [];
  const vehicleLine = vehicleParts.length > 0 ? `\nVeículo: ${vehicleParts.join(" · ")}` : "";
  const gpsPart = lastPassengerCoords
    ? `\nMinha localização GPS atual: https://www.google.com/maps?q=${lastPassengerCoords.lat.toFixed(6)},${lastPassengerCoords.lng.toFixed(6)}`
    : "";
  return (
    `🛡️ Acompanhe minha viagem OpenRide:\n` +
    `Motorista: ${driver}${vehicleLine}\n` +
    `Reserva: ${bookingId} · Código de Embarque: ${code}\n` +
    `Trajeto: ${orig} → ${dest}${gpsPart}`
  );
}

function updateSafetyDialogContent() {
  const box = document.getElementById("safetySummaryBox");
  const gpsEl = document.getElementById("safetyGpsReadout");
  const waBtn = document.getElementById("safetyAlertWaBtn");
  if (!box) return;

  if (currentReceipt) {
    const orig = selectedPickup?.label || selectedPickup?.zoneLabel || "Embarque";
    const dest = selectedDropoff?.label || selectedDropoff?.zoneLabel || "Destino";
    box.innerHTML =
      `<div><strong>Motorista:</strong> ${escapeHtml(currentReceipt.providerDisplayName)}</div>` +
      `<div><strong>Reserva:</strong> <code>${escapeHtml(currentReceipt.bookingId)}</code> · <strong>Código:</strong> <code>${escapeHtml(deriveBoardingCode(currentReceipt.bookingId))}</code></div>` +
      `<div style="margin-top:4px;"><strong>Trajeto:</strong> ${escapeHtml(orig)} → ${escapeHtml(dest)}</div>`;
  }
  if (lastPassengerCoords) {
    gpsEl.innerHTML = `<code>${lastPassengerCoords.lat.toFixed(6)}, ${lastPassengerCoords.lng.toFixed(6)}</code> (±${lastPassengerCoords.accuracy} m · privado no seu dispositivo)`;
  }
  waBtn.href = `https://wa.me/?text=${encodeURIComponent(buildSafetyShareText())}`;
}

function openSafetyCenter() {
  updateSafetyDialogContent();
  const dlg = document.getElementById("safetyCenterDialog");
  if (dlg && typeof dlg.showModal === "function") {
    dlg.showModal();
  }
}

function closeSafetyCenter() {
  const dlg = document.getElementById("safetyCenterDialog");
  if (dlg && dlg.open) dlg.close();
}

function refreshSafetyLocation() {
  const gpsEl = document.getElementById("safetyGpsReadout");
  if (!("geolocation" in navigator)) {
    gpsEl.textContent = "Navegador sem suporte a GPS.";
    return;
  }
  gpsEl.textContent = "Lendo GPS atual do dispositivo...";
  navigator.geolocation.getCurrentPosition(
    (pos) => {
      lastPassengerCoords = {
        lat: pos.coords.latitude,
        lng: pos.coords.longitude,
        accuracy: Math.round(pos.coords.accuracy || 25),
      };
      updateSafetyDialogContent();
      if (window.openrideToast) window.openrideToast("Localização GPS atualizada.", "success");
    },
    (err) => {
      gpsEl.textContent = `Não foi possível ler o GPS (${err.message || "permissão negada"}).`;
    },
    { enableHighAccuracy: true, timeout: 8000 },
  );
}

function copySafetyLocation() {
  if (!lastPassengerCoords) {
    if (window.openrideToast) window.openrideToast("Ative ou atualize seu GPS primeiro.", "error");
    return;
  }
  const txt = `${lastPassengerCoords.lat.toFixed(6)}, ${lastPassengerCoords.lng.toFixed(6)} (https://www.google.com/maps?q=${lastPassengerCoords.lat.toFixed(6)},${lastPassengerCoords.lng.toFixed(6)})`;
  if (window.openrideCopyText) window.openrideCopyText(txt, "Localização GPS copiada!");
}

function copyRideSummary() {
  const txt = buildSafetyShareText();
  if (window.openrideCopyText) window.openrideCopyText(txt, "Resumo da corrida copiado!");
}

function wireAutocomplete(kind) {
  const inputEl = document.getElementById(kind === "pickup" ? "pickupInput" : "dropoffInput");
  const badgeEl = document.getElementById(kind === "pickup" ? "pickupResolved" : "dropoffResolved");
  inputEl.addEventListener("input", () => {
    if (kind === "pickup") selectedPickup = null;
    else selectedDropoff = null;
    badgeEl.textContent = "";
    clearTimeout(debounceTimers[kind]);
    debounceTimers[kind] = setTimeout(() => searchPlace(kind), 450);
  });
}

function renderActiveDriver(drv) {
  activeDriverId = drv.driverId;
  document.getElementById("driverTitle").textContent = drv.displayName;
  const isVerified = drv.compliance?.verificationLevel === "kyc_verified";
  const roles = Array.isArray(drv.serviceRoles) && drv.serviceRoles.length > 0
    ? drv.serviceRoles
    : [drv.primaryRole || "mobility.passenger.private"];
  const isTowPrimary = drv.primaryRole === "roadside.tow_truck";
  const hasVerifiedEar = Boolean(drv.compliance?.hasEarDeclaration);
  const kycBadge = isVerified
    ? hasVerifiedEar
      ? " · ✓ CNH EAR & CRLV Verificados"
      : " · ✓ CNH & CRLV-e Verificados"
    : "";
  const completedCount = Number(drv.completedRidesCount || 0);
  const ridesTxt = isTowPrimary
    ? `${completedCount} ${completedCount === 1 ? "atendimento concluído" : "atendimentos concluídos"}`
    : `${completedCount} ${completedCount === 1 ? "viagem concluída" : "viagens concluídas"}`;
  const towCaps = drv.capabilities?.["roadside.tow_truck"];
  const towBedLabels = {
    flatbed_plataforma: "Plataforma (Prancha)",
    wheel_lift_asa_delta: "Asa Delta",
    heavy_lanca: "Lança / Pesado",
    moto_trailer: "Reboque Moto",
  };
  const unitSummary =
    isTowPrimary && towCaps
      ? `${towBedLabels[towCaps.towBedType] || "Guincho Plataforma"} · até ${Number(towCaps.maxVehicleWeightKg || 3500)} kg${towCaps.operates24h !== false ? " · 24h" : ""}`
      : drv.jobTitle && roles[0] !== "mobility.passenger.private"
        ? drv.jobTitle
        : `Classe ${drv.vehicleClass}`;
  document.getElementById("driverMeta").textContent =
    `${drv.serviceArea.city}/${drv.serviceArea.state} · ${unitSummary} · ${ridesTxt}${kycBadge}`;

  const extraEl = document.getElementById("driverPublicExtraMeta");
  if (extraEl) {
    const parts = [];
    if (drv.publicBookingUrl) parts.push(`Link: ${drv.publicBookingUrl}`);
    if (drv.approvedRecommendationsCount > 0 && drv.approvedRatingAvg) {
      parts.push(`★ ${drv.approvedRatingAvg} (${drv.approvedRecommendationsCount} recomendações anônimas)`);
    }
    parts.push("Perfil público discreto: placa e modelo só são exibidos após o aceite da corrida.");
    extraEl.textContent = parts.join(" · ");
    extraEl.classList.remove("hidden");
  }

  const avEl = document.getElementById("driverPublicAvatar");
  if (avEl) {
    if (drv.publicAvatarUrl) {
      avEl.src = drv.publicAvatarUrl;
      avEl.classList.remove("hidden");
    } else {
      avEl.classList.add("hidden");
    }
  }

  const recsDet = document.getElementById("driverPublicRecsDetails");
  if (recsDet) {
    if (drv.approvedRecommendationsCount > 0) {
      document.getElementById("driverPublicRecsSummary").textContent =
        `💬 Ver ${drv.approvedRecommendationsCount} recomendação(ões) anônima(s) aprovada(s) (★ ${drv.approvedRatingAvg || "-"})`;
      recsDet.classList.remove("hidden");
      loadDriverPublicRecommendations(drv.driverId);
    } else {
      recsDet.classList.add("hidden");
    }
  }

  document.getElementById("cancelPolicySummary").textContent =
    drv.cancellationPolicySummary ||
    "Pagar no embarque via Pix direto (R$ 0,00 taxa). Eventual estorno ou acerto neste modo é tratado diretamente com o motorista.";

  const badgesEl = document.getElementById("driverTrustBadges");
  if (badgesEl) {
    const verifyChip = isVerified
      ? hasVerifiedEar
        ? "✓ CNH+EAR & CRLV Verificados"
        : "✓ CNH & CRLV-e Verificados"
      : drv.compliance?.hasEarDeclaration
        ? "✓ EAR Declarado"
        : "Em validação";
    const items = [
      verifyChip,
      `✓ ${ridesTxt}`,
      "✓ Taxa Plataforma R$ 0,00",
      drv.supportsHandoff ? `✓ Rede de Indicação (${drv.trustedPeersCount || 0} parceiros)` : "✓ Atendimento Direto",
    ];
    badgesEl.innerHTML = items.map((t) => `<span class="trust-badge">${escapeHtml(t)}</span>`).join("");
  }
}

async function loadDriverPublicRecommendations(driverId) {
  const listEl = document.getElementById("driverPublicRecsList");
  if (!listEl) return;
  try {
    const res = await fetch(`/api/public/drivers/${encodeURIComponent(driverId)}/recommendations`);
    if (!res.ok) return;
    const data = await res.json();
    const items = data.recommendations || [];
    if (items.length === 0) {
      listEl.innerHTML = `<div class="muted">Nenhuma recomendação aprovada ainda.</div>`;
      return;
    }
    listEl.innerHTML = items
      .map((rec) => {
        const stars = "★".repeat(Math.max(1, Math.min(5, Number(rec.rating) || 5)));
        return `<div style="padding:8px 10px;border-radius:8px;background:var(--bg);border:1px solid var(--border);">
          <div style="font-size:0.8rem;color:var(--amber);font-weight:700;">${escapeHtml(stars)} · <span class="muted">${escapeHtml(rec.authorLabel || "Passageiro anônimo")}</span></div>
          <div style="font-size:0.84rem;color:var(--text);margin-top:3px;">${escapeHtml(rec.comment)}</div>
        </div>`;
      })
      .join("");
  } catch {
    // ignore
  }
}

const ACTIVE_BOOKING_STORAGE_KEY = "openride_active_booking_v1";
const ACTIVE_OPEN_REQ_STORAGE_KEY = "openride_active_open_request_v1";
const PAX_SID_STORAGE_KEY = "openride_pax_sid";

function saveOpenRequestToStorage(payload) {
  try {
    localStorage.setItem(ACTIVE_OPEN_REQ_STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // ignore
  }
}

function clearOpenRequestFromStorage() {
  try {
    localStorage.removeItem(ACTIVE_OPEN_REQ_STORAGE_KEY);
  } catch {
    // ignore
  }
}

let activeDriverObj = null;

function switchToOpenBoardFromUnavailable() {
  document.getElementById("driverUnavailableBanner").classList.add("hidden");
  const sel = document.getElementById("driverSelect");
  if (sel && sel.options.length > 0) sel.value = "__open__";
  renderOpenModeHeader();
  document.getElementById("bookingCard").scrollIntoView({ behavior: "smooth", block: "start" });
}

function setDirectSubMode(subMode) {
  if (!activeDriverObj) return;
  const quoteOpt = document.getElementById("modeDirectQuoteBtn");
  const propOpt = document.getElementById("modeDirectProposalBtn");
  const priceFields = document.getElementById("openPriceFields");
  const priceTitle = document.getElementById("openPriceTitle");
  const pricePill = document.getElementById("openPricePill");
  const priceHint = document.getElementById("priceHintMsg");
  const btn = document.getElementById("quoteBtn");

  if (subMode === "direct_proposal") {
    bookingMode = "direct_proposal";
    quoteOpt.classList.remove("active");
    propOpt.classList.add("active");
    priceFields.classList.remove("hidden");
    priceTitle.textContent = `Sua proposta exclusiva para ${activeDriverObj.displayName}`;
    pricePill.textContent = "⭐ Exclusiva · invisível para outros motoristas";
    if (priceHint) {
      priceHint.textContent = `Apenas ${activeDriverObj.displayName} verá e receberá alerta desta proposta. Se ele recusar ou não puder atender, você poderá abrir o pedido para outros motoristas verificados com 1 toque.`;
    }
    btn.disabled = false;
    btn.textContent = `Enviar Proposta Só Para ${activeDriverObj.displayName} (0% Taxa) →`;
  } else {
    bookingMode = "direct";
    quoteOpt.classList.add("active");
    propOpt.classList.remove("active");
    priceFields.classList.add("hidden");
    btn.disabled = false;
    btn.textContent = "Ver Preço da Corrida →";
  }
}

function renderOpenModeHeader() {
  bookingMode = "open";
  activeDriverId = null;
  activeDriverObj = null;
  document.getElementById("directActionModeWrap").classList.add("hidden");
  const avEl = document.getElementById("driverPublicAvatar");
  if (avEl) avEl.classList.add("hidden");
  const exEl = document.getElementById("driverPublicExtraMeta");
  if (exEl) exEl.classList.add("hidden");
  const recsDet = document.getElementById("driverPublicRecsDetails");
  if (recsDet) recsDet.classList.add("hidden");
  document.getElementById("driverTitle").textContent = "Viagem Avulsa · Pedido Aberto";
  document.getElementById("driverMeta").textContent =
    "Defina sua faixa de preço (mínimo e máximo). O primeiro motorista verificado que aceitar confirma na hora.";
  document.getElementById("cancelPolicySummary").textContent =
    "Pagar no embarque via Pix direto (R$ 0,00 taxa). Cancele grátis enquanto aguarda aceite.";
  const badgesEl = document.getElementById("driverTrustBadges");
  if (badgesEl) {
    badgesEl.innerHTML = [
      "✓ Você define a faixa R$",
      "✓ CNH + EAR Verificada",
      "✓ Taxa Plataforma R$ 0,00",
      "✓ Pagar no Embarque",
    ]
      .map((t) => `<span class="trust-badge">${escapeHtml(t)}</span>`)
      .join("");
  }
  document.getElementById("openPriceTitle").textContent = "Sua faixa de preço (Pedido Aberto)";
  document.getElementById("openPricePill").textContent = "1º motorista verificado fecha";
  document.getElementById("openPriceFields").classList.remove("hidden");
  const btn = document.getElementById("quoteBtn");
  btn.disabled = false;
  btn.textContent = "Publicar Pedido Aberto (0% Taxa) →";
}

function renderDirectModeHeader(drv) {
  activeDriverObj = drv;
  document.getElementById("driverUnavailableBanner").classList.add("hidden");
  renderActiveDriver(drv);
  document.getElementById("directActionModeWrap").classList.remove("hidden");
  setDirectSubMode("direct");
}

function handlePrimaryBookingAction() {
  if (bookingMode === "open" || bookingMode === "direct_proposal") {
    submitOpenRequest();
  } else {
    requestQuote();
  }
}

function setBookingLoading(active, text) {
  const banner = document.getElementById("bookingLoadingBanner");
  const textEl = document.getElementById("bookingLoadingText");
  const btn = document.getElementById("quoteBtn");
  if (textEl && text) textEl.textContent = text;
  if (banner) banner.classList.toggle("hidden", !active);
  if (btn) btn.setAttribute("aria-busy", active ? "true" : "false");
}

function setQuoteLoading(active, text) {
  const banner = document.getElementById("quoteLoadingBanner");
  const textEl = document.getElementById("quoteLoadingText");
  const btn = document.getElementById("confirmQuoteBtn");
  if (textEl && text) textEl.textContent = text;
  if (banner) banner.classList.toggle("hidden", !active);
  if (btn) btn.setAttribute("aria-busy", active ? "true" : "false");
}

function stopOpenRequestTimers() {
  if (openRequestWaitTimer) {
    clearInterval(openRequestWaitTimer);
    openRequestWaitTimer = null;
  }
  if (openRequestPollTimer) {
    clearInterval(openRequestPollTimer);
    openRequestPollTimer = null;
  }
}

function formatElapsedMmSs(ms) {
  const safeSec = Math.max(0, Math.floor(ms / 1000));
  const mins = Math.floor(safeSec / 60);
  const secs = safeSec % 60;
  return `${pad2(mins)}:${pad2(secs)}`;
}

function updateOpenRequestWaitingRadar(req) {
  const radar = document.getElementById("openRequestWaitingRadar");
  const headlineEl = document.getElementById("openRequestWaitHeadline");
  const subEl = document.getElementById("openRequestWaitSub");
  const elapsedEl = document.getElementById("openRequestElapsedBadge");
  const barEl = document.getElementById("openRequestWaitBar");
  const metricsEl = document.getElementById("openRequestWaitMetrics");
  const stepsEl = document.getElementById("openRequestDispatchSteps");
  if (!radar || !headlineEl || !subEl || !req) return;

  const ds = req.dispatchSummary || {};
  const isDirect = req.visibility === "direct_only";
  const isTrustedNetwork = req.visibility === "trusted_network";
  const targetName = req.targetDriverDisplayName || "motorista selecionado";
  const eligible = Number.isFinite(Number(ds.eligibleDriversCount)) ? Number(ds.eligibleDriversCount) : (isDirect ? 1 : 0);
  const notified = Number.isFinite(Number(ds.notifiedDriversCount)) ? Number(ds.notifiedDriversCount) : 0;
  const declined = Number.isFinite(Number(ds.declinedDriversCount)) ? Number(ds.declinedDriversCount) : 0;
  const awaiting = Number.isFinite(Number(ds.awaitingDriversCount))
    ? Number(ds.awaitingDriversCount)
    : req.status === "OPEN"
      ? Math.max(0, eligible - declined)
      : 0;
  const phase = ds.phase || (req.status === "DECLINED" ? "declined" : req.status === "OPEN" ? "awaiting_drivers" : "expired");

  const createdMs = Date.parse(req.createdAtIso || "");
  if (elapsedEl) {
    const elapsedMs = Number.isFinite(createdMs) ? Math.max(0, Date.now() - createdMs) : 0;
    elapsedEl.textContent = `⏱ ${formatElapsedMmSs(elapsedMs)}`;
  }

  let priorityRemMs = 0;
  const priorityIso = ds.priorityUntilIso || req.priorityUntilIso;
  if (priorityIso) {
    const endMs = Date.parse(priorityIso);
    if (Number.isFinite(endMs) && endMs > Date.now()) {
      priorityRemMs = endMs - Date.now();
    }
  }

  radar.classList.remove("is-warning", "is-idle");
  const isTerminal = req.status === "CANCELLED" || req.status === "EXPIRED" || req.status === "CLAIMED";
  if (barEl) barEl.classList.toggle("hidden", isTerminal || req.status === "DECLINED");

  let stepState = { sent: "done", notifying: "active", awaiting: "" };

  if (req.status === "DECLINED") {
    radar.classList.add("is-warning");
    headlineEl.textContent = `${targetName} não pôde atender esta solicitação`;
    subEl.textContent = "Você pode abrir esta mesma viagem para outros motoristas verificados da região com 1 toque abaixo.";
    stepState = { sent: "done", notifying: "done", awaiting: "" };
  } else if (req.status === "CANCELLED") {
    radar.classList.add("is-idle");
    headlineEl.textContent = "Solicitação cancelada";
    subEl.textContent = "Os motoristas deixaram de ver este pedido e nenhuma cobrança foi gerada.";
    stepState = { sent: "done", notifying: "", awaiting: "" };
  } else if (req.status === "EXPIRED") {
    radar.classList.add("is-idle");
    headlineEl.textContent = "Solicitação expirada sem aceite";
    subEl.textContent = "Você pode publicar um novo pedido ou ajustar a faixa de preço.";
    stepState = { sent: "done", notifying: "done", awaiting: "" };
  } else if (phase === "dispatching") {
    headlineEl.textContent =
      eligible > 0
        ? `Carregando... notificando ${eligible} ${eligible === 1 ? "motorista verificado" : "motoristas verificados"} na sua região`
        : "Carregando... buscando e notificando motoristas verificados na sua região";
    subEl.textContent = "Enviando alerta em tempo real para os motoristas compatíveis com sua rota...";
    stepState = { sent: "done", notifying: "active", awaiting: "" };
  } else if (isDirect) {
    headlineEl.textContent = `Aguardando 1 motorista responder à solicitação (${targetName})...`;
    subEl.textContent = notified > 0
      ? `Convite exclusivo entregue a ${targetName}. Assim que ele aceitar, o Escudo de Viagem abre automaticamente.`
      : `Enviando convite exclusivo para ${targetName}...`;
    stepState = { sent: "done", notifying: "done", awaiting: "active" };
  } else if (phase === "priority_window" && priorityRemMs > 0) {
    const plural = eligible === 1 ? "1 motorista" : `${Math.max(1, eligible)} motoristas`;
    headlineEl.textContent = `Janela prioritária: aguardando ${targetName} responder (${formatElapsedMmSs(priorityRemMs)})`;
    subEl.textContent = `Se ${targetName} não responder nesse prazo, o pedido libera automaticamente para ${plural} da ${isTrustedNetwork ? "rede de confiança" : "região"}.`;
    stepState = { sent: "done", notifying: "done", awaiting: "active" };
  } else if (awaiting > 0) {
    headlineEl.textContent =
      awaiting === 1
        ? "Aguardando 1 motorista responder à sua solicitação..."
        : `Aguardando ${awaiting} motoristas responderem à sua solicitação...`;
    subEl.textContent =
      notified > 0
        ? `${notified} ${notified === 1 ? "motorista notificado" : "motoristas notificados"} em tempo real. O primeiro que aceitar confirma sua viagem na hora.`
        : "Sua solicitação já está visível no painel ao vivo dos motoristas verificados da região.";
    stepState = { sent: "done", notifying: "done", awaiting: "active" };
  } else {
    radar.classList.add("is-warning");
    headlineEl.textContent =
      declined > 0
        ? "Aguardando novos motoristas disponíveis responderem..."
        : "Nenhum motorista online no raio neste instante";
    subEl.textContent =
      declined > 0
        ? `${declined} ${declined === 1 ? "motorista sinalizou indisponibilidade" : "motoristas sinalizaram indisponibilidade"}. Seu pedido segue ativo para outros motoristas verificados que ficarem disponíveis.`
        : "Sua solicitação continua ativa e carregando em tempo real — assim que um motorista verificado entrar na região, ele verá seu pedido imediatamente.";
    stepState = { sent: "done", notifying: "done", awaiting: "active" };
  }

  if (metricsEl) {
    const pills = [];
    if (req.status === "OPEN") {
      pills.push(
        `<span class="or-waiting-metric-pill ${awaiting > 0 ? "highlight" : "warn"}">⏳ Aguardando resposta: ${awaiting} ${awaiting === 1 ? "motorista" : "motoristas"}</span>`,
      );
    }
    if (eligible > 0 && !isDirect) {
      pills.push(`<span class="or-waiting-metric-pill">📍 No alcance: ${eligible}</span>`);
    }
    if (notified > 0) {
      pills.push(`<span class="or-waiting-metric-pill">🔔 Notificados: ${notified}</span>`);
    }
    if (declined > 0) {
      pills.push(`<span class="or-waiting-metric-pill warn">✕ Indisponíveis: ${declined}</span>`);
    }
    if (priorityRemMs > 0) {
      pills.push(`<span class="or-waiting-metric-pill">⭐ Prioridade: ${formatElapsedMmSs(priorityRemMs)}</span>`);
    }
    metricsEl.innerHTML = pills.join("");
  }

  if (stepsEl) {
    stepsEl.querySelectorAll(".or-dispatch-step").forEach((el) => {
      const k = el.getAttribute("data-dstep");
      el.classList.remove("done", "active");
      if (k && stepState[k]) el.classList.add(stepState[k]);
    });
  }
}

function renderOpenRequestCard(req, pickup, dropoff) {
  currentOpenRequest = req;
  if (pickup) selectedPickup = pickup;
  if (dropoff) selectedDropoff = dropoff;
  const isDirect = req.visibility === "direct_only";
  const isTrustedNetwork = req.visibility === "trusted_network";
  const canPromoteToOpen = isDirect || isTrustedNetwork;
  const isDeclined = req.status === "DECLINED";
  const headingEl = document.getElementById("openRequestHeading");
  const pillEl = document.getElementById("openRequestStatusPill");
  const promoteBtn = document.getElementById("promoteOpenReqBtn");
  const awaitingCount = Number(req.dispatchSummary?.awaitingDriversCount ?? (isDirect ? 1 : 0));

  if (headingEl) {
    headingEl.textContent = isDeclined
      ? "Proposta Direta Recusada — Você Pode Abrir para a Região"
      : isDirect
        ? `⭐ Proposta Exclusiva para ${req.targetDriverDisplayName || "Motorista Selecionado"}`
        : isTrustedNetwork
          ? `🤝 Prioridade na Rede de Confiança de ${req.targetDriverDisplayName || "Seu Motorista"}`
          : "Pedido Aberto — Procurando Motorista";
  }
  if (pillEl) {
    pillEl.className = isDeclined ? "pill demo" : "pill";
    pillEl.innerHTML = isDeclined
      ? "Recusada pelo motorista escolhido"
      : isDirect
        ? `<span class="live-dot" aria-hidden="true"></span> Aguardando 1 motorista`
        : awaitingCount > 0
          ? `<span class="live-dot" aria-hidden="true"></span> Aguardando ${awaitingCount} ${awaitingCount === 1 ? "motorista" : "motoristas"}`
          : `<span class="live-dot" aria-hidden="true"></span> Buscando motoristas ao vivo`;
  }
  if (promoteBtn) {
    promoteBtn.classList.toggle("hidden", !canPromoteToOpen);
    promoteBtn.disabled = false;
  }

  updateOpenRequestWaitingRadar(req);

  if (openRequestWaitTimer) {
    clearInterval(openRequestWaitTimer);
    openRequestWaitTimer = null;
  }
  if (req.status === "OPEN") {
    openRequestWaitTimer = setInterval(() => {
      if (currentOpenRequest && currentOpenRequest.status === "OPEN") {
        updateOpenRequestWaitingRadar(currentOpenRequest);
      } else {
        stopOpenRequestTimers();
      }
    }, 1000);
  }

  const details = document.getElementById("openRequestDetails");
  details.innerHTML = `
    <div style="display:grid;gap:6px;">
      <div><strong>Pedido:</strong> <code>${escapeHtml(req.requestId)}</code> ${isDirect ? `<span class="or-direct-badge">⭐ Exclusiva para ${escapeHtml(req.targetDriverDisplayName || req.targetDriverId || "motorista")}</span>` : ""}</div>
      <div><strong>Rota:</strong> ${escapeHtml(req.pickup.zoneLabel)} → ${escapeHtml(req.dropoff.zoneLabel)} (${formatBrl(req.estimatedDistanceKm)} km · ~${req.estimatedDurationMin} min)</div>
      <div><strong>Horário:</strong> ${escapeHtml(new Date(req.scheduledAtIso).toLocaleString("pt-BR"))}</div>
      <div><strong>Faixa ofertada:</strong> <span class="tabular" style="font-weight:800;color:var(--green);">R$ ${formatBrl(req.minPriceCents / 100)} – R$ ${formatBrl(req.maxPriceCents / 100)}</span></div>
      ${req.notes ? `<div class="muted" style="font-size:0.84rem;">Obs.: ${escapeHtml(req.notes)}</div>` : ""}
      ${isDeclined ? `<div class="or-direct-banner" style="margin-top:6px;"><strong>Motivo informado:</strong> ${escapeHtml(req.declinedReason || "Indisponível no momento.")}<div style="margin-top:4px;">Clique em <strong>"Abrir para Outros Motoristas Verificados"</strong> abaixo para enviar esta mesma viagem à rede verificada sem redigitar nada.</div></div>` : `<div class="muted" style="font-size:0.82rem;">Mantenha ou reabra esta página quando quiser — assim que ${isDirect ? "o motorista escolhido" : "um motorista"} aceitar, o Escudo de Viagem abre automaticamente aqui.</div>`}
    </div>
  `;
  document.getElementById("quoteCard").classList.add("hidden");
  document.getElementById("receiptCard").classList.add("hidden");
  document.getElementById("openRequestCard").classList.remove("hidden");
  document.getElementById("cancelOpenReqBtn").disabled = false;
  document.getElementById("openRequestMsg").textContent = isDeclined
    ? "Proposta recusada pelo motorista escolhido. Você pode abrir para outros motoristas verificados da região ou cancelar."
    : isDirect
      ? `Aguardando resposta exclusiva de ${req.targetDriverDisplayName || "seu motorista"}...`
      : awaitingCount > 0
        ? `Aguardando ${awaitingCount} ${awaitingCount === 1 ? "motorista responder" : "motoristas responderem"} à solicitação...`
        : "Solicitação ativa no mural de motoristas verificados...";
}

async function applyOpenRequestClaimed(ev) {
  stopOpenRequestTimers();
  openRequestEvt?.close();
  openRequestEvt = null;
  clearOpenRequestFromStorage();
  document.getElementById("openRequestCard").classList.add("hidden");
  const pickup = ev.request?.pickup || selectedPickup;
  const dropoff = ev.request?.dropoff || selectedDropoff;
  saveActiveBookingToStorage({
    receipt: ev.confirmedBooking.response,
    cancelToken: ev.confirmedBooking.passengerCancelToken || null,
    pickup,
    dropoff,
    pixQrSvgDataUri: ev.confirmedBooking.pixQrSvgDataUri || null,
    whatsappShareText: ev.confirmedBooking.whatsappShareText || "",
    driverVehicle: ev.confirmedBooking.driverVehicle || null,
  });
  await renderConfirmedReceipt(ev.confirmedBooking, pickup, dropoff);
  document.getElementById("statusMsg").textContent = "Um motorista aceitou sua corrida!";
  if (window.openrideToast) window.openrideToast("Corrida aceita! Escudo de viagem ativo.", "success");
}

async function syncOpenRequestSnapshot(requestId, token) {
  if (!requestId) return;
  try {
    const baseUrl = `/api/public/open-requests/${encodeURIComponent(requestId)}`;
    const reqUrl = loggedInPassenger || !token ? baseUrl : `${baseUrl}?token=${encodeURIComponent(token)}`;
    const res = await fetch(reqUrl, { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    if (data.request?.status === "CLAIMED" && data.confirmedBooking?.response?.kind === "openride.booking_receipt") {
      await applyOpenRequestClaimed(data);
      return;
    }
    if (data.request && (data.request.status === "OPEN" || data.request.status === "DECLINED")) {
      renderOpenRequestCard(data.request, data.request.pickup || selectedPickup, data.request.dropoff || selectedDropoff);
    } else if (data.request && (data.request.status === "CANCELLED" || data.request.status === "EXPIRED")) {
      stopOpenRequestTimers();
      openRequestEvt?.close();
      openRequestEvt = null;
      clearOpenRequestFromStorage();
      updateOpenRequestWaitingRadar(data.request);
      document.getElementById("openRequestMsg").textContent =
        data.request.status === "EXPIRED"
          ? "Este pedido expirou sem aceite. Você pode publicar um novo pedido."
          : "Pedido aberto cancelado.";
      document.getElementById("cancelOpenReqBtn").disabled = true;
    }
  } catch {
    // ignore transient offline hiccup
  }
}

function connectOpenRequestStream(requestId, token) {
  if (openRequestEvt) {
    openRequestEvt.close();
    openRequestEvt = null;
  }
  if (openRequestPollTimer) {
    clearInterval(openRequestPollTimer);
    openRequestPollTimer = null;
  }
  const baseUrl = `/api/public/open-requests/${encodeURIComponent(requestId)}/stream`;
  const url = loggedInPassenger || !token ? baseUrl : `${baseUrl}?token=${encodeURIComponent(token)}`;
  openRequestEvt = new EventSource(url);
  openRequestEvt.onopen = () => {
    if (currentOpenRequest && currentOpenRequest.status === "OPEN") {
      updateOpenRequestWaitingRadar(currentOpenRequest);
    }
  };
  openRequestEvt.onerror = () => {
    const pillEl = document.getElementById("openRequestStatusPill");
    if (pillEl && currentOpenRequest?.status === "OPEN") {
      pillEl.className = "pill demo";
      pillEl.textContent = "Reconectando acompanhamento...";
    }
  };
  openRequestEvt.onmessage = async (e) => {
    let ev = null;
    try {
      ev = JSON.parse(e.data);
    } catch {
      return;
    }
    if (ev.type === "claimed" && ev.confirmedBooking?.response?.kind === "openride.booking_receipt") {
      await applyOpenRequestClaimed(ev);
    } else if ((ev.type === "dispatch_update" || ev.type === "snapshot") && ev.request) {
      renderOpenRequestCard(ev.request, ev.request.pickup || selectedPickup, ev.request.dropoff || selectedDropoff);
    } else if (ev.type === "declined" && ev.request) {
      renderOpenRequestCard(ev.request, ev.request.pickup || selectedPickup, ev.request.dropoff || selectedDropoff);
      if (window.openrideToast) window.openrideToast("Motorista recusou a proposta. Você pode abrir para a região.", "error");
    } else if (ev.type === "promoted" && ev.request) {
      renderOpenRequestCard(ev.request, ev.request.pickup || selectedPickup, ev.request.dropoff || selectedDropoff);
      if (window.openrideToast) window.openrideToast("Viagem aberta para todos os motoristas verificados da região!", "success");
    } else if (ev.type === "cancelled" || (ev.request && (ev.request.status === "CANCELLED" || ev.request.status === "EXPIRED"))) {
      stopOpenRequestTimers();
      openRequestEvt?.close();
      openRequestEvt = null;
      clearOpenRequestFromStorage();
      if (ev.request) updateOpenRequestWaitingRadar(ev.request);
      document.getElementById("openRequestMsg").textContent =
        ev.request?.status === "EXPIRED"
          ? "Este pedido expirou sem aceite. Você pode publicar um novo pedido."
          : "Pedido aberto cancelado.";
      document.getElementById("cancelOpenReqBtn").disabled = true;
    }
  };
  // Lightweight mobile-resilience fallback poll every 8s while waiting
  openRequestPollTimer = setInterval(() => {
    if (currentOpenRequest && currentOpenRequest.status === "OPEN") {
      void syncOpenRequestSnapshot(requestId, token);
    } else {
      clearInterval(openRequestPollTimer);
      openRequestPollTimer = null;
    }
  }, 8000);
}

async function restoreActiveOpenRequestIfPresent() {
  let saved = null;
  try {
    const raw = localStorage.getItem(ACTIVE_OPEN_REQ_STORAGE_KEY);
    if (!raw) return false;
    saved = JSON.parse(raw);
  } catch {
    clearOpenRequestFromStorage();
    return false;
  }
  if (!saved?.requestId || (!saved?.passengerToken && !loggedInPassenger)) {
    clearOpenRequestFromStorage();
    return false;
  }
  try {
    const baseUrl = `/api/public/open-requests/${encodeURIComponent(saved.requestId)}`;
    const reqUrl =
      loggedInPassenger || !saved.passengerToken
        ? baseUrl
        : `${baseUrl}?token=${encodeURIComponent(saved.passengerToken)}`;
    const res = await fetch(reqUrl, { credentials: "same-origin" });
    if (!res.ok) {
      if (res.status === 403 || res.status === 404) {
        clearOpenRequestFromStorage();
      }
      return false;
    }
    const data = await res.json();
    if (data.request?.status === "CLAIMED" && data.confirmedBooking?.response?.kind === "openride.booking_receipt") {
      clearOpenRequestFromStorage();
      saveActiveBookingToStorage({
        receipt: data.confirmedBooking.response,
        cancelToken: data.confirmedBooking.passengerCancelToken || null,
        pickup: data.request.pickup || saved.pickup || null,
        dropoff: data.request.dropoff || saved.dropoff || null,
        pixQrSvgDataUri: data.confirmedBooking.pixQrSvgDataUri || null,
        whatsappShareText: data.confirmedBooking.whatsappShareText || "",
        driverVehicle: data.confirmedBooking.driverVehicle || null,
      });
      await renderConfirmedReceipt(
        data.confirmedBooking,
        data.request.pickup || saved.pickup || null,
        data.request.dropoff || saved.dropoff || null,
      );
      return true;
    }
    if (data.request?.status === "CLAIMED" && !data.confirmedBooking) {
      // Transient window while driver's accept finishes finalizing — reconnect SSE without losing token!
      currentOpenRequestToken = saved.passengerToken;
      renderOpenRequestCard(data.request, data.request.pickup || saved.pickup, data.request.dropoff || saved.dropoff);
      document.getElementById("openRequestMsg").textContent = "Um motorista aceitou! Finalizando confirmação...";
      connectOpenRequestStream(data.request.requestId, saved.passengerToken);
      return true;
    }
    if (data.request?.status === "OPEN" || data.request?.status === "DECLINED") {
      currentOpenRequestToken = saved.passengerToken;
      renderOpenRequestCard(data.request, data.request.pickup || saved.pickup, data.request.dropoff || saved.dropoff);
      connectOpenRequestStream(data.request.requestId, saved.passengerToken);
      return true;
    }
    clearOpenRequestFromStorage();
    return false;
  } catch {
    return false;
  }
}

function getSelectedVehiclePreferences() {
  const cls = document.getElementById("prefVehicleClass")?.value?.trim() || undefined;
  const model = document.getElementById("prefVehicleModel")?.value?.trim() || undefined;
  const features = Array.from(document.querySelectorAll("input[name='prefVehicleFeature']:checked")).map((el) => el.value);
  const allowOther = document.getElementById("allowOtherVehiclesInRadius")?.checked !== false;
  return {
    preferredVehicleClass: cls,
    preferredVehicleModel: model,
    preferredFeatures: features.length > 0 ? features : undefined,
    allowOtherVehiclesInRadius: allowOther,
  };
}

async function submitOpenRequest(overrideOpts) {
  syncScheduleLocalToIso();
  const msg = document.getElementById("statusMsg");
  const btn = document.getElementById("quoteBtn");
  btn.disabled = true;
  setBookingLoading(true, "Carregando... validando rota e buscando motoristas verificados na região");
  msg.textContent = "Resolvendo endereços e publicando solicitação...";

  try {
    const pickup = await ensurePlaceResolved("pickup");
    const dropoff = await ensurePlaceResolved("dropoff");
    if (!pickup || !dropoff) {
      msg.innerHTML = `<span class="error">Informe uma Origem e um Destino válidos no Brasil (ex.: Avenida Paulista, São Paulo e Aeroporto de Congonhas).</span>`;
      return;
    }
    const minCents =
      overrideOpts?.minPriceCents ?? Math.round(Number(document.getElementById("minPriceBrl").value) * 100);
    const maxCents =
      overrideOpts?.maxPriceCents ?? Math.round(Number(document.getElementById("maxPriceBrl").value) * 100);
    if (!Number.isSafeInteger(minCents) || !Number.isSafeInteger(maxCents) || minCents < 500 || maxCents < minCents) {
      msg.innerHTML = `<span class="error">Informe uma faixa de preço válida (mínimo R$ 5,00 e máximo maior ou igual ao mínimo).</span>`;
      return;
    }

    const rawName = loggedInPassenger?.displayName || document.getElementById("passengerName").value.trim() || "Passageiro Piloto";
    const cleanName = rawName.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 12) || "web";
    currentPassengerId = loggedInPassenger?.passengerId || `guest_${cleanName}_${getPassengerSessionId()}`;
    const passengerContact = document.getElementById("passengerContact").value.trim() || undefined;
    const notes = document.getElementById("openNotes").value.trim() || undefined;
    const vehPrefs = getSelectedVehiclePreferences();

    const isDirectProposal = bookingMode === "direct_proposal" && Boolean(activeDriverId);
    const visibility = overrideOpts?.visibility ?? (isDirectProposal ? "direct_only" : "open");
    const targetDriverId =
      overrideOpts?.targetDriverId ?? (isDirectProposal ? activeDriverId : undefined);
    const referenceDriverId = overrideOpts?.referenceDriverId ?? targetDriverId;
    const priorityWindowSeconds = overrideOpts?.priorityWindowSeconds;

    const svcApi = window.openrideBookServices;
    const effectiveServiceRole = svcApi ? svcApi.getEffectiveServiceRole() : undefined;
    const effectiveRolePayload = svcApi ? svcApi.getRolePayload() : undefined;

    const res = await fetch("/api/public/open-requests", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: currentPassengerId,
        passengerName: rawName.slice(0, 80),
        passengerContact,
        pickup: {
          lat: pickup.lat,
          lng: pickup.lng,
          zoneLabel: String(pickup.zoneLabel || pickup.label || "Origem").slice(0, 120),
        },
        dropoff: {
          lat: dropoff.lat,
          lng: dropoff.lng,
          zoneLabel: String(dropoff.zoneLabel || dropoff.label || "Destino").slice(0, 120),
        },
        scheduledAtIso: document.getElementById("scheduledAt").value.trim(),
        minPriceCents: minCents,
        maxPriceCents: maxCents,
        notes,
        visibility,
        targetDriverId,
        referenceDriverId,
        priorityWindowSeconds,
        serviceRole: effectiveServiceRole,
        rolePayload: effectiveRolePayload,
        ...vehPrefs,
      }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      msg.innerHTML = `<span class="error">${escapeHtml(data.error || "Não foi possível publicar a solicitação.")}</span>`;
      if (data.code === "PASSENGER_AUTH_REQUIRED") {
        const det = document.getElementById("paxAuthDetails");
        if (det) det.open = true;
      }
      return;
    }

    currentOpenRequestToken = data.passengerToken;
    saveOpenRequestToStorage({
      requestId: data.request.requestId,
      passengerToken: data.passengerToken,
      pickup,
      dropoff,
    });
    renderOpenRequestCard(data.request, pickup, dropoff);
    connectOpenRequestStream(data.request.requestId, data.passengerToken);
    refreshPassengerAuthState();
    msg.textContent =
      visibility === "direct_only"
        ? `Convite exclusivo enviado apenas para ${activeDriverObj?.displayName || "seu motorista"}!`
        : visibility === "trusted_network"
          ? `Convite enviado para ${activeDriverObj?.displayName || "seu motorista"} e sua rede de indicação!`
          : "Pedido aberto publicado! Aguardando o primeiro motorista verificado aceitar.";
    if (window.openrideToast) {
      window.openrideToast(
        visibility === "direct_only"
          ? "Convite exclusivo enviado!"
          : visibility === "trusted_network"
            ? "Convite enviado para motorista + rede de indicação!"
            : "Pedido aberto publicado!",
        "success",
      );
    }
    document.getElementById("openRequestCard").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    msg.innerHTML = `<span class="error">${escapeHtml(err instanceof Error ? err.message : "Erro ao publicar pedido.")}</span>`;
  } finally {
    setBookingLoading(false);
    btn.disabled = false;
  }
}

async function dispatchQuotedInvite(scope) {
  if (!currentOffer) return;
  const refDriverId = activeDriverId || currentOffer.providerDriverId;
  await submitOpenRequest({
    minPriceCents: currentOffer.fareCents,
    maxPriceCents: currentOffer.fareCents,
    visibility: scope,
    targetDriverId: refDriverId,
    referenceDriverId: refDriverId,
    priorityWindowSeconds: scope === "direct_only" ? 0 : 90,
  });
}

async function promoteDirectProposalToOpen() {
  if (!currentOpenRequest || (!currentOpenRequestToken && !loggedInPassenger)) return;
  const btn = document.getElementById("promoteOpenReqBtn");
  const msgEl = document.getElementById("openRequestMsg");
  btn.disabled = true;
  msgEl.textContent = "Abrindo sua proposta para motoristas verificados da região...";
  try {
    const res = await fetch(`/api/public/open-requests/${encodeURIComponent(currentOpenRequest.requestId)}/promote-open`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: currentOpenRequestToken || undefined }),
    });
    const data = await res.json();
    if (res.ok && data.ok && data.request) {
      renderOpenRequestCard(data.request, data.request.pickup || selectedPickup, data.request.dropoff || selectedDropoff);
      connectOpenRequestStream(data.request.requestId, currentOpenRequestToken);
      if (window.openrideToast) window.openrideToast("Proposta aberta para motoristas verificados!", "success");
    } else {
      btn.disabled = false;
      msgEl.innerHTML = `<span class="error">${escapeHtml(data.error || "Não foi possível abrir para a região.")}</span>`;
    }
  } catch {
    btn.disabled = false;
    msgEl.innerHTML = `<span class="error">Erro de rede ao abrir proposta para a região. Tente novamente.</span>`;
  }
}

async function cancelOpenRequest() {
  if (!currentOpenRequest || (!currentOpenRequestToken && !loggedInPassenger)) return;
  const confirmed = window.openrideConfirmModal
    ? await window.openrideConfirmModal({
        title: "Confirmar cancelamento do pedido",
        message:
          "Tem certeza que deseja cancelar este pedido aberto? Os motoristas deixarão de vê-lo no mural (nenhuma cobrança foi gerada).",
        confirmLabel: "Sim, cancelar pedido",
        cancelLabel: "Manter pedido",
        danger: true,
      })
    : window.confirm("Tem certeza que deseja cancelar este pedido aberto?");
  if (!confirmed) return;

  const btn = document.getElementById("cancelOpenReqBtn");
  const msgEl = document.getElementById("openRequestMsg");
  btn.disabled = true;
  msgEl.textContent = "Cancelando pedido aberto...";
  try {
    const res = await fetch(`/api/public/open-requests/${encodeURIComponent(currentOpenRequest.requestId)}/cancel`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: currentOpenRequestToken || undefined }),
    });
    const data = await res.json();
    if (res.ok && data.ok) {
      stopOpenRequestTimers();
      openRequestEvt?.close();
      openRequestEvt = null;
      clearOpenRequestFromStorage();
      if (currentOpenRequest) {
        currentOpenRequest = { ...currentOpenRequest, status: "CANCELLED" };
        updateOpenRequestWaitingRadar(currentOpenRequest);
      }
      currentOpenRequest = null;
      currentOpenRequestToken = null;
      msgEl.textContent = "Pedido aberto cancelado com sucesso (nenhuma cobrança gerada).";
      if (window.openrideToast) window.openrideToast("Pedido cancelado.", "success");
    } else {
      btn.disabled = false;
      msgEl.innerHTML = `<span class="error">${escapeHtml(data.error || "Não foi possível cancelar.")}</span>`;
    }
  } catch {
    btn.disabled = false;
    msgEl.innerHTML = `<span class="error">Erro de rede ao cancelar pedido. Tente novamente.</span>`;
  }
}

function getPassengerSessionId() {
  try {
    let sid = localStorage.getItem(PAX_SID_STORAGE_KEY);
    if (!sid || !/^[a-z0-9]{6,12}$/.test(sid)) {
      const bytes = new Uint8Array(4);
      crypto.getRandomValues(bytes);
      sid = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
      localStorage.setItem(PAX_SID_STORAGE_KEY, sid);
    }
    return sid;
  } catch {
    return Math.random().toString(36).slice(2, 10);
  }
}

function saveActiveBookingToStorage(payload) {
  try {
    localStorage.setItem(ACTIVE_BOOKING_STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // ignore storage quota errors
  }
}

function clearActiveBookingFromStorage() {
  try {
    localStorage.removeItem(ACTIVE_BOOKING_STORAGE_KEY);
  } catch {
    // ignore
  }
}

function buildBoardingVehicleHtml() {
  const v = currentDriverVehicle;
  const modelTxt = v?.model ? `${v.model}${v.year ? ` (${v.year})` : ""}` : "Não informado";
  const colorTxt = v?.color || "Não informada";
  const plateTxt = v?.plate || "Não informada";
  const ridesTxt = `${currentDriverCompletedRides} ${currentDriverCompletedRides === 1 ? "corrida concluída" : "corridas concluídas"}`;
  const hasAny = Boolean(v && (v.model || v.color || v.plate || v.year));
  if (!hasAny) {
    return `<div id="receiptVehicleLine" class="hidden"></div>`;
  }
  return `
    <div id="receiptVehicleLine" style="margin-top:10px;padding:12px;border-radius:12px;border:1px solid var(--border-accent);background:var(--bg-subtle);">
      <div style="font-size:0.75rem;font-weight:700;color:var(--green);letter-spacing:0.03em;margin-bottom:8px;">
        🚘 IDENTIFICAÇÃO PROTEGIDA DO VEÍCULO (CONFERIR NO EMBARQUE ANTES DO PIX)
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:8px;">
        <div style="padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg);">
          <div class="muted" style="font-size:0.72rem;">Placa</div>
          <div style="font-family:var(--font-mono);font-size:1.05rem;font-weight:800;letter-spacing:0.06em;color:var(--text);">${escapeHtml(plateTxt)}</div>
        </div>
        <div style="padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg);">
          <div class="muted" style="font-size:0.72rem;">Modelo</div>
          <div style="font-size:0.9rem;font-weight:700;color:var(--text);">${escapeHtml(modelTxt)}</div>
        </div>
        <div style="padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg);">
          <div class="muted" style="font-size:0.72rem;">Cor</div>
          <div style="font-size:0.9rem;font-weight:700;color:var(--text);">${escapeHtml(colorTxt)}</div>
        </div>
        <div style="padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg);">
          <div class="muted" style="font-size:0.72rem;">Histórico</div>
          <div style="font-size:0.9rem;font-weight:700;color:var(--text);">${escapeHtml(ridesTxt)}</div>
        </div>
      </div>
    </div>
  `;
}

function renderBoardingVehicleCheckCard() {
  const host = document.getElementById("receiptVehicleHost");
  if (!host) return;
  host.innerHTML = buildBoardingVehicleHtml();
}

function syncPixBoardingGateUi() {
  const gateWrap = document.getElementById("pixBoardingGateWrap");
  const checklistEl = document.getElementById("pixBoardingVehicleChecklist");
  const chk = document.getElementById("pixBoardingConfirmCheck");
  const revealWrap = document.getElementById("pixPayloadRevealWrap");
  if (!gateWrap || !revealWrap) return;

  const isPayOnPickup =
    currentReceipt?.paymentSettlement?.status === "pay_on_pickup" ||
    currentReceipt?.paymentSettlement?.method === "pix_on_pickup";
  const hasPix = Boolean(currentReceipt?.paymentSettlement?.pixPayload);
  if (!hasPix || !isPayOnPickup) {
    gateWrap.classList.add("hidden");
    revealWrap.classList.remove("hidden");
    return;
  }

  gateWrap.classList.remove("hidden");
  if (checklistEl) {
    const v = currentDriverVehicle || {};
    const driverName = currentReceipt?.providerDisplayName || "Motorista";
    const ridesTxt = `${currentDriverCompletedRides} ${currentDriverCompletedRides === 1 ? "corrida concluída" : "corridas concluídas"}`;
    const items = [];
    if (v.plate) items.push(`Placa: <code>${escapeHtml(v.plate)}</code>`);
    if (v.model) items.push(`Modelo: <strong>${escapeHtml(v.model)}${v.year ? ` (${escapeHtml(v.year)})` : ""}</strong>`);
    if (v.color) items.push(`Cor: <strong>${escapeHtml(v.color)}</strong>`);
    items.push(`Motorista: <strong>${escapeHtml(driverName)}</strong> (${escapeHtml(ridesTxt)})`);
    checklistEl.innerHTML = items.join(" · ");
  }
  const unlocked = Boolean(chk && chk.checked);
  revealWrap.classList.toggle("hidden", !unlocked);
}

async function renderConfirmedReceipt(data, pickup, dropoff) {
  const r = data.response;
  currentReceipt = r;
  currentDriverVehicle = data.driverVehicle || null;
  currentDriverAvatarUrl = data.driverAvatarUrl || null;
  currentDriverCompletedRides = Number(data.driverCompletedRidesCount || 0);
  currentLiveStatus = "CONFIRMED";
  currentCancelToken = data.passengerCancelToken || null;
  currentBoardingPin = data.boardingPin || null;
  currentShareTrackingUrl = data.shareTrackingUrl || null;
  chatMessagesCache = [];
  if (pickup) selectedPickup = pickup;
  if (dropoff) selectedDropoff = dropoff;
  document.getElementById("boardingCodeBadge").textContent = deriveBoardingCode(r.bookingId);
  const pinBadgeEl = document.getElementById("boardingPinBadge");
  if (pinBadgeEl) pinBadgeEl.textContent = currentBoardingPin || "----";
  document.getElementById("shareLiveLinkBtn")?.classList.toggle("hidden", !currentShareTrackingUrl);
  document.getElementById("liveSosBanner")?.classList.add("hidden");
  document.getElementById("liveGpsStaleBanner")?.classList.add("hidden");
  document.getElementById("liveEtaBadge")?.classList.add("hidden");
  document.getElementById("driverCancelSafetyAlert").classList.add("hidden");
  document.getElementById("recommendationWrap").classList.add("hidden");
  const boardingBtn = document.getElementById("confirmBoardingBtn");
  if (boardingBtn) {
    boardingBtn.disabled = false;
    boardingBtn.textContent = "✓ Confirmar Embarque & Condições do Veículo";
  }
  const boardingBadge = document.getElementById("boardingStatusBadge");
  if (boardingBadge) boardingBadge.textContent = "";

  const mandateBadge = r.mandateVerification?.verified
    ? `<details class="trust-details" style="margin-top:8px;">
        <summary>✓ Recibo Digital Verificado</summary>
        <div class="muted" style="margin-top:6px;">Código <code>${escapeHtml(r.mandateVerification.mandateId)}</code> · Assinatura <code>${escapeHtml((r.mandateVerification.mandateHash || "").slice(0, 16))}…</code></div>
      </details>`
    : "";
  const payMethod = r.paymentSettlement?.method || "pix_on_pickup";
  const payModeNote =
    payMethod === "tap_to_pay_on_pickup"
      ? `<div class="muted" style="margin-top:6px;"><strong>Modo seguro (Aproximação no Embarque — Google Pay / Apple Pay / Cartão / Pix):</strong> confira placa, motorista e PIN de 4 dígitos, e aproxime seu celular ou cartão diretamente na maquininha/celular NFC do motorista.</div>`
      : payMethod === "driver_payment_link"
        ? `<div class="muted" style="margin-top:6px;"><strong>Link oficial do motorista (${escapeHtml(r.paymentSettlement?.paymentLinkProviderLabel || "Provedor verificado")}):</strong> confira o nome do recebedor no checkout antes de pagar. 0% taxa plataforma.</div>`
        : payMethod === "cash_on_pickup"
          ? `<div class="muted" style="margin-top:6px;"><strong>Modo seguro (Dinheiro no Embarque):</strong> confira placa, motorista e PIN de 4 dígitos antes de iniciar a viagem. Nenhum valor cobrado antecipadamente.</div>`
          : r.paymentSettlement?.status === "pay_on_pickup"
            ? `<div class="muted" style="margin-top:6px;"><strong>Modo seguro (Pagar no Embarque):</strong> confira o carro, o motorista e o PIN de 4 dígitos e pague direto no início da viagem. Eventual acerto ou estorno é feito manualmente diretamente com o motorista.</div>`
            : "";
  const payBadgeInit = document.getElementById("paymentConfirmedLiveBadge");
  if (payBadgeInit) {
    const paidNow = Boolean(
      r.paymentSettlement?.paymentConfirmedByDriverAtIso ||
        r.paymentSettlement?.status === "pay_on_pickup_confirmed" ||
        r.paymentSettlement?.status === "paid_pix_api" ||
        r.paymentSettlement?.status === "captured",
    );
    payBadgeInit.classList.toggle("hidden", !paidNow);
  }
  const preauthBox = document.getElementById("byokPreauthBox");
  const preauthBtn = document.getElementById("byokPreauthCheckoutBtn");
  const preauthTxt = document.getElementById("byokPreauthStatusText");
  if (preauthBox && preauthBtn && preauthTxt) {
    if (payMethod === "card_preauth_byok") {
      const safePreauth =
        r.paymentSettlement?.preauthCheckoutUrl && isSafeHttpsUrl(r.paymentSettlement.preauthCheckoutUrl)
          ? r.paymentSettlement.preauthCheckoutUrl
          : null;
      const provLabel =
        r.paymentSettlement?.preauthProvider === "mercadopago"
          ? "Mercado Pago"
          : r.paymentSettlement?.preauthProvider === "stripe"
            ? "Stripe"
            : "Gateway próprio";
      preauthTxt.textContent =
        r.paymentSettlement?.status === "preauth_held"
          ? `🔒 Limite pré-autorizado (${provLabel}) · Só cobra ao informar o PIN no embarque.`
          : `⏳ Aguardando reserva de limite (${provLabel}) · Valor: R$ ${formatBrl(r.fareBrl)} direto para ${r.providerDisplayName}.`;
      if (safePreauth && r.paymentSettlement?.status !== "preauth_held" && r.paymentSettlement?.status !== "captured") {
        preauthBtn.href = safePreauth;
        preauthBtn.classList.remove("hidden");
      } else {
        preauthBtn.classList.add("hidden");
      }
      preauthBox.classList.remove("hidden");
    } else {
      preauthBox.classList.add("hidden");
    }
  }
  const linkBox = document.getElementById("driverPaymentLinkBox");
  const linkBtn = document.getElementById("driverPaymentLinkBtn");
  const linkMeta = document.getElementById("driverPaymentLinkMeta");
  if (linkBox && linkBtn && linkMeta) {
    const safeLink =
      r.paymentSettlement?.paymentLinkUrl && isSafeHttpsUrl(r.paymentSettlement.paymentLinkUrl)
        ? r.paymentSettlement.paymentLinkUrl
        : null;
    if (safeLink) {
      linkBtn.href = safeLink;
      linkMeta.textContent = `Provedor verificado: ${r.paymentSettlement.paymentLinkProviderLabel || "Checkout oficial"} · Valor combinado: R$ ${formatBrl(r.fareBrl)} · Titular: ${r.providerDisplayName}`;
      linkBox.classList.remove("hidden");
    } else {
      linkBox.classList.add("hidden");
    }
  }
  const avatarHtml = `<img id="receiptDriverAvatar" class="driver-avatar-thumb ${currentDriverAvatarUrl ? "" : "hidden"}" ${currentDriverAvatarUrl ? `src="${escapeHtml(currentDriverAvatarUrl)}"` : ""} alt="Foto do motorista" />`;
  const ridesTxt = `${currentDriverCompletedRides} ${currentDriverCompletedRides === 1 ? "viagem concluída" : "viagens concluídas"}`;
  document.getElementById("receiptDetails").innerHTML = `
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;">
      ${avatarHtml}
      <div style="display:grid;gap:4px;">
        <div><strong>Reserva:</strong> <code>${escapeHtml(r.bookingId)}</code></div>
        <div><strong>Motorista:</strong> ${escapeHtml(r.providerDisplayName)} <span class="muted" style="font-size:0.82rem;">(${escapeHtml(ridesTxt)})</span> ${r.viaHandoffFromDriverId ? `(cadeia: ${escapeHtml(r.handoffChain.join(" → "))})` : ""}</div>
        <div><strong>Valor combinado:</strong> <span class="tabular" style="font-weight:800;color:var(--green);">R$ ${formatBrl(r.fareBrl)}</span> · <strong>Taxa plataforma:</strong> R$ 0,00</div>
      </div>
    </div>
    <div id="receiptVehicleHost">${buildBoardingVehicleHtml()}</div>
    ${payModeNote}
    ${mandateBadge}
  `;
  const gateChkReset = document.getElementById("pixBoardingConfirmCheck");
  if (gateChkReset) gateChkReset.checked = false;
  if (r.paymentSettlement?.pixPayload) {
    document.getElementById("pixLabel").textContent =
      r.paymentSettlement.status === "pay_on_pickup"
        ? "Pix para pagar no embarque (QR Code + Copia e Cola BCB — direto ao motorista):"
        : "Pix direto ao motorista (QR Code + Copia e Cola BCB):";
    document.getElementById("pixPayloadBox").textContent = r.paymentSettlement.pixPayload;
    if (data.pixQrSvgDataUri) {
      document.getElementById("driverPixQrImg").src = data.pixQrSvgDataUri;
      document.getElementById("driverPixQrCaption").textContent =
        `Pagar direto a ${r.providerDisplayName} · R$ ${formatBrl(r.fareBrl)}`;
      document.getElementById("driverPixQrWrap").classList.remove("hidden");
    } else {
      document.getElementById("driverPixQrWrap").classList.add("hidden");
    }
    document.getElementById("pixContainer").classList.remove("hidden");
    syncPixBoardingGateUi();
  } else {
    document.getElementById("driverPixQrWrap").classList.add("hidden");
    document.getElementById("pixContainer").classList.add("hidden");
  }
  const cancelBtn = document.getElementById("cancelRideBtn");
  document.getElementById("cancelResultBox").textContent = "";
  if (currentCancelToken || loggedInPassenger) {
    cancelBtn.disabled = false;
    cancelBtn.classList.remove("hidden");
  } else {
    cancelBtn.classList.add("hidden");
  }
  const waUrl = `https://wa.me/?text=${encodeURIComponent(data.whatsappShareText || "")}`;
  document.getElementById("waShareBtn").href = waUrl;
  const mapsRow = document.getElementById("receiptMapsLinks");
  const navLinks =
    data.navigationLinks ||
    (selectedPickup
      ? {
          pickupNavigationUrl: `https://www.google.com/maps/dir/?api=1&destination=${selectedPickup.lat.toFixed(6)},${selectedPickup.lng.toFixed(6)}&travelmode=driving`,
          fullRouteUrl: selectedDropoff
            ? `https://www.google.com/maps/dir/?api=1&origin=${selectedPickup.lat.toFixed(6)},${selectedPickup.lng.toFixed(6)}&destination=${selectedDropoff.lat.toFixed(6)},${selectedDropoff.lng.toFixed(6)}&travelmode=driving`
            : `https://www.google.com/maps/dir/?api=1&destination=${selectedPickup.lat.toFixed(6)},${selectedPickup.lng.toFixed(6)}&travelmode=driving`,
        }
      : null);
  if (mapsRow && navLinks && isSafeHttpsUrl(navLinks.pickupNavigationUrl) && isSafeHttpsUrl(navLinks.fullRouteUrl)) {
    document.getElementById("receiptPickupMapsLink").href = navLinks.pickupNavigationUrl;
    document.getElementById("receiptFullRouteMapsLink").href = navLinks.fullRouteUrl;
    mapsRow.classList.remove("hidden");
  } else if (mapsRow) {
    mapsRow.classList.add("hidden");
  }
  document.getElementById("quoteCard").classList.add("hidden");
  document.getElementById("receiptCard").classList.remove("hidden");
  updateSafetyDialogContent();
  await initLiveRideMap(selectedPickup, selectedDropoff);
  if (currentCancelToken || loggedInPassenger) {
    document.getElementById("rideChatWrap").classList.remove("hidden");
    connectLiveBookingStream(r.providerDriverId, r.bookingId, currentCancelToken);
    loadPassengerChat();
    const recHost = document.getElementById("passengerSafetyRecorderWrap");
    if (recHost && window.OpenRideSafetyRecorder) {
      if (passengerSafetyRecorderCtrl) passengerSafetyRecorderCtrl.destroy();
      recHost.classList.remove("hidden");
      passengerSafetyRecorderCtrl = window.OpenRideSafetyRecorder.mount({
        container: recHost,
        driverId: r.providerDriverId,
        bookingId: r.bookingId,
        role: "passenger",
        useSessionCookie: Boolean(loggedInPassenger),
        cancelToken: loggedInPassenger ? undefined : (currentCancelToken || undefined),
        nextUrl: location.pathname,
      });
    }
  }
}

async function copyShareTrackingLink() {
  if (!currentShareTrackingUrl) return;
  if (window.openrideCopyText) {
    await window.openrideCopyText(currentShareTrackingUrl, "Link de acompanhamento ao vivo (somente leitura) copiado!");
  } else {
    await navigator.clipboard.writeText(currentShareTrackingUrl);
  }
}

async function triggerPassengerSos() {
  if (!currentReceipt || (!currentCancelToken && !loggedInPassenger)) return;
  const confirmed = window.openrideConfirmModal
    ? await window.openrideConfirmModal({
        title: "🚨 Acionar Alerta SOS de Emergência?",
        message:
          "Isso registrará um alerta de emergência auditado com suas coordenadas atuais, notificará o motorista e o operador, e travará suas gravações em retenção legal. Em caso de risco imediato, ligue também para 190.",
        confirmLabel: "Sim, acionar SOS agora",
        cancelLabel: "Cancelar",
        danger: true,
      })
    : window.confirm("Acionar alerta SOS de emergência nesta corrida?");
  if (!confirmed) return;

  const btn = document.getElementById("safetyTriggerSosBtn");
  if (btn) btn.disabled = true;
  try {
    const res = await fetch(
      `/api/public/bookings/${encodeURIComponent(currentReceipt.providerDriverId)}/${encodeURIComponent(currentReceipt.bookingId)}/sos`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          ...(currentCancelToken ? { "x-openride-booking-token": currentCancelToken } : {}),
        },
        body: JSON.stringify({
          lat: lastPassengerCoords?.lat,
          lng: lastPassengerCoords?.lng,
        }),
      },
    );
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (window.openrideToast) window.openrideToast(data.error || "Falha ao registrar SOS.", "error");
      return;
    }
    if (data.tracking) renderLiveTrackingUpdate(data.tracking);
    if (window.openrideToast) window.openrideToast("🚨 SOS registrado e gravações protegidas!", "success");
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function confirmPassengerBoarding() {
  if (!currentReceipt || (!currentCancelToken && !loggedInPassenger)) return;
  const btn = document.getElementById("confirmBoardingBtn");
  const badge = document.getElementById("boardingStatusBadge");
  btn.disabled = true;
  badge.textContent = "Confirmando embarque...";
  try {
    const res = await fetch(
      `/api/public/bookings/${encodeURIComponent(currentReceipt.providerDriverId)}/${encodeURIComponent(currentReceipt.bookingId)}/confirm-boarding`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          ...(currentCancelToken ? { "x-openride-booking-token": currentCancelToken } : {}),
        },
        body: JSON.stringify({ cancelToken: currentCancelToken || undefined }),
      },
    );
    const data = await res.json();
    if (!res.ok) {
      btn.disabled = false;
      badge.innerHTML = `<span class="error">${escapeHtml(data.error || "Não foi possível confirmar embarque.")}</span>`;
      return;
    }
    if (data.tracking) renderLiveTrackingUpdate(data.tracking);
    if (window.openrideToast) window.openrideToast("Embarque confirmado! Boa viagem.", "success");
  } catch {
    btn.disabled = false;
    badge.innerHTML = `<span class="error">Erro de rede ao confirmar embarque.</span>`;
  }
}

function playPassengerMsnSound(isNudge) {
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
    // ignore
  }
}

function triggerPassengerMsnNudge(text) {
  document.body.classList.remove("msn-shaking");
  void document.body.offsetWidth;
  document.body.classList.add("msn-shaking");
  playPassengerMsnSound(true);
  if (navigator.vibrate) navigator.vibrate([220, 80, 220, 80, 320]);
  if (window.openrideToast) window.openrideToast(text, "info");
}

function paxUrlBase64ToUint8Array(base64String) {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const rawData = atob(base64);
  const output = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; i++) output[i] = rawData.charCodeAt(i);
  return output;
}

function paxUint8Equals(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

async function enablePassengerBookingPush() {
  const msg = document.getElementById("paxPushMsg");
  const btn = document.getElementById("paxPushBtn");
  if (!currentReceipt || (!currentCancelToken && !loggedInPassenger)) return;
  if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) {
    if (msg) msg.innerHTML = `<span class="error">Este navegador não suporta notificações Push em segundo plano.</span>`;
    return;
  }
  try {
    if (msg) msg.textContent = "Ativando avisos no navegador...";
    const perm = await Notification.requestPermission();
    if (perm !== "granted") {
      if (msg) msg.innerHTML = `<span class="error">Permissão de notificação negada.</span>`;
      return;
    }
    const keyRes = await fetch("/api/public/push/vapid-key");
    const keyData = await keyRes.json();
    const expectedKey = paxUrlBase64ToUint8Array(keyData.publicKey);
    const reg = await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (sub) {
      const currentKey = sub.options?.applicationServerKey
        ? new Uint8Array(sub.options.applicationServerKey)
        : null;
      if (!currentKey || !paxUint8Equals(currentKey, expectedKey)) {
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
    const saveRes = await fetch(
      `/api/public/bookings/${encodeURIComponent(currentReceipt.providerDriverId)}/${encodeURIComponent(currentReceipt.bookingId)}/push/subscribe`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          ...(currentCancelToken ? { "x-openride-booking-token": currentCancelToken } : {}),
        },
        body: JSON.stringify({
          cancelToken: currentCancelToken || undefined,
          subscription: sub.toJSON(),
        }),
      },
    );
    if (!saveRes.ok) {
      const d = await saveRes.json().catch(() => ({}));
      if (msg) msg.innerHTML = `<span class="error">${escapeHtml(d.error || "Não foi possível ativar notificações.")}</span>`;
      return;
    }
    if (btn) btn.textContent = "🔔 Avisos Ativos";
    if (msg) msg.innerHTML = `<span class="ok">Pronto! Você receberá alertas do motorista mesmo com a aba fechada.</span>`;
    playPassengerMsnSound(false);
  } catch (err) {
    if (msg) msg.innerHTML = `<span class="error">${escapeHtml(err instanceof Error ? err.message : "Erro ao ativar Push.")}</span>`;
  }
}

async function sendPassengerBookingNudge() {
  if (!currentReceipt || (!currentCancelToken && !loggedInPassenger)) return;
  const btn = document.getElementById("paxNudgeBtn");
  if (btn) btn.disabled = true;
  try {
    const res = await fetch(
      `/api/public/bookings/${encodeURIComponent(currentReceipt.providerDriverId)}/${encodeURIComponent(currentReceipt.bookingId)}/nudge`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          ...(currentCancelToken ? { "x-openride-booking-token": currentCancelToken } : {}),
        },
        body: JSON.stringify({
          cancelToken: currentCancelToken || undefined,
          senderLabel: loggedInPassenger?.displayName || document.getElementById("passengerName")?.value?.trim() || "Passageiro",
          message: "chamou sua atenção na corrida!",
        }),
      },
    );
    const data = await res.json();
    if (!res.ok) {
      if (window.openrideToast) window.openrideToast(data.error || "Aguarde antes de chamar atenção novamente.", "error");
      return;
    }
    if (data.message && !chatMessagesCache.some((m) => m.messageId === data.message.messageId)) {
      chatMessagesCache.push(data.message);
      renderPassengerChatMessages();
    }
    if (window.openrideToast) window.openrideToast("👋 Atenção do motorista chamada (MSN + Push)!", "success");
  } finally {
    setTimeout(() => {
      if (btn) btn.disabled = false;
    }, 3000);
  }
}

function renderPassengerChatMessages() {
  const box = document.getElementById("rideChatMessages");
  if (!box) return;
  if (chatMessagesCache.length === 0) {
    box.innerHTML = `<div class="muted" style="font-size:0.82rem;">Nenhuma mensagem ainda. Combine o ponto exato de encontro aqui.</div>`;
    return;
  }
  box.innerHTML = chatMessagesCache
    .map((m) => {
      const cls = m.senderRole === "passenger" ? "me" : "other";
      const ts = new Date(m.createdAtIso).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
      return `<div class="chat-msg ${cls}">
        <div style="font-size:0.72rem;color:var(--muted);margin-bottom:2px;"><strong>${escapeHtml(m.senderName)}</strong> · ${escapeHtml(ts)}</div>
        <div>${escapeHtml(m.body)}</div>
      </div>`;
    })
    .join("");
  box.scrollTop = box.scrollHeight;
}

async function loadPassengerChat() {
  if (!currentReceipt || (!currentCancelToken && !loggedInPassenger)) return;
  try {
    const base = `/api/public/bookings/${encodeURIComponent(currentReceipt.providerDriverId)}/${encodeURIComponent(currentReceipt.bookingId)}/chat`;
    const url = loggedInPassenger || !currentCancelToken ? base : `${base}?token=${encodeURIComponent(currentCancelToken)}`;
    const res = await fetch(url, { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    chatMessagesCache = data.messages || [];
    renderPassengerChatMessages();
  } catch {
    // ignore
  }
}

document.getElementById("rideChatForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!currentReceipt || (!currentCancelToken && !loggedInPassenger)) return;
  const input = document.getElementById("rideChatInput");
  const text = input.value.trim();
  if (!text) return;
  input.value = "";
  try {
    const res = await fetch(
      `/api/public/bookings/${encodeURIComponent(currentReceipt.providerDriverId)}/${encodeURIComponent(currentReceipt.bookingId)}/chat`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          ...(currentCancelToken ? { "x-openride-booking-token": currentCancelToken } : {}),
        },
        body: JSON.stringify({
          cancelToken: currentCancelToken || undefined,
          text,
          senderLabel: loggedInPassenger?.displayName || document.getElementById("passengerName")?.value?.trim() || "Passageiro",
        }),
      },
    );
    const data = await res.json();
    if (res.ok && data.message) {
      if (!chatMessagesCache.some((m) => m.messageId === data.message.messageId)) {
        chatMessagesCache.push(data.message);
        renderPassengerChatMessages();
      }
    } else if (window.openrideToast) {
      window.openrideToast(data.error || "Não foi possível enviar mensagem.", "error");
    }
  } catch {
    if (window.openrideToast) window.openrideToast("Erro de rede ao enviar mensagem.", "error");
  }
});

async function submitPassengerRecommendation() {
  if (!currentReceipt || (!currentCancelToken && !loggedInPassenger)) return;
  const rating = Number(document.getElementById("recRatingSelect").value);
  const comment = document.getElementById("recCommentInput").value.trim();
  const msg = document.getElementById("recSubmitMsg");
  const btn = document.getElementById("submitRecBtn");
  if (comment.length < 4) {
    msg.innerHTML = `<span class="error">Escreva um breve comentário (mínimo 4 caracteres).</span>`;
    return;
  }
  btn.disabled = true;
  msg.textContent = "Enviando recomendação anônima...";
  try {
    const res = await fetch(
      `/api/public/bookings/${encodeURIComponent(currentReceipt.providerDriverId)}/${encodeURIComponent(currentReceipt.bookingId)}/recommendation`,
      {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          ...(currentCancelToken ? { "x-openride-booking-token": currentCancelToken } : {}),
        },
        body: JSON.stringify({ cancelToken: currentCancelToken || undefined, rating, comment }),
      },
    );
    const data = await res.json();
    if (!res.ok) {
      btn.disabled = false;
      msg.innerHTML = `<span class="error">${escapeHtml(data.error || "Não foi possível enviar.")}</span>`;
      return;
    }
    msg.innerHTML = `<span class="ok">${escapeHtml(data.message || "Recomendação anônima enviada para moderação!")}</span>`;
    if (window.openrideToast) window.openrideToast("Recomendação enviada para moderação!", "success");
  } catch {
    btn.disabled = false;
    msg.innerHTML = `<span class="error">Erro de rede ao enviar recomendação.</span>`;
  }
}

// Passenger Auth UI Helpers
function setPaxAuthTab(tab) {
  const loginForm = document.getElementById("paxLoginForm");
  const regForm = document.getElementById("paxRegisterForm");
  const forgotForm = document.getElementById("paxForgotForm");
  const resendForm = document.getElementById("paxResendForm");
  const resetForm = document.getElementById("paxResetForm");
  loginForm.classList.toggle("hidden", tab !== "login");
  regForm.classList.toggle("hidden", tab !== "register");
  forgotForm?.classList.toggle("hidden", tab !== "forgot");
  resendForm?.classList.toggle("hidden", tab !== "resend");
  resetForm?.classList.toggle("hidden", tab !== "reset");
  document.getElementById("paxAuthMsg").textContent = "";
}

function updateGoogleAuthHref() {
  const gBtn = document.getElementById("paxGoogleBtn");
  const driveCheck = document.getElementById("paxGoogleIncludeDriveCheck");
  if (!gBtn) return;
  const incDrive = driveCheck && driveCheck.checked ? "&includeDrive=1" : "";
  gBtn.href = `/api/auth/google/start?role=passenger${incDrive}&next=${encodeURIComponent(location.pathname)}`;
}

async function disconnectPassengerDrive() {
  const res = await fetch("/api/passenger/drive/disconnect", {
    method: "POST",
    credentials: "same-origin",
  });
  if (res.ok) {
    await refreshPassengerAuthState();
    if (window.openrideToast) window.openrideToast("Google Drive desconectado.", "success");
  }
}

async function refreshPassengerRides() {
  const listEl = document.getElementById("paxMyRidesList");
  if (!loggedInPassenger || !listEl) return;
  listEl.textContent = "Carregando suas viagens...";
  try {
    const res = await fetch("/api/passenger/rides", { credentials: "same-origin" });
    if (!res.ok) {
      listEl.textContent = "Não foi possível carregar suas viagens.";
      return;
    }
    const data = await res.json();
    const bookings = Array.isArray(data.bookings) ? data.bookings : [];
    const openReqs = Array.isArray(data.openRequests) ? data.openRequests : [];
    passengerRidesCache = bookings;
    passengerOpenRequestsCache = openReqs;
    const activeOpenReqs = openReqs.filter((r) => r.status === "OPEN" || r.status === "DECLINED");
    const summaryEl = document.getElementById("paxMyRidesSummary");
    const activeCount = bookings.filter((b) => b.rideStatus === "CONFIRMED").length + activeOpenReqs.length;
    if (summaryEl) {
      summaryEl.textContent = `🗓️ Minhas viagens (${bookings.length + activeOpenReqs.length} total${activeCount > 0 ? ` · ${activeCount} ativa(s)` : ""})`;
    }
    if (bookings.length === 0 && activeOpenReqs.length === 0) {
      listEl.textContent = "Você ainda não possui corridas confirmadas ou solicitações abertas nesta conta.";
      return;
    }
    const openReqCards = activeOpenReqs
      .slice(0, 5)
      .map((r) => {
        const awaiting = Number(r.dispatchSummary?.awaitingDriversCount ?? 0);
        const waitLabel =
          r.status === "DECLINED"
            ? "Proposta recusada"
            : awaiting > 0
              ? `Aguardando ${awaiting} ${awaiting === 1 ? "motorista" : "motoristas"}`
              : "Aguardando motorista";
        const fareRange = `R$ ${formatBrl((r.minPriceCents || 0) / 100)} – R$ ${formatBrl((r.maxPriceCents || 0) / 100)}`;
        const route = r.pickup && r.dropoff ? `${r.pickup.zoneLabel} → ${r.dropoff.zoneLabel}` : r.requestId;
        return `<div style="padding:8px 10px;border:1px solid var(--border-accent);border-radius:8px;background:var(--green-soft);display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <div>
            <strong>Solicitação Aberta</strong> · <span class="pill" style="font-size:0.7rem;">⏳ ${escapeHtml(waitLabel)}</span> · ${fareRange}
            <div class="muted" style="font-size:0.78rem;">${escapeHtml(route)}</div>
          </div>
          <button type="button" class="green small" style="width:auto;margin:0;" data-action="openPassengerOpenRequestFromList" data-arg="${escapeHtml(r.requestId)}">Acompanhar solicitação →</button>
        </div>`;
      })
      .join("");
    const bookingCards = bookings
      .slice(0, 10)
      .map((b) => {
        const t = b.tracking;
        const status = t?.liveStatus || b.rideStatus;
        const route = t?.pickup && t?.dropoff ? `${t.pickup.label} → ${t.dropoff.label}` : b.bookingId;
        const pinHtml = t?.boardingPin && b.rideStatus === "CONFIRMED" ? ` · PIN: <strong>${escapeHtml(t.boardingPin)}</strong>` : "";
        const fare = formatBrl((b.grossFareCents || 0) / 100);
        return `<div style="padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--bg);display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <div>
            <strong>${escapeHtml(t?.driverDisplayName || b.driverId)}</strong> · <span class="pill" style="font-size:0.7rem;">${escapeHtml(status)}</span> · R$ ${fare}${pinHtml}
            <div class="muted" style="font-size:0.78rem;">${escapeHtml(route)}</div>
          </div>
          <button type="button" class="green small" style="width:auto;margin:0;" data-action="openPassengerRideFromList" data-arg="${escapeHtml(b.bookingId)}">Acompanhar →</button>
        </div>`;
      })
      .join("");
    listEl.innerHTML = openReqCards + bookingCards;
  } catch {
    listEl.textContent = "Erro de rede ao consultar viagens.";
  }
}

async function openPassengerOpenRequestFromList(requestId) {
  const req = passengerOpenRequestsCache.find((r) => r.requestId === requestId);
  if (!req) return;
  renderOpenRequestCard(req, req.pickup || null, req.dropoff || null);
  connectOpenRequestStream(req.requestId, currentOpenRequestToken);
  document.getElementById("openRequestCard")?.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function openPassengerRideFromList(bookingId) {
  const item = passengerRidesCache.find((b) => b.bookingId === bookingId);
  if (!item || !item.tracking) return;
  const t = item.tracking;
  await renderConfirmedReceipt(
    {
      response: {
        kind: "openride.booking_receipt",
        bookingId: item.bookingId,
        providerDriverId: item.driverId,
        providerDisplayName: t.driverDisplayName || item.driverId,
        fareCents: item.grossFareCents,
        fareBrl: (item.grossFareCents || 0) / 100,
        scheduledAtIso: t.scheduledAtIso || item.bookedAtIso,
        paymentSettlement: {
          method: item.paymentMethod,
          status: item.paymentStatus,
        },
        handoffChain: [item.driverId],
      },
      boardingPin: t.boardingPin || null,
      shareTrackingUrl: t.shareTrackingUrl || null,
      driverVehicle: t.driverVehicle || null,
      driverAvatarUrl: t.driverAvatarUrl || null,
      driverCompletedRidesCount: t.driverCompletedRidesCount || 0,
    },
    t.pickup || null,
    t.dropoff || null,
  );
  renderLiveTrackingUpdate(t);
  document.getElementById("receiptCard")?.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function refreshPassengerAuthState() {
  try {
    const res = await fetch("/api/passenger/auth/me", { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    requirePassengerAuthFlag = Boolean(data.requirePassengerAuth);
    googleOAuthEnabledFlag = Boolean(data.googleOAuthEnabled);
    const gWrap = document.getElementById("paxGoogleWrap");
    if (gWrap) {
      gWrap.classList.toggle("hidden", !googleOAuthEnabledFlag);
      updateGoogleAuthHref();
    }
    const bar = document.getElementById("paxLoggedInBar");
    const det = document.getElementById("paxAuthDetails");
    const reqBanner = document.getElementById("paxAuthRequiredBanner");
    if (data.authenticated && data.passenger) {
      loggedInPassenger = data.passenger;
      const stats = data.profileStats || {};
      passengerRequestedRidesCount = Number(stats.totalRequestedRides ?? data.requestedRidesCount ?? 0);
      const completedCount = Number(stats.completedRidesCount ?? 0);
      const provPill = document.getElementById("paxProviderPill");
      if (provPill) {
        provPill.textContent = data.passenger.authProvider === "google" ? "✓ Conta Google Verificada" : "✓ E-mail Verificado";
      }
      document.getElementById("paxAccountName").textContent = data.passenger.displayName;
      document.getElementById("paxAccountStats").textContent =
        `· ${passengerRequestedRidesCount} ${passengerRequestedRidesCount === 1 ? "corrida pedida" : "corridas pedidas"} · ${completedCount} ${completedCount === 1 ? "concluída" : "concluídas"}`;

      const repRow = document.getElementById("paxReputationSummaryRow");
      const recsDetails = document.getElementById("paxMyRecsDetails");
      const recsList = document.getElementById("paxMyRecsList");
      const recsSummary = document.getElementById("paxMyRecsSummary");
      const recs = Array.isArray(data.anonymousRecommendations) ? data.anonymousRecommendations : [];
      if (repRow) {
        const ratingTxt = stats.approvedRatingAvg
          ? `★ ${Number(stats.approvedRatingAvg).toFixed(1)} (${Number(stats.approvedRecommendationsCount || recs.length)} recomendações anônimas de motoristas)`
          : "Ainda sem recomendações anônimas — ao concluir corridas, motoristas podem recomendar seu perfil.";
        repRow.textContent = `Reputação do passageiro: ${ratingTxt}`;
      }
      if (recsDetails && recsList && recsSummary) {
        recsDetails.classList.toggle("hidden", recs.length === 0);
        if (recs.length > 0) {
          recsSummary.textContent = `⭐ Ver minhas ${recs.length} recomendações anônimas de motoristas`;
          recsList.innerHTML = recs
            .map(
              (r) => `<div style="padding:8px;border:1px solid var(--border);border-radius:8px;background:var(--bg);font-size:0.82rem;">
                <div><strong>${"★".repeat(Math.max(1, Math.min(5, r.rating || 5)))}</strong> · <span class="muted">${escapeHtml(r.authorLabel || "Motorista anônimo")}</span></div>
                <div style="margin-top:3px;">${escapeHtml(r.comment)}</div>
              </div>`,
            )
            .join("");
        }
      }

      const driveConnBtn = document.getElementById("paxDriveConnectBtn");
      const driveDiscBtn = document.getElementById("paxDriveDisconnectBtn");
      if (driveConnBtn && driveDiscBtn) {
        const connected = Boolean(data.googleDriveConnected);
        driveConnBtn.classList.toggle("hidden", !googleOAuthEnabledFlag || connected);
        driveDiscBtn.classList.toggle("hidden", !googleOAuthEnabledFlag || !connected);
      }

      const nameInput = document.getElementById("passengerName");
      if (nameInput && !nameInput.value.trim()) {
        nameInput.value = data.passenger.displayName;
      }
      bar.classList.remove("hidden");
      det.classList.add("hidden");
      if (reqBanner) reqBanner.classList.add("hidden");
      void refreshPassengerRides();
      void refreshPassengerA2aTokens();
    } else {
      loggedInPassenger = null;
      bar.classList.add("hidden");
      det.classList.remove("hidden");
      if (reqBanner) reqBanner.classList.toggle("hidden", !requirePassengerAuthFlag);
      document.getElementById("paxAuthSummaryLabel").textContent = requirePassengerAuthFlag
        ? "Login obrigatório de Passageiro (Google ou E-mail verificado)"
        : "Entrar ou Criar Conta de Passageiro (opcional — mostra seu histórico de viagens)";
      if (requirePassengerAuthFlag) det.open = true;
    }
  } catch {
    // ignore
  }
}

document.getElementById("paxLoginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("paxAuthMsg");
  msg.textContent = "Autenticando...";
  const res = await fetch("/api/passenger/auth/login", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: document.getElementById("paxLoginEmail").value.trim(),
      password: document.getElementById("paxLoginPass").value,
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.innerHTML = `<span class="error">${escapeHtml(data.error || "Falha ao entrar.")}</span>`;
    return;
  }
  document.getElementById("paxLoginPass").value = "";
  msg.textContent = "";
  await refreshPassengerAuthState();
  if (window.openrideToast) window.openrideToast("Login de passageiro realizado!", "success");
});

document.getElementById("paxRegisterForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("paxAuthMsg");
  msg.textContent = "Criando conta e enviando e-mail de confirmação...";
  const res = await fetch("/api/passenger/auth/register", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      displayName: document.getElementById("paxRegName").value.trim(),
      email: document.getElementById("paxRegEmail").value.trim(),
      password: document.getElementById("paxRegPass").value,
      termsAccepted: document.getElementById("paxRegTerms").checked,
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.innerHTML = `<span class="error">${escapeHtml(data.error || "Falha ao cadastrar.")}</span>`;
    return;
  }
  document.getElementById("paxRegPass").value = "";
  msg.innerHTML = `<span class="ok">${escapeHtml(data.message || "Conta criada! Confirme seu e-mail.")}</span>`;
  if (window.openrideToast) window.openrideToast("Conta criada! Verifique seu e-mail.", "success");
});

document.getElementById("paxForgotForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("paxAuthMsg");
  msg.textContent = "Enviando instruções de redefinição...";
  try {
    const res = await fetch("/api/passenger/auth/forgot-password", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: document.getElementById("paxForgotEmail").value.trim() }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      msg.innerHTML = `<span class="error">${escapeHtml(data.error || "Não foi possível enviar o link.")}</span>`;
      return;
    }
    msg.innerHTML = `<span class="ok">${escapeHtml(data.message || "Se o e-mail estiver cadastrado, enviamos o link de redefinição.")}</span>`;
    if (window.openrideToast) window.openrideToast("Verifique sua caixa de entrada.", "success");
  } catch {
    msg.innerHTML = `<span class="error">Erro de rede ao solicitar redefinição.</span>`;
  }
});

document.getElementById("paxResendForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("paxAuthMsg");
  msg.textContent = "Reenviando e-mail de confirmação...";
  try {
    const res = await fetch("/api/passenger/auth/resend-verification", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: document.getElementById("paxResendEmail").value.trim() }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      msg.innerHTML = `<span class="error">${escapeHtml(data.error || "Não foi possível reenviar.")}</span>`;
      return;
    }
    msg.innerHTML = `<span class="ok">${escapeHtml(data.message || "Se houver conta pendente de confirmação, reenviamos o link.")}</span>`;
    if (window.openrideToast) window.openrideToast("Confirmação reenviada!", "success");
  } catch {
    msg.innerHTML = `<span class="error">Erro de rede ao reenviar confirmação.</span>`;
  }
});

document.getElementById("paxResetForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("paxAuthMsg");
  if (!pendingPaxResetToken) {
    msg.innerHTML = `<span class="error">Link de redefinição ausente ou expirado.</span>`;
    return;
  }
  msg.textContent = "Salvando nova senha...";
  try {
    const res = await fetch("/api/passenger/auth/reset-password", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        token: pendingPaxResetToken,
        newPassword: document.getElementById("paxResetNewPass").value,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      msg.innerHTML = `<span class="error">${escapeHtml(data.error || "Não foi possível redefinir a senha.")}</span>`;
      return;
    }
    pendingPaxResetToken = null;
    document.getElementById("paxResetNewPass").value = "";
    setPaxAuthTab("login");
    msg.innerHTML = `<span class="ok">${escapeHtml(data.message || "Senha atualizada! Agora você já pode entrar.")}</span>`;
    if (window.openrideToast) window.openrideToast("Senha redefinida com sucesso!", "success");
  } catch {
    msg.innerHTML = `<span class="error">Erro de rede ao salvar nova senha.</span>`;
  }
});

// RT-P1-9 (LGPD): Wipe active booking/request tokens, SSE streams, and plaintext IndexedDB safety recordings on logout/delete
async function clearAllPassengerLocalState() {
  stopOpenRequestTimers();
  clearActiveBookingFromStorage();
  clearOpenRequestFromStorage();
  try {
    localStorage.removeItem(PAX_SID_STORAGE_KEY);
  } catch {
    // ignore
  }
  if (liveBookingEvt) {
    liveBookingEvt.close();
    liveBookingEvt = null;
  }
  if (openRequestEvt) {
    openRequestEvt.close();
    openRequestEvt = null;
  }
  if (passengerGpsWatchId !== null && navigator.geolocation) {
    navigator.geolocation.clearWatch(passengerGpsWatchId);
    passengerGpsWatchId = null;
  }
  if (passengerSafetyRecorderCtrl) {
    try {
      passengerSafetyRecorderCtrl.destroy();
    } catch {
      // ignore
    }
    passengerSafetyRecorderCtrl = null;
  }
  currentOffer = null;
  currentReceipt = null;
  currentCancelToken = null;
  currentBoardingPin = null;
  currentShareTrackingUrl = null;
  currentOpenRequest = null;
  currentOpenRequestToken = null;
  currentLiveStatus = null;
  prevLiveStatus = null;
  passengerRidesCache = [];
  chatMessagesCache = [];
  document.getElementById("receiptCard")?.classList.add("hidden");
  document.getElementById("openRequestCard")?.classList.add("hidden");
  document.getElementById("quoteCard")?.classList.add("hidden");
  try {
    if (typeof window.openrideWipeSafetyLocalCache === "function") {
      await window.openrideWipeSafetyLocalCache();
    }
  } catch {
    // ignore
  }
}

async function passengerLogout() {
  await fetch("/api/passenger/auth/logout", { method: "POST", credentials: "same-origin" });
  loggedInPassenger = null;
  await clearAllPassengerLocalState();
  await refreshPassengerAuthState();
  if (window.openrideToast) window.openrideToast("Sessão encerrada e dados locais limpos.", "success");
}

async function deletePassengerAccountUi() {
  const confirmed = window.openrideConfirmModal
    ? await window.openrideConfirmModal({
        title: "Excluir permanentemente sua conta de passageiro?",
        message:
          "Sua conta, tokens A2A pessoais, pedidos, contatos/observações/PINs de corridas no SQLite, conversas e gravações fora de SOS serão apagados, reservas futuras serão canceladas automaticamente e o histórico será anonimizado conforme a LGPD (Art. 18). Esta ação não pode ser desfeita.",
        confirmLabel: "Continuar exclusão",
        cancelLabel: "Cancelar",
        danger: true,
      })
    : window.confirm(
        "Deseja realmente excluir permanentemente sua conta de passageiro e apagar seus dados pessoais (LGPD Art. 18)?",
      );
  if (!confirmed) return;

  const credential = window.openridePromptModal
    ? await window.openridePromptModal({
        title: "Confirme a exclusão da conta",
        message:
          "Digite sua senha atual para confirmar. Se você entrou apenas com o Google (sem senha local), digite EXCLUIR.",
        inputLabel: "Senha atual (ou EXCLUIR para conta Google)",
        inputType: "password",
        placeholder: "Sua senha ou EXCLUIR",
        confirmLabel: "Excluir minha conta",
        cancelLabel: "Cancelar",
        danger: true,
        minLength: 4,
      })
    : null;
  // Strictly abort when user clicks Cancel / closes modal (never submit empty prompt!)
  if (credential === null || !credential.trim()) {
    return;
  }

  const trimmed = credential.trim();
  const isConfirmKeyword = trimmed.toUpperCase() === "EXCLUIR";
  const res = await fetch("/api/passenger/account", {
    method: "DELETE",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      confirmText: "EXCLUIR",
      password: isConfirmKeyword ? undefined : credential,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (window.openrideToast) window.openrideToast(data.error || "Não foi possível excluir a conta.", "error");
    return;
  }
  loggedInPassenger = null;
  await clearAllPassengerLocalState();
  await refreshPassengerAuthState();
  if (window.openrideToast) window.openrideToast("Conta de passageiro excluída e dados purgados (LGPD).", "success");
}

async function loadVehicleCatalogUi() {
  try {
    const res = await fetch("/api/public/vehicle-catalog");
    if (!res.ok) return;
    const data = await res.json();
    const dl = document.getElementById("vehicleCatalogDatalist");
    if (dl && Array.isArray(data.models)) {
      dl.innerHTML = data.models
        .map((m) => `<option value="${escapeHtml(m.displayName)}"></option>`)
        .join("");
    }
    const grid = document.getElementById("prefFeaturesGrid");
    if (grid && Array.isArray(data.features)) {
      grid.innerHTML = data.features
        .map(
          (f) => `<label class="feature-check" title="${escapeHtml(f.description || "")}">
            <input type="checkbox" name="prefVehicleFeature" value="${escapeHtml(f.code)}" />
            <span>${escapeHtml(f.label)}</span>
          </label>`,
        )
        .join("");
    }
  } catch {
    // ignore
  }
}

async function restoreActiveBookingIfPresent(requestedDriverId) {
  let saved = null;
  try {
    const raw = localStorage.getItem(ACTIVE_BOOKING_STORAGE_KEY);
    if (!raw) return;
    saved = JSON.parse(raw);
  } catch {
    clearActiveBookingFromStorage();
    return;
  }
  const r = saved?.receipt;
  const token = saved?.cancelToken;
  if (!r?.providerDriverId || !r?.bookingId || (!token && !loggedInPassenger)) {
    clearActiveBookingFromStorage();
    return;
  }
  try {
    const statusRes = await fetch(
      `/api/public/booking-status/${encodeURIComponent(r.providerDriverId)}/${encodeURIComponent(r.bookingId)}`,
      {
        credentials: "same-origin",
        headers: !loggedInPassenger && token ? { "x-openride-booking-token": token } : {},
      },
    );
    if (!statusRes.ok) {
      if (statusRes.status === 403 || statusRes.status === 404) {
        clearActiveBookingFromStorage();
      }
      return;
    }
    const snap = await statusRes.json();
    // Wave 9.2 + Wave 14 fix: never resurrect ordinary completed/cancelled bookings,
    // EXCEPT preserve the persistent emergency shield when driver cancelled mid-ride!
    const isMidRideDriverCancel =
      snap.liveStatus === "CANCELLED" &&
      snap.cancelledBy === "driver" &&
      Boolean(snap.terminatedEarlyReason);
    if ((snap.liveStatus === "COMPLETED" || snap.liveStatus === "CANCELLED") && !isMidRideDriverCancel) {
      clearActiveBookingFromStorage();
      return;
    }
    // If passenger deliberately opened a different driver's permanent /book/:driverId link while only CONFIRMED (not riding), do not hijack!
    if (
      requestedDriverId &&
      r.providerDriverId !== requestedDriverId &&
      snap.liveStatus === "CONFIRMED"
    ) {
      return;
    }
    await renderConfirmedReceipt(
      {
        response: r,
        passengerCancelToken: token,
        pixQrSvgDataUri: saved.pixQrSvgDataUri,
        whatsappShareText: saved.whatsappShareText,
        driverVehicle: snap.driverVehicle || saved.driverVehicle || null,
      },
      saved.pickup || null,
      saved.dropoff || null,
    );
    renderLiveTrackingUpdate(snap);
  } catch {
    // Keep stored booking for retry once network returns
  }
}

async function startNewBooking() {
  const hasActivePending =
    (currentOpenRequest && (currentOpenRequest.status === "OPEN" || currentOpenRequest.status === "DECLINED")) ||
    (currentReceipt && currentLiveStatus !== "COMPLETED" && currentLiveStatus !== "CANCELLED");
  if (hasActivePending) {
    const ok = window.openrideConfirmModal
      ? await window.openrideConfirmModal({
          title: "Sair desta viagem e iniciar uma nova?",
          message:
            "Você ainda possui uma solicitação ou corrida ativa nesta tela. Iniciar uma nova corrida remove o acompanhamento local deste navegador (a corrida NÃO é cancelada automaticamente). Deseja continuar?",
          confirmLabel: "Iniciar nova corrida",
          cancelLabel: "Voltar ao acompanhamento",
          danger: false,
        })
      : window.confirm("Você ainda possui uma corrida/pedido ativo. Deseja abrir um novo formulário?");
    if (!ok) return;
  }
  stopOpenRequestTimers();
  clearActiveBookingFromStorage();
  clearOpenRequestFromStorage();
  if (liveBookingEvt) {
    liveBookingEvt.close();
    liveBookingEvt = null;
  }
  if (openRequestEvt) {
    openRequestEvt.close();
    openRequestEvt = null;
  }
  if (passengerGpsWatchId !== null) {
    navigator.geolocation.clearWatch(passengerGpsWatchId);
    passengerGpsWatchId = null;
  }
  currentReceipt = null;
  currentDriverVehicle = null;
  currentLiveStatus = null;
  currentCancelToken = null;
  currentOffer = null;
  currentOpenRequest = null;
  currentOpenRequestToken = null;
  document.getElementById("receiptCard").classList.add("hidden");
  document.getElementById("openRequestCard").classList.add("hidden");
  document.getElementById("quoteCard").classList.add("hidden");
  document.getElementById("statusMsg").textContent = "Pronto para uma nova solicitação.";
  document.getElementById("bookingCard").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function init() {
  initSchedulePicker();
  wireAutocomplete("pickup");
  wireAutocomplete("dropoff");
  document.getElementById("minPriceBrl").addEventListener("input", () => { userEditedPrice = true; });
  document.getElementById("maxPriceBrl").addEventListener("input", () => { userEditedPrice = true; });

  const params = new URLSearchParams(location.search);
  const verifyEmailTokenParam = params.get("verifyEmailToken");
  if (verifyEmailTokenParam && verifyEmailTokenParam.length >= 16) {
    // RT-P2-4: Strip token from URL immediately and require explicit user confirmation via CSRF-protected POST
    if (window.history && window.history.replaceState) {
      const cleanUrl = new URL(location.href);
      cleanUrl.searchParams.delete("verifyEmailToken");
      window.history.replaceState({}, "", cleanUrl.pathname + cleanUrl.search + cleanUrl.hash);
    }
    const okConfirm = window.openrideConfirmModal
      ? await window.openrideConfirmModal({
          title: "Confirmar e-mail da conta OpenRide",
          message:
            "Clique no botão abaixo para confirmar seu endereço de e-mail com segurança e ativar sua conta de passageiro.",
          confirmLabel: "Confirmar meu e-mail",
          cancelLabel: "Cancelar",
        })
      : window.confirm("Deseja confirmar seu endereço de e-mail da conta OpenRide agora?");
    if (okConfirm) {
      try {
        const verRes = await fetch("/api/passenger/auth/verify-email", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: verifyEmailTokenParam }),
        });
        const verData = await verRes.json().catch(() => ({}));
        if (verRes.ok && verData.ok) {
          if (window.openrideToast) {
            window.openrideToast(
              verData.message || "E-mail confirmado com sucesso! Sua conta está ativa.",
              "success",
            );
          }
        } else if (window.openrideToast) {
          window.openrideToast(verData.error || "Link de confirmação inválido ou expirado.", "error");
        }
      } catch {
        if (window.openrideToast) {
          window.openrideToast("Erro de rede ao confirmar seu e-mail.", "error");
        }
      }
    }
  }
  if (params.get("emailVerified") === "1" && window.openrideToast) {
    window.openrideToast("E-mail confirmado com sucesso! Sua conta está ativa.", "success");
  }
  if (params.get("driveConnected") === "1" && window.openrideToast) {
    window.openrideToast("☁️ Google Drive conectado! Suas gravações podem ser salvas na pasta OpenRide Segurança.", "success");
  }
  document.getElementById("paxGoogleIncludeDriveCheck")?.addEventListener("change", updateGoogleAuthHref);
  const paxResetTokenParam = params.get("paxResetToken");
  if (paxResetTokenParam && paxResetTokenParam.length >= 16) {
    pendingPaxResetToken = paxResetTokenParam;
    const det = document.getElementById("paxAuthDetails");
    if (det) det.open = true;
    setPaxAuthTab("reset");
    if (window.history && window.history.replaceState) {
      const cleanUrl = new URL(location.href);
      cleanUrl.searchParams.delete("paxResetToken");
      window.history.replaceState({}, "", cleanUrl.pathname + cleanUrl.search);
    }
  }
  await Promise.all([refreshPassengerAuthState(), loadVehicleCatalogUi()]);
  const qPickup = params.get("pickup");
  const qDropoff = params.get("dropoff");
  if (qPickup) document.getElementById("pickupInput").value = qPickup;
  if (qDropoff) document.getElementById("dropoffInput").value = qDropoff;

  let data = { mode: "real", drivers: [] };
  try {
    const res = await fetch("/api/public/drivers");
    if (res.ok) data = await res.json();
  } catch {
    document.getElementById("statusMsg").innerHTML = `<span class="error">Sem conexão com o servidor. Verifique sua internet e recarregue a página.</span>`;
  }
  availableDrivers = data.drivers || [];

  const modePill = document.getElementById("modePill");
  if (data.mode === "real") {
    modePill.className = "pill";
    modePill.textContent = "OpenRide · CNH + EAR Verificada · Taxa R$ 0,00";
  } else {
    modePill.className = "pill demo";
    modePill.textContent = "MODO DEMO · Motoristas Sintéticos · Taxa R$ 0,00";
  }

  const rawBookSegment = pathParts[0] === "book" && pathParts[1] ? decodeURIComponent(pathParts[1]).trim() : null;
  const matchedDirect = rawBookSegment
    ? availableDrivers.find(
        (d) =>
          d.driverId === rawBookSegment ||
          (d.publicSlug && d.publicSlug.toLowerCase() === rawBookSegment.toLowerCase()),
      )
    : null;
  const requestedDriverId = matchedDirect ? matchedDirect.driverId : rawBookSegment;

  const svcApi = window.openrideBookServices;
  if (matchedDirect && svcApi && !params.get("service")) {
    svcApi.setService(matchedDirect.primaryRole || "mobility.passenger.private", { silentCallback: true });
  }

  function repopulateDriverSelectForService(serviceKey, preferDirectDriver) {
    const sel = document.getElementById("driverSelect");
    const filtered = svcApi
      ? availableDrivers.filter((d) => svcApi.driverMatchesService(d, serviceKey))
      : availableDrivers;
    const svcMeta = svcApi ? svcApi.getServiceMeta(serviceKey) : null;
    if (filtered.length > 0) {
      sel.innerHTML = "";
      sel.add(
        new Option(
          svcMeta?.openOptionLabel || "🌐 Qualquer prestador verificado (Pedido Aberto com faixa de preço)",
          "__open__",
        ),
      );
      for (const d of filtered) {
        const titleTag = d.jobTitle ? ` · ${d.jobTitle}` : ` · ${d.vehicleClass}`;
        sel.add(new Option(`${d.displayName} (${d.serviceArea.city}/${d.serviceArea.state}${titleTag})`, d.driverId));
      }
      document.getElementById("driverSelectorWrap").classList.remove("hidden");
      if (preferDirectDriver && filtered.some((d) => d.driverId === preferDirectDriver.driverId)) {
        sel.value = preferDirectDriver.driverId;
        renderDirectModeHeader(preferDirectDriver);
      } else {
        sel.value = "__open__";
        renderOpenModeHeader();
      }
    } else {
      sel.innerHTML = "";
      document.getElementById("driverSelectorWrap").classList.add("hidden");
      renderOpenModeHeader();
    }
  }

  const initialServiceKey = svcApi ? svcApi.getActiveServiceKey() : "mobility.passenger.private";
  repopulateDriverSelectForService(initialServiceKey, matchedDirect);

  const selEl = document.getElementById("driverSelect");
  selEl.addEventListener("change", () => {
    if (selEl.value === "__open__") {
      renderOpenModeHeader();
    } else {
      const picked = availableDrivers.find((d) => d.driverId === selEl.value);
      if (picked) renderDirectModeHeader(picked);
    }
  });

  if (svcApi) {
    svcApi.onServiceChange((nextKey) => {
      repopulateDriverSelectForService(nextKey, null);
    });
  }

  if (availableDrivers.length === 0 && !requestedDriverId) {
    document.getElementById("statusMsg").textContent =
      "Nenhum prestador verificado disponível agora — você pode publicar seu Pedido Aberto mesmo assim e agentes recém-aprovados serão avisados.";
  }

  // Wave 9.2 + Wave 14: Permanent /book/:driverId status & Progressive Onboarding preview (?preview=1)
  if (requestedDriverId && !matchedDirect) {
    try {
      const isPreviewMode = params.get("preview") === "1";
      const stRes = await fetch(`/api/public/drivers/${encodeURIComponent(requestedDriverId)}/status`);
      const st = await stRes.json();
      const banner = document.getElementById("driverUnavailableBanner");
      const titleEl = document.getElementById("driverUnavailableTitle");
      const msgEl = document.getElementById("driverUnavailableMsg");
      if (banner && titleEl && msgEl) {
        if (st.status === "pending_verification" && isPreviewMode) {
          document.getElementById("driverTitle").textContent = `${st.displayName || requestedDriverId} (Prévia)`;
          document.getElementById("driverMeta").textContent =
            "Prévia da sua página permanente de agendamento direto — taxa R$ 0,00.";
          titleEl.textContent = `👀 Prévia do seu link permanente (${st.displayName || requestedDriverId})`;
          msgEl.textContent =
            "É assim que seus passageiros vão ver sua página! Assim que sua CNH Digital com EAR e seu CRLV-e forem aprovados, o agendamento direto e a proposta exclusiva ficam liberados automaticamente neste endereço.";
        } else if (st.status === "pending_vehicle" && isPreviewMode) {
          document.getElementById("driverTitle").textContent = `${st.displayName || requestedDriverId} (Prévia)`;
          document.getElementById("driverMeta").textContent =
            "Prévia da sua página permanente — falta cadastrar os dados do veículo para liberar cotações.";
          titleEl.textContent = `🚘 Prévia do seu link permanente (${st.displayName || requestedDriverId})`;
          msgEl.textContent =
            "Sua CNH+EAR e seu CRLV-e já estão aprovados! Cadastre o modelo, a cor e a placa do carro no seu painel (Configurações → Veículo) para liberar o agendamento direto neste endereço.";
        } else {
          titleEl.textContent =
            st.status === "pending_vehicle"
              ? `${st.displayName || requestedDriverId} está concluindo o cadastro do veículo`
              : st.status === "pending_verification"
                ? `Link permanente de ${st.displayName || requestedDriverId} (em verificação CNH + EAR)`
                : st.status === "suspended"
                  ? `${st.displayName || requestedDriverId} temporariamente indisponível`
                  : `Link de motorista não encontrado (${requestedDriverId})`;
          msgEl.textContent =
            st.message ||
            "Este motorista não está ativo para agendamento direto agora. Você pode publicar um Pedido Aberto para motoristas verificados da região.";
        }
        banner.classList.remove("hidden");
      }
    } catch {
      // ignore network hiccup
    }
  }

  if (qPickup) searchPlace("pickup");
  if (qDropoff) searchPlace("dropoff");
  const restoredOpen = await restoreActiveOpenRequestIfPresent();
  if (!restoredOpen) {
    await restoreActiveBookingIfPresent(requestedDriverId);
  }
}

async function parseIntent() {
  const text = document.getElementById("naturalText").value;
  const msg = document.getElementById("statusMsg");
  msg.textContent = "Buscando endereços de origem e destino...";
  try {
    const res = await fetch("/api/public/parse-intent", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, driverId: activeDriverId || undefined }),
    });
    const data = await res.json();
    if (!data.ok) {
      msg.innerHTML = `<span class="error">${escapeHtml(data.reason || "Não foi possível interpretar a frase.")}</span>`;
      return;
    }
    setSelectedPlace("pickup", {
      label: data.pickup.zoneLabel,
      lat: data.pickup.lat,
      lng: data.pickup.lng,
    });
    setSelectedPlace("dropoff", {
      label: data.dropoff.zoneLabel,
      lat: data.dropoff.lat,
      lng: data.dropoff.lng,
    });
    syncScheduleIsoToLocal(data.scheduledAtIso);
    msg.textContent = `Rota preenchida: ${data.pickup.zoneLabel} → ${data.dropoff.zoneLabel}`;
    if (window.openrideToast) window.openrideToast("Rota e horário preenchidos automaticamente!", "success");
  } catch {
    msg.innerHTML = `<span class="error">Erro de rede ao interpretar a frase. Tente novamente.</span>`;
  }
}

async function ensurePlaceResolved(kind) {
  const current = kind === "pickup" ? selectedPickup : selectedDropoff;
  if (current) return current;
  const found = await searchPlace(kind);
  if (found.length === 0) return null;
  setSelectedPlace(kind, found[0]);
  return found[0];
}

async function requestQuote() {
  syncScheduleLocalToIso();
  const msg = document.getElementById("statusMsg");
  const quoteCard = document.getElementById("quoteCard");
  const receiptCard = document.getElementById("receiptCard");
  const btn = document.getElementById("quoteBtn");
  receiptCard.classList.add("hidden");

  if (!activeDriverId) {
    msg.innerHTML = `<span class="error">Cadastre um motorista primeiro em /cadastro.</span>`;
    return;
  }

  btn.disabled = true;
  setBookingLoading(true, "Carregando... calculando rota e cotação fechada com o motorista");
  msg.textContent = "Calculando rota e preço fechado com o motorista...";

  try {
    const pickup = await ensurePlaceResolved("pickup");
    const dropoff = await ensurePlaceResolved("dropoff");
    if (!pickup || !dropoff) {
      msg.innerHTML = `<span class="error">Informe uma Origem e um Destino válidos no Brasil (ex.: Avenida Paulista, São Paulo e Aeroporto de Congonhas).</span>`;
      return;
    }

    const cleanName =
      document
        .getElementById("passengerName")
        .value.toLowerCase()
        .replace(/[^a-z0-9]/g, "")
        .slice(0, 12) || "web";
    currentPassengerId = loggedInPassenger?.passengerId || `guest_${cleanName}_${getPassengerSessionId()}`;

    const svcApi = window.openrideBookServices;
    const effectiveServiceRole = svcApi ? svcApi.getEffectiveServiceRole() : undefined;
    const effectiveRolePayload = svcApi ? svcApi.getRolePayload() : undefined;

    const res = await fetch("/api/public/quote", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: activeDriverId,
        passengerId: currentPassengerId,
        pickup: {
          lat: pickup.lat,
          lng: pickup.lng,
          zoneLabel: String(pickup.zoneLabel || pickup.label || "Origem").slice(0, 120),
          addressDetail: pickup.label ? String(pickup.label).slice(0, 240) : undefined,
        },
        dropoff: {
          lat: dropoff.lat,
          lng: dropoff.lng,
          zoneLabel: String(dropoff.zoneLabel || dropoff.label || "Destino").slice(0, 120),
          addressDetail: dropoff.label ? String(dropoff.label).slice(0, 240) : undefined,
        },
        scheduledAtIso: document.getElementById("scheduledAt").value.trim(),
        allowHandoff: true,
        serviceRole: effectiveServiceRole,
        rolePayload: effectiveRolePayload,
      }),
    });
    const data = await res.json();
    if (typeof data.guestPassengerId === "string" && data.guestPassengerId.startsWith("guest_")) {
      currentPassengerId = data.guestPassengerId;
    }

    if (data.response?.kind === "openride.quote_offer") {
      currentOffer = data.response;
      const o = currentOffer;
      const handoffBadge = o.viaHandoffFromDriverId
        ? `<div style="margin-bottom:10px;"><span class="pill handoff">Indicação de prestador parceiro: ${escapeHtml(o.handoffChain.join(" → "))}</span></div>`
        : "";
      const bd = o.pricingBreakdown && typeof o.pricingBreakdown === "object" ? o.pricingBreakdown : null;
      const bdRows = [];
      const addRow = (label, cents) => {
        if (typeof cents === "number" && cents > 0) {
          bdRows.push(`<div style="display:flex;justify-content:space-between;gap:8px;"><span>${escapeHtml(label)}</span><strong>R$ ${formatBrl(cents / 100)}</strong></div>`);
        }
      };
      if (bd) {
        addRow("Taxa de saída / acionamento", bd.calloutBaseCents);
        addRow(`Deslocamento até o local (${formatBrl(o.deadheadKm || 0)} km)`, bd.deadheadFeeCents);
        addRow(`Reboque / trajeto (${formatBrl(o.estimatedDistanceKm)} km)`, bd.loadedDistanceFeeCents);
        addRow("Adicional de patins (roda travada)", bd.wheelSkatesAddonCents);
        addRow("Adicional de guincho de cabo / rampa", bd.winchAddonCents);
        addRow("Adicional de emergência noturna", bd.nightEmergencyAddonCents);
        addRow("Adicional de garagem / subsolo", bd.undergroundGarageAddonCents);
        addRow("Tempo de espera / hora parada", bd.extraWaitFeeCents);
        addRow("Pedágios estimados na rota", bd.tollsFeeCents);
        addRow("Ajuste ao valor mínimo do prestador", bd.floorAdjustmentCents);
      }
      const breakdownHtml =
        bdRows.length > 0
          ? `<div style="margin:10px 0;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:var(--bg-subtle);font-size:0.82rem;display:grid;gap:4px;">
              <div style="font-weight:700;color:var(--text);margin-bottom:2px;">🧾 Composição transparente do orçamento:</div>
              ${bdRows.join("")}
            </div>`
          : "";
      document.getElementById("quoteDetails").innerHTML = `
        ${handoffBadge}
        <div class="quote-highlight">
          <div class="quote-metric">
            <div class="q-label">Prestador</div>
            <div class="q-val" style="font-size:1.02rem;">${escapeHtml(o.providerDisplayName)}</div>
          </div>
          <div class="quote-metric" style="border-color:var(--border-accent);background:var(--green-soft);">
            <div class="q-label">Valor fechado</div>
            <div class="q-val" style="color:var(--green);">R$ ${formatBrl(o.fareBrl)}</div>
          </div>
          <div class="quote-metric">
            <div class="q-label">Distância &amp; tempo</div>
            <div class="q-val" style="font-size:1.02rem;">${formatBrl(o.estimatedDistanceKm)} km · ${o.estimatedDurationMin} min</div>
          </div>
        </div>
        ${breakdownHtml}
        <div class="muted" style="font-size:0.82rem;">Taxa da plataforma: <strong>R$ 0,00</strong> · Preço fechado antes do início do atendimento</div>
      `;
      const paySel = document.getElementById("quotePaymentMethodSelect");
      if (paySel) {
        const matchedDrv = availableDrivers.find((d) => d.driverId === o.providerDriverId);
        const accepted =
          Array.isArray(matchedDrv?.acceptedPaymentMethods) && matchedDrv.acceptedPaymentMethods.length > 0
            ? matchedDrv.acceptedPaymentMethods
            : [matchedDrv?.defaultPaymentMode || "pix_on_pickup"];
        const payLabels = {
          pix_on_pickup: "Pix direto no embarque (0% taxa)",
          tap_to_pay_on_pickup: "Cartão / Google Pay / Apple Pay por aproximação no embarque",
          driver_payment_link: "Link oficial do motorista (Cartão / Google Pay / Apple Pay)",
          cash_on_pickup: "Dinheiro no embarque",
          card_preauth_byok: "Cartão / Google Pay / Apple Pay Online (Pré-autorização — só cobra no embarque)",
          pix_api_prepaid: "Pix antecipado via API do motorista (estorno automático)",
        };
        paySel.innerHTML = "";
        for (const m of accepted) {
          paySel.add(new Option(payLabels[m] || m, m));
        }
        if (matchedDrv?.defaultPaymentMode && accepted.includes(matchedDrv.defaultPaymentMode)) {
          paySel.value = matchedDrv.defaultPaymentMode;
        }
      }
      quoteCard.classList.remove("hidden");
      msg.textContent = "Cotação pronta para confirmação.";
      quoteCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else {
      currentOffer = null;
      quoteCard.classList.add("hidden");
      msg.innerHTML = `<span class="error">${escapeHtml(data.response?.reason || data.error || "Não foi possível cotar.")}</span>`;
    }
  } catch (err) {
    currentOffer = null;
    quoteCard.classList.add("hidden");
    msg.innerHTML = `<span class="error">${escapeHtml(err instanceof Error ? err.message : "Erro de rede ao solicitar cotação.")}</span>`;
  } finally {
    setBookingLoading(false);
    btn.disabled = false;
  }
}

async function confirmQuote() {
  if (!currentOffer) return;
  const msg = document.getElementById("statusMsg");
  const confirmBtn = document.getElementById("confirmQuoteBtn");
  if (confirmBtn) confirmBtn.disabled = true;
  setQuoteLoading(true, "Carregando... confirmando sua viagem e ativando o Escudo de Viagem");
  msg.textContent = "Confirmando sua reserva e gerando o Escudo de Viagem...";

  try {
    const passengerContact = document.getElementById("passengerContact")?.value.trim() || undefined;
    const notes = document.getElementById("openNotes")?.value.trim() || undefined;
    const chosenPaymentMethod =
      document.getElementById("quotePaymentMethodSelect")?.value || undefined;
    const res = await fetch("/api/public/confirm", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: currentOffer.quoteId,
        passengerId: currentPassengerId,
        idempotencyKey: `idem_${currentOffer.quoteId}`,
        paymentMethod: chosenPaymentMethod,
        passengerContact,
        notes,
      }),
    });
    const data = await res.json();

    if (data.response?.kind === "openride.booking_receipt") {
      saveActiveBookingToStorage({
        receipt: data.response,
        cancelToken: data.passengerCancelToken || null,
        pickup: selectedPickup,
        dropoff: selectedDropoff,
        pixQrSvgDataUri: data.pixQrSvgDataUri || null,
        whatsappShareText: data.whatsappShareText || "",
        driverVehicle: data.driverVehicle || null,
      });
      await renderConfirmedReceipt(data, selectedPickup, selectedDropoff);
      msg.textContent = "Corrida confirmada com sucesso!";
      if (window.openrideToast) window.openrideToast("Corrida confirmada! Escudo de viagem ativo.", "success");
      document.getElementById("receiptCard").scrollIntoView({ behavior: "smooth", block: "start" });
    } else {
      msg.innerHTML = `<span class="error">${escapeHtml(data.response?.reason || data.error || "Falha na confirmação.")}</span>`;
    }
  } catch (err) {
    msg.innerHTML = `<span class="error">${escapeHtml(err instanceof Error ? err.message : "Erro ao confirmar corrida.")}</span>`;
  } finally {
    setQuoteLoading(false);
    if (confirmBtn) confirmBtn.disabled = false;
  }
}

async function cancelMyBooking() {
  if (!currentReceipt || (!currentCancelToken && !loggedInPassenger)) return;
  const confirmed = window.openrideConfirmModal
    ? await window.openrideConfirmModal({
        title: "Confirmar cancelamento da corrida",
        message:
          "Você tem certeza que deseja cancelar esta corrida confirmada? O horário do motorista será liberado e, caso tenha pago antecipadamente via API Pix, o estorno seguirá a regra da corrida.",
        confirmLabel: "Sim, cancelar corrida",
        cancelLabel: "Voltar e manter corrida",
        danger: true,
      })
    : window.confirm("Tem certeza que deseja cancelar esta corrida?");
  if (!confirmed) return;

  const box = document.getElementById("cancelResultBox");
  const btn = document.getElementById("cancelRideBtn");
  btn.disabled = true;
  box.textContent = "Processando cancelamento seguro...";

  try {
    const res = await fetch("/api/public/cancel", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bookingId: currentReceipt.bookingId,
        driverId: currentReceipt.providerDriverId,
        cancelToken: currentCancelToken || undefined,
        reason: "passenger_cancelled_from_web",
      }),
    });
    const data = await res.json();
    if (res.ok && data.response) {
      currentLiveStatus = "CANCELLED";
      clearActiveBookingFromStorage();
      if (liveBookingEvt) {
        liveBookingEvt.close();
        liveBookingEvt = null;
      }
      const c = data.response;
      const refundLine = c.refundRequired
        ? `<div><strong>Estorno Pix:</strong> R$ ${formatBrl(c.refundAmountCents / 100)} (${escapeHtml(c.paymentStatus)} · <code>${escapeHtml(c.refundId || "")}</code>)</div>`
        : "";
      box.innerHTML = `<div style="padding:12px;border:1px solid var(--amber);border-radius:10px;background:var(--bg-subtle);color:var(--text);">
        <strong>Corrida Cancelada (${escapeHtml(c.bookingId)})</strong>
        <div>${escapeHtml(c.explanation)}</div>
        ${refundLine}
      </div>`;
    } else {
      btn.disabled = false;
      box.innerHTML = `<span class="error">${escapeHtml(data.error || "Não foi possível cancelar esta corrida.")}</span>`;
    }
  } catch {
    btn.disabled = false;
    box.innerHTML = `<span class="error">Erro de rede ao cancelar a corrida. Tente novamente.</span>`;
  }
}

async function copyPix() {
  const txt = document.getElementById("pixPayloadBox").textContent;
  if (window.openrideCopyText) {
    await window.openrideCopyText(txt, "Pix Copia e Cola copiado!");
  } else {
    await navigator.clipboard.writeText(txt);
  }
  document.getElementById("statusMsg").textContent = "Pix Copia e Cola copiado!";
}

async function refreshPassengerA2aTokens() {
  const listEl = document.getElementById("paxA2aTokensList");
  if (!listEl || !loggedInPassenger) return;
  try {
    const res = await fetch("/api/passenger/a2a-tokens", { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    const tokens = Array.isArray(data.tokens) ? data.tokens : [];
    const activeTokens = tokens.filter((t) => t.active);
    if (activeTokens.length === 0) {
      listEl.textContent = `Nenhum token A2A ativo. Hub A2A: ${data.hubDiscoveryUrl || "/.well-known/agent-card.json"}`;
      return;
    }
    listEl.innerHTML = activeTokens
      .map(
        (t) => `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;padding:6px 8px;border:1px solid var(--border);border-radius:8px;background:var(--bg);margin-top:4px;">
          <div>
            <strong>${escapeHtml(t.label)}</strong> · <code>${escapeHtml(t.tokenPrefix)}</code>
            <div class="muted" style="font-size:0.74rem;">Expira em ${escapeHtml(new Date(t.expiresAtIso).toLocaleDateString("pt-BR"))}${t.lastUsedAtIso ? ` · Último uso: ${escapeHtml(new Date(t.lastUsedAtIso).toLocaleString("pt-BR"))}` : ""}</div>
          </div>
          <button type="button" class="danger small" style="width:auto;margin:0;" data-action="revokePassengerA2aTokenUi" data-arg="${escapeHtml(t.tokenId)}">Revogar</button>
        </div>`,
      )
      .join("");
  } catch {
    // ignore
  }
}

async function createPassengerA2aTokenUi() {
  const labelInput = document.getElementById("paxA2aTokenLabelInput");
  const label = (labelInput && labelInput.value ? labelInput.value : "").trim() || "Meu Agente IA";
  const res = await fetch("/api/passenger/a2a-tokens", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ label }),
  });
  const data = await res.json();
  if (!res.ok) {
    if (window.openrideToast) window.openrideToast(data.error || "Não foi possível gerar o token A2A.", "error");
    return;
  }
  if (labelInput) labelInput.value = "";
  const box = document.getElementById("paxA2aNewTokenBox");
  const valEl = document.getElementById("paxA2aNewTokenValue");
  const hintEl = document.getElementById("paxA2aDiscoveryHint");
  if (valEl) valEl.textContent = data.rawToken || "";
  if (hintEl) {
    hintEl.textContent = `Hub AgentCard: ${data.hubDiscoveryUrl || ""} · Diretório: ${data.directoryUrl || ""}`;
  }
  if (box) box.classList.remove("hidden");
  await refreshPassengerA2aTokens();
  if (window.openrideToast) window.openrideToast("Token A2A pessoal gerado!", "success");
}

async function copyNewPassengerA2aToken() {
  const valEl = document.getElementById("paxA2aNewTokenValue");
  const txt = valEl ? valEl.textContent.trim() : "";
  if (!txt) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    await navigator.clipboard.writeText(txt);
    if (window.openrideToast) window.openrideToast("Token A2A copiado!", "success");
  }
}

async function revokePassengerA2aTokenUi(tokenId) {
  if (!tokenId) return;
  const res = await fetch(`/api/passenger/a2a-tokens/${encodeURIComponent(tokenId)}`, {
    method: "DELETE",
    credentials: "same-origin",
  });
  if (res.ok) {
    await refreshPassengerA2aTokens();
    if (window.openrideToast) window.openrideToast("Token A2A revogado imediatamente.", "success");
  }
}

const BOOK_ACTIONS = {
  deletePassengerAccountUi: () => deletePassengerAccountUi(),
  passengerLogout: () => passengerLogout(),
  createPassengerA2aTokenUi: () => createPassengerA2aTokenUi(),
  copyNewPassengerA2aToken: () => copyNewPassengerA2aToken(),
  revokePassengerA2aTokenUi: (arg) => revokePassengerA2aTokenUi(arg),
  setPaxAuthTab: (arg) => setPaxAuthTab(arg),
  switchToOpenBoardFromUnavailable: () => switchToOpenBoardFromUnavailable(),
  setDirectSubMode: (arg) => setDirectSubMode(arg),
  parseIntent: () => parseIntent(),
  useMyGpsForPickup: () => useMyGpsForPickup(),
  searchPlace: (arg) => searchPlace(arg),
  openInGoogleMaps: (arg) => openInGoogleMaps(arg),
  setQuickSchedule: (arg) => setQuickSchedule(arg),
  handlePrimaryBookingAction: () => handlePrimaryBookingAction(),
  promoteDirectProposalToOpen: () => promoteDirectProposalToOpen(),
  cancelOpenRequest: () => cancelOpenRequest(),
  startNewBooking: () => startNewBooking(),
  confirmQuote: () => confirmQuote(),
  dispatchQuotedInvite: (arg) => dispatchQuotedInvite(arg),
  openSafetyCenter: () => openSafetyCenter(),
  dismissPersistentSafetyAlert: () => dismissPersistentSafetyAlert(),
  confirmPassengerBoarding: () => confirmPassengerBoarding(),
  copyRideSummary: () => copyRideSummary(),
  togglePassengerLiveGps: () => togglePassengerLiveGps(),
  copyPix: () => copyPix(),
  enablePassengerBookingPush: () => enablePassengerBookingPush(),
  sendPassengerBookingNudge: () => sendPassengerBookingNudge(),
  loadPassengerChat: () => loadPassengerChat(),
  submitPassengerRecommendation: () => submitPassengerRecommendation(),
  cancelMyBooking: () => cancelMyBooking(),
  closeSafetyCenter: () => closeSafetyCenter(),
  refreshSafetyLocation: () => refreshSafetyLocation(),
  copySafetyLocation: () => copySafetyLocation(),
  copyShareTrackingLink: () => copyShareTrackingLink(),
  triggerPassengerSos: () => triggerPassengerSos(),
  disconnectPassengerDrive: () => disconnectPassengerDrive(),
  refreshPassengerRides: () => refreshPassengerRides(),
  openPassengerRideFromList: (arg) => openPassengerRideFromList(arg),
  openPassengerOpenRequestFromList: (arg) => openPassengerOpenRequestFromList(arg),
};

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState !== "visible") return;
  if (currentOpenRequest && currentOpenRequest.status === "OPEN") {
    void syncOpenRequestSnapshot(currentOpenRequest.requestId, currentOpenRequestToken);
  }
  if (currentReceipt && currentLiveStatus !== "COMPLETED" && currentLiveStatus !== "CANCELLED") {
    void resyncActiveLiveBooking();
  }
});

document.getElementById("pixBoardingConfirmCheck")?.addEventListener("change", () => {
  syncPixBoardingGateUi();
});

document.addEventListener("click", (ev) => {
  const el = ev.target instanceof Element ? ev.target.closest("[data-action]") : null;
  if (!el) return;
  const action = el.getAttribute("data-action");
  const handler = action ? BOOK_ACTIONS[action] : null;
  if (!handler) return;
  if (el.tagName === "A") ev.preventDefault();
  handler(el.getAttribute("data-arg") || undefined);
});

init();
