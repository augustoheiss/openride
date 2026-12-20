const map = L.map("map", { zoomControl: true }).setView([-23.5505, -46.6333], 5);
L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
  maxZoom: 19,
  attribution: "&copy; OpenStreetMap contributors",
}).addTo(map);

const corridorLayer = L.layerGroup().addTo(map);
const h3Layer = L.layerGroup().addTo(map);
const vehicleLayer = L.layerGroup().addTo(map);
const directoryLayer = L.layerGroup().addTo(map);
const searchLayer = L.layerGroup().addTo(map);
const userGpsLayer = L.layerGroup().addTo(map);
let userGpsWatchId = null;
let userGpsCenteredOnce = false;

const corridorLines = new Map();
const corridorButtons = new Map();
const vehicleMarkers = new Map();
const h3Polygons = new Map();
const directoryDriversById = new Map();

let selectedCorridorId = "av-das-torres-aeroporto";
let selectedXrayPoint = null;
let latestSnapshot = null;
let currentMode = "demo";
let hasAdjustedInitialRealView = false;
let hasAdjustedInitialDemoView = false;
let lastXrayRefreshMs = 0;

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBr(num) {
  return Number(num).toFixed(1).replace(".", ",");
}

function colorForCongestion(level) {
  if (level === "lento") return "#f87171";
  if (level === "moderado") return "#fbbf24";
  return "#34d399";
}

function renderModeBanner(mode, simulatorRunning) {
  currentMode = mode || "demo";
  const banner = document.getElementById("modeBanner");
  const simBtn = document.getElementById("simToggleBtn");
  banner.classList.remove("hidden");

  if (currentMode === "real") {
    banner.className = "mode-banner real";
    banner.innerHTML =
      `<span><strong>Rede OpenRide Verificada</strong> — Motoristas com CNH + EAR conferida · Taxa de plataforma R$ 0,00.</span>` +
      `<a class="cta-link" href="/book">Pedir Corrida →</a>`;
    simBtn.classList.add("hidden");
  } else {
    banner.className = "mode-banner demo";
    banner.innerHTML =
      `<span><strong>MODO DEMO (dados sintéticos)</strong> — Motoristas Alfa/Beta/Gamma e frota simulada apenas para demonstração. Rode <code>npm run pilot:real</code> para o modo real limpo.</span>`;
    simBtn.classList.remove("hidden");
    if (typeof simulatorRunning === "boolean") {
      simBtn.textContent = simulatorRunning
        ? "Pausar Frota Simulada"
        : "Retomar Frota Simulada";
    }
  }
}

function renderPointXray(place, intel) {
  const box = document.getElementById("xrayContent");
  const hasTelemetry = intel.nearbyVehiclesInH3Disk > 0 || intel.passedTodayInH3Disk > 0;
  const levelLabels = {
    sem_dados: "sem telemetria",
    fluido: "fluido",
    moderado: "moderado",
    lento: "lento",
  };
  const pillClass = hasTelemetry && intel.trafficLevel !== "sem_dados" ? intel.trafficLevel : "demo";
  const pillText = levelLabels[intel.trafficLevel] || "sem telemetria";
  const speedDisplay =
    hasTelemetry && intel.avgSpeedKmhInH3Disk !== null
      ? `${formatBr(intel.avgSpeedKmhInH3Disk)} km/h`
      : "--";
  const radiusKm = (intel.approxRadiusMeters / 1000).toFixed(1).replace(".", ",");
  const pickupTarget =
    place.source === "gps" || place.source === "map-click" || !place.label
      ? `${place.lat.toFixed(6)}, ${place.lng.toFixed(6)}`
      : place.label;
  const pickupQuery = encodeURIComponent(pickupTarget);

  box.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
      <strong id="xrayTitle">${escapeHtml(place.label)}</strong>
      <span class="pill ${pillClass}">${pillText}</span>
    </div>
    <div class="muted" style="font-size:0.8rem;margin-top:2px;">Raio ~${radiusKm} km · H3 Res-9 · ${place.lat.toFixed(5)}, ${place.lng.toFixed(5)}</div>
    <div class="xray-grid">
      <div class="xray-box">
        <div class="muted" style="font-size:0.78rem;">Ativos nesta via/região</div>
        <div class="big">${intel.nearbyVehiclesInH3Disk}</div>
        <div class="muted" style="font-size:0.76rem;">${intel.availableVehiclesInH3Disk} livre(s) · ${intel.onTripVehiclesInH3Disk} em corrida</div>
      </div>
      <div class="xray-box">
        <div class="muted" style="font-size:0.78rem;">Passaram hoje nesta região</div>
        <div class="big">${intel.passedTodayInH3Disk}</div>
        <div class="muted" style="font-size:0.76rem;">contagem anônima deduplicada</div>
      </div>
      <div class="xray-box">
        <div class="muted" style="font-size:0.78rem;">Velocidade média</div>
        <div class="big">${speedDisplay}</div>
        <div class="muted" style="font-size:0.76rem;">média real H3 na área</div>
      </div>
      <div class="xray-box">
        <div class="muted" style="font-size:0.78rem;">Demanda de pedidos (1h)</div>
        <div class="big">${intel.demandLastHourInH3Disk}</div>
        <div class="muted" style="font-size:0.76rem;">cotações/pedidos na área</div>
      </div>
    </div>
    <div style="margin-top:12px;">
      <a class="cta-link" href="/book?pickup=${pickupQuery}">Pedir Corrida a partir desta via →</a>
    </div>
  `;
}

async function inspectRoadAtPoint(place, panMap = true) {
  if (!place || !Number.isFinite(place.lat) || !Number.isFinite(place.lng)) return;
  selectedXrayPoint = place;
  const rings = Number(document.getElementById("xrayRadiusSelect")?.value || 3);
  const box = document.getElementById("xrayContent");
  box.textContent = `Consultando movimentação em ${place.label}...`;

  try {
    const qs = new URLSearchParams({
      lat: String(place.lat),
      lng: String(place.lng),
      radiusRings: String(rings),
    });
    const res = await fetch(`/api/telemetry/point?${qs.toString()}`);
    if (!res.ok) {
      box.textContent = "Não foi possível consultar esta área agora.";
      return;
    }
    const intel = await res.json();
    lastXrayRefreshMs = Date.now();

    searchLayer.clearLayers();
    L.circle([place.lat, place.lng], {
      radius: intel.approxRadiusMeters || rings * 350,
      color: "#38bdf8",
      weight: 1.5,
      dashArray: "6 6",
      fillColor: "#38bdf8",
      fillOpacity: 0.1,
    }).addTo(searchLayer);

    L.circleMarker([place.lat, place.lng], {
      radius: 8,
      color: "#fff",
      weight: 2,
      fillColor: "#38bdf8",
      fillOpacity: 0.95,
    })
      .bindPopup(`<strong>${escapeHtml(place.label)}</strong><br/>${place.lat.toFixed(6)}, ${place.lng.toFixed(6)}`)
      .addTo(searchLayer);

    if (panMap) {
      hasAdjustedInitialRealView = true;
      map.setView([place.lat, place.lng], rings >= 5 ? 13 : 14);
    }

    renderPointXray(place, intel);
  } catch {
    box.textContent = "Erro de rede ao consultar movimentação desta via.";
  }
}

function refreshSelectedPointXrayThrottled() {
  if (!selectedXrayPoint) return;
  if (Date.now() - lastXrayRefreshMs < 10_000) return;
  inspectRoadAtPoint(selectedXrayPoint, false);
}

function renderXray(corridor) {
  const box = document.getElementById("xrayContent");
  if (!corridor) {
    box.textContent = "Selecione um corredor.";
    return;
  }
  const hasTelemetry = corridor.activeNow > 0 || corridor.passedToday > 0;
  const pillClass = hasTelemetry ? escapeHtml(corridor.congestionLevel) : "demo";
  const pillText = hasTelemetry ? escapeHtml(corridor.congestionLevel) : "sem telemetria";
  const speedDisplay = hasTelemetry ? `${formatBr(corridor.avgSpeedKmh)} km/h` : "--";
  box.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
      <strong id="xrayTitle">${escapeHtml(corridor.name)}</strong>
      <span class="pill ${pillClass}">${pillText}</span>
    </div>
    <div class="muted" style="font-size:0.82rem;margin-top:2px;">${escapeHtml(corridor.city)}/${escapeHtml(corridor.state)} · Via livre: ${corridor.freeFlowSpeedKmh} km/h</div>
    <div class="xray-grid">
      <div class="xray-box">
        <div class="muted" style="font-size:0.78rem;">Ativos na via agora</div>
        <div class="big">${corridor.activeNow}</div>
        <div class="muted" style="font-size:0.76rem;">${corridor.availableNow} livre(s) · ${corridor.onTripNow} em corrida</div>
      </div>
      <div class="xray-box">
        <div class="muted" style="font-size:0.78rem;">Passaram hoje nesta via</div>
        <div class="big">${corridor.passedToday}</div>
        <div class="muted" style="font-size:0.76rem;">contagem anônima deduplicada</div>
      </div>
      <div class="xray-box">
        <div class="muted" style="font-size:0.78rem;">Velocidade média</div>
        <div class="big">${speedDisplay}</div>
        <div class="muted" style="font-size:0.76rem;">Ida: ${corridor.forwardNow} · Volta: ${corridor.reverseNow}</div>
      </div>
      <div class="xray-box">
        <div class="muted" style="font-size:0.78rem;">Pedidos recentes (1h)</div>
        <div class="big">${corridor.demandLastHour}</div>
        <div class="muted" style="font-size:0.76rem;">nesta região</div>
      </div>
    </div>
    <div style="margin-top:12px;">
      <a class="cta-link" href="/book">Agendar corrida agora →</a>
    </div>
  `;
}

function selectCorridor(id, panMap = true) {
  selectedCorridorId = id;
  if (!latestSnapshot) return;

  for (const c of latestSnapshot.corridors) {
    const isSel = c.id === selectedCorridorId;
    const btn = corridorButtons.get(c.id);
    if (btn) btn.classList.toggle("selected", isSel);
    const line = corridorLines.get(c.id);
    if (line) {
      line.setStyle({
        color: colorForCongestion(c.congestionLevel),
        weight: isSel ? 7 : 4,
        opacity: isSel ? 0.95 : 0.68,
      });
    }
  }

  const selected =
    latestSnapshot.corridors.find((c) => c.id === selectedCorridorId) ||
    latestSnapshot.corridors[0];
  renderXray(selected);

  if (panMap && selected && selected.waypoints.length > 0) {
    const mid = selected.waypoints[Math.floor(selected.waypoints.length / 2)];
    map.panTo([mid.lat, mid.lng]);
  }
}

function renderSnapshot(snap) {
  latestSnapshot = snap;
  if (snap.mode) {
    renderModeBanner(snap.mode, snap.simulatorRunning);
  }
  const totalActive = Number(snap.totals.activeVehicles || 0);
  const totalAvail = Number(snap.totals.availableVehicles || 0);
  const totalPasses = Number(snap.totals.totalPassesToday || 0);
  const totalDemand = Number(snap.totals.quoteDemandLastHour || 0);
  document.getElementById("kpiActive").textContent = totalActive;
  document.getElementById("kpiAvailable").textContent = totalAvail;
  document.getElementById("kpiPasses").textContent = totalPasses;
  document.getElementById("kpiDemand").textContent = totalDemand;

  const isColdStart = totalActive === 0 && totalPasses === 0 && totalDemand === 0;
  const kpiBar = document.getElementById("mapKpiBar");
  const coldBanner = document.getElementById("coldStartMapBanner");
  if (kpiBar) kpiBar.classList.toggle("hidden", isColdStart);
  if (coldBanner) coldBanner.classList.toggle("hidden", !isColdStart);

  const listEl = document.getElementById("corridorsList");
  const corridorsCard = document.getElementById("corridorsCard");
  const hasStaticCorridors = Array.isArray(snap.corridors) && snap.corridors.length > 0;

  if (!hasStaticCorridors) {
    corridorLayer.clearLayers();
    corridorLines.clear();
    corridorButtons.clear();
    listEl.innerHTML = "";
    corridorsCard.classList.add("hidden");
  } else {
    corridorsCard.classList.remove("hidden");
    if (snap.mode === "demo" && !hasAdjustedInitialDemoView) {
      hasAdjustedInitialDemoView = true;
      map.setView([-25.455, -49.245], 12);
    }
  }

  for (const c of snap.corridors) {
    const isSel = c.id === selectedCorridorId;
    const color = colorForCongestion(c.congestionLevel);
    const tooltipText = `${c.name} · ${c.activeNow} ativo(s) agora · ${c.passedToday} hoje`;

    let line = corridorLines.get(c.id);
    if (!line) {
      const latlngs = c.waypoints.map((w) => [w.lat, w.lng]);
      line = L.polyline(latlngs, {
        color,
        weight: isSel ? 7 : 4,
        opacity: isSel ? 0.95 : 0.68,
      }).addTo(corridorLayer);
      line.bindTooltip(tooltipText);
      line.on("click", () => selectCorridor(c.id, false));
      corridorLines.set(c.id, line);
    } else {
      line.setStyle({
        color,
        weight: isSel ? 7 : 4,
        opacity: isSel ? 0.95 : 0.68,
      });
      line.setTooltipContent(tooltipText);
    }

    let btn = corridorButtons.get(c.id);
    if (!btn) {
      btn = document.createElement("button");
      btn.type = "button";
      btn.className = `corridor-item${isSel ? " selected" : ""}`;
      btn.dataset.corridorId = c.id;
      btn.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
          <strong class="c-name"></strong>
          <span class="pill c-pill"></span>
        </div>
        <div class="muted c-meta" style="font-size:0.8rem;margin-top:3px;"></div>
      `;
      btn.addEventListener("click", () => selectCorridor(c.id, true));
      listEl.appendChild(btn);
      corridorButtons.set(c.id, btn);
    }

    btn.classList.toggle("selected", isSel);
    btn.querySelector(".c-name").textContent = c.name;
    const pill = btn.querySelector(".c-pill");
    const hasTelemetry = c.activeNow > 0 || c.passedToday > 0;
    pill.className = `pill c-pill ${hasTelemetry ? c.congestionLevel : "demo"}`;
    pill.textContent = hasTelemetry ? c.congestionLevel : "sem telemetria";
    btn.querySelector(".c-meta").textContent = hasTelemetry
      ? `Ativos agora: ${c.activeNow} · Passaram hoje: ${c.passedToday} · ${formatBr(c.avgSpeedKmh)} km/h`
      : "Sem telemetria ativa nesta via hoje (aguardando motoristas online)";
  }

  const seenCells = new Set();
  for (const cell of snap.h3Cells) {
    seenCells.add(cell.cellId);
    const hasDemand = cell.quoteDemandLastHour > 0;
    const tip = `H3 ${cell.cellId.slice(0, 10)}… · Carros: ${cell.activeVehicles} · Demanda 1h: ${cell.quoteDemandLastHour}`;
    const style = {
      color: hasDemand ? "#fbbf24" : "#38bdf8",
      weight: 1.2,
      fillColor: hasDemand ? "#fbbf24" : "#38bdf8",
      fillOpacity: hasDemand ? 0.28 : 0.14,
    };

    let poly = h3Polygons.get(cell.cellId);
    if (!poly) {
      poly = L.polygon(cell.boundary, style).bindTooltip(tip).addTo(h3Layer);
      h3Polygons.set(cell.cellId, poly);
    } else {
      poly.setStyle(style);
      poly.setTooltipContent(tip);
    }
  }
  for (const [cellId, poly] of h3Polygons.entries()) {
    if (!seenCells.has(cellId)) {
      h3Layer.removeLayer(poly);
      h3Polygons.delete(cellId);
    }
  }

  const seenVehicles = new Set();
  for (const v of snap.activeVehicles) {
    seenVehicles.add(v.ephemeralId);
    const fillColor = v.status === "available" ? "#34d399" : "#38bdf8";
    const friendlyName = v.bookableDriverId
      ? directoryDriversById.get(v.bookableDriverId)?.displayName || v.bookableDriverId
      : null;
    const bookHtml = v.bookableDriverId
      ? `<br/><a href="/book/${encodeURIComponent(v.bookableDriverId)}" style="color:#0284c7;font-weight:700;">Agendar com ${escapeHtml(friendlyName)}</a>`
      : "";
    const labelTitle = friendlyName
      ? `Motorista ${escapeHtml(friendlyName)}`
      : `Sessão ${escapeHtml(v.ephemeralId)}`;
    const popupHtml =
      `<strong>${labelTitle}</strong> (${v.status === "available" ? "Livre" : "Em corrida"})<br/>` +
      `Via: ${escapeHtml(v.corridorName || "Malha urbana")}<br/>` +
      `${v.directionLabel ? escapeHtml(v.directionLabel) + "<br/>" : ""}` +
      `Velocidade: ${formatBr(v.speedKmh)} km/h · H3: <code>${escapeHtml(v.h3Cell.slice(0, 10))}…</code>${bookHtml}`;

    let marker = vehicleMarkers.get(v.ephemeralId);
    if (!marker) {
      marker = L.circleMarker([v.lat, v.lng], {
        radius: 7,
        color: "#0b1020",
        weight: 2,
        fillColor,
        fillOpacity: 0.95,
      })
        .bindPopup(popupHtml)
        .addTo(vehicleLayer);
      vehicleMarkers.set(v.ephemeralId, marker);
    } else {
      marker.setLatLng([v.lat, v.lng]);
      marker.setStyle({ fillColor });
      marker.setPopupContent(popupHtml);
    }
  }
  for (const [id, marker] of vehicleMarkers.entries()) {
    if (!seenVehicles.has(id)) {
      vehicleLayer.removeLayer(marker);
      vehicleMarkers.delete(id);
    }
  }

  if (hasStaticCorridors && !selectedXrayPoint) {
    const selected =
      snap.corridors.find((c) => c.id === selectedCorridorId) || snap.corridors[0];
    renderXray(selected);
  } else if (selectedXrayPoint) {
    refreshSelectedPointXrayThrottled();
  }

  if (snap.mode === "real" && !hasAdjustedInitialRealView) {
    const firstCell = snap.h3Cells && snap.h3Cells[0];
    if (firstCell && Array.isArray(firstCell.boundary) && firstCell.boundary.length > 0) {
      const latAvg =
        firstCell.boundary.reduce((s, p) => s + p[0], 0) / firstCell.boundary.length;
      const lngAvg =
        firstCell.boundary.reduce((s, p) => s + p[1], 0) / firstCell.boundary.length;
      hasAdjustedInitialRealView = true;
      map.setView([latAvg, lngAvg], 12);
    } else if (snap.activeVehicles && snap.activeVehicles.length > 0) {
      hasAdjustedInitialRealView = true;
      map.setView([snap.activeVehicles[0].lat, snap.activeVehicles[0].lng], 12);
    }
  }
}

async function loadDirectory() {
  const res = await fetch("/api/directory/discover");
  const data = await res.json();
  const el = document.getElementById("directoryList");
  directoryLayer.clearLayers();
  directoryDriversById.clear();
  for (const agent of data.agents || []) {
    directoryDriversById.set(agent.driverId, agent);
  }

  if (!data.agents || data.agents.length === 0) {
    el.innerHTML =
      `<div>Nenhum motorista com agenda pública fixa agora — publique um Pedido Aberto com sua faixa de preço.</div>` +
      `<div style="margin-top:8px;"><a class="cta-link" href="/book">Fazer Pedido Aberto →</a></div>`;
    if (data.mode === "real" && !hasAdjustedInitialRealView) {
      hasAdjustedInitialRealView = true;
      map.setView([-23.5505, -46.6333], 6);
    }
    return;
  }

  const vehicleClassLabel = {
    sedan: "Sedan",
    suv: "SUV",
    executive: "Executivo",
    van: "Van / Utilitário",
  };
  const roleDisplayLabel = (agent) => {
    const p = agent.primaryRole || "mobility.passenger.private";
    if (p === "roadside.tow_truck") return "🚛 Guincho 24h";
    if (p === "mobility.carpool.cost_share") return "🛣️ Carona Solidária";
    if (p.startsWith("logistics.delivery")) return "📦 Entregas";
    if (p.startsWith("logistics.freight") || p.startsWith("logistics.moving")) return "🚚 Frete";
    if (p.startsWith("commerce.merchant")) return "🍽️ Comércio";
    return `🚗 ${vehicleClassLabel[agent.vehicleClass] || agent.vehicleClass || "Motorista"}`;
  };
  const verificationLabel = (agent) => {
    const p = agent.primaryRole || "mobility.passenger.private";
    const verified = agent.compliance?.verificationLevel === "kyc_verified";
    if (!verified) return "Rede Aberta";
    if (p === "mobility.passenger.private") return "✓ CNH + EAR";
    return "✓ Verificado";
  };

  el.innerHTML = data.agents
    .map((a) => {
      const p = a.primaryRole || "mobility.passenger.private";
      const href =
        p === "mobility.carpool.cost_share"
          ? "/book?service=mobility.carpool.cost_share"
          : `/book/${encodeURIComponent(a.driverId)}?service=${encodeURIComponent(p)}`;
      const ctaText =
        p === "roadside.tow_truck"
          ? "Acionar"
          : p === "mobility.carpool.cost_share"
            ? "Ver Carona"
            : p.startsWith("commerce.merchant")
              ? "Abrir"
              : "Agendar";
      return `
    <div class="dir-row">
      <div>
        <strong>${escapeHtml(a.displayName)}</strong>
        <div class="muted" style="font-size:0.8rem;">${escapeHtml(roleDisplayLabel(a))} · ${escapeHtml(a.city)}/${escapeHtml(a.state)} · ${escapeHtml(verificationLabel(a))}</div>
      </div>
      <a class="cta-link" href="${href}">${ctaText}</a>
    </div>`;
    })
    .join("");
}

document.getElementById("mapSearchForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = document.getElementById("mapSearchInput").value.trim();
  const msg = document.getElementById("mapSearchMsg");
  if (q.length < 2) return;
  msg.textContent = `Buscando "${q}" (OSM / ViaCEP / GPS)...`;
  const res = await fetch(`/api/public/geocode?q=${encodeURIComponent(q)}`);
  const data = await res.json();
  const place = (data.places || [])[0];
  if (!place) {
    msg.textContent = `Não encontramos "${q}". Tente incluir cidade/CEP, colar lat, lng ou clicar em 'Google Maps ↗'.`;
    return;
  }
  document.getElementById("xrayAddressInput").value = q;
  document.getElementById("xrayCandidates").innerHTML = "";
  await inspectRoadAtPoint(place, true);
  msg.textContent = `Centralizado em ${place.label} (${place.lat.toFixed(6)}, ${place.lng.toFixed(6)} · fonte: ${place.source}).`;
});

document.getElementById("xraySearchForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = document.getElementById("xrayAddressInput").value.trim();
  const candEl = document.getElementById("xrayCandidates");
  const box = document.getElementById("xrayContent");
  if (q.length < 2) return;
  candEl.innerHTML = "";
  box.textContent = `Buscando "${q}"...`;
  const res = await fetch(`/api/public/geocode?q=${encodeURIComponent(q)}`);
  const data = await res.json();
  const places = data.places || [];
  if (places.length === 0) {
    box.textContent = `Não encontramos "${q}". Tente incluir cidade/UF, CEP ou coordenadas lat, lng.`;
    return;
  }
  if (places.length > 1) {
    candEl.innerHTML = "";
    for (const p of places.slice(0, 4)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "secondary small";
      btn.style.cssText = "text-align:left;width:100%;justify-content:flex-start;";
      btn.textContent = p.label;
      btn.addEventListener("click", () => {
        candEl.innerHTML = "";
        document.getElementById("mapSearchInput").value = p.label;
        inspectRoadAtPoint(p, true);
      });
      candEl.appendChild(btn);
    }
  }
  document.getElementById("mapSearchInput").value = places[0].label;
  await inspectRoadAtPoint(places[0], true);
});

document.getElementById("xrayRadiusSelect").addEventListener("change", () => {
  if (selectedXrayPoint) {
    inspectRoadAtPoint(selectedXrayPoint, false);
  }
});

function openMapSearchInGoogleMaps() {
  const q = document.getElementById("mapSearchInput").value.trim() || "São Paulo, SP";
  window.open(
    `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(q)}`,
    "_blank",
    "noopener",
  );
}

function toggleMyGpsOnMap() {
  const btn = document.getElementById("myGpsBtn");
  const msg = document.getElementById("mapSearchMsg");

  if (userGpsWatchId !== null) {
    navigator.geolocation.clearWatch(userGpsWatchId);
    userGpsWatchId = null;
    userGpsCenteredOnce = false;
    userGpsLayer.clearLayers();
    btn.textContent = "📍 Meu GPS";
    btn.className = "green";
    msg.textContent = "GPS local pausado no mapa.";
    return;
  }

  if (!("geolocation" in navigator)) {
    msg.textContent = "Seu navegador não suporta GPS (Geolocation API).";
    return;
  }

  btn.textContent = "⏳ Obtendo GPS...";
  msg.textContent = "Solicitando permissão de localização do navegador (100% local, nunca enviado ao servidor)...";

  userGpsWatchId = navigator.geolocation.watchPosition(
    (pos) => {
      const lat = pos.coords.latitude;
      const lng = pos.coords.longitude;
      const accuracy = Number.isFinite(pos.coords.accuracy) ? Math.round(pos.coords.accuracy) : 30;
      userGpsLayer.clearLayers();

      L.circle([lat, lng], {
        radius: Math.max(15, Math.min(accuracy, 1500)),
        color: "#38bdf8",
        weight: 1,
        fillColor: "#38bdf8",
        fillOpacity: 0.14,
      }).addTo(userGpsLayer);

      const dotIcon = L.divIcon({
        className: "",
        html: `<div class="user-gps-dot" title="Sua localização GPS"></div>`,
        iconSize: [18, 18],
        iconAnchor: [9, 9],
      });
      L.marker([lat, lng], { icon: dotIcon })
        .bindPopup(
          `<strong>Você está aqui (GPS)</strong><br/>` +
            `<code>${lat.toFixed(6)}, ${lng.toFixed(6)}</code><br/>` +
            `Precisão aproximada: ±${accuracy} m<br/>` +
            `<span style="font-size:11px;color:#475569;">Privado: exibido apenas no seu navegador (não enviado ao servidor).</span><br/>` +
            `<a href="/book?pickup=${encodeURIComponent(`${lat.toFixed(6)}, ${lng.toFixed(6)}`)}" style="color:#0284c7;font-weight:700;font-size:12px;">Pedir corrida daqui →</a>`,
        )
        .addTo(userGpsLayer);

      hasAdjustedInitialRealView = true;
      if (!userGpsCenteredOnce) {
        userGpsCenteredOnce = true;
        map.setView([lat, lng], 15);
      }

      btn.textContent = "⏹ Parar Meu GPS";
      btn.className = "danger";
      msg.textContent = `GPS ativo (100% local no seu navegador): ${lat.toFixed(5)}, ${lng.toFixed(5)} (±${accuracy} m).`;
    },
    (err) => {
      if (userGpsWatchId !== null) {
        navigator.geolocation.clearWatch(userGpsWatchId);
        userGpsWatchId = null;
      }
      userGpsCenteredOnce = false;
      btn.textContent = "📍 Meu GPS";
      btn.className = "green";
      const httpsHint =
        location.protocol !== "https:" && location.hostname !== "127.0.0.1" && location.hostname !== "localhost"
          ? " No celular fora de localhost, o navegador exige HTTPS."
          : "";
      msg.textContent = `Não foi possível ler seu GPS (${err.message || "permissão negada"}).${httpsHint}`;
    },
    { enableHighAccuracy: true, maximumAge: 5000, timeout: 10000 },
  );
}

map.on("click", (ev) => {
  const lat = ev.latlng.lat.toFixed(6);
  const lng = ev.latlng.lng.toFixed(6);
  const coordsText = `${lat}, ${lng}`;

  const popupRoot = document.createElement("div");
  const titleEl = document.createElement("strong");
  titleEl.textContent = "Coordenadas do Ponto";
  popupRoot.appendChild(titleEl);
  popupRoot.appendChild(document.createElement("br"));
  const codeEl = document.createElement("code");
  codeEl.textContent = coordsText;
  popupRoot.appendChild(codeEl);
  popupRoot.appendChild(document.createElement("br"));

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.textContent = "Copiar lat, lng";
  copyBtn.style.cssText =
    "margin-top:6px;width:auto;min-height:auto;padding:4px 10px;border-radius:6px;border:1px solid #38bdf8;background:#172546;color:#fff;cursor:pointer;font-size:12px;";
  copyBtn.addEventListener("click", () => {
    if (window.openrideCopyText) {
      window.openrideCopyText(coordsText, "Coordenadas copiadas!");
    } else if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(coordsText).catch(() => {});
    }
  });
  popupRoot.appendChild(copyBtn);

  L.popup().setLatLng(ev.latlng).setContent(popupRoot).openOn(map);
  inspectRoadAtPoint(
    {
      label: `Ponto selecionado (${lat}, ${lng})`,
      lat: ev.latlng.lat,
      lng: ev.latlng.lng,
      source: "map-click",
    },
    false,
  );
});

async function toggleSimulator() {
  const res = await fetch("/api/telemetry/sim/toggle", { method: "POST" });
  const data = await res.json();
  if (res.ok) {
    document.getElementById("simToggleBtn").textContent = data.simulatorRunning
      ? "Pausar Frota Simulada"
      : "Retomar Frota Simulada";
  }
}

document.getElementById("simToggleBtn")?.addEventListener("click", () => { void toggleSimulator(); });
document.getElementById("myGpsBtn")?.addEventListener("click", toggleMyGpsOnMap);
document.getElementById("openMapGoogleMapsBtn")?.addEventListener("click", openMapSearchInGoogleMaps);

fetch("/api/telemetry/snapshot")
  .then((r) => r.json())
  .then((snap) => {
    renderSnapshot(snap);
  });

const evt = new EventSource("/api/telemetry/stream");
evt.onmessage = (e) => renderSnapshot(JSON.parse(e.data));

window.addEventListener("pagehide", () => {
  evt.close();
});

loadDirectory();
setInterval(() => {
  if (!document.hidden) loadDirectory();
}, 30000);
