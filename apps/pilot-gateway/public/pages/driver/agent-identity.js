import { escapeHtml, isUserEditingInside, runLockedAction, state } from "./state.js";
import { loadDashboard } from "./account.js";

const ROLE_ICON = {
  "mobility.passenger.private": "🚗",
  "mobility.carpool.cost_share": "🛣️",
  "mobility.pet": "🐾",
  "mobility.accessible": "♿",
  "mobility.charter_van": "🚐",
  "roadside.tow_truck": "🚛",
  "roadside.assistance": "🔧",
  "logistics.delivery.moto": "🏍️",
  "logistics.delivery.bicycle": "🚲",
  "logistics.delivery.car": "📦",
  "logistics.freight.light": "🚚",
  "logistics.moving.heavy": "🚛",
  "logistics.rural": "🚜",
  "commerce.merchant.restaurant": "🍽️",
  "commerce.merchant.pharmacy": "💊",
  "commerce.merchant.retail": "🏪",
};

const ROLE_FRIENDLY_NAME = {
  "mobility.passenger.private": "Motorista Particular",
  "mobility.carpool.cost_share": "Carona Solidária",
  "mobility.pet": "Transporte Pet",
  "mobility.accessible": "Transporte Acessível",
  "mobility.charter_van": "Van & Fretamento",
  "roadside.tow_truck": "Guincho 24h",
  "roadside.assistance": "Socorro Automotivo",
  "logistics.delivery.moto": "Entregador Moto",
  "logistics.delivery.bicycle": "Entregador Bike",
  "logistics.delivery.car": "Entrega Carro",
  "logistics.freight.light": "Frete Leve",
  "logistics.moving.heavy": "Mudança Baú",
  "logistics.rural": "Frete Rural",
  "commerce.merchant.restaurant": "Restaurante",
  "commerce.merchant.pharmacy": "Farmácia",
  "commerce.merchant.retail": "Comércio Local",
};

let latestAgentData = null;

function syncPrimaryRoleOptions() {
  const sel = document.getElementById("mePrimaryRoleSelect");
  if (!sel) return;
  const checked = Array.from(document.querySelectorAll("input[name='meServiceRole']:checked")).map((cb) => cb.value);
  const currentVal = sel.value;
  sel.innerHTML = "";
  const eligMap = new Map((latestAgentData?.roleEligibility || []).map((e) => [e.role, e]));
  for (const r of checked) {
    const info = eligMap.get(r);
    const label = `${ROLE_ICON[r] || "🔑"} ${info?.defaultJobTitle || r}`;
    sel.add(new Option(label, r));
  }
  if (checked.includes(currentVal)) {
    sel.value = currentVal;
  } else if (checked.length > 0) {
    sel.value = checked[0];
  }
  const hasTow = checked.includes("roadside.tow_truck");
  document.getElementById("meTowCapsWrap")?.classList.toggle("hidden", !hasTow);
}

export function renderAgentIdentitySection(data) {
  latestAgentData = data;
  const card = document.getElementById("agentIdentityCard");
  if (!card) return;
  card.classList.remove("hidden");

  const did = data.agentDid || "";
  const didShort = data.agentDidShort || did;
  const cardUrl = data.a2aCardPublicUrl || `/a2a/${encodeURIComponent(data.driverId)}/.well-known/agent-card.json`;
  const activeRoles = Array.isArray(data.serviceRoles) && data.serviceRoles.length > 0
    ? data.serviceRoles
    : [data.primaryRole || "mobility.passenger.private"];

  // Header badge strip on #driverHeaderCard — clean human-readable category badges (no raw technical IDs)
  const headerDidEl = document.getElementById("driverHeaderDidRow");
  if (headerDidEl) {
    const pills = activeRoles
      .slice(0, 4)
      .map((r) => `<span class="or-role-tag">${escapeHtml(ROLE_ICON[r] || "🔑")} ${escapeHtml(ROLE_FRIENDLY_NAME[r] || r)}</span>`)
      .join("");
    const extraCount = activeRoles.length > 4 ? `<span class="or-role-tag">+${activeRoles.length - 4}</span>` : "";
    headerDidEl.innerHTML = `
      ${pills}${extraCount}
      <button type="button" class="secondary small" style="margin:0;width:auto;min-height:30px;padding:4px 10px;font-size:0.75rem;" data-action="switchCockpitTab" data-arg="conta">⚙️ Categorias</button>
    `;
  }

  const didCode = document.getElementById("meAgentDidCode");
  const thumbCode = document.getElementById("meAgentThumbCode");
  const attBadge = document.getElementById("meAgentAttestationsPill");
  const rawLink = document.getElementById("meAgentCardOpenLink");
  if (didCode) didCode.textContent = did || "Gerando did:key...";
  if (thumbCode) thumbCode.textContent = data.keyThumbprint || "-";
  if (attBadge) {
    const attN = Number(data.attestationsCount || 0);
    attBadge.textContent = `✓ ${attN} ${attN === 1 ? "selo verificado" : "selos verificados"} · LGPD`;
  }
  if (rawLink) rawLink.href = cardUrl;

  if (!isUserEditingInside("agentIdentityCard")) {
    const jobEl = document.getElementById("meJobTitleInput");
    if (jobEl) jobEl.value = data.jobTitle || "";

    const matrix = document.getElementById("meRolesMatrix");
    if (matrix && Array.isArray(data.roleEligibility)) {
      const activeSet = new Set(activeRoles);
      matrix.innerHTML = data.roleEligibility
        .map((item) => {
          const checked = activeSet.has(item.role);
          const locked = !item.allowedNow && !checked;
          const icon = ROLE_ICON[item.role] || "🔑";
          const statusHtml = locked
            ? `<div style="font-size:0.74rem;color:var(--amber);margin-top:2px;">🔒 ${escapeHtml(item.reasonPtBr || "Requer verificação adicional")}</div>`
            : `<div style="font-size:0.74rem;color:var(--green);margin-top:2px;">✓ Liberado nesta conta (${escapeHtml(item.pricingMode === "cost_share_capped" ? "rateio sem lucro" : "0% taxa")})</div>`;
          return `
            <label class="or-role-option ${locked ? "is-locked" : ""}">
              <input type="checkbox" name="meServiceRole" value="${escapeHtml(item.role)}" ${checked ? "checked" : ""} ${locked ? "disabled" : ""} />
              <div>
                <strong style="font-size:0.84rem;display:block;">${icon} ${escapeHtml(item.defaultJobTitle)}</strong>
                <span class="muted" style="font-size:0.74rem;font-family:var(--font-mono);">${escapeHtml(item.role)}</span>
                ${statusHtml}
              </div>
            </label>`;
        })
        .join("");

      syncPrimaryRoleOptions();
      const sel = document.getElementById("mePrimaryRoleSelect");
      if (sel && activeSet.has(data.primaryRole)) {
        sel.value = data.primaryRole;
      }
    }

    const towCaps = data.policy?.capabilities?.["roadside.tow_truck"];
    if (towCaps) {
      const setVal = (id, v) => {
        const el = document.getElementById(id);
        if (el && v !== undefined) el.value = String(v);
      };
      setVal("meTowBedType", towCaps.towBedType);
      setVal("meTowMaxWeightKg", towCaps.maxVehicleWeightKg);
      setVal("meTowGarageHeightCm", towCaps.maxGarageHeightCm);
      setVal("meTowCalloutBase", ((towCaps.calloutBaseCents ?? 15000) / 100).toFixed(2));
      setVal("meTowDeadheadPerKm", ((towCaps.deadheadPerKmCents ?? 450) / 100).toFixed(2));
      setVal("meTowWheelSkatesAddon", ((towCaps.wheelSkatesAddonCents ?? 8000) / 100).toFixed(2));
      setVal("meTowWinchAddon", ((towCaps.winchAddonCents ?? 10000) / 100).toFixed(2));
      setVal("meTowNightAddon", ((towCaps.nightEmergencyAddonCents ?? 5000) / 100).toFixed(2));
      setVal("meTowGarageAddon", ((towCaps.undergroundGarageAddonCents ?? 7000) / 100).toFixed(2));
      const sk = document.getElementById("meTowHasSkates");
      const wn = document.getElementById("meTowHasWinch");
      if (sk) sk.checked = Boolean(towCaps.hasWheelSkates);
      if (wn) wn.checked = Boolean(towCaps.hasWinch);
    }
  }

  // Show Carpool Routes manager card on Tab Operação whenever Carpool role is active!
  const hasCarpool = activeRoles.includes("mobility.carpool.cost_share");
  const cpCard = document.getElementById("carpoolRoutesCard");
  if (cpCard) {
    cpCard.classList.toggle("hidden", !hasCarpool || state.authMode !== "cookie");
    if (hasCarpool && state.authMode === "cookie") {
      void loadMyCarpoolRoutes();
    }
  }
}

async function copyTextWithFallback(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback for non-HTTPS mobile local dev contexts
    }
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  document.body.removeChild(ta);
  return ok;
}

export async function copyAgentDid() {
  if (!latestAgentData?.agentDid) return;
  if (await copyTextWithFallback(latestAgentData.agentDid)) {
    if (window.openrideToast) window.openrideToast("Chave pública did:key copiada!", "success");
  }
}

export async function copyAgentCardUrl() {
  if (!latestAgentData?.a2aCardPublicUrl) return;
  if (await copyTextWithFallback(latestAgentData.a2aCardPublicUrl)) {
    if (window.openrideToast) window.openrideToast("URL do AgentCard A2A copiada!", "success");
  }
}

export async function saveAgentIdentityProfile(triggerBtn) {
  return runLockedAction("save-agent-profile", triggerBtn, async () => {
    const msg = document.getElementById("agentProfileMsg");
    const checked = Array.from(document.querySelectorAll("input[name='meServiceRole']:checked")).map((cb) => cb.value);
    if (checked.length === 0) {
      if (msg) msg.innerHTML = `<span class="err">Selecione pelo menos 1 papel de serviço ativo.</span>`;
      return;
    }
    const primaryRole = document.getElementById("mePrimaryRoleSelect")?.value || checked[0];
    const jobTitle = (document.getElementById("meJobTitleInput")?.value || "").trim();

    const body = {
      primaryRole,
      serviceRoles: checked,
      jobTitle: jobTitle || undefined,
    };

    if (checked.includes("roadside.tow_truck")) {
      const readCents = (id, fallbackBrl) => {
        const raw = document.getElementById(id)?.value;
        const n = raw !== undefined && raw !== "" ? Number(raw) : fallbackBrl;
        return Math.max(0, Math.round((Number.isFinite(n) ? n : fallbackBrl) * 100));
      };
      body.towTruckCapabilities = {
        towBedType: document.getElementById("meTowBedType")?.value || "flatbed_plataforma",
        maxVehicleWeightKg: Number(document.getElementById("meTowMaxWeightKg")?.value || 3500),
        maxGarageHeightCm: Number(document.getElementById("meTowGarageHeightCm")?.value || 240),
        calloutBaseCents: readCents("meTowCalloutBase", 150),
        deadheadPerKmCents: readCents("meTowDeadheadPerKm", 4.5),
        wheelSkatesAddonCents: readCents("meTowWheelSkatesAddon", 80),
        winchAddonCents: readCents("meTowWinchAddon", 100),
        nightEmergencyAddonCents: readCents("meTowNightAddon", 50),
        undergroundGarageAddonCents: readCents("meTowGarageAddon", 70),
        hasWheelSkates: Boolean(document.getElementById("meTowHasSkates")?.checked),
        hasWinch: Boolean(document.getElementById("meTowHasWinch")?.checked),
        operates24h: true,
      };
    }

    if (msg) msg.textContent = "Re-assinando AgentCard Ed25519 e atualizando diretório público...";
    try {
      const res = await fetch("/api/me/agent-profile", {
        method: "PUT",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (msg) msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível atualizar os papéis.")}</span>`;
        return;
      }
      if (msg) {
        msg.innerHTML = `<span class="ok">✓ Perfil atualizado! ${checked.length} ${checked.length === 1 ? "categoria ativa" : "categorias ativas"} na mesma conta e diretório sincronizado.</span>`;
      }
      if (window.openrideToast) window.openrideToast("Papéis A2A atualizados na mesma conta!", "success");
      await loadDashboard();
    } catch {
      if (msg) msg.innerHTML = `<span class="err">Erro de rede ao salvar papéis A2A.</span>`;
    }
  });
}

// ============================================================================
// Carpool Routes Management (/api/me/carpool/routes)
// ============================================================================
function updateCarpoolCapHint() {
  const distKm = Number(document.getElementById("cpDistKm")?.value || 100);
  const tollsBrl = Number(document.getElementById("cpTollsBrl")?.value || 0);
  const seats = Math.max(1, Number(document.getElementById("cpSeatsTotal")?.value || 3));
  const hint = document.getElementById("cpCapHint");
  if (!hint) return;
  // Mirrors Carpool PolicyGuard: fuel (R$ 0.95/km) + tolls divided by (seats + 1 driver)
  const totalCostBrl = distKm * 0.95 + tollsBrl;
  const maxPerSeatBrl = totalCostBrl / (seats + 1);
  hint.textContent = `Teto legal estimado sem lucro: até ~R$ ${maxPerSeatBrl.toFixed(2).replace(".", ",")} por assento (considerando combustível + pedágio divididos entre ${seats + 1} ocupantes).`;
}

export async function loadMyCarpoolRoutes() {
  const listEl = document.getElementById("myCarpoolRoutesList");
  if (!listEl || state.authMode !== "cookie") return;
  try {
    const res = await fetch("/api/me/carpool/routes", { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    const routes = Array.isArray(data.routes) ? data.routes : [];
    if (routes.length === 0) {
      listEl.innerHTML = `<div class="muted">Nenhuma rota de carona publicada ainda.</div>`;
      return;
    }
    listEl.innerHTML = routes
      .map((rt) => {
        const dep = new Date(rt.departureAtIso).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" });
        const seatBrl = (rt.costSharePerSeatCents / 100).toFixed(2).replace(".", ",");
        const booked = (rt.bookings || []).length;
        return `
          <div class="slot" style="flex-wrap:wrap;gap:8px;">
            <div>
              <strong>${escapeHtml(rt.originCity)}/${escapeHtml(rt.originState)} → ${escapeHtml(rt.destinationCity)}/${escapeHtml(rt.destinationState)}</strong>
              <span class="pill" style="margin-left:6px;">${escapeHtml(rt.status)}</span>
              <div class="muted" style="font-size:0.8rem;">Saída: ${escapeHtml(dep)} · R$ ${seatBrl}/assento · ${rt.seatsAvailable}/${rt.seatsTotal} livres · ${booked} ${booked === 1 ? "reserva" : "reservas"}</div>
            </div>
            ${
              rt.status === "OPEN" || rt.status === "FULL"
                ? `<button type="button" class="danger small" data-carpool-cancel="${escapeHtml(rt.routeId)}">Cancelar Rota</button>`
                : ""
            }
          </div>`;
      })
      .join("");
  } catch {
    // ignore
  }
}

async function geocodeCityPoint(query) {
  try {
    const res = await fetch(`/api/public/geocode?q=${encodeURIComponent(query)}`, {
      credentials: "same-origin",
    });
    if (!res.ok) return null;
    const data = await res.json();
    const first = Array.isArray(data.places) ? data.places[0] : null;
    if (first && Number.isFinite(Number(first.lat)) && Number.isFinite(Number(first.lng))) {
      return { lat: Number(first.lat), lng: Number(first.lng) };
    }
  } catch {
    // handled by caller
  }
  return null;
}

export async function publishCarpoolRoute(triggerBtn) {
  return runLockedAction("publish-carpool", triggerBtn, async () => {
    const msg = document.getElementById("cpPublishMsg");
    const originCity = (document.getElementById("cpOriginCity")?.value || "").trim();
    const originState = (document.getElementById("cpOriginState")?.value || "").trim().toUpperCase();
    const destinationCity = (document.getElementById("cpDestCity")?.value || "").trim();
    const destinationState = (document.getElementById("cpDestState")?.value || "").trim().toUpperCase();
    const depLocal = (document.getElementById("cpDepartureLocal")?.value || "").trim();
    const estimatedDistanceKm = Number(document.getElementById("cpDistKm")?.value || 100);
    const estimatedDurationMin = Math.max(15, Math.round(estimatedDistanceKm * 0.9));
    const estimatedTollsCents = Math.round(Number(document.getElementById("cpTollsBrl")?.value || 0) * 100);
    const seatsTotal = Number(document.getElementById("cpSeatsTotal")?.value || 3);
    const costSharePerSeatCents = Math.round(Number(document.getElementById("cpSeatBrl")?.value || 25) * 100);
    const pickupLabel = (document.getElementById("cpPickupPointLabel")?.value || "").trim();
    const dropoffLabel = (document.getElementById("cpDropoffPointLabel")?.value || "").trim();
    const notes = (document.getElementById("cpNotes")?.value || "").trim();

    const depDate = new Date(depLocal);
    if (!originCity || !destinationCity || originState.length !== 2 || destinationState.length !== 2 || Number.isNaN(depDate.getTime())) {
      if (msg) msg.innerHTML = `<span class="err">Preencha cidade/UF de origem, destino e data/hora futura de saída.</span>`;
      return;
    }

    if (msg) msg.textContent = "Geocodificando cidades de origem e destino para o corredor H3...";
    const [originGeo, destGeo] = await Promise.all([
      geocodeCityPoint(`${originCity}, ${originState}, Brasil`),
      geocodeCityPoint(`${destinationCity}, ${destinationState}, Brasil`),
    ]);

    const originLat = originGeo?.lat ?? state.currentPolicy?.baseLocation?.lat;
    const originLng = originGeo?.lng ?? state.currentPolicy?.baseLocation?.lng;
    if (!Number.isFinite(originLat) || !Number.isFinite(originLng) || !destGeo) {
      if (msg) {
        msg.innerHTML = `<span class="err">Não foi possível localizar as coordenadas reais da cidade de origem/destino. Confira o nome da cidade e UF antes de publicar.</span>`;
      }
      return;
    }

    if (msg) msg.textContent = "Validando teto legal e indexando corredor H3...";
    try {
      const res = await fetch("/api/me/carpool/routes", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          originCity,
          originState,
          destinationCity,
          destinationState,
          departureAtIso: depDate.toISOString(),
          estimatedDistanceKm,
          estimatedDurationMin,
          estimatedTollsCents,
          seatsTotal,
          costSharePerSeatCents,
          fuelCentsPerKm: 95,
          waypoints: [
            {
              pointId: "pt-origem",
              label: pickupLabel || `Ponto de Embarque · ${originCity}`,
              lat: originLat,
              lng: originLng,
              kind: "pickup",
              offsetMinutesFromDeparture: 0,
            },
            {
              pointId: "pt-destino",
              label: dropoffLabel || `Ponto de Desembarque · ${destinationCity}`,
              lat: destGeo.lat,
              lng: destGeo.lng,
              kind: "dropoff",
              offsetMinutesFromDeparture: estimatedDurationMin,
            },
          ],
          notes: notes || undefined,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (msg) msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível publicar a carona.")}</span>`;
        return;
      }
      if (msg) msg.innerHTML = `<span class="ok">✓ Rota de carona publicada no corredor H3! Já disponível em /book?service=mobility.carpool.cost_share.</span>`;
      await loadMyCarpoolRoutes();
    } catch {
      if (msg) msg.innerHTML = `<span class="err">Erro de rede ao publicar carona.</span>`;
    }
  });
}

export async function cancelMyCarpoolRoute(routeId, triggerBtn) {
  const confirmed = window.openrideConfirmModal
    ? await window.openrideConfirmModal({
        title: "Cancelar rota de carona solidária?",
        message:
          "Tem certeza que deseja cancelar esta rota? Todas as reservas confirmadas nesta viagem também serão canceladas.",
        confirmLabel: "Sim, cancelar rota",
        cancelLabel: "Manter rota",
        danger: true,
      })
    : window.confirm(
        "Tem certeza que deseja cancelar esta rota de carona solidária? Todas as reservas confirmadas nesta viagem também serão canceladas.",
      );
  if (!confirmed) {
    return;
  }
  return runLockedAction(`cancel-carpool:${routeId}`, triggerBtn, async () => {
    const res = await fetch(`/api/me/carpool/routes/${encodeURIComponent(routeId)}`, {
      method: "DELETE",
      credentials: "same-origin",
    });
    if (res.ok) {
      if (window.openrideToast) window.openrideToast("Rota de carona cancelada.", "success");
      await loadMyCarpoolRoutes();
    } else if (window.openrideToast) {
      window.openrideToast("Não foi possível cancelar a rota de carona.", "error");
    }
  });
}

export function initAgentIdentityListeners() {
  document.getElementById("meRolesMatrix")?.addEventListener("change", () => {
    syncPrimaryRoleOptions();
  });

  for (const id of ["cpDistKm", "cpTollsBrl", "cpSeatsTotal"]) {
    document.getElementById(id)?.addEventListener("input", updateCarpoolCapHint);
  }
  updateCarpoolCapHint();

  const depInput = document.getElementById("cpDepartureLocal");
  if (depInput && !depInput.value) {
    const dt = new Date(Date.now() + 24 * 3_600_000);
    const pad = (n) => String(n).padStart(2, "0");
    depInput.value = `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:00`;
  }

  document.getElementById("myCarpoolRoutesList")?.addEventListener("click", (ev) => {
    const btn = ev.target instanceof Element ? ev.target.closest("[data-carpool-cancel]") : null;
    if (!btn) return;
    const rid = btn.getAttribute("data-carpool-cancel");
    if (rid) void cancelMyCarpoolRoute(rid, btn);
  });
}
