/**
 * Wave 17C — Multi-Service Dynamic Controller for /book
 * Handles:
 *   - Service selector tabs synced with ?service=<role>
 *   - Dynamic rolePayload fields (Tow Truck, Delivery Moto/Bike/Car, Freight/Moving)
 *   - Live Carpool Solidária route search (GET /api/public/carpool/routes) & atomic seat reservation
 *   - Driver dropdown filtering by matching serviceRole
 */
(function initBookServices() {
  const SERVICE_META = {
    "mobility.passenger.private": {
      tabKey: "passenger",
      label: "Corrida Particular",
      openOptionLabel: "🌐 Qualquer motorista verificado (Pedido Aberto com faixa de preço)",
      pickupLabel: "Origem (endereço, CEP, lat/lng ou link do Google Maps)",
      dropoffLabel: "Destino (endereço, CEP, lat/lng ou link do Google Maps)",
      priceHint: "O primeiro motorista com CNH + EAR e CRLV-e verificados que aceitar um valor dentro desta faixa confirma na hora.",
      showVehiclePrefs: true,
    },
    "roadside.tow_truck": {
      tabKey: "tow",
      label: "Guincho & Resgate 24h",
      openOptionLabel: "🚛 Qualquer guincho verificado na região (Pedido Aberto 24h)",
      pickupLabel: "Onde o veículo está parado? (endereço, rodovia/km ou GPS)",
      dropoffLabel: "Para onde levar o veículo? (oficina, residência ou pátio)",
      priceHint: "O primeiro guincho compatível com peso, altura de garagem e equipamentos que aceitar confirma o resgate.",
      showVehiclePrefs: false,
    },
    "mobility.carpool.cost_share": {
      tabKey: "carpool",
      label: "Carona Solidária (Rateio)",
      openOptionLabel: "🛣️ Buscar rotas de carona solidária",
      pickupLabel: "Cidade de partida",
      dropoffLabel: "Cidade de destino",
      priceHint: "Na Carona Solidária o motorista define pontos fixos e o valor é travado no teto legal de rateio.",
      showVehiclePrefs: false,
    },
    "logistics.delivery": {
      tabKey: "delivery",
      label: "Entregas Rápidas",
      openOptionLabel: "📦 Qualquer entregador verificado (Moto / Bike / Carro)",
      pickupLabel: "Local de retirada da encomenda",
      dropoffLabel: "Local de entrega",
      priceHint: "O primeiro entregador habilitado para o modal selecionado fecha a entrega com 0% de comissão.",
      showVehiclePrefs: false,
    },
    "logistics.freight": {
      tabKey: "freight",
      label: "Frete & Mudança",
      openOptionLabel: "🚚 Qualquer motorista de frete / mudança verificado",
      pickupLabel: "Endereço de carga",
      dropoffLabel: "Endereço de descarga",
      priceHint: "O primeiro freteiro compatível com o porte selecionado aceita dentro da sua faixa.",
      showVehiclePrefs: false,
    },
  };

  let activeServiceKey = "mobility.passenger.private";
  let carpoolAbort = null;
  let carpoolSeq = 0;
  let onServiceChangeCallback = null;

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function normalizeServiceKey(rawRole) {
    const r = String(rawRole || "").trim();
    if (!r) return "mobility.passenger.private";
    if (r === "roadside.tow_truck" || r.startsWith("roadside.")) return "roadside.tow_truck";
    if (r === "mobility.carpool.cost_share") return "mobility.carpool.cost_share";
    if (r.startsWith("logistics.delivery")) return "logistics.delivery";
    if (r.startsWith("logistics.freight") || r.startsWith("logistics.moving") || r === "logistics.rural") {
      return "logistics.freight";
    }
    return "mobility.passenger.private";
  }

  function resolveEffectiveServiceRole() {
    if (activeServiceKey === "logistics.delivery") {
      const sub = document.getElementById("deliveryModalSelect")?.value;
      if (sub === "logistics.delivery.bicycle" || sub === "logistics.delivery.car") return sub;
      return "logistics.delivery.moto";
    }
    if (activeServiceKey === "logistics.freight") {
      const sub = document.getElementById("freightSizeSelect")?.value;
      if (sub === "logistics.moving.heavy") return sub;
      return "logistics.freight.light";
    }
    return activeServiceKey;
  }

  function driverMatchesService(driver, serviceKey) {
    const roles =
      Array.isArray(driver.serviceRoles) && driver.serviceRoles.length > 0
        ? driver.serviceRoles
        : [driver.primaryRole || "mobility.passenger.private"];
    if (serviceKey === "logistics.delivery") {
      return roles.some((r) => r.startsWith("logistics.delivery"));
    }
    if (serviceKey === "logistics.freight") {
      return roles.some((r) => r.startsWith("logistics.freight") || r.startsWith("logistics.moving") || r === "logistics.rural");
    }
    if (serviceKey === "roadside.tow_truck") {
      return roles.some((r) => r.startsWith("roadside."));
    }
    return roles.includes(serviceKey);
  }

  function cssEscapeAttr(val) {
    if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
      return CSS.escape(String(val ?? ""));
    }
    return String(val ?? "").replace(/["\\]/g, "\\$&");
  }

  function inferTowVehicleType(weightKg) {
    if (weightKg <= 450) return "moto";
    if (weightKg <= 1900) return "carro_passeio";
    if (weightKg <= 2800) return "suv_4x4";
    if (weightKg <= 4500) return "utilitario";
    return "pesado";
  }

  function buildRolePayload() {
    if (activeServiceKey === "roadside.tow_truck") {
      const rawWeight = Math.round(Number(document.getElementById("towReqWeightKg")?.value || 1500));
      const targetVehicleWeightKg =
        Number.isFinite(rawWeight) && rawWeight >= 80 && rawWeight <= 45000 ? rawWeight : 1500;
      const rawGarage = Math.round(Number(document.getElementById("towReqGarageHeightCm")?.value || 0));
      const hasGarageHeight = Number.isFinite(rawGarage) && rawGarage >= 120 && rawGarage <= 600;
      const condition = document.getElementById("towReqCondition")?.value || "not_running";
      const wheelsLocked =
        Boolean(document.getElementById("towReqSkates")?.checked) || condition === "locked_wheels";
      const needsWinch = Boolean(document.getElementById("towReqWinch")?.checked);
      const schedVal =
        document.getElementById("scheduledAtLocal")?.value ||
        document.getElementById("scheduledAt")?.value;
      const schedHour = schedVal ? new Date(schedVal).getHours() : new Date().getHours();
      const isNightEmergency = Number.isFinite(schedHour) && (schedHour >= 22 || schedHour < 6);
      const rawTollsBrl = Number(document.getElementById("towReqTollsBrl")?.value || 0);
      const estimatedTollsCents =
        Number.isFinite(rawTollsBrl) && rawTollsBrl > 0 && rawTollsBrl <= 5000
          ? Math.round(rawTollsBrl * 100)
          : 0;
      const rawWaitMin = Math.round(Number(document.getElementById("towReqWaitMin")?.value || 0));
      const extraWaitMinutes =
        Number.isFinite(rawWaitMin) && rawWaitMin > 0 && rawWaitMin <= 1440 ? rawWaitMin : 0;
      return {
        targetVehicleType: inferTowVehicleType(targetVehicleWeightKg),
        targetVehicleWeightKg,
        wheelsLocked,
        needsWinch,
        inUndergroundGarage: hasGarageHeight,
        garageHeightCm: hasGarageHeight ? rawGarage : undefined,
        isNightEmergency,
        extraWaitMinutes,
        estimatedTollsCents,
        vehicleCondition: condition,
      };
    }
    if (activeServiceKey === "logistics.delivery") {
      const rawWeight = Number(document.getElementById("deliveryWeightKg")?.value || 2);
      const parcelWeightKg =
        Number.isFinite(rawWeight) && rawWeight >= 0.1 && rawWeight <= 200 ? rawWeight : 2;
      return {
        parcelWeightKg,
        requiresThermalBag: Boolean(document.getElementById("deliveryThermalCheck")?.checked),
        requiresColdChain: false,
        fragile: Boolean(document.getElementById("deliveryFragileCheck")?.checked),
        itemSummary: (document.getElementById("deliverySummaryInput")?.value || "").trim().slice(0, 120) || undefined,
      };
    }
    if (activeServiceKey === "logistics.freight") {
      const sizeRole = document.getElementById("freightSizeSelect")?.value || "logistics.freight.light";
      const isHeavy = sizeRole === "logistics.moving.heavy";
      const needsHelper = Boolean(document.getElementById("freightHelperCheck")?.checked);
      const hasStairs = Boolean(document.getElementById("freightStairsCheck")?.checked);
      return {
        cargoWeightKg: isHeavy ? 600 : 180,
        cargoVolumeM3: isHeavy ? 8 : 2.5,
        helpersRequested: needsHelper ? 1 : 0,
        stairFlightsCount: hasStairs ? 2 : 0,
        cargoSummary: (document.getElementById("freightSummaryInput")?.value || "").trim().slice(0, 160) || undefined,
      };
    }
    return undefined;
  }

  function applyServiceUi(rawRole, opts = {}) {
    const key = normalizeServiceKey(rawRole);
    activeServiceKey = key;

    // Preserve exact sub-modal when arriving with ?service=logistics.delivery.car or logistics.moving.heavy
    if (rawRole === "logistics.delivery.bicycle" || rawRole === "logistics.delivery.car" || rawRole === "logistics.delivery.moto") {
      const sel = document.getElementById("deliveryModalSelect");
      if (sel) sel.value = rawRole;
    }
    if (rawRole === "logistics.moving.heavy" || rawRole === "logistics.freight.light") {
      const sel = document.getElementById("freightSizeSelect");
      if (sel) sel.value = rawRole;
    }

    document.querySelectorAll("[data-book-service]").forEach((btn) => {
      const selected = btn.getAttribute("data-book-service") === key;
      btn.classList.toggle("active", selected);
      btn.setAttribute("aria-selected", selected ? "true" : "false");
    });

    const isCarpool = key === "mobility.carpool.cost_share";
    document.getElementById("carpoolBrowserSection")?.classList.toggle("hidden", !isCarpool);
    document.getElementById("intentCard")?.classList.toggle("hidden", isCarpool);
    document.getElementById("bookingCard")?.classList.toggle("hidden", isCarpool);

    document.getElementById("towRequestFields")?.classList.toggle("hidden", key !== "roadside.tow_truck");
    document.getElementById("deliveryRequestFields")?.classList.toggle("hidden", key !== "logistics.delivery");
    document.getElementById("freightRequestFields")?.classList.toggle("hidden", key !== "logistics.freight");

    const meta = SERVICE_META[key] || SERVICE_META["mobility.passenger.private"];
    document.getElementById("vehiclePrefsDetails")?.classList.toggle("hidden", !meta.showVehiclePrefs);

    const pLbl = document.querySelector("label[for='pickupInput']");
    const dLbl = document.querySelector("label[for='dropoffInput']");
    const hintEl = document.getElementById("priceHintMsg");
    if (pLbl) pLbl.textContent = meta.pickupLabel;
    if (dLbl) dLbl.textContent = meta.dropoffLabel;
    if (hintEl) hintEl.textContent = meta.priceHint;

    // Adjust sensible default price suggestion for tow truck / freight when user hasn't edited price
    const minEl = document.getElementById("minPriceBrl");
    const maxEl = document.getElementById("maxPriceBrl");
    if (minEl && maxEl && !opts.keepPrices) {
      if (key === "roadside.tow_truck") {
        minEl.value = "180";
        maxEl.value = "280";
      } else if (key === "logistics.freight") {
        minEl.value = "120";
        maxEl.value = "220";
      } else if (key === "logistics.delivery") {
        minEl.value = "15";
        maxEl.value = "30";
      } else {
        minEl.value = "25";
        maxEl.value = "40";
      }
    }

    if (isCarpool) {
      void searchCarpoolRoutes();
    }
    if (typeof onServiceChangeCallback === "function" && !opts.silentCallback) {
      onServiceChangeCallback(key);
    }
  }

  async function searchCarpoolRoutes() {
    const listEl = document.getElementById("carpoolRoutesList");
    if (!listEl) return;

    if (carpoolAbort) carpoolAbort.abort();
    carpoolAbort = new AbortController();
    const seq = ++carpoolSeq;

    const originCity = (document.getElementById("carpoolOriginInput")?.value || "").trim();
    const destinationCity = (document.getElementById("carpoolDestInput")?.value || "").trim();
    const minSeats = Number(document.getElementById("carpoolSeatsFilter")?.value || 1);

    const qs = new URLSearchParams();
    if (originCity) qs.set("originCity", originCity);
    if (destinationCity) qs.set("destinationCity", destinationCity);
    if (minSeats > 1) qs.set("minSeats", String(minSeats));

    listEl.innerHTML = `<div class="muted">Buscando caronas disponíveis...</div>`;

    try {
      const res = await fetch(`/api/public/carpool/routes?${qs.toString()}`, { signal: carpoolAbort.signal });
      if (seq !== carpoolSeq) return;
      const data = await res.json();
      const routes = Array.isArray(data.routes) ? data.routes : [];

      if (routes.length === 0) {
        listEl.innerHTML = `
          <div class="notice-box">
            <strong>Nenhuma rota de carona solidária encontrada para este filtro agora.</strong>
            <div class="muted" style="margin-top:4px;font-size:0.84rem;">
              Tente limpar os filtros de cidade para ver todas as caronas abertas ou <a href="/cadastro">crie sua conta de Carona Solidária</a> para publicar a primeira rota sem fins lucrativos (0% taxa).
            </div>
          </div>`;
        return;
      }

      listEl.innerHTML = routes
        .map((rt) => {
          const depStr = new Date(rt.departureAtIso).toLocaleString("pt-BR", {
            dateStyle: "short",
            timeStyle: "short",
          });
          const seatBrl = (rt.costSharePerSeatCents / 100).toFixed(2).replace(".", ",");
          const wps = Array.isArray(rt.waypoints) ? rt.waypoints : [];
          const pickupWps = wps.filter((w) => w.kind === "pickup" || w.kind === "both");
          const dropoffWps = wps.filter((w) => w.kind === "dropoff" || w.kind === "both");
          const pickupOpts = pickupWps
            .map((w, idx) => `<option value="${esc(w.pointId)}"${idx === 0 ? " selected" : ""}>${esc(w.label)}</option>`)
            .join("");
          const dropoffOpts = dropoffWps
            .map((w, idx) => `<option value="${esc(w.pointId)}"${idx === dropoffWps.length - 1 ? " selected" : ""}>${esc(w.label)}</option>`)
            .join("");
          const routeIdEsc = esc(rt.routeId);
          return `
            <article class="or-carpool-card" data-carpool-card="${routeIdEsc}">
              <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;flex-wrap:wrap;">
                <div>
                  <strong style="font-size:1.05rem;">${esc(rt.originCity)}/${esc(rt.originState)} → ${esc(rt.destinationCity)}/${esc(rt.destinationState)}</strong>
                  <div class="muted" style="font-size:0.82rem;">Motorista: <strong>${esc(rt.driverDisplayName)}</strong> · Saída: ${esc(depStr)} · ~${esc(rt.estimatedDistanceKm)} km</div>
                </div>
                <div style="text-align:right;">
                  <span class="pill">R$ ${seatBrl} / assento</span>
                  <div class="muted" data-cp-avail="${routeIdEsc}" style="font-size:0.76rem;margin-top:4px;">${esc(rt.seatsAvailable)} de ${esc(rt.seatsTotal)} ${rt.seatsAvailable === 1 ? "vaga livre" : "vagas livres"}</div>
                </div>
              </div>
              <div class="muted" style="font-size:0.78rem;">
                ✓ Rateio sem lucro garantido · ✓ Condutor verificado
                ${rt.notes ? ` · ${esc(rt.notes)}` : ""}
              </div>
              <div class="grid-2">
                <div>
                  <label style="margin-top:2px;">Ponto fixo de embarque</label>
                  <select data-cp-pickup="${routeIdEsc}">${pickupOpts}</select>
                </div>
                <div>
                  <label style="margin-top:2px;">Ponto fixo de desembarque</label>
                  <select data-cp-dropoff="${routeIdEsc}">${dropoffOpts}</select>
                </div>
              </div>
              <div class="grid-2">
                <div>
                  <label style="margin-top:2px;">Seu nome</label>
                  <input data-cp-name="${routeIdEsc}" placeholder="Ex.: Maria Silva" maxlength="80" />
                </div>
                <div>
                  <label style="margin-top:2px;">Quantidade de vagas</label>
                  <select data-cp-seats="${routeIdEsc}">
                    ${Array.from({ length: Math.max(1, Math.min(4, rt.seatsAvailable)) }, (_, i) => `<option value="${i + 1}">${i + 1} ${i === 0 ? "assento" : "assentos"}</option>`).join("")}
                  </select>
                </div>
              </div>
              <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <button type="button" class="green small" style="width:auto;margin:0;" data-cp-reserve="${routeIdEsc}">
                  Reservar Carona Solidária (Pix Direto · 0% Taxa) →
                </button>
                <a href="${esc(rt.a2aCardPublicUrl || "#")}" target="_blank" rel="noopener" class="btn secondary small" style="width:auto;margin:0;">Ver ficha verificada ↗</a>
              </div>
              <div class="muted" data-cp-msg="${routeIdEsc}" style="font-size:0.84rem;"></div>
            </article>`;
        })
        .join("");
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (seq !== carpoolSeq) return;
      listEl.innerHTML = `<div class="error">Erro ao buscar rotas de carona. Tente novamente.</div>`;
    }
  }

  async function reserveCarpoolRoute(routeId, btn) {
    const safeRouteAttr = cssEscapeAttr(routeId);
    const msgEl = document.querySelector(`[data-cp-msg="${safeRouteAttr}"]`);
    const pickupPointId = document.querySelector(`[data-cp-pickup="${safeRouteAttr}"]`)?.value || "";
    const dropoffPointId = document.querySelector(`[data-cp-dropoff="${safeRouteAttr}"]`)?.value || "";
    const seatsSelectEl = document.querySelector(`[data-cp-seats="${safeRouteAttr}"]`);
    const seatsRequested = Number(seatsSelectEl?.value || 1);
    const passengerName =
      (document.querySelector(`[data-cp-name="${safeRouteAttr}"]`)?.value || "").trim() ||
      (document.getElementById("passengerName")?.value || "").trim();

    if (passengerName.length < 2) {
      if (msgEl) msgEl.innerHTML = `<span class="error">Informe seu nome para reservar o assento.</span>`;
      return;
    }
    if (!pickupPointId || !dropoffPointId) {
      if (msgEl) msgEl.innerHTML = `<span class="error">Escolha pontos fixos válidos de embarque e desembarque.</span>`;
      return;
    }

    if (btn) btn.disabled = true;
    if (msgEl) msgEl.textContent = "Confirmando sua vaga...";
    try {
      const res = await fetch(`/api/public/carpool/routes/${encodeURIComponent(routeId)}/reserve`, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerName,
          seatsRequested,
          pickupPointId,
          dropoffPointId,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        if (data.code === "PASSENGER_AUTH_REQUIRED") {
          const det = document.getElementById("paxAuthDetails");
          if (det) det.open = true;
          document.getElementById("passengerAuthCard")?.scrollIntoView({ behavior: "smooth", block: "start" });
        }
        if (msgEl) msgEl.innerHTML = `<span class="error">${esc(data.error || "Não foi possível reservar.")}</span>`;
        return;
      }
      const b = data.booking;
      const updatedRoute = data.route;
      if (updatedRoute) {
        const availEl = document.querySelector(`[data-cp-avail="${safeRouteAttr}"]`);
        if (availEl) {
          availEl.textContent =
            updatedRoute.seatsAvailable > 0
              ? `${updatedRoute.seatsAvailable} de ${updatedRoute.seatsTotal} ${updatedRoute.seatsAvailable === 1 ? "vaga livre" : "vagas livres"}`
              : `Lotada (0 de ${updatedRoute.seatsTotal} vagas livres)`;
        }
        if (seatsSelectEl) {
          if (updatedRoute.seatsAvailable > 0) {
            seatsSelectEl.innerHTML = Array.from(
              { length: Math.max(1, Math.min(4, updatedRoute.seatsAvailable)) },
              (_, i) => `<option value="${i + 1}">${i + 1} ${i === 0 ? "assento" : "assentos"}</option>`,
            ).join("");
          } else {
            seatsSelectEl.innerHTML = `<option value="0">Sem vagas</option>`;
            seatsSelectEl.disabled = true;
          }
        }
        if (btn && updatedRoute.seatsAvailable <= 0) {
          btn.disabled = true;
          btn.textContent = "Carona Lotada";
        }
      }
      const totalBrl = (b.totalCostShareCents / 100).toFixed(2).replace(".", ",");
      const veh = data.driverVehicle;
      const vehParts = [];
      if (veh?.model) vehParts.push(esc(veh.model));
      if (veh?.color) vehParts.push(esc(veh.color));
      if (veh?.year) vehParts.push(esc(veh.year));
      const vehHtml = veh?.plate
        ? `<div style="margin-top:6px;font-size:0.86rem;">🚗 <strong>Veículo confirmado para embarque:</strong> ${vehParts.join(" · ")}${vehParts.length ? " · " : ""}Placa <strong><code>${esc(veh.plate)}</code></strong></div>`
        : "";
      const pixHtml = b.pixPayload
        ? `<div style="margin-top:6px;"><strong>Pix Direto (Copia e Cola):</strong><pre class="or-json-viewer" style="max-height:90px;margin-top:4px;">${esc(b.pixPayload)}</pre><button type="button" class="secondary small" style="width:auto;margin-top:6px;" data-cp-copy-pix="${esc(b.pixPayload)}">📋 Copiar Pix Copia e Cola</button></div>`
        : `<div class="muted" style="margin-top:4px;">Acerte o rateio diretamente com o motorista no embarque (0% taxa de plataforma).</div>`;
      if (msgEl) {
        msgEl.innerHTML = `
          <div class="notice-box" style="margin-top:6px;border-color:var(--green);">
            <strong style="color:var(--green);">✓ Vaga reservada!</strong> Reserva <code>${esc(b.bookingId)}</code> · ${esc(b.seatsReserved)} ${b.seatsReserved === 1 ? "assento" : "assentos"} · Total rateio: <strong>R$ ${totalBrl}</strong> (Taxa R$ 0,00).
            ${vehHtml}
            ${pixHtml}
          </div>`;
      }
      if (window.openrideToast) window.openrideToast("Carona solidária reservada com sucesso!", "success");
    } catch {
      if (msgEl) msgEl.innerHTML = `<span class="error">Erro de rede ao reservar carona.</span>`;
    } finally {
      if (btn && btn.textContent !== "Carona Lotada") btn.disabled = false;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("bookServiceTabs")?.addEventListener("click", (ev) => {
      const btn = ev.target instanceof Element ? ev.target.closest("[data-book-service]") : null;
      if (!btn) return;
      const svc = btn.getAttribute("data-book-service");
      if (svc) applyServiceUi(svc);
    });

    document.getElementById("carpoolSearchForm")?.addEventListener("submit", (ev) => {
      ev.preventDefault();
      void searchCarpoolRoutes();
    });

    document.getElementById("carpoolRoutesList")?.addEventListener("click", (ev) => {
      const copyBtn = ev.target instanceof Element ? ev.target.closest("[data-cp-copy-pix]") : null;
      if (copyBtn) {
        const pix = copyBtn.getAttribute("data-cp-copy-pix");
        if (pix && window.openrideCopyText) {
          void window.openrideCopyText(pix, "Pix Copia e Cola copiado!");
        }
        return;
      }
      const btn = ev.target instanceof Element ? ev.target.closest("[data-cp-reserve]") : null;
      if (!btn) return;
      const routeId = btn.getAttribute("data-cp-reserve");
      if (routeId) void reserveCarpoolRoute(routeId, btn);
    });

    // Hydrate initial ?service= and ?pickup=/?dropoff= into Carpool search fields too
    const params = new URLSearchParams(window.location.search);
    const qService = params.get("service");
    const qPickup = params.get("pickup");
    const qDropoff = params.get("dropoff");
    if (qPickup) {
      const el = document.getElementById("carpoolOriginInput");
      if (el) el.value = qPickup;
    }
    if (qDropoff) {
      const el = document.getElementById("carpoolDestInput");
      if (el) el.value = qDropoff;
    }
    if (qService) {
      applyServiceUi(qService, { silentCallback: true });
    }
  });

  window.openrideBookServices = {
    getActiveServiceKey: () => activeServiceKey,
    getEffectiveServiceRole: resolveEffectiveServiceRole,
    getServiceMeta: (key) => SERVICE_META[key || activeServiceKey] || SERVICE_META["mobility.passenger.private"],
    getRolePayload: buildRolePayload,
    driverMatchesService,
    setService: (role, opts) => applyServiceUi(role, opts),
    onServiceChange: (cb) => {
      onServiceChangeCallback = cb;
    },
    searchCarpoolRoutes,
  };
})();
