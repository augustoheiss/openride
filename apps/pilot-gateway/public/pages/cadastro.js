let basePlace = null;
let searchTimer = null;
let baseSearchAbort = null;
let baseSearchSeq = 0;
let resolvedTermsVersion = "2026-12-19-v3";

function updateMarginPreview() {
  const price = Number(document.getElementById("pricePerKm").value || 0);
  const cost = Number(document.getElementById("operatingCost").value || 0);
  const net = Math.max(0, price - cost);
  document.getElementById("marginPerKmVal").textContent =
    `R$ ${net.toFixed(2).replace(".", ",")}/km`;
}
document.getElementById("pricePerKm").addEventListener("input", updateMarginPreview);
document.getElementById("operatingCost").addEventListener("input", updateMarginPreview);
updateMarginPreview();

const EAR_REQUIRED_ROLES = new Set([
  "mobility.passenger.private",
  "mobility.accessible",
  "mobility.charter_van",
]);

const NON_VEHICLE_ROLES = new Set([
  "logistics.delivery.bicycle",
  "roadside.assistance",
  "commerce.merchant.restaurant",
  "commerce.merchant.pharmacy",
  "commerce.merchant.retail",
]);

function roleRequiresVehicle(role) {
  return !NON_VEHICLE_ROLES.has(role);
}

function normalizePlateClient(raw) {
  const cleaned = String(raw || "").trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  return /^[A-Z]{3}\d[A-Z0-9]\d{2}$/.test(cleaned) ? cleaned : null;
}

const ROLE_PLACEHOLDER_HINTS = {
  "mobility.passenger.private": {
    jobTitle: "Ex.: Motorista Particular Executivo",
    displayName: "Ex.: Carlos Eduardo · Particular SP",
    pricePerKm: "3.50",
    minFare: "30.00",
    operatingCost: "1.10",
    minNetPerKm: "1.90",
  },
  "roadside.tow_truck": {
    jobTitle: "Ex.: Guincho Plataforma 24h",
    displayName: "Ex.: Guincho Plataforma Sul",
    pricePerKm: "8.00",
    minFare: "180.00",
    operatingCost: "2.20",
    minNetPerKm: "3.00",
  },
  "mobility.carpool.cost_share": {
    jobTitle: "Ex.: Carona Solidária Intermunicipal",
    displayName: "Ex.: Lucas · Carona PR-SC",
    pricePerKm: "0.95",
    minFare: "15.00",
    operatingCost: "0.70",
    minNetPerKm: "0.10",
  },
  "logistics.delivery.moto": {
    jobTitle: "Ex.: Entregador Moto Rápido (Baú Térmico)",
    displayName: "Ex.: Rafael Moto Expresso",
    pricePerKm: "2.00",
    minFare: "15.00",
    operatingCost: "0.55",
    minNetPerKm: "1.00",
  },
  "logistics.delivery.bicycle": {
    jobTitle: "Ex.: Entregador Bike Centro",
    displayName: "Ex.: Pedro Bike Entregas",
    pricePerKm: "1.80",
    minFare: "12.00",
    operatingCost: "0.15",
    minNetPerKm: "1.00",
  },
  "logistics.freight.light": {
    jobTitle: "Ex.: Frete Leve & Carretos (Fiorino)",
    displayName: "Ex.: Marcos Fretes & Carretos",
    pricePerKm: "4.50",
    minFare: "90.00",
    operatingCost: "1.40",
    minNetPerKm: "2.20",
  },
};

function syncRoleFields(isUserChange = false) {
  const roleEl = document.getElementById("primaryRole");
  if (!roleEl) return;
  const role = roleEl.value;
  const isTow = role === "roadside.tow_truck";
  const isCarpool = role === "mobility.carpool.cost_share";
  const needsEar = EAR_REQUIRED_ROLES.has(role);
  const needsVehicle = roleRequiresVehicle(role);
  document.getElementById("towTruckCapsBox")?.classList.toggle("hidden", !isTow);
  document.getElementById("hasEarRow")?.classList.toggle("hidden", !needsEar);
  document.getElementById("towComplianceHint")?.classList.toggle("hidden", !isTow);
  document.getElementById("carpoolComplianceHint")?.classList.toggle("hidden", !isCarpool);
  document.getElementById("vehicleSectionWrap")?.classList.toggle("hidden", !needsVehicle);
  document.getElementById("vehicleClassWrap")?.classList.toggle("hidden", isTow);
  if (isTow) {
    const vc = document.getElementById("vehicleClass");
    if (vc) vc.value = "van";
  }
  const modelLbl = document.getElementById("vehicleModelLabel");
  const colorLbl = document.getElementById("vehicleColorLabel");
  const modelEl = document.getElementById("vehicleModel");
  if (modelLbl) modelLbl.textContent = isTow ? "Modelo do caminhão / guincho *" : "Modelo do carro *";
  if (colorLbl) colorLbl.textContent = isTow ? "Cor do caminhão *" : "Cor do carro *";
  if (modelEl) modelEl.placeholder = isTow ? "Ex.: VW Delivery Express Plataforma" : "Ex.: Toyota Corolla";
  const earInput = document.getElementById("hasEar");
  if (earInput) {
    earInput.required = needsEar;
    if (!needsEar) earInput.checked = false;
  }
  for (const fieldId of ["vehicleModel", "vehicleColor", "vehiclePlate"]) {
    const el = document.getElementById(fieldId);
    if (el) el.required = needsVehicle;
  }
  const hints = ROLE_PLACEHOLDER_HINTS[role] || ROLE_PLACEHOLDER_HINTS["mobility.passenger.private"];
  const jobEl = document.getElementById("jobTitle");
  const nameEl = document.getElementById("displayName");
  if (jobEl) jobEl.placeholder = hints.jobTitle;
  if (nameEl) nameEl.placeholder = hints.displayName;
  const optHint = document.getElementById("optionalSetupHint");
  if (optHint) {
    optHint.textContent = `Você pode pular esta parte agora e editar tudo depois no seu painel. Já deixamos valores padrão (R$ ${hints.pricePerKm.replace(".", ",")}/km · mínima R$ ${hints.minFare.replace(".", ",")}).`;
  }
  if (isUserChange) {
    document.getElementById("pricePerKm").value = hints.pricePerKm;
    document.getElementById("minFare").value = hints.minFare;
    document.getElementById("operatingCost").value = hints.operatingCost;
    document.getElementById("minNetPerKm").value = hints.minNetPerKm;
    updateMarginPreview();
  }
}
document.getElementById("primaryRole")?.addEventListener("change", () => syncRoleFields(true));
syncRoleFields(false);

function setResolvedPlace(place) {
  basePlace = place;
  const cityEl = document.getElementById("city");
  const candidateCity = place.city || (!String(place.label || "").startsWith("Ponto GPS") ? place.label.split(",")[0].trim() : "");
  if (candidateCity) {
    cityEl.value = candidateCity;
  }
  if (place.state && place.state.length === 2) {
    document.getElementById("state").value = place.state.toUpperCase();
  }
  document.getElementById("baseLat").value = String(place.lat);
  document.getElementById("baseLng").value = String(place.lng);
  document.getElementById("baseSuggestions").innerHTML = "";
  const info = document.getElementById("baseResolved");
  info.className = "ok";
  info.textContent = `✓ Base definida: ${place.label} (${place.lat.toFixed(4)}, ${place.lng.toFixed(4)} · fonte: ${place.source})`;
}

async function searchBasePlaces(query) {
  const q = query.trim();
  const box = document.getElementById("baseSuggestions");
  if (q.length < 2) {
    if (baseSearchAbort) baseSearchAbort.abort();
    box.innerHTML = "";
    return [];
  }
  if (baseSearchAbort) baseSearchAbort.abort();
  baseSearchAbort = new AbortController();
  const seq = ++baseSearchSeq;
  box.innerHTML = `<div class="muted" style="font-size:0.82rem;">Buscando endereço...</div>`;

  let data;
  try {
    const res = await fetch(`/api/public/geocode?q=${encodeURIComponent(q)}`, {
      signal: baseSearchAbort.signal,
    });
    if (seq !== baseSearchSeq) return [];
    data = await res.json();
  } catch (err) {
    if (err && err.name === "AbortError") return [];
    if (seq !== baseSearchSeq) return [];
    box.innerHTML = `<div class="muted">Erro de conexão ao buscar endereço. Tente novamente.</div>`;
    return [];
  }
  const places = data.places || [];
  box.innerHTML = "";

  if (places.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "Nenhum local encontrado. Tente incluir cidade e estado (ex.: Avenida Paulista, São Paulo, SP).";
    box.appendChild(empty);
    return [];
  }

  if (places.length === 1 && (places[0].source === "direct-coords" || places[0].source === "maps-url")) {
    setResolvedPlace(places[0]);
    return places;
  }

  for (const p of places) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "suggest-item";
    btn.textContent = `${p.label}${p.state ? " · " + p.state : ""} (${p.lat.toFixed(4)}, ${p.lng.toFixed(4)})`;
    btn.addEventListener("click", () => {
      document.getElementById("baseQuery").value = p.label;
      setResolvedPlace(p);
    });
    box.appendChild(btn);
  }
  return places;
}

document.getElementById("openBaseMapsBtn").addEventListener("click", () => {
  const q = document.getElementById("baseQuery").value.trim() || "São Paulo, SP";
  window.open(
    `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(q)}`,
    "_blank",
    "noopener",
  );
});

document.getElementById("baseGpsBtn").addEventListener("click", () => {
  const btn = document.getElementById("baseGpsBtn");
  const resolvedEl = document.getElementById("baseResolved");
  if (!("geolocation" in navigator)) {
    resolvedEl.textContent = "Navegador sem suporte a GPS.";
    return;
  }
  btn.disabled = true;
  btn.textContent = "⏳ GPS...";
  resolvedEl.textContent = "Obtendo sua localização GPS atual...";
  navigator.geolocation.getCurrentPosition(
    async (pos) => {
      const coords = `${pos.coords.latitude.toFixed(6)}, ${pos.coords.longitude.toFixed(6)}`;
      document.getElementById("baseQuery").value = coords;
      await searchBasePlaces(coords);
      btn.disabled = false;
      btn.textContent = "📍 Meu GPS";
    },
    (err) => {
      btn.disabled = false;
      btn.textContent = "📍 Meu GPS";
      resolvedEl.textContent = `Não foi possível ler seu GPS (${err.message || "permissão negada"}). Digite sua cidade ou endereço.`;
    },
    { enableHighAccuracy: true, timeout: 10000, maximumAge: 5000 },
  );
});

document.getElementById("searchBaseBtn").addEventListener("click", () => {
  searchBasePlaces(document.getElementById("baseQuery").value);
});

document.getElementById("baseQuery").addEventListener("input", (e) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    searchBasePlaces(e.target.value);
  }, 450);
});

document.getElementById("registerForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("formMsg");
  const submitBtn = document.getElementById("submitBtn");
  msg.className = "muted";
  msg.textContent = "Criando sua conta de motorista...";
  submitBtn.disabled = true;

  try {
    let lat = Number(document.getElementById("baseLat").value);
    let lng = Number(document.getElementById("baseLng").value);
    let city = document.getElementById("city").value.trim();
    let state = document.getElementById("state").value.trim().toUpperCase();

    if (!Number.isFinite(lat) || !Number.isFinite(lng) || (lat === 0 && lng === 0)) {
      const query = document.getElementById("baseQuery").value.trim() || `${city} ${state}`.trim();
      const found = await searchBasePlaces(query);
      if (found.length === 0) {
        throw new Error("Informe e busque sua cidade/região base antes de cadastrar.");
      }
      setResolvedPlace(found[0]);
      lat = found[0].lat;
      lng = found[0].lng;
      city = document.getElementById("city").value.trim();
      state = document.getElementById("state").value.trim().toUpperCase();
    }

    if (state.length !== 2) {
      throw new Error("Informe a UF com 2 letras (ex.: SP, PR, RJ).");
    }

    const selectedRole = document.getElementById("primaryRole")?.value || "mobility.passenger.private";
    const needsVehicle = roleRequiresVehicle(selectedRole);
    const vehicleModelVal = document.getElementById("vehicleModel").value.trim();
    const vehicleColorVal = document.getElementById("vehicleColor").value.trim();
    const vehiclePlateRaw = document.getElementById("vehiclePlate").value.trim();
    if (needsVehicle) {
      if (vehicleModelVal.length < 2) {
        throw new Error("Informe o modelo do seu veículo (conforme o CRLV-e) para que o passageiro possa conferir no embarque.");
      }
      if (vehicleColorVal.length < 2) {
        throw new Error("Informe a cor do seu veículo (conforme o CRLV-e) para conferência no embarque.");
      }
      if (!normalizePlateClient(vehiclePlateRaw)) {
        throw new Error("Informe uma placa válida no padrão Mercosul (ex.: ABC1D23) ou antigo (ex.: ABC-1234). Ela fica protegida e só aparece ao passageiro após confirmar a corrida.");
      }
    }
    const isTowRole = selectedRole === "roadside.tow_truck";
    const isCarpoolRole = selectedRole === "mobility.carpool.cost_share";
    const jobTitleVal = document.getElementById("jobTitle")?.value.trim() || undefined;
    const readTowCents = (id, fallbackBrl) => {
      const raw = document.getElementById(id)?.value;
      const n = raw !== undefined && raw !== "" ? Number(raw) : fallbackBrl;
      return Math.max(0, Math.round((Number.isFinite(n) ? n : fallbackBrl) * 100));
    };
    const towTruckCapabilities = isTowRole
      ? {
          towBedType: document.getElementById("towBedType")?.value || "flatbed_plataforma",
          maxVehicleWeightKg: Number(document.getElementById("towMaxWeightKg")?.value || 3500),
          maxGarageHeightCm: Number(document.getElementById("towGarageHeightCm")?.value || 240),
          hasWheelSkates: Boolean(document.getElementById("towHasWheelSkates")?.checked),
          hasWinch: Boolean(document.getElementById("towHasWinch")?.checked),
          calloutBaseCents: readTowCents("towCalloutBase", 150),
          deadheadPerKmCents: readTowCents("towDeadheadPerKm", 4.5),
          wheelSkatesAddonCents: readTowCents("towWheelSkatesAddon", 80),
          winchAddonCents: readTowCents("towWinchAddon", 100),
          nightEmergencyAddonCents: readTowCents("towNightAddon", 50),
          undergroundGarageAddonCents: readTowCents("towGarageAddon", 70),
          operates24h: true,
        }
      : undefined;

    const payload = {
      inviteCode: document.getElementById("inviteCode").value.trim() || undefined,
      primaryRole: selectedRole,
      jobTitle: jobTitleVal,
      towTruckCapabilities,
      displayName: document.getElementById("displayName").value.trim(),
      email: document.getElementById("email").value.trim(),
      password: document.getElementById("password").value,
      city,
      state,
      vehicleClass: document.getElementById("vehicleClass").value,
      baseLocation: { lat, lng },
      coverageZones: [city],
      pricePerKmCents: Math.round(Number(document.getElementById("pricePerKm").value) * 100),
      minFareCents: Math.round(Number(document.getElementById("minFare").value) * 100),
      operatingCostPerKmCents: Math.round(Number(document.getElementById("operatingCost").value) * 100),
      minNetPerKmCents: Math.round(Number(document.getElementById("minNetPerKm").value) * 100),
      pixKey: document.getElementById("pixKey").value.trim() || undefined,
      vehicleModel: needsVehicle ? vehicleModelVal || undefined : undefined,
      vehicleYear:
        needsVehicle && document.getElementById("vehicleYear").value.trim()
          ? Number(document.getElementById("vehicleYear").value.trim())
          : undefined,
      vehicleColor: needsVehicle ? vehicleColorVal || undefined : undefined,
      vehiclePlate: needsVehicle ? vehiclePlateRaw || undefined : undefined,
      hasEarDeclaration: EAR_REQUIRED_ROLES.has(selectedRole)
        ? document.getElementById("hasEar").checked
        : false,
      hasAppInsuranceDeclaration: document.getElementById("hasAppInsurance").checked,
      emailAlertsEnabled: document.getElementById("emailAlertsEnabled").checked,
      termsAccepted: document.getElementById("acceptTerms").checked,
      termsVersion: resolvedTermsVersion,
      rememberMe: document.getElementById("rememberMe").checked,
    };

    const res = await fetch("/api/auth/register", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `Falha no cadastro (HTTP ${res.status})`);
    }

    msg.className = "ok";
    const googleSuffix = data.googleLinked ? " (conta Google vinculada automaticamente!)" : "";
    msg.textContent =
      data.verificationStatus === "PENDING_DOCUMENTS"
        ? EAR_REQUIRED_ROLES.has(selectedRole)
          ? `Conta criada${googleSuffix}! Redirecionando ao seu painel para enviar a CNH Digital com EAR e o CRLV-e do veículo...`
          : `Conta criada${googleSuffix}! Redirecionando ao seu painel para concluir a verificação compatível com a sua categoria...`
        : `Conta criada${googleSuffix}! Redirecionando para o seu painel...`;
    if (window.openrideToast) {
      window.openrideToast(
        data.googleLinked ? "Conta criada e vinculada ao seu Google!" : "Conta criada com sucesso!",
        "success",
      );
    }
    setTimeout(() => {
      window.location.href = "/meu-painel";
    }, 500);
  } catch (err) {
    msg.className = "err";
    msg.textContent = err instanceof Error ? err.message : String(err);
    submitBtn.disabled = false;
  }
});

const configPromise = window.openrideGetPublicConfig
  ? window.openrideGetPublicConfig()
  : fetch("/api/public/config").then((r) => r.json());
configPromise
  .then((cfg) => {
    if (!cfg) return;
    if (cfg.termsVersion) resolvedTermsVersion = cfg.termsVersion;
    if (cfg.requireKyc) {
      document.getElementById("kycInfoBanner").classList.remove("hidden");
    }
    if (cfg.googleOAuthEnabled) {
      document.getElementById("cadastroGoogleWrap")?.classList.remove("hidden");
    }
    if (cfg.inviteCodeRequired) {
      document.getElementById("inviteCodeWrap").classList.remove("hidden");
      document.getElementById("inviteCode").required = true;
    }
  })
  .catch(() => {});

fetch("/api/public/vehicle-catalog")
  .then((r) => (r.ok ? r.json() : null))
  .then((cat) => {
    const dl = document.getElementById("cadastroVehicleDatalist");
    if (dl && cat && Array.isArray(cat.models)) {
      dl.innerHTML = cat.models
        .map((m) => `<option value="${String(m.displayName).replace(/"/g, "&quot;")}"></option>`)
        .join("");
    }
  })
  .catch(() => {});

// RT-P2-11: Only display Google prefill banner when authenticated by signed HttpOnly cookie on server (never trust spoofable URL query params!)
const regParams = new URLSearchParams(location.search);
if (regParams.has("googleSignup") || regParams.has("googleEmail") || regParams.has("googleNotice")) {
  if (window.history && window.history.replaceState) {
    const cleanUrl = new URL(location.href);
    cleanUrl.searchParams.delete("googleSignup");
    cleanUrl.searchParams.delete("googleEmail");
    cleanUrl.searchParams.delete("googleName");
    cleanUrl.searchParams.delete("googleNotice");
    window.history.replaceState({}, "", cleanUrl.pathname + cleanUrl.search + cleanUrl.hash);
  }
}
fetch("/api/auth/google/pending-signup", { credentials: "same-origin" })
  .then((r) => (r.ok ? r.json() : null))
  .then((pending) => {
    if (!pending || pending.pending !== true) return;
    if (pending.email) document.getElementById("email").value = pending.email;
    if (pending.name) document.getElementById("displayName").value = pending.name;
    document.getElementById("googlePrefillBanner").classList.remove("hidden");
  })
  .catch(() => {});
