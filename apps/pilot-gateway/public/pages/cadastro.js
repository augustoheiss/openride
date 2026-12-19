if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}

let basePlace = null;
let searchTimer = null;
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

function syncRoleFields() {
  const roleEl = document.getElementById("primaryRole");
  if (!roleEl) return;
  const role = roleEl.value;
  const isTow = role === "roadside.tow_truck";
  const isCarpool = role === "mobility.carpool.cost_share";
  const needsEar = EAR_REQUIRED_ROLES.has(role);
  document.getElementById("towTruckCapsBox")?.classList.toggle("hidden", !isTow);
  document.getElementById("hasEarRow")?.classList.toggle("hidden", !needsEar);
  document.getElementById("towComplianceHint")?.classList.toggle("hidden", !isTow);
  document.getElementById("carpoolComplianceHint")?.classList.toggle("hidden", !isCarpool);
  const earInput = document.getElementById("hasEar");
  if (earInput) {
    earInput.required = needsEar;
    if (!needsEar) earInput.checked = false;
  }
}
document.getElementById("primaryRole")?.addEventListener("change", syncRoleFields);
syncRoleFields();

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
    box.innerHTML = "";
    return [];
  }
  const res = await fetch(`/api/public/geocode?q=${encodeURIComponent(q)}`);
  const data = await res.json();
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
    const isTowRole = selectedRole === "roadside.tow_truck";
    const isCarpoolRole = selectedRole === "mobility.carpool.cost_share";
    const jobTitleVal = document.getElementById("jobTitle")?.value.trim() || undefined;
    const towTruckCapabilities = isTowRole
      ? {
          towBedType: document.getElementById("towBedType")?.value || "flatbed_plataforma",
          maxVehicleWeightKg: Number(document.getElementById("towMaxWeightKg")?.value || 3500),
          maxGarageHeightCm: Number(document.getElementById("towGarageHeightCm")?.value || 240),
          hasWheelSkates: Boolean(document.getElementById("towHasWheelSkates")?.checked),
          hasWinch: Boolean(document.getElementById("towHasWinch")?.checked),
          calloutBaseCents: Math.round(Number(document.getElementById("towCalloutBase")?.value || 150) * 100),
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
      vehicleModel: document.getElementById("vehicleModel").value.trim() || undefined,
      vehicleYear: document.getElementById("vehicleYear").value.trim()
        ? Number(document.getElementById("vehicleYear").value.trim())
        : undefined,
      vehicleColor: document.getElementById("vehicleColor").value.trim() || undefined,
      vehiclePlate: document.getElementById("vehiclePlate").value.trim() || undefined,
      hasEarDeclaration: EAR_REQUIRED_ROLES.has(primaryRole)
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
        ? EAR_REQUIRED_ROLES.has(primaryRole)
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

const regParams = new URLSearchParams(location.search);
if (regParams.get("googleEmail")) {
  document.getElementById("email").value = regParams.get("googleEmail");
  if (regParams.get("googleName")) {
    document.getElementById("displayName").value = regParams.get("googleName");
  }
  document.getElementById("googlePrefillBanner").classList.remove("hidden");
}
