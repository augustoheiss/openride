if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function switchHeroTab(tab) {
  const isPax = tab === "passenger";
  document.getElementById("tabPassengerBtn").classList.toggle("active", isPax);
  document.getElementById("tabDriverBtn").classList.toggle("active", !isPax);
  document.getElementById("tabPassengerBtn").setAttribute("aria-selected", isPax ? "true" : "false");
  document.getElementById("tabDriverBtn").setAttribute("aria-selected", !isPax ? "true" : "false");
  document.getElementById("heroQuickForm").classList.toggle("hidden", !isPax);
  document.getElementById("heroDriverPane").classList.toggle("hidden", isPax);
  const titleEl = document.getElementById("heroMainTitle");
  const subEl = document.getElementById("heroMainSub");
  if (!isPax) {
    titleEl.innerHTML = 'Atenda seus clientes no WhatsApp com <span class="em-green">0% de taxa.</span>';
    subEl.innerHTML =
      'Tenha seu <strong>próprio link de agendamentos</strong>, tabela de preços, <strong>Pix direto na sua conta</strong> e carteira de lucro real (R$/h) — sem comissão de aplicativo.';
  } else {
    titleEl.innerHTML = 'Viaje com motorista de confiança. <span class="em-green">Taxa zero.</span> Segurança em tempo real.';
    subEl.innerHTML =
      'Agendamento direto com motoristas verificados (<strong>CNH + EAR</strong> e <strong>CRLV-e</strong>), preço combinado antes de sair, <strong>Pix direto no embarque</strong> e acompanhamento da rota em tempo real — sem intermediários ficando com 30% a 40% da corrida.';
  }
}

document.getElementById("tabPassengerBtn")?.addEventListener("click", () => switchHeroTab("passenger"));
document.getElementById("tabDriverBtn")?.addEventListener("click", () => switchHeroTab("driver"));

// Auto-select Driver landing experience on /motoristas or ?perfil=motorista
(function initProfileLanding() {
  const params = new URLSearchParams(window.location.search);
  const isDriverLanding =
    window.location.pathname.startsWith("/motoristas") ||
    params.get("perfil") === "motorista" ||
    params.get("profile") === "driver";
  if (isDriverLanding) {
    switchHeroTab("driver");
    const navHome = document.getElementById("navHomeLink");
    const navDrv = document.getElementById("navDriversLandingLink");
    if (navHome) navHome.classList.remove("active");
    if (navDrv) navDrv.classList.add("active");
  }
})();

function submitQuickRide(e) {
  e.preventDefault();
  const pickup = document.getElementById("heroPickup").value.trim();
  const dropoff = document.getElementById("heroDropoff").value.trim();
  const qs = new URLSearchParams();
  if (pickup) qs.set("pickup", pickup);
  if (dropoff) qs.set("dropoff", dropoff);
  const query = qs.toString();
  window.location.href = query ? `/book?${query}` : "/book";
}

document.getElementById("heroQuickForm")?.addEventListener("submit", submitQuickRide);

function formatIntBrl(num) {
  return Math.round(num).toLocaleString("pt-BR");
}

function updateEarningsCalc() {
  const rides = Number(document.getElementById("calcRidesPerDay").value || 8);
  const avgFare = Number(document.getElementById("calcAvgFare").value || 35);
  document.getElementById("calcRidesOut").textContent = String(rides);
  document.getElementById("calcFareOut").textContent = `R$ ${avgFare}`;
  // 26 working days/month, comparing 30% platform take vs 0% OpenRide
  const monthlyExtra = rides * avgFare * 26 * 0.3;
  const yearlyExtra = monthlyExtra * 12;
  document.getElementById("calcMonthlyExtra").textContent = `+ R$ ${formatIntBrl(monthlyExtra)}`;
  document.getElementById("calcYearlyExtra").textContent = `+ R$ ${formatIntBrl(yearlyExtra)}`;
}

document.getElementById("calcRidesPerDay")?.addEventListener("input", updateEarningsCalc);
document.getElementById("calcAvgFare")?.addEventListener("input", updateEarningsCalc);

async function loadHomeLive() {
  try {
    const [cfgRes, snapRes, drvRes] = await Promise.all([
      fetch("/api/public/config"),
      fetch("/api/telemetry/snapshot"),
      fetch("/api/public/drivers"),
    ]);
    const cfg = await cfgRes.json();
    const snap = await snapRes.json();
    const drvData = await drvRes.json();

    if (cfg.supportPixEnabled) {
      document.getElementById("footerSupportLink").classList.remove("hidden");
    }

    const pill = document.getElementById("heroModePill");
    const pillText = document.getElementById("heroModeText");
    if (cfg.mode === "real") {
      pill.className = "pill";
      pillText.textContent = "MODO REAL ATIVO · CNH + EAR Obrigatória · Taxa R$ 0,00";
    } else {
      pill.className = "pill demo";
      pillText.textContent = "AMBIENTE DEMO INTERATIVO · Taxa Plataforma R$ 0,00";
    }

    const active = snap?.totals?.activeVehicles ?? 0;
    const avail = snap?.totals?.availableVehicles ?? 0;
    const metaEl = document.getElementById("shieldTelemetryMeta");
    if (active > 0) {
      metaEl.textContent = `${active} ativo(s) agora · ${avail} livre(s)`;
    } else {
      metaEl.textContent = "Link particular grátis · Pix direto · 0% taxa";
    }

    const grid = document.getElementById("homeDriversGrid");
    const drivers = drvData.drivers || [];
    if (drivers.length === 0) {
      grid.innerHTML = `
        <div class="card card--trust" style="grid-column:1 / -1;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:14px;">
          <div>
            <h3 style="margin:0 0 4px;">Peça sua corrida com sua faixa de preço</h3>
            <p class="muted" style="margin:0;">Informe origem, destino e quanto quer pagar (mínimo e máximo). O primeiro motorista verificado (CNH + EAR) que aceitar fecha na hora com taxa zero.</p>
          </div>
          <a href="/book" class="cta-link" style="min-height:42px;padding:8px 16px;">Fazer Pedido Aberto →</a>
        </div>`;
      return;
    }

    grid.innerHTML = drivers
      .map((d) => {
        const verified = d.compliance?.verificationLevel === "kyc_verified";
        const isTow = d.primaryRole === "roadside.tow_truck";
        const isCarpool = d.primaryRole === "mobility.carpool.cost_share";
        const badgeHtml = verified
          ? `<span class="pill">${isTow ? "✓ Guincho Verificado" : isCarpool ? "✓ Carona Solidária · Rateio" : "✓ CNH + EAR Verificada"}</span>`
          : `<span class="pill demo">${isTow ? "Guincho · Em validação" : isCarpool ? "Carona · Em validação" : d.compliance?.hasEarDeclaration ? "EAR Declarado" : "Em validação"}</span>`;
        const roleLabel =
          d.jobTitle ||
          (isTow
            ? "Guincho Plataforma & Resgate"
            : isCarpool
              ? "Carona Solidária (Rateio de Custos)"
              : "Motorista Particular");
        const didBadge = d.agentDidShort
          ? `<div class="muted" style="font-size:0.75rem;font-family:var(--font-mono);margin-top:6px;" title="Identidade Pública Ed25519 (RFC-0002)">🔑 ${escapeHtml(d.agentDidShort)}${d.cardSignatureVerified ? " · Assinado" : ""}</div>`
          : "";
        const handoffRow = isCarpool
          ? `Modalidade: <strong>Rateio sem fins lucrativos · Pontos fixos</strong>`
          : `Indicação entre colegas: <strong>${d.supportsHandoff ? "Ativa (rede confiável)" : "Atendimento direto"}</strong>`;
        const ctaPrefix = isTow ? "Acionar" : isCarpool ? "Ver Carona de" : "Agendar com";
        return `
          <article class="or-driver-card">
            <div>
              <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:6px;">
                <div>
                  <strong style="font-size:1.02rem;display:block;">${escapeHtml(d.displayName)}</strong>
                  <span class="muted" style="font-size:0.78rem;">${escapeHtml(roleLabel)}</span>
                </div>
                ${badgeHtml}
              </div>
              <div class="muted" style="font-size:0.85rem;">
                ${escapeHtml(d.serviceArea?.city || "-")}/${escapeHtml(d.serviceArea?.state || "-")}${isTow || isCarpool ? "" : ` · Classe ${escapeHtml(d.vehicleClass)}`}
              </div>
              <div class="muted" style="font-size:0.82rem;margin-top:4px;">
                ${handoffRow}
              </div>
              ${didBadge}
            </div>
            <a href="/book/${encodeURIComponent(d.driverId)}" class="btn green" style="margin-top:4px;">${ctaPrefix} ${escapeHtml(d.displayName)} →</a>
          </article>`;
      })
      .join("");
  } catch {
    // Graceful fallback if offline
  }
}

updateEarningsCalc();
loadHomeLive();
