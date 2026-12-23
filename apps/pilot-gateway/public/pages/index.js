function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function pluralPt(count, singular, plural) {
  const n = Number(count) || 0;
  return `${n} ${n === 1 ? singular : plural}`;
}

const HERO_SERVICE_CONFIG = {
  "mobility.passenger.private": {
    hint: "Corrida particular direta com motoristas verificados (CNH + EAR e CRLV-e) — preço fechado antes de sair e Pix direto.",
    pickupLabel: "De onde você sai?",
    pickupPlaceholder: "Ex.: Av. Paulista, 1578, São Paulo",
    dropoffLabel: "Para onde você vai?",
    dropoffPlaceholder: "Ex.: Aeroporto de Congonhas",
    cta: "Solicitar Corrida (0% Taxa) →",
    footnote: "✓ Sem comissão (R$ 0,00) · ✓ Pague no embarque via Pix · ✓ Documentação verificada",
  },
  "roadside.tow_truck": {
    hint: "Guincho plataforma 24h: informe peso do carro, altura da garagem, patins e cabo para receber o resgate compatível.",
    pickupLabel: "Onde está o veículo parado?",
    pickupPlaceholder: "Ex.: BR-277 km 98 ou Rua XV de Novembro, Curitiba",
    dropoffLabel: "Para qual oficina ou endereço levar?",
    dropoffPlaceholder: "Ex.: Oficina Centro ou residência",
    cta: "Acionar Guincho 24h →",
    footnote: "✓ CNH + CRLV-e verificados · ✓ Sem intermediário comendo 35% · ✓ Pix direto ao guincheiro",
  },
  "mobility.carpool.cost_share": {
    hint: "Carona solidária sem fins lucrativos (estilo BlaBlaCar): pontos fixos escolhidos pelo motorista e rateio travado abaixo do teto legal.",
    pickupLabel: "Cidade ou ponto de partida",
    pickupPlaceholder: "Ex.: Curitiba",
    dropoffLabel: "Cidade de destino",
    dropoffPlaceholder: "Ex.: Joinville",
    cta: "Buscar Rotas de Carona →",
    footnote: "✓ Rateio justo sem lucro · ✓ Pontos fixos de encontro · ✓ Reserva garantida",
  },
  "logistics.delivery.moto": {
    hint: "Entrega rápida com entregadores autônomos (moto, bike ou carro), código de retirada e 0% de comissão de app.",
    pickupLabel: "Endereço de retirada",
    pickupPlaceholder: "Ex.: Rua da Loja, 120, Centro",
    dropoffLabel: "Endereço de entrega",
    dropoffPlaceholder: "Ex.: Av. Batel, 1500, Apto 42",
    cta: "Solicitar Entrega Rápida →",
    footnote: "✓ Escolha moto, bike ou carro · ✓ Código de conferência · ✓ 100% do frete no Pix do entregador",
  },
  "logistics.freight.light": {
    hint: "Carreto leve ou mudança com caminhão baú — informe porte, ajudante e escadas sem intermediários.",
    pickupLabel: "Local de carga",
    pickupPlaceholder: "Ex.: Água Verde, Curitiba - PR",
    dropoffLabel: "Local de descarga",
    dropoffPlaceholder: "Ex.: São José dos Pinhais - PR",
    cta: "Solicitar Frete / Mudança →",
    footnote: "✓ Carreto leve ou mudança pesada · ✓ Negociação transparente · ✓ Zero comissão de plataforma",
  },
};

const ROLE_LABELS_PT = {
  "mobility.passenger.private": "🚗 Motorista",
  "mobility.carpool.cost_share": "🛣️ Carona",
  "mobility.pet": "🐾 Pet",
  "mobility.accessible": "♿ Acessível",
  "mobility.charter_van": "🚐 Van",
  "roadside.tow_truck": "🚛 Guincho",
  "roadside.assistance": "🔧 Socorro",
  "logistics.delivery.moto": "🏍️ Motoboy",
  "logistics.delivery.bicycle": "🚲 Bike",
  "logistics.delivery.car": "📦 Entrega Carro",
  "logistics.freight.light": "🚚 Frete Leve",
  "logistics.moving.heavy": "🚛 Mudança",
  "logistics.rural": "🚜 Rural",
  "commerce.merchant.restaurant": "🍽️ Restaurante",
  "commerce.merchant.pharmacy": "💊 Farmácia",
  "commerce.merchant.retail": "🏪 Comércio",
};

let activeHeroMode = "mobility.passenger.private";
let lastClientServiceMode = "mobility.passenger.private";
let activeDirectoryFilter = "";
let directoryAbortController = null;
let directorySeq = 0;
let currentInspectorData = null;

function switchHeroMode(mode) {
  activeHeroMode = mode;
  const isProvider = mode === "provider";
  if (!isProvider) {
    lastClientServiceMode = mode;
  }

  document.querySelectorAll("[data-audience]").forEach((btn) => {
    const selected = btn.getAttribute("data-audience") === (isProvider ? "provider" : "client");
    btn.classList.toggle("active", selected);
    btn.setAttribute("aria-selected", selected ? "true" : "false");
  });

  document.querySelectorAll("[data-hero-mode]").forEach((btn) => {
    const selected = btn.getAttribute("data-hero-mode") === mode;
    btn.classList.toggle("active", selected);
    btn.setAttribute("aria-selected", selected ? "true" : "false");
  });

  document.getElementById("heroClientServiceBar")?.classList.toggle("hidden", isProvider);
  document.getElementById("heroQuickForm")?.classList.toggle("hidden", isProvider);
  document.getElementById("heroDriverPane")?.classList.toggle("hidden", !isProvider);

  const titleEl = document.getElementById("heroMainTitle");
  const subEl = document.getElementById("heroMainSub");
  if (isProvider) {
    if (titleEl) {
      titleEl.innerHTML =
        'Fique com <span class="em-green">100% do seu trabalho.</span> 0% de taxa. Tudo numa conta.';
    }
    if (subEl) {
      subEl.innerHTML =
        'Crie seu <strong>link próprio de agendamentos</strong> para mandar no WhatsApp, receba <strong>100% direto no Pix</strong> e trabalhe como motorista, guincho, entregador, frete ou carona no mesmo painel.';
    }
    return;
  }

  if (titleEl) {
    titleEl.innerHTML =
      'Chame direto quem presta o serviço. <span class="em-green">Taxa zero.</span> 100% no Pix do profissional.';
  }
  if (subEl) {
    subEl.innerHTML =
      'Motoristas particulares, guinchos 24h, caronas solidárias, entregas e fretes <strong>sem intermediário comendo 30% a 40%</strong>. Você combina o valor antes de confirmar e paga direto no <strong>Pix do profissional verificado</strong>.';
  }

  const cfg = HERO_SERVICE_CONFIG[mode] || HERO_SERVICE_CONFIG["mobility.passenger.private"];
  const hintEl = document.getElementById("heroServiceHint");
  const pLabel = document.getElementById("heroPickupLabel");
  const pInput = document.getElementById("heroPickup");
  const dLabel = document.getElementById("heroDropoffLabel");
  const dInput = document.getElementById("heroDropoff");
  const ctaBtn = document.getElementById("heroSubmitBtn");
  const footEl = document.getElementById("heroTrustFootnote");
  if (hintEl) hintEl.textContent = cfg.hint;
  if (pLabel) pLabel.textContent = cfg.pickupLabel;
  if (pInput) pInput.placeholder = cfg.pickupPlaceholder;
  if (dLabel) dLabel.textContent = cfg.dropoffLabel;
  if (dInput) dInput.placeholder = cfg.dropoffPlaceholder;
  if (ctaBtn) ctaBtn.textContent = cfg.cta;
  if (footEl) footEl.textContent = cfg.footnote;
}

document.querySelectorAll("[data-audience]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const aud = btn.getAttribute("data-audience");
    if (aud === "provider") switchHeroMode("provider");
    else switchHeroMode(lastClientServiceMode || "mobility.passenger.private");
  });
});

document.querySelectorAll("[data-hero-mode]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const m = btn.getAttribute("data-hero-mode");
    if (m) switchHeroMode(m);
  });
});

(function initProfileLanding() {
  const params = new URLSearchParams(window.location.search);
  const isDriverLanding =
    window.location.pathname.startsWith("/motoristas") ||
    params.get("perfil") === "motorista" ||
    params.get("profile") === "driver";
  if (isDriverLanding) {
    switchHeroMode("provider");
  }
})();

function submitQuickService(e) {
  e.preventDefault();
  const pickup = (document.getElementById("heroPickup")?.value || "").trim();
  const dropoff = (document.getElementById("heroDropoff")?.value || "").trim();
  const qs = new URLSearchParams();
  if (activeHeroMode && activeHeroMode !== "provider") {
    qs.set("service", activeHeroMode);
  }
  if (pickup) qs.set("pickup", pickup);
  if (dropoff) qs.set("dropoff", dropoff);
  const query = qs.toString();
  window.location.href = query ? `/book?${query}` : "/book";
}

document.getElementById("heroQuickForm")?.addEventListener("submit", submitQuickService);

function formatIntBrl(num) {
  return Math.round(num).toLocaleString("pt-BR");
}

function updateEarningsCalc() {
  const rides = Number(document.getElementById("calcRidesPerDay")?.value || 8);
  const avgFare = Number(document.getElementById("calcAvgFare")?.value || 35);
  const ridesOut = document.getElementById("calcRidesOut");
  const fareOut = document.getElementById("calcFareOut");
  if (ridesOut) ridesOut.textContent = String(rides);
  if (fareOut) fareOut.textContent = `R$ ${avgFare}`;
  const monthlyExtra = rides * avgFare * 26 * 0.3;
  const yearlyExtra = monthlyExtra * 12;
  const mEl = document.getElementById("calcMonthlyExtra");
  const yEl = document.getElementById("calcYearlyExtra");
  if (mEl) mEl.textContent = `+ R$ ${formatIntBrl(monthlyExtra)}`;
  if (yEl) yEl.textContent = `+ R$ ${formatIntBrl(yearlyExtra)}`;
  const shareWaEl = document.getElementById("heroShareDriversWaBtn");
  if (shareWaEl) {
    const shareUrl = `${window.location.origin}/motoristas`;
    const msg =
      `Motoristas, olhem o OpenRide (taxa R$ 0,00 — 100% direto no Pix)! ` +
      `Com ${rides} corridas/dia de R$ ${avgFare}, dá pra economizar cerca de R$ ${formatIntBrl(monthlyExtra)}/mês em comissão e ter seu próprio link de agendamento no WhatsApp: ${shareUrl}`;
    shareWaEl.href = `https://wa.me/?text=${encodeURIComponent(msg)}`;
  }
}

document.getElementById("calcRidesPerDay")?.addEventListener("input", updateEarningsCalc);
document.getElementById("calcAvgFare")?.addEventListener("input", updateEarningsCalc);

function renderAgentCard(d) {
  const verified = d.compliance?.verificationLevel === "kyc_verified";
  const primary = d.primaryRole || "mobility.passenger.private";
  const roles = Array.isArray(d.serviceRoles) && d.serviceRoles.length > 0 ? d.serviceRoles : [primary];
  const isTow = primary === "roadside.tow_truck" || primary.startsWith("roadside.");
  const isCarpool = primary === "mobility.carpool.cost_share";
  const isDelivery = primary.startsWith("logistics.delivery");
  const isFreight = primary.startsWith("logistics.freight") || primary.startsWith("logistics.moving") || primary === "logistics.rural";
  const isMerchant = primary.startsWith("commerce.merchant");

  const badgeHtml = verified
    ? `<span class="pill">${
        isTow
          ? "✓ Guincho Verificado"
          : isCarpool
            ? "✓ Carona Solidária"
            : isDelivery
              ? "✓ Entregador Verificado"
              : isFreight
                ? "✓ Frete Verificado"
                : isMerchant
                  ? "✓ Comércio Verificado"
                  : "✓ CNH + EAR Verificada"
      }</span>`
    : `<span class="pill demo">${
        isTow ? "Guincho · Rede" : isCarpool ? "Carona · Rede" : isMerchant ? "Comércio · Rede" : "Rede Verificada"
      }</span>`;

  const roleLabel = d.jobTitle || ROLE_LABELS_PT[primary] || "Prestador OpenRide";
  const rolePills = roles
    .slice(0, 4)
    .map((r) => `<span class="or-role-tag">${escapeHtml(ROLE_LABELS_PT[r] || r)}</span>`)
    .join("");

  const didBadge = d.cardSignatureVerified
    ? `<div class="muted" style="font-size:0.75rem;margin-top:8px;">✓ Selo digital de autenticidade ativo</div>`
    : "";

  const ctaPrefix = isTow
    ? "Acionar"
    : isCarpool
      ? "Ver Carona de"
      : isDelivery
        ? "Pedir Entrega ·"
        : isFreight
          ? "Cotar Frete ·"
          : isMerchant
            ? "Ver Comércio ·"
            : "Agendar com";
  const cardUrl = d.agentCardUrl || `/a2a/${encodeURIComponent(d.driverId)}/.well-known/agent-card.json`;
  const primaryHref = isCarpool
    ? `/book?service=mobility.carpool.cost_share`
    : `/book/${encodeURIComponent(d.driverId)}?service=${encodeURIComponent(primary)}`;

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
        <div class="muted" style="font-size:0.84rem;">
          ${escapeHtml(d.serviceArea?.city || "-")}/${escapeHtml(d.serviceArea?.state || "-")}
        </div>
        <div class="or-role-tags">${rolePills}</div>
        ${didBadge}
      </div>
      <div style="display:grid;gap:6px;margin-top:6px;">
        <a href="${primaryHref}" class="btn green small" style="margin:0;">${ctaPrefix} ${escapeHtml(d.displayName)} →</a>
        <button type="button" class="secondary small" style="margin:0;" data-inspect-driver="${escapeHtml(d.driverId)}" data-inspect-name="${escapeHtml(d.displayName)}" data-inspect-did="${escapeHtml(d.agentDid || "")}" data-inspect-url="${escapeHtml(cardUrl)}">
          🪪 Ver ficha pública verificada
        </button>
      </div>
    </article>`;
}

// Explicit FSM + AbortController for Live Directory Role Filter
async function loadDirectoryAgents(roleFilter) {
  activeDirectoryFilter = roleFilter;
  document.querySelectorAll("[data-role-filter]").forEach((btn) => {
    const selected = (btn.getAttribute("data-role-filter") || "") === roleFilter;
    btn.classList.toggle("active", selected);
    btn.setAttribute("aria-selected", selected ? "true" : "false");
  });

  const grid = document.getElementById("homeDriversGrid");
  if (!grid) return;

  if (directoryAbortController) directoryAbortController.abort();
  directoryAbortController = new AbortController();
  const reqId = ++directorySeq;

  grid.innerHTML = `<div class="card muted" style="grid-column:1 / -1;">Carregando profissionais verificados...</div>`;

  try {
    const qs = roleFilter ? `?role=${encodeURIComponent(roleFilter)}` : "";
    const res = await fetch(`/api/public/drivers${qs}`, { signal: directoryAbortController.signal });
    if (reqId !== directorySeq) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const drivers = Array.isArray(data.drivers) ? data.drivers : [];

    if (drivers.length === 0) {
      const roleHint = roleFilter ? ROLE_LABELS_PT[roleFilter] || roleFilter : "esta categoria";
      grid.innerHTML = `
        <div class="card card--trust" style="grid-column:1 / -1;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:14px;">
          <div>
            <h3 style="margin:0 0 4px;">Ainda não há profissional ativo em ${escapeHtml(roleHint)}</h3>
            <p class="muted" style="margin:0;">
              Aqui só aparecem prestadores reais verificados (zero perfis falsos). Você pode fazer um pedido aberto com sua faixa de preço ou ser o primeiro cadastrado desta categoria com 0% de taxa.
            </p>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <a href="/book${roleFilter ? `?service=${encodeURIComponent(roleFilter)}` : ""}" class="btn green small" style="width:auto;margin:0;">Fazer Pedido Aberto →</a>
            <a href="/cadastro" class="btn secondary small" style="width:auto;margin:0;">Cadastrar-me Grátis</a>
          </div>
        </div>`;
      return;
    }

    grid.innerHTML = drivers.map(renderAgentCard).join("");
  } catch (err) {
    if (err && err.name === "AbortError") return;
    if (reqId !== directorySeq) return;
    grid.innerHTML = `<div class="card muted" style="grid-column:1 / -1;">Não foi possível carregar o diretório agora. Tente atualizar a página.</div>`;
  }
}

document.getElementById("directoryFilterBar")?.addEventListener("click", (ev) => {
  const btn = ev.target instanceof Element ? ev.target.closest("[data-role-filter]") : null;
  if (!btn) return;
  const role = btn.getAttribute("data-role-filter") || "";
  void loadDirectoryAgents(role);
});

// Native <dialog> AgentCard Inspector
async function openAgentCardInspector(driverId, name, did, url) {
  const dialog = document.getElementById("agentCardInspectorDialog");
  const titleEl = document.getElementById("inspectorTitle");
  const metaEl = document.getElementById("inspectorMeta");
  const preEl = document.getElementById("inspectorJsonPre");
  const rawLink = document.getElementById("openInspectorRawLink");
  const copyMsg = document.getElementById("inspectorCopyMsg");
  if (!dialog) return;

  const fullUrl = /^https?:\/\//i.test(url) ? url : `${window.location.origin}${url.startsWith("/") ? url : `/${url}`}`;
  currentInspectorData = { driverId, name, did, url: fullUrl };
  if (titleEl) titleEl.textContent = `${name} — Ficha Pública Verificada`;
  if (metaEl) metaEl.textContent = did ? `Identidade Pública: ${did}` : `Endereço: ${fullUrl}`;
  if (rawLink) rawLink.href = fullUrl;
  if (copyMsg) copyMsg.textContent = "";
  if (preEl) preEl.textContent = "Carregando ficha digital verificada...";

  if (typeof dialog.showModal === "function") dialog.showModal();
  else dialog.setAttribute("open", "");

  try {
    const res = await fetch(`/a2a/${encodeURIComponent(driverId)}/.well-known/agent-card.json`);
    const json = await res.json();
    if (preEl) preEl.textContent = JSON.stringify(json, null, 2);
  } catch {
    if (preEl) preEl.textContent = "Não foi possível carregar a ficha pública agora.";
  }
}

document.getElementById("homeDriversGrid")?.addEventListener("click", (ev) => {
  const btn = ev.target instanceof Element ? ev.target.closest("[data-inspect-driver]") : null;
  if (!btn) return;
  void openAgentCardInspector(
    btn.getAttribute("data-inspect-driver") || "",
    btn.getAttribute("data-inspect-name") || "Agente",
    btn.getAttribute("data-inspect-did") || "",
    btn.getAttribute("data-inspect-url") || "",
  );
});

document.getElementById("closeInspectorBtn")?.addEventListener("click", () => {
  const dialog = document.getElementById("agentCardInspectorDialog");
  if (dialog && typeof dialog.close === "function") dialog.close();
});

async function copyInspectorText(text, label) {
  const copyMsg = document.getElementById("inspectorCopyMsg");
  let copied = false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      copied = false;
    }
  }
  if (!copied) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      copied = document.execCommand("copy");
    } catch {
      copied = false;
    }
    document.body.removeChild(ta);
  }
  if (copyMsg) {
    copyMsg.innerHTML = copied
      ? `<span class="ok">✓ ${escapeHtml(label)} copiado!</span>`
      : escapeHtml(text);
  }
}

document.getElementById("copyInspectorDidBtn")?.addEventListener("click", () => {
  if (currentInspectorData?.did) void copyInspectorText(currentInspectorData.did, "did:key");
});
document.getElementById("copyInspectorUrlBtn")?.addEventListener("click", () => {
  if (currentInspectorData?.url) void copyInspectorText(currentInspectorData.url, "URL do AgentCard");
});
document.getElementById("copyInspectorCurlBtn")?.addEventListener("click", () => {
  if (currentInspectorData?.url) {
    void copyInspectorText(`curl -s "${currentInspectorData.url}" | jq .`, "Comando curl");
  }
});

async function loadHomeLive() {
  try {
    const cfgPromise = window.openrideGetPublicConfig
      ? window.openrideGetPublicConfig()
      : fetch("/api/public/config").then((r) => r.json());
    const [cfg, snapRes, rolesRes, issuerRes] = await Promise.all([
      cfgPromise,
      fetch("/api/telemetry/snapshot"),
      fetch("/api/public/roles"),
      fetch("/.well-known/openride-issuer.json"),
    ]);
    const snap = await snapRes.json();
    const rolesData = rolesRes.ok ? await rolesRes.json() : null;
    const issuer = issuerRes.ok ? await issuerRes.json() : null;

    if (cfg && cfg.supportPixEnabled) {
      document.getElementById("footerSupportLink")?.classList.remove("hidden");
    }

    const totalAgents = rolesData?.totalActiveAgents ?? 0;
    const totalCarpools = rolesData?.totalOpenCarpoolRoutes ?? 0;

    const pill = document.getElementById("heroModePill");
    const pillText = document.getElementById("heroModeText");
    if (pill && pillText) {
      if (cfg && cfg.mode === "real") {
        pill.className = "pill";
        pillText.textContent =
          totalAgents > 0
            ? `REDE ATIVA · ${pluralPt(totalAgents, "prestador", "prestadores")} · Taxa R$ 0`
            : "REDE ABERTA · 0% comissão · Pix direto";
      } else {
        pill.className = "pill demo";
        pillText.textContent = `MODO TESTE · ${pluralPt(totalAgents, "perfil demo", "perfis demo")} · Taxa R$ 0`;
      }
    }

    const activeVeh = snap?.totals?.activeVehicles ?? 0;
    const metaEl = document.getElementById("shieldTelemetryMeta");
    if (metaEl) {
      metaEl.textContent =
        activeVeh > 0
          ? `${pluralPt(activeVeh, "ativo no mapa", "ativos no mapa")} · 0% taxa`
          : `${pluralPt(totalAgents, "prestador", "prestadores")} · ${pluralPt(totalCarpools, "carona", "caronas")}`;
    }

    if (issuer?.issuerDid) {
      const didEl = document.getElementById("passportIssuerDid");
      if (didEl) {
        const rawHost = String(issuer.issuerDid).replace(/^did:web:/, "");
        try {
          didEl.textContent = decodeURIComponent(rawHost);
        } catch {
          didEl.textContent = rawHost;
        }
      }
    }
    const verEl = document.getElementById("passportProtocolVersion");
    if (verEl) verEl.textContent = "Taxa R$ 0,00";
    const agCountEl = document.getElementById("passportActiveAgents");
    const cpCountEl = document.getElementById("passportOpenCarpools");
    if (agCountEl) agCountEl.textContent = String(totalAgents);
    if (cpCountEl) cpCountEl.textContent = String(totalCarpools);

    if (rolesData && Array.isArray(rolesData.roles)) {
      const byRole = new Map(rolesData.roles.map((r) => [r.role, r.activeAgentsCount || 0]));
      const sumPrefix = (prefix) =>
        rolesData.roles
          .filter((r) => r.role === prefix || r.role.startsWith(`${prefix}.`))
          .reduce((acc, r) => acc + (r.activeAgentsCount || 0), 0);

      const freightTotal = sumPrefix("logistics.freight") + sumPrefix("logistics.moving") + sumPrefix("logistics.rural");

      const setCount = (id, val) => {
        const el = document.getElementById(id);
        if (el) el.textContent = String(val);
      };
      setCount("countRoleAll", totalAgents);
      setCount("countRolePassenger", byRole.get("mobility.passenger.private") || 0);
      setCount("countRoleTow", byRole.get("roadside.tow_truck") || 0);
      setCount("countRoleCarpool", byRole.get("mobility.carpool.cost_share") || 0);
      setCount("countRoleDelivery", sumPrefix("logistics.delivery"));
      setCount("countRoleFreight", freightTotal);
      setCount("countRoleMerchant", sumPrefix("commerce.merchant"));

      const friendlyVerticalLabel = {
        "mobility.passenger.private": "Corrida Particular",
        "roadside.tow_truck": "Guincho 24h",
        "mobility.carpool.cost_share": "Carona Solidária",
        "logistics.delivery": "Entregas",
        "logistics.freight": "Frete & Mudanças",
      };
      document.querySelectorAll("[data-role-count]").forEach((el) => {
        const key = el.getAttribute("data-role-count") || "";
        const n = key === "logistics.freight" ? freightTotal : key.includes(".") ? sumPrefix(key) : 0;
        const label = friendlyVerticalLabel[key] || key;
        el.textContent = n > 0 ? `${label} · ${pluralPt(n, "ativo", "ativos")}` : label;
      });
    }
  } catch {
    // Graceful fallback if offline
  }
}

updateEarningsCalc();
void loadHomeLive();
void loadDirectoryAgents("");

// ============================================================================
// CINEMA VITRINE & HERO REEL CONTROLLER (Self-Hosted MP4, Strict CSP Safe)
// ============================================================================

const SHOWCASE_REELS = [
  {
    id: "sedan-fleet",
    shortTitle: "Frota Particular",
    tag: "Motorista Particular · CNH + EAR",
    title: "Frota particular de verdade, sem leilão algorítmico",
    desc: "Você escolhe o profissional pelo link permanente dele, combina o preço antes de sair e paga 100% direto no Pix ao embarcar.",
    video: "/assets/media/showcase/clip-sedan-fleet.mp4",
    poster: "/assets/media/showcase/clip-sedan-fleet.jpg",
    ctaLabel: "Pedir Corrida (0% Taxa)",
    ctaHref: "/book?service=mobility.passenger.private",
    filmLabel: "Filme I: De Agente pra Agente ↗",
    filmUrl: "https://youtu.be/uO1A5xDq7WI",
  },
  {
    id: "a2a-handoff",
    shortTitle: "Repasse Direto",
    tag: "Rede de Parceiros de Confiança",
    title: "Agenda cheia? O cliente vai para um parceiro verificado",
    desc: "Quando um motorista está ocupado, o pedido pode seguir automaticamente para colegas confiáveis da mesma rede — mantendo a qualidade e a taxa zero.",
    video: "/assets/media/showcase/clip-a2a-handoff.mp4",
    poster: "/assets/media/showcase/clip-a2a-handoff.jpg",
    ctaLabel: "Cadastrar Minha Rede",
    ctaHref: "/cadastro",
    filmLabel: "Filme I: De Agente pra Agente ↗",
    filmUrl: "https://youtu.be/uO1A5xDq7WI",
  },
  {
    id: "multiservice",
    shortTitle: "Multi-Serviço",
    tag: "Guincho · Moto · Carro · Frete",
    title: "Uma única conta para corrida, guincho 24h, entrega e frete",
    desc: "Carros particulares, motoboys de entrega, guinchos plataforma 24h e caronas solidárias operando juntos com transparência total.",
    video: "/assets/media/showcase/clip-multiservice.mp4",
    poster: "/assets/media/showcase/clip-multiservice.jpg",
    ctaLabel: "Explorar Todos os Serviços",
    ctaHref: "/book?service=roadside.tow_truck",
    filmLabel: "Filme II: Cem Por Cento na Mão ↗",
    filmUrl: "https://youtu.be/Vq5b_2LnHQc",
  },
  {
    id: "urban-mesh",
    shortTitle: "Malha Urbana",
    tag: "Mapa Vivo · Privacidade LGPD",
    title: "Cobertura viva por região, sem expor dados pessoais",
    desc: "Acompanhe prestadores disponíveis no Mapa Vivo por região aproximada, protegendo CPF, placa e telefone em listas públicas.",
    video: "/assets/media/showcase/clip-urban-mesh.mp4",
    poster: "/assets/media/showcase/clip-urban-mesh.jpg",
    ctaLabel: "Abrir Mapa Vivo",
    ctaHref: "/map",
    filmLabel: "Filme I: De Agente pra Agente ↗",
    filmUrl: "https://youtu.be/uO1A5xDq7WI",
  },
  {
    id: "pix-zero",
    shortTitle: "100% no Pix",
    tag: "Taxa Zero · Carteira Real R$/h",
    title: "100% do valor fica na mão de quem trabalhou",
    desc: "Sem 30% a 40% retidos por intermediários. Controle seu lucro real por hora e por quilômetro diretamente no painel privado do prestador.",
    video: "/assets/media/showcase/clip-pix-zero.mp4",
    poster: "/assets/media/showcase/clip-pix-zero.jpg",
    ctaLabel: "Criar Minha Conta Grátis",
    ctaHref: "/cadastro",
    filmLabel: "Filme II: Cem Por Cento na Mão ↗",
    filmUrl: "https://youtu.be/Vq5b_2LnHQc",
  },
  {
    id: "open-workshop",
    shortTitle: "Oficina Aberta",
    tag: "Software Aberto · Apache-2.0",
    title: "Construído à luz do dia, aberto para toda a comunidade",
    desc: "Código auditável, protocolo aberto para assistentes e apps parceiros, sem banco de dados trancado nem taxas ocultas.",
    video: "/assets/media/showcase/clip-open-workshop.mp4",
    poster: "/assets/media/showcase/clip-open-workshop.jpg",
    ctaLabel: "Ver Arquitetura Aberta",
    ctaHref: "/protocolo",
    filmLabel: "Filme III: Quem Faz por Prazer ↗",
    filmUrl: "https://youtu.be/S6U6F1XeVMU",
  },
];

const HERO_SCENE_CHAPTERS = [
  { at: 0, label: "Ponte Estaiada · Rede Aberta SP" },
  { at: 3.0, label: "Frota Particular · Noite em São Paulo" },
  { at: 6.0, label: "Repasse Direto Carro-a-Carro" },
  { at: 9.0, label: "Guincho, Moto & Sedan · 24h" },
  { at: 12.0, label: "100% no Pix · Taxa Zero" },
];

(function initCinemaShowcase() {
  const heroVideo = document.getElementById("heroCinemaVideo");
  const heroSceneLabel = document.getElementById("heroSceneLabel");
  const heroToggleBtn = document.getElementById("heroVideoToggleBtn");
  const cinemaDialog = document.getElementById("cinemaShowcaseDialog");
  const cinemaModalVideo = document.getElementById("cinemaModalVideo");
  const cinemaModalTag = document.getElementById("cinemaModalTag");
  const cinemaModalTitle = document.getElementById("cinemaModalTitle");
  const cinemaModalDesc = document.getElementById("cinemaModalDesc");
  const cinemaModalCta = document.getElementById("cinemaModalPrimaryCta");
  const cinemaModalFilmLink = document.getElementById("cinemaModalFilmLink");
  const chaptersBar = document.getElementById("cinemaChaptersBar");

  let heroUserPaused = false;
  let activeReelIdx = 0;

  function reducedMotionActive() {
    return Boolean(window.openridePrefs && window.openridePrefs.isMotionReduced());
  }

  function syncHeroPlayback() {
    if (!heroVideo) return;
    const shouldPause = heroUserPaused || reducedMotionActive() || document.hidden;
    if (shouldPause) {
      heroVideo.pause();
    } else {
      heroVideo.play().catch(() => {});
    }
    if (heroToggleBtn) {
      const paused = heroVideo.paused;
      heroToggleBtn.textContent = paused ? "Reproduzir" : "Pausar";
      heroToggleBtn.setAttribute("aria-pressed", paused ? "true" : "false");
    }
  }

  if (heroVideo) {
    heroVideo.addEventListener("timeupdate", () => {
      if (!heroSceneLabel) return;
      const t = heroVideo.currentTime || 0;
      let current = HERO_SCENE_CHAPTERS[0];
      for (const ch of HERO_SCENE_CHAPTERS) {
        if (t >= ch.at) current = ch;
      }
      if (heroSceneLabel.textContent !== current.label) {
        heroSceneLabel.textContent = current.label;
      }
    });

    if ("IntersectionObserver" in window) {
      const heroObs = new IntersectionObserver(
        (entries) => {
          const visible = entries[0]?.isIntersecting;
          if (!visible) {
            heroVideo.pause();
          } else {
            syncHeroPlayback();
          }
        },
        { threshold: 0.12 },
      );
      heroObs.observe(heroVideo);
    }

    syncHeroPlayback();
  }

  heroToggleBtn?.addEventListener("click", () => {
    heroUserPaused = !heroUserPaused;
    syncHeroPlayback();
  });

  document.addEventListener("visibilitychange", syncHeroPlayback);
  window.addEventListener("openride:prefs", syncHeroPlayback);

  // Hover & focus preview playback for the 6 Bento showcase cards (lazy src hydration)
  function hydrateAndPlayCard(card) {
    if (reducedMotionActive()) return;
    const video = card.querySelector("video.or-reel-video");
    if (!video) return;
    if (!video.getAttribute("src") && video.dataset.src) {
      video.setAttribute("src", video.dataset.src);
    }
    card.classList.add("is-playing");
    video.play().catch(() => {});
  }

  function pauseCard(card) {
    const video = card.querySelector("video.or-reel-video");
    card.classList.remove("is-playing");
    if (video) video.pause();
  }

  const reelCards = Array.from(document.querySelectorAll("#vitrineReelGrid .or-reel-card"));
  reelCards.forEach((card) => {
    card.addEventListener("mouseenter", () => hydrateAndPlayCard(card));
    card.addEventListener("mouseleave", () => pauseCard(card));
    card.addEventListener("focusin", () => hydrateAndPlayCard(card));
    card.addEventListener("focusout", () => pauseCard(card));
    card.addEventListener("click", () => {
      const idx = Number(card.getAttribute("data-reel-index") || 0);
      openCinemaReel(idx);
    });
    card.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        const idx = Number(card.getAttribute("data-reel-index") || 0);
        openCinemaReel(idx);
      }
    });
  });

  // Gentle auto-preview of the featured first reel when scrolled into view (desktop/mobile)
  if ("IntersectionObserver" in window && reelCards[0]) {
    const featObs = new IntersectionObserver(
      (entries) => {
        if (entries[0]?.isIntersecting && !reducedMotionActive()) {
          hydrateAndPlayCard(reelCards[0]);
        } else {
          pauseCard(reelCards[0]);
        }
      },
      { threshold: 0.45 },
    );
    featObs.observe(reelCards[0]);
  }

  function renderChapters() {
    if (!chaptersBar) return;
    chaptersBar.innerHTML = SHOWCASE_REELS.map(
      (reel, idx) => `
        <button type="button" class="or-cinema-chapter-btn${idx === activeReelIdx ? " is-active" : ""}" role="tab" aria-selected="${idx === activeReelIdx ? "true" : "false"}" data-chapter-idx="${idx}">
          <img src="${escapeHtml(reel.poster)}" alt="" loading="lazy" />
          <span>${escapeHtml(reel.shortTitle)}</span>
        </button>
      `,
    ).join("");
  }

  function selectCinemaReel(idx) {
    const safeIdx = ((idx % SHOWCASE_REELS.length) + SHOWCASE_REELS.length) % SHOWCASE_REELS.length;
    activeReelIdx = safeIdx;
    const reel = SHOWCASE_REELS[safeIdx];
    if (!reel) return;
    if (cinemaModalTag) cinemaModalTag.textContent = reel.tag;
    if (cinemaModalTitle) cinemaModalTitle.textContent = reel.title;
    if (cinemaModalDesc) cinemaModalDesc.textContent = reel.desc;
    if (cinemaModalCta) {
      cinemaModalCta.textContent = reel.ctaLabel;
      cinemaModalCta.href = reel.ctaHref;
    }
    if (cinemaModalFilmLink) {
      cinemaModalFilmLink.textContent = reel.filmLabel;
      cinemaModalFilmLink.href = reel.filmUrl;
    }
    if (cinemaModalVideo) {
      cinemaModalVideo.poster = reel.poster;
      if (cinemaModalVideo.getAttribute("src") !== reel.video) {
        cinemaModalVideo.setAttribute("src", reel.video);
      }
      cinemaModalVideo.currentTime = 0;
      cinemaModalVideo.play().catch(() => {});
    }
    renderChapters();
  }

  function openCinemaReel(idx) {
    if (!cinemaDialog) return;
    selectCinemaReel(idx);
    if (typeof cinemaDialog.showModal === "function") {
      if (!cinemaDialog.open) cinemaDialog.showModal();
    } else {
      cinemaDialog.setAttribute("open", "");
    }
  }

  function closeCinemaDialog() {
    if (cinemaModalVideo) cinemaModalVideo.pause();
    if (cinemaDialog && cinemaDialog.open && typeof cinemaDialog.close === "function") {
      cinemaDialog.close();
    }
  }

  chaptersBar?.addEventListener("click", (ev) => {
    const btn = ev.target instanceof Element ? ev.target.closest("[data-chapter-idx]") : null;
    if (!btn) return;
    selectCinemaReel(Number(btn.getAttribute("data-chapter-idx") || 0));
  });

  document.getElementById("closeCinemaDialogBtn")?.addEventListener("click", closeCinemaDialog);
  cinemaDialog?.addEventListener("close", () => {
    if (cinemaModalVideo) cinemaModalVideo.pause();
  });
  cinemaDialog?.addEventListener("click", (ev) => {
    if (ev.target === cinemaDialog) closeCinemaDialog();
  });

  document.getElementById("heroOpenVitrineBtn")?.addEventListener("click", () => openCinemaReel(0));
  document.getElementById("openCinemaFirstBtn")?.addEventListener("click", () => openCinemaReel(0));
  const previewTrigger = document.getElementById("heroPreviewTrigger");
  previewTrigger?.addEventListener("click", () => openCinemaReel(1));
  previewTrigger?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      openCinemaReel(1);
    }
  });
})();
