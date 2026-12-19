/**
 * Wave 17D — Interactive A2A Protocol School (/protocolo)
 * Strict CSP script-src 'self' · Zero inline JS · Real live API laboratory
 */
(function initProtocoloSchool() {
  // =========================================================================
  // 1. Anatomy of RFC-0002 AgentCard v2 (Interactive Inspector)
  // =========================================================================
  const ANATOMY_ITEMS = {
    did: {
      explain:
        "<strong>Por que isso importa:</strong> O <code>agentDid</code> (padrão W3C <code>did:key</code> derivado de chave Ed25519) é o CPF criptográfico do agente — mas público e sem expor nenhum dado civil. Se o prestador mudar de servidor ou cidade, a identidade continua sendo provada pela mesma chave privada.",
      code: `{
  "protocolVersion": "0.2.0",
  "agentDid": "did:key:z6Mkr4cEAQ3zm4H2fCi6X6zVyt5i2DLq9pUrkQDXVRcQPKcx",
  "keyThumbprint": "nveEyTfUytyr61ybBjWry5HlOEh69kP71-ov9-A9t7M",
  "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": "..." }
}`,
    },
    roles: {
      explain:
        "<strong>Descoberta sem invadir banco de dados:</strong> Em vez de cada app guardar tabelas fechadas, o agente anuncia abertamente seus <code>serviceRoles</code> canônicos e seu <code>jobTitle</code>. Um app de resgate consulta <code>?role=roadside.tow_truck</code>; um app de entrega consulta <code>?role=logistics.delivery</code>.",
      code: `{
  "displayName": "Carlos Multi",
  "jobTitle": "Motorista Particular & Entregas Rápidas",
  "primaryRole": "mobility.passenger.private",
  "serviceRoles": [
    "mobility.passenger.private",
    "logistics.delivery.car",
    "mobility.carpool.cost_share"
  ]
}`,
    },
    capabilities: {
      explain:
        "<strong>Regras físicas determinísticas (0 tokens LLM):</strong> Um agente de guincho publica peso máximo (kg), altura mínima de garagem (cm), patins e cabo. O PolicyGuard rejeita incompatibilidades antes mesmo de mandar mensagem — zero tempo perdido no WhatsApp.",
      code: `{
  "capabilities": {
    "roadside.tow_truck": {
      "towBedType": "flatbed_plataforma",
      "maxVehicleWeightKg": 3500,
      "maxGarageHeightCm": 240,
      "hasWheelSkates": true,
      "hasWinch": true,
      "operates24h": true
    }
  }
}`,
    },
    attestations: {
      explain:
        "<strong>LGPD por arquitetura (Zero PII público):</strong> Os PDFs de CNH Digital e CRLV-e são cifrados em AES-256-GCM e <em>apagados</em> após revisão. O servidor emite apenas um token JWS assinado (<code>openride-attestation+jws</code>) dizendo 'este did:key teve CNH+EAR e CRLV-e conferidos até 2029' — verificável offline por qualquer terceiro!",
      code: `{
  "protocol": "openride-attestation-v2",
  "issuerDid": "did:web:openride.network",
  "subjectDid": "did:key:z6Mkr4cEAQ...",
  "serviceRole": "mobility.passenger.private",
  "verificationLevel": "kyc_verified",
  "claims": {
    "identityVerified": true,
    "cnhValid": true,
    "cnhCategory": "B",
    "earConfirmed": true,
    "crlvConfirmed": true
  }
}`,
    },
    signatures: {
      explain:
        "<strong>Blindagem contra adulteração:</strong> O AgentCard inteiro é serializado em JSON canônico (JCS / RFC 8785) e auto-assinado em Flattened JWS pela chave privada Ed25519 do próprio agente. Se um intermediário tentar trocar a URL do endpoint ou alterar o papel, a assinatura quebra na hora.",
      code: `{
  "signatures": [
    {
      "protected": "eyJhbGciOiJFZERTQSIsInR5cCI6Im9wZW5yaWRlLWNhcmQrandzIn0",
      "signature": "hhYBBAi08O_hfjv8_4uEXG_NHU69y8HtrvR2blkOR6Qm...",
      "header": {
        "kid": "did:key:z6Mkr4cEAQ...",
        "signedAtIso": "2026-12-19T17:15:48.516Z"
      }
    }
  ]
}`,
    },
  };

  function selectAnatomy(key) {
    const item = ANATOMY_ITEMS[key] || ANATOMY_ITEMS.did;
    document.querySelectorAll("[data-anatomy]").forEach((btn) => {
      const sel = btn.getAttribute("data-anatomy") === key;
      btn.classList.toggle("active", sel);
      btn.setAttribute("aria-selected", sel ? "true" : "false");
    });
    const exp = document.getElementById("anatomyExplainBox");
    const pre = document.getElementById("anatomyCodePre");
    if (exp) exp.innerHTML = item.explain;
    if (pre) pre.textContent = item.code;
  }

  // =========================================================================
  // 2. Interactive Flowchart Player (3 real scenarios from OpenRide codebase)
  // =========================================================================
  const SCENARIOS = {
    handoff: {
      nodes: [
        { id: "client", icon: "📱", title: "Cliente", sub: "PassengerAgent" },
        { id: "dir", icon: "🧭", title: "Directory", sub: "?role=..." },
        { id: "agentA", icon: "🚗", title: "Agente A", sub: "Titular (Ocupado)" },
        { id: "agentB", icon: "🤝", title: "Agente B", sub: "Colega Verificado" },
        { id: "pix", icon: "💸", title: "Pix Direto", sub: "Taxa R$ 0,00" },
      ],
      steps: [
        {
          active: ["client", "dir"],
          done: [],
          caption:
            "<strong>Cena 1 — Descoberta Pública:</strong> O cliente busca um serviço (ex.: Motorista ou Guincho) no <code>/api/directory/discover?role=...</code> e verifica localmente a assinatura Ed25519 do <code>AgentCard</code>.",
          packet: 'GET /api/directory/discover?role=roadside.tow_truck&verifiedOnly=true\n→ 200 OK { agentDid: "did:key:z6Mk...", cardSignatureVerified: true }',
        },
        {
          active: ["client", "agentA"],
          done: ["dir"],
          caption:
            "<strong>Cena 2 — Consulta A2A v1.0:</strong> O cliente envia <code>openride.quote_request</code> via JSON-RPC para o Agente A. O ledger SQLite (<code>BEGIN IMMEDIATE</code>) detecta que o Agente A já tem horário reservado.",
          packet: 'POST /a2a/agente-a/jsonrpc { kind: "openride.quote_request", pickup, dropoff }\n→ Agenda ocupada — iniciando Handoff Federado A2A!',
        },
        {
          active: ["agentA", "agentB"],
          warn: ["agentA"],
          done: ["dir", "client"],
          caption:
            "<strong>Cena 3 — Handoff Federado Acíclico (DAG):</strong> O Agente A repassa o pedido ao colega confiável Agente B com JWT escopado (<code>aud</code>), <code>hopCount: 1</code> e <code>visitedAgentIds: [\"agente-a\"]</code> (impede loops infinitos).",
          packet: 'POST /a2a/agente-b/jsonrpc (Authorization: Bearer <PeerJWT aud=agente-b>)\n{ hopCount: 1, maxHops: 2, visitedAgentIds: ["agente-a"], referralCreditCents: 300 }',
        },
        {
          active: ["agentB"],
          done: ["dir", "client", "agentA"],
          caption:
            "<strong>Cena 4 — PolicyGuard Determinístico (0 tokens LLM):</strong> O Agente B valida piso mínimo, lucro líquido/km e especificações físicas em centavos inteiros — sem chamar IA e sem alucinação.",
          packet: 'PolicyGuard.evaluate() → { approved: true, fareCents: 9387, platformFeeCents: 0, llmTokensUsed: 0 }',
        },
        {
          active: ["client", "pix"],
          done: ["dir", "agentA", "agentB"],
          caption:
            "<strong>Cena 5 — Confirmação &amp; Pix Direto:</strong> O cliente confirma com mandato AP2 Ed25519, o assento/horário é travado atomicamente e o BCB EMV BR Code cai 100% no Pix do Agente B (taxa R$ 0,00).",
          packet: 'openride.booking_receipt { status: "CONFIRMED", providerDriverId: "agente-b", platformFeeCents: 0 }',
        },
      ],
    },
    carpool: {
      nodes: [
        { id: "driver", icon: "🛣️", title: "Motorista", sub: "Sem EAR" },
        { id: "policy", icon: "⚖️", title: "Teto Legal", sub: "Sem Lucro" },
        { id: "h3", icon: "⬡", title: "Corredor H3", sub: "Pontos Fixos" },
        { id: "pax", icon: "🎒", title: "Passageiro", sub: "1–4 Vagas" },
        { id: "lock", icon: "🔒", title: "Lock SQLite", sub: "BEGIN IMMEDIATE" },
      ],
      steps: [
        {
          active: ["driver"],
          done: [],
          caption:
            "<strong>Cena 1 — Pontos Fixos do Motorista:</strong> Diferente de Uber, na Carona Solidária o motorista já ia viajar (ex.: Curitiba → Joinville) e define seus pontos fixos de embarque/desembarque na rodovia.",
          packet: 'POST /api/me/carpool/routes { originCity: "Curitiba", destinationCity: "Joinville", seatsTotal: 3, costSharePerSeatCents: 3000 }',
        },
        {
          active: ["policy"],
          done: ["driver"],
          caption:
            "<strong>Cena 2 — Trava Matemática Sem Fins Lucrativos:</strong> O <code>evaluateCarpoolCostCap()</code> calcula combustível + pedágio dividido pelos ocupantes. Se tentar cobrar lucro, bloqueia na hora (<code>422 CARPOOL_COST_CAP_EXCEEDED</code>) e limita a 2 rotas/dia.",
          packet: 'evaluateCarpoolCostCap() → { allowed: true, maxSeatCostShareCents: 3462, requestedCents: 3000, profitCents: 0 }',
        },
        {
          active: ["h3"],
          done: ["driver", "policy"],
          caption:
            "<strong>Cena 3 — Indexação Espacial em Hexágonos H3:</strong> A rota é indexada em células H3 ao longo do corredor rodoviário para descoberta instantânea sem rastrear GPS privado do motorista.",
          packet: 'corridorH3Cells: ["87a83136effffff", "87a83109affffff", ...] · 3 waypoints fixos',
        },
        {
          active: ["pax", "lock"],
          done: ["driver", "policy", "h3"],
          caption:
            "<strong>Cena 4 — Concorrência Blindada (10 pessoas nas últimas 2 vagas):</strong> A reserva usa transação <code>BEGIN IMMEDIATE</code> + <code>idempotencyKey</code>. Nunca vende mais assentos do que existem no carro.",
          packet: 'POST /api/public/carpool/routes/cp_.../reserve { seatsRequested: 1, pickupPointId: "pt-cwb", dropoffPointId: "pt-joi" }\n→ 201 Created { totalCostShareCents: 3000, platformFeeCents: 0 }',
        },
      ],
    },
    composition: {
      nodes: [
        { id: "user", icon: "📱", title: "Cliente", sub: "Pedido Comida" },
        { id: "orch", icon: "🎼", title: "Orquestrador", sub: "correlationId" },
        { id: "merchant", icon: "🍽️", title: "Restaurante", sub: "Perna 1 (A2A)" },
        { id: "courier", icon: "🏍️", title: "Entregador", sub: "Perna 2 (A2A)" },
        { id: "saga", icon: "🛡️", title: "Saga Rollback", sub: "cancelTokenHash" },
      ],
      steps: [
        {
          active: ["user", "orch"],
          done: [],
          caption:
            "<strong>Cena 1 — Pedido Composto:</strong> O cliente quer pedir comida e receber em casa sem iFood no meio. O <code>MultiAgentCompositionOrchestrator</code> gera um <code>correlationId</code> único amarrando as duas pontas.",
          packet: 'executeMerchantAndDelivery({ correlationId: "comp_9f2a...", merchantUrl, deliveryUrl, items })',
        },
        {
          active: ["orch", "merchant"],
          done: ["user"],
          caption:
            "<strong>Cena 2 — Perna 1 (Agente Restaurante):</strong> Verifica a assinatura Ed25519 do restaurante, fecha o pedido com 0% de comissão e recebe um <code>pickupVerificationCode</code> de 6 dígitos + <code>cancelToken</code>.",
          packet: 'Merchant Confirmed → { bookingId: "bk_rest_...", pickupVerificationCode: "482910", platformFeeCents: 0 }',
        },
        {
          active: ["orch", "courier"],
          done: ["user", "merchant"],
          caption:
            "<strong>Cena 3 — Perna 2 (Agente Entregador):</strong> O orquestrador verifica o <code>AgentCard</code> Ed25519 do entregador e envia a coleta vinculada ao mesmo <code>correlationId</code> + código de retirada <code>482910</code>.",
          packet: 'POST /a2a/motoboy-sul/jsonrpc { serviceRole: "logistics.delivery.moto", correlationId: "comp_9f2a...", pickupCode: "482910" }',
        },
        {
          active: ["courier", "user"],
          done: ["orch", "merchant"],
          caption:
            "<strong>Cena 4A — Caminho Feliz (Entrega Confirmada):</strong> O entregador retira com o código de 6 dígitos, emite eventos <code>openride.fulfillment_event</code> assinados em Ed25519 e recebe 100% no Pix.",
          packet: 'openride.fulfillment_event { state: "DELIVERED", signatureEd25519: "valid", platformFeeCents: 0, llmTokensUsed: 0 }',
        },
        {
          active: ["saga", "merchant"],
          warn: ["courier"],
          done: ["user", "orch"],
          caption:
            "<strong>Cena 4B — Caminho Falha (Saga Rollback Automático):</strong> Se o entregador recusar ou ficar sem resposta, o orquestrador dispara cancelamento autenticado (<code>cancelTokenHash</code>) na Perna 1 dentro da janela grátis — ninguém fica no prejuízo!",
          packet: 'Delivery FAILED → Saga Rollback: cancelBooking(merchantUrl, bookingId, cancelToken)\n→ Merchant CANCELLED (refund: 100%, fee: R$ 0,00)',
        },
      ],
    },
  };

  let activeScenarioKey = "handoff";
  let activeStepIdx = 0;
  let playTimer = null;

  function renderPlayer() {
    const sc = SCENARIOS[activeScenarioKey] || SCENARIOS.handoff;
    const step = sc.steps[activeStepIdx] || sc.steps[0];
    const activeSet = new Set(step.active || []);
    const warnSet = new Set(step.warn || []);
    const doneSet = new Set(step.done || []);

    const badge = document.getElementById("playerSceneBadge");
    if (badge) badge.textContent = `Cena ${activeStepIdx + 1} de ${sc.steps.length}`;

    const nodesRow = document.getElementById("playerNodesRow");
    if (nodesRow) {
      nodesRow.innerHTML = sc.nodes
        .map((n) => {
          const cls = warnSet.has(n.id)
            ? "is-warn"
            : activeSet.has(n.id)
              ? "is-active"
              : doneSet.has(n.id)
                ? "is-done"
                : "";
          return `
            <div class="or-flow-node ${cls}">
              <span class="node-icon" aria-hidden="true">${n.icon}</span>
              <div class="node-title">${n.title}</div>
              <div class="node-sub">${n.sub}</div>
            </div>`;
        })
        .join("");
    }

    const cap = document.getElementById("playerCaptionBox");
    const pre = document.getElementById("playerPacketPre");
    if (cap) cap.innerHTML = step.caption;
    if (pre) pre.textContent = step.packet;

    const prog = document.getElementById("playerProgressBar");
    if (prog) {
      prog.innerHTML = sc.steps
        .map((_, idx) => {
          const cls = idx === activeStepIdx ? "active" : idx < activeStepIdx ? "done" : "";
          return `<button type="button" class="or-player-dot ${cls}" data-step-idx="${idx}" aria-label="Ir para cena ${idx + 1}"></button>`;
        })
        .join("");
    }
  }

  function stopAutoPlay() {
    if (playTimer) {
      clearInterval(playTimer);
      playTimer = null;
    }
    const playBtn = document.getElementById("playerPlayBtn");
    if (playBtn) playBtn.textContent = "▶ Reproduzir Animação";
  }

  function toggleAutoPlay() {
    if (playTimer) {
      stopAutoPlay();
      return;
    }
    const playBtn = document.getElementById("playerPlayBtn");
    if (playBtn) playBtn.textContent = "⏸ Pausar";
    playTimer = setInterval(() => {
      const sc = SCENARIOS[activeScenarioKey] || SCENARIOS.handoff;
      activeStepIdx = (activeStepIdx + 1) % sc.steps.length;
      renderPlayer();
    }, 3200);
  }

  function switchScenario(key) {
    stopAutoPlay();
    activeScenarioKey = SCENARIOS[key] ? key : "handoff";
    activeStepIdx = 0;
    document.querySelectorAll("[data-scenario]").forEach((btn) => {
      const sel = btn.getAttribute("data-scenario") === activeScenarioKey;
      btn.classList.toggle("active", sel);
      btn.setAttribute("aria-selected", sel ? "true" : "false");
    });
    renderPlayer();
  }

  // =========================================================================
  // 3. Live A2A Laboratory (Real HTTP calls to THIS server)
  // =========================================================================
  let lastLabCurl = "";

  async function runLabEndpoint(path) {
    const pre = document.getElementById("labOutputPre");
    const curlLine = document.getElementById("labCurlLine");
    const fullUrl = `${window.location.origin}${path}`;
    lastLabCurl = `curl -s "${fullUrl}" | jq .`;
    if (curlLine) curlLine.textContent = `$ ${lastLabCurl}`;
    if (pre) pre.textContent = `Consultando GET ${path} ...`;
    try {
      const res = await fetch(path);
      const json = await res.json();
      if (pre) pre.textContent = JSON.stringify(json, null, 2);
    } catch {
      if (pre) pre.textContent = `Erro ao consultar ${path}.`;
    }
  }

  // =========================================================================
  // 4. Event Wiring (Zero Inline Handlers — Strict CSP)
  // =========================================================================
  document.addEventListener("DOMContentLoaded", () => {
    selectAnatomy("did");
    renderPlayer();

    document.getElementById("anatomyButtons")?.addEventListener("click", (ev) => {
      const btn = ev.target instanceof Element ? ev.target.closest("[data-anatomy]") : null;
      if (!btn) return;
      selectAnatomy(btn.getAttribute("data-anatomy") || "did");
    });

    document.getElementById("scenarioTabs")?.addEventListener("click", (ev) => {
      const btn = ev.target instanceof Element ? ev.target.closest("[data-scenario]") : null;
      if (!btn) return;
      switchScenario(btn.getAttribute("data-scenario") || "handoff");
    });

    document.getElementById("playerPrevBtn")?.addEventListener("click", () => {
      stopAutoPlay();
      const sc = SCENARIOS[activeScenarioKey] || SCENARIOS.handoff;
      activeStepIdx = (activeStepIdx - 1 + sc.steps.length) % sc.steps.length;
      renderPlayer();
    });

    document.getElementById("playerNextBtn")?.addEventListener("click", () => {
      stopAutoPlay();
      const sc = SCENARIOS[activeScenarioKey] || SCENARIOS.handoff;
      activeStepIdx = (activeStepIdx + 1) % sc.steps.length;
      renderPlayer();
    });

    document.getElementById("playerPlayBtn")?.addEventListener("click", toggleAutoPlay);

    document.getElementById("playerProgressBar")?.addEventListener("click", (ev) => {
      const btn = ev.target instanceof Element ? ev.target.closest("[data-step-idx]") : null;
      if (!btn) return;
      stopAutoPlay();
      activeStepIdx = Number(btn.getAttribute("data-step-idx") || 0);
      renderPlayer();
    });

    document.getElementById("jumpToCompositionPlayerBtn")?.addEventListener("click", () => {
      switchScenario("composition");
      document.getElementById("player")?.scrollIntoView({ behavior: "smooth", block: "start" });
      toggleAutoPlay();
    });

    document.getElementById("labRunDiscoverBtn")?.addEventListener("click", () => {
      const role = document.getElementById("labRoleSelect")?.value || "";
      const qs = role ? `?role=${encodeURIComponent(role)}` : "";
      void runLabEndpoint(`/api/directory/discover${qs}`);
    });

    document.getElementById("labRunIssuerBtn")?.addEventListener("click", () => {
      void runLabEndpoint("/.well-known/openride-issuer.json");
    });

    document.getElementById("labRunRolesBtn")?.addEventListener("click", () => {
      void runLabEndpoint("/api/public/roles");
    });

    document.getElementById("labCopyCurlBtn")?.addEventListener("click", async () => {
      if (!lastLabCurl) return;
      try {
        await navigator.clipboard.writeText(lastLabCurl);
        if (window.openrideToast) window.openrideToast("Comando curl copiado!", "success");
      } catch {
        // ignore
      }
    });

    document.getElementById("copySdkSnippetBtn")?.addEventListener("click", async () => {
      const text = document.getElementById("sdkSnippetPre")?.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        if (window.openrideToast) window.openrideToast("Snippet TypeScript/JS copiado!", "success");
      } catch {
        // ignore
      }
    });

    // Auto-load real live /api/public/roles snapshot on page open!
    void runLabEndpoint("/api/public/roles");
  });
})();
