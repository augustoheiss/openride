import { centsToBrl } from "@openride/protocol";
import { startDemoNetwork } from "./network-runner.js";

async function main() {
  console.log("====================================================================");
  console.log("  OpenRide v0.1 — Simulador Auditável A2A v1.0 + MCP (Zero Comissão)");
  console.log("====================================================================\n");

  const net = await startDemoNetwork();

  try {
    console.log(`Rede ativa: ${net.networkName}`);
    for (const srv of net.all) {
      const card = await net.passenger.discoverDriver(srv.url);
      console.log(
        `  • ${srv.policy.displayName} [${srv.driverId}] -> ${srv.url}/.well-known/agent-card.json (EAR=${card.metadata?.compliance.hasEarDeclaration}, Handoff=${card.metadata?.supportsHandoff})`,
      );
    }

    // ------------------------------------------------------------------
    // CENÁRIO 1: Reserva direta determinística (0 tokens de LLM, 0% taxa)
    // ------------------------------------------------------------------
    console.log("\n[Cenário 1] Reserva Direta com Motorista Beta (14:00 UTC)");
    const t1 = Date.now();
    const q1 = await net.passenger.requestQuote(net.beta.url, {
      kind: "openride.quote_request",
      requestId: "sim-req-direct-01",
      passengerId: "pax-maria",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
      scheduledAtIso: "2026-12-14T14:00:00Z",
      passengersCount: 1,
      allowHandoff: true,
    });

    if (q1.response.kind !== "openride.quote_offer") {
      throw new Error(`Cenário 1 falhou na cotação: ${JSON.stringify(q1.response)}`);
    }

    const c1 = await net.passenger.confirmBooking(
      q1.response,
      {
        kind: "openride.confirm_booking",
        idempotencyKey: "sim-idem-direct-01",
        quoteId: q1.response.quoteId,
        passengerId: "pax-maria",
        acceptedFareCents: q1.response.fareCents,
        paymentMethod: "pix_direct",
      },
      { taskId: q1.taskId, contextId: q1.contextId },
    );

    if (c1.response.kind !== "openride.booking_receipt") {
      throw new Error(`Cenário 1 falhou na confirmação: ${JSON.stringify(c1.response)}`);
    }

    console.log(
      `  ✓ Confirmado: ${c1.response.bookingId} | Tarifa: R$ ${c1.response.fareBrl.toFixed(2)} | Taxa Plataforma: R$ ${centsToBrl(c1.response.paymentSettlement.platformFeeCents).toFixed(2)} | Tokens LLM: ${q1.response.policyAudit.llmTokensUsed} | Latência: ${Date.now() - t1} ms`,
    );

    // ------------------------------------------------------------------
    // CENÁRIO 2: Motorista Alfa ocupado (11:15 UTC) -> Handoff A2A JWT
    // ------------------------------------------------------------------
    console.log("\n[Cenário 2] Titular Ocupado (Alfa às 11:15 UTC) -> Handoff Federado A2A");
    const t2 = Date.now();
    const q2 = await net.passenger.requestQuote(net.alfa.url, {
      kind: "openride.quote_request",
      requestId: "sim-req-handoff-02",
      passengerId: "pax-joao",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
      scheduledAtIso: "2026-12-14T11:15:00Z",
      passengersCount: 2,
      allowHandoff: true,
    });

    if (q2.response.kind !== "openride.quote_offer") {
      throw new Error(`Cenário 2 falhou no handoff: ${JSON.stringify(q2.response)}`);
    }

    const c2 = await net.passenger.confirmBooking(q2.response, {
      kind: "openride.confirm_booking",
      idempotencyKey: "sim-idem-handoff-02",
      quoteId: q2.response.quoteId,
      passengerId: "pax-joao",
      acceptedFareCents: q2.response.fareCents,
      paymentMethod: "pix_direct",
    });

    if (c2.response.kind !== "openride.booking_receipt") {
      throw new Error(`Cenário 2 falhou na confirmação com colega: ${JSON.stringify(c2.response)}`);
    }

    console.log(
      `  ✓ Handoff fechado: cadeia [${q2.response.handoffChain.join(" -> ")}] | Executor: ${c2.response.providerDisplayName} | Tarifa: R$ ${c2.response.fareBrl.toFixed(2)} | Crédito Indicação: R$ ${centsToBrl(c2.response.paymentSettlement.referralCreditCents).toFixed(2)} | Taxa Plataforma: R$ 0.00 | Tokens LLM: ${q2.response.policyAudit.llmTokensUsed} | Latência: ${Date.now() - t2} ms`,
    );

    // ------------------------------------------------------------------
    // CENÁRIO 3: Anti-Double-Booking no mesmo horário recém-confirmado
    // ------------------------------------------------------------------
    console.log("\n[Cenário 3] Proteção Anti-Double-Booking (disputa de janela em Beta)");
    const q3 = await net.passenger.requestQuote(net.beta.url, {
      kind: "openride.quote_request",
      requestId: "sim-req-conflict-03",
      passengerId: "pax-concorrente",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
      scheduledAtIso: "2026-12-14T11:20:00Z",
      passengersCount: 1,
      allowHandoff: false,
    });
    console.log(
      `  ✓ Conflito bloqueado deterministicamente: ${q3.response.kind === "openride.rejection" ? `${q3.response.code} (${q3.response.reason})` : "INESPERADO"}`,
    );

    // ------------------------------------------------------------------
    // CENÁRIO 4: Defesa do PolicyGuard contra contraproposta predatória
    // ------------------------------------------------------------------
    console.log("\n[Cenário 4] Defesa do PolicyGuard (contraproposta predatória de R$ 10,00)");
    const q4 = await net.passenger.requestQuote(net.gamma.url, {
      kind: "openride.quote_request",
      requestId: "sim-req-guard-04",
      passengerId: "pax-pechincha",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
      scheduledAtIso: "2026-12-14T18:00:00Z",
      passengersCount: 1,
      allowHandoff: false,
    });

    if (q4.response.kind === "openride.quote_offer") {
      const counter = await net.passenger.sendCounterOffer(
        q4.response,
        {
          kind: "openride.counter_offer",
          quoteId: q4.response.quoteId,
          passengerId: "pax-pechincha",
          proposedFareCents: 1000, // R$ 10,00 (muito abaixo do piso de R$ 60,00)
          extraWaitMinutes: 0,
          notes: "Faz por R$ 10,00 por favor?",
        },
        { taskId: q4.taskId, contextId: q4.contextId },
      );
      console.log(
        `  ✓ PolicyGuard protegeu o piso: ${counter.response.kind === "openride.rejection" ? `${counter.response.code} — ${counter.response.reason}` : "INESPERADO"}`,
      );
    }

    console.log("\n====================================================================");
    console.log(`  Auditoria concluída: ${net.traces.length} eventos A2A/MCP registrados | Custo LLM: R$ 0,00`);
    console.log("====================================================================");
  } finally {
    await net.close();
  }
}

main().catch((err) => {
  console.error("Erro no simulador CLI:", err);
  process.exit(1);
});
