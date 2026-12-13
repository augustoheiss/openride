import { afterEach, describe, expect, it } from "vitest";
import { DriverPolicySchema, HmacJwtPeerAuth } from "@openride/protocol";
import {
  PassengerAgentClient,
  startDriverAgentServer,
  type RunningDriverAgentServer,
} from "@openride/agents";

const servers: RunningDriverAgentServer[] = [];

afterEach(async () => {
  while (servers.length > 0) {
    await servers.pop()?.close();
  }
});

const NETWORK_SECRET = "openride-test-closed-network-secret-32-bytes";

function basePolicy(driverId: string, displayName: string, pricePerKmCents = 350) {
  return DriverPolicySchema.parse({
    driverId,
    displayName,
    vehicleClass: "sedan",
    serviceArea: {
      city: "Curitiba",
      state: "PR",
      coverageZones: ["Centro", "Batel", "Aeroporto Afonso Pena"],
    },
    baseLocation: { lat: -25.4284, lng: -49.2733 },
    baseFareCents: 1000,
    pricePerKmCents,
    pricePerMinCents: 50,
    minFareCents: 3500,
    operatingCostPerKmCents: 110,
    minNetPerKmCents: 200,
    maxDeadheadKm: 15,
    quoteTtlSeconds: 180,
    holdTtlSeconds: 180,
    avoidZones: [],
    workingHours: [],
    trustedPeers: [],
    handoff: { enabled: true, maxHops: 2, timeoutMs: 3000, maxFanOut: 3 },
    compliance: {
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      verificationLevel: "network_vouched",
    },
  });
}

describe("A2A v1.0 End-to-End Federated Mobility Network", () => {
  it("discovers AgentCard, executes zero-token quote, and confirms direct Pix booking idempotently", async () => {
    const driverBeta = await startDriverAgentServer({
      policy: basePolicy("driver-beta", "Beta Executivo"),
      port: 0,
    });
    servers.push(driverBeta);

    const passenger = new PassengerAgentClient();
    const discovered = await passenger.discoverDriver(driverBeta.url);
    expect(discovered.metadata?.driverId).toBe("driver-beta");
    expect(discovered.metadata?.compliance.hasEarDeclaration).toBe(true);
    expect(discovered.agentCard.supportedInterfaces[0]?.protocolVersion).toBe("1.0");

    const quoteRes = await passenger.requestQuote(driverBeta.url, {
      kind: "openride.quote_request",
      requestId: "req-direct-1",
      passengerId: "pax-ana",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
      scheduledAtIso: "2026-12-14T13:00:00Z",
      passengersCount: 1,
      allowHandoff: true,
    });

    expect(quoteRes.response.kind).toBe("openride.quote_offer");
    if (quoteRes.response.kind !== "openride.quote_offer") return;
    expect(quoteRes.response.policyAudit.llmTokensUsed).toBe(0);
    expect(quoteRes.response.policyAudit.deterministic).toBe(true);

    const confirmCmd = {
      kind: "openride.confirm_booking" as const,
      idempotencyKey: "idem-direct-1",
      quoteId: quoteRes.response.quoteId,
      passengerId: "pax-ana",
      acceptedFareCents: quoteRes.response.fareCents,
      paymentMethod: "pix_direct" as const,
    };

    const confirm1 = await passenger.confirmBooking(quoteRes.response, confirmCmd, {
      taskId: quoteRes.taskId,
      contextId: quoteRes.contextId,
    });
    expect(confirm1.response.kind).toBe("openride.booking_receipt");
    if (confirm1.response.kind !== "openride.booking_receipt") return;
    expect(confirm1.response.paymentSettlement.platformFeeCents).toBe(0);
    expect(confirm1.response.paymentSettlement.driverNetCents).toBe(quoteRes.response.fareCents);

    // Idempotent replay returns exact same bookingId
    const confirm2 = await passenger.confirmBooking(quoteRes.response, confirmCmd);
    expect(confirm2.response.kind).toBe("openride.booking_receipt");
    if (confirm2.response.kind === "openride.booking_receipt") {
      expect(confirm2.response.bookingId).toBe(confirm1.response.bookingId);
    }
  });

  it("performs authenticated parallel A2A handoff when primary driver is busy and selects best colleague offer", async () => {
    const peerAuth = new HmacJwtPeerAuth(NETWORK_SECRET, [
      "driver-alfa",
      "driver-beta",
      "driver-gamma",
    ]);

    // Driver Beta: cheaper (R$ 3,20/km) and free
    const driverBeta = await startDriverAgentServer({
      policy: basePolicy("driver-beta", "Beta Executivo", 320),
      port: 0,
      peerAuth,
    });
    servers.push(driverBeta);

    // Driver Gamma: more expensive (R$ 5,20/km) and free
    const driverGamma = await startDriverAgentServer({
      policy: basePolicy("driver-gamma", "Gamma Premium", 520),
      port: 0,
      peerAuth,
    });
    servers.push(driverGamma);

    // Driver Alfa: primary driver, links Beta & Gamma as trusted peers
    const alfaPolicy = basePolicy("driver-alfa", "Alfa Particular", 350);
    alfaPolicy.trustedPeers = [
      {
        agentId: "driver-beta",
        displayName: "Beta Executivo",
        url: driverBeta.url,
        referralCreditCents: 300, // R$ 3,00 bilateral referral credit
      },
      {
        agentId: "driver-gamma",
        displayName: "Gamma Premium",
        url: driverGamma.url,
        referralCreditCents: 300,
      },
    ];

    const driverAlfa = await startDriverAgentServer({
      policy: alfaPolicy,
      port: 0,
      peerAuth,
    });
    servers.push(driverAlfa);

    // Pre-book Driver Alfa at 11:00..12:00 UTC so Alfa is BUSY!
    const preBook = driverAlfa.ledger.confirmSlot({
      driverId: "driver-alfa",
      passengerId: "pax-existing",
      quoteId: "q-existing",
      requestId: "req-existing",
      idempotencyKey: "idem-existing",
      startAtIso: "2026-12-14T11:00:00Z",
      endAtIso: "2026-12-14T12:00:00Z",
      fareCents: 9000,
      bookingId: "bk-existing",
    });
    expect(preBook.ok).toBe(true);

    // Passenger asks Alfa for 11:15 UTC -> Alfa delegates in parallel to Beta and Gamma -> picks Beta!
    const passenger = new PassengerAgentClient();
    const quoteRes = await passenger.requestQuote(driverAlfa.url, {
      kind: "openride.quote_request",
      requestId: "req-handoff-1",
      passengerId: "pax-carlos",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
      scheduledAtIso: "2026-12-14T11:15:00Z",
      passengersCount: 1,
      allowHandoff: true,
    });

    expect(quoteRes.response.kind).toBe("openride.quote_offer");
    if (quoteRes.response.kind !== "openride.quote_offer") return;

    expect(quoteRes.response.providerDriverId).toBe("driver-beta");
    expect(quoteRes.response.viaHandoffFromDriverId).toBe("driver-alfa");
    expect(quoteRes.response.handoffChain).toEqual(["driver-alfa", "driver-beta"]);
    expect(quoteRes.response.referralCreditCents).toBe(300);
    expect(quoteRes.response.policyAudit.llmTokensUsed).toBe(0);

    // Passenger confirms directly with Beta via offer.providerUrl
    const confirmRes = await passenger.confirmBooking(quoteRes.response, {
      kind: "openride.confirm_booking",
      idempotencyKey: "idem-handoff-confirm-1",
      quoteId: quoteRes.response.quoteId,
      passengerId: "pax-carlos",
      acceptedFareCents: quoteRes.response.fareCents,
      paymentMethod: "pix_direct",
    });

    expect(confirmRes.response.kind).toBe("openride.booking_receipt");
    if (confirmRes.response.kind !== "openride.booking_receipt") return;

    expect(confirmRes.response.providerDriverId).toBe("driver-beta");
    expect(confirmRes.response.viaHandoffFromDriverId).toBe("driver-alfa");
    expect(confirmRes.response.handoffChain).toEqual(["driver-alfa", "driver-beta"]);
    expect(confirmRes.response.paymentSettlement.platformFeeCents).toBe(0);
    expect(confirmRes.response.paymentSettlement.referralCreditCents).toBe(300);

    // Beta's SQLite ledger now holds the confirmed slot!
    expect(driverBeta.ledger.listActiveSlots("driver-beta")).toHaveLength(1);
    expect(driverGamma.ledger.listActiveSlots("driver-gamma")).toHaveLength(0);
  });

  it("terminates cleanly without infinite loops when two busy peers reference each other", async () => {
    const peerAuth = new HmacJwtPeerAuth(NETWORK_SECRET, ["driver-a", "driver-b"]);

    const policyA = basePolicy("driver-a", "Motorista A");
    const policyB = basePolicy("driver-b", "Motorista B");

    const serverA = await startDriverAgentServer({ policy: policyA, port: 0, peerAuth });
    servers.push(serverA);

    policyB.trustedPeers = [
      { agentId: "driver-a", displayName: "Motorista A", url: serverA.url, referralCreditCents: 0 },
    ];
    const serverB = await startDriverAgentServer({ policy: policyB, port: 0, peerAuth });
    servers.push(serverB);

    // Wire mutual circular link A -> B -> A
    serverA.policy.trustedPeers.push({
      agentId: "driver-b",
      displayName: "Motorista B",
      url: serverB.url,
      referralCreditCents: 0,
    });

    // Mark both A and B busy at 15:00..16:00 UTC
    for (const srv of [serverA, serverB]) {
      srv.ledger.confirmSlot({
        driverId: srv.driverId,
        passengerId: "pax-busy",
        quoteId: `q-busy-${srv.driverId}`,
        requestId: `r-busy-${srv.driverId}`,
        idempotencyKey: `idem-busy-${srv.driverId}`,
        startAtIso: "2026-12-14T15:00:00Z",
        endAtIso: "2026-12-14T16:00:00Z",
        fareCents: 5000,
        bookingId: `bk-busy-${srv.driverId}`,
      });
    }

    const passenger = new PassengerAgentClient();
    const startedAt = Date.now();
    const res = await passenger.requestQuote(serverA.url, {
      kind: "openride.quote_request",
      requestId: "req-loop-guard",
      passengerId: "pax-test",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
      scheduledAtIso: "2026-12-14T15:10:00Z",
      passengersCount: 1,
      allowHandoff: true,
    });
    const elapsedMs = Date.now() - startedAt;

    expect(res.response.kind).toBe("openride.rejection");
    if (res.response.kind === "openride.rejection") {
      expect(res.response.code).toBe("HANDOFF_EXHAUSTED");
    }
    // Must fail fast (well below timeout) because visitedAgentIds blocks the back-edge
    expect(elapsedMs).toBeLessThan(2000);
  });
});
