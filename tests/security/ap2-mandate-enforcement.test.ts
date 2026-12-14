import { afterEach, describe, expect, it } from "vitest";
import {
  DriverPolicySchema,
  generateMandateKeyPair,
  signPaymentMandate,
} from "@openride/protocol";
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

describe("Security Enforcement: AP2 Payment Mandate on Live A2A DriverAgent", () => {
  it("enforces AP2 signature, amount ceiling, and anti-replay protection during booking confirmation", async () => {
    const policy = DriverPolicySchema.parse({
      driverId: "driver-ap2",
      displayName: "AP2 Verifier Driver",
      vehicleClass: "sedan",
      serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "Aeroporto"] },
      baseLocation: { lat: -25.432, lng: -49.271 },
      baseFareCents: 1000,
      pricePerKmCents: 320,
      pricePerMinCents: 45,
      minFareCents: 3500,
      operatingCostPerKmCents: 105,
      minNetPerKmCents: 195,
      maxDeadheadKm: 15,
      handoff: { enabled: false, maxHops: 1, timeoutMs: 2000, maxFanOut: 2 },
      compliance: {
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        verificationLevel: "kyc_verified",
      },
    });

    const srv = await startDriverAgentServer({ policy, port: 0 });
    servers.push(srv);

    const passenger = new PassengerAgentClient();
    const keys = await generateMandateKeyPair();

    const quoteRes = await passenger.requestQuote(srv.url, {
      kind: "openride.quote_request",
      requestId: "req-ap2-1",
      passengerId: "pax-ap2",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto" },
      scheduledAtIso: "2026-12-18T14:00:00Z",
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(quoteRes.response.kind).toBe("openride.quote_offer");
    if (quoteRes.response.kind !== "openride.quote_offer") return;
    const offer = quoteRes.response;

    // 1. Mandate with maxAmountCents LOWER than quoted fare must be rejected with MANDATE_AMOUNT_EXCEEDED
    const lowMandate = await signPaymentMandate(
      {
        mandateId: "mnd-low-001",
        passengerId: "pax-ap2",
        quoteId: offer.quoteId,
        providerDriverId: offer.providerDriverId,
        maxAmountCents: offer.fareCents - 100,
        issuedAtIso: new Date().toISOString(),
        expiresAtIso: new Date(Date.now() + 60_000).toISOString(),
      },
      keys.privateKeyJwk,
    );

    const rejectedLow = await passenger.confirmBooking(offer, {
      kind: "openride.confirm_booking",
      idempotencyKey: "idem-low-1",
      quoteId: offer.quoteId,
      passengerId: "pax-ap2",
      acceptedFareCents: offer.fareCents,
      paymentMethod: "pix_direct",
      paymentMandateJws: lowMandate,
      passengerPublicKeyJwk: keys.publicKeyJwk,
    });
    expect(rejectedLow.response.kind).toBe("openride.rejection");
    if (rejectedLow.response.kind === "openride.rejection") {
      expect(rejectedLow.response.code).toBe("MANDATE_AMOUNT_EXCEEDED");
    }

    // 2. Valid mandate succeeds and embeds verifiable mandateVerification in receipt
    const validMandate = await signPaymentMandate(
      {
        mandateId: "mnd-ok-002",
        passengerId: "pax-ap2",
        quoteId: offer.quoteId,
        providerDriverId: offer.providerDriverId,
        maxAmountCents: offer.fareCents + 500,
        issuedAtIso: new Date().toISOString(),
        expiresAtIso: new Date(Date.now() + 60_000).toISOString(),
      },
      keys.privateKeyJwk,
    );

    const confirmed = await passenger.confirmBooking(offer, {
      kind: "openride.confirm_booking",
      idempotencyKey: "idem-valid-2",
      quoteId: offer.quoteId,
      passengerId: "pax-ap2",
      acceptedFareCents: offer.fareCents,
      paymentMethod: "pix_direct",
      paymentMandateJws: validMandate,
      passengerPublicKeyJwk: keys.publicKeyJwk,
    });
    expect(confirmed.response.kind).toBe("openride.booking_receipt");
    if (confirmed.response.kind === "openride.booking_receipt") {
      expect(confirmed.response.mandateVerification?.verified).toBe(true);
      expect(confirmed.response.mandateVerification?.mandateId).toBe("mnd-ok-002");
      expect(confirmed.response.mandateVerification?.mandateHash).toMatch(/^[a-f0-9]{64}$/);
    }

    // 3. Replaying the same mandateId under a different idempotencyKey must be rejected with MANDATE_REPLAYED
    const replayAttempt = await passenger.confirmBooking(offer, {
      kind: "openride.confirm_booking",
      idempotencyKey: "idem-different-replay-3",
      quoteId: offer.quoteId,
      passengerId: "pax-ap2",
      acceptedFareCents: offer.fareCents,
      paymentMethod: "pix_direct",
      paymentMandateJws: validMandate,
      passengerPublicKeyJwk: keys.publicKeyJwk,
    });
    expect(replayAttempt.response.kind).toBe("openride.rejection");
    if (replayAttempt.response.kind === "openride.rejection") {
      expect(replayAttempt.response.code).toBe("MANDATE_REPLAYED");
    }
  });
});
