import { describe, expect, it } from "vitest";
import {
  DriverPolicySchema,
  HmacJwtPeerAuth,
  OPENRIDE_PROTOCOL_VERSION,
  PolicyViolationError,
  RideQuoteRequestSchema,
  UnauthorizedPeerError,
  assertNoPiiInAgentCardMetadata,
  brlToCents,
  calculateProfitability,
  centsToBrl,
  evaluatePolicyForRequest,
  validateProposedOffer,
} from "@openride/protocol";

function makeBasePolicy() {
  return DriverPolicySchema.parse({
    driverId: "driver-beta",
    displayName: "Beta Executivo",
    vehicleClass: "sedan",
    serviceArea: {
      city: "Curitiba",
      state: "PR",
      coverageZones: ["Centro", "Batel", "Aeroporto Afonso Pena"],
    },
    baseLocation: { lat: -25.4284, lng: -49.2733 },
    baseFareCents: 1000, // R$ 10,00
    pricePerKmCents: 350, // R$ 3,50/km
    pricePerMinCents: 50, // R$ 0,50/min
    minFareCents: 3500, // R$ 35,00
    operatingCostPerKmCents: 110, // R$ 1,10/km (combustível + manutenção)
    minNetPerKmCents: 200, // R$ 2,00/km líquido mínimo
    maxDeadheadKm: 10,
    quoteTtlSeconds: 180,
    holdTtlSeconds: 180,
    avoidZones: ["Zona Restrita Teste"],
    workingHours: [{ dayOfWeek: 1, startHour: 6, endHour: 22 }], // Monday UTC
    trustedPeers: [],
    handoff: { enabled: true, maxHops: 2, timeoutMs: 2500, maxFanOut: 3 },
    compliance: {
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      verificationLevel: "network_vouched",
    },
  });
}

describe("PolicyGuard, Profitability & PeerAuth", () => {
  it("computes integer cents without floating-point drift", () => {
    expect(brlToCents(0.1) + brlToCents(0.2)).toBe(30);
    expect(centsToBrl(30)).toBe(0.3);

    const policy = makeBasePolicy();
    const prof = calculateProfitability({ tripKm: 18, tripMinutes: 25, deadheadKm: 2 }, policy);
    // raw: 1000 + 18*350 (6300) + 25*50 (1250) = 8550 cents (R$ 85.50)
    // cost: 20 * 110 = 2200 cents -> net = 6350 cents -> net/km = floor(6350/20) = 317 cents
    expect(prof.approved).toBe(true);
    expect(prof.fareCents).toBe(8550);
    expect(prof.fareBrl).toBe(85.5);
    expect(prof.netProfitCents).toBe(6350);
    expect(prof.netPerKmCents).toBe(317);
  });

  it("enforces minFareCents and minNetPerKmCents floor automatically", () => {
    const policy = makeBasePolicy();
    const shortTrip = calculateProfitability({ tripKm: 2, tripMinutes: 5, deadheadKm: 1 }, policy);
    expect(shortTrip.fareCents).toBe(policy.minFareCents);
    expect(shortTrip.approved).toBe(true);
  });

  it("rejects avoided zones, excessive deadhead, outside working hours, and low passenger budget", () => {
    const policy = makeBasePolicy();
    const req = RideQuoteRequestSchema.parse({
      kind: "openride.quote_request",
      requestId: "req-1",
      passengerId: "pax-1",
      pickup: { lat: -25.43, lng: -49.27, zoneLabel: "Centro" },
      dropoff: { lat: -25.53, lng: -49.17, zoneLabel: "zona restrita teste" },
      scheduledAtIso: "2026-12-14T23:30:00Z", // Monday 23:30 UTC (outside 6..22)
      maxBudgetCents: 2000,
    });

    const evalRes = evaluatePolicyForRequest(
      req,
      { tripKm: 15, tripMinutes: 25, deadheadKm: 14 },
      policy,
    );

    expect(evalRes.approved).toBe(false);
    const codes = evalRes.violations.map((v) => v.code);
    expect(codes).toContain("AVOIDED_ZONE");
    expect(codes).toContain("DEADHEAD_EXCEEDED");
    expect(codes).toContain("OUTSIDE_WORKING_HOURS");
    expect(codes).toContain("BUDGET_BELOW_POLICY_FLOOR");
  });

  it("blocks any candidate offer below financial floor (sovereign PolicyGuard)", () => {
    const policy = makeBasePolicy();

    expect(() =>
      validateProposedOffer(
        {
          fareCents: 500, // R$ 5,00 (prompt injection attempt!)
          pickupZone: "Centro",
          dropoffZone: "Aeroporto Afonso Pena",
          tripKm: 18,
          deadheadKm: 2,
        },
        policy,
      ),
    ).toThrowError(PolicyViolationError);

    // Above minFare (R$ 40) but still violates netPerKm on a 25 km trip (cost 2750, net 1250 -> 50 cents/km < 200)
    expect(() =>
      validateProposedOffer(
        {
          fareCents: 4000,
          pickupZone: "Centro",
          dropoffZone: "Aeroporto Afonso Pena",
          tripKm: 23,
          deadheadKm: 2,
        },
        policy,
      ),
    ).toThrowError(PolicyViolationError);

    // Legitimate negotiated discount still above floor (R$ 80 for 20 km -> cost 2200, net 5800 -> 290 cents/km >= 200)
    const ok = validateProposedOffer(
      {
        fareCents: 8000,
        pickupZone: "Centro",
        dropoffZone: "Aeroporto Afonso Pena",
        tripKm: 18,
        deadheadKm: 2,
      },
      policy,
    );
    expect(ok.fareCents).toBe(8000);
    expect(ok.netPerKmCents).toBe(290);
  });

  it("blocks PII leakage (CPF, phone, license plate) in public AgentCard metadata", () => {
    expect(() =>
      assertNoPiiInAgentCardMetadata({
        protocolVersion: OPENRIDE_PROTOCOL_VERSION,
        driverId: "driver-1",
        displayName: `Motorista ${["000", "000", "000"].join(".")}-00`,
        serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro"] },
        vehicleClass: "sedan",
        acceptsScheduled: true,
        supportsHandoff: true,
        compliance: {
          hasEarDeclaration: true,
          hasAppInsuranceDeclaration: true,
          verificationLevel: "self_declared",
        },
      }),
    ).toThrowError(PolicyViolationError);

    expect(() =>
      assertNoPiiInAgentCardMetadata({
        protocolVersion: OPENRIDE_PROTOCOL_VERSION,
        driverId: "driver-1",
        displayName: "Motorista ABC1D23",
        serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro"] },
        vehicleClass: "sedan",
        acceptsScheduled: true,
        supportsHandoff: true,
        compliance: {
          hasEarDeclaration: true,
          hasAppInsuranceDeclaration: true,
          verificationLevel: "self_declared",
        },
      }),
    ).toThrowError(PolicyViolationError);
  });

  it("issues and verifies signed JWT peer tokens and rejects tampered/unlisted peers", async () => {
    const auth = new HmacJwtPeerAuth("super-secret-network-key-at-least-32-chars", [
      "driver-alfa",
      "driver-beta",
    ]);
    const token = await auth.issueToken("driver-alfa", ["openride:handoff"], 60);
    const verified = await auth.verifyToken(token);
    expect(verified.agentId).toBe("driver-alfa");
    expect(verified.scopes).toEqual(["openride:handoff"]);

    await expect(auth.verifyToken(`${token}tampered`)).rejects.toThrowError(UnauthorizedPeerError);

    const rogueToken = await new HmacJwtPeerAuth(
      "super-secret-network-key-at-least-32-chars",
    ).issueToken("rogue-driver");
    await expect(auth.verifyToken(rogueToken)).rejects.toThrowError(UnauthorizedPeerError);
  });
});
