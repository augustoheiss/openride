import { describe, expect, it } from "vitest";
import { RideHandoffRequestSchema } from "@openride/protocol";
import { validateIncomingHandoff } from "@openride/agents";

function makeHandoff(overrides: Partial<ReturnType<typeof baseHandoff>> = {}) {
  return RideHandoffRequestSchema.parse({ ...baseHandoff(), ...overrides });
}

function baseHandoff() {
  return {
    kind: "openride.handoff_request" as const,
    handoffId: "hoff-1",
    originDriverId: "driver-alfa",
    hopCount: 1,
    maxHops: 2,
    visitedAgentIds: ["driver-alfa"],
    deadlineIso: new Date(Date.now() + 5000).toISOString(),
    referralCreditCents: 300,
    rideRequest: {
      kind: "openride.quote_request" as const,
      requestId: "req-cycle-test",
      passengerId: "pax-1",
      pickup: { lat: -25.43, lng: -49.27, zoneLabel: "Centro" },
      dropoff: { lat: -25.53, lng: -49.17, zoneLabel: "Aeroporto" },
      scheduledAtIso: "2026-12-14T11:00:00Z",
    },
  };
}

describe("Handoff DAG & Cycle Protection", () => {
  it("accepts a valid non-cyclic handoff within hop budget and deadline", () => {
    const res = validateIncomingHandoff(makeHandoff(), "driver-beta");
    expect(res.valid).toBe(true);
  });

  it("rejects cycles when selfDriverId is already in visitedAgentIds", () => {
    const handoff = makeHandoff({ visitedAgentIds: ["driver-alfa", "driver-beta"] });
    const res = validateIncomingHandoff(handoff, "driver-alfa");
    expect(res.valid).toBe(false);
    expect(res.code).toBe("HANDOFF_CYCLE_DETECTED");
  });

  it("rejects handoffs exceeding maxHops", () => {
    const handoff = makeHandoff({ hopCount: 3, maxHops: 2 });
    const res = validateIncomingHandoff(handoff, "driver-gamma");
    expect(res.valid).toBe(false);
    expect(res.code).toBe("HANDOFF_MAX_HOPS_EXCEEDED");
  });

  it("rejects expired handoff deadlines immediately", () => {
    const handoff = makeHandoff({ deadlineIso: "2020-01-01T00:00:00Z" });
    const res = validateIncomingHandoff(handoff, "driver-beta");
    expect(res.valid).toBe(false);
    expect(res.code).toBe("HANDOFF_DEADLINE_EXPIRED");
  });
});
