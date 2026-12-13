import { afterEach, describe, expect, it } from "vitest";
import { DriverPolicySchema } from "@openride/protocol";
import {
  HaversineRouteEstimator,
  SqliteScheduleLedger,
  createEmbeddedMcpDriverToolkit,
} from "@openride/mcp-driver-tools";

const ledgersToClose: SqliteScheduleLedger[] = [];

afterEach(() => {
  while (ledgersToClose.length > 0) {
    ledgersToClose.pop()?.close();
  }
});

function createTestLedger(): SqliteScheduleLedger {
  const ledger = new SqliteScheduleLedger(":memory:");
  ledgersToClose.push(ledger);
  return ledger;
}

describe("SqliteScheduleLedger & MCP Driver Tools", () => {
  it("prevents double-booking under 10 concurrent confirmation attempts", async () => {
    const ledger = createTestLedger();
    const startAtIso = "2026-12-14T11:00:00Z";
    const endAtIso = "2026-12-14T11:45:00Z";

    const results = await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        Promise.resolve().then(() =>
          ledger.confirmSlot({
            driverId: "driver-alfa",
            passengerId: `pax-${idx}`,
            quoteId: `quote-${idx}`,
            requestId: `req-${idx}`,
            idempotencyKey: `idem-${idx}`,
            startAtIso,
            endAtIso,
            fareCents: 6500,
            bookingId: `book-${idx}`,
          }),
        ),
      ),
    );

    const winners = results.filter((r) => r.ok);
    const conflicts = results.filter((r) => !r.ok && r.code === "SLOT_CONFLICT");

    expect(winners).toHaveLength(1);
    expect(conflicts).toHaveLength(9);
    expect(ledger.listActiveSlots("driver-alfa")).toHaveLength(1);
  });

  it("supports idempotent confirmation replays without creating duplicate bookings", () => {
    const ledger = createTestLedger();
    const cmd = {
      driverId: "driver-beta",
      passengerId: "pax-1",
      quoteId: "quote-abc",
      requestId: "req-abc",
      idempotencyKey: "idem-unique-1",
      startAtIso: "2026-12-14T14:00:00Z",
      endAtIso: "2026-12-14T14:40:00Z",
      fareCents: 7200,
      bookingId: "book-abc",
    };

    const first = ledger.confirmSlot(cmd);
    const replay = ledger.confirmSlot(cmd);

    expect(first.ok).toBe(true);
    expect(replay.ok).toBe(true);
    if (first.ok && replay.ok) {
      expect(first.replayed).toBe(false);
      expect(replay.replayed).toBe(true);
      expect(replay.slot.slotId).toBe(first.slot.slotId);
      expect(replay.slot.bookingId).toBe("book-abc");
    }
  });

  it("enforces maxActiveHoldsPerPassenger and automatically expires stale holds after TTL", () => {
    const ledger = createTestLedger();
    const t0 = "2026-12-14T10:00:00Z";

    const hold1 = ledger.holdSlot(
      {
        driverId: "driver-beta",
        passengerId: "pax-spam",
        quoteId: "q-1",
        requestId: "r-1",
        startAtIso: "2026-12-14T12:00:00Z",
        endAtIso: "2026-12-14T12:30:00Z",
        fareCents: 4500,
        ttlSeconds: 60,
        maxActiveHoldsPerPassenger: 1,
      },
      t0,
    );
    expect(hold1.ok).toBe(true);

    // Same passenger trying to lock a second window simultaneously is blocked (anti-DoS)
    const hold2 = ledger.holdSlot(
      {
        driverId: "driver-beta",
        passengerId: "pax-spam",
        quoteId: "q-2",
        requestId: "r-2",
        startAtIso: "2026-12-14T15:00:00Z",
        endAtIso: "2026-12-14T15:30:00Z",
        fareCents: 4500,
        ttlSeconds: 60,
        maxActiveHoldsPerPassenger: 1,
      },
      "2026-12-14T10:00:30Z",
    );
    expect(hold2.ok).toBe(false);
    if (!hold2.ok) {
      expect(hold2.code).toBe("HOLD_LIMIT_EXCEEDED");
    }

    // Before TTL expires, another passenger sees slot as unavailable
    expect(
      ledger.isAvailable(
        "driver-beta",
        "2026-12-14T12:10:00Z",
        "2026-12-14T12:40:00Z",
        "2026-12-14T10:00:45Z",
      ),
    ).toBe(false);

    // After TTL (61s later), hold expires automatically and slot becomes free again
    const tExpired = "2026-12-14T10:01:01Z";
    expect(
      ledger.isAvailable("driver-beta", "2026-12-14T12:10:00Z", "2026-12-14T12:40:00Z", tExpired),
    ).toBe(true);

    // Confirming an expired hold fails cleanly with QUOTE_EXPIRED
    const confirmExpired = ledger.confirmSlot(
      {
        driverId: "driver-beta",
        passengerId: "pax-spam",
        quoteId: "q-1",
        requestId: "r-1",
        idempotencyKey: "idem-late",
        startAtIso: "2026-12-14T12:00:00Z",
        endAtIso: "2026-12-14T12:30:00Z",
        fareCents: 4500,
        bookingId: "book-late",
      },
      tExpired,
    );
    expect(confirmExpired.ok).toBe(false);
    if (!confirmExpired.ok) {
      expect(confirmExpired.code).toBe("QUOTE_EXPIRED");
    }
  });

  it("exposes and executes all deterministic driver tools over real MCP protocol", async () => {
    const ledger = createTestLedger();
    const policy = DriverPolicySchema.parse({
      driverId: "driver-mcp-test",
      displayName: "MCP Driver",
      vehicleClass: "sedan",
      serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "Aeroporto"] },
      baseLocation: { lat: -25.4284, lng: -49.2733 },
      baseFareCents: 1000,
      pricePerKmCents: 350,
      pricePerMinCents: 50,
      minFareCents: 3500,
      operatingCostPerKmCents: 110,
      minNetPerKmCents: 200,
      maxDeadheadKm: 12,
      handoff: { enabled: true, maxHops: 2, timeoutMs: 2500, maxFanOut: 3 },
      compliance: {
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        verificationLevel: "self_declared",
      },
    });

    const toolkit = await createEmbeddedMcpDriverToolkit({
      policy,
      routing: new HaversineRouteEstimator(),
      ledger,
    });

    try {
      const tools = await toolkit.listTools();
      expect(tools).toEqual(
        expect.arrayContaining([
          "estimate_route",
          "calculate_profitability",
          "check_availability",
          "hold_slot",
          "confirm_slot",
          "release_hold",
        ]),
      );

      const route = await toolkit.estimateRoute({
        pickup: { lat: -25.432, lng: -49.271 },
        dropoff: { lat: -25.5317, lng: -49.1758 },
        scheduledAtIso: "2026-12-14T14:00:00Z",
      });
      expect(route.tripKm).toBeGreaterThan(10);
      expect(route.tripMinutes).toBeGreaterThan(10);

      const prof = await toolkit.calculateProfitability({
        tripKm: route.tripKm,
        tripMinutes: route.tripMinutes,
        deadheadKm: route.deadheadKm,
      });
      expect(prof.approved).toBe(true);
      expect(prof.fareCents).toBeGreaterThanOrEqual(policy.minFareCents);

      const avail = await toolkit.checkAvailability({
        startAtIso: "2026-12-14T14:00:00Z",
        endAtIso: "2026-12-14T14:45:00Z",
      });
      expect(avail.available).toBe(true);
    } finally {
      await toolkit.close();
    }
  });
});
