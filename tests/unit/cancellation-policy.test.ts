import { describe, expect, it } from "vitest";
import {
  DEFAULT_CANCELLATION_POLICY,
  calculateCancellationRefund,
  canTransitionRideState,
} from "@openride/protocol";

describe("Onda 4 — Política Determinística de Cancelamento & Bloqueio Pós-Corrida", () => {
  const baseInput = {
    fareCents: 10_000, // R$ 100,00
    bookedAtIso: "2026-12-20T10:00:00Z",
    scheduledAtIso: "2026-12-22T12:00:00Z",
    estimatedEndAtIso: "2026-12-22T12:45:00Z",
    rideStatus: "CONFIRMED" as const,
    policy: DEFAULT_CANCELLATION_POLICY,
  };

  it("grants 100% refund when driver cancels before completion", () => {
    const res = calculateCancellationRefund({
      ...baseInput,
      actor: "driver",
      cancelledAtIso: "2026-12-22T11:50:00Z",
    });
    expect(res.allowed).toBe(true);
    if (!res.allowed) return;
    expect(res.refundPercent).toBe(100);
    expect(res.refundCents).toBe(10_000);
    expect(res.retainedCents).toBe(0);
    expect(res.ruleApplied).toBe("DRIVER_CANCELLED_FULL_REFUND");
  });

  it("grants 100% refund for passenger inside 5-min grace window or >= 1h advance, and applies late % otherwise", () => {
    // Inside 5-min grace window even if scheduled soon
    const grace = calculateCancellationRefund({
      ...baseInput,
      bookedAtIso: "2026-12-22T11:30:00Z",
      actor: "passenger",
      cancelledAtIso: "2026-12-22T11:34:00Z",
    });
    expect(grace.allowed).toBe(true);
    if (grace.allowed) {
      expect(grace.refundPercent).toBe(100);
      expect(grace.ruleApplied).toBe("FREE_GRACE_WINDOW");
    }

    // Advance cancellation (>= 1h before pickup)
    const advance = calculateCancellationRefund({
      ...baseInput,
      actor: "passenger",
      cancelledAtIso: "2026-12-22T10:00:00Z",
    });
    expect(advance.allowed).toBe(true);
    if (advance.allowed) {
      expect(advance.refundPercent).toBe(100);
      expect(advance.ruleApplied).toBe("FREE_ADVANCE_WINDOW");
    }

    // Late passenger cancellation (< 1h before pickup, after grace window) -> 80% refund, 20% retained
    const late = calculateCancellationRefund({
      ...baseInput,
      actor: "passenger",
      cancelledAtIso: "2026-12-22T11:30:00Z",
    });
    expect(late.allowed).toBe(true);
    if (late.allowed) {
      expect(late.refundPercent).toBe(80);
      expect(late.refundCents).toBe(8_000);
      expect(late.retainedCents).toBe(2_000);
      expect(late.refundCents + late.retainedCents).toBe(baseInput.fareCents);
      expect(late.ruleApplied).toBe("LATE_PASSENGER_CANCELLATION");
    }
  });

  it("HARD SECURITY INVARIANT: blocks cancellation & refund after COMPLETED or after ride start/end time", () => {
    // State machine forbids COMPLETED -> CANCELLED
    expect(canTransitionRideState("CONFIRMED", "COMPLETED")).toBe(true);
    expect(canTransitionRideState("COMPLETED", "CANCELLED")).toBe(false);

    // 1. Passenger after COMPLETED -> BLOCKED
    const paxCompleted = calculateCancellationRefund({
      ...baseInput,
      rideStatus: "COMPLETED",
      actor: "passenger",
      cancelledAtIso: "2026-12-22T11:00:00Z",
    });
    expect(paxCompleted.allowed).toBe(false);
    if (!paxCompleted.allowed) {
      expect(paxCompleted.code).toBe("BOOKING_ALREADY_COMPLETED");
    }

    // 2. Driver after COMPLETED -> BLOCKED
    const drvCompleted = calculateCancellationRefund({
      ...baseInput,
      rideStatus: "COMPLETED",
      actor: "driver",
      cancelledAtIso: "2026-12-22T13:00:00Z",
    });
    expect(drvCompleted.allowed).toBe(false);
    if (!drvCompleted.allowed) {
      expect(drvCompleted.code).toBe("BOOKING_ALREADY_COMPLETED");
    }

    // 3. Passenger once scheduled start time has arrived -> BLOCKED (even if driver hasn't clicked Complete yet!)
    const paxStarted = calculateCancellationRefund({
      ...baseInput,
      actor: "passenger",
      cancelledAtIso: "2026-12-22T12:10:00Z",
    });
    expect(paxStarted.allowed).toBe(false);
    if (!paxStarted.allowed) {
      expect(paxStarted.code).toBe("RIDE_ALREADY_STARTED");
    }

    // 4. Passenger after estimated end time -> BLOCKED (anti post-ride refund fraud!)
    const paxEnded = calculateCancellationRefund({
      ...baseInput,
      actor: "passenger",
      cancelledAtIso: "2026-12-22T13:30:00Z",
    });
    expect(paxEnded.allowed).toBe(false);
    if (!paxEnded.allowed) {
      expect(paxEnded.code).toBe("RIDE_ALREADY_ENDED");
    }
  });
});
