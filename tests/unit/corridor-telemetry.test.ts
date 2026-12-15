import { afterEach, describe, expect, it } from "vitest";
import {
  CURITIBA_DEFAULT_CORRIDORS,
  FleetTelemetrySimulator,
  TelemetryEngine,
  matchPointToCorridor,
} from "@openride/telemetry";

const engines: TelemetryEngine[] = [];

afterEach(() => {
  while (engines.length > 0) {
    engines.pop()?.close();
  }
});

function createEngine(): TelemetryEngine {
  const e = new TelemetryEngine({ dbPath: ":memory:", pingTtlMs: 60_000, passDedupWindowMs: 600_000 });
  engines.push(e);
  return e;
}

describe("Onda 3 Fatia 3.0 — @openride/telemetry (Uber H3 + Road Corridor Intelligence)", () => {
  it("snaps GPS coordinates to the right road corridor and detects travel direction", () => {
    // Point directly on Av. das Torres heading SE (~142 deg toward Airport)
    const forward = matchPointToCorridor(
      { lat: -25.4798, lng: -49.2226 },
      142,
      CURITIBA_DEFAULT_CORRIDORS,
    );
    expect(forward?.corridor.id).toBe("av-das-torres-aeroporto");
    expect(forward?.direction).toBe("forward");
    expect(forward?.directionLabel).toContain("Aeroporto");

    // Same point heading NW (~322 deg toward Centro)
    const reverse = matchPointToCorridor(
      { lat: -25.4798, lng: -49.2226 },
      322,
      CURITIBA_DEFAULT_CORRIDORS,
    );
    expect(reverse?.corridor.id).toBe("av-das-torres-aeroporto");
    expect(reverse?.direction).toBe("reverse");
    expect(reverse?.directionLabel).toContain("Centro");
  });

  it("tracks active vehicles on the same road, avoids double-counting stopped cars, and expires stale pings", () => {
    const engine = createEngine();
    const t0 = Date.parse("2026-12-13T18:00:00Z");

    // Car 1 pings 3 times within 2 minutes on Av. das Torres (stopped in traffic) -> counts as 1 pass today!
    for (let i = 0; i < 3; i++) {
      engine.ingestPing(
        {
          ephemeralId: "eph-car-1",
          lat: -25.4798,
          lng: -49.2226,
          speedKmh: 22,
          headingDeg: 142,
          status: "available",
        },
        t0 + i * 20_000,
      );
    }

    // Car 2 enters the same road going the opposite direction
    engine.ingestPing(
      {
        ephemeralId: "eph-car-2",
        lat: -25.4585,
        lng: -49.2421,
        speedKmh: 50,
        headingDeg: 322,
        status: "on_trip",
      },
      t0 + 45_000,
    );

    const snap = engine.getSnapshot(t0 + 50_000);
    const torres = snap.corridors.find((c) => c.id === "av-das-torres-aeroporto")!;
    expect(torres.activeNow).toBe(2);
    expect(torres.availableNow).toBe(1);
    expect(torres.onTripNow).toBe(1);
    expect(torres.forwardNow).toBe(1);
    expect(torres.reverseNow).toBe(1);
    expect(torres.passedToday).toBe(2); // NOT 4! Dedup worked!
    expect(torres.avgSpeedKmh).toBe(36);

    // Same car passes again 15 minutes later (> 10 min dedup window) -> counts as new pass!
    engine.ingestPing(
      {
        ephemeralId: "eph-car-1",
        lat: -25.4798,
        lng: -49.2226,
        speedKmh: 55,
        headingDeg: 142,
        status: "available",
      },
      t0 + 15 * 60_000,
    );

    const snapLater = engine.getSnapshot(t0 + 15 * 60_000 + 5_000);
    const torresLater = snapLater.corridors.find((c) => c.id === "av-das-torres-aeroporto")!;
    // Car 2 expired after 60s TTL; only Car 1 is active now, and total passes today rose to 3
    expect(torresLater.activeNow).toBe(1);
    expect(torresLater.passedToday).toBe(3);
  });

  it("indexes quote demand into H3 resolution-9 hexagons and computes point intelligence", () => {
    const engine = createEngine();
    const sim = new FleetTelemetrySimulator(engine);
    const now = Date.parse("2026-12-13T18:10:00Z");

    sim.tick(now);
    const demand = engine.recordQuoteDemand({ lat: -25.4368, lng: -49.2596 }, now);
    expect(demand.h3Cell).toBeTruthy();
    expect(demand.corridorId).toBe("av-das-torres-aeroporto");

    const intel = engine.queryPointIntelligence({ lat: -25.4368, lng: -49.2596 }, 140, 3, now);
    expect(intel.corridor?.id).toBe("av-das-torres-aeroporto");
    expect(intel.corridor?.demandLastHour).toBe(1);
    expect(intel.corridor?.activeNow).toBeGreaterThanOrEqual(1);
    expect(intel.nearbyVehiclesInH3Disk).toBeGreaterThanOrEqual(1);
  });

  it("supports corridor-free real mode with H3 daily pass aggregation across any Brazilian road", () => {
    const engine = new TelemetryEngine({
      dbPath: ":memory:",
      corridors: [],
      pingTtlMs: 60_000,
      passDedupWindowMs: 600_000,
    });
    engines.push(engine);
    const now = Date.parse("2026-12-15T14:00:00Z");

    const emptySnap = engine.getSnapshot(now);
    expect(emptySnap.corridors).toEqual([]);
    expect(emptySnap.totals.totalPassesToday).toBe(0);

    const emptyIntel = engine.queryPointIntelligence({ lat: -23.5614, lng: -46.6559 }, undefined, 3, now);
    expect(emptyIntel.nearbyVehiclesInH3Disk).toBe(0);
    expect(emptyIntel.passedTodayInH3Disk).toBe(0);
    expect(emptyIntel.avgSpeedKmhInH3Disk).toBeNull();
    expect(emptyIntel.trafficLevel).toBe("sem_dados");
    expect(emptyIntel.corridor).toBeNull();

    // Two rapid pings from same car on Av. Paulista count as 1 pass today (dedup!)
    engine.ingestPing(
      { ephemeralId: "eph-sp-1", lat: -23.5614, lng: -46.6559, speedKmh: 34, headingDeg: 90, status: "available" },
      now,
    );
    engine.ingestPing(
      { ephemeralId: "eph-sp-1", lat: -23.5614, lng: -46.6559, speedKmh: 34, headingDeg: 90, status: "available" },
      now + 15_000,
    );

    const snap = engine.getSnapshot(now + 20_000);
    expect(snap.corridors).toEqual([]);
    expect(snap.totals.totalPassesToday).toBe(1);

    const spIntel = engine.queryPointIntelligence({ lat: -23.5614, lng: -46.6559 }, undefined, 3, now + 20_000);
    expect(spIntel.nearbyVehiclesInH3Disk).toBe(1);
    expect(spIntel.availableVehiclesInH3Disk).toBe(1);
    expect(spIntel.passedTodayInH3Disk).toBe(1);
    expect(spIntel.avgSpeedKmhInH3Disk).toBe(34);
    expect(spIntel.trafficLevel).toBe("moderado");
    expect(spIntel.corridor).toBeNull();

    // Far away location still reports sem_dados honestly
    const farIntel = engine.queryPointIntelligence({ lat: -15.7939, lng: -47.8828 }, undefined, 3, now + 20_000);
    expect(farIntel.nearbyVehiclesInH3Disk).toBe(0);
    expect(farIntel.passedTodayInH3Disk).toBe(0);
    expect(farIntel.avgSpeedKmhInH3Disk).toBeNull();
    expect(farIntel.trafficLevel).toBe("sem_dados");
  });
});
