import type { GeoPoint } from "@openride/protocol";
import type { CorridorDefinition } from "./corridors.js";
import { bearingDegrees } from "./geometry.js";
import type { TelemetryEngine } from "./telemetry-engine.js";

interface SimulatedCar {
  ephemeralId: string;
  corridorIndex: number;
  segmentIndex: number;
  t: number;
  direction: 1 | -1;
  speedKmh: number;
  status: "available" | "on_trip";
  vehicleClass: "sedan" | "suv" | "executive" | "van";
  bookableDriverId?: string;
}

function interpolate(a: GeoPoint, b: GeoPoint, t: number): GeoPoint {
  return {
    lat: a.lat + (b.lat - a.lat) * t,
    lng: a.lng + (b.lng - a.lng) * t,
  };
}

/**
 * Deterministic lightweight fleet simulator that moves anonymous vehicles
 * along declared road corridors to visualize live road telemetry out of the box.
 */
export class FleetTelemetrySimulator {
  private readonly cars: SimulatedCar[];
  private timer: NodeJS.Timeout | null = null;
  private readonly corridors: readonly CorridorDefinition[];

  constructor(private readonly engine: TelemetryEngine) {
    this.corridors = engine.getCorridors();
    this.cars = [
      {
        ephemeralId: "eph-torres-01",
        corridorIndex: 0,
        segmentIndex: 0,
        t: 0.2,
        direction: 1,
        speedKmh: 52,
        status: "on_trip",
        vehicleClass: "sedan",
        bookableDriverId: "driver-alfa",
      },
      {
        ephemeralId: "eph-torres-02",
        corridorIndex: 0,
        segmentIndex: 2,
        t: 0.6,
        direction: -1,
        speedKmh: 48,
        status: "available",
        vehicleClass: "sedan",
        bookableDriverId: "driver-beta",
      },
      {
        ephemeralId: "eph-batel-01",
        corridorIndex: 1 % this.corridors.length,
        segmentIndex: 0,
        t: 0.4,
        direction: 1,
        speedKmh: 28,
        status: "available",
        vehicleClass: "suv",
        bookableDriverId: "driver-gamma",
      },
      {
        ephemeralId: "eph-sete-01",
        corridorIndex: 2 % this.corridors.length,
        segmentIndex: 1,
        t: 0.5,
        direction: -1,
        speedKmh: 19,
        status: "on_trip",
        vehicleClass: "sedan",
      },
      {
        ephemeralId: "eph-linhaverde-01",
        corridorIndex: 3 % this.corridors.length,
        segmentIndex: 1,
        t: 0.3,
        direction: 1,
        speedKmh: 64,
        status: "available",
        vehicleClass: "executive",
      },
      {
        ephemeralId: "eph-candido-01",
        corridorIndex: 4 % this.corridors.length,
        segmentIndex: 0,
        t: 0.7,
        direction: 1,
        speedKmh: 36,
        status: "available",
        vehicleClass: "sedan",
      },
    ];
  }

  isRunning(): boolean {
    return this.timer !== null;
  }

  tick(nowMs: number = Date.now()): void {
    for (const car of this.cars) {
      const corridor = this.corridors[car.corridorIndex];
      if (!corridor || corridor.waypoints.length < 2) continue;

      const maxSeg = corridor.waypoints.length - 2;
      car.segmentIndex = Math.max(0, Math.min(maxSeg, car.segmentIndex));

      // Advance along segment
      const step = 0.08 * car.direction;
      car.t += step;

      if (car.t >= 1) {
        if (car.segmentIndex < maxSeg) {
          car.segmentIndex += 1;
          car.t = 0;
        } else {
          car.t = 1;
          car.direction = -1;
        }
      } else if (car.t <= 0) {
        if (car.segmentIndex > 0) {
          car.segmentIndex -= 1;
          car.t = 1;
        } else {
          car.t = 0;
          car.direction = 1;
        }
      }

      const a = corridor.waypoints[car.segmentIndex]!;
      const b = corridor.waypoints[car.segmentIndex + 1]!;
      const pos = interpolate(a, b, car.t);
      const headingDeg = car.direction === 1 ? bearingDegrees(a, b) : bearingDegrees(b, a);

      this.engine.ingestPing(
        {
          ephemeralId: car.ephemeralId,
          lat: pos.lat,
          lng: pos.lng,
          speedKmh: car.speedKmh,
          headingDeg,
          status: car.status,
          vehicleClass: car.vehicleClass,
          bookableDriverId: car.bookableDriverId,
        },
        nowMs,
      );
    }
  }

  start(intervalMs = 1500): void {
    if (this.timer) return;
    this.tick();
    this.timer = setInterval(() => this.tick(), intervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (!this.timer) return;
    clearInterval(this.timer);
    this.timer = null;
  }
}
