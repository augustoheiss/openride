import type { GeoPoint, RouteEstimate, RoutingPort } from "@openride/protocol";

const EARTH_RADIUS_KM = 6371;

function toRadians(deg: number): number {
  return (deg * Math.PI) / 180;
}

export function haversineKm(a: GeoPoint, b: GeoPoint): number {
  const dLat = toRadians(b.lat - a.lat);
  const dLng = toRadians(b.lng - a.lng);
  const lat1 = toRadians(a.lat);
  const lat2 = toRadians(b.lat);

  const sinLat = Math.sin(dLat / 2);
  const sinLng = Math.sin(dLng / 2);
  const h = sinLat * sinLat + Math.cos(lat1) * Math.cos(lat2) * sinLng * sinLng;
  return 2 * EARTH_RADIUS_KM * Math.asin(Math.min(1, Math.sqrt(h)));
}

export interface HaversineEstimatorOptions {
  /** Multiplier approximating real urban road geometry over straight-line distance */
  tortuosityFactor?: number;
  /** Default average urban speed in km/h outside peak hours */
  offPeakSpeedKmh?: number;
  /** Average speed in km/h during rush hours */
  peakSpeedKmh?: number;
}

export class HaversineRouteEstimator implements RoutingPort {
  private readonly tortuosityFactor: number;
  private readonly offPeakSpeedKmh: number;
  private readonly peakSpeedKmh: number;

  constructor(options: HaversineEstimatorOptions = {}) {
    this.tortuosityFactor = options.tortuosityFactor ?? 1.32;
    this.offPeakSpeedKmh = options.offPeakSpeedKmh ?? 36;
    this.peakSpeedKmh = options.peakSpeedKmh ?? 24;
  }

  private speedForTimestamp(iso: string): number {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) {
      return this.offPeakSpeedKmh;
    }
    // Use BRT (UTC-3) rush hours heuristically (07-09 and 17-19)
    const brtHour = (date.getUTCHours() + 21) % 24;
    if ((brtHour >= 7 && brtHour <= 9) || (brtHour >= 17 && brtHour <= 19)) {
      return this.peakSpeedKmh;
    }
    return this.offPeakSpeedKmh;
  }

  async estimateRoute(input: {
    driverBase: GeoPoint;
    pickup: GeoPoint;
    dropoff: GeoPoint;
    scheduledAtIso: string;
  }): Promise<RouteEstimate> {
    const speedKmh = this.speedForTimestamp(input.scheduledAtIso);

    const rawTripKm = haversineKm(input.pickup, input.dropoff) * this.tortuosityFactor;
    const rawDeadheadKm = haversineKm(input.driverBase, input.pickup) * this.tortuosityFactor;

    const tripKm = Number(Math.max(0.5, rawTripKm).toFixed(2));
    const deadheadKm = Number(Math.max(0, rawDeadheadKm).toFixed(2));

    const tripMinutes = Math.max(5, Math.ceil((tripKm / speedKmh) * 60));
    const deadheadMinutes = deadheadKm === 0 ? 0 : Math.max(2, Math.ceil((deadheadKm / speedKmh) * 60));

    return {
      tripKm,
      tripMinutes,
      deadheadKm,
      deadheadMinutes,
      provider: "haversine-urban-v0.1",
    };
  }
}
