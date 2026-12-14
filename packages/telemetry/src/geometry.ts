import type { GeoPoint } from "@openride/protocol";
import type { CorridorDefinition } from "./corridors.js";

const METERS_PER_DEG_LAT = 111_320;

function toLocalMeters(point: GeoPoint, refLatRad: number): { x: number; y: number } {
  return {
    x: point.lng * METERS_PER_DEG_LAT * Math.cos(refLatRad),
    y: point.lat * METERS_PER_DEG_LAT,
  };
}

export function distanceMeters(a: GeoPoint, b: GeoPoint): number {
  const refLatRad = (((a.lat + b.lat) / 2) * Math.PI) / 180;
  const pa = toLocalMeters(a, refLatRad);
  const pb = toLocalMeters(b, refLatRad);
  return Math.hypot(pb.x - pa.x, pb.y - pa.y);
}

/**
 * Perpendicular distance in meters from point P to segment AB, plus projection ratio t in [0,1].
 */
export function pointToSegmentDistanceMeters(
  p: GeoPoint,
  a: GeoPoint,
  b: GeoPoint,
): { distanceMeters: number; t: number } {
  const refLatRad = ((p.lat * Math.PI) / 180);
  const mp = toLocalMeters(p, refLatRad);
  const ma = toLocalMeters(a, refLatRad);
  const mb = toLocalMeters(b, refLatRad);

  const dx = mb.x - ma.x;
  const dy = mb.y - ma.y;
  const lenSq = dx * dx + dy * dy;
  if (lenSq === 0) {
    return { distanceMeters: Math.hypot(mp.x - ma.x, mp.y - ma.y), t: 0 };
  }

  const rawT = ((mp.x - ma.x) * dx + (mp.y - ma.y) * dy) / lenSq;
  const t = Math.max(0, Math.min(1, rawT));
  const projX = ma.x + t * dx;
  const projY = ma.y + t * dy;

  return {
    distanceMeters: Math.hypot(mp.x - projX, mp.y - projY),
    t,
  };
}

export function bearingDegrees(a: GeoPoint, b: GeoPoint): number {
  const lat1 = (a.lat * Math.PI) / 180;
  const lat2 = (b.lat * Math.PI) / 180;
  const dLng = ((b.lng - a.lng) * Math.PI) / 180;
  const y = Math.sin(dLng) * Math.cos(lat2);
  const x = Math.cos(lat1) * Math.sin(lat2) - Math.sin(lat1) * Math.cos(lat2) * Math.cos(dLng);
  return ((Math.atan2(y, x) * 180) / Math.PI + 360) % 360;
}

export function angularDiffDegrees(a: number, b: number): number {
  const diff = Math.abs(((a - b + 540) % 360) - 180);
  return diff;
}

export interface CorridorMatch {
  corridor: CorridorDefinition;
  distanceMeters: number;
  segmentIndex: number;
  direction: "forward" | "reverse";
  directionLabel: string;
}

export function matchPointToCorridor(
  point: GeoPoint,
  headingDeg: number | undefined,
  corridors: readonly CorridorDefinition[],
): CorridorMatch | null {
  let best: CorridorMatch | null = null;

  for (const corridor of corridors) {
    for (let i = 0; i < corridor.waypoints.length - 1; i++) {
      const a = corridor.waypoints[i]!;
      const b = corridor.waypoints[i + 1]!;
      const proj = pointToSegmentDistanceMeters(point, a, b);

      if (proj.distanceMeters <= corridor.captureRadiusMeters) {
        if (!best || proj.distanceMeters < best.distanceMeters) {
          const segBearing = bearingDegrees(a, b);
          const direction: "forward" | "reverse" =
            headingDeg === undefined || angularDiffDegrees(headingDeg, segBearing) <= 90
              ? "forward"
              : "reverse";

          best = {
            corridor,
            distanceMeters: Number(proj.distanceMeters.toFixed(1)),
            segmentIndex: i,
            direction,
            directionLabel:
              direction === "forward"
                ? corridor.directionLabels.forward
                : corridor.directionLabels.reverse,
          };
        }
      }
    }
  }

  return best;
}
