import { gridDisk, latLngToCell } from "h3-js";

export const CARPOOL_CORRIDOR_H3_RES = 7;

/**
 * Computes deduplicated H3 corridor cells along an ordered sequence of geographic waypoints,
 * interpolating intermediate points along each leg so highway corridors match cleanly without external APIs.
 */
export function computeCorridorH3Cells(
  points: ReadonlyArray<{ lat: number; lng: number }>,
  resolution: number = CARPOOL_CORRIDOR_H3_RES,
): string[] {
  const cells = new Set<string>();
  if (points.length === 0) return [];

  for (const pt of points) {
    cells.add(latLngToCell(pt.lat, pt.lng, resolution));
  }

  for (let i = 0; i < points.length - 1; i += 1) {
    const a = points[i]!;
    const b = points[i + 1]!;
    const dLat = b.lat - a.lat;
    const dLng = b.lng - a.lng;
    const approxKm = Math.hypot(dLat * 111, dLng * 111 * Math.cos(((a.lat + b.lat) / 2) * (Math.PI / 180)));
    const steps = Math.max(1, Math.min(80, Math.ceil(approxKm / 4)));
    for (let s = 1; s < steps; s += 1) {
      const t = s / steps;
      cells.add(latLngToCell(a.lat + dLat * t, a.lng + dLng * t, resolution));
    }
  }

  return [...cells];
}

export function computePointH3Disk(
  lat: number,
  lng: number,
  radiusRings: number = 2,
  resolution: number = CARPOOL_CORRIDOR_H3_RES,
): Set<string> {
  const center = latLngToCell(lat, lng, resolution);
  const clamped = Math.max(0, Math.min(8, Math.round(radiusRings)));
  return new Set(gridDisk(center, clamped));
}
