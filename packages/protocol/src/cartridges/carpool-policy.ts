import { z } from "zod";
import { assertNoPiiInAgentCardMetadata, centsToBrl } from "../policy-guard.js";
import type { RejectionCode } from "../schemas.js";

/**
 * Conservative Brazil fuel + basic consumable sharing baseline (R$ 0,95/km).
 * Strictly non-profit: divides total shared cost by (seatsTotal + 1) so the driver
 * always shares trip cost equally and cannot run clandestine commercial transport without EAR.
 */
export const DEFAULT_CARPOOL_FUEL_CENTS_PER_KM = 95 as const;
export const MAX_CARPOOL_FUEL_CENTS_PER_KM = 120 as const;
export const CARPOOL_MAX_DAILY_ROUTES_PER_DRIVER = 2 as const;

export const CarpoolWaypointSchema = z.object({
  pointId: z.string().regex(/^[A-Za-z0-9._-]{2,48}$/),
  label: z.string().trim().min(2).max(120),
  lat: z.number().min(-90).max(90),
  lng: z.number().min(-180).max(180),
  kind: z.enum(["pickup", "dropoff", "both"]).default("both"),
  offsetMinutesFromDeparture: z.number().int().min(0).max(1440).default(0),
});
export type CarpoolWaypoint = z.infer<typeof CarpoolWaypointSchema>;

export const CarpoolRoutePublishInputSchema = z.object({
  originCity: z.string().trim().min(2).max(80),
  originState: z.string().trim().length(2),
  destinationCity: z.string().trim().min(2).max(80),
  destinationState: z.string().trim().length(2),
  departureAtIso: z.string().datetime({ offset: true }),
  estimatedDistanceKm: z.number().min(5).max(3500),
  estimatedDurationMin: z.number().int().min(10).max(3600),
  estimatedTollsCents: z.number().int().min(0).max(200_000).default(0),
  seatsTotal: z.number().int().min(1).max(6),
  costSharePerSeatCents: z.number().int().min(100).max(200_000),
  waypoints: z.array(CarpoolWaypointSchema).min(2).max(12),
  notes: z.string().trim().max(240).optional(),
  fuelCentsPerKm: z
    .number()
    .int()
    .min(40)
    .max(MAX_CARPOOL_FUEL_CENTS_PER_KM)
    .default(DEFAULT_CARPOOL_FUEL_CENTS_PER_KM),
});
export type CarpoolRoutePublishInput = z.infer<typeof CarpoolRoutePublishInputSchema>;

export interface CarpoolCostCapEvaluation {
  approved: boolean;
  llmTokensUsed: 0;
  totalSharedCostCents: number;
  occupantsDivisor: number;
  maxAllowedSeatCents: number;
  requestedSeatCents: number;
  directOriginToDestKm?: number;
  waypointChainKm?: number;
  detourCapped?: boolean;
  violations: Array<{ code: RejectionCode; reason: string }>;
}

function haversineKm(lat1: number, lng1: number, lat2: number, lng2: number): number {
  const R = 6371;
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLng = toRad(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) ** 2;
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(Math.max(0, 1 - a)));
}

function computeWaypointChainKm(waypoints: ReadonlyArray<CarpoolWaypoint>): number {
  let totalKm = 0;
  for (let i = 1; i < waypoints.length; i += 1) {
    const prev = waypoints[i - 1]!;
    const curr = waypoints[i]!;
    totalKm += haversineKm(prev.lat, prev.lng, curr.lat, curr.lng);
  }
  return totalKm;
}

/**
 * RT-P2-2: Computes the proportional non-profit cost-share per seat for a passenger
 * boarding at `pickupIdx` and alighting at `dropoffIdx` along a carpool waypoint list.
 * Full origin->destination reservations preserve `fullRouteSeatCents`; partial segments
 * are strictly capped proportionally to the contracted segment distance.
 */
export function computeCarpoolSegmentSeatCents(input: {
  waypoints: ReadonlyArray<CarpoolWaypoint>;
  pickupIdx: number;
  dropoffIdx: number;
  fullRouteSeatCents: number;
}): number {
  const { waypoints, pickupIdx, dropoffIdx, fullRouteSeatCents } = input;
  if (
    pickupIdx <= 0 &&
    dropoffIdx >= waypoints.length - 1
  ) {
    return fullRouteSeatCents;
  }
  const first = waypoints[0];
  const last = waypoints[waypoints.length - 1];
  const pickup = waypoints[pickupIdx];
  const dropoff = waypoints[dropoffIdx];
  if (!first || !last || !pickup || !dropoff) return fullRouteSeatCents;

  const fullDirectKm = haversineKm(first.lat, first.lng, last.lat, last.lng);
  const fullChainKm = Math.min(
    computeWaypointChainKm(waypoints),
    Math.max(fullDirectKm * 1.35 + 10, 2),
  );
  const segDirectKm = haversineKm(pickup.lat, pickup.lng, dropoff.lat, dropoff.lng);
  const segChainKm = Math.min(
    computeWaypointChainKm(waypoints.slice(pickupIdx, dropoffIdx + 1)),
    Math.max(segDirectKm * 1.35 + 10, 1),
  );
  const ratio = Math.max(0.1, Math.min(1, segChainKm / Math.max(fullChainKm, 1)));
  return Math.min(fullRouteSeatCents, Math.max(500, Math.round(fullRouteSeatCents * ratio)));
}

/**
 * Deterministic 0-token Inverted PolicyGuard for `mobility.carpool.cost_share` (BlaBlaCar model).
 * Enforces the Brazilian legal non-profit cost-sharing ceiling (`CARPOOL_COST_CAP_EXCEEDED`),
 * physical waypoint distance & toll sanity bounds, driver-chosen fixed pickup/dropoff meeting points,
 * and LGPD Zero-PII on route metadata.
 */
export function evaluateCarpoolCostCap(
  rawInput: CarpoolRoutePublishInput,
): CarpoolCostCapEvaluation {
  const input = CarpoolRoutePublishInputSchema.parse(rawInput);

  // Fail-fast Zero-PII check on waypoint labels and notes
  assertNoPiiInAgentCardMetadata({
    displayName: `${input.originCity} -> ${input.destinationCity}`,
    waypoints: input.waypoints.map((w) => w.label),
    notes: input.notes,
  });

  const violations: Array<{ code: RejectionCode; reason: string }> = [];

  const uniquePointIds = new Set(input.waypoints.map((w) => w.pointId));
  if (uniquePointIds.size !== input.waypoints.length) {
    violations.push({
      code: "INVALID_ACTION",
      reason: "Os pontos de encontro (pointId) da carona devem ser únicos.",
    });
  }

  const hasPickup = input.waypoints.some((w) => w.kind === "pickup" || w.kind === "both");
  const hasDropoff = input.waypoints.some((w) => w.kind === "dropoff" || w.kind === "both");
  if (!hasPickup || !hasDropoff) {
    violations.push({
      code: "INVALID_ACTION",
      reason:
        "A carona deve declarar pelo menos 1 ponto fixo de embarque e 1 ponto fixo de desembarque definidos pelo condutor.",
    });
  }

  // SEC-P1-3 + RT-P2-2: Anchor self-reported distance & tolls to physical Haversine distance
  // AND enforce anti-zig-zag detour cap against direct origin->destination distance so a driver
  // cannot insert ping-pong intermediate waypoints to inflate cost-share ceiling up to R$ 2.000/seat.
  const firstWp = input.waypoints[0]!;
  const lastWp = input.waypoints[input.waypoints.length - 1]!;
  const directOriginToDestKm = haversineKm(firstWp.lat, firstWp.lng, lastWp.lat, lastWp.lng);
  const waypointChainKm = computeWaypointChainKm(input.waypoints);
  if (waypointChainKm < 2 || directOriginToDestKm < 2) {
    violations.push({
      code: "INVALID_ACTION",
      reason:
        "Os pontos fixos da carona devem percorrer distância física mínima de 2 km entre origem e destino.",
    });
  }
  const maxAllowedDetourChainKm = Math.max(5, directOriginToDestKm * 1.35 + 10);
  const detourCapped = waypointChainKm > maxAllowedDetourChainKm;
  if (detourCapped) {
    violations.push({
      code: "CARPOOL_COST_CAP_EXCEEDED",
      reason: `Desvio excessivo entre pontos intermediários (${waypointChainKm.toFixed(1)} km para ${directOriginToDestKm.toFixed(1)} km diretos; máximo permitido: ${maxAllowedDetourChainKm.toFixed(1)} km). Waypoints em zig-zag não podem inflar o teto legal de carona solidária.`,
    });
  }
  const boundedChainKm = Math.min(waypointChainKm, maxAllowedDetourChainKm);
  const maxPlausibleRoadKm = Math.max(10, Math.ceil(boundedChainKm * 1.6 + 15));
  if (input.estimatedDistanceKm > maxPlausibleRoadKm) {
    violations.push({
      code: "CARPOOL_COST_CAP_EXCEEDED",
      reason: `Distância informada (${input.estimatedDistanceKm} km) excede o máximo plausível (${maxPlausibleRoadKm} km) para os pontos físicos da rota (${boundedChainKm.toFixed(1)} km em linha reta).`,
    });
  }
  const effectiveDistanceKm = Math.min(input.estimatedDistanceKm, maxPlausibleRoadKm);
  const maxPlausibleTollsCents = Math.min(200_000, Math.round(effectiveDistanceKm * 65) + 4_500);
  if (input.estimatedTollsCents > maxPlausibleTollsCents) {
    violations.push({
      code: "CARPOOL_COST_CAP_EXCEEDED",
      reason: `Pedágios informados (R$ ${centsToBrl(input.estimatedTollsCents).toFixed(2)}) excedem o limite plausível de R$ ${centsToBrl(maxPlausibleTollsCents).toFixed(2)} para uma rota de ${effectiveDistanceKm.toFixed(0)} km.`,
    });
  }
  const effectiveTollsCents = Math.min(input.estimatedTollsCents, maxPlausibleTollsCents);

  const fuelCostCents = Math.round(effectiveDistanceKm * input.fuelCentsPerKm);
  const totalSharedCostCents = fuelCostCents + effectiveTollsCents;
  // Driver ALWAYS shares trip costs as one occupant (seatsTotal + 1 >= 2)
  const occupantsDivisor = Math.max(2, input.seatsTotal + 1);
  const maxAllowedSeatCents = Math.max(
    500,
    Math.floor(totalSharedCostCents / occupantsDivisor),
  );

  if (input.costSharePerSeatCents > maxAllowedSeatCents) {
    violations.push({
      code: "CARPOOL_COST_CAP_EXCEEDED",
      reason: `Rateio solicitado (R$ ${centsToBrl(input.costSharePerSeatCents).toFixed(2)}/vaga) excede o teto legal não-lucrativo de ajuda de custo (R$ ${centsToBrl(maxAllowedSeatCents).toFixed(2)}/vaga para ${effectiveDistanceKm} km + pedágios divididos por ${occupantsDivisor} ocupantes). Carona solidária sem EAR não pode ter finalidade lucrativa.`,
    });
  }

  return {
    approved: violations.length === 0,
    llmTokensUsed: 0,
    totalSharedCostCents,
    occupantsDivisor,
    maxAllowedSeatCents,
    requestedSeatCents: input.costSharePerSeatCents,
    directOriginToDestKm: Number(directOriginToDestKm.toFixed(2)),
    waypointChainKm: Number(waypointChainKm.toFixed(2)),
    detourCapped,
    violations,
  };
}
