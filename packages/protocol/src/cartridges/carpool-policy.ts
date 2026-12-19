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
  violations: Array<{ code: RejectionCode; reason: string }>;
}

/**
 * Deterministic 0-token Inverted PolicyGuard for `mobility.carpool.cost_share` (BlaBlaCar model).
 * Enforces the Brazilian legal non-profit cost-sharing ceiling (`CARPOOL_COST_CAP_EXCEEDED`),
 * driver-chosen fixed pickup/dropoff meeting points, and LGPD Zero-PII on route metadata.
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

  const fuelCostCents = Math.round(input.estimatedDistanceKm * input.fuelCentsPerKm);
  const totalSharedCostCents = fuelCostCents + input.estimatedTollsCents;
  // Driver ALWAYS shares trip costs as one occupant (seatsTotal + 1 >= 2)
  const occupantsDivisor = Math.max(2, input.seatsTotal + 1);
  const maxAllowedSeatCents = Math.max(
    500,
    Math.floor(totalSharedCostCents / occupantsDivisor),
  );

  if (input.costSharePerSeatCents > maxAllowedSeatCents) {
    violations.push({
      code: "CARPOOL_COST_CAP_EXCEEDED",
      reason: `Rateio solicitado (R$ ${centsToBrl(input.costSharePerSeatCents).toFixed(2)}/vaga) excede o teto legal não-lucrativo de ajuda de custo (R$ ${centsToBrl(maxAllowedSeatCents).toFixed(2)}/vaga para ${input.estimatedDistanceKm} km + pedágios divididos por ${occupantsDivisor} ocupantes). Carona solidária sem EAR não pode ter finalidade lucrativa.`,
    });
  }

  return {
    approved: violations.length === 0,
    llmTokensUsed: 0,
    totalSharedCostCents,
    occupantsDivisor,
    maxAllowedSeatCents,
    requestedSeatCents: input.costSharePerSeatCents,
    violations,
  };
}
