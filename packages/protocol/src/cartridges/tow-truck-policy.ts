import { z } from "zod";
import { centsToBrl, normalizeZone } from "../policy-guard.js";
import type { DriverPolicy, RejectionCode } from "../schemas.js";
import {
  TowTruckCapabilitiesSchema,
  type TowTruckCapabilities,
} from "../service-roles.js";

export const TowTargetVehicleTypeSchema = z.enum([
  "moto",
  "carro_passeio",
  "suv_4x4",
  "utilitario",
  "pesado",
]);
export type TowTargetVehicleType = z.infer<typeof TowTargetVehicleTypeSchema>;

export const DEFAULT_VEHICLE_WEIGHT_KG: Readonly<Record<TowTargetVehicleType, number>> = {
  moto: 250,
  carro_passeio: 1450,
  suv_4x4: 2300,
  utilitario: 3100,
  pesado: 7500,
};

export const TowRescueQuoteInputSchema = z.object({
  targetVehicleType: TowTargetVehicleTypeSchema.default("carro_passeio"),
  targetVehicleWeightKg: z.number().int().min(80).max(45_000).optional(),
  wheelsLocked: z.boolean().default(false),
  needsWinch: z.boolean().default(false),
  inUndergroundGarage: z.boolean().default(false),
  garageHeightCm: z.number().int().min(120).max(600).optional(),
  isNightEmergency: z.boolean().default(false),
  extraWaitMinutes: z.number().int().min(0).max(1440).default(0),
  estimatedTollsCents: z.number().int().min(0).max(500_000).default(0),
  pickupZone: z.string().min(2).max(120),
  dropoffZone: z.string().min(2).max(120),
  tripKm: z.number().positive(),
  deadheadKm: z.number().min(0),
  maxBudgetCents: z.number().int().positive().optional(),
  referralCreditCents: z.number().int().min(0).default(0),
});
export type TowRescueQuoteInput = z.input<typeof TowRescueQuoteInputSchema>;
export type TowRescueQuoteParsed = z.infer<typeof TowRescueQuoteInputSchema>;

export interface TowRescuePricingBreakdown {
  calloutBaseCents: number;
  deadheadFeeCents: number;
  loadedDistanceFeeCents: number;
  wheelSkatesAddonCents: number;
  winchAddonCents: number;
  nightEmergencyAddonCents: number;
  undergroundGarageAddonCents: number;
  extraWaitFeeCents: number;
  tollsFeeCents: number;
  floorAdjustmentCents: number;
  rawFareCents: number;
  fareCents: number;
  fareBrl: number;
  totalKm: number;
  operatingCostCents: number;
  netProfitCents: number;
  netPerKmCents: number;
}

export interface TowTruckCapabilityMatchResult {
  compatible: boolean;
  violations: Array<{ code: RejectionCode; reason: string }>;
}

/**
 * Pure physical compatibility check between a tow truck's capabilities and a rescue request payload.
 * Shared by PolicyGuard (direct quotes) and Open Request dispatch/board matching (Single Source of Truth).
 */
export function checkTowTruckCapabilityMatch(
  rawCaps: Partial<TowTruckCapabilities> | Record<string, unknown> | undefined,
  rolePayload: Record<string, unknown> | undefined,
): TowTruckCapabilityMatchResult {
  if (!rolePayload || Object.keys(rolePayload).length === 0) {
    return { compatible: true, violations: [] };
  }
  const caps = TowTruckCapabilitiesSchema.parse(rawCaps ?? {});
  const violations: Array<{ code: RejectionCode; reason: string }> = [];

  const rawType =
    typeof rolePayload.targetVehicleType === "string" &&
    TowTargetVehicleTypeSchema.safeParse(rolePayload.targetVehicleType).success
      ? (rolePayload.targetVehicleType as TowTargetVehicleType)
      : "carro_passeio";
  const rawWeight =
    typeof rolePayload.targetVehicleWeightKg === "number"
      ? rolePayload.targetVehicleWeightKg
      : typeof rolePayload.vehicleWeightKg === "number"
        ? rolePayload.vehicleWeightKg
        : undefined;
  const effectiveWeightKg =
    rawWeight !== undefined && Number.isFinite(rawWeight) && rawWeight >= 80
      ? Math.round(rawWeight)
      : DEFAULT_VEHICLE_WEIGHT_KG[rawType];

  if (effectiveWeightKg > caps.maxVehicleWeightKg) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: `Veículo de ${effectiveWeightKg} kg excede a capacidade máxima do guincho (${caps.maxVehicleWeightKg} kg).`,
    });
  }

  const wheelsLocked =
    rolePayload.wheelsLocked === true || rolePayload.requiresWheelSkates === true;
  if (wheelsLocked && !caps.hasWheelSkates) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: "Veículo com roda travada exige patins (não disponíveis neste guincho).",
    });
  }

  const needsWinch = rolePayload.needsWinch === true || rolePayload.requiresWinch === true;
  if (needsWinch && !caps.hasWinch) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: "Resgate exige guincho de cabo/arraste (não disponível neste equipamento).",
    });
  }

  const rawGarage =
    typeof rolePayload.garageHeightCm === "number" && Number.isFinite(rolePayload.garageHeightCm)
      ? Math.round(rolePayload.garageHeightCm)
      : undefined;
  const inUndergroundGarage =
    rolePayload.inUndergroundGarage === true || (rawGarage !== undefined && rawGarage >= 120);
  if (inUndergroundGarage && rawGarage !== undefined && rawGarage < caps.maxGarageHeightCm) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: `Garagem com altura ${rawGarage} cm é inferior à altura mínima operacional do guincho (${caps.maxGarageHeightCm} cm).`,
    });
  }

  return { compatible: violations.length === 0, violations };
}

export interface TowTruckPolicyEvaluation {
  approved: boolean;
  llmTokensUsed: 0;
  breakdown: TowRescuePricingBreakdown;
  violations: Array<{ code: RejectionCode; reason: string }>;
}

/**
 * Deterministic 0-token PolicyGuard cartridge for `roadside.tow_truck`.
 * Validates physical equipment compatibility (weight, garage clearance, wheel skates, winch),
 * deadhead limits, avoided zones, and integer-cents profitability floors.
 */
export function evaluateTowTruckPolicy(
  rawInput: TowRescueQuoteInput,
  policy: DriverPolicy,
  rawCaps?: Partial<TowTruckCapabilities>,
): TowTruckPolicyEvaluation {
  const input = TowRescueQuoteInputSchema.parse(rawInput);
  const caps = TowTruckCapabilitiesSchema.parse({
    ...(policy.capabilities?.["roadside.tow_truck"] as Record<string, unknown> | undefined),
    ...rawCaps,
  });

  const violations: Array<{ code: RejectionCode; reason: string }> = [];

  // 1. Avoided zones check
  const avoided = new Set(policy.avoidZones.map(normalizeZone));
  if (avoided.has(normalizeZone(input.pickupZone)) || avoided.has(normalizeZone(input.dropoffZone))) {
    violations.push({
      code: "AVOIDED_ZONE",
      reason: `Resgate passa por zona evitada pelo guincho (${input.pickupZone} -> ${input.dropoffZone}).`,
    });
  }

  // 2. Deadhead limit
  if (input.deadheadKm > policy.maxDeadheadKm) {
    violations.push({
      code: "DEADHEAD_EXCEEDED",
      reason: `Deslocamento vazio de ${input.deadheadKm.toFixed(1)} km excede o limite de ${policy.maxDeadheadKm.toFixed(1)} km.`,
    });
  }

  // 3. Physical equipment compatibility checks (CAPABILITY_MISMATCH)
  const capMatch = checkTowTruckCapabilityMatch(caps, {
    targetVehicleType: input.targetVehicleType,
    targetVehicleWeightKg: input.targetVehicleWeightKg,
    wheelsLocked: input.wheelsLocked,
    needsWinch: input.needsWinch,
    inUndergroundGarage: input.inUndergroundGarage,
    garageHeightCm: input.garageHeightCm,
  });
  violations.push(...capMatch.violations);

  // 4. Deterministic integer-cents pricing & profitability floor
  const totalKm = Math.max(0.1, Number((input.tripKm + input.deadheadKm).toFixed(3)));
  const calloutBaseCents = caps.calloutBaseCents;
  const deadheadFeeCents = Math.round(input.deadheadKm * caps.deadheadPerKmCents);
  const loadedDistanceFeeCents = Math.round(input.tripKm * policy.pricePerKmCents);
  const wheelSkatesAddonCents = input.wheelsLocked ? caps.wheelSkatesAddonCents : 0;
  const winchAddonCents = input.needsWinch ? caps.winchAddonCents : 0;
  const nightEmergencyAddonCents = input.isNightEmergency ? caps.nightEmergencyAddonCents : 0;
  const undergroundGarageAddonCents = input.inUndergroundGarage
    ? caps.undergroundGarageAddonCents
    : 0;
  const extraWaitFeeCents = Math.round(input.extraWaitMinutes * policy.extraWaitPerMinCents);
  const tollsFeeCents = input.estimatedTollsCents;

  const rawFareCents =
    calloutBaseCents +
    deadheadFeeCents +
    loadedDistanceFeeCents +
    wheelSkatesAddonCents +
    winchAddonCents +
    nightEmergencyAddonCents +
    undergroundGarageAddonCents +
    extraWaitFeeCents +
    tollsFeeCents;

  const operatingCostCents = Math.round(totalKm * policy.operatingCostPerKmCents);
  const minFareForNetPerKmCents =
    operatingCostCents +
    input.referralCreditCents +
    tollsFeeCents +
    Math.ceil(totalKm * policy.minNetPerKmCents);

  const fareCents = Math.max(rawFareCents, policy.minFareCents, minFareForNetPerKmCents);
  const floorAdjustmentCents = Math.max(0, fareCents - rawFareCents);
  const netProfitCents = fareCents - operatingCostCents - input.referralCreditCents - tollsFeeCents;
  const netPerKmCents = Math.floor(netProfitCents / totalKm);

  if (fareCents < policy.minFareCents) {
    violations.push({
      code: "BELOW_MIN_FARE",
      reason: `Valor R$ ${centsToBrl(fareCents).toFixed(2)} abaixo da saída mínima R$ ${centsToBrl(policy.minFareCents).toFixed(2)}.`,
    });
  }
  if (netPerKmCents < policy.minNetPerKmCents) {
    violations.push({
      code: "BELOW_MIN_NET_PER_KM",
      reason: `Lucro líquido R$ ${centsToBrl(netPerKmCents).toFixed(2)}/km abaixo do piso R$ ${centsToBrl(policy.minNetPerKmCents).toFixed(2)}/km.`,
    });
  }
  if (input.maxBudgetCents !== undefined && fareCents > input.maxBudgetCents) {
    violations.push({
      code: "BUDGET_BELOW_POLICY_FLOOR",
      reason: `Orçamento do cliente R$ ${centsToBrl(input.maxBudgetCents).toFixed(2)} abaixo da cotação mínima do guincho R$ ${centsToBrl(fareCents).toFixed(2)}.`,
    });
  }

  return {
    approved: violations.length === 0,
    llmTokensUsed: 0,
    breakdown: {
      calloutBaseCents,
      deadheadFeeCents,
      loadedDistanceFeeCents,
      wheelSkatesAddonCents,
      winchAddonCents,
      nightEmergencyAddonCents,
      undergroundGarageAddonCents,
      extraWaitFeeCents,
      tollsFeeCents,
      floorAdjustmentCents,
      rawFareCents,
      fareCents,
      fareBrl: centsToBrl(fareCents),
      totalKm,
      operatingCostCents,
      netProfitCents,
      netPerKmCents,
    },
    violations,
  };
}
