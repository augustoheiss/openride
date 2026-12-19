import crypto from "node:crypto";
import { CompactSign, compactVerify, importJWK, type JWK } from "jose";
import { z } from "zod";
import {
  DID_KEY_RE,
  canonicalizeJson,
  didKeyToPublicKeyJwk,
} from "../agent-identity.js";
import { centsToBrl, normalizeZone } from "../policy-guard.js";
import type { DriverPolicy, RejectionCode } from "../schemas.js";

export const OPENRIDE_FULFILLMENT_JWS_TYP = "openride-fulfillment+jws" as const;

// ---------------------------------------------------------------------------
// 1. Freight & Moving Cartridge (logistics.freight.light / logistics.moving.heavy)
// ---------------------------------------------------------------------------
export const FreightMovingCapabilitiesSchema = z.object({
  maxPayloadKg: z.number().int().min(50).max(40_000).default(800),
  volumeCubicMeters: z.number().min(0.5).max(120).default(4),
  helpersAvailable: z.number().int().min(0).max(6).default(1),
  pricePerHelperCents: z.number().int().min(0).max(100_000).default(12_000),
  floorStairsFeeCents: z.number().int().min(0).max(50_000).default(3_000),
});
export type FreightMovingCapabilities = z.infer<typeof FreightMovingCapabilitiesSchema>;

export const FreightMovingQuoteInputSchema = z.object({
  cargoWeightKg: z.number().positive().max(40_000).default(100),
  cargoVolumeM3: z.number().positive().max(120).default(1.5),
  helpersRequested: z.number().int().min(0).max(6).default(0),
  stairFlightsCount: z.number().int().min(0).max(30).default(0),
  pickupZone: z.string().min(2).max(120),
  dropoffZone: z.string().min(2).max(120),
  tripKm: z.number().positive(),
  deadheadKm: z.number().min(0),
  maxBudgetCents: z.number().int().positive().optional(),
  referralCreditCents: z.number().int().min(0).default(0),
});
export type FreightMovingQuoteInput = z.infer<typeof FreightMovingQuoteInputSchema>;

export interface RoleCartridgeEvaluation {
  approved: boolean;
  llmTokensUsed: 0;
  fareCents: number;
  fareBrl: number;
  netPerKmCents: number;
  estimatedDurationMin?: number;
  violations: Array<{ code: RejectionCode; reason: string }>;
}

export function evaluateFreightMovingPolicy(
  rawInput: FreightMovingQuoteInput,
  policy: DriverPolicy,
  rawCaps?: Partial<FreightMovingCapabilities>,
): RoleCartridgeEvaluation {
  const input = FreightMovingQuoteInputSchema.parse(rawInput);
  const roleCapsRaw =
    (policy.capabilities?.["logistics.moving.heavy"] as Record<string, unknown> | undefined) ??
    (policy.capabilities?.["logistics.freight.light"] as Record<string, unknown> | undefined);
  const caps = FreightMovingCapabilitiesSchema.parse({ ...roleCapsRaw, ...rawCaps });
  const violations: Array<{ code: RejectionCode; reason: string }> = [];

  const avoided = new Set(policy.avoidZones.map(normalizeZone));
  if (avoided.has(normalizeZone(input.pickupZone)) || avoided.has(normalizeZone(input.dropoffZone))) {
    violations.push({ code: "AVOIDED_ZONE", reason: "Frete passa por zona evitada pelo transportador." });
  }
  if (input.deadheadKm > policy.maxDeadheadKm) {
    violations.push({
      code: "DEADHEAD_EXCEEDED",
      reason: `Deslocamento vazio ${input.deadheadKm.toFixed(1)} km excede o limite de ${policy.maxDeadheadKm.toFixed(1)} km.`,
    });
  }
  if (input.cargoWeightKg > caps.maxPayloadKg) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: `Carga de ${input.cargoWeightKg} kg excede capacidade do veículo (${caps.maxPayloadKg} kg).`,
    });
  }
  if (input.cargoVolumeM3 > caps.volumeCubicMeters) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: `Volume de ${input.cargoVolumeM3} m³ excede compartimento (${caps.volumeCubicMeters} m³).`,
    });
  }
  if (input.helpersRequested > caps.helpersAvailable) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: `Solicitados ${input.helpersRequested} ajudante(s), mas há apenas ${caps.helpersAvailable} disponível(is).`,
    });
  }

  const totalKm = Math.max(0.1, Number((input.tripKm + input.deadheadKm).toFixed(3)));
  const helpersFee = input.helpersRequested * caps.pricePerHelperCents;
  const stairsFee = input.stairFlightsCount * caps.floorStairsFeeCents;
  const rawFareCents =
    policy.baseFareCents +
    Math.round(input.tripKm * policy.pricePerKmCents) +
    helpersFee +
    stairsFee;
  const operatingCostCents = Math.round(totalKm * policy.operatingCostPerKmCents);
  const minFloorForNet =
    operatingCostCents + input.referralCreditCents + Math.ceil(totalKm * policy.minNetPerKmCents);
  const fareCents = Math.max(rawFareCents, policy.minFareCents, minFloorForNet);
  const netProfitCents = fareCents - operatingCostCents - input.referralCreditCents;
  const netPerKmCents = Math.floor(netProfitCents / totalKm);

  if (input.maxBudgetCents !== undefined && fareCents > input.maxBudgetCents) {
    violations.push({
      code: "BUDGET_BELOW_POLICY_FLOOR",
      reason: `Orçamento R$ ${centsToBrl(input.maxBudgetCents).toFixed(2)} abaixo do mínimo R$ ${centsToBrl(fareCents).toFixed(2)}.`,
    });
  }

  return {
    approved: violations.length === 0,
    llmTokensUsed: 0,
    fareCents,
    fareBrl: centsToBrl(fareCents),
    netPerKmCents,
    violations,
  };
}

// ---------------------------------------------------------------------------
// 2. Local Delivery Cartridge (logistics.delivery.moto / bicycle / car)
// ---------------------------------------------------------------------------
export const DeliveryCapabilitiesSchema = z.object({
  maxParcelWeightKg: z.number().min(1).max(200).default(15),
  hasThermalBag: z.boolean().default(true),
  supportsColdChain: z.boolean().default(false),
  maxDistanceKm: z.number().min(1).max(150).default(25),
});
export type DeliveryCapabilities = z.infer<typeof DeliveryCapabilitiesSchema>;

export const DeliveryQuoteInputSchema = z.object({
  parcelWeightKg: z.number().min(0.1).max(200).default(1),
  requiresThermalBag: z.boolean().default(false),
  requiresColdChain: z.boolean().default(false),
  pickupZone: z.string().min(2).max(120),
  dropoffZone: z.string().min(2).max(120),
  tripKm: z.number().positive(),
  deadheadKm: z.number().min(0),
  maxBudgetCents: z.number().int().positive().optional(),
  referralCreditCents: z.number().int().min(0).default(0),
});
export type DeliveryQuoteInput = z.infer<typeof DeliveryQuoteInputSchema>;

export function evaluateDeliveryPolicy(
  rawInput: DeliveryQuoteInput,
  policy: DriverPolicy,
  rawCaps?: Partial<DeliveryCapabilities>,
): RoleCartridgeEvaluation {
  const input = DeliveryQuoteInputSchema.parse(rawInput);
  const roleCapsRaw =
    (policy.capabilities?.["logistics.delivery.moto"] as Record<string, unknown> | undefined) ??
    (policy.capabilities?.["logistics.delivery.bicycle"] as Record<string, unknown> | undefined) ??
    (policy.capabilities?.["logistics.delivery.car"] as Record<string, unknown> | undefined);
  const caps = DeliveryCapabilitiesSchema.parse({ ...roleCapsRaw, ...rawCaps });
  const violations: Array<{ code: RejectionCode; reason: string }> = [];

  const avoided = new Set(policy.avoidZones.map(normalizeZone));
  if (avoided.has(normalizeZone(input.pickupZone)) || avoided.has(normalizeZone(input.dropoffZone))) {
    violations.push({ code: "AVOIDED_ZONE", reason: "Entrega toca zona evitada pelo entregador." });
  }
  if (input.deadheadKm > policy.maxDeadheadKm) {
    violations.push({
      code: "DEADHEAD_EXCEEDED",
      reason: `Deslocamento até coleta (${input.deadheadKm.toFixed(1)} km) excede limite (${policy.maxDeadheadKm.toFixed(1)} km).`,
    });
  }
  if (input.tripKm > caps.maxDistanceKm) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: `Distância de entrega (${input.tripKm.toFixed(1)} km) excede raio máximo (${caps.maxDistanceKm} km).`,
    });
  }
  if (input.parcelWeightKg > caps.maxParcelWeightKg) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: `Encomenda de ${input.parcelWeightKg} kg excede limite (${caps.maxParcelWeightKg} kg).`,
    });
  }
  if (input.requiresThermalBag && !caps.hasThermalBag) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: "Pedido exige bag térmica (não disponível neste entregador).",
    });
  }
  if (input.requiresColdChain && !caps.supportsColdChain) {
    violations.push({
      code: "CAPABILITY_MISMATCH",
      reason: "Pedido exige cadeia refrigerada (não disponível neste entregador).",
    });
  }

  const totalKm = Math.max(0.1, Number((input.tripKm + input.deadheadKm).toFixed(3)));
  const rawFareCents = policy.baseFareCents + Math.round(input.tripKm * policy.pricePerKmCents);
  const operatingCostCents = Math.round(totalKm * policy.operatingCostPerKmCents);
  const minFloorForNet =
    operatingCostCents + input.referralCreditCents + Math.ceil(totalKm * policy.minNetPerKmCents);
  const fareCents = Math.max(rawFareCents, policy.minFareCents, minFloorForNet);
  const netProfitCents = fareCents - operatingCostCents - input.referralCreditCents;
  const netPerKmCents = Math.floor(netProfitCents / totalKm);

  if (input.maxBudgetCents !== undefined && fareCents > input.maxBudgetCents) {
    violations.push({
      code: "BUDGET_BELOW_POLICY_FLOOR",
      reason: `Orçamento de entrega R$ ${centsToBrl(input.maxBudgetCents).toFixed(2)} abaixo do mínimo R$ ${centsToBrl(fareCents).toFixed(2)}.`,
    });
  }

  return {
    approved: violations.length === 0,
    llmTokensUsed: 0,
    fareCents,
    fareBrl: centsToBrl(fareCents),
    netPerKmCents,
    violations,
  };
}

// ---------------------------------------------------------------------------
// 3. Merchant / Restaurant Order Cartridge (commerce.merchant.*)
// ---------------------------------------------------------------------------
export const MerchantCatalogItemSchema = z.object({
  sku: z.string().regex(/^[A-Za-z0-9._-]{2,48}$/),
  name: z.string().min(2).max(80),
  unitPriceCents: z.number().int().positive(),
  prepMinutes: z.number().int().min(1).max(240).default(20),
  available: z.boolean().default(true),
});
export type MerchantCatalogItem = z.infer<typeof MerchantCatalogItemSchema>;

export const MerchantOrderCapabilitiesSchema = z.object({
  defaultPrepMinutes: z.number().int().min(1).max(240).default(20),
  minOrderCents: z.number().int().min(0).default(1_000),
  catalog: z.array(MerchantCatalogItemSchema).default([]),
});
export type MerchantOrderCapabilities = z.infer<typeof MerchantOrderCapabilitiesSchema>;

export const MerchantOrderItemRequestSchema = z.object({
  sku: z.string().min(2).max(48),
  quantity: z.number().int().min(1).max(50),
});

export const MerchantOrderQuoteInputSchema = z.object({
  items: z.array(MerchantOrderItemRequestSchema).min(1).max(30),
  maxBudgetCents: z.number().int().positive().optional(),
});
export type MerchantOrderQuoteInput = z.infer<typeof MerchantOrderQuoteInputSchema>;

export function evaluateMerchantOrderPolicy(
  rawInput: MerchantOrderQuoteInput,
  policy: DriverPolicy,
  rawCaps?: Partial<MerchantOrderCapabilities>,
): RoleCartridgeEvaluation {
  const input = MerchantOrderQuoteInputSchema.parse(rawInput);
  const roleCapsRaw =
    (policy.capabilities?.["commerce.merchant.restaurant"] as Record<string, unknown> | undefined) ??
    (policy.capabilities?.["commerce.merchant.pharmacy"] as Record<string, unknown> | undefined) ??
    (policy.capabilities?.["commerce.merchant.retail"] as Record<string, unknown> | undefined);
  const caps = MerchantOrderCapabilitiesSchema.parse({ ...roleCapsRaw, ...rawCaps });
  const violations: Array<{ code: RejectionCode; reason: string }> = [];

  const catalogBySku = new Map(caps.catalog.map((item) => [item.sku, item]));
  let totalOrderCents = 0;
  let maxPrepMin = caps.defaultPrepMinutes;

  for (const reqItem of input.items) {
    const found = catalogBySku.get(reqItem.sku);
    if (!found || !found.available) {
      violations.push({
        code: "CAPABILITY_MISMATCH",
        reason: `Item '${reqItem.sku}' indisponível no cardápio/catálogo deste estabelecimento.`,
      });
      continue;
    }
    totalOrderCents += found.unitPriceCents * reqItem.quantity;
    if (found.prepMinutes > maxPrepMin) maxPrepMin = found.prepMinutes;
  }

  const effectiveTotalCents = Math.max(totalOrderCents, policy.minFareCents);
  if (totalOrderCents > 0 && totalOrderCents < caps.minOrderCents) {
    violations.push({
      code: "BELOW_MIN_FARE",
      reason: `Pedido de R$ ${centsToBrl(totalOrderCents).toFixed(2)} abaixo do pedido mínimo R$ ${centsToBrl(caps.minOrderCents).toFixed(2)}.`,
    });
  }
  if (input.maxBudgetCents !== undefined && effectiveTotalCents > input.maxBudgetCents) {
    violations.push({
      code: "BUDGET_BELOW_POLICY_FLOOR",
      reason: `Orçamento R$ ${centsToBrl(input.maxBudgetCents).toFixed(2)} abaixo do valor do pedido R$ ${centsToBrl(effectiveTotalCents).toFixed(2)}.`,
    });
  }

  return {
    approved: violations.length === 0,
    llmTokensUsed: 0,
    fareCents: Math.max(100, effectiveTotalCents),
    fareBrl: centsToBrl(Math.max(100, effectiveTotalCents)),
    netPerKmCents: 0,
    estimatedDurationMin: maxPrepMin,
    violations,
  };
}

// ---------------------------------------------------------------------------
// 4. Signed Fulfillment Events (openride.fulfillment_event — Cross-Agent Signaling)
// ---------------------------------------------------------------------------
export const FulfillmentStageSchema = z.enum([
  "PREPARING",
  "READY_FOR_PICKUP",
  "PICKED_UP",
  "IN_TRANSIT",
  "DELIVERED",
  "COMPLETED",
]);
export type FulfillmentStage = z.infer<typeof FulfillmentStageSchema>;

export const FulfillmentEventPayloadSchema = z.object({
  kind: z.literal("openride.fulfillment_event").default("openride.fulfillment_event"),
  eventId: z.string().min(4).max(128),
  correlationId: z.string().min(4).max(128),
  senderAgentDid: z.string().regex(DID_KEY_RE),
  targetAgentDid: z.string().regex(DID_KEY_RE).optional(),
  bookingId: z.string().min(3).max(128),
  stage: FulfillmentStageSchema,
  pickupVerificationCodeHash: z.string().length(64).optional(),
  note: z.string().max(240).optional(),
  emittedAtIso: z.string().datetime({ offset: true }),
});
export type FulfillmentEventPayload = z.infer<typeof FulfillmentEventPayloadSchema>;

export function hashPickupVerificationCode(correlationId: string, code: string): string {
  return crypto
    .createHash("sha256")
    .update(`openride:pickup:${correlationId}:${code}`, "utf8")
    .digest("hex");
}

export async function signFulfillmentEvent(
  input: Omit<FulfillmentEventPayload, "kind"> & { kind?: "openride.fulfillment_event" },
  senderPrivateKeyJwk: JWK,
): Promise<string> {
  const payload = FulfillmentEventPayloadSchema.parse({
    kind: "openride.fulfillment_event",
    ...input,
  });
  const key = await importJWK(senderPrivateKeyJwk, "EdDSA");
  const encoded = new TextEncoder().encode(canonicalizeJson(payload));
  return new CompactSign(encoded)
    .setProtectedHeader({
      alg: "EdDSA",
      typ: OPENRIDE_FULFILLMENT_JWS_TYP,
      kid: payload.senderAgentDid,
    })
    .sign(key);
}

export async function verifyFulfillmentEvent(
  jws: string,
  expectedSenderDid?: string,
): Promise<{ verified: true; payload: FulfillmentEventPayload }> {
  const parts = jws.split(".");
  if (parts.length !== 3) {
    throw new Error("Malformed fulfillment event JWS");
  }
  const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8")) as {
    alg?: string;
    typ?: string;
    kid?: string;
  };
  if (header.alg !== "EdDSA" || header.typ !== OPENRIDE_FULFILLMENT_JWS_TYP || !header.kid) {
    throw new Error("Invalid fulfillment event JWS header");
  }
  if (expectedSenderDid && header.kid !== expectedSenderDid) {
    throw new Error(`Fulfillment event sender '${header.kid}' does not match expected '${expectedSenderDid}'`);
  }
  const pubJwk = didKeyToPublicKeyJwk(header.kid);
  const pubKey = await importJWK(pubJwk, "EdDSA");
  const verified = await compactVerify(jws, pubKey, { algorithms: ["EdDSA"] });
  const payload = FulfillmentEventPayloadSchema.parse(
    JSON.parse(new TextDecoder().decode(verified.payload)),
  );
  if (payload.senderAgentDid !== header.kid) {
    throw new Error("Fulfillment event senderAgentDid mismatch with JWS kid");
  }
  return { verified: true, payload };
}
