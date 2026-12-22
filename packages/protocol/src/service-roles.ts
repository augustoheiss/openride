import { z } from "zod";

export const OPENRIDE_DISPATCH_EXTENSION_URI = "https://openride.dev/ext/dispatch/v2" as const;
export const OPENRIDE_DISPATCH_PROTOCOL_VERSION = "0.2.0" as const;

export const SERVICE_ROLE_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$/;

export const CANONICAL_SERVICE_ROLES = [
  "mobility.passenger.private",
  "mobility.carpool.cost_share",
  "mobility.pet",
  "mobility.accessible",
  "mobility.charter_van",
  "roadside.tow_truck",
  "roadside.assistance",
  "logistics.delivery.moto",
  "logistics.delivery.bicycle",
  "logistics.delivery.car",
  "logistics.freight.light",
  "logistics.moving.heavy",
  "logistics.rural",
  "commerce.merchant.restaurant",
  "commerce.merchant.pharmacy",
  "commerce.merchant.retail",
] as const;

export type CanonicalServiceRole = (typeof CANONICAL_SERVICE_ROLES)[number];

export const ServiceRoleSchema = z
  .string()
  .min(4)
  .max(64)
  .regex(
    SERVICE_ROLE_RE,
    "serviceRole must use dot-separated lowercase namespaces (e.g. roadside.tow_truck)",
  )
  .refine(
    (val) =>
      (CANONICAL_SERVICE_ROLES as readonly string[]).includes(val) || val.startsWith("x."),
    {
      message:
        "serviceRole must be a canonical RFC-0002 role or a custom extension starting with 'x.'",
    },
  );
export type ServiceRole = z.infer<typeof ServiceRoleSchema>;

export const DEFAULT_JOB_TITLES_PT_BR: Readonly<Record<CanonicalServiceRole, string>> = {
  "mobility.passenger.private": "Motorista Particular",
  "mobility.carpool.cost_share": "Carona Solidária (Rateio de Custos)",
  "mobility.pet": "Transporte Pet (Táxi Dog)",
  "mobility.accessible": "Transporte Acessível / PCD",
  "mobility.charter_van": "Fretamento / Van Agendada",
  "roadside.tow_truck": "Guincho Plataforma & Resgate",
  "roadside.assistance": "Socorro Automotivo Móvel",
  "logistics.delivery.moto": "Entregador Moto / Motoboy",
  "logistics.delivery.bicycle": "Entregador Bike",
  "logistics.delivery.car": "Entregador Carro Utilitário",
  "logistics.freight.light": "Frete & Carreto Leve",
  "logistics.moving.heavy": "Mudanças & Caminhão Baú",
  "logistics.rural": "Transporte Rural & Prancha",
  "commerce.merchant.restaurant": "Restaurante / Lanchonete",
  "commerce.merchant.pharmacy": "Farmácia / Drogaria",
  "commerce.merchant.retail": "Comércio Local",
};

export function resolveDefaultJobTitle(role: string): string {
  return (
    DEFAULT_JOB_TITLES_PT_BR[role as CanonicalServiceRole] ??
    `Agente ${role.replace(/\./g, " ")}`
  );
}

export interface RoleComplianceRule {
  earRequired: boolean;
  crlvRequired: boolean;
  cnhRequired: boolean;
  allowedCnhCategories: ReadonlyArray<"A" | "B" | "C" | "D" | "E" | "AB" | "AC" | "AD" | "AE">;
  pricingMode: "commercial_floor" | "cost_share_capped" | "catalog";
  labelPtBr: string;
}

const PASSENGER_CNH = ["B", "C", "D", "E", "AB", "AC", "AD", "AE"] as const;
const ALL_MOTOR_CNH = ["A", "B", "C", "D", "E", "AB", "AC", "AD", "AE"] as const;
const MOTO_CNH = ["A", "AB", "AC", "AD", "AE"] as const;

export const ROLE_COMPLIANCE_MATRIX: Readonly<Record<CanonicalServiceRole, RoleComplianceRule>> = {
  "mobility.passenger.private": {
    earRequired: true,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: PASSENGER_CNH,
    pricingMode: "commercial_floor",
    labelPtBr: "CNH com EAR + CRLV-e obrigatórios (Lei 13.640/2018)",
  },
  "mobility.carpool.cost_share": {
    earRequired: false,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: PASSENGER_CNH,
    pricingMode: "cost_share_capped",
    labelPtBr: "CNH válida + CRLV-e (sem EAR; teto legal não-lucrativo obrigatório)",
  },
  "mobility.pet": {
    earRequired: false,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: PASSENGER_CNH,
    pricingMode: "commercial_floor",
    labelPtBr: "CNH válida + CRLV-e",
  },
  "mobility.accessible": {
    earRequired: true,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: PASSENGER_CNH,
    pricingMode: "commercial_floor",
    labelPtBr: "CNH com EAR + CRLV-e + veículo adaptado",
  },
  "mobility.charter_van": {
    earRequired: true,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: ["D", "E", "AD", "AE"],
    pricingMode: "commercial_floor",
    labelPtBr: "CNH D/E com EAR + CRLV-e",
  },
  "roadside.tow_truck": {
    earRequired: false,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: PASSENGER_CNH,
    pricingMode: "commercial_floor",
    labelPtBr: "CNH válida (B/C/D/E) + CRLV-e do caminhão/guincho (sem EAR de passageiro)",
  },
  "roadside.assistance": {
    earRequired: false,
    crlvRequired: false,
    cnhRequired: false,
    allowedCnhCategories: ALL_MOTOR_CNH,
    pricingMode: "commercial_floor",
    labelPtBr: "Identidade verificada + especialidade de socorro",
  },
  "logistics.delivery.moto": {
    earRequired: false,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: MOTO_CNH,
    pricingMode: "commercial_floor",
    labelPtBr: "CNH categoria A + CRLV-e",
  },
  "logistics.delivery.bicycle": {
    earRequired: false,
    crlvRequired: false,
    cnhRequired: false,
    allowedCnhCategories: [],
    pricingMode: "commercial_floor",
    labelPtBr: "Identidade verificada (sem CNH)",
  },
  "logistics.delivery.car": {
    earRequired: false,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: PASSENGER_CNH,
    pricingMode: "commercial_floor",
    labelPtBr: "CNH válida + CRLV-e",
  },
  "logistics.freight.light": {
    earRequired: false,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: PASSENGER_CNH,
    pricingMode: "commercial_floor",
    labelPtBr: "CNH válida + CRLV-e do utilitário",
  },
  "logistics.moving.heavy": {
    earRequired: false,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: ["C", "D", "E", "AC", "AD", "AE"],
    pricingMode: "commercial_floor",
    labelPtBr: "CNH C/D/E + CRLV-e do caminhão",
  },
  "logistics.rural": {
    earRequired: false,
    crlvRequired: true,
    cnhRequired: true,
    allowedCnhCategories: PASSENGER_CNH,
    pricingMode: "commercial_floor",
    labelPtBr: "CNH válida + CRLV-e",
  },
  "commerce.merchant.restaurant": {
    earRequired: false,
    crlvRequired: false,
    cnhRequired: false,
    allowedCnhCategories: [],
    pricingMode: "catalog",
    labelPtBr: "Cadastro comercial verificado",
  },
  "commerce.merchant.pharmacy": {
    earRequired: false,
    crlvRequired: false,
    cnhRequired: false,
    allowedCnhCategories: [],
    pricingMode: "catalog",
    labelPtBr: "Cadastro comercial verificado",
  },
  "commerce.merchant.retail": {
    earRequired: false,
    crlvRequired: false,
    cnhRequired: false,
    allowedCnhCategories: [],
    pricingMode: "catalog",
    labelPtBr: "Cadastro comercial verificado",
  },
};

export function getRoleComplianceRule(role: string): RoleComplianceRule {
  return (
    ROLE_COMPLIANCE_MATRIX[role as CanonicalServiceRole] ??
    ROLE_COMPLIANCE_MATRIX["mobility.passenger.private"]
  );
}

export interface AggregatedRoleCompliance {
  earRequired: boolean;
  crlvRequired: boolean;
  cnhRequired: boolean;
  allowedCnhCategories: ReadonlyArray<"A" | "B" | "C" | "D" | "E" | "AB" | "AC" | "AD" | "AE">;
  requiredKycDocKinds: Array<"cnh_ear" | "vehicle_crlv">;
  strictestRoles: string[];
}

/**
 * Aggregates compliance requirements across ALL service roles declared by an account.
 * Prevents multi-role privilege escalation where a low-compliance primaryRole hides a
 * high-compliance secondary role (e.g. primary=carpool + secondary=passenger.private).
 */
export function aggregateRoleCompliance(roles: ReadonlyArray<string>): AggregatedRoleCompliance {
  const effectiveRoles = roles.length > 0 ? roles : ["mobility.passenger.private"];
  let earRequired = false;
  let crlvRequired = false;
  let cnhRequired = false;
  type CnhCat = "A" | "B" | "C" | "D" | "E" | "AB" | "AC" | "AD" | "AE";
  let allowedIntersection: Set<CnhCat> | null = null;

  for (const role of effectiveRoles) {
    const rule = getRoleComplianceRule(role);
    if (rule.earRequired) earRequired = true;
    if (rule.crlvRequired) crlvRequired = true;
    if (rule.cnhRequired) {
      cnhRequired = true;
      const roleCats = new Set<CnhCat>(rule.allowedCnhCategories);
      if (allowedIntersection === null) {
        allowedIntersection = roleCats;
      } else {
        allowedIntersection = new Set<CnhCat>(
          [...allowedIntersection].filter((c: CnhCat) => roleCats.has(c)),
        );
      }
    }
  }

  const requiredKycDocKinds: Array<"cnh_ear" | "vehicle_crlv"> = [];
  if (cnhRequired) requiredKycDocKinds.push("cnh_ear");
  if (crlvRequired) requiredKycDocKinds.push("vehicle_crlv");

  return {
    earRequired,
    crlvRequired,
    cnhRequired,
    allowedCnhCategories: allowedIntersection ? [...allowedIntersection] : [],
    requiredKycDocKinds,
    strictestRoles: [...effectiveRoles],
  };
}

/**
 * Parses `OPENRIDE_ENABLED_ROLES` (comma-separated canonical roles or prefix wildcards like `roadside.*`).
 * Returns `null` when unset, empty, or `*`/`all` (meaning all canonical roles are enabled).
 */
export function parseEnabledRolesEnv(raw?: string | null): ReadonlySet<string> | null {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed || trimmed === "*" || trimmed.toLowerCase() === "all") {
    return null;
  }
  const tokens = trimmed
    .split(",")
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  if (tokens.length === 0 || tokens.includes("*") || tokens.includes("all")) {
    return null;
  }
  const enabled = new Set<string>();
  for (const token of tokens) {
    if (token.endsWith(".*") || token.endsWith(".")) {
      const prefix = token.endsWith(".*") ? token.slice(0, -1) : token;
      for (const role of CANONICAL_SERVICE_ROLES) {
        if (role.startsWith(prefix)) enabled.add(role);
      }
    } else if ((CANONICAL_SERVICE_ROLES as readonly string[]).includes(token) || token.startsWith("x.")) {
      enabled.add(token);
    }
  }
  return enabled;
}

export function isRoleEnabled(role: string, enabledRoles: ReadonlySet<string> | null): boolean {
  if (!enabledRoles) return true;
  return enabledRoles.has(role.trim().toLowerCase());
}

/**
 * Checks whether an agent's declared serviceRoles match a requested role filter.
 * Supports exact match (`roadside.tow_truck`) or prefix wildcard (`roadside.*` / `logistics.`).
 */
export function matchesServiceRoleFilter(
  agentRoles: ReadonlyArray<string>,
  filterRole?: string,
): boolean {
  if (!filterRole) return true;
  const trimmed = filterRole.trim().toLowerCase();
  if (!trimmed) return true;
  if (trimmed.endsWith(".*")) {
    const prefix = trimmed.slice(0, -1); // keep trailing dot
    return agentRoles.some((r) => r.toLowerCase().startsWith(prefix));
  }
  if (trimmed.endsWith(".")) {
    return agentRoles.some((r) => r.toLowerCase().startsWith(trimmed));
  }
  return agentRoles.some((r) => r.toLowerCase() === trimmed);
}

export const TowBedTypeSchema = z.enum([
  "flatbed_plataforma",
  "wheel_lift_asa_delta",
  "heavy_lanca",
  "moto_trailer",
]);
export type TowBedType = z.infer<typeof TowBedTypeSchema>;

export const TowTruckCapabilitiesSchema = z.object({
  towBedType: TowBedTypeSchema.default("flatbed_plataforma"),
  maxVehicleWeightKg: z.number().int().min(300).max(45_000).default(3500),
  maxGarageHeightCm: z.number().int().min(150).max(500).default(240),
  hasWheelSkates: z.boolean().default(true),
  hasWinch: z.boolean().default(true),
  operates24h: z.boolean().default(true),
  calloutBaseCents: z.number().int().min(0).max(500_000).default(15_000),
  deadheadPerKmCents: z.number().int().min(0).max(50_000).default(450),
  wheelSkatesAddonCents: z.number().int().min(0).max(100_000).default(8_000),
  winchAddonCents: z.number().int().min(0).max(100_000).default(10_000),
  nightEmergencyAddonCents: z.number().int().min(0).max(100_000).default(5_000),
  undergroundGarageAddonCents: z.number().int().min(0).max(100_000).default(7_000),
});
export type TowTruckCapabilities = z.infer<typeof TowTruckCapabilitiesSchema>;

export const RoadsideAssistanceCapabilitiesSchema = z.object({
  services: z
    .array(z.enum(["battery_jumpstart", "tire_change", "locksmith", "fuel_delivery"]))
    .min(1)
    .default(["battery_jumpstart", "tire_change"]),
  operates24h: z.boolean().default(true),
});
export type RoadsideAssistanceCapabilities = z.infer<typeof RoadsideAssistanceCapabilitiesSchema>;

export const AgentAvailabilityStatusSchema = z.enum([
  "online_available",
  "on_trip",
  "scheduled_only",
  "offline",
]);
export type AgentAvailabilityStatus = z.infer<typeof AgentAvailabilityStatusSchema>;

export const AgentWorkingHoursSummarySchema = z.object({
  timezone: z.string().min(3).max(64).optional(),
  operates24h: z.boolean(),
  windows: z
    .array(
      z.object({
        dayOfWeek: z.number().int().min(0).max(6),
        startHour: z.number().int().min(0).max(23),
        endHour: z.number().int().min(1).max(24),
      }),
    )
    .max(21),
});
export type AgentWorkingHoursSummary = z.infer<typeof AgentWorkingHoursSummarySchema>;

export const AgentVehicleSpecsSchema = z.object({
  vehicleClass: z.enum(["sedan", "suv", "executive", "van"]),
  maxPassengers: z.number().int().min(1).max(30),
  luggageCapacity: z.enum(["standard", "large", "cargo"]),
  features: z.array(z.string().min(2).max(40)).max(16).default([]),
});
export type AgentVehicleSpecs = z.infer<typeof AgentVehicleSpecsSchema>;

export const AgentReputationSummarySchema = z.object({
  completedRidesCount: z.number().int().min(0),
  approvedRecommendationsCount: z.number().int().min(0),
  approvedRatingAvg: z.number().min(1).max(5).nullable(),
});
export type AgentReputationSummary = z.infer<typeof AgentReputationSummarySchema>;

export const AgentPaymentPolicySchema = z.object({
  defaultMode: z.enum([
    "pix_on_pickup",
    "tap_to_pay_on_pickup",
    "pix_api_prepaid",
    "card_preauth_byok",
  ]),
  acceptedMethods: z
    .array(
      z.enum([
        "pix_direct",
        "pix_scheduled",
        "pix_on_pickup",
        "pix_api_prepaid",
        "tap_to_pay_on_pickup",
        "driver_payment_link",
        "cash_on_pickup",
        "card_preauth_byok",
      ]),
    )
    .max(8)
    .optional(),
  supportsContactlessOnPickup: z.boolean().optional(),
  zeroPlatformFee: z.literal(true).default(true),
  currency: z.literal("BRL").default("BRL"),
});
export type AgentPaymentPolicy = z.infer<typeof AgentPaymentPolicySchema>;

export const AgentCancellationPolicySummarySchema = z.object({
  freeGraceMinutesAfterBooking: z.number().int().min(0).max(60),
  freeCancelMinHoursBeforePickup: z.number().min(0).max(72),
  latePassengerRefundPercent: z.number().int().min(0).max(100),
  driverCancelRefundPercent: z.number().int().min(100).max(100),
  summaryPtBr: z.string().min(4).max(260),
});
export type AgentCancellationPolicySummary = z.infer<typeof AgentCancellationPolicySummarySchema>;

export const AgentSafetyCapabilitySchema = z.enum([
  "boarding_pin_4d",
  "live_share_tracking",
  "bilateral_safety_recording",
  "audited_sos",
]);
export type AgentSafetyCapability = z.infer<typeof AgentSafetyCapabilitySchema>;

export const OpenRideUniversalAgentMetadataSchema = z.object({
  protocolVersion: z.literal(OPENRIDE_DISPATCH_PROTOCOL_VERSION),
  agentId: z.string().regex(/^[A-Za-z0-9._:-]{2,64}$/),
  agentDid: z.string().regex(/^did:key:z[1-9A-HJ-NP-Za-km-z]{40,64}$/),
  keyThumbprint: z.string().min(32).max(128),
  publicKeyJwk: z.object({
    kty: z.literal("OKP"),
    crv: z.literal("Ed25519"),
    x: z.string().min(40).max(64),
    alg: z.literal("EdDSA").optional(),
  }),
  displayName: z.string().min(2).max(80),
  jobTitle: z.string().min(2).max(80),
  primaryRole: ServiceRoleSchema,
  serviceRoles: z.array(ServiceRoleSchema).min(1).max(8),
  serviceArea: z.object({
    city: z.string().min(2).max(80),
    state: z.string().length(2),
    coverageZones: z.array(z.string().min(2).max(80)).min(1),
    h3Cells: z.array(z.string().min(8).max(32)).max(64).default([]),
  }),
  capabilities: z.record(z.string(), z.unknown()).default({}),
  settlementRails: z
    .array(z.enum(["pix_direct", "pix_api_prepaid", "ap2_ed25519"]))
    .min(1)
    .default(["pix_direct", "ap2_ed25519"]),
  acceptsScheduled: z.boolean().default(true),
  acceptsOnDemand: z.boolean().default(true),
  supportsHandoff: z.boolean().default(true),
  supportsCrossRoleComposition: z.boolean().default(false),
  attestations: z.array(z.string().min(20).max(4096)).max(16).default([]),
  /** Wave 24 LGPD-safe routing & selection metadata (strictly zero PII) */
  availabilityStatus: AgentAvailabilityStatusSchema.optional(),
  workingHours: AgentWorkingHoursSummarySchema.optional(),
  vehicleSpecs: AgentVehicleSpecsSchema.optional(),
  languages: z.array(z.string().min(2).max(16)).max(8).optional(),
  reputation: AgentReputationSummarySchema.optional(),
  paymentPolicy: AgentPaymentPolicySchema.optional(),
  cancellationPolicy: AgentCancellationPolicySummarySchema.optional(),
  safetyCapabilities: z.array(AgentSafetyCapabilitySchema).max(8).optional(),
});
export type OpenRideUniversalAgentMetadata = z.infer<typeof OpenRideUniversalAgentMetadataSchema>;
