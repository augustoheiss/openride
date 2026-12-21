import type {
  DriverPolicy,
  OpenRideAgentCardMetadata,
  RejectionCode,
  RideQuoteRequest,
} from "./schemas.js";

export function brlToCents(amountBrl: number): number {
  if (!Number.isFinite(amountBrl)) {
    throw new RangeError("BRL amount must be finite");
  }
  return Math.round(amountBrl * 100);
}

export function centsToBrl(cents: number): number {
  if (!Number.isSafeInteger(cents)) {
    throw new RangeError("Cents value must be a safe integer");
  }
  return Number((cents / 100).toFixed(2));
}

export interface ProfitabilityInput {
  tripKm: number;
  tripMinutes: number;
  deadheadKm: number;
  extraWaitMinutes?: number;
  referralCreditCents?: number;
}

export interface ProfitabilityResult {
  rawFareCents: number;
  fareCents: number;
  fareBrl: number;
  totalKm: number;
  operatingCostCents: number;
  referralCreditCents: number;
  netProfitCents: number;
  netPerKmCents: number;
  approved: boolean;
  violations: Array<{ code: RejectionCode; reason: string }>;
}

export class PolicyViolationError extends Error {
  readonly code: RejectionCode;

  constructor(code: RejectionCode, reason: string) {
    super(reason);
    this.name = "PolicyViolationError";
    this.code = code;
  }
}

export function normalizeZone(zone: string): string {
  return zone
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .trim()
    .toLowerCase();
}

export function calculateProfitability(
  input: ProfitabilityInput,
  policy: DriverPolicy,
): ProfitabilityResult {
  if (input.tripKm <= 0 || !Number.isFinite(input.tripKm)) {
    throw new RangeError("tripKm must be a positive finite number");
  }
  if (input.deadheadKm < 0 || !Number.isFinite(input.deadheadKm)) {
    throw new RangeError("deadheadKm must be a non-negative finite number");
  }
  if (input.tripMinutes <= 0 || !Number.isFinite(input.tripMinutes)) {
    throw new RangeError("tripMinutes must be a positive finite number");
  }

  const extraWaitMin = input.extraWaitMinutes ?? 0;
  if (!Number.isFinite(extraWaitMin) || extraWaitMin < 0) {
    throw new RangeError("extraWaitMinutes must be a non-negative finite number");
  }
  const referralCreditCents = input.referralCreditCents ?? 0;
  if (!Number.isFinite(referralCreditCents) || referralCreditCents < 0) {
    throw new RangeError("referralCreditCents must be a non-negative finite number");
  }
  const totalKm = Math.max(0.001, Number((input.tripKm + input.deadheadKm).toFixed(3)));

  const distanceFareCents = Math.round(input.tripKm * policy.pricePerKmCents);
  const timeFareCents = Math.round(input.tripMinutes * policy.pricePerMinCents);
  const extraWaitCents = Math.round(extraWaitMin * policy.extraWaitPerMinCents);
  const rawFareCents = policy.baseFareCents + distanceFareCents + timeFareCents + extraWaitCents;

  const operatingCostCents = Math.round(totalKm * policy.operatingCostPerKmCents);
  const minFareForNetPerKmCents =
    operatingCostCents + referralCreditCents + Math.ceil(totalKm * policy.minNetPerKmCents);

  const fareCents = Math.max(rawFareCents, policy.minFareCents, minFareForNetPerKmCents);
  const netProfitCents = fareCents - operatingCostCents - referralCreditCents;
  const netPerKmCents = Math.floor(netProfitCents / totalKm);

  const violations: Array<{ code: RejectionCode; reason: string }> = [];

  if (input.deadheadKm > policy.maxDeadheadKm) {
    violations.push({
      code: "DEADHEAD_EXCEEDED",
      reason: `Deadhead ${input.deadheadKm.toFixed(1)} km exceeds driver max ${policy.maxDeadheadKm.toFixed(1)} km`,
    });
  }
  if (fareCents < policy.minFareCents) {
    violations.push({
      code: "BELOW_MIN_FARE",
      reason: `Fare ${centsToBrl(fareCents)} BRL is below minimum ${centsToBrl(policy.minFareCents)} BRL`,
    });
  }
  if (netPerKmCents < policy.minNetPerKmCents) {
    violations.push({
      code: "BELOW_MIN_NET_PER_KM",
      reason: `Net per km ${centsToBrl(netPerKmCents)} BRL/km is below floor ${centsToBrl(policy.minNetPerKmCents)} BRL/km`,
    });
  }

  return {
    rawFareCents,
    fareCents,
    fareBrl: centsToBrl(fareCents),
    totalKm,
    operatingCostCents,
    referralCreditCents,
    netProfitCents,
    netPerKmCents,
    approved: violations.length === 0,
    violations,
  };
}

export interface PolicyEvaluationResult {
  approved: boolean;
  profitability: ProfitabilityResult;
  violations: Array<{ code: RejectionCode; reason: string }>;
}

const SHORT_WEEKDAY_TO_INDEX: Readonly<Record<string, number>> = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
};

const ISO_EXPLICIT_OFFSET_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::\d{2}(?:\.\d+)?)?([+-]\d{2}:\d{2})$/;

function resolveDayAndHour(
  scheduledAtIso: string,
  date: Date,
  timezone?: string,
): { day: number; hour: number } {
  if (timezone) {
    try {
      const parts = new Intl.DateTimeFormat("en-US", {
        timeZone: timezone,
        weekday: "short",
        hour: "2-digit",
        hourCycle: "h23",
      }).formatToParts(date);
      const weekdayStr = parts.find((p) => p.type === "weekday")?.value;
      const hourStr = parts.find((p) => p.type === "hour")?.value;
      const day = weekdayStr ? SHORT_WEEKDAY_TO_INDEX[weekdayStr] : undefined;
      const hour = hourStr !== undefined ? Number(hourStr) : Number.NaN;
      if (day !== undefined && Number.isFinite(hour)) {
        return { day, hour: hour === 24 ? 0 : hour };
      }
    } catch {
      // Invalid IANA timezone string: fall through to explicit offset / UTC
    }
  }

  const offsetMatch = ISO_EXPLICIT_OFFSET_RE.exec(scheduledAtIso.trim());
  if (offsetMatch) {
    const offset = offsetMatch[6]!;
    if (offset !== "+00:00" && offset !== "-00:00") {
      const year = Number(offsetMatch[1]);
      const month = Number(offsetMatch[2]);
      const dayOfMonth = Number(offsetMatch[3]);
      const localHour = Number(offsetMatch[4]);
      const day = new Date(Date.UTC(year, month - 1, dayOfMonth)).getUTCDay();
      return { day, hour: localHour };
    }
  }

  return { day: date.getUTCDay(), hour: date.getUTCHours() };
}

export function isWithinWorkingHours(scheduledAtIso: string, policy: DriverPolicy): boolean {
  if (policy.workingHours.length === 0) {
    return true;
  }
  const date = new Date(scheduledAtIso);
  if (Number.isNaN(date.getTime())) {
    return false;
  }
  const { day, hour } = resolveDayAndHour(scheduledAtIso, date, policy.timezone);
  return policy.workingHours.some(
    (w) => w.dayOfWeek === day && hour >= w.startHour && hour < w.endHour,
  );
}

export function evaluatePolicyForRequest(
  request: RideQuoteRequest,
  route: { tripKm: number; tripMinutes: number; deadheadKm: number },
  policy: DriverPolicy,
  referralCreditCents = 0,
): PolicyEvaluationResult {
  const profitability = calculateProfitability(
    {
      tripKm: route.tripKm,
      tripMinutes: route.tripMinutes,
      deadheadKm: route.deadheadKm,
      referralCreditCents,
    },
    policy,
  );

  const violations = [...profitability.violations];

  const avoided = new Set(policy.avoidZones.map(normalizeZone));
  if (
    avoided.has(normalizeZone(request.pickup.zoneLabel)) ||
    avoided.has(normalizeZone(request.dropoff.zoneLabel))
  ) {
    violations.push({
      code: "AVOIDED_ZONE",
      reason: `Route touches avoided zone (${request.pickup.zoneLabel} -> ${request.dropoff.zoneLabel})`,
    });
  }

  if (!isWithinWorkingHours(request.scheduledAtIso, policy)) {
    violations.push({
      code: "OUTSIDE_WORKING_HOURS",
      reason: `Scheduled time ${request.scheduledAtIso} is outside driver working windows`,
    });
  }

  if (request.maxBudgetCents !== undefined && profitability.fareCents > request.maxBudgetCents) {
    violations.push({
      code: "BUDGET_BELOW_POLICY_FLOOR",
      reason: `Passenger budget R$ ${centsToBrl(request.maxBudgetCents).toFixed(2)} is below driver required fare R$ ${profitability.fareBrl.toFixed(2)}`,
    });
  }

  return {
    approved: violations.length === 0,
    profitability,
    violations,
  };
}

export interface OfferGuardCandidate {
  fareCents: number;
  pickupZone: string;
  dropoffZone: string;
  tripKm: number;
  deadheadKm: number;
  extraWaitMinutes?: number;
  referralCreditCents?: number;
}

/**
 * Sovereign deterministic guard that validates ANY offer candidate
 * (including adjustments proposed by an LLM) before it may become an A2A offer.
 * Throws PolicyViolationError on any floor or zone violation.
 */
export function validateProposedOffer(
  candidate: OfferGuardCandidate,
  policy: DriverPolicy,
): {
  fareCents: number;
  netProfitCents: number;
  netPerKmCents: number;
} {
  if (!Number.isSafeInteger(candidate.fareCents) || candidate.fareCents <= 0) {
    throw new PolicyViolationError(
      "POLICY_FLOOR_VIOLATION",
      "Proposed fare must be a positive integer in cents",
    );
  }
  if (!Number.isFinite(candidate.tripKm) || candidate.tripKm <= 0) {
    throw new PolicyViolationError(
      "POLICY_FLOOR_VIOLATION",
      "tripKm must be a positive finite number",
    );
  }
  if (!Number.isFinite(candidate.deadheadKm) || candidate.deadheadKm < 0) {
    throw new PolicyViolationError(
      "POLICY_FLOOR_VIOLATION",
      "deadheadKm must be a non-negative finite number",
    );
  }
  const extraWaitMinutes = candidate.extraWaitMinutes ?? 0;
  if (!Number.isFinite(extraWaitMinutes) || extraWaitMinutes < 0) {
    throw new PolicyViolationError(
      "POLICY_FLOOR_VIOLATION",
      "extraWaitMinutes must be a non-negative finite number",
    );
  }
  const referralCreditCents = candidate.referralCreditCents ?? 0;
  if (!Number.isFinite(referralCreditCents) || referralCreditCents < 0) {
    throw new PolicyViolationError(
      "POLICY_FLOOR_VIOLATION",
      "referralCreditCents must be a non-negative finite number",
    );
  }

  const avoided = new Set(policy.avoidZones.map(normalizeZone));
  if (
    avoided.has(normalizeZone(candidate.pickupZone)) ||
    avoided.has(normalizeZone(candidate.dropoffZone))
  ) {
    throw new PolicyViolationError(
      "AVOIDED_ZONE",
      `Candidate touches avoided zone (${candidate.pickupZone} -> ${candidate.dropoffZone})`,
    );
  }

  if (candidate.deadheadKm > policy.maxDeadheadKm) {
    throw new PolicyViolationError(
      "DEADHEAD_EXCEEDED",
      `Deadhead ${candidate.deadheadKm.toFixed(1)} km exceeds limit ${policy.maxDeadheadKm.toFixed(1)} km`,
    );
  }

  const extraWaitCents = Math.round(extraWaitMinutes * policy.extraWaitPerMinCents);
  const effectiveMinFareCents = policy.minFareCents + extraWaitCents;
  if (candidate.fareCents < effectiveMinFareCents) {
    throw new PolicyViolationError(
      "POLICY_FLOOR_VIOLATION",
      `Proposed fare R$ ${centsToBrl(candidate.fareCents).toFixed(2)} violates driver minimum fare R$ ${centsToBrl(effectiveMinFareCents).toFixed(2)}`,
    );
  }

  const totalKm = Math.max(0.1, candidate.tripKm + candidate.deadheadKm);
  const operatingCostCents = Math.round(totalKm * policy.operatingCostPerKmCents);
  const netProfitCents =
    candidate.fareCents - operatingCostCents - referralCreditCents - extraWaitCents;
  const netPerKmCents = Math.floor(netProfitCents / totalKm);

  if (netPerKmCents < policy.minNetPerKmCents) {
    throw new PolicyViolationError(
      "POLICY_FLOOR_VIOLATION",
      `Proposed fare yields net R$ ${centsToBrl(netPerKmCents).toFixed(2)}/km, below driver floor R$ ${centsToBrl(policy.minNetPerKmCents).toFixed(2)}/km`,
    );
  }

  return {
    fareCents: candidate.fareCents,
    netProfitCents,
    netPerKmCents,
  };
}

const CPF_PATTERN = /\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b/;
const BR_PHONE_PATTERN = /\b(?:\+?55\s?)?(?:\(?\d{2}\)?\s?)?9\d{4}-?\d{4}\b/;
const BR_LANDLINE_PATTERN = /\b(?:\+?55\s?)?\(?\d{2}\)?\s?[2-5]\d{3}-\d{4}\b/;
const MERCOSUL_OR_OLD_PLATE_PATTERN = /\b[A-Z]{3}-?\d[A-Z0-9]\d{2}\b/i;
const EMAIL_PATTERN = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i;
const UUID_PIX_KEY_PATTERN = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i;

/**
 * LGPD Public-by-Design guard for AgentCard metadata (RFC-0001 v1 & RFC-0002 v2).
 * Ensures no CPF, personal mobile/landline phone, email, UUID Pix key, or license plate
 * leaks into public discovery cards.
 */
export function assertNoPiiInAgentCardMetadata(
  metadata: OpenRideAgentCardMetadata | Record<string, unknown>,
): void {
  // Strip opaque cryptographic fields (base64url public keys / JWS tokens / did:key / H3 cells)
  // that could randomly match short alphanumeric regexes like AAA1B23, while keeping all human-readable fields checked.
  const sanitizedForScan = stripOpaqueCryptoFields(metadata);
  const serialized = JSON.stringify(sanitizedForScan);
  if (
    CPF_PATTERN.test(serialized) ||
    BR_PHONE_PATTERN.test(serialized) ||
    BR_LANDLINE_PATTERN.test(serialized) ||
    MERCOSUL_OR_OLD_PLATE_PATTERN.test(serialized) ||
    EMAIL_PATTERN.test(serialized) ||
    UUID_PIX_KEY_PATTERN.test(serialized)
  ) {
    throw new PolicyViolationError(
      "INVALID_ACTION",
      "PII detected in public AgentCard metadata (CPF, phone, email, UUID Pix key, or license plate forbidden by LGPD policy)",
    );
  }
}

const ROOT_OPAQUE_CRYPTO_KEYS = new Set([
  "agentDid",
  "keyThumbprint",
  "publicKeyJwk",
  "attestations",
  "h3Cells",
  "signatures",
]);

function stripOpaqueCryptoFields(
  value: unknown,
  depth = 0,
  parentKey?: string,
): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => stripOpaqueCryptoFields(item, depth + 1, parentKey));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      // Only exempt known top-level cryptographic/H3 fields (or serviceArea.h3Cells) —
      // NEVER exempt arbitrary nested keys inside `capabilities` or free-form metadata!
      if (depth === 0 && ROOT_OPAQUE_CRYPTO_KEYS.has(k)) continue;
      if (depth === 1 && parentKey === "serviceArea" && k === "h3Cells") continue;
      out[k] = stripOpaqueCryptoFields(v, depth + 1, k);
    }
    return out;
  }
  return value;
}
