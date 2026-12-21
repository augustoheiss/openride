import crypto from "node:crypto";
import type express from "express";
import { z } from "zod";
import { ServiceRoleSchema } from "@openride/protocol";

export const FORBIDDEN_SECRET_SUBSTRINGS = [
  "change-me",
  "dev-only",
  "openride-reviewer-dev-password",
  "openride-pilot-network-secret",
  "openride-pix-webhook-dev-secret",
] as const;

export function isWeakOrPlaceholderSecret(
  value: string | undefined,
  minLength: number,
): boolean {
  if (!value) return true;
  const trimmed = value.trim();
  if (trimmed.length < minLength) return true;
  const lower = trimmed.toLowerCase();
  return FORBIDDEN_SECRET_SUBSTRINGS.some((bad) => lower.includes(bad));
}

export function validateRealModeSecrets(cfg: {
  networkSecret?: string;
  pixWebhookSecret?: string;
  reviewerPassword?: string;
  kycVaultKey?: string;
}): void {
  const issues: string[] = [];
  if (isWeakOrPlaceholderSecret(cfg.networkSecret, 32)) {
    issues.push("OPENRIDE_NETWORK_SECRET (>= 32 chars, sem placeholder)");
  }
  if (isWeakOrPlaceholderSecret(cfg.pixWebhookSecret, 32)) {
    issues.push("OPENRIDE_PIX_WEBHOOK_SECRET (>= 32 chars, sem placeholder)");
  }
  if (isWeakOrPlaceholderSecret(cfg.reviewerPassword, 12)) {
    issues.push("OPENRIDE_REVIEWER_PASSWORD (>= 12 chars, sem placeholder)");
  }
  if (isWeakOrPlaceholderSecret(cfg.kycVaultKey, 32)) {
    issues.push("OPENRIDE_KYC_VAULT_KEY (>= 32 chars ou 64 hex, sem placeholder)");
  }
  if (issues.length > 0) {
    throw new Error(
      `[OpenRide Security] Configuração insegura para modo real/produção. Corrija: ${issues.join("; ")}.`,
    );
  }
}

export const EDITABLE_POLICY_KEYS = [
  "displayName",
  "vehicleClass",
  "serviceArea",
  "baseLocation",
  "baseFareCents",
  "pricePerKmCents",
  "pricePerMinCents",
  "minFareCents",
  "operatingCostPerKmCents",
  "minNetPerKmCents",
  "extraWaitPerMinCents",
  "maxDeadheadKm",
  "quoteTtlSeconds",
  "holdTtlSeconds",
  "avoidZones",
  "workingHours",
  "handoff",
  "defaultPaymentMode",
  "cancellationPolicy",
  "timezone",
] as const;

export function pickEditablePolicyFields(rawBody: unknown): Record<string, unknown> {
  if (!rawBody || typeof rawBody !== "object" || Array.isArray(rawBody)) {
    return {};
  }
  const source = rawBody as Record<string, unknown>;
  const picked: Record<string, unknown> = {};
  for (const key of EDITABLE_POLICY_KEYS) {
    if (Object.prototype.hasOwnProperty.call(source, key) && source[key] !== undefined) {
      picked[key] = source[key];
    }
  }
  return picked;
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf-8");
  const bufB = Buffer.from(b, "utf-8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function getClientIp(req: express.Request): string {
  return req.ip || req.socket.remoteAddress || "unknown";
}

/** Formats an instant as YYYY-MM-DD in Brazil civil timezone (America/Sao_Paulo) for daily legal caps. */
export function formatSaoPauloDateYmd(dateOrIso: Date | string): string {
  const dt = typeof dateOrIso === "string" ? new Date(dateOrIso) : dateOrIso;
  if (Number.isNaN(dt.getTime())) {
    return new Date().toISOString().slice(0, 10);
  }
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "America/Sao_Paulo",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(dt);
  const y = parts.find((p) => p.type === "year")?.value ?? "1970";
  const m = parts.find((p) => p.type === "month")?.value ?? "01";
  const d = parts.find((p) => p.type === "day")?.value ?? "01";
  return `${y}-${m}-${d}`;
}

export function safeWriteSse(
  clientRes: express.Response,
  payload: string,
  onDead?: () => void,
): void {
  if (clientRes.writableEnded || clientRes.destroyed) {
    onDead?.();
    return;
  }
  try {
    clientRes.write(payload);
  } catch {
    onDead?.();
  }
}

export function registerManagedSseClient(input: {
  req: express.Request;
  res: express.Response;
  bucketMap: Map<string, Set<express.Response>>;
  bucketKey: string;
  maxPerBucket?: number;
  maxTotalClients?: number;
  keepAliveMs?: number;
}):
  | { ok: true; cleanup: () => void }
  | { ok: false; status: 429; error: string } {
  const maxPerBucket = input.maxPerBucket ?? 5;
  const maxTotalClients = input.maxTotalClients ?? 250;
  const keepAliveMs = input.keepAliveMs ?? 25_000;

  let total = 0;
  for (const b of input.bucketMap.values()) total += b.size;
  if (total >= maxTotalClients) {
    return {
      ok: false,
      status: 429,
      error: "Muitas conexões ao vivo simultâneas neste momento. Tente novamente em instantes.",
    };
  }

  let bucket = input.bucketMap.get(input.bucketKey);
  if (!bucket) {
    bucket = new Set();
    input.bucketMap.set(input.bucketKey, bucket);
  }
  if (bucket.size >= maxPerBucket) {
    return {
      ok: false,
      status: 429,
      error: "Limite de abas simultâneas atingido para este acompanhamento. Feche outra aba aberta.",
    };
  }

  input.res.setHeader("Content-Type", "text/event-stream");
  input.res.setHeader("Cache-Control", "no-cache");
  input.res.setHeader("Connection", "keep-alive");
  input.res.flushHeaders?.();
  bucket.add(input.res);

  let cleaned = false;
  let keepAlive: ReturnType<typeof setInterval> | undefined;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (keepAlive) clearInterval(keepAlive);
    const b = input.bucketMap.get(input.bucketKey);
    if (b) {
      b.delete(input.res);
      if (b.size === 0) input.bucketMap.delete(input.bucketKey);
    }
  };

  keepAlive = setInterval(() => {
    safeWriteSse(input.res, `: ping\n\n`, cleanup);
  }, keepAliveMs);
  keepAlive.unref();

  input.req.on("close", cleanup);
  input.res.on("close", cleanup);
  return { ok: true, cleanup };
}

export function haversineKm(
  a: { lat: number; lng: number },
  b: { lat: number; lng: number },
): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(b.lat - a.lat);
  const dLng = toRad(b.lng - a.lng);
  const h =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(a.lat)) * Math.cos(toRad(b.lat)) * Math.sin(dLng / 2) ** 2;
  return 6371 * 2 * Math.atan2(Math.sqrt(h), Math.sqrt(1 - h));
}

export function computeDynamicEtaKmMin(
  from: { lat: number; lng: number },
  to: { lat: number; lng: number },
  speedKmh?: number,
): { distanceKm: number; etaMin: number } {
  const straightKm = haversineKm(from, to);
  const roadKm = Number((straightKm * 1.25).toFixed(2));
  const effSpeed =
    typeof speedKmh === "number" && Number.isFinite(speedKmh) && speedKmh >= 12 && speedKmh <= 120
      ? speedKmh
      : 28;
  const etaMin = roadKm < 0.08 ? 0 : Math.max(1, Math.round((roadKm / effSpeed) * 60));
  return { distanceKm: roadKm, etaMin };
}

export function deriveBoardingCode(bookingId: string): string {
  const clean = String(bookingId || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  return `#${clean.slice(-4) || "OPEN"}`;
}

export function sanitizeInternalRedirectPath(raw: unknown, fallback: string): string {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\") ||
    /[\x00-\x1f\x7f]/.test(trimmed)
  ) {
    return fallback;
  }
  if (!/^\/(?:meu-painel|book(?:\/[A-Za-z0-9._-]+)?|central|map|cadastro)(?:\?[A-Za-z0-9._~=&%-]*)?$/.test(trimmed)) {
    return fallback;
  }
  try {
    const parsed = new URL(trimmed, "https://openride.local");
    if (parsed.origin !== "https://openride.local") return fallback;
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return fallback;
  }
}

export const OpenRideCreateSchema = z.object({
  passengerId: z.string().min(2).max(80).optional(),
  passengerName: z.string().min(2).max(80),
  passengerContact: z.string().max(40).optional(),
  pickup: z.object({
    lat: z.number().min(-90).max(90),
    lng: z.number().min(-180).max(180),
    zoneLabel: z.string().min(1).max(120),
  }),
  dropoff: z.object({
    lat: z.number().min(-90).max(90),
    lng: z.number().min(-180).max(180),
    zoneLabel: z.string().min(1).max(120),
  }),
  scheduledAtIso: z.string().datetime({ offset: true }),
  minPriceCents: z.number().int().min(500).max(500_000),
  maxPriceCents: z.number().int().min(500).max(500_000),
  notes: z.string().max(280).optional(),
  targetDriverId: z.string().min(2).max(64).optional(),
  referenceDriverId: z.string().min(2).max(64).optional(),
  visibility: z.enum(["open", "direct_only", "trusted_network"]).optional(),
  priorityWindowSeconds: z.number().int().min(0).max(600).optional(),
  preferredVehicleClass: z.enum(["sedan", "suv", "executive", "van"]).optional(),
  preferredVehicleModel: z.string().trim().max(60).optional(),
  preferredFeatures: z.array(z.string().max(40)).max(12).optional(),
  allowOtherVehiclesInRadius: z.boolean().optional(),
  /** RFC-0002 optional service role & structured role payload (e.g. roadside.tow_truck rescue details) */
  serviceRole: ServiceRoleSchema.optional(),
  rolePayload: z.record(z.string(), z.unknown()).optional(),
});
