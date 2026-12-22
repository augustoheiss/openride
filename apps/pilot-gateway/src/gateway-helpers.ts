import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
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
  if (
    cfg.kycVaultKey &&
    cfg.networkSecret &&
    cfg.kycVaultKey.trim() === cfg.networkSecret.trim()
  ) {
    issues.push("OPENRIDE_KYC_VAULT_KEY não pode ser igual a OPENRIDE_NETWORK_SECRET (separação criptográfica)");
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
  "acceptedPaymentMethods",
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

// P3: Fixed-size SHA-256 digest comparison eliminates any length timing oracle
export function timingSafeEqualString(a: string, b: string): boolean {
  const hashA = crypto.createHash("sha256").update(a, "utf-8").digest();
  const hashB = crypto.createHash("sha256").update(b, "utf-8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

/**
 * RT-P1-10: Resolves an isolated vault directory (e.g. OPENRIDE_KYC_VAULT_DIR=/app/vaults/kyc-vault)
 * and safely migrates any pending legacy `.enc` files on first boot without losing in-flight data.
 */
export function resolveIsolatedVaultDir(
  envDir: string | undefined,
  legacyDir: string,
): string {
  const trimmed = envDir?.trim();
  if (!trimmed) return legacyDir;
  const targetDir = path.resolve(trimmed);
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  const resolvedLegacy = path.resolve(legacyDir);
  if (targetDir !== resolvedLegacy && fs.existsSync(resolvedLegacy)) {
    try {
      const targetFiles = fs.readdirSync(targetDir);
      if (targetFiles.length === 0) {
        for (const entry of fs.readdirSync(resolvedLegacy, { withFileTypes: true })) {
          if (!entry.isFile() || !entry.name.endsWith(".enc")) continue;
          const src = path.join(resolvedLegacy, entry.name);
          const dst = path.join(targetDir, entry.name);
          if (!fs.existsSync(dst)) {
            fs.copyFileSync(src, dst);
            try {
              fs.chmodSync(dst, 0o600);
            } catch {
              // Windows best-effort
            }
          }
        }
      }
    } catch {
      // Best-effort non-destructive migration
    }
  }
  return targetDir;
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

// ---------------------------------------------------------------------------
// Wave 27 Helpers — Time-Bounded Avatar Token, SSE Expiry Sweep, Step-Up Cookie & Anti-Phishing
// ---------------------------------------------------------------------------

export const AVATAR_SCOPED_TOKEN_TTL_SECONDS = 4 * 3600;
export const SHARE_TRACKING_POST_TERMINAL_TTL_MS = 30 * 60_000;

/**
 * RT-P2-3: Signs a time-bounded `?at=` avatar token (`<expHex>.<hmacBase64Url>`) scoped to
 * `(driverId, bookingId, cancelTokenHash, exp)` so discreet driver photos never leak forever.
 */
export function buildAvatarScopedToken(
  networkSecret: string,
  driverId: string,
  bookingId: string,
  cancelTokenHash: string,
  expiresAtEpochSec: number = Math.floor(Date.now() / 1000) + AVATAR_SCOPED_TOKEN_TTL_SECONDS,
): string {
  const expHex = Math.max(0, Math.floor(expiresAtEpochSec)).toString(16);
  const sig = crypto
    .createHmac("sha256", networkSecret)
    .update(`avatar:v2:${driverId}:${bookingId}:${cancelTokenHash}:${expHex}`)
    .digest("base64url");
  return `${expHex}.${sig}`;
}

export function verifyAvatarScopedToken(
  rawAt: string,
  networkSecret: string,
  driverId: string,
  bookingId: string,
  cancelTokenHash: string,
  nowMs: number = Date.now(),
): boolean {
  const clean = rawAt.trim();
  const dotIdx = clean.indexOf(".");
  if (dotIdx <= 0 || dotIdx >= clean.length - 1) return false;
  const expHex = clean.slice(0, dotIdx);
  if (!/^[0-9a-f]{1,12}$/i.test(expHex)) return false;
  const expEpochSec = Number.parseInt(expHex, 16);
  if (!Number.isFinite(expEpochSec) || expEpochSec <= Math.floor(nowMs / 1000)) {
    return false;
  }
  const expected = buildAvatarScopedToken(
    networkSecret,
    driverId,
    bookingId,
    cancelTokenHash,
    expEpochSec,
  );
  return timingSafeEqualString(clean, expected);
}

/**
 * RT-P2-3: Actively closes open `/api/public/track/:shareToken/stream` SSE sockets
 * once a booking has been terminal (COMPLETED/CANCELLED without SOS) for > 30 minutes.
 */
export function sweepExpiredShareTrackingStreams(input: {
  shareTrackingClients: Map<string, Set<express.Response>>;
  getBookingSettlement: (
    driverId: string,
    bookingId: string,
  ) => { rideStatus: string; completedAtIso?: string; cancelledAtIso?: string } | undefined;
  getBookingTracking: (
    driverId: string,
    bookingId: string,
  ) => { liveStatus: string; sosTriggeredAtIso?: string; updatedAtIso: string } | undefined;
  nowMs: number;
  ttlAfterTerminalMs?: number;
}): number {
  const ttlMs = input.ttlAfterTerminalMs ?? SHARE_TRACKING_POST_TERMINAL_TTL_MS;
  let closedStreams = 0;
  for (const [key, clients] of [...input.shareTrackingClients.entries()]) {
    const sep = key.indexOf(":");
    if (sep <= 0) continue;
    const driverId = key.slice(0, sep);
    const bookingId = key.slice(sep + 1);
    const tracking = input.getBookingTracking(driverId, bookingId);
    const settlement = input.getBookingSettlement(driverId, bookingId);
    const isTerminal =
      !tracking ||
      tracking.liveStatus === "COMPLETED" ||
      tracking.liveStatus === "CANCELLED" ||
      settlement?.rideStatus === "COMPLETED" ||
      settlement?.rideStatus === "CANCELLED";
    if (!isTerminal || tracking?.sosTriggeredAtIso) continue;
    const endedAt =
      settlement?.completedAtIso ?? settlement?.cancelledAtIso ?? tracking?.updatedAtIso;
    const endedMs = endedAt ? Date.parse(endedAt) : 0;
    if (!Number.isFinite(endedMs) || input.nowMs - endedMs <= ttlMs) continue;

    const expiredPayload = `data: ${JSON.stringify({
      eventType: "tracking_expired",
      code: "TRACKING_LINK_EXPIRED",
      bookingId,
    })}\n\n`;
    for (const res of [...clients]) {
      safeWriteSse(res, expiredPayload);
      try {
        res.end();
      } catch {
        // ignore closed socket
      }
      clients.delete(res);
      closedStreams += 1;
    }
    if (clients.size === 0) {
      input.shareTrackingClients.delete(key);
    }
  }
  return closedStreams;
}

export const GOOGLE_LINK_INTENT_COOKIE_NAME = "openride_google_link_intent";
export const GOOGLE_LINK_INTENT_TTL_SECONDS = 300;

export function signGoogleLinkIntentToken(
  driverId: string,
  networkSecret: string,
  nowMs: number = Date.now(),
  ttlSeconds: number = GOOGLE_LINK_INTENT_TTL_SECONDS,
): string {
  const payload = JSON.stringify({
    driverId,
    exp: nowMs + ttlSeconds * 1000,
    nonce: crypto.randomBytes(12).toString("hex"),
  });
  const encoded = Buffer.from(payload, "utf-8").toString("base64url");
  const sig = crypto
    .createHmac("sha256", networkSecret)
    .update(`google-link-intent:${encoded}`)
    .digest("base64url");
  return `${encoded}.${sig}`;
}

export function verifyGoogleLinkIntentToken(
  rawToken: string | undefined,
  expectedDriverId: string,
  networkSecret: string,
  nowMs: number = Date.now(),
): boolean {
  if (!rawToken) return false;
  const parts = rawToken.trim().split(".");
  if (parts.length !== 2) return false;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return false;
  const expectedSig = crypto
    .createHmac("sha256", networkSecret)
    .update(`google-link-intent:${encoded}`)
    .digest("base64url");
  if (!timingSafeEqualString(sig, expectedSig)) return false;
  try {
    const parsed = JSON.parse(Buffer.from(encoded, "base64url").toString("utf-8")) as {
      driverId?: string;
      exp?: number;
    };
    return (
      parsed.driverId === expectedDriverId &&
      typeof parsed.exp === "number" &&
      parsed.exp > nowMs
    );
  } catch {
    return false;
  }
}

export function buildGoogleLinkIntentCookieHeader(
  token: string,
  maxAgeSeconds: number,
  isHttps: boolean,
): string {
  const parts = [
    `${GOOGLE_LINK_INTENT_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/api/auth/google",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.max(30, Math.floor(maxAgeSeconds))}`,
  ];
  if (isHttps) parts.push("Secure");
  return parts.join("; ");
}

export function buildClearGoogleLinkIntentCookieHeader(): string {
  return `${GOOGLE_LINK_INTENT_COOKIE_NAME}=; Path=/api/auth/google; HttpOnly; SameSite=Lax; Max-Age=0`;
}

/**
 * RT-P2-9: Sanitizes user-controlled strings (`zoneLabel`, `preferredVehicleModel`)
 * before interpolating them into official OpenRide WhatsApp and Email alerts.
 * Strips CR/LF, control & Unicode Bidi override chars, WhatsApp markdown (`*`, `_`, `~`, `` ` ``),
 * and disarms clickable URLs/domains so attackers cannot inject phishing messages via our sender.
 */
export function sanitizeExternalAlertField(raw: unknown, maxLen = 100): string {
  if (typeof raw !== "string") return "";
  let s = raw
    // Remove ASCII control characters & line breaks
    .replace(/[\x00-\x1f\x7f]/g, " ")
    // Remove Unicode Bidi overrides, isolates, zero-width chars & BOM
    .replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "")
    // Disarm explicit URLs & shortlinks
    .replace(/\b(?:https?:\/\/|ftp:\/\/|www\.)\S+/gi, "[link removido]")
    .replace(
      /\b(?:wa\.me|t\.me|bit\.ly|tinyurl\.com|is\.gd|rb\.gy)\/\S+/gi,
      "[link removido]",
    )
    // Disarm bare domain names with common TLDs (e.g. golpe-pix.com.br, evil.xyz/pay)
    .replace(
      /\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|net|org|br|io|xyz|me|ly|gl|co|app|dev|link|site|online|pix|info|click|top)(?:\.[a-z]{2})?(?:\/\S*)?\b/gi,
      "[link removido]",
    )
    // Strip WhatsApp markdown formatting characters
    .replace(/[*_~`]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (s.length > maxLen) {
    s = `${s.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
  }
  return s;
}
