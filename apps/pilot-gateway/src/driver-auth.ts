import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import {
  ServiceRoleSchema,
  TowTruckCapabilitiesSchema,
  aggregateRoleCompliance,
  type CnhCategory,
  type DriverVerificationRecord,
  type DriverVerificationStatus,
  type KycDocumentKind,
  type KycDocumentMetadata,
  type KycVerificationMethod,
} from "@openride/protocol";
import type {
  ByokCardGatewayProvider,
  DriverByokCardGatewayConfig,
  DriverPixAccountConfig,
  DriverPixApiConfig,
  PixApiProviderKind,
} from "@openride/mcp-driver-tools";
import { maskEmailAddress } from "./email-alerts.js";
import {
  buildTotpOtpAuthUri,
  generateNumericEmailOtp,
  generateRecoveryCodes,
  generateTotpSecret,
  hashTwoFactorCode,
  verifyTotpCodeWithStep,
} from "./totp.js";
import { sanitizeVehicleFeatures, type VehicleFeatureCode } from "./vehicle-catalog.js";

export const SESSION_COOKIE_NAME = "openride_session" as const;
export const REVIEWER_SESSION_COOKIE_NAME = "openride_reviewer_session" as const;
export const TRUSTED_DEVICE_COOKIE_NAME = "openride_trusted_device" as const;
export const PASSENGER_SESSION_COOKIE_NAME = "openride_pax_session" as const;
export const OAUTH_STATE_COOKIE_NAME = "openride_oauth_state" as const;
export const GOOGLE_SIGNUP_COOKIE_NAME = "openride_google_signup" as const;
export const GOOGLE_SIGNUP_TTL_SECONDS = 900 as const;
export const CURRENT_TERMS_VERSION = "2026-12-30-v6" as const;

export const DriverRegisterInputSchema = z.object({
  email: z.string().email().max(120),
  password: z.string().min(8, "Senha deve ter no mínimo 8 caracteres").max(128),
  displayName: z.string().min(2).max(80),
  city: z.string().min(2).max(80),
  state: z.string().length(2),
  vehicleClass: z.enum(["sedan", "suv", "executive", "van"]).default("sedan"),
  baseLocation: z.object({
    lat: z.number().min(-90).max(90),
    lng: z.number().min(-180).max(180),
  }),
  coverageZones: z.array(z.string().min(2).max(80)).min(1).optional(),
  pricePerKmCents: z.number().int().positive().default(350),
  minFareCents: z.number().int().positive().default(3000),
  operatingCostPerKmCents: z.number().int().min(0).default(110),
  minNetPerKmCents: z.number().int().positive().default(190),
  pixKey: z.string().max(77, "Chave Pix deve ter no máximo 77 caracteres (padrão EMV BCB)").optional(),
  vehicleModel: z.string().trim().min(2).max(60).optional(),
  vehicleColor: z.string().trim().min(2).max(30).optional(),
  vehiclePlate: z.string().trim().min(7).max(10).optional(),
  vehicleYear: z.number().int().min(1980).max(2035).optional(),
  vehicleFeatures: z.array(z.string().max(40)).max(12).optional(),
  hasEarDeclaration: z.boolean().default(true),
  hasAppInsuranceDeclaration: z.boolean().default(true),
  /** RFC-0002 optional service role / job title & capabilities */
  primaryRole: ServiceRoleSchema.default("mobility.passenger.private"),
  serviceRoles: z.array(ServiceRoleSchema).min(1).max(8).optional(),
  jobTitle: z.string().trim().min(2).max(80).optional(),
  towTruckCapabilities: TowTruckCapabilitiesSchema.partial().optional(),
  emailAlertsEnabled: z.boolean().optional(),
  termsAccepted: z.boolean().optional(),
  termsVersion: z.string().max(40).optional(),
  rememberMe: z.boolean().default(true),
});
export type DriverRegisterInput = z.infer<typeof DriverRegisterInputSchema>;

export interface DriverVehicleInfo {
  model?: string;
  color?: string;
  plate?: string;
  year?: number;
  features?: VehicleFeatureCode[];
}

export type VehicleMissingField = "model" | "color" | "plate";

export interface VehicleReadinessStatus {
  /** True when any active service role requires a registered vehicle (CRLV-e). */
  required: boolean;
  /** True when the driver is eligible to receive quotes/bookings regarding vehicle identification. */
  complete: boolean;
  /** Required vehicle fields still missing (model, color, plate). */
  missingFields: VehicleMissingField[];
}

export function evaluateDriverVehicleReadiness(
  vehicle: DriverVehicleInfo | undefined,
  serviceRoles?: ReadonlyArray<string>,
): VehicleReadinessStatus {
  const compliance = aggregateRoleCompliance(
    serviceRoles && serviceRoles.length > 0 ? serviceRoles : ["mobility.passenger.private"],
  );
  if (!compliance.crlvRequired) {
    return { required: false, complete: true, missingFields: [] };
  }
  const missingFields: VehicleMissingField[] = [];
  const model = typeof vehicle?.model === "string" ? vehicle.model.trim() : "";
  const color = typeof vehicle?.color === "string" ? vehicle.color.trim() : "";
  const plate = normalizeBrazilLicensePlate(vehicle?.plate);
  if (model.length < 2) missingFields.push("model");
  if (color.length < 2) missingFields.push("color");
  if (!plate) missingFields.push("plate");
  return {
    required: true,
    complete: missingFields.length === 0,
    missingFields,
  };
}

export function formatMissingVehicleFieldsPtBr(
  missingFields: ReadonlyArray<VehicleMissingField>,
): string {
  const labels: Record<VehicleMissingField, string> = {
    model: "modelo do carro",
    color: "cor do carro",
    plate: "placa do carro",
  };
  const mapped = missingFields.map((f) => labels[f]);
  if (mapped.length <= 1) return mapped[0] ?? "";
  if (mapped.length === 2) return `${mapped[0]} e ${mapped[1]}`;
  return `${mapped.slice(0, -1).join(", ")} e ${mapped[mapped.length - 1]}`;
}

export interface DriverProfilePrivacy {
  publicProfileDiscreet: boolean;
  showAvatarPublicly: boolean;
  showLiveOnPublicMap: boolean;
}

export type TwoFactorMethod = "none" | "totp" | "email";

export interface TwoFactorStatus {
  method: TwoFactorMethod;
  enabled: boolean;
  remainingBackupCodes: number;
  trustedDevicesCount: number;
}

export interface TrustedDeviceSummary {
  deviceId: string;
  label: string;
  createdAtIso: string;
  expiresAtIso: string;
}

export interface AuthenticatedPassenger {
  passengerId: string;
  email: string;
  displayName: string;
  emailVerified: boolean;
  authProvider: "password" | "google";
  sessionCreatedAtIso?: string;
}

export type ModelMatchAlertScope = "off" | "state" | "anywhere";

export function normalizeBrazilLicensePlate(raw?: string): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (!cleaned) return undefined;
  // Standard Mercosul (ABC1D23) or legacy BR (ABC1234)
  if (!/^[A-Z]{3}\d[A-Z0-9]\d{2}$/.test(cleaned)) {
    return undefined;
  }
  return cleaned;
}

export interface AuthenticatedDriver {
  driverId: string;
  email: string;
  displayName: string;
  city: string;
}

export interface StoredDriverAccount {
  driverId: string;
  email: string;
  displayName: string;
  city: string;
  pixKey?: string;
  publicSlug?: string;
}

export interface DriverAlertPreferences {
  driverId: string;
  whatsappE164?: string;
  whatsappMasked?: string;
  whatsappAlertsEnabled: boolean;
  alertEmail?: string;
  alertEmailMasked?: string;
  customAlertEmail?: string;
  emailAlertsEnabled: boolean;
  alertRadiusKm: number;
  alertFromBaseWhenOffline: boolean;
  minAlertCooldownSec: number;
  alertOnModelMatchScope: ModelMatchAlertScope;
  /** Wave 35: Always-on custom watch center chosen by the driver (runs simultaneously with live GPS radius!) */
  watchCenterEnabled: boolean;
  watchCenterLat?: number;
  watchCenterLng?: number;
  watchCenterLabel?: string;
  watchCenterRadiusKm: number;
  updatedAtIso?: string;
}

export interface UpsertDriverAlertPrefsInput {
  whatsappE164?: string | null;
  whatsappAlertsEnabled?: boolean;
  alertEmail?: string | null;
  emailAlertsEnabled?: boolean;
  alertRadiusKm: number;
  alertFromBaseWhenOffline?: boolean;
  minAlertCooldownSec?: number;
  alertOnModelMatchScope?: ModelMatchAlertScope;
  watchCenterEnabled?: boolean;
  watchCenterLat?: number | null;
  watchCenterLng?: number | null;
  watchCenterLabel?: string | null;
  watchCenterRadiusKm?: number;
}

export interface DriverPartnerContact {
  contactId: string;
  driverId: string;
  displayName: string;
  phoneE164: string;
  phoneMasked?: string;
  category?: string;
  notes?: string;
  linkedDriverId?: string;
  createdAtIso: string;
  updatedAtIso: string;
}

export interface CreateDriverPartnerContactInput {
  displayName: string;
  phoneE164: string;
  category?: string;
  notes?: string;
  linkedDriverId?: string;
}

function maskPhoneE164(e164?: string): string | undefined {
  if (!e164) return undefined;
  const digits = e164.replace(/\D/g, "");
  if (digits.length < 8) return "***";
  return `+${digits.slice(0, 4)} •••••-${digits.slice(-4)}`;
}

const MAX_PASSWORD_LENGTH = 128;

function hashPassword(password: string): { salt: string; hash: string } {
  if (!password || password.length > MAX_PASSWORD_LENGTH) {
    throw new Error("Senha deve ter entre 1 e 128 caracteres.");
  }
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return { salt, hash };
}

function verifyPassword(password: string, salt: string, expectedHashHex: string): boolean {
  if (!password || password.length > MAX_PASSWORD_LENGTH) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHashHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function hashSessionToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

function deriveTokenKey32V1(secret: string): Buffer {
  if (/^[0-9a-f]{64}$/i.test(secret.trim())) {
    return Buffer.from(secret.trim(), "hex");
  }
  return crypto.scryptSync(secret, "openride-pix-token-v1", 32);
}

/**
 * RT-P1-10: Always derives an isolated 32-byte subkey via HKDF-SHA256 even when the master
 * secret is 64-hex (prevents key reuse across driver-auth, kyc-vault and safety-vault).
 */
export function deriveDriverAuthTokenKeyV2(secret: string): Buffer {
  const trimmed = secret.trim();
  const ikm = /^[0-9a-f]{64}$/i.test(trimmed)
    ? Buffer.from(trimmed, "hex")
    : Buffer.from(secret, "utf-8");
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      ikm,
      Buffer.from("openride:driver-auth-salt:v2", "utf-8"),
      Buffer.from("openride:driver-auth-secrets:v2", "utf-8"),
      32,
    ),
  );
}

const ENC_TOKEN_V1_PREFIX = "enc:v1:";
const ENC_TOKEN_V2_PREFIX = "enc:v2:";

export function encryptSecretTokenV2(plain: string, keyV2: Buffer, aadContext: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyV2, iv);
  cipher.setAAD(Buffer.from(`openride:${aadContext}`, "utf-8"));
  const encrypted = Buffer.concat([cipher.update(plain, "utf-8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${ENC_TOKEN_V2_PREFIX}${iv.toString("hex")}:${authTag.toString("hex")}:${encrypted.toString("hex")}`;
}

export function decryptSecretTokenDual(
  stored: string,
  keyV2: Buffer,
  keyV1: Buffer,
  aadContext: string,
): string | undefined {
  if (stored.startsWith(ENC_TOKEN_V2_PREFIX)) {
    try {
      const parts = stored.slice(ENC_TOKEN_V2_PREFIX.length).split(":");
      if (parts.length !== 3) return undefined;
      const iv = Buffer.from(parts[0]!, "hex");
      const authTag = Buffer.from(parts[1]!, "hex");
      const ciphertext = Buffer.from(parts[2]!, "hex");
      const decipher = crypto.createDecipheriv("aes-256-gcm", keyV2, iv);
      decipher.setAAD(Buffer.from(`openride:${aadContext}`, "utf-8"));
      decipher.setAuthTag(authTag);
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf-8");
    } catch {
      return undefined;
    }
  }
  if (!stored.startsWith(ENC_TOKEN_V1_PREFIX)) {
    return stored;
  }
  try {
    const parts = stored.slice(ENC_TOKEN_V1_PREFIX.length).split(":");
    if (parts.length !== 3) return undefined;
    const iv = Buffer.from(parts[0]!, "hex");
    const authTag = Buffer.from(parts[1]!, "hex");
    const ciphertext = Buffer.from(parts[2]!, "hex");
    const decipher = crypto.createDecipheriv("aes-256-gcm", keyV1, iv);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf-8");
  } catch {
    return undefined;
  }
}

const RESERVED_PUBLIC_SLUGS = new Set([
  "admin",
  "api",
  "book",
  "map",
  "mapa",
  "cadastro",
  "login",
  "logout",
  "meu-painel",
  "painel",
  "central",
  "termos",
  "privacidade",
  "apoiar",
  "webhooks",
  "a2a",
  "status",
  "public",
  "openride",
  "suporte",
  "ajuda",
  "verificacao",
  "assets",
  "static",
  "well-known",
  "health",
  "healthz",
  "null",
  "undefined",
  "new",
  "edit",
  "driver",
  "motorista",
]);

/**
 * Validates and normalizes a driver-chosen public link slug (e.g. "carlos-sp" -> /book/carlos-sp).
 */
export function validateAndNormalizePublicSlug(
  raw: string,
): { ok: true; slug: string } | { ok: false; error: string } {
  const normalized = raw
    .trim()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[\s_]+/g, "-")
    .replace(/[^a-z0-9-]/g, "")
    .replace(/-{2,}/g, "-")
    .replace(/^-+|-+$/g, "");

  if (normalized.length < 3 || normalized.length > 40) {
    return {
      ok: false,
      error: "O link personalizado deve ter entre 3 e 40 caracteres (letras, números e hífen).",
    };
  }
  if (!/^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])$/.test(normalized)) {
    return {
      ok: false,
      error: "Use apenas letras sem acento, números e hífen (sem começar ou terminar com hífen).",
    };
  }
  if (RESERVED_PUBLIC_SLUGS.has(normalized)) {
    return {
      ok: false,
      error: `O nome '${normalized}' é reservado pelo sistema. Escolha outro apelido para o seu link.`,
    };
  }
  return { ok: true, slug: normalized };
}

/**
 * Generates a strict filesystem-safe driverId slug immune to path traversal.
 */
export function buildSafeDriverSlug(displayName: string): string {
  const base = displayName
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 26);
  const suffix = crypto.randomBytes(3).toString("hex");
  return `drv-${base || "motorista"}-${suffix}`;
}

export function parseCookieHeader(header: string | undefined): Record<string, string> {
  if (!header) return {};
  const result: Record<string, string> = {};
  for (const part of header.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) {
      try {
        result[key] = decodeURIComponent(val);
      } catch {
        result[key] = val;
      }
    }
  }
  return result;
}

export function buildSessionCookieHeader(
  rawToken: string,
  maxAgeSeconds: number,
  secure: boolean,
): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function buildClearSessionCookieHeader(): string {
  return `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
}

export function buildReviewerSessionCookieHeader(
  rawToken: string,
  maxAgeSeconds: number,
  secure: boolean,
): string {
  const parts = [
    `${REVIEWER_SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function buildClearReviewerSessionCookieHeader(): string {
  return `${REVIEWER_SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`;
}

export function buildTrustedDeviceCookieHeader(
  rawToken: string,
  maxAgeSeconds: number,
  secure: boolean,
): string {
  const parts = [
    `${TRUSTED_DEVICE_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function buildClearTrustedDeviceCookieHeader(): string {
  return `${TRUSTED_DEVICE_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
}

export function buildPassengerSessionCookieHeader(
  rawToken: string,
  maxAgeSeconds: number,
  secure: boolean,
): string {
  const parts = [
    `${PASSENGER_SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function buildClearPassengerSessionCookieHeader(): string {
  return `${PASSENGER_SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
}

export function buildOAuthStateCookieHeader(
  rawValue: string,
  maxAgeSeconds: number,
  secure: boolean,
): string {
  const parts = [
    `${OAUTH_STATE_COOKIE_NAME}=${encodeURIComponent(rawValue)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function buildClearOAuthStateCookieHeader(): string {
  return `${OAUTH_STATE_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
}

export interface VerifiedGoogleSignupToken {
  sub: string;
  email: string;
  name: string;
  exp: number;
}

export function signGoogleSignupToken(
  payload: { sub: string; email: string; name: string },
  secret: string,
  nowMs = Date.now(),
  ttlSeconds = GOOGLE_SIGNUP_TTL_SECONDS,
): string {
  const normalized = {
    v: 1,
    sub: payload.sub.trim(),
    email: payload.email.trim().toLowerCase(),
    name: payload.name.trim().slice(0, 80),
    exp: nowMs + ttlSeconds * 1000,
  };
  const encoded = Buffer.from(JSON.stringify(normalized), "utf-8").toString("base64url");
  const sig = crypto
    .createHmac("sha256", secret)
    .update(`google-signup-v1:${encoded}`)
    .digest("base64url");
  return `${encoded}.${sig}`;
}

export function verifyGoogleSignupToken(
  rawToken: string | undefined,
  secret: string,
  nowMs = Date.now(),
): VerifiedGoogleSignupToken | null {
  if (!rawToken || !secret) return null;
  const parts = rawToken.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(`google-signup-v1:${parts[0]}`)
    .digest("base64url");
  const actualBuf = Buffer.from(parts[1], "utf-8");
  const expectedBuf = Buffer.from(expectedSig, "utf-8");
  if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf-8")) as {
      v?: unknown;
      sub?: unknown;
      email?: unknown;
      name?: unknown;
      exp?: unknown;
    };
    if (
      parsed.v !== 1 ||
      typeof parsed.sub !== "string" ||
      parsed.sub.trim().length < 3 ||
      parsed.sub.trim().length > 255 ||
      typeof parsed.email !== "string" ||
      !parsed.email.includes("@") ||
      typeof parsed.name !== "string" ||
      typeof parsed.exp !== "number" ||
      parsed.exp <= nowMs ||
      parsed.exp > nowMs + 86_400_000
    ) {
      return null;
    }
    return {
      sub: parsed.sub.trim(),
      email: parsed.email.trim().toLowerCase(),
      name: parsed.name.trim().slice(0, 80),
      exp: parsed.exp,
    };
  } catch {
    return null;
  }
}

export function buildGoogleSignupCookieHeader(
  signedToken: string,
  maxAgeSeconds: number,
  secure: boolean,
): string {
  const parts = [
    `${GOOGLE_SIGNUP_COOKIE_NAME}=${encodeURIComponent(signedToken)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function buildClearGoogleSignupCookieHeader(): string {
  return `${GOOGLE_SIGNUP_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
}

export interface VerificationQueueItem {
  driverId: string;
  displayName: string;
  email: string;
  city: string;
  vehicle: DriverVehicleInfo;
  verification: DriverVerificationRecord;
  activeDocuments: KycDocumentMetadata[];
  missingRequiredKinds: KycDocumentKind[];
}

interface VerificationRow {
  driver_id: string;
  status: DriverVerificationStatus;
  ear_confirmed: number;
  crlv_confirmed: number;
  app_insurance_confirmed: number;
  cnh_category: CnhCategory | null;
  cnh_expires_at_iso: string | null;
  crlv_exercise_year: number | null;
  crlv_expires_at_iso: string | null;
  verification_method: KycVerificationMethod | null;
  reviewer_note: string | null;
  submitted_at_iso: string | null;
  reviewed_at_iso: string | null;
  docs_purged_at_iso: string | null;
  updated_at_iso: string;
}

interface VerificationDocRow {
  doc_id: string;
  driver_id: string;
  kind: KycDocumentKind;
  mime_type: "application/pdf" | "image/jpeg" | "image/png";
  byte_size: number;
  sha256: string;
  uploaded_at_iso: string;
  purged_at_iso: string | null;
}

function rowToVerification(row: VerificationRow): DriverVerificationRecord {
  return {
    driverId: row.driver_id,
    status: row.status,
    earConfirmed: row.ear_confirmed === 1,
    crlvConfirmed: row.crlv_confirmed === 1,
    appInsuranceConfirmed: row.app_insurance_confirmed === 1,
    cnhCategory: row.cnh_category ?? undefined,
    cnhExpiresAtIso: row.cnh_expires_at_iso ?? undefined,
    crlvExerciseYear: row.crlv_exercise_year ?? undefined,
    crlvExpiresAtIso: row.crlv_expires_at_iso ?? undefined,
    verificationMethod: row.verification_method ?? undefined,
    reviewerNote: row.reviewer_note ?? undefined,
    submittedAtIso: row.submitted_at_iso ?? undefined,
    reviewedAtIso: row.reviewed_at_iso ?? undefined,
    docsPurgedAtIso: row.docs_purged_at_iso ?? undefined,
    updatedAtIso: row.updated_at_iso,
  };
}

function rowToDocMeta(row: VerificationDocRow): KycDocumentMetadata {
  return {
    docId: row.doc_id,
    driverId: row.driver_id,
    kind: row.kind,
    mimeType: row.mime_type,
    byteSize: row.byte_size,
    sha256: row.sha256,
    uploadedAtIso: row.uploaded_at_iso,
    purgedAtIso: row.purged_at_iso ?? undefined,
  };
}

export class DriverAuthService {
  private readonly db: DatabaseSync;
  private readonly tokenEncryptionKeyV1?: Buffer;
  private readonly tokenEncryptionKeyV2?: Buffer;
  private readonly twofaHmacKey?: Buffer;

  constructor(dbPath = ":memory:", tokenEncryptionSecret?: string) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.tokenEncryptionKeyV1 = tokenEncryptionSecret
      ? deriveTokenKey32V1(tokenEncryptionSecret)
      : undefined;
    this.tokenEncryptionKeyV2 = tokenEncryptionSecret
      ? deriveDriverAuthTokenKeyV2(tokenEncryptionSecret)
      : undefined;
    this.twofaHmacKey = tokenEncryptionSecret
      ? Buffer.from(
          crypto.hkdfSync(
            "sha256",
            Buffer.from(tokenEncryptionSecret, "utf8"),
            Buffer.alloc(0),
            "openride:2fa-hmac:v1",
            32,
          ),
        )
      : undefined;
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS driver_accounts (
        driver_id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        password_salt TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        display_name TEXT NOT NULL,
        city TEXT NOT NULL,
        pix_key TEXT,
        created_at_iso TEXT NOT NULL,
        terms_version TEXT,
        terms_accepted_at_iso TEXT,
        public_slug TEXT,
        finance_cloud_sync_enabled INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS driver_sessions (
        token_hash TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS driver_pix_api_configs (
        driver_id TEXT PRIMARY KEY,
        provider TEXT NOT NULL DEFAULT 'bcb_simulator',
        api_base_url TEXT,
        api_token TEXT,
        updated_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS driver_payment_gateways (
        driver_id TEXT PRIMARY KEY,
        provider TEXT NOT NULL,
        secret_key_enc TEXT,
        webhook_secret_enc TEXT,
        enabled INTEGER NOT NULL DEFAULT 0,
        updated_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS driver_verifications (
        driver_id TEXT PRIMARY KEY,
        status TEXT NOT NULL CHECK (status IN ('PENDING_DOCUMENTS', 'UNDER_REVIEW', 'APPROVED', 'REJECTED', 'SUSPENDED')),
        ear_confirmed INTEGER NOT NULL DEFAULT 0,
        crlv_confirmed INTEGER NOT NULL DEFAULT 0,
        app_insurance_confirmed INTEGER NOT NULL DEFAULT 0,
        cnh_category TEXT,
        cnh_expires_at_iso TEXT,
        crlv_exercise_year INTEGER,
        crlv_expires_at_iso TEXT,
        verification_method TEXT,
        reviewer_note TEXT,
        submitted_at_iso TEXT,
        reviewed_at_iso TEXT,
        docs_purged_at_iso TEXT,
        updated_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS driver_password_resets (
        token_hash TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        used_at_iso TEXT,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS driver_verification_docs (
        doc_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('cnh_ear', 'app_insurance', 'vehicle_crlv')),
        mime_type TEXT NOT NULL,
        byte_size INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        uploaded_at_iso TEXT NOT NULL,
        purged_at_iso TEXT,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS reviewer_sessions (
        token_hash TEXT PRIMARY KEY,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS driver_alert_prefs (
        driver_id TEXT PRIMARY KEY,
        whatsapp_e164_enc TEXT,
        whatsapp_alerts_enabled INTEGER NOT NULL DEFAULT 0,
        alert_email_enc TEXT,
        email_alerts_enabled INTEGER NOT NULL DEFAULT 0,
        alert_radius_km REAL NOT NULL DEFAULT 10,
        alert_from_base_when_offline INTEGER NOT NULL DEFAULT 1,
        min_alert_cooldown_sec INTEGER NOT NULL DEFAULT 60,
        updated_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON driver_sessions (expires_at_iso);
      CREATE INDEX IF NOT EXISTS idx_kyc_docs_driver ON driver_verification_docs (driver_id, purged_at_iso);
      CREATE INDEX IF NOT EXISTS idx_verifications_status_expiry ON driver_verifications (status, cnh_expires_at_iso);
      CREATE INDEX IF NOT EXISTS idx_password_resets_expiry ON driver_password_resets (expires_at_iso);

      CREATE TABLE IF NOT EXISTS driver_trusted_devices (
        token_hash TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        driver_id TEXT NOT NULL,
        label TEXT NOT NULL,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS driver_twofa_challenges (
        challenge_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        method TEXT NOT NULL CHECK (method IN ('totp', 'email')),
        code_hash TEXT,
        remember_me INTEGER NOT NULL DEFAULT 1,
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS passenger_accounts (
        passenger_id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        password_salt TEXT,
        password_hash TEXT,
        google_sub TEXT UNIQUE,
        display_name TEXT NOT NULL,
        email_verified INTEGER NOT NULL DEFAULT 0,
        email_verify_token_hash TEXT,
        email_verify_expires_at_iso TEXT,
        created_at_iso TEXT NOT NULL,
        terms_version TEXT,
        terms_accepted_at_iso TEXT
      );

      CREATE TABLE IF NOT EXISTS passenger_sessions (
        token_hash TEXT PRIMARY KEY,
        passenger_id TEXT NOT NULL,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        FOREIGN KEY (passenger_id) REFERENCES passenger_accounts(passenger_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS passenger_password_reset_tokens (
        token_hash TEXT PRIMARY KEY,
        passenger_id TEXT NOT NULL,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        used_at_iso TEXT,
        FOREIGN KEY (passenger_id) REFERENCES passenger_accounts(passenger_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS oauth_consumed_states (
        nonce_hash TEXT PRIMARY KEY,
        expires_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS passenger_a2a_tokens (
        token_id TEXT PRIMARY KEY,
        passenger_id TEXT NOT NULL,
        label TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        created_at_iso TEXT NOT NULL,
        last_used_at_iso TEXT,
        expires_at_iso TEXT NOT NULL,
        revoked_at_iso TEXT,
        FOREIGN KEY (passenger_id) REFERENCES passenger_accounts(passenger_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS driver_partner_contacts (
        contact_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        display_name_enc TEXT NOT NULL,
        phone_e164_enc TEXT NOT NULL,
        category TEXT,
        notes_enc TEXT,
        linked_driver_id TEXT,
        created_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_partner_contacts_driver
        ON driver_partner_contacts (driver_id, updated_at_iso);

      CREATE INDEX IF NOT EXISTS idx_trusted_devices_driver ON driver_trusted_devices (driver_id, expires_at_iso);
      CREATE INDEX IF NOT EXISTS idx_twofa_challenges_expiry ON driver_twofa_challenges (expires_at_iso);
      CREATE INDEX IF NOT EXISTS idx_passenger_sessions_expiry ON passenger_sessions (passenger_id, expires_at_iso);
      CREATE INDEX IF NOT EXISTS idx_passenger_reset_expiry ON passenger_password_reset_tokens (expires_at_iso);
      CREATE INDEX IF NOT EXISTS idx_oauth_consumed_expiry ON oauth_consumed_states (expires_at_iso);
      CREATE INDEX IF NOT EXISTS idx_passenger_a2a_tokens_pax ON passenger_a2a_tokens (passenger_id, revoked_at_iso, expires_at_iso);
    `);

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const alertCols = this.db
        .prepare(`PRAGMA table_info(driver_alert_prefs)`)
        .all() as Array<{ name: string }>;
      const alertColNames = new Set(alertCols.map((c) => c.name));
      if (!alertColNames.has("alert_email_enc")) {
        this.db.exec(`ALTER TABLE driver_alert_prefs ADD COLUMN alert_email_enc TEXT;`);
      }
      if (!alertColNames.has("email_alerts_enabled")) {
        this.db.exec(
          `ALTER TABLE driver_alert_prefs ADD COLUMN email_alerts_enabled INTEGER NOT NULL DEFAULT 0;`,
        );
      }
      if (!alertColNames.has("alert_on_model_match_scope")) {
        this.db.exec(
          `ALTER TABLE driver_alert_prefs ADD COLUMN alert_on_model_match_scope TEXT NOT NULL DEFAULT 'off';`,
        );
      }
      if (!alertColNames.has("watch_center_enabled")) {
        this.db.exec(
          `ALTER TABLE driver_alert_prefs ADD COLUMN watch_center_enabled INTEGER NOT NULL DEFAULT 0;`,
        );
      }
      if (!alertColNames.has("watch_center_lat")) {
        this.db.exec(`ALTER TABLE driver_alert_prefs ADD COLUMN watch_center_lat REAL;`);
      }
      if (!alertColNames.has("watch_center_lng")) {
        this.db.exec(`ALTER TABLE driver_alert_prefs ADD COLUMN watch_center_lng REAL;`);
      }
      if (!alertColNames.has("watch_center_label")) {
        this.db.exec(`ALTER TABLE driver_alert_prefs ADD COLUMN watch_center_label TEXT;`);
      }
      if (!alertColNames.has("watch_center_radius_km")) {
        this.db.exec(
          `ALTER TABLE driver_alert_prefs ADD COLUMN watch_center_radius_km REAL NOT NULL DEFAULT 15;`,
        );
      }

      const accountCols = this.db
        .prepare(`PRAGMA table_info(driver_accounts)`)
        .all() as Array<{ name: string }>;
      const accountColNames = new Set(accountCols.map((c) => c.name));
      if (!accountColNames.has("terms_version")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN terms_version TEXT;`);
      }
      if (!accountColNames.has("terms_accepted_at_iso")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN terms_accepted_at_iso TEXT;`);
      }
      if (!accountColNames.has("public_slug")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN public_slug TEXT;`);
      }
      if (!accountColNames.has("finance_cloud_sync_enabled")) {
        this.db.exec(
          `ALTER TABLE driver_accounts ADD COLUMN finance_cloud_sync_enabled INTEGER NOT NULL DEFAULT 0;`,
        );
      }
      if (!accountColNames.has("vehicle_model")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN vehicle_model TEXT;`);
      }
      if (!accountColNames.has("vehicle_color")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN vehicle_color TEXT;`);
      }
      if (!accountColNames.has("vehicle_plate_enc")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN vehicle_plate_enc TEXT;`);
      }
      if (!accountColNames.has("vehicle_year")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN vehicle_year INTEGER;`);
      }
      if (!accountColNames.has("vehicle_features_json")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN vehicle_features_json TEXT;`);
      }
      if (!accountColNames.has("public_profile_discreet")) {
        this.db.exec(
          `ALTER TABLE driver_accounts ADD COLUMN public_profile_discreet INTEGER NOT NULL DEFAULT 1;`,
        );
      }
      if (!accountColNames.has("show_avatar_publicly")) {
        this.db.exec(
          `ALTER TABLE driver_accounts ADD COLUMN show_avatar_publicly INTEGER NOT NULL DEFAULT 0;`,
        );
      }
      if (!accountColNames.has("show_live_on_public_map")) {
        this.db.exec(
          `ALTER TABLE driver_accounts ADD COLUMN show_live_on_public_map INTEGER NOT NULL DEFAULT 1;`,
        );
      }
      if (!accountColNames.has("google_sub")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN google_sub TEXT;`);
      }
      if (!accountColNames.has("twofa_method")) {
        this.db.exec(
          `ALTER TABLE driver_accounts ADD COLUMN twofa_method TEXT NOT NULL DEFAULT 'none';`,
        );
      }
      if (!accountColNames.has("twofa_secret_enc")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN twofa_secret_enc TEXT;`);
      }
      if (!accountColNames.has("twofa_backup_codes_json")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN twofa_backup_codes_json TEXT;`);
      }
      if (!accountColNames.has("twofa_last_totp_step")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN twofa_last_totp_step INTEGER;`);
      }
      if (!accountColNames.has("twofa_pending_secret_enc")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN twofa_pending_secret_enc TEXT;`);
      }
      if (!accountColNames.has("twofa_pending_expires_at_iso")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN twofa_pending_expires_at_iso TEXT;`);
      }
      if (!accountColNames.has("is_online")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN is_online INTEGER NOT NULL DEFAULT 0;`);
      }
      if (!accountColNames.has("online_since_iso")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN online_since_iso TEXT;`);
      }
      if (!accountColNames.has("last_gps_lat")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN last_gps_lat REAL;`);
      }
      if (!accountColNames.has("last_gps_lng")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN last_gps_lng REAL;`);
      }
      if (!accountColNames.has("last_gps_updated_at_iso")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN last_gps_updated_at_iso TEXT;`);
      }
      if (!accountColNames.has("google_drive_refresh_token_enc")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN google_drive_refresh_token_enc TEXT;`);
      }
      if (!accountColNames.has("google_drive_connected_at_iso")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN google_drive_connected_at_iso TEXT;`);
      }
      if (!accountColNames.has("google_drive_folder_id")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN google_drive_folder_id TEXT;`);
      }
      if (!accountColNames.has("payment_link_enc")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN payment_link_enc TEXT;`);
      }
      if (!accountColNames.has("payment_link_provider")) {
        this.db.exec(`ALTER TABLE driver_accounts ADD COLUMN payment_link_provider TEXT;`);
      }
      if (!accountColNames.has("tap_to_pay_enabled")) {
        this.db.exec(
          `ALTER TABLE driver_accounts ADD COLUMN tap_to_pay_enabled INTEGER NOT NULL DEFAULT 0;`,
        );
      }
      if (!accountColNames.has("cash_enabled")) {
        this.db.exec(
          `ALTER TABLE driver_accounts ADD COLUMN cash_enabled INTEGER NOT NULL DEFAULT 0;`,
        );
      }

      const paxCols = this.db
        .prepare(`PRAGMA table_info(passenger_accounts)`)
        .all() as Array<{ name: string }>;
      const paxColNames = new Set(paxCols.map((c) => c.name));
      if (!paxColNames.has("google_drive_refresh_token_enc")) {
        this.db.exec(`ALTER TABLE passenger_accounts ADD COLUMN google_drive_refresh_token_enc TEXT;`);
      }
      if (!paxColNames.has("google_drive_connected_at_iso")) {
        this.db.exec(`ALTER TABLE passenger_accounts ADD COLUMN google_drive_connected_at_iso TEXT;`);
      }
      if (!paxColNames.has("google_drive_folder_id")) {
        this.db.exec(`ALTER TABLE passenger_accounts ADD COLUMN google_drive_folder_id TEXT;`);
      }
      this.db.exec(
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_driver_accounts_google_sub
         ON driver_accounts (google_sub)
         WHERE google_sub IS NOT NULL;`,
      );

      const verCols = this.db
        .prepare(`PRAGMA table_info(driver_verifications)`)
        .all() as Array<{ name: string }>;
      const verColNames = new Set(verCols.map((c) => c.name));
      if (!verColNames.has("crlv_confirmed")) {
        this.db.exec(
          `ALTER TABLE driver_verifications ADD COLUMN crlv_confirmed INTEGER NOT NULL DEFAULT 0;`,
        );
        this.db.exec(
          `UPDATE driver_verifications SET crlv_confirmed = 1 WHERE status = 'APPROVED' AND ear_confirmed = 1;`,
        );
      }
      if (!verColNames.has("crlv_exercise_year")) {
        this.db.exec(`ALTER TABLE driver_verifications ADD COLUMN crlv_exercise_year INTEGER;`);
      }
      if (!verColNames.has("crlv_expires_at_iso")) {
        this.db.exec(`ALTER TABLE driver_verifications ADD COLUMN crlv_expires_at_iso TEXT;`);
      }
      this.db.exec(
        `CREATE INDEX IF NOT EXISTS idx_verifications_crlv_expiry ON driver_verifications (status, crlv_expires_at_iso);`,
      );
      this.db.exec(
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_driver_accounts_public_slug
         ON driver_accounts (public_slug)
         WHERE public_slug IS NOT NULL;`,
      );
      this.db.exec("COMMIT;");
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  createAccount(input: {
    driverId?: string;
    email: string;
    password: string;
    displayName: string;
    city: string;
    pixKey?: string;
    vehicleModel?: string;
    vehicleColor?: string;
    vehiclePlate?: string;
    vehicleYear?: number;
    vehicleFeatures?: VehicleFeatureCode[];
    googleSub?: string;
    termsVersion?: string;
    termsAcceptedAtIso?: string;
  }): StoredDriverAccount {
    const emailNorm = input.email.trim().toLowerCase();
    const existing = this.db
      .prepare(`SELECT driver_id FROM driver_accounts WHERE email = ?`)
      .get(emailNorm) as { driver_id: string } | undefined;

    if (existing) {
      throw new Error("E-mail já cadastrado para outro motorista.");
    }

    const driverId = input.driverId ?? buildSafeDriverSlug(input.displayName);
    const { salt, hash } = hashPassword(input.password);
    const now = new Date().toISOString();
    const cleanPix = input.pixKey?.trim() || null;
    const storedPix = cleanPix
      ? this.encodeFieldSecret(cleanPix, `driver_accounts:pix_key:${driverId}`)
      : null;
    const cleanModel = input.vehicleModel?.trim().slice(0, 60) || null;
    const cleanColor = input.vehicleColor?.trim().slice(0, 30) || null;
    const normPlate = normalizeBrazilLicensePlate(input.vehiclePlate) ?? null;
    const storedPlate = normPlate
      ? this.encodeFieldSecret(normPlate, `driver_accounts:vehicle_plate_enc:${driverId}`)
      : null;
    const cleanYear =
      typeof input.vehicleYear === "number" &&
      Number.isInteger(input.vehicleYear) &&
      input.vehicleYear >= 1980 &&
      input.vehicleYear <= 2035
        ? input.vehicleYear
        : null;
    const cleanFeatures = sanitizeVehicleFeatures(input.vehicleFeatures);
    const featuresJson = cleanFeatures.length > 0 ? JSON.stringify(cleanFeatures) : null;
    const cleanGoogleSub = input.googleSub?.trim() || null;

    this.db
      .prepare(
        `INSERT INTO driver_accounts (
          driver_id, email, password_salt, password_hash, display_name, city, pix_key,
          created_at_iso, terms_version, terms_accepted_at_iso,
          vehicle_model, vehicle_color, vehicle_plate_enc, vehicle_year, vehicle_features_json, google_sub
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        driverId,
        emailNorm,
        salt,
        hash,
        input.displayName.trim(),
        input.city.trim(),
        storedPix,
        now,
        input.termsVersion?.trim() || null,
        input.termsAcceptedAtIso?.trim() || null,
        cleanModel,
        cleanColor,
        storedPlate,
        cleanYear,
        featuresJson,
        cleanGoogleSub,
      );

    return {
      driverId,
      email: emailNorm,
      displayName: input.displayName.trim(),
      city: input.city.trim(),
      pixKey: cleanPix ?? undefined,
    };
  }

  getVehicleInfo(driverId: string): DriverVehicleInfo {
    const row = this.db
      .prepare(
        `SELECT vehicle_model, vehicle_color, vehicle_plate_enc, vehicle_year, vehicle_features_json
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          vehicle_model: string | null;
          vehicle_color: string | null;
          vehicle_plate_enc: string | null;
          vehicle_year: number | null;
          vehicle_features_json: string | null;
        }
      | undefined;
    if (!row) return {};
    const plate = this.decodeFieldSecret(
      row.vehicle_plate_enc,
      `driver_accounts:vehicle_plate_enc:${driverId}`,
    );
    let features: VehicleFeatureCode[] | undefined;
    if (row.vehicle_features_json) {
      try {
        const parsed = sanitizeVehicleFeatures(JSON.parse(row.vehicle_features_json));
        if (parsed.length > 0) features = parsed;
      } catch {
        features = undefined;
      }
    }
    return {
      model: row.vehicle_model ?? undefined,
      color: row.vehicle_color ?? undefined,
      plate: plate ?? undefined,
      year: row.vehicle_year ?? undefined,
      features,
    };
  }

  updateVehicleInfo(
    driverId: string,
    input: {
      model?: string | null;
      color?: string | null;
      plate?: string | null;
      year?: number | null;
      features?: string[] | null;
    },
  ): DriverVehicleInfo {
    const existing = this.getVehicleInfo(driverId);
    const nextModel =
      input.model === undefined
        ? existing.model ?? null
        : input.model === null || input.model.trim() === ""
          ? null
          : input.model.trim().slice(0, 60);
    const nextColor =
      input.color === undefined
        ? existing.color ?? null
        : input.color === null || input.color.trim() === ""
          ? null
          : input.color.trim().slice(0, 30);

    let nextPlate: string | null;
    if (input.plate === undefined) {
      nextPlate = existing.plate ?? null;
    } else if (input.plate === null || input.plate.trim() === "") {
      nextPlate = null;
    } else {
      const normalized = normalizeBrazilLicensePlate(input.plate);
      if (!normalized) {
        throw new Error(
          "Placa inválida. Informe padrão Mercosul (ex.: ABC1D23) ou antigo (ex.: ABC-1234).",
        );
      }
      nextPlate = normalized;
    }

    let nextYear: number | null;
    if (input.year === undefined) {
      nextYear = existing.year ?? null;
    } else if (input.year === null || Number.isNaN(Number(input.year))) {
      nextYear = null;
    } else {
      const y = Math.round(Number(input.year));
      if (y < 1980 || y > 2035) {
        throw new Error("Ano do veículo inválido (informe entre 1980 e 2035).");
      }
      nextYear = y;
    }

    let nextFeatures: VehicleFeatureCode[];
    if (input.features === undefined) {
      nextFeatures = existing.features ?? [];
    } else if (input.features === null) {
      nextFeatures = [];
    } else {
      nextFeatures = sanitizeVehicleFeatures(input.features);
    }
    const nextFeaturesJson = nextFeatures.length > 0 ? JSON.stringify(nextFeatures) : null;

    const storedPlate = nextPlate
      ? this.encodeFieldSecret(nextPlate, `driver_accounts:vehicle_plate_enc:${driverId}`)
      : null;

    this.db
      .prepare(
        `UPDATE driver_accounts
         SET vehicle_model = ?, vehicle_color = ?, vehicle_plate_enc = ?, vehicle_year = ?, vehicle_features_json = ?
         WHERE driver_id = ?`,
      )
      .run(nextModel, nextColor, storedPlate, nextYear, nextFeaturesJson, driverId);

    return {
      model: nextModel ?? undefined,
      color: nextColor ?? undefined,
      plate: nextPlate ?? undefined,
      year: nextYear ?? undefined,
      features: nextFeatures.length > 0 ? nextFeatures : undefined,
    };
  }

  getDriverProfilePrivacy(driverId: string): DriverProfilePrivacy {
    const row = this.db
      .prepare(
        `SELECT public_profile_discreet, show_avatar_publicly, show_live_on_public_map
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          public_profile_discreet: number | null;
          show_avatar_publicly: number | null;
          show_live_on_public_map: number | null;
        }
      | undefined;
    return {
      publicProfileDiscreet: row ? Number(row.public_profile_discreet ?? 1) === 1 : true,
      showAvatarPublicly: row ? Number(row.show_avatar_publicly ?? 0) === 1 : false,
      showLiveOnPublicMap: row ? Number(row.show_live_on_public_map ?? 1) === 1 : true,
    };
  }

  updateDriverProfilePrivacy(
    driverId: string,
    input: Partial<DriverProfilePrivacy>,
  ): DriverProfilePrivacy {
    const existing = this.getDriverProfilePrivacy(driverId);
    const nextDiscreet = input.publicProfileDiscreet ?? existing.publicProfileDiscreet;
    const nextShowAvatar = input.showAvatarPublicly ?? existing.showAvatarPublicly;
    const nextShowLiveMap = input.showLiveOnPublicMap ?? existing.showLiveOnPublicMap;
    this.db
      .prepare(
        `UPDATE driver_accounts
         SET public_profile_discreet = ?, show_avatar_publicly = ?, show_live_on_public_map = ?
         WHERE driver_id = ?`,
      )
      .run(nextDiscreet ? 1 : 0, nextShowAvatar ? 1 : 0, nextShowLiveMap ? 1 : 0, driverId);
    return {
      publicProfileDiscreet: nextDiscreet,
      showAvatarPublicly: nextShowAvatar,
      showLiveOnPublicMap: nextShowLiveMap,
    };
  }

  findAccountByEmail(email: string): { driverId: string; email: string; displayName: string } | undefined {
    const emailNorm = email.trim().toLowerCase();
    const row = this.db
      .prepare(`SELECT driver_id, email, display_name FROM driver_accounts WHERE email = ?`)
      .get(emailNorm) as { driver_id: string; email: string; display_name: string } | undefined;
    if (!row) return undefined;
    return { driverId: row.driver_id, email: row.email, displayName: row.display_name };
  }

  updatePassword(driverId: string, newPassword: string, revokeAllSessions = true): void {
    const { salt, hash } = hashPassword(newPassword);
    this.db
      .prepare(`UPDATE driver_accounts SET password_salt = ?, password_hash = ? WHERE driver_id = ?`)
      .run(salt, hash, driverId);
    if (revokeAllSessions) {
      this.db.prepare(`DELETE FROM driver_sessions WHERE driver_id = ?`).run(driverId);
      this.db.prepare(`DELETE FROM driver_trusted_devices WHERE driver_id = ?`).run(driverId);
      // RT-P2-5: Also invalidate pending 2FA challenges on password change/reset
      this.db.prepare(`DELETE FROM driver_twofa_challenges WHERE driver_id = ?`).run(driverId);
    }
  }

  createPasswordResetToken(
    driverId: string,
    ttlSeconds = 900,
    nowMs: number = Date.now(),
  ): { rawToken: string; expiresAtIso: string } {
    const nowIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + ttlSeconds * 1000).toISOString();
    this.db
      .prepare(`DELETE FROM driver_password_resets WHERE driver_id = ? OR expires_at_iso <= ?`)
      .run(driverId, nowIso);
    const rawToken = crypto.randomBytes(24).toString("hex");
    const tokenHash = hashSessionToken(rawToken);
    this.db
      .prepare(
        `INSERT INTO driver_password_resets (token_hash, driver_id, created_at_iso, expires_at_iso, used_at_iso)
         VALUES (?, ?, ?, ?, NULL)`,
      )
      .run(tokenHash, driverId, nowIso, expiresAtIso);
    return { rawToken, expiresAtIso };
  }

  consumePasswordResetToken(
    rawToken: string,
    newPassword: string,
    nowMs: number = Date.now(),
  ): { ok: true; driverId: string } | { ok: false; error: string } {
    const clean = rawToken.trim();
    if (!clean || clean.length < 16) {
      return { ok: false, error: "Token de redefinição inválido." };
    }
    const tokenHash = hashSessionToken(clean);
    const nowIso = new Date(nowMs).toISOString();
    const row = this.db
      .prepare(
        `SELECT token_hash, driver_id, expires_at_iso, used_at_iso
         FROM driver_password_resets
         WHERE token_hash = ?`,
      )
      .get(tokenHash) as
      | { token_hash: string; driver_id: string; expires_at_iso: string; used_at_iso: string | null }
      | undefined;

    if (!row || row.used_at_iso !== null || row.expires_at_iso <= nowIso) {
      return { ok: false, error: "Token de redefinição inválido ou expirado. Solicite um novo link." };
    }

    this.db
      .prepare(`UPDATE driver_password_resets SET used_at_iso = ? WHERE token_hash = ?`)
      .run(nowIso, tokenHash);
    this.updatePassword(row.driver_id, newPassword, true);
    return { ok: true, driverId: row.driver_id };
  }

  getAccountPrivacyRecord(driverId: string): {
    driverId: string;
    email: string;
    displayName: string;
    city: string;
    pixKeyConfigured: boolean;
    createdAtIso: string;
    termsVersion?: string;
    termsAcceptedAtIso?: string;
  } | undefined {
    const row = this.db
      .prepare(
        `SELECT driver_id, email, display_name, city, pix_key, created_at_iso,
                terms_version, terms_accepted_at_iso
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          driver_id: string;
          email: string;
          display_name: string;
          city: string;
          pix_key: string | null;
          created_at_iso: string;
          terms_version: string | null;
          terms_accepted_at_iso: string | null;
        }
      | undefined;
    if (!row) return undefined;
    return {
      driverId: row.driver_id,
      email: row.email,
      displayName: row.display_name,
      city: row.city,
      pixKeyConfigured: Boolean(row.pix_key),
      createdAtIso: row.created_at_iso,
      termsVersion: row.terms_version ?? undefined,
      termsAcceptedAtIso: row.terms_accepted_at_iso ?? undefined,
    };
  }

  recordDriverTermsAcceptance(
    driverId: string,
    termsVersion: string = CURRENT_TERMS_VERSION,
    acceptedAtIso: string = new Date().toISOString(),
  ): { ok: boolean; termsVersion: string; termsAcceptedAtIso: string } {
    const cleanVersion = termsVersion.trim().slice(0, 40) || CURRENT_TERMS_VERSION;
    const cleanIso = new Date(acceptedAtIso).toISOString();
    const res = this.db
      .prepare(
        `UPDATE driver_accounts
         SET terms_version = ?, terms_accepted_at_iso = ?
         WHERE driver_id = ?`,
      )
      .run(cleanVersion, cleanIso, driverId);
    return {
      ok: Number(res.changes) > 0,
      termsVersion: cleanVersion,
      termsAcceptedAtIso: cleanIso,
    };
  }

  verifyDriverPassword(driverId: string, password: string): boolean {
    if (!password || password.length > MAX_PASSWORD_LENGTH) return false;
    const row = this.db
      .prepare(`SELECT password_salt, password_hash FROM driver_accounts WHERE driver_id = ?`)
      .get(driverId) as { password_salt: string; password_hash: string } | undefined;
    if (!row) return false;
    return verifyPassword(password, row.password_salt, row.password_hash);
  }

  deleteAccount(driverId: string): boolean {
    const res = this.db
      .prepare(`DELETE FROM driver_accounts WHERE driver_id = ?`)
      .run(driverId);
    return Number(res.changes) > 0;
  }

  authenticateCredentials(email: string, password: string): AuthenticatedDriver | null {
    if (!password || password.length > MAX_PASSWORD_LENGTH) {
      return null;
    }
    const emailNorm = email.trim().toLowerCase();
    const row = this.db
      .prepare(
        `SELECT driver_id, email, password_salt, password_hash, display_name, city
         FROM driver_accounts WHERE email = ?`,
      )
      .get(emailNorm) as
      | {
          driver_id: string;
          email: string;
          password_salt: string;
          password_hash: string;
          display_name: string;
          city: string;
        }
      | undefined;

    if (!row) {
      crypto.scryptSync(password, "00000000000000000000000000000000", 64);
      return null;
    }
    if (!verifyPassword(password, row.password_salt, row.password_hash)) {
      return null;
    }

    return {
      driverId: row.driver_id,
      email: row.email,
      displayName: row.display_name,
      city: row.city,
    };
  }

  private encodeFieldSecret(plain: string, aadContext: string): string {
    if (this.tokenEncryptionKeyV2) {
      return encryptSecretTokenV2(plain, this.tokenEncryptionKeyV2, aadContext);
    }
    return plain;
  }

  private decodeFieldSecret(stored: string | null, aadContext: string): string | undefined {
    if (!stored) return undefined;
    if (this.tokenEncryptionKeyV2 && this.tokenEncryptionKeyV1) {
      return decryptSecretTokenDual(
        stored,
        this.tokenEncryptionKeyV2,
        this.tokenEncryptionKeyV1,
        aadContext,
      );
    }
    return stored.startsWith(ENC_TOKEN_V1_PREFIX) || stored.startsWith(ENC_TOKEN_V2_PREFIX)
      ? undefined
      : stored;
  }

  updateAccountProfile(driverId: string, input: { displayName?: string; city?: string }): void {
    const nextName = input.displayName?.trim() || null;
    const nextCity = input.city?.trim() || null;
    if (!nextName && !nextCity) return;
    this.db
      .prepare(
        `UPDATE driver_accounts
         SET display_name = COALESCE(?, display_name),
             city = COALESCE(?, city)
         WHERE driver_id = ?`,
      )
      .run(nextName, nextCity, driverId);
  }

  purgeExpiredSessions(nowMs: number = Date.now()): number {
    const nowIso = new Date(nowMs).toISOString();
    const d1 = Number(
      this.db.prepare(`DELETE FROM driver_sessions WHERE expires_at_iso <= ?`).run(nowIso).changes,
    );
    const d2 = Number(
      this.db.prepare(`DELETE FROM reviewer_sessions WHERE expires_at_iso <= ?`).run(nowIso)
        .changes,
    );
    const d3 = Number(
      this.db.prepare(`DELETE FROM passenger_sessions WHERE expires_at_iso <= ?`).run(nowIso)
        .changes,
    );
    const d4 = Number(
      this.db.prepare(`DELETE FROM driver_trusted_devices WHERE expires_at_iso <= ?`).run(nowIso)
        .changes,
    );
    const d5 = Number(
      this.db.prepare(`DELETE FROM driver_twofa_challenges WHERE expires_at_iso <= ?`).run(nowIso)
        .changes,
    );
    return d1 + d2 + d3 + d4 + d5;
  }

  createSession(
    driverId: string,
    rememberMe = true,
    nowMs: number = Date.now(),
  ): { rawToken: string; maxAgeSeconds: number } {
    this.purgeExpiredSessions(nowMs);
    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashSessionToken(rawToken);
    const maxAgeSeconds = rememberMe ? 30 * 24 * 3600 : 12 * 3600;
    const createdAtIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + maxAgeSeconds * 1000).toISOString();

    this.db
      .prepare(
        `INSERT INTO driver_sessions (token_hash, driver_id, created_at_iso, expires_at_iso)
         VALUES (?, ?, ?, ?)`,
      )
      .run(tokenHash, driverId, createdAtIso, expiresAtIso);

    return { rawToken, maxAgeSeconds };
  }

  verifySessionFromCookieHeader(
    cookieHeader: string | undefined,
    nowMs: number = Date.now(),
  ): AuthenticatedDriver | null {
    const cookies = parseCookieHeader(cookieHeader);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    if (!rawToken) return null;

    const nowIso = new Date(nowMs).toISOString();
    const tokenHash = hashSessionToken(rawToken);
    const row = this.db
      .prepare(
        `SELECT a.driver_id, a.email, a.display_name, a.city
         FROM driver_sessions s
         JOIN driver_accounts a ON a.driver_id = s.driver_id
         WHERE s.token_hash = ? AND s.expires_at_iso > ?`,
      )
      .get(tokenHash, nowIso) as
      | { driver_id: string; email: string; display_name: string; city: string }
      | undefined;

    if (!row) return null;
    return {
      driverId: row.driver_id,
      email: row.email,
      displayName: row.display_name,
      city: row.city,
    };
  }

  revokeSessionFromCookieHeader(cookieHeader: string | undefined): void {
    const cookies = parseCookieHeader(cookieHeader);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    if (!rawToken) return;
    const tokenHash = hashSessionToken(rawToken);
    this.db.prepare(`DELETE FROM driver_sessions WHERE token_hash = ?`).run(tokenHash);
  }

  listAccounts(): StoredDriverAccount[] {
    const rows = this.db
      .prepare(
        `SELECT driver_id, email, display_name, city, pix_key, public_slug
         FROM driver_accounts ORDER BY created_at_iso ASC`,
      )
      .all() as Array<{
      driver_id: string;
      email: string;
      display_name: string;
      city: string;
      pix_key: string | null;
      public_slug: string | null;
    }>;

    return rows.map((r) => ({
      driverId: r.driver_id,
      email: r.email,
      displayName: r.display_name,
      city: r.city,
      pixKey: this.decodeFieldSecret(r.pix_key, `driver_accounts:pix_key:${r.driver_id}`),
      publicSlug: r.public_slug ?? undefined,
    }));
  }

  getPublicSlug(driverId: string): string | null {
    const row = this.db
      .prepare(`SELECT public_slug FROM driver_accounts WHERE driver_id = ?`)
      .get(driverId) as { public_slug: string | null } | undefined;
    return row?.public_slug ?? null;
  }

  getFinanceCloudSyncEnabled(driverId: string): boolean {
    const row = this.db
      .prepare(`SELECT finance_cloud_sync_enabled FROM driver_accounts WHERE driver_id = ?`)
      .get(driverId) as { finance_cloud_sync_enabled: number | null } | undefined;
    return Number(row?.finance_cloud_sync_enabled ?? 0) === 1;
  }

  setFinanceCloudSyncEnabled(driverId: string, enabled: boolean): void {
    this.db
      .prepare(`UPDATE driver_accounts SET finance_cloud_sync_enabled = ? WHERE driver_id = ?`)
      .run(enabled ? 1 : 0, driverId);
  }

  resolveDriverIdBySlugOrId(identifier: string): string | null {
    const clean = identifier.trim();
    if (!clean) return null;
    const byId = this.db
      .prepare(`SELECT driver_id FROM driver_accounts WHERE driver_id = ?`)
      .get(clean) as { driver_id: string } | undefined;
    if (byId) return byId.driver_id;
    const bySlug = this.db
      .prepare(`SELECT driver_id FROM driver_accounts WHERE public_slug = ?`)
      .get(clean.toLowerCase()) as { driver_id: string } | undefined;
    return bySlug?.driver_id ?? null;
  }

  updatePublicSlug(
    driverId: string,
    rawSlug: string | null | undefined,
  ):
    | { ok: true; publicSlug: string | null }
    | { ok: false; status: number; error: string } {
    const trimmed = typeof rawSlug === "string" ? rawSlug.trim() : "";
    if (!trimmed) {
      this.db
        .prepare(`UPDATE driver_accounts SET public_slug = NULL WHERE driver_id = ?`)
        .run(driverId);
      return { ok: true, publicSlug: null };
    }

    const validated = validateAndNormalizePublicSlug(trimmed);
    if (!validated.ok) {
      return { ok: false, status: 400, error: validated.error };
    }
    const slug = validated.slug;

    // Prevent claiming another driver's permanent driverId or existing custom slug
    const conflict = this.db
      .prepare(
        `SELECT driver_id FROM driver_accounts
         WHERE (public_slug = ? OR driver_id = ?) AND driver_id <> ?`,
      )
      .get(slug, slug, driverId) as { driver_id: string } | undefined;
    if (conflict) {
      return {
        ok: false,
        status: 409,
        error: `O link '/book/${slug}' já está em uso por outro motorista. Tente outro apelido.`,
      };
    }

    try {
      this.db
        .prepare(`UPDATE driver_accounts SET public_slug = ? WHERE driver_id = ?`)
        .run(slug, driverId);
      return { ok: true, publicSlug: slug };
    } catch {
      return {
        ok: false,
        status: 409,
        error: `O link '/book/${slug}' já está em uso por outro motorista.`,
      };
    }
  }

  getPixConfig(driverId: string): DriverPixAccountConfig | undefined {
    const row = this.db
      .prepare(`SELECT display_name, city, pix_key FROM driver_accounts WHERE driver_id = ?`)
      .get(driverId) as { display_name: string; city: string; pix_key: string | null } | undefined;

    const plainPix = this.decodeFieldSecret(
      row?.pix_key ?? null,
      `driver_accounts:pix_key:${driverId}`,
    );
    if (!row || !plainPix) return undefined;
    return {
      pixKey: plainPix,
      merchantName: row.display_name,
      merchantCity: row.city,
    };
  }

  getDirectPaymentConfig(driverId: string): DriverPixAccountConfig | undefined {
    const row = this.db
      .prepare(
        `SELECT display_name, city, pix_key, payment_link_enc, payment_link_provider,
                tap_to_pay_enabled, cash_enabled
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          display_name: string;
          city: string;
          pix_key: string | null;
          payment_link_enc: string | null;
          payment_link_provider: string | null;
          tap_to_pay_enabled: number;
          cash_enabled: number;
        }
      | undefined;

    if (!row) return undefined;
    const plainPix =
      this.decodeFieldSecret(row.pix_key, `driver_accounts:pix_key:${driverId}`) ?? "";
    const plainLink = this.decodeFieldSecret(
      row.payment_link_enc,
      `driver_accounts:payment_link_enc:${driverId}`,
    );
    const tapToPayEnabled = row.tap_to_pay_enabled === 1;
    const cashEnabled = row.cash_enabled === 1;
    if (!plainPix && !plainLink && !tapToPayEnabled && !cashEnabled) {
      return undefined;
    }
    return {
      pixKey: plainPix,
      merchantName: row.display_name,
      merchantCity: row.city,
      paymentLinkUrl: plainLink,
      paymentLinkProviderLabel: row.payment_link_provider ?? undefined,
      tapToPayEnabled,
      cashEnabled,
    };
  }

  getDriverDirectPaymentSummary(driverId: string): {
    hasPixKey: boolean;
    hasPaymentLink: boolean;
    paymentLinkProviderLabel?: string;
    paymentLinkHost?: string;
    tapToPayEnabled: boolean;
    cashEnabled: boolean;
  } {
    const cfg = this.getDirectPaymentConfig(driverId);
    let paymentLinkHost: string | undefined;
    if (cfg?.paymentLinkUrl) {
      try {
        paymentLinkHost = new URL(cfg.paymentLinkUrl).hostname;
      } catch {
        paymentLinkHost = undefined;
      }
    }
    return {
      hasPixKey: Boolean(cfg?.pixKey),
      hasPaymentLink: Boolean(cfg?.paymentLinkUrl),
      paymentLinkProviderLabel: cfg?.paymentLinkProviderLabel,
      paymentLinkHost,
      tapToPayEnabled: Boolean(cfg?.tapToPayEnabled),
      cashEnabled: Boolean(cfg?.cashEnabled),
    };
  }

  updateDirectPaymentOptions(
    driverId: string,
    input: {
      tapToPayEnabled?: boolean;
      cashEnabled?: boolean;
      paymentLinkUrl?: string;
      paymentLinkProviderLabel?: string;
    },
  ): void {
    const sets: string[] = [];
    const params: Array<string | number | null> = [];
    if (typeof input.tapToPayEnabled === "boolean") {
      sets.push("tap_to_pay_enabled = ?");
      params.push(input.tapToPayEnabled ? 1 : 0);
    }
    if (typeof input.cashEnabled === "boolean") {
      sets.push("cash_enabled = ?");
      params.push(input.cashEnabled ? 1 : 0);
    }
    if (input.paymentLinkUrl !== undefined) {
      const cleaned = input.paymentLinkUrl.trim();
      if (!cleaned) {
        sets.push("payment_link_enc = NULL", "payment_link_provider = NULL");
      } else {
        sets.push("payment_link_enc = ?", "payment_link_provider = ?");
        params.push(
          this.encodeFieldSecret(cleaned, `driver_accounts:payment_link_enc:${driverId}`),
          input.paymentLinkProviderLabel?.trim().slice(0, 64) || null,
        );
      }
    }
    if (sets.length === 0) return;
    params.push(driverId);
    this.db.prepare(`UPDATE driver_accounts SET ${sets.join(", ")} WHERE driver_id = ?`).run(...params);
  }

  updatePixKey(driverId: string, pixKey: string): void {
    const cleaned = pixKey.trim() || null;
    const stored = cleaned
      ? this.encodeFieldSecret(cleaned, `driver_accounts:pix_key:${driverId}`)
      : null;
    this.db
      .prepare(`UPDATE driver_accounts SET pix_key = ? WHERE driver_id = ?`)
      .run(stored, driverId);
  }

  getPixApiConfig(driverId: string): DriverPixApiConfig | undefined {
    const base = this.getPixConfig(driverId);
    if (!base) return undefined;
    const row = this.db
      .prepare(
        `SELECT provider, api_base_url, api_token FROM driver_pix_api_configs WHERE driver_id = ?`,
      )
      .get(driverId) as
      | { provider: PixApiProviderKind; api_base_url: string | null; api_token: string | null }
      | undefined;

    if (!row) {
      return { ...base, provider: "bcb_simulator" };
    }
    const decryptedToken = this.decodeFieldSecret(
      row.api_token,
      `driver_pix_api_configs:api_token:${driverId}`,
    );
    return {
      ...base,
      provider: row.provider,
      apiBaseUrl: row.api_base_url ?? undefined,
      apiToken: decryptedToken,
    };
  }

  updatePixApiConfig(
    driverId: string,
    input: { provider: PixApiProviderKind; apiBaseUrl?: string; apiToken?: string },
  ): void {
    const now = new Date().toISOString();
    const rawToken = input.apiToken?.trim() || null;
    const storedToken = rawToken
      ? this.encodeFieldSecret(rawToken, `driver_pix_api_configs:api_token:${driverId}`)
      : null;
    this.db
      .prepare(
        `INSERT INTO driver_pix_api_configs (driver_id, provider, api_base_url, api_token, updated_at_iso)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(driver_id) DO UPDATE SET
           provider = excluded.provider,
           api_base_url = excluded.api_base_url,
           api_token = CASE WHEN excluded.api_token IS NOT NULL AND excluded.api_token != '' THEN excluded.api_token ELSE driver_pix_api_configs.api_token END,
           updated_at_iso = excluded.updated_at_iso`,
      )
      .run(
        driverId,
        input.provider,
        input.apiBaseUrl?.trim() || null,
        storedToken,
        now,
      );
  }

  getDriverByokGatewayConfig(driverId: string): DriverByokCardGatewayConfig | undefined {
    const row = this.db
      .prepare(
        `SELECT provider, secret_key_enc, webhook_secret_enc, enabled
         FROM driver_payment_gateways WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          provider: ByokCardGatewayProvider;
          secret_key_enc: string | null;
          webhook_secret_enc: string | null;
          enabled: number;
        }
      | undefined;
    if (!row) return undefined;
    return {
      provider: row.provider,
      secretKey: this.decodeFieldSecret(
        row.secret_key_enc,
        `driver_payment_gateways:secret_key:${driverId}`,
      ),
      webhookSecret: this.decodeFieldSecret(
        row.webhook_secret_enc,
        `driver_payment_gateways:webhook_secret:${driverId}`,
      ),
      enabled: row.enabled === 1,
    };
  }

  getDriverByokGatewaySummary(driverId: string): {
    enabled: boolean;
    provider?: ByokCardGatewayProvider;
    hasSecretKey: boolean;
    hasWebhookSecret: boolean;
    ready: boolean;
    updatedAtIso?: string;
  } {
    const row = this.db
      .prepare(
        `SELECT provider, secret_key_enc, webhook_secret_enc, enabled, updated_at_iso
         FROM driver_payment_gateways WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          provider: ByokCardGatewayProvider;
          secret_key_enc: string | null;
          webhook_secret_enc: string | null;
          enabled: number;
          updated_at_iso: string;
        }
      | undefined;
    if (!row) {
      return { enabled: false, hasSecretKey: false, hasWebhookSecret: false, ready: false };
    }
    const hasSecretKey = Boolean(row.secret_key_enc);
    const hasWebhookSecret = Boolean(row.webhook_secret_enc);
    const enabled = row.enabled === 1;
    const ready =
      enabled &&
      (row.provider === "byok_simulator"
        ? hasWebhookSecret
        : hasSecretKey && hasWebhookSecret);
    return {
      enabled,
      provider: row.provider,
      hasSecretKey,
      hasWebhookSecret,
      ready,
      updatedAtIso: row.updated_at_iso,
    };
  }

  updateDriverByokGatewayConfig(
    driverId: string,
    input: {
      provider: ByokCardGatewayProvider;
      enabled: boolean;
      secretKey?: string;
      webhookSecret?: string;
      clearSecrets?: boolean;
    },
  ): void {
    const now = new Date().toISOString();
    if (input.clearSecrets) {
      this.db.prepare(`DELETE FROM driver_payment_gateways WHERE driver_id = ?`).run(driverId);
      return;
    }
    const storedSecret = input.secretKey?.trim()
      ? this.encodeFieldSecret(
          input.secretKey.trim(),
          `driver_payment_gateways:secret_key:${driverId}`,
        )
      : null;
    const storedWebhook = input.webhookSecret?.trim()
      ? this.encodeFieldSecret(
          input.webhookSecret.trim(),
          `driver_payment_gateways:webhook_secret:${driverId}`,
        )
      : null;
    this.db
      .prepare(
        `INSERT INTO driver_payment_gateways (
           driver_id, provider, secret_key_enc, webhook_secret_enc, enabled, updated_at_iso
         ) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(driver_id) DO UPDATE SET
           provider = excluded.provider,
           enabled = excluded.enabled,
           secret_key_enc = CASE WHEN excluded.secret_key_enc IS NOT NULL AND excluded.secret_key_enc != '' THEN excluded.secret_key_enc ELSE driver_payment_gateways.secret_key_enc END,
           webhook_secret_enc = CASE WHEN excluded.webhook_secret_enc IS NOT NULL AND excluded.webhook_secret_enc != '' THEN excluded.webhook_secret_enc ELSE driver_payment_gateways.webhook_secret_enc END,
           updated_at_iso = excluded.updated_at_iso`,
      )
      .run(
        driverId,
        input.provider,
        storedSecret,
        storedWebhook,
        input.enabled ? 1 : 0,
        now,
      );
  }

  // ------------------------------------------------------------------
  // Driver KYC / CNH EAR Verification & Ephemeral Document Tracking
  // ------------------------------------------------------------------
  ensureVerificationRecord(
    driverId: string,
    initialStatus: DriverVerificationStatus = "PENDING_DOCUMENTS",
    nowIso: string = new Date().toISOString(),
  ): DriverVerificationRecord {
    const existing = this.db
      .prepare(`SELECT * FROM driver_verifications WHERE driver_id = ?`)
      .get(driverId) as unknown as VerificationRow | undefined;
    if (existing) return rowToVerification(existing);

    const confirmed = initialStatus === "APPROVED" ? 1 : 0;
    this.db
      .prepare(
        `INSERT INTO driver_verifications (
          driver_id, status, ear_confirmed, crlv_confirmed, app_insurance_confirmed, updated_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(driverId, initialStatus, confirmed, confirmed, confirmed, nowIso);

    const inserted = this.db
      .prepare(`SELECT * FROM driver_verifications WHERE driver_id = ?`)
      .get(driverId) as unknown as VerificationRow;
    return rowToVerification(inserted);
  }

  getVerificationRecord(driverId: string): DriverVerificationRecord | undefined {
    const row = this.db
      .prepare(`SELECT * FROM driver_verifications WHERE driver_id = ?`)
      .get(driverId) as unknown as VerificationRow | undefined;
    return row ? rowToVerification(row) : undefined;
  }

  getMissingRequiredKycKinds(
    driverId: string,
    requiredKinds: ReadonlyArray<KycDocumentKind> = ["cnh_ear", "vehicle_crlv"],
  ): KycDocumentKind[] {
    const activeKinds = new Set(this.listVerificationDocs(driverId, true).map((d) => d.kind));
    const missing: KycDocumentKind[] = [];
    for (const kind of requiredKinds) {
      if (!activeKinds.has(kind)) missing.push(kind);
    }
    return missing;
  }

  attachVerificationDoc(input: {
    docId: string;
    driverId: string;
    kind: KycDocumentKind;
    mimeType: "application/pdf" | "image/jpeg" | "image/png";
    byteSize: number;
    sha256: string;
    uploadedAtIso?: string;
    requiredKinds?: ReadonlyArray<KycDocumentKind>;
  }): {
    doc: KycDocumentMetadata;
    verification: DriverVerificationRecord;
    replacedDocIds: string[];
    missingRequiredKinds: KycDocumentKind[];
    readyForReview: boolean;
  } {
    const now = input.uploadedAtIso ?? new Date().toISOString();
    this.ensureVerificationRecord(input.driverId, "PENDING_DOCUMENTS", now);

    // Replace any previous active document of the same kind (prevents unbounded vault growth)
    const previousSameKind = this.db
      .prepare(
        `SELECT doc_id FROM driver_verification_docs
         WHERE driver_id = ? AND kind = ? AND purged_at_iso IS NULL`,
      )
      .all(input.driverId, input.kind) as Array<{ doc_id: string }>;
    const replacedDocIds = previousSameKind.map((r) => r.doc_id);
    if (replacedDocIds.length > 0) {
      this.db
        .prepare(
          `UPDATE driver_verification_docs
           SET purged_at_iso = ?
           WHERE driver_id = ? AND kind = ? AND purged_at_iso IS NULL`,
        )
        .run(now, input.driverId, input.kind);
    }

    this.db
      .prepare(
        `INSERT INTO driver_verification_docs (
          doc_id, driver_id, kind, mime_type, byte_size, sha256, uploaded_at_iso, purged_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .run(
        input.docId,
        input.driverId,
        input.kind,
        input.mimeType,
        input.byteSize,
        input.sha256,
        now,
      );

    // Role-aware doc gate: transition to UNDER_REVIEW once all required kinds for this account's roles are uploaded
    const missingRequiredKinds = this.getMissingRequiredKycKinds(
      input.driverId,
      input.requiredKinds,
    );
    const readyForReview = missingRequiredKinds.length === 0;
    const current = this.getVerificationRecord(input.driverId)!;
    if (
      readyForReview &&
      (current.status === "PENDING_DOCUMENTS" ||
        current.status === "REJECTED" ||
        current.status === "SUSPENDED")
    ) {
      this.db
        .prepare(
          `UPDATE driver_verifications
           SET status = 'UNDER_REVIEW',
               submitted_at_iso = ?,
               reviewer_note = NULL,
               updated_at_iso = ?
           WHERE driver_id = ?`,
        )
        .run(now, now, input.driverId);
    } else {
      this.db
        .prepare(`UPDATE driver_verifications SET updated_at_iso = ? WHERE driver_id = ?`)
        .run(now, input.driverId);
    }

    const docRow = this.db
      .prepare(`SELECT * FROM driver_verification_docs WHERE doc_id = ?`)
      .get(input.docId) as unknown as VerificationDocRow;
    const verRow = this.db
      .prepare(`SELECT * FROM driver_verifications WHERE driver_id = ?`)
      .get(input.driverId) as unknown as VerificationRow;
    return {
      doc: rowToDocMeta(docRow),
      verification: rowToVerification(verRow),
      replacedDocIds,
      missingRequiredKinds,
      readyForReview,
    };
  }

  listVerificationDocs(driverId: string, onlyActive = true): KycDocumentMetadata[] {
    const sql = onlyActive
      ? `SELECT * FROM driver_verification_docs WHERE driver_id = ? AND purged_at_iso IS NULL ORDER BY uploaded_at_iso DESC`
      : `SELECT * FROM driver_verification_docs WHERE driver_id = ? ORDER BY uploaded_at_iso DESC`;
    const rows = this.db.prepare(sql).all(driverId) as unknown as VerificationDocRow[];
    return rows.map(rowToDocMeta);
  }

  getVerificationDoc(driverId: string, docId: string): KycDocumentMetadata | undefined {
    const row = this.db
      .prepare(
        `SELECT * FROM driver_verification_docs
         WHERE driver_id = ? AND doc_id = ? AND purged_at_iso IS NULL`,
      )
      .get(driverId, docId) as unknown as VerificationDocRow | undefined;
    return row ? rowToDocMeta(row) : undefined;
  }

  markDriverDocsPurged(
    driverId: string,
    nowIso: string = new Date().toISOString(),
    kinds?: KycDocumentKind[],
  ): string[] {
    const activeDocs = this.listVerificationDocs(driverId, true);
    const kindFilter = kinds && kinds.length > 0 ? new Set(kinds) : null;
    const targetDocs = kindFilter ? activeDocs.filter((d) => kindFilter.has(d.kind)) : activeDocs;
    if (targetDocs.length === 0) return [];

    if (!kindFilter) {
      this.db
        .prepare(
          `UPDATE driver_verification_docs
           SET purged_at_iso = ?
           WHERE driver_id = ? AND purged_at_iso IS NULL`,
        )
        .run(nowIso, driverId);
      this.db
        .prepare(
          `UPDATE driver_verifications
           SET docs_purged_at_iso = ?, updated_at_iso = ?
           WHERE driver_id = ?`,
        )
        .run(nowIso, nowIso, driverId);
    } else {
      const stmt = this.db.prepare(
        `UPDATE driver_verification_docs
         SET purged_at_iso = ?
         WHERE driver_id = ? AND doc_id = ? AND purged_at_iso IS NULL`,
      );
      for (const doc of targetDocs) {
        stmt.run(nowIso, driverId, doc.docId);
      }
      this.db
        .prepare(`UPDATE driver_verifications SET updated_at_iso = ? WHERE driver_id = ?`)
        .run(nowIso, driverId);
    }
    return targetDocs.map((d) => d.docId);
  }

  /**
   * Synchronizes SQLite metadata after the encrypted KYC vault purges expired (>7d) files.
   * Marks purged docIds and downgrades stale UNDER_REVIEW drivers missing required docs to PENDING_DOCUMENTS.
   */
  reconcilePurgedDocsFromVault(
    purgedDocIds: string[],
    nowIso: string = new Date().toISOString(),
  ): { reconciledDocs: number; downgradedDrivers: string[] } {
    if (purgedDocIds.length === 0) {
      return { reconciledDocs: 0, downgradedDrivers: [] };
    }
    const affectedDrivers = new Set<string>();
    let reconciledDocs = 0;

    const findStmt = this.db.prepare(
      `SELECT driver_id FROM driver_verification_docs WHERE doc_id = ? AND purged_at_iso IS NULL`,
    );
    const updStmt = this.db.prepare(
      `UPDATE driver_verification_docs SET purged_at_iso = ? WHERE doc_id = ? AND purged_at_iso IS NULL`,
    );

    for (const docId of purgedDocIds) {
      const row = findStmt.get(docId) as { driver_id: string } | undefined;
      if (row) {
        updStmt.run(nowIso, docId);
        affectedDrivers.add(row.driver_id);
        reconciledDocs += 1;
      }
    }

    const downgradedDrivers: string[] = [];
    for (const driverId of affectedDrivers) {
      const ver = this.getVerificationRecord(driverId);
      if (ver && ver.status === "UNDER_REVIEW") {
        const missing = this.getMissingRequiredKycKinds(driverId);
        if (missing.length > 0) {
          this.db
            .prepare(
              `UPDATE driver_verifications
               SET status = 'PENDING_DOCUMENTS',
                   reviewer_note = COALESCE(reviewer_note, 'Documentos expiraram após 7 dias por segurança LGPD — envie novamente para concluir a revisão.'),
                   updated_at_iso = ?
               WHERE driver_id = ?`,
            )
            .run(nowIso, driverId);
          downgradedDrivers.push(driverId);
        }
      }
    }

    return { reconciledDocs, downgradedDrivers };
  }

  decideVerification(input: {
    driverId: string;
    status: "APPROVED" | "REJECTED" | "SUSPENDED";
    earConfirmed: boolean;
    crlvConfirmed?: boolean;
    appInsuranceConfirmed: boolean;
    cnhCategory?: CnhCategory;
    cnhExpiresAtIso?: string;
    crlvExerciseYear?: number;
    crlvExpiresAtIso?: string;
    verificationMethod?: KycVerificationMethod;
    reviewerNote?: string;
    nowIso?: string;
  }): DriverVerificationRecord {
    const now = input.nowIso ?? new Date().toISOString();
    this.ensureVerificationRecord(input.driverId, "PENDING_DOCUMENTS", now);

    this.db
      .prepare(
        `UPDATE driver_verifications
         SET status = ?,
             ear_confirmed = ?,
             crlv_confirmed = ?,
             app_insurance_confirmed = ?,
             cnh_category = COALESCE(?, cnh_category),
             cnh_expires_at_iso = COALESCE(?, cnh_expires_at_iso),
             crlv_exercise_year = COALESCE(?, crlv_exercise_year),
             crlv_expires_at_iso = COALESCE(?, crlv_expires_at_iso),
             verification_method = COALESCE(?, verification_method),
             reviewer_note = ?,
             reviewed_at_iso = ?,
             updated_at_iso = ?
         WHERE driver_id = ?`,
      )
      .run(
        input.status,
        input.earConfirmed ? 1 : 0,
        input.crlvConfirmed ? 1 : 0,
        input.appInsuranceConfirmed ? 1 : 0,
        input.cnhCategory ?? null,
        input.cnhExpiresAtIso ?? null,
        input.crlvExerciseYear ?? null,
        input.crlvExpiresAtIso ?? null,
        input.verificationMethod ?? "cdt_vio_manual",
        input.reviewerNote ?? null,
        now,
        now,
        input.driverId,
      );

    const row = this.db
      .prepare(`SELECT * FROM driver_verifications WHERE driver_id = ?`)
      .get(input.driverId) as unknown as VerificationRow;
    return rowToVerification(row);
  }

  listExpiredApprovedDriverIds(nowMs: number = Date.now()): string[] {
    const nowIso = new Date(nowMs).toISOString();
    const rows = this.db
      .prepare(
        `SELECT driver_id FROM driver_verifications
         WHERE status = 'APPROVED'
           AND (
             (cnh_expires_at_iso IS NOT NULL AND cnh_expires_at_iso <= ?)
             OR (crlv_expires_at_iso IS NOT NULL AND crlv_expires_at_iso <= ?)
           )`,
      )
      .all(nowIso, nowIso) as Array<{ driver_id: string }>;
    return rows.map((r) => r.driver_id);
  }

  suspendIfCnhExpired(driverId: string, nowMs: number = Date.now()): boolean {
    const rec = this.getVerificationRecord(driverId);
    if (!rec || rec.status !== "APPROVED") {
      return false;
    }
    const cnhExpMs = rec.cnhExpiresAtIso ? Date.parse(rec.cnhExpiresAtIso) : Number.NaN;
    const crlvExpMs = rec.crlvExpiresAtIso ? Date.parse(rec.crlvExpiresAtIso) : Number.NaN;
    const cnhExpired = Number.isFinite(cnhExpMs) && cnhExpMs <= nowMs;
    const crlvExpired = Number.isFinite(crlvExpMs) && crlvExpMs <= nowMs;
    if (!cnhExpired && !crlvExpired) {
      return false;
    }
    const nowIso = new Date(nowMs).toISOString();
    const note = cnhExpired
      ? "CNH vencida — envie a CNH Digital renovada com EAR (e CRLV-e em dia) para reativar."
      : "CRLV do veículo vencido — envie o CRLV-e atualizado (junto com a CNH Digital) para reativar.";
    this.db
      .prepare(
        `UPDATE driver_verifications
         SET status = 'SUSPENDED',
             reviewer_note = ?,
             updated_at_iso = ?
         WHERE driver_id = ?`,
      )
      .run(note, nowIso, driverId);
    return true;
  }

  listVerificationQueue(
    resolveRequiredKinds?: (driverId: string) => ReadonlyArray<KycDocumentKind>,
  ): VerificationQueueItem[] {
    const accounts = this.listAccounts();
    return accounts.map((acc) => {
      const verification = this.ensureVerificationRecord(acc.driverId, "PENDING_DOCUMENTS");
      const activeDocuments = this.listVerificationDocs(acc.driverId, true);
      const requiredKinds = resolveRequiredKinds
        ? resolveRequiredKinds(acc.driverId)
        : undefined;
      const missingRequiredKinds = this.getMissingRequiredKycKinds(acc.driverId, requiredKinds);
      const vehicle = this.getVehicleInfo(acc.driverId);
      return {
        driverId: acc.driverId,
        displayName: acc.displayName,
        email: acc.email,
        city: acc.city,
        vehicle,
        verification,
        activeDocuments,
        missingRequiredKinds,
      };
    });
  }

  // ------------------------------------------------------------------
  // Isolated Reviewer Sessions (never shared with driver sessions!)
  // ------------------------------------------------------------------
  createReviewerSession(
    maxAgeSeconds = 8 * 3600,
    nowMs: number = Date.now(),
  ): { rawToken: string; maxAgeSeconds: number } {
    this.purgeExpiredSessions(nowMs);
    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashSessionToken(rawToken);
    const createdAtIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + maxAgeSeconds * 1000).toISOString();
    this.db
      .prepare(
        `INSERT INTO reviewer_sessions (token_hash, created_at_iso, expires_at_iso)
         VALUES (?, ?, ?)`,
      )
      .run(tokenHash, createdAtIso, expiresAtIso);
    return { rawToken, maxAgeSeconds };
  }

  verifyReviewerSessionFromCookieHeader(
    cookieHeader: string | undefined,
    nowMs: number = Date.now(),
  ): boolean {
    const cookies = parseCookieHeader(cookieHeader);
    const rawToken = cookies[REVIEWER_SESSION_COOKIE_NAME];
    if (!rawToken) return false;
    const nowIso = new Date(nowMs).toISOString();
    const tokenHash = hashSessionToken(rawToken);
    const row = this.db
      .prepare(`SELECT token_hash FROM reviewer_sessions WHERE token_hash = ? AND expires_at_iso > ?`)
      .get(tokenHash, nowIso);
    return Boolean(row);
  }

  revokeReviewerSessionFromCookieHeader(cookieHeader: string | undefined): void {
    const cookies = parseCookieHeader(cookieHeader);
    const rawToken = cookies[REVIEWER_SESSION_COOKIE_NAME];
    if (!rawToken) return;
    const tokenHash = hashSessionToken(rawToken);
    this.db.prepare(`DELETE FROM reviewer_sessions WHERE token_hash = ?`).run(tokenHash);
  }

  // ------------------------------------------------------------------
  // Driver Email & WhatsApp Dispatch Alert Preferences (encrypted at rest!)
  // ------------------------------------------------------------------
  private getAccountEmail(driverId: string): string | undefined {
    const row = this.db
      .prepare(`SELECT email FROM driver_accounts WHERE driver_id = ?`)
      .get(driverId) as { email: string } | undefined;
    return row?.email ? row.email.trim().toLowerCase() : undefined;
  }

  private decodeAlertPrefRow(row: {
    driver_id: string;
    whatsapp_e164_enc: string | null;
    whatsapp_alerts_enabled: number;
    alert_email_enc: string | null;
    email_alerts_enabled: number;
    alert_radius_km: number;
    alert_from_base_when_offline: number;
    min_alert_cooldown_sec: number;
    alert_on_model_match_scope?: string | null;
    watch_center_enabled?: number | null;
    watch_center_lat?: number | null;
    watch_center_lng?: number | null;
    watch_center_label?: string | null;
    watch_center_radius_km?: number | null;
    updated_at_iso: string;
    account_email?: string | null;
  }): DriverAlertPreferences {
    const plainPhone = this.decodeFieldSecret(
      row.whatsapp_e164_enc,
      `driver_alert_prefs:whatsapp_e164_enc:${row.driver_id}`,
    );
    const customAlertEmail = this.decodeFieldSecret(
      row.alert_email_enc,
      `driver_alert_prefs:alert_email_enc:${row.driver_id}`,
    );
    const accountEmail = row.account_email
      ? row.account_email.trim().toLowerCase()
      : this.getAccountEmail(row.driver_id);
    const effectiveEmail = customAlertEmail || accountEmail || undefined;
    const scopeRaw = row.alert_on_model_match_scope;
    const alertOnModelMatchScope: ModelMatchAlertScope =
      scopeRaw === "anywhere" || scopeRaw === "state" ? scopeRaw : "off";
    const watchLat =
      row.watch_center_lat !== null &&
      row.watch_center_lat !== undefined &&
      Number.isFinite(Number(row.watch_center_lat))
        ? Number(row.watch_center_lat)
        : undefined;
    const watchLng =
      row.watch_center_lng !== null &&
      row.watch_center_lng !== undefined &&
      Number.isFinite(Number(row.watch_center_lng))
        ? Number(row.watch_center_lng)
        : undefined;
    const watchEnabled =
      row.watch_center_enabled === 1 && watchLat !== undefined && watchLng !== undefined;
    const watchRadiusKm =
      row.watch_center_radius_km !== null &&
      row.watch_center_radius_km !== undefined &&
      Number.isFinite(Number(row.watch_center_radius_km))
        ? Math.max(1, Math.min(80, Number(row.watch_center_radius_km)))
        : Math.max(1, Math.min(80, Number(row.alert_radius_km) || 15));
    return {
      driverId: row.driver_id,
      whatsappE164: plainPhone || undefined,
      whatsappMasked: maskPhoneE164(plainPhone || undefined),
      whatsappAlertsEnabled: row.whatsapp_alerts_enabled === 1,
      alertEmail: effectiveEmail,
      alertEmailMasked: maskEmailAddress(effectiveEmail),
      customAlertEmail: customAlertEmail || undefined,
      emailAlertsEnabled: row.email_alerts_enabled === 1,
      alertRadiusKm: Number(row.alert_radius_km) || 10,
      alertFromBaseWhenOffline: row.alert_from_base_when_offline === 1,
      minAlertCooldownSec: Number.isFinite(Number(row.min_alert_cooldown_sec))
        ? Math.max(0, Number(row.min_alert_cooldown_sec))
        : 60,
      alertOnModelMatchScope,
      watchCenterEnabled: watchEnabled,
      watchCenterLat: watchLat,
      watchCenterLng: watchLng,
      watchCenterLabel: row.watch_center_label?.trim() || undefined,
      watchCenterRadiusKm: watchRadiusKm,
      updatedAtIso: row.updated_at_iso,
    };
  }

  getDriverAlertPrefs(driverId: string): DriverAlertPreferences {
    const accountEmail = this.getAccountEmail(driverId);
    const row = this.db
      .prepare(
        `SELECT driver_id, whatsapp_e164_enc, whatsapp_alerts_enabled,
                alert_email_enc, email_alerts_enabled, alert_radius_km,
                alert_from_base_when_offline, min_alert_cooldown_sec,
                alert_on_model_match_scope,
                watch_center_enabled, watch_center_lat, watch_center_lng,
                watch_center_label, watch_center_radius_km,
                updated_at_iso
         FROM driver_alert_prefs WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          driver_id: string;
          whatsapp_e164_enc: string | null;
          whatsapp_alerts_enabled: number;
          alert_email_enc: string | null;
          email_alerts_enabled: number;
          alert_radius_km: number;
          alert_from_base_when_offline: number;
          min_alert_cooldown_sec: number;
          alert_on_model_match_scope: string | null;
          watch_center_enabled: number | null;
          watch_center_lat: number | null;
          watch_center_lng: number | null;
          watch_center_label: string | null;
          watch_center_radius_km: number | null;
          updated_at_iso: string;
        }
      | undefined;

    if (!row) {
      return {
        driverId,
        whatsappAlertsEnabled: false,
        alertEmail: accountEmail,
        alertEmailMasked: maskEmailAddress(accountEmail),
        emailAlertsEnabled: false,
        alertRadiusKm: 10,
        alertFromBaseWhenOffline: true,
        minAlertCooldownSec: 60,
        alertOnModelMatchScope: "off",
        watchCenterEnabled: false,
        watchCenterRadiusKm: 15,
      };
    }
    return this.decodeAlertPrefRow({ ...row, account_email: accountEmail });
  }

  upsertDriverAlertPrefs(
    driverId: string,
    input: UpsertDriverAlertPrefsInput,
    nowIso: string = new Date().toISOString(),
  ): DriverAlertPreferences {
    const existing = this.getDriverAlertPrefs(driverId);
    const accountEmail = this.getAccountEmail(driverId);
    const nextPhone =
      input.whatsappE164 === undefined
        ? existing.whatsappE164
        : input.whatsappE164 === null || input.whatsappE164.trim() === ""
          ? undefined
          : input.whatsappE164.trim();

    const storedPhone = nextPhone
      ? this.encodeFieldSecret(nextPhone, `driver_alert_prefs:whatsapp_e164_enc:${driverId}`)
      : null;

    let nextCustomEmail: string | undefined;
    if (input.alertEmail === undefined) {
      nextCustomEmail = existing.customAlertEmail;
    } else if (input.alertEmail === null || input.alertEmail.trim() === "") {
      nextCustomEmail = undefined;
    } else {
      const cleanedEmail = input.alertEmail.trim().toLowerCase();
      nextCustomEmail = cleanedEmail === accountEmail ? undefined : cleanedEmail;
    }

    const storedEmail = nextCustomEmail
      ? this.encodeFieldSecret(nextCustomEmail, `driver_alert_prefs:alert_email_enc:${driverId}`)
      : null;

    const effectiveEmail = nextCustomEmail || accountEmail;
    const nextWhatsappEnabled = input.whatsappAlertsEnabled ?? existing.whatsappAlertsEnabled;
    const nextEmailEnabled = input.emailAlertsEnabled ?? existing.emailAlertsEnabled;

    const clampedRadiusKm = Math.max(1, Math.min(80, Number(input.alertRadiusKm) || 10));
    const fromBase = input.alertFromBaseWhenOffline ?? existing.alertFromBaseWhenOffline;
    const cooldownSec = Math.max(
      0,
      Math.min(3600, Math.round(input.minAlertCooldownSec ?? existing.minAlertCooldownSec)),
    );
    const nextModelScope: ModelMatchAlertScope =
      input.alertOnModelMatchScope === "anywhere" ||
      input.alertOnModelMatchScope === "state" ||
      input.alertOnModelMatchScope === "off"
        ? input.alertOnModelMatchScope
        : existing.alertOnModelMatchScope;

    const nextWatchLat =
      input.watchCenterLat === undefined
        ? existing.watchCenterLat
        : input.watchCenterLat === null || !Number.isFinite(input.watchCenterLat)
          ? undefined
          : Number(input.watchCenterLat);
    const nextWatchLng =
      input.watchCenterLng === undefined
        ? existing.watchCenterLng
        : input.watchCenterLng === null || !Number.isFinite(input.watchCenterLng)
          ? undefined
          : Number(input.watchCenterLng);
    const nextWatchLabel =
      input.watchCenterLabel === undefined
        ? existing.watchCenterLabel
        : input.watchCenterLabel === null || input.watchCenterLabel.trim() === ""
          ? undefined
          : input.watchCenterLabel.trim().slice(0, 120);
    const nextWatchEnabled =
      (input.watchCenterEnabled ?? existing.watchCenterEnabled) &&
      nextWatchLat !== undefined &&
      nextWatchLng !== undefined;
    const nextWatchRadiusKm = Math.max(
      1,
      Math.min(80, Number(input.watchCenterRadiusKm ?? existing.watchCenterRadiusKm) || 15),
    );

    this.db
      .prepare(
        `INSERT INTO driver_alert_prefs (
           driver_id, whatsapp_e164_enc, whatsapp_alerts_enabled,
           alert_email_enc, email_alerts_enabled, alert_radius_km,
           alert_from_base_when_offline, min_alert_cooldown_sec,
           alert_on_model_match_scope,
           watch_center_enabled, watch_center_lat, watch_center_lng,
           watch_center_label, watch_center_radius_km,
           updated_at_iso
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(driver_id) DO UPDATE SET
           whatsapp_e164_enc = excluded.whatsapp_e164_enc,
           whatsapp_alerts_enabled = excluded.whatsapp_alerts_enabled,
           alert_email_enc = excluded.alert_email_enc,
           email_alerts_enabled = excluded.email_alerts_enabled,
           alert_radius_km = excluded.alert_radius_km,
           alert_from_base_when_offline = excluded.alert_from_base_when_offline,
           min_alert_cooldown_sec = excluded.min_alert_cooldown_sec,
           alert_on_model_match_scope = excluded.alert_on_model_match_scope,
           watch_center_enabled = excluded.watch_center_enabled,
           watch_center_lat = excluded.watch_center_lat,
           watch_center_lng = excluded.watch_center_lng,
           watch_center_label = excluded.watch_center_label,
           watch_center_radius_km = excluded.watch_center_radius_km,
           updated_at_iso = excluded.updated_at_iso`,
      )
      .run(
        driverId,
        storedPhone,
        nextWhatsappEnabled && Boolean(nextPhone) ? 1 : 0,
        storedEmail,
        nextEmailEnabled && Boolean(effectiveEmail) ? 1 : 0,
        clampedRadiusKm,
        fromBase ? 1 : 0,
        cooldownSec,
        nextModelScope,
        nextWatchEnabled ? 1 : 0,
        nextWatchLat ?? null,
        nextWatchLng ?? null,
        nextWatchLabel ?? null,
        nextWatchRadiusKm,
        nowIso,
      );

    return this.getDriverAlertPrefs(driverId);
  }

  listAlertEnabledDrivers(): DriverAlertPreferences[] {
    const rows = this.db
      .prepare(
        `SELECT p.driver_id, p.whatsapp_e164_enc, p.whatsapp_alerts_enabled,
                p.alert_email_enc, p.email_alerts_enabled, p.alert_radius_km,
                p.alert_from_base_when_offline, p.min_alert_cooldown_sec,
                p.alert_on_model_match_scope,
                p.watch_center_enabled, p.watch_center_lat, p.watch_center_lng,
                p.watch_center_label, p.watch_center_radius_km,
                p.updated_at_iso,
                a.email AS account_email
         FROM driver_alert_prefs p
         JOIN driver_accounts a ON a.driver_id = p.driver_id
         WHERE (p.whatsapp_alerts_enabled = 1 AND p.whatsapp_e164_enc IS NOT NULL)
            OR p.email_alerts_enabled = 1`,
      )
      .all() as Array<{
      driver_id: string;
      whatsapp_e164_enc: string | null;
      whatsapp_alerts_enabled: number;
      alert_email_enc: string | null;
      email_alerts_enabled: number;
      alert_radius_km: number;
      alert_from_base_when_offline: number;
      min_alert_cooldown_sec: number;
      alert_on_model_match_scope: string | null;
      watch_center_enabled: number | null;
      watch_center_lat: number | null;
      watch_center_lng: number | null;
      watch_center_label: string | null;
      watch_center_radius_km: number | null;
      updated_at_iso: string;
      account_email: string | null;
    }>;

    return rows
      .map((r) => this.decodeAlertPrefRow(r))
      .filter(
        (p) =>
          Boolean(p.whatsappE164 && p.whatsappAlertsEnabled) ||
          Boolean(p.alertEmail && p.emailAlertsEnabled),
      );
  }

  // ------------------------------------------------------------------
  // Wave 35 — Encrypted Partner Contacts Vault (Manual Handoff Contacts)
  // Stored in auth.sqlite with AES-256-GCM enc:v2 + HKDF + AAD per driver_id,
  // isolated by owner and cascaded automatically on DELETE /api/me/account.
  // ------------------------------------------------------------------
  listPartnerContacts(driverId: string): DriverPartnerContact[] {
    const rows = this.db
      .prepare(
        `SELECT contact_id, driver_id, display_name_enc, phone_e164_enc,
                category, notes_enc, linked_driver_id, created_at_iso, updated_at_iso
         FROM driver_partner_contacts
         WHERE driver_id = ?
         ORDER BY updated_at_iso DESC`,
      )
      .all(driverId) as Array<{
      contact_id: string;
      driver_id: string;
      display_name_enc: string;
      phone_e164_enc: string;
      category: string | null;
      notes_enc: string | null;
      linked_driver_id: string | null;
      created_at_iso: string;
      updated_at_iso: string;
    }>;

    const out: DriverPartnerContact[] = [];
    for (const r of rows) {
      const displayName = this.decodeFieldSecret(
        r.display_name_enc,
        `driver_partner_contacts:display_name_enc:${r.driver_id}`,
      );
      const phoneE164 = this.decodeFieldSecret(
        r.phone_e164_enc,
        `driver_partner_contacts:phone_e164_enc:${r.driver_id}`,
      );
      if (!displayName || !phoneE164) continue;
      const notes = r.notes_enc
        ? this.decodeFieldSecret(
            r.notes_enc,
            `driver_partner_contacts:notes_enc:${r.driver_id}`,
          )
        : undefined;
      out.push({
        contactId: r.contact_id,
        driverId: r.driver_id,
        displayName,
        phoneE164,
        phoneMasked: maskPhoneE164(phoneE164),
        category: r.category ?? undefined,
        notes: notes || undefined,
        linkedDriverId: r.linked_driver_id ?? undefined,
        createdAtIso: r.created_at_iso,
        updatedAtIso: r.updated_at_iso,
      });
    }
    return out;
  }

  getPartnerContact(driverId: string, contactId: string): DriverPartnerContact | null {
    const cleanId = contactId.trim();
    if (!cleanId) return null;
    const found = this.listPartnerContacts(driverId).find((c) => c.contactId === cleanId);
    return found ?? null;
  }

  createPartnerContact(
    driverId: string,
    input: CreateDriverPartnerContactInput,
    nowIso: string = new Date().toISOString(),
  ): DriverPartnerContact {
    const name = input.displayName.trim().slice(0, 80);
    if (name.length < 2) {
      throw new Error("Informe um nome válido para o contato parceiro (mínimo 2 caracteres).");
    }
    const rawPhone = input.phoneE164.trim();
    if (!/^\+?\d{10,15}$/.test(rawPhone)) {
      throw new Error("Número de WhatsApp/telefone do contato inválido.");
    }
    const phone = rawPhone.replace(/^\+/, "");
    const countRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM driver_partner_contacts WHERE driver_id = ?`)
      .get(driverId) as { cnt: number };
    if (Number(countRow?.cnt ?? 0) >= 100) {
      throw new Error("Limite de 100 contatos parceiros atingido. Remova contatos antigos para adicionar novos.");
    }
    const contactId = `pc_${crypto.randomBytes(10).toString("hex")}`;
    const nameEnc = this.encodeFieldSecret(
      name,
      `driver_partner_contacts:display_name_enc:${driverId}`,
    );
    const phoneEnc = this.encodeFieldSecret(
      phone,
      `driver_partner_contacts:phone_e164_enc:${driverId}`,
    );
    const cleanNotes = input.notes?.trim().slice(0, 180) || "";
    const notesEnc = cleanNotes
      ? this.encodeFieldSecret(cleanNotes, `driver_partner_contacts:notes_enc:${driverId}`)
      : null;
    const category = input.category?.trim().slice(0, 60) || null;
    const linkedDriverId = input.linkedDriverId?.trim().slice(0, 64) || null;

    this.db
      .prepare(
        `INSERT INTO driver_partner_contacts (
           contact_id, driver_id, display_name_enc, phone_e164_enc,
           category, notes_enc, linked_driver_id, created_at_iso, updated_at_iso
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        contactId,
        driverId,
        nameEnc,
        phoneEnc,
        category,
        notesEnc,
        linkedDriverId,
        nowIso,
        nowIso,
      );

    return {
      contactId,
      driverId,
      displayName: name,
      phoneE164: phone,
      phoneMasked: maskPhoneE164(phone),
      category: category ?? undefined,
      notes: cleanNotes || undefined,
      linkedDriverId: linkedDriverId ?? undefined,
      createdAtIso: nowIso,
      updatedAtIso: nowIso,
    };
  }

  deletePartnerContact(driverId: string, contactId: string): boolean {
    const res = this.db
      .prepare(`DELETE FROM driver_partner_contacts WHERE driver_id = ? AND contact_id = ?`)
      .run(driverId, contactId.trim());
    return Number(res.changes) > 0;
  }

  // ------------------------------------------------------------------
  // Optional Driver Two-Factor Authentication (TOTP / Email OTP) + Trusted Devices
  // ------------------------------------------------------------------
  private decodeBackupCodeHashes(json: string | null): string[] {
    if (!json) return [];
    try {
      const parsed = JSON.parse(json);
      return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
    } catch {
      return [];
    }
  }

  getTwoFactorStatus(driverId: string, nowMs: number = Date.now()): TwoFactorStatus {
    const row = this.db
      .prepare(
        `SELECT twofa_method, twofa_backup_codes_json
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | { twofa_method: string | null; twofa_backup_codes_json: string | null }
      | undefined;
    const method: TwoFactorMethod =
      row?.twofa_method === "totp" || row?.twofa_method === "email" ? row.twofa_method : "none";
    const remainingBackupCodes = this.decodeBackupCodeHashes(row?.twofa_backup_codes_json ?? null).length;
    const nowIso = new Date(nowMs).toISOString();
    const devCountRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM driver_trusted_devices
         WHERE driver_id = ? AND expires_at_iso > ?`,
      )
      .get(driverId, nowIso) as { cnt: number } | undefined;
    return {
      method,
      enabled: method !== "none",
      remainingBackupCodes,
      trustedDevicesCount: Number(devCountRow?.cnt ?? 0),
    };
  }

  prepareTotpSetup(
    driverId: string,
    nowMs: number = Date.now(),
  ): { secretBase32: string; otpAuthUri: string; expiresAtIso: string } {
    const email = this.getAccountEmail(driverId) ?? driverId;
    const secretBase32 = generateTotpSecret();
    const storedPending = this.encodeFieldSecret(
      secretBase32,
      `driver_accounts:twofa_pending_secret_enc:${driverId}`,
    );
    const expiresAtIso = new Date(nowMs + 10 * 60_000).toISOString();
    this.db
      .prepare(
        `UPDATE driver_accounts
         SET twofa_pending_secret_enc = ?, twofa_pending_expires_at_iso = ?
         WHERE driver_id = ?`,
      )
      .run(storedPending, expiresAtIso, driverId);
    const otpAuthUri = buildTotpOtpAuthUri({
      issuer: "OpenRide",
      accountLabel: email,
      secretBase32,
    });
    return { secretBase32, otpAuthUri, expiresAtIso };
  }

  enableTotpTwoFactor(
    driverId: string,
    verificationCode: string,
    nowMs: number = Date.now(),
  ): { ok: true; recoveryCodes: string[] } | { ok: false; error: string } {
    const row = this.db
      .prepare(
        `SELECT twofa_pending_secret_enc, twofa_pending_expires_at_iso
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | { twofa_pending_secret_enc: string | null; twofa_pending_expires_at_iso: string | null }
      | undefined;

    const nowIso = new Date(nowMs).toISOString();
    if (
      !row?.twofa_pending_secret_enc ||
      !row.twofa_pending_expires_at_iso ||
      row.twofa_pending_expires_at_iso <= nowIso
    ) {
      return {
        ok: false,
        error: "Configuração 2FA expirada ou não iniciada. Gere um novo QR Code e tente novamente.",
      };
    }

    const cleanSecret = this.decodeFieldSecret(
      row.twofa_pending_secret_enc,
      `driver_accounts:twofa_pending_secret_enc:${driverId}`,
    );
    if (!cleanSecret || cleanSecret.length < 16) {
      return { ok: false, error: "Chave secreta TOTP pendente inválida." };
    }
    const check = verifyTotpCodeWithStep(cleanSecret, verificationCode, nowMs);
    if (!check.valid) {
      return {
        ok: false,
        error: "Código de 6 dígitos incorreto. Confira o horário do celular e tente novamente.",
      };
    }
    const storedSecret = this.encodeFieldSecret(
      cleanSecret,
      `driver_accounts:twofa_secret_enc:${driverId}`,
    );
    const recoveryCodes = generateRecoveryCodes(8);
    const backupHashes = recoveryCodes.map((c) => hashTwoFactorCode(c, this.twofaHmacKey));

    this.db
      .prepare(
        `UPDATE driver_accounts
         SET twofa_method = 'totp',
             twofa_secret_enc = ?,
             twofa_backup_codes_json = ?,
             twofa_last_totp_step = ?,
             twofa_pending_secret_enc = NULL,
             twofa_pending_expires_at_iso = NULL
         WHERE driver_id = ?`,
      )
      .run(storedSecret, JSON.stringify(backupHashes), check.matchedStep, driverId);
    return { ok: true, recoveryCodes };
  }

  enableEmailTwoFactor(driverId: string): { ok: true; recoveryCodes: string[] } {
    const recoveryCodes = generateRecoveryCodes(8);
    const backupHashes = recoveryCodes.map((c) => hashTwoFactorCode(c, this.twofaHmacKey));
    this.db
      .prepare(
        `UPDATE driver_accounts
         SET twofa_method = 'email',
             twofa_secret_enc = NULL,
             twofa_backup_codes_json = ?,
             twofa_last_totp_step = NULL,
             twofa_pending_secret_enc = NULL,
             twofa_pending_expires_at_iso = NULL
         WHERE driver_id = ?`,
      )
      .run(JSON.stringify(backupHashes), driverId);
    return { ok: true, recoveryCodes };
  }

  disableTwoFactor(driverId: string): void {
    this.db
      .prepare(
        `UPDATE driver_accounts
         SET twofa_method = 'none',
             twofa_secret_enc = NULL,
             twofa_backup_codes_json = NULL,
             twofa_last_totp_step = NULL,
             twofa_pending_secret_enc = NULL,
             twofa_pending_expires_at_iso = NULL
         WHERE driver_id = ?`,
      )
      .run(driverId);
    this.db.prepare(`DELETE FROM driver_twofa_challenges WHERE driver_id = ?`).run(driverId);
    this.db.prepare(`DELETE FROM driver_trusted_devices WHERE driver_id = ?`).run(driverId);
  }

  getTwoFactorChallengeDriverId(challengeId: string): string | null {
    const cleanId = challengeId.trim();
    if (!cleanId) return null;
    const row = this.db
      .prepare(`SELECT driver_id FROM driver_twofa_challenges WHERE challenge_id = ?`)
      .get(cleanId) as { driver_id: string } | undefined;
    return row?.driver_id ?? null;
  }

  createTwoFactorChallenge(
    driverId: string,
    rememberMe: boolean,
    nowMs: number = Date.now(),
    emailCooldownMs = 60_000,
  ):
    | {
        throttled?: false;
        challengeId: string;
        method: "totp" | "email";
        emailOtpPlain?: string;
        expiresAtIso: string;
      }
    | {
        throttled: true;
        retryAfterSeconds: number;
      }
    | null {
    const status = this.getTwoFactorStatus(driverId, nowMs);
    if (!status.enabled || status.method === "none") return null;

    const nowIso = new Date(nowMs).toISOString();
    // Enforce email OTP resend cooldown so repeated valid-password logins cannot spam the inbox or reset attempts
    if (status.method === "email" && emailCooldownMs > 0) {
      const recent = this.db
        .prepare(
          `SELECT created_at_iso FROM driver_twofa_challenges
           WHERE driver_id = ? AND method = 'email' AND expires_at_iso > ?
           ORDER BY created_at_iso DESC LIMIT 1`,
        )
        .get(driverId, nowIso) as { created_at_iso: string } | undefined;
      if (recent) {
        const elapsedMs = nowMs - Date.parse(recent.created_at_iso);
        if (Number.isFinite(elapsedMs) && elapsedMs >= 0 && elapsedMs < emailCooldownMs) {
          return {
            throttled: true,
            retryAfterSeconds: Math.max(1, Math.ceil((emailCooldownMs - elapsedMs) / 1000)),
          };
        }
      }
    }

    const expiresAtIso = new Date(nowMs + 10 * 60_000).toISOString();
    this.db
      .prepare(`DELETE FROM driver_twofa_challenges WHERE driver_id = ? OR expires_at_iso <= ?`)
      .run(driverId, nowIso);

    const challengeId = `2fa_${crypto.randomBytes(16).toString("hex")}`;
    let emailOtpPlain: string | undefined;
    let codeHash: string | null = null;
    if (status.method === "email") {
      emailOtpPlain = generateNumericEmailOtp();
      codeHash = hashTwoFactorCode(emailOtpPlain, this.twofaHmacKey);
    }

    this.db
      .prepare(
        `INSERT INTO driver_twofa_challenges (
           challenge_id, driver_id, method, code_hash, remember_me, attempts, created_at_iso, expires_at_iso
         ) VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
      )
      .run(
        challengeId,
        driverId,
        status.method,
        codeHash,
        rememberMe ? 1 : 0,
        nowIso,
        expiresAtIso,
      );

    return {
      throttled: false,
      challengeId,
      method: status.method,
      emailOtpPlain,
      expiresAtIso,
    };
  }

  verifyTwoFactorChallenge(
    challengeId: string,
    rawCode: string,
    nowMs: number = Date.now(),
  ):
    | { ok: true; driver: AuthenticatedDriver; rememberMe: boolean; usedRecoveryCode: boolean }
    | { ok: false; error: string } {
    const cleanId = challengeId.trim();
    const cleanCode = rawCode.trim();
    if (!cleanId || !cleanCode) {
      return { ok: false, error: "Informe o código de verificação." };
    }
    const nowIso = new Date(nowMs).toISOString();
    const ch = this.db
      .prepare(
        `SELECT challenge_id, driver_id, method, code_hash, remember_me, attempts, expires_at_iso
         FROM driver_twofa_challenges WHERE challenge_id = ?`,
      )
      .get(cleanId) as
      | {
          challenge_id: string;
          driver_id: string;
          method: "totp" | "email";
          code_hash: string | null;
          remember_me: number;
          attempts: number;
          expires_at_iso: string;
        }
      | undefined;

    if (!ch || ch.expires_at_iso <= nowIso) {
      if (ch) {
        this.db.prepare(`DELETE FROM driver_twofa_challenges WHERE challenge_id = ?`).run(cleanId);
      }
      return { ok: false, error: "Desafio de verificação expirado. Faça login novamente." };
    }
    if (ch.attempts >= 5) {
      this.db.prepare(`DELETE FROM driver_twofa_challenges WHERE challenge_id = ?`).run(cleanId);
      return {
        ok: false,
        error: "Muitas tentativas incorretas. Inicie o login novamente.",
      };
    }

    const acc = this.db
      .prepare(
        `SELECT driver_id, email, display_name, city, twofa_secret_enc, twofa_backup_codes_json, twofa_last_totp_step
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(ch.driver_id) as
      | {
          driver_id: string;
          email: string;
          display_name: string;
          city: string;
          twofa_secret_enc: string | null;
          twofa_backup_codes_json: string | null;
          twofa_last_totp_step: number | null;
        }
      | undefined;
    if (!acc) {
      return { ok: false, error: "Conta não encontrada." };
    }

    let matched = false;
    let usedRecoveryCode = false;
    let replayedTotp = false;

    if (ch.method === "totp") {
      const secret = this.decodeFieldSecret(
        acc.twofa_secret_enc,
        `driver_accounts:twofa_secret_enc:${acc.driver_id}`,
      );
      if (secret) {
        const check = verifyTotpCodeWithStep(secret, cleanCode, nowMs);
        if (check.valid) {
          if (
            typeof acc.twofa_last_totp_step === "number" &&
            check.matchedStep <= acc.twofa_last_totp_step
          ) {
            replayedTotp = true;
          } else {
            // Atomic monotonic step update (RFC 6238 §5.2 anti-replay)
            const upd = this.db
              .prepare(
                `UPDATE driver_accounts
                 SET twofa_last_totp_step = ?
                 WHERE driver_id = ? AND (twofa_last_totp_step IS NULL OR twofa_last_totp_step < ?)`,
              )
              .run(check.matchedStep, acc.driver_id, check.matchedStep);
            if (Number(upd.changes ?? 0) === 1) {
              matched = true;
            } else {
              replayedTotp = true;
            }
          }
        }
      }
    } else if (ch.method === "email" && ch.code_hash) {
      const expectedHash = Buffer.from(ch.code_hash, "hex");
      const candidateHashes = [
        hashTwoFactorCode(cleanCode, this.twofaHmacKey),
        ...(this.twofaHmacKey ? [hashTwoFactorCode(cleanCode)] : []),
      ];
      for (const hex of candidateHashes) {
        const candidateHash = Buffer.from(hex, "hex");
        if (
          candidateHash.length === expectedHash.length &&
          crypto.timingSafeEqual(candidateHash, expectedHash)
        ) {
          matched = true;
          break;
        }
      }
    }

    // Fallback: single-use backup recovery code (checks keyed HMAC + legacy SHA-256)
    if (!matched && !replayedTotp) {
      const hashes = this.decodeBackupCodeHashes(acc.twofa_backup_codes_json);
      const candidateBufs = [
        Buffer.from(hashTwoFactorCode(cleanCode, this.twofaHmacKey), "hex"),
        ...(this.twofaHmacKey ? [Buffer.from(hashTwoFactorCode(cleanCode), "hex")] : []),
      ];
      const matchIdx = hashes.findIndex((h) => {
        const expectedBuf = Buffer.from(h, "hex");
        return candidateBufs.some(
          (buf) => expectedBuf.length === buf.length && crypto.timingSafeEqual(expectedBuf, buf),
        );
      });
      if (matchIdx !== -1) {
        matched = true;
        usedRecoveryCode = true;
        const remaining = hashes.filter((_, idx) => idx !== matchIdx);
        this.db
          .prepare(`UPDATE driver_accounts SET twofa_backup_codes_json = ? WHERE driver_id = ?`)
          .run(JSON.stringify(remaining), acc.driver_id);
      }
    }

    if (!matched) {
      this.db
        .prepare(`UPDATE driver_twofa_challenges SET attempts = attempts + 1 WHERE challenge_id = ?`)
        .run(cleanId);
      return {
        ok: false,
        error: replayedTotp
          ? "Código TOTP já utilizado. Aguarde o próximo código de 30 segundos."
          : "Código 2FA inválido.",
      };
    }

    this.db.prepare(`DELETE FROM driver_twofa_challenges WHERE challenge_id = ?`).run(cleanId);
    return {
      ok: true,
      driver: {
        driverId: acc.driver_id,
        email: acc.email,
        displayName: acc.display_name,
        city: acc.city,
      },
      rememberMe: ch.remember_me === 1,
      usedRecoveryCode,
    };
  }

  createTrustedDevice(
    driverId: string,
    label = "Navegador confiável",
    ttlDays = 30,
    nowMs: number = Date.now(),
  ): { rawToken: string; maxAgeSeconds: number; deviceId: string } {
    this.purgeExpiredSessions(nowMs);
    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashSessionToken(rawToken);
    const deviceId = `dev_${crypto.randomBytes(6).toString("hex")}`;
    const maxAgeSeconds = Math.max(1, Math.min(90, ttlDays)) * 24 * 3600;
    const createdAtIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + maxAgeSeconds * 1000).toISOString();
    const cleanLabel = label.trim().slice(0, 80) || "Navegador confiável";

    this.db
      .prepare(
        `INSERT INTO driver_trusted_devices (token_hash, device_id, driver_id, label, created_at_iso, expires_at_iso)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(tokenHash, deviceId, driverId, cleanLabel, createdAtIso, expiresAtIso);

    return { rawToken, maxAgeSeconds, deviceId };
  }

  verifyTrustedDeviceFromCookieHeader(
    driverId: string,
    cookieHeader: string | undefined,
    nowMs: number = Date.now(),
  ): boolean {
    const cookies = parseCookieHeader(cookieHeader);
    const rawToken = cookies[TRUSTED_DEVICE_COOKIE_NAME];
    if (!rawToken) return false;
    const tokenHash = hashSessionToken(rawToken);
    const nowIso = new Date(nowMs).toISOString();
    const row = this.db
      .prepare(
        `SELECT device_id FROM driver_trusted_devices
         WHERE token_hash = ? AND driver_id = ? AND expires_at_iso > ?`,
      )
      .get(tokenHash, driverId, nowIso);
    return Boolean(row);
  }

  listTrustedDevices(driverId: string, nowMs: number = Date.now()): TrustedDeviceSummary[] {
    const nowIso = new Date(nowMs).toISOString();
    const rows = this.db
      .prepare(
        `SELECT device_id, label, created_at_iso, expires_at_iso
         FROM driver_trusted_devices
         WHERE driver_id = ? AND expires_at_iso > ?
         ORDER BY created_at_iso DESC`,
      )
      .all(driverId, nowIso) as Array<{
      device_id: string;
      label: string;
      created_at_iso: string;
      expires_at_iso: string;
    }>;
    return rows.map((r) => ({
      deviceId: r.device_id,
      label: r.label,
      createdAtIso: r.created_at_iso,
      expiresAtIso: r.expires_at_iso,
    }));
  }

  revokeTrustedDevices(driverId: string, deviceId?: string): number {
    if (deviceId) {
      return Number(
        this.db
          .prepare(`DELETE FROM driver_trusted_devices WHERE driver_id = ? AND device_id = ?`)
          .run(driverId, deviceId).changes,
      );
    }
    return Number(
      this.db.prepare(`DELETE FROM driver_trusted_devices WHERE driver_id = ?`).run(driverId)
        .changes,
    );
  }

  // ------------------------------------------------------------------
  // Google OAuth Single-Use State Nonce & Explicit Driver Linking
  // ------------------------------------------------------------------
  consumeOAuthStateNonce(nonce: string, expiresAtIso: string, nowMs: number = Date.now()): boolean {
    const nowIso = new Date(nowMs).toISOString();
    this.db.prepare(`DELETE FROM oauth_consumed_states WHERE expires_at_iso <= ?`).run(nowIso);
    const nonceHash = hashSessionToken(nonce);
    const res = this.db
      .prepare(`INSERT OR IGNORE INTO oauth_consumed_states (nonce_hash, expires_at_iso) VALUES (?, ?)`)
      .run(nonceHash, expiresAtIso);
    return Number(res.changes ?? 0) === 1;
  }

  /**
   * Looks up a driver STRICTLY by explicitly linked `google_sub` (never auto-links by unverified email!).
   */
  findDriverByGoogleSub(sub: string): AuthenticatedDriver | null {
    const bySub = this.db
      .prepare(
        `SELECT driver_id, email, display_name, city FROM driver_accounts WHERE google_sub = ?`,
      )
      .get(sub) as
      | { driver_id: string; email: string; display_name: string; city: string }
      | undefined;
    if (!bySub) return null;
    return {
      driverId: bySub.driver_id,
      email: bySub.email,
      displayName: bySub.display_name,
      city: bySub.city,
    };
  }

  driverEmailExists(email: string): boolean {
    const emailNorm = email.trim().toLowerCase();
    const row = this.db
      .prepare(`SELECT 1 AS ok FROM driver_accounts WHERE email = ?`)
      .get(emailNorm);
    return Boolean(row);
  }

  hasDriverGoogleLinked(driverId: string): boolean {
    const row = this.db
      .prepare(`SELECT google_sub FROM driver_accounts WHERE driver_id = ?`)
      .get(driverId) as { google_sub: string | null } | undefined;
    return Boolean(row?.google_sub);
  }

  /** RT-P2-5: Verifies a fresh TOTP code for step-up operations (e.g. Google account link/unlink) with RFC 6238 anti-replay. */
  verifyDriverTotpStepUp(
    driverId: string,
    rawCode: string,
    nowMs: number = Date.now(),
  ): { ok: true } | { ok: false; error: string } {
    const cleanCode = rawCode.replace(/\s+/g, "").trim();
    if (!cleanCode) {
      return { ok: false, error: "Informe o código TOTP de 6 dígitos do seu autenticador." };
    }
    const acc = this.db
      .prepare(
        `SELECT twofa_method, twofa_secret_enc, twofa_last_totp_step
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          twofa_method: string | null;
          twofa_secret_enc: string | null;
          twofa_last_totp_step: number | null;
        }
      | undefined;
    if (!acc || acc.twofa_method !== "totp" || !acc.twofa_secret_enc) {
      return { ok: true };
    }
    const secret = this.decodeFieldSecret(
      acc.twofa_secret_enc,
      `driver_accounts:twofa_secret_enc:${driverId}`,
    );
    if (!secret) {
      return { ok: false, error: "Falha ao validar segredo 2FA da conta." };
    }
    const check = verifyTotpCodeWithStep(secret, cleanCode, nowMs);
    if (!check.valid) {
      return { ok: false, error: "Código 2FA (TOTP) inválido." };
    }
    if (typeof acc.twofa_last_totp_step === "number" && check.matchedStep <= acc.twofa_last_totp_step) {
      return { ok: false, error: "Este código 2FA já foi utilizado. Aguarde o próximo código." };
    }
    const upd = this.db
      .prepare(
        `UPDATE driver_accounts
         SET twofa_last_totp_step = ?
         WHERE driver_id = ? AND (twofa_last_totp_step IS NULL OR twofa_last_totp_step < ?)`,
      )
      .run(check.matchedStep, driverId, check.matchedStep);
    if (Number(upd.changes ?? 0) !== 1) {
      return { ok: false, error: "Este código 2FA já foi utilizado. Aguarde o próximo código." };
    }
    return { ok: true };
  }

  /**
   * Wave-29: Step-up verification for disabling TOTP 2FA.
   * Accepts a fresh 6-digit TOTP code (with RFC 6238 anti-replay) OR a single-use recovery code.
   */
  verifyDriverTwoFactorStepUp(
    driverId: string,
    rawCode: string,
    nowMs: number = Date.now(),
  ): { ok: true; usedRecoveryCode: boolean } | { ok: false; error: string } {
    const acc = this.db
      .prepare(
        `SELECT twofa_method, twofa_secret_enc, twofa_backup_codes_json
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          twofa_method: string | null;
          twofa_secret_enc: string | null;
          twofa_backup_codes_json: string | null;
        }
      | undefined;
    if (!acc || acc.twofa_method !== "totp" || !acc.twofa_secret_enc) {
      return { ok: true, usedRecoveryCode: false };
    }
    const cleanCode = rawCode.replace(/\s+/g, "").trim();
    if (!cleanCode) {
      return {
        ok: false,
        error: "Informe o código TOTP de 6 dígitos do autenticador (ou um código de recuperação) para desativar o 2FA.",
      };
    }

    const totpCheck = this.verifyDriverTotpStepUp(driverId, cleanCode, nowMs);
    if (totpCheck.ok) {
      return { ok: true, usedRecoveryCode: false };
    }

    // Fallback: single-use backup recovery code (checks keyed HMAC + legacy SHA-256)
    const hashes = this.decodeBackupCodeHashes(acc.twofa_backup_codes_json);
    const candidateBufs = [
      Buffer.from(hashTwoFactorCode(cleanCode, this.twofaHmacKey), "hex"),
      ...(this.twofaHmacKey ? [Buffer.from(hashTwoFactorCode(cleanCode), "hex")] : []),
    ];
    const matchIdx = hashes.findIndex((h) => {
      const expectedBuf = Buffer.from(h, "hex");
      return candidateBufs.some(
        (buf) => expectedBuf.length === buf.length && crypto.timingSafeEqual(expectedBuf, buf),
      );
    });
    if (matchIdx !== -1) {
      const remaining = hashes.filter((_, idx) => idx !== matchIdx);
      this.db
        .prepare(`UPDATE driver_accounts SET twofa_backup_codes_json = ? WHERE driver_id = ?`)
        .run(JSON.stringify(remaining), driverId);
      return { ok: true, usedRecoveryCode: true };
    }

    return {
      ok: false,
      error: totpCheck.error,
    };
  }

  /**
   * Wave-29 anti-self-farming: returns true if a driver account and a passenger account
   * share the same normalized email address or linked Google subject (`google_sub`).
   */
  isSameIdentityAsDriver(driverId: string, passengerId: string): boolean {
    if (
      !driverId ||
      !passengerId ||
      passengerId.startsWith("guest_") ||
      passengerId.startsWith("wa_") ||
      passengerId.startsWith("manual:")
    ) {
      return false;
    }
    const drv = this.db
      .prepare(`SELECT LOWER(email) AS email, google_sub FROM driver_accounts WHERE driver_id = ?`)
      .get(driverId) as { email: string | null; google_sub: string | null } | undefined;
    if (!drv) return false;
    const pax = this.db
      .prepare(`SELECT LOWER(email) AS email, google_sub FROM passenger_accounts WHERE passenger_id = ?`)
      .get(passengerId) as { email: string | null; google_sub: string | null } | undefined;
    if (!pax) return false;
    if (drv.email && pax.email && drv.email === pax.email) return true;
    if (drv.google_sub && pax.google_sub && drv.google_sub === pax.google_sub) return true;
    return false;
  }

  linkDriverGoogleSub(driverId: string, sub: string): { ok: true } | { ok: false; error: string } {
    const current = this.db
      .prepare(`SELECT google_sub FROM driver_accounts WHERE driver_id = ?`)
      .get(driverId) as { google_sub: string | null } | undefined;
    // RT-P2-5: Never silently overwrite an existing linked Google account
    if (current?.google_sub && current.google_sub !== sub) {
      return {
        ok: false,
        error: "Já existe uma conta Google vinculada. Desvincule a conta atual antes de vincular outra.",
      };
    }
    const conflict = this.db
      .prepare(`SELECT driver_id FROM driver_accounts WHERE google_sub = ? AND driver_id != ?`)
      .get(sub, driverId) as { driver_id: string } | undefined;
    if (conflict) {
      return { ok: false, error: "Esta conta Google já está vinculada a outro motorista." };
    }
    this.db
      .prepare(`UPDATE driver_accounts SET google_sub = ? WHERE driver_id = ?`)
      .run(sub, driverId);
    return { ok: true };
  }

  unlinkDriverGoogleSub(driverId: string): { ok: true; unlinked: boolean } {
    const res = this.db
      .prepare(`UPDATE driver_accounts SET google_sub = NULL WHERE driver_id = ? AND google_sub IS NOT NULL`)
      .run(driverId);
    return { ok: true, unlinked: Number(res.changes ?? 0) > 0 };
  }

  // ------------------------------------------------------------------
  // Passenger Accounts, Email Verification & Google OAuth
  // ------------------------------------------------------------------
  createPassengerAccount(
    input: {
      email: string;
      password: string;
      displayName: string;
      termsVersion?: string;
      termsAcceptedAtIso?: string;
      autoVerify?: boolean;
    },
    nowMs: number = Date.now(),
  ):
    | {
        ok: true;
        passenger: AuthenticatedPassenger;
        verificationToken: string;
        verificationExpiresAtIso: string;
      }
    | { ok: false; status: number; error: string } {
    const emailNorm = input.email.trim().toLowerCase();
    const cleanName = input.displayName.trim().slice(0, 80);
    if (!emailNorm || !emailNorm.includes("@") || emailNorm.length > 120) {
      return { ok: false, status: 400, error: "Informe um e-mail válido." };
    }
    if (cleanName.length < 2) {
      return { ok: false, status: 400, error: "Informe seu nome (mínimo 2 caracteres)." };
    }
    if (!input.password || input.password.length < 8 || input.password.length > 128) {
      return { ok: false, status: 400, error: "A senha deve ter entre 8 e 128 caracteres." };
    }

    const existing = this.db
      .prepare(`SELECT passenger_id FROM passenger_accounts WHERE email = ?`)
      .get(emailNorm) as { passenger_id: string } | undefined;
    if (existing) {
      return { ok: false, status: 409, error: "Este e-mail já possui uma conta de passageiro." };
    }

    const passengerId = `pax_${crypto.randomBytes(6).toString("hex")}`;
    const { salt, hash } = hashPassword(input.password);
    const nowIso = new Date(nowMs).toISOString();
    const verificationToken = crypto.randomBytes(24).toString("hex");
    const verificationTokenHash = hashSessionToken(verificationToken);
    const verificationExpiresAtIso = new Date(nowMs + 24 * 3600 * 1000).toISOString();
    const verifiedFlag = input.autoVerify ? 1 : 0;

    this.db
      .prepare(
        `INSERT INTO passenger_accounts (
           passenger_id, email, password_salt, password_hash, google_sub, display_name,
           email_verified, email_verify_token_hash, email_verify_expires_at_iso,
           created_at_iso, terms_version, terms_accepted_at_iso
         ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        passengerId,
        emailNorm,
        salt,
        hash,
        cleanName,
        verifiedFlag,
        verifiedFlag ? null : verificationTokenHash,
        verifiedFlag ? null : verificationExpiresAtIso,
        nowIso,
        input.termsVersion ?? CURRENT_TERMS_VERSION,
        input.termsAcceptedAtIso ?? nowIso,
      );

    return {
      ok: true,
      passenger: {
        passengerId,
        email: emailNorm,
        displayName: cleanName,
        emailVerified: verifiedFlag === 1,
        authProvider: "password",
      },
      verificationToken,
      verificationExpiresAtIso,
    };
  }

  verifyPassengerEmailToken(
    rawToken: string,
    nowMs: number = Date.now(),
  ): { ok: true; passenger: AuthenticatedPassenger } | { ok: false; error: string } {
    const clean = rawToken.trim();
    if (clean.length < 16) {
      return { ok: false, error: "Link de confirmação inválido." };
    }
    const tokenHash = hashSessionToken(clean);
    const nowIso = new Date(nowMs).toISOString();
    const row = this.db
      .prepare(
        `SELECT passenger_id, email, display_name, google_sub, email_verify_expires_at_iso
         FROM passenger_accounts
         WHERE email_verify_token_hash = ?`,
      )
      .get(tokenHash) as
      | {
          passenger_id: string;
          email: string;
          display_name: string;
          google_sub: string | null;
          email_verify_expires_at_iso: string | null;
        }
      | undefined;

    if (!row || !row.email_verify_expires_at_iso || row.email_verify_expires_at_iso <= nowIso) {
      return { ok: false, error: "Token de confirmação inválido ou expirado." };
    }

    this.db
      .prepare(
        `UPDATE passenger_accounts
         SET email_verified = 1,
             email_verify_token_hash = NULL,
             email_verify_expires_at_iso = NULL
         WHERE passenger_id = ?`,
      )
      .run(row.passenger_id);

    return {
      ok: true,
      passenger: {
        passengerId: row.passenger_id,
        email: row.email,
        displayName: row.display_name,
        emailVerified: true,
        authProvider: row.google_sub ? "google" : "password",
      },
    };
  }

  authenticatePassenger(email: string, password: string): AuthenticatedPassenger | null {
    if (!password || password.length > MAX_PASSWORD_LENGTH) {
      return null;
    }
    const emailNorm = email.trim().toLowerCase();
    const row = this.db
      .prepare(
        `SELECT passenger_id, email, password_salt, password_hash, google_sub, display_name, email_verified
         FROM passenger_accounts WHERE email = ?`,
      )
      .get(emailNorm) as
      | {
          passenger_id: string;
          email: string;
          password_salt: string | null;
          password_hash: string | null;
          google_sub: string | null;
          display_name: string;
          email_verified: number;
        }
      | undefined;

    if (!row || !row.password_salt || !row.password_hash) {
      crypto.scryptSync(password, "00000000000000000000000000000000", 64);
      return null;
    }
    if (!verifyPassword(password, row.password_salt, row.password_hash)) {
      return null;
    }
    return {
      passengerId: row.passenger_id,
      email: row.email,
      displayName: row.display_name,
      emailVerified: row.email_verified === 1,
      authProvider: row.google_sub ? "google" : "password",
    };
  }

  findOrCreatePassengerFromGoogle(
    identity: { sub: string; email: string; name: string },
    termsVersion: string = CURRENT_TERMS_VERSION,
    nowMs: number = Date.now(),
  ): AuthenticatedPassenger {
    const emailNorm = identity.email.trim().toLowerCase();
    const bySub = this.db
      .prepare(
        `SELECT passenger_id, email, display_name FROM passenger_accounts WHERE google_sub = ?`,
      )
      .get(identity.sub) as
      | { passenger_id: string; email: string; display_name: string }
      | undefined;
    if (bySub) {
      return {
        passengerId: bySub.passenger_id,
        email: bySub.email,
        displayName: bySub.display_name,
        emailVerified: true,
        authProvider: "google",
      };
    }

    const byEmail = this.db
      .prepare(
        `SELECT passenger_id, email, display_name, email_verified, google_sub
         FROM passenger_accounts WHERE email = ?`,
      )
      .get(emailNorm) as
      | {
          passenger_id: string;
          email: string;
          display_name: string;
          email_verified: number;
          google_sub: string | null;
        }
      | undefined;
    if (byEmail) {
      // P3: Never silently overwrite an existing distinct google_sub on a verified passenger account
      if (byEmail.google_sub && byEmail.google_sub !== identity.sub) {
        throw new Error(
          "Esta conta de passageiro já está vinculada a outro identificador Google.",
        );
      }
      const cleanGoogleName =
        identity.name.trim().slice(0, 80) || byEmail.display_name || emailNorm.split("@")[0] || "Passageiro";
      if (byEmail.email_verified === 0) {
        // Pre-Account Takeover defense: wipe unverified pre-registered password credentials & sessions!
        this.db.exec("BEGIN IMMEDIATE;");
        try {
          this.db
            .prepare(
              `UPDATE passenger_accounts
               SET google_sub = ?,
                   display_name = ?,
                   password_salt = NULL,
                   password_hash = NULL,
                   email_verified = 1,
                   email_verify_token_hash = NULL,
                   email_verify_expires_at_iso = NULL
               WHERE passenger_id = ?`,
            )
            .run(identity.sub, cleanGoogleName, byEmail.passenger_id);
          this.db
            .prepare(`DELETE FROM passenger_sessions WHERE passenger_id = ?`)
            .run(byEmail.passenger_id);
          this.db.exec("COMMIT;");
        } catch (err) {
          this.db.exec("ROLLBACK;");
          throw err;
        }
        return {
          passengerId: byEmail.passenger_id,
          email: byEmail.email,
          displayName: cleanGoogleName,
          emailVerified: true,
          authProvider: "google",
        };
      }

      this.db
        .prepare(
          `UPDATE passenger_accounts
           SET google_sub = ?, email_verified = 1, email_verify_token_hash = NULL, email_verify_expires_at_iso = NULL
           WHERE passenger_id = ?`,
        )
        .run(identity.sub, byEmail.passenger_id);
      return {
        passengerId: byEmail.passenger_id,
        email: byEmail.email,
        displayName: byEmail.display_name,
        emailVerified: true,
        authProvider: "google",
      };
    }

    const passengerId = `pax_${crypto.randomBytes(6).toString("hex")}`;
    const nowIso = new Date(nowMs).toISOString();
    const cleanName = identity.name.trim().slice(0, 80) || emailNorm.split("@")[0] || "Passageiro";
    this.db
      .prepare(
        `INSERT INTO passenger_accounts (
           passenger_id, email, password_salt, password_hash, google_sub, display_name,
           email_verified, email_verify_token_hash, email_verify_expires_at_iso,
           created_at_iso, terms_version, terms_accepted_at_iso
         ) VALUES (?, ?, NULL, NULL, ?, ?, 1, NULL, NULL, ?, ?, ?)`,
      )
      .run(passengerId, emailNorm, identity.sub, cleanName, nowIso, termsVersion, nowIso);

    return {
      passengerId,
      email: emailNorm,
      displayName: cleanName,
      emailVerified: true,
      authProvider: "google",
    };
  }

  createPassengerSession(
    passengerId: string,
    rememberMe = true,
    nowMs: number = Date.now(),
  ): { rawToken: string; maxAgeSeconds: number } {
    this.purgeExpiredSessions(nowMs);
    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashSessionToken(rawToken);
    const maxAgeSeconds = rememberMe ? 30 * 24 * 3600 : 12 * 3600;
    const createdAtIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + maxAgeSeconds * 1000).toISOString();
    this.db
      .prepare(
        `INSERT INTO passenger_sessions (token_hash, passenger_id, created_at_iso, expires_at_iso)
         VALUES (?, ?, ?, ?)`,
      )
      .run(tokenHash, passengerId, createdAtIso, expiresAtIso);
    return { rawToken, maxAgeSeconds };
  }

  verifyPassengerSessionFromCookieHeader(
    cookieHeader: string | undefined,
    nowMs: number = Date.now(),
  ): AuthenticatedPassenger | null {
    const cookies = parseCookieHeader(cookieHeader);
    const rawToken = cookies[PASSENGER_SESSION_COOKIE_NAME];
    if (!rawToken) return null;
    const nowIso = new Date(nowMs).toISOString();
    const tokenHash = hashSessionToken(rawToken);
    const row = this.db
      .prepare(
        `SELECT p.passenger_id, p.email, p.display_name, p.email_verified, p.google_sub,
                s.created_at_iso AS session_created_at_iso
         FROM passenger_sessions s
         JOIN passenger_accounts p ON p.passenger_id = s.passenger_id
         WHERE s.token_hash = ? AND s.expires_at_iso > ?`,
      )
      .get(tokenHash, nowIso) as
      | {
          passenger_id: string;
          email: string;
          display_name: string;
          email_verified: number;
          google_sub: string | null;
          session_created_at_iso: string;
        }
      | undefined;
    if (!row) return null;
    return {
      passengerId: row.passenger_id,
      email: row.email,
      displayName: row.display_name,
      emailVerified: row.email_verified === 1,
      authProvider: row.google_sub ? "google" : "password",
      sessionCreatedAtIso: row.session_created_at_iso,
    };
  }

  revokePassengerSessionFromCookieHeader(cookieHeader: string | undefined): void {
    const cookies = parseCookieHeader(cookieHeader);
    const rawToken = cookies[PASSENGER_SESSION_COOKIE_NAME];
    if (!rawToken) return;
    const tokenHash = hashSessionToken(rawToken);
    this.db.prepare(`DELETE FROM passenger_sessions WHERE token_hash = ?`).run(tokenHash);
  }

  getPassengerPrivacyRecord(passengerId: string): {
    passengerId: string;
    email: string;
    displayName: string;
    emailVerified: boolean;
    authProvider: "password" | "google";
    hasPasswordConfigured: boolean;
    hasGoogleLinked: boolean;
    googleDriveConnected: boolean;
    googleDriveConnectedAtIso?: string;
    createdAtIso: string;
    termsVersion?: string;
    termsAcceptedAtIso?: string;
  } | undefined {
    const row = this.db
      .prepare(
        `SELECT passenger_id, email, display_name, email_verified, password_hash, google_sub,
                google_drive_refresh_token_enc, google_drive_connected_at_iso,
                created_at_iso, terms_version, terms_accepted_at_iso
         FROM passenger_accounts WHERE passenger_id = ?`,
      )
      .get(passengerId) as
      | {
          passenger_id: string;
          email: string;
          display_name: string;
          email_verified: number;
          password_hash: string | null;
          google_sub: string | null;
          google_drive_refresh_token_enc: string | null;
          google_drive_connected_at_iso: string | null;
          created_at_iso: string;
          terms_version: string | null;
          terms_accepted_at_iso: string | null;
        }
      | undefined;
    if (!row) return undefined;
    return {
      passengerId: row.passenger_id,
      email: row.email,
      displayName: row.display_name,
      emailVerified: row.email_verified === 1,
      authProvider: row.google_sub ? "google" : "password",
      hasPasswordConfigured: Boolean(row.password_hash),
      hasGoogleLinked: Boolean(row.google_sub),
      googleDriveConnected: Boolean(row.google_drive_refresh_token_enc),
      googleDriveConnectedAtIso: row.google_drive_connected_at_iso ?? undefined,
      createdAtIso: row.created_at_iso,
      termsVersion: row.terms_version ?? undefined,
      termsAcceptedAtIso: row.terms_accepted_at_iso ?? undefined,
    };
  }

  getPassengerPublicReputationMeta(passengerId: string): {
    displayName: string;
    emailVerified: boolean;
    authProvider: "password" | "google";
    createdAtIso: string;
    googleDriveConnected: boolean;
  } | null {
    const row = this.db
      .prepare(
        `SELECT display_name, email_verified, google_sub, created_at_iso, google_drive_refresh_token_enc
         FROM passenger_accounts WHERE passenger_id = ?`,
      )
      .get(passengerId) as
      | {
          display_name: string;
          email_verified: number;
          google_sub: string | null;
          created_at_iso: string;
          google_drive_refresh_token_enc: string | null;
        }
      | undefined;
    if (!row) return null;
    return {
      displayName: row.display_name,
      emailVerified: row.email_verified === 1,
      authProvider: row.google_sub ? "google" : "password",
      createdAtIso: row.created_at_iso,
      googleDriveConnected: Boolean(row.google_drive_refresh_token_enc),
    };
  }

  setPassengerGoogleDriveTokens(
    passengerId: string,
    input: { refreshToken?: string; folderId?: string; nowIso?: string },
  ): void {
    const nowIso = input.nowIso ?? new Date().toISOString();
    const existing = this.db
      .prepare(
        `SELECT google_drive_refresh_token_enc, google_drive_folder_id
         FROM passenger_accounts WHERE passenger_id = ?`,
      )
      .get(passengerId) as
      | { google_drive_refresh_token_enc: string | null; google_drive_folder_id: string | null }
      | undefined;
    if (!existing) return;
    const nextTokenEnc = input.refreshToken
      ? this.encodeFieldSecret(
          input.refreshToken.trim(),
          `passenger_accounts:google_drive_refresh_token_enc:${passengerId}`,
        )
      : existing.google_drive_refresh_token_enc;
    // P3: Clear cached folderId whenever switching/updating refresh token unless explicitly supplied
    const nextFolderId =
      input.folderId !== undefined
        ? input.folderId
        : input.refreshToken
          ? null
          : existing.google_drive_folder_id;
    this.db
      .prepare(
        `UPDATE passenger_accounts
         SET google_drive_refresh_token_enc = ?,
             google_drive_connected_at_iso = COALESCE(google_drive_connected_at_iso, ?),
             google_drive_folder_id = ?
         WHERE passenger_id = ?`,
      )
      .run(nextTokenEnc, nowIso, nextFolderId, passengerId);
  }

  getPassengerGoogleDriveConfig(passengerId: string): {
    connected: boolean;
    refreshToken?: string;
    folderId?: string;
    connectedAtIso?: string;
  } {
    const row = this.db
      .prepare(
        `SELECT google_drive_refresh_token_enc, google_drive_folder_id, google_drive_connected_at_iso
         FROM passenger_accounts WHERE passenger_id = ?`,
      )
      .get(passengerId) as
      | {
          google_drive_refresh_token_enc: string | null;
          google_drive_folder_id: string | null;
          google_drive_connected_at_iso: string | null;
        }
      | undefined;
    if (!row?.google_drive_refresh_token_enc) {
      return { connected: false };
    }
    const refreshToken = this.decodeFieldSecret(
      row.google_drive_refresh_token_enc,
      `passenger_accounts:google_drive_refresh_token_enc:${passengerId}`,
    );
    if (!refreshToken) return { connected: false };
    return {
      connected: true,
      refreshToken,
      folderId: row.google_drive_folder_id ?? undefined,
      connectedAtIso: row.google_drive_connected_at_iso ?? undefined,
    };
  }

  disconnectPassengerGoogleDrive(passengerId: string): void {
    this.db
      .prepare(
        `UPDATE passenger_accounts
         SET google_drive_refresh_token_enc = NULL,
             google_drive_connected_at_iso = NULL,
             google_drive_folder_id = NULL
         WHERE passenger_id = ?`,
      )
      .run(passengerId);
  }

  setDriverGoogleDriveTokens(
    driverId: string,
    input: { refreshToken?: string; folderId?: string; nowIso?: string },
  ): void {
    const nowIso = input.nowIso ?? new Date().toISOString();
    const existing = this.db
      .prepare(
        `SELECT google_drive_refresh_token_enc, google_drive_folder_id
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | { google_drive_refresh_token_enc: string | null; google_drive_folder_id: string | null }
      | undefined;
    if (!existing) return;
    const nextTokenEnc = input.refreshToken
      ? this.encodeFieldSecret(
          input.refreshToken.trim(),
          `driver_accounts:google_drive_refresh_token_enc:${driverId}`,
        )
      : existing.google_drive_refresh_token_enc;
    // P3: Clear cached folderId whenever switching/updating refresh token unless explicitly supplied
    const nextFolderId =
      input.folderId !== undefined
        ? input.folderId
        : input.refreshToken
          ? null
          : existing.google_drive_folder_id;
    this.db
      .prepare(
        `UPDATE driver_accounts
         SET google_drive_refresh_token_enc = ?,
             google_drive_connected_at_iso = COALESCE(google_drive_connected_at_iso, ?),
             google_drive_folder_id = ?
         WHERE driver_id = ?`,
      )
      .run(nextTokenEnc, nowIso, nextFolderId, driverId);
  }

  getDriverGoogleDriveConfig(driverId: string): {
    connected: boolean;
    refreshToken?: string;
    folderId?: string;
    connectedAtIso?: string;
  } {
    const row = this.db
      .prepare(
        `SELECT google_drive_refresh_token_enc, google_drive_folder_id, google_drive_connected_at_iso
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          google_drive_refresh_token_enc: string | null;
          google_drive_folder_id: string | null;
          google_drive_connected_at_iso: string | null;
        }
      | undefined;
    if (!row?.google_drive_refresh_token_enc) {
      return { connected: false };
    }
    const refreshToken = this.decodeFieldSecret(
      row.google_drive_refresh_token_enc,
      `driver_accounts:google_drive_refresh_token_enc:${driverId}`,
    );
    if (!refreshToken) return { connected: false };
    return {
      connected: true,
      refreshToken,
      folderId: row.google_drive_folder_id ?? undefined,
      connectedAtIso: row.google_drive_connected_at_iso ?? undefined,
    };
  }

  disconnectDriverGoogleDrive(driverId: string): void {
    this.db
      .prepare(
        `UPDATE driver_accounts
         SET google_drive_refresh_token_enc = NULL,
             google_drive_connected_at_iso = NULL,
             google_drive_folder_id = NULL
         WHERE driver_id = ?`,
      )
      .run(driverId);
  }

  verifyPassengerPassword(passengerId: string, password: string): boolean {
    if (!password || password.length > MAX_PASSWORD_LENGTH) return false;
    const row = this.db
      .prepare(`SELECT password_salt, password_hash FROM passenger_accounts WHERE passenger_id = ?`)
      .get(passengerId) as { password_salt: string | null; password_hash: string | null } | undefined;
    if (!row?.password_salt || !row?.password_hash) return false;
    return verifyPassword(password, row.password_salt, row.password_hash);
  }

  reissuePassengerEmailVerificationToken(
    email: string,
    nowMs: number = Date.now(),
  ):
    | {
        ok: true;
        passenger: AuthenticatedPassenger;
        verificationToken: string;
        verificationExpiresAtIso: string;
      }
    | { ok: false; reason: "not_found" | "already_verified" } {
    const emailNorm = email.trim().toLowerCase();
    const row = this.db
      .prepare(
        `SELECT passenger_id, email, display_name, email_verified, google_sub
         FROM passenger_accounts WHERE email = ?`,
      )
      .get(emailNorm) as
      | {
          passenger_id: string;
          email: string;
          display_name: string;
          email_verified: number;
          google_sub: string | null;
        }
      | undefined;
    if (!row) return { ok: false, reason: "not_found" };
    if (row.email_verified === 1) return { ok: false, reason: "already_verified" };

    const verificationToken = crypto.randomBytes(24).toString("hex");
    const verificationTokenHash = hashSessionToken(verificationToken);
    const verificationExpiresAtIso = new Date(nowMs + 24 * 3600 * 1000).toISOString();

    this.db
      .prepare(
        `UPDATE passenger_accounts
         SET email_verify_token_hash = ?,
             email_verify_expires_at_iso = ?
         WHERE passenger_id = ?`,
      )
      .run(verificationTokenHash, verificationExpiresAtIso, row.passenger_id);

    return {
      ok: true,
      passenger: {
        passengerId: row.passenger_id,
        email: row.email,
        displayName: row.display_name,
        emailVerified: false,
        authProvider: row.google_sub ? "google" : "password",
      },
      verificationToken,
      verificationExpiresAtIso,
    };
  }

  createPassengerPasswordResetToken(
    email: string,
    ttlMinutes = 30,
    nowMs: number = Date.now(),
  ): {
    passengerId: string;
    email: string;
    displayName: string;
    rawToken: string;
    expiresAtIso: string;
  } | null {
    const emailNorm = email.trim().toLowerCase();
    const row = this.db
      .prepare(`SELECT passenger_id, email, display_name FROM passenger_accounts WHERE email = ?`)
      .get(emailNorm) as
      | { passenger_id: string; email: string; display_name: string }
      | undefined;
    if (!row) return null;

    const nowIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + ttlMinutes * 60_000).toISOString();
    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashSessionToken(rawToken);

    this.db
      .prepare(`DELETE FROM passenger_password_reset_tokens WHERE passenger_id = ? OR expires_at_iso <= ?`)
      .run(row.passenger_id, nowIso);
    this.db
      .prepare(
        `INSERT INTO passenger_password_reset_tokens (token_hash, passenger_id, created_at_iso, expires_at_iso, used_at_iso)
         VALUES (?, ?, ?, ?, NULL)`,
      )
      .run(tokenHash, row.passenger_id, nowIso, expiresAtIso);

    return {
      passengerId: row.passenger_id,
      email: row.email,
      displayName: row.display_name,
      rawToken,
      expiresAtIso,
    };
  }

  consumePassengerPasswordResetToken(
    rawToken: string,
    newPassword: string,
    nowMs: number = Date.now(),
  ): { ok: true; passengerId: string } | { ok: false; error: string } {
    if (!newPassword || newPassword.length < 8 || newPassword.length > MAX_PASSWORD_LENGTH) {
      return { ok: false, error: "A nova senha deve ter entre 8 e 128 caracteres." };
    }
    const clean = rawToken.trim();
    if (clean.length < 16) {
      return { ok: false, error: "Link de redefinição inválido." };
    }
    const tokenHash = hashSessionToken(clean);
    const nowIso = new Date(nowMs).toISOString();
    const row = this.db
      .prepare(
        `SELECT passenger_id, expires_at_iso, used_at_iso
         FROM passenger_password_reset_tokens
         WHERE token_hash = ?`,
      )
      .get(tokenHash) as
      | { passenger_id: string; expires_at_iso: string; used_at_iso: string | null }
      | undefined;

    if (!row || row.used_at_iso || row.expires_at_iso <= nowIso) {
      return { ok: false, error: "Token de redefinição inválido ou expirado." };
    }

    const { salt, hash } = hashPassword(newPassword);
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      this.db
        .prepare(
          `UPDATE passenger_password_reset_tokens SET used_at_iso = ? WHERE token_hash = ?`,
        )
        .run(nowIso, tokenHash);
      this.db
        .prepare(
          `UPDATE passenger_accounts
           SET password_salt = ?,
               password_hash = ?,
               email_verified = 1,
               email_verify_token_hash = NULL,
               email_verify_expires_at_iso = NULL
           WHERE passenger_id = ?`,
        )
        .run(salt, hash, row.passenger_id);
      this.db
        .prepare(`DELETE FROM passenger_sessions WHERE passenger_id = ?`)
        .run(row.passenger_id);
      // RT-P1-4: Password reset MUST immediately revoke all delegated A2A Bearer tokens (`orp_...`)
      this.db
        .prepare(
          `UPDATE passenger_a2a_tokens
           SET revoked_at_iso = ?
           WHERE passenger_id = ? AND revoked_at_iso IS NULL`,
        )
        .run(nowIso, row.passenger_id);
      this.db.exec("COMMIT;");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {
        // Ignore rollback if transaction was not active
      }
      throw err;
    }

    return { ok: true, passengerId: row.passenger_id };
  }

  createPassengerA2aToken(input: {
    passengerId: string;
    label: string;
    scopes?: ReadonlyArray<string>;
    ttlDays?: number;
    nowMs?: number;
  }):
    | {
        ok: true;
        rawToken: string;
        token: {
          tokenId: string;
          label: string;
          tokenPrefix: string;
          scopes: string[];
          createdAtIso: string;
          expiresAtIso: string;
        };
      }
    | { ok: false; code: "UNVERIFIED" | "MAX_TOKENS_REACHED" | "NOT_FOUND"; error: string } {
    const nowMs = input.nowMs ?? Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const acct = this.db
      .prepare(`SELECT passenger_id, email_verified FROM passenger_accounts WHERE passenger_id = ?`)
      .get(input.passengerId) as { passenger_id: string; email_verified: number } | undefined;
    if (!acct) {
      return { ok: false, code: "NOT_FOUND", error: "Conta de passageiro não encontrada." };
    }
    if (acct.email_verified !== 1) {
      return {
        ok: false,
        code: "UNVERIFIED",
        error: "Confirme seu e-mail (ou entre com Google) antes de gerar tokens A2A pessoais.",
      };
    }

    const activeCountRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM passenger_a2a_tokens
         WHERE passenger_id = ? AND revoked_at_iso IS NULL AND expires_at_iso > ?`,
      )
      .get(input.passengerId, nowIso) as { cnt: number };
    if (Number(activeCountRow.cnt) >= 5) {
      return {
        ok: false,
        code: "MAX_TOKENS_REACHED",
        error: "Limite de 5 tokens A2A ativos atingido. Revogue um token antigo antes de criar outro.",
      };
    }

    const allowedScopes = new Set([
      "openride:quote",
      "openride:book",
      "openride:ride:read",
      "openride:passenger:*",
    ]);
    const cleanScopes =
      input.scopes && input.scopes.length > 0
        ? Array.from(new Set(input.scopes.map((s) => s.trim()).filter((s) => allowedScopes.has(s))))
        : ["openride:quote", "openride:book", "openride:ride:read"];
    const finalScopes =
      cleanScopes.length > 0
        ? cleanScopes
        : ["openride:quote", "openride:book", "openride:ride:read"];

    // RT-P1-4: Clamp personal A2A Bearer token lifetime to at most 90 days (never 365d)
    const ttlDays = Math.max(1, Math.min(90, Math.round(input.ttlDays ?? 90)));
    const expiresAtIso = new Date(nowMs + ttlDays * 86_400_000).toISOString();
    const tokenId = `ptok_${crypto.randomBytes(8).toString("hex")}`;
    const rawToken = `orp_${crypto.randomBytes(32).toString("hex")}`;
    const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
    const tokenPrefix = `${rawToken.slice(0, 12)}…${rawToken.slice(-4)}`;
    const cleanLabel = (input.label || "Meu Agente IA").trim().slice(0, 60) || "Meu Agente IA";

    this.db
      .prepare(
        `INSERT INTO passenger_a2a_tokens (
          token_id, passenger_id, label, token_hash, token_prefix, scopes_json,
          created_at_iso, last_used_at_iso, expires_at_iso, revoked_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL)`,
      )
      .run(
        tokenId,
        input.passengerId,
        cleanLabel,
        tokenHash,
        tokenPrefix,
        JSON.stringify(finalScopes),
        nowIso,
        expiresAtIso,
      );

    return {
      ok: true,
      rawToken,
      token: {
        tokenId,
        label: cleanLabel,
        tokenPrefix,
        scopes: finalScopes,
        createdAtIso: nowIso,
        expiresAtIso,
      },
    };
  }

  listPassengerA2aTokens(passengerId: string): Array<{
    tokenId: string;
    label: string;
    tokenPrefix: string;
    scopes: string[];
    createdAtIso: string;
    lastUsedAtIso?: string;
    expiresAtIso: string;
    revokedAtIso?: string;
    active: boolean;
  }> {
    const nowIso = new Date().toISOString();
    const rows = this.db
      .prepare(
        `SELECT token_id, label, token_prefix, scopes_json, created_at_iso,
                last_used_at_iso, expires_at_iso, revoked_at_iso
         FROM passenger_a2a_tokens
         WHERE passenger_id = ?
         ORDER BY created_at_iso DESC
         LIMIT 20`,
      )
      .all(passengerId) as Array<{
      token_id: string;
      label: string;
      token_prefix: string;
      scopes_json: string;
      created_at_iso: string;
      last_used_at_iso: string | null;
      expires_at_iso: string;
      revoked_at_iso: string | null;
    }>;

    return rows.map((r) => {
      let scopes: string[] = [];
      try {
        const parsed = JSON.parse(r.scopes_json);
        if (Array.isArray(parsed)) scopes = parsed.filter((x): x is string => typeof x === "string");
      } catch {
        scopes = [];
      }
      return {
        tokenId: r.token_id,
        label: r.label,
        tokenPrefix: r.token_prefix,
        scopes,
        createdAtIso: r.created_at_iso,
        lastUsedAtIso: r.last_used_at_iso ?? undefined,
        expiresAtIso: r.expires_at_iso,
        revokedAtIso: r.revoked_at_iso ?? undefined,
        active: !r.revoked_at_iso && r.expires_at_iso > nowIso,
      };
    });
  }

  revokePassengerA2aToken(
    passengerId: string,
    tokenId: string,
    nowIso: string = new Date().toISOString(),
  ): boolean {
    const res = this.db
      .prepare(
        `UPDATE passenger_a2a_tokens
         SET revoked_at_iso = ?
         WHERE passenger_id = ? AND token_id = ? AND revoked_at_iso IS NULL`,
      )
      .run(nowIso, passengerId, tokenId);
    return Number(res.changes) > 0;
  }

  verifyPassengerA2aToken(
    rawToken: string | undefined,
    nowMs: number = Date.now(),
  ): { passengerId: string; displayName: string; emailVerified: boolean; scopes: string[]; tokenId: string } | null {
    const clean = (rawToken ?? "").trim();
    if (!clean.startsWith("orp_") || clean.length < 32 || clean.length > 160) return null;
    const tokenHash = crypto.createHash("sha256").update(clean).digest("hex");
    const nowIso = new Date(nowMs).toISOString();
    const row = this.db
      .prepare(
        `SELECT t.token_id, t.passenger_id, t.scopes_json, t.expires_at_iso, t.revoked_at_iso,
                p.display_name, p.email_verified
         FROM passenger_a2a_tokens t
         JOIN passenger_accounts p ON p.passenger_id = t.passenger_id
         WHERE t.token_hash = ?`,
      )
      .get(tokenHash) as
      | {
          token_id: string;
          passenger_id: string;
          scopes_json: string;
          expires_at_iso: string;
          revoked_at_iso: string | null;
          display_name: string;
          email_verified: number;
        }
      | undefined;

    if (!row || row.revoked_at_iso || row.expires_at_iso <= nowIso || row.email_verified !== 1) {
      return null;
    }

    this.db
      .prepare(`UPDATE passenger_a2a_tokens SET last_used_at_iso = ? WHERE token_id = ?`)
      .run(nowIso, row.token_id);

    let scopes: string[] = [];
    try {
      const parsed = JSON.parse(row.scopes_json);
      if (Array.isArray(parsed)) scopes = parsed.filter((x): x is string => typeof x === "string");
    } catch {
      scopes = ["openride:quote", "openride:book", "openride:ride:read"];
    }
    return {
      passengerId: row.passenger_id,
      displayName: row.display_name,
      emailVerified: true,
      scopes,
      tokenId: row.token_id,
    };
  }

  purgePassengerA2aTokens(passengerId: string): number {
    const res = this.db
      .prepare(`DELETE FROM passenger_a2a_tokens WHERE passenger_id = ?`)
      .run(passengerId);
    return Number(res.changes);
  }

  deletePassengerAccount(passengerId: string): boolean {
    const res = this.db
      .prepare(`DELETE FROM passenger_accounts WHERE passenger_id = ?`)
      .run(passengerId);
    return Number(res.changes) > 0;
  }

  getDriverExtendedPrivacyExport(driverId: string, nowMs: number = Date.now()): {
    publicSlug: string | null;
    hasGoogleLinked: boolean;
    googleDriveConnected: boolean;
    googleDriveConnectedAtIso?: string;
    publicProfileDiscreet: boolean;
    showAvatarPublicly: boolean;
    vehicle: {
      model: string | null;
      color: string | null;
      year: number | null;
      plateConfigured: boolean;
      features: VehicleFeatureCode[];
    };
    pixApiProvider: string | null;
    twoFactorStatus: TwoFactorStatus;
    trustedDevices: TrustedDeviceSummary[];
    onlineState: {
      online: boolean;
      onlineSinceIso?: string;
      lastLat?: number;
      lastLng?: number;
      lastUpdatedAtIso?: string;
    };
  } | null {
    const row = this.db
      .prepare(
        `SELECT public_slug, google_sub, google_drive_refresh_token_enc, google_drive_connected_at_iso,
                public_profile_discreet, show_avatar_publicly,
                vehicle_model, vehicle_color, vehicle_year, vehicle_plate_enc, vehicle_features_json
         FROM driver_accounts WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          public_slug: string | null;
          google_sub: string | null;
          google_drive_refresh_token_enc: string | null;
          google_drive_connected_at_iso: string | null;
          public_profile_discreet: number;
          show_avatar_publicly: number;
          vehicle_model: string | null;
          vehicle_color: string | null;
          vehicle_year: number | null;
          vehicle_plate_enc: string | null;
          vehicle_features_json: string | null;
        }
      | undefined;
    if (!row) return null;
    const pixApiRow = this.db
      .prepare(`SELECT provider FROM driver_pix_api_configs WHERE driver_id = ?`)
      .get(driverId) as { provider?: string } | undefined;
    let parsedFeatures: unknown[] = [];
    if (row.vehicle_features_json) {
      try {
        const arr = JSON.parse(row.vehicle_features_json);
        if (Array.isArray(arr)) parsedFeatures = arr;
      } catch {
        parsedFeatures = [];
      }
    }
    return {
      publicSlug: row.public_slug ?? null,
      hasGoogleLinked: Boolean(row.google_sub),
      googleDriveConnected: Boolean(row.google_drive_refresh_token_enc),
      googleDriveConnectedAtIso: row.google_drive_connected_at_iso ?? undefined,
      publicProfileDiscreet: row.public_profile_discreet !== 0,
      showAvatarPublicly: row.show_avatar_publicly === 1,
      vehicle: {
        model: row.vehicle_model ?? null,
        color: row.vehicle_color ?? null,
        year: row.vehicle_year ?? null,
        plateConfigured: Boolean(row.vehicle_plate_enc),
        features: sanitizeVehicleFeatures(parsedFeatures),
      },
      pixApiProvider: pixApiRow?.provider ?? null,
      twoFactorStatus: this.getTwoFactorStatus(driverId, nowMs),
      trustedDevices: this.listTrustedDevices(driverId, nowMs),
      onlineState: this.getDriverOnlineState(driverId),
    };
  }

  setDriverOnlineState(
    driverId: string,
    input: { online: boolean; lat?: number; lng?: number; nowIso?: string },
  ): {
    online: boolean;
    onlineSinceIso?: string;
    lastLat?: number;
    lastLng?: number;
    lastUpdatedAtIso?: string;
  } {
    const nowIso = input.nowIso ?? new Date().toISOString();
    if (input.online) {
      const hasCoords =
        typeof input.lat === "number" &&
        Number.isFinite(input.lat) &&
        typeof input.lng === "number" &&
        Number.isFinite(input.lng);
      this.db
        .prepare(
          `UPDATE driver_accounts
           SET is_online = 1,
               online_since_iso = COALESCE(online_since_iso, ?),
               last_gps_lat = CASE WHEN ? THEN ? ELSE last_gps_lat END,
               last_gps_lng = CASE WHEN ? THEN ? ELSE last_gps_lng END,
               last_gps_updated_at_iso = CASE WHEN ? THEN ? ELSE last_gps_updated_at_iso END
           WHERE driver_id = ?`,
        )
        .run(
          nowIso,
          hasCoords ? 1 : 0,
          hasCoords ? input.lat! : null,
          hasCoords ? 1 : 0,
          hasCoords ? input.lng! : null,
          hasCoords ? 1 : 0,
          nowIso,
          driverId,
        );
    } else {
      this.db
        .prepare(
          `UPDATE driver_accounts
           SET is_online = 0,
               online_since_iso = NULL,
               last_gps_lat = NULL,
               last_gps_lng = NULL,
               last_gps_updated_at_iso = NULL
           WHERE driver_id = ?`,
        )
        .run(driverId);
    }
    return this.getDriverOnlineState(driverId);
  }

  getDriverOnlineState(driverId: string): {
    online: boolean;
    onlineSinceIso?: string;
    lastLat?: number;
    lastLng?: number;
    lastUpdatedAtIso?: string;
  } {
    const row = this.db
      .prepare(
        `SELECT is_online, online_since_iso, last_gps_lat, last_gps_lng, last_gps_updated_at_iso
         FROM driver_accounts
         WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          is_online: number;
          online_since_iso: string | null;
          last_gps_lat: number | null;
          last_gps_lng: number | null;
          last_gps_updated_at_iso: string | null;
        }
      | undefined;
    if (!row || row.is_online !== 1) {
      return { online: false };
    }
    return {
      online: true,
      onlineSinceIso: row.online_since_iso ?? undefined,
      lastLat: typeof row.last_gps_lat === "number" ? row.last_gps_lat : undefined,
      lastLng: typeof row.last_gps_lng === "number" ? row.last_gps_lng : undefined,
      lastUpdatedAtIso: row.last_gps_updated_at_iso ?? undefined,
    };
  }

  close(): void {
    this.db.close();
  }
}
