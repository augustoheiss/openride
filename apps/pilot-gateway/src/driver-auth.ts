import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import type { DriverPixAccountConfig, DriverPixApiConfig, PixApiProviderKind } from "@openride/mcp-driver-tools";

export const SESSION_COOKIE_NAME = "openride_session" as const;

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
  pixKey: z.string().max(120).optional(),
  hasEarDeclaration: z.boolean().default(true),
  hasAppInsuranceDeclaration: z.boolean().default(true),
  rememberMe: z.boolean().default(true),
});
export type DriverRegisterInput = z.infer<typeof DriverRegisterInputSchema>;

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
}

function hashPassword(password: string): { salt: string; hash: string } {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return { salt, hash };
}

function verifyPassword(password: string, salt: string, expectedHashHex: string): boolean {
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHashHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function hashSessionToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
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
    if (key) result[key] = decodeURIComponent(val);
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
    "SameSite=Strict",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function buildClearSessionCookieHeader(): string {
  return `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`;
}

export class DriverAuthService {
  private readonly db: DatabaseSync;

  constructor(dbPath = ":memory:") {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec("PRAGMA busy_timeout = 5000;");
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
        created_at_iso TEXT NOT NULL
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

      CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON driver_sessions (expires_at_iso);
    `);
  }

  createAccount(input: {
    driverId?: string;
    email: string;
    password: string;
    displayName: string;
    city: string;
    pixKey?: string;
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

    this.db
      .prepare(
        `INSERT INTO driver_accounts (
          driver_id, email, password_salt, password_hash, display_name, city, pix_key, created_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(driverId, emailNorm, salt, hash, input.displayName.trim(), input.city.trim(), cleanPix, now);

    return {
      driverId,
      email: emailNorm,
      displayName: input.displayName.trim(),
      city: input.city.trim(),
      pixKey: cleanPix ?? undefined,
    };
  }

  authenticateCredentials(email: string, password: string): AuthenticatedDriver | null {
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

    if (!row) return null;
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

  createSession(
    driverId: string,
    rememberMe = true,
    nowMs: number = Date.now(),
  ): { rawToken: string; maxAgeSeconds: number } {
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
    this.db.prepare(`DELETE FROM driver_sessions WHERE expires_at_iso <= ?`).run(nowIso);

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
      .prepare(`SELECT driver_id, email, display_name, city, pix_key FROM driver_accounts ORDER BY created_at_iso ASC`)
      .all() as Array<{
      driver_id: string;
      email: string;
      display_name: string;
      city: string;
      pix_key: string | null;
    }>;

    return rows.map((r) => ({
      driverId: r.driver_id,
      email: r.email,
      displayName: r.display_name,
      city: r.city,
      pixKey: r.pix_key ?? undefined,
    }));
  }

  getPixConfig(driverId: string): DriverPixAccountConfig | undefined {
    const row = this.db
      .prepare(`SELECT display_name, city, pix_key FROM driver_accounts WHERE driver_id = ?`)
      .get(driverId) as { display_name: string; city: string; pix_key: string | null } | undefined;

    if (!row?.pix_key) return undefined;
    return {
      pixKey: row.pix_key,
      merchantName: row.display_name,
      merchantCity: row.city,
    };
  }

  updatePixKey(driverId: string, pixKey: string): void {
    const cleaned = pixKey.trim() || null;
    this.db
      .prepare(`UPDATE driver_accounts SET pix_key = ? WHERE driver_id = ?`)
      .run(cleaned, driverId);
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
    return {
      ...base,
      provider: row.provider,
      apiBaseUrl: row.api_base_url ?? undefined,
      apiToken: row.api_token ?? undefined,
    };
  }

  updatePixApiConfig(
    driverId: string,
    input: { provider: PixApiProviderKind; apiBaseUrl?: string; apiToken?: string },
  ): void {
    const now = new Date().toISOString();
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
        input.apiToken?.trim() || null,
        now,
      );
  }

  close(): void {
    this.db.close();
  }
}
