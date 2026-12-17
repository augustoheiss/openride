import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { assertSafeAgentUrl } from "@openride/directory";
import { normalizeZone, type GeocodedPlace, type GeocodingPort } from "@openride/protocol";

export type NoCardMapsProviderId = "tomtom" | "geoapify" | "locationiq";

export const NO_CARD_MAPS_PROVIDERS_PRIORITY: readonly NoCardMapsProviderId[] = [
  "tomtom",
  "geoapify",
  "locationiq",
] as const;

export type MapsProviderGuardStatus =
  | "ACTIVE"
  | "PAUSED_MANUAL"
  | "LOCKED_QUOTA"
  | "LOCKED_BILLING_OR_API_CHANGE";

export type MapsGuardrailAlertKind =
  | "warning_80"
  | "blocked_quota"
  | "blocked_billing_or_api_change";

export interface MapsGuardrailAlertPayload {
  kind: MapsGuardrailAlertKind;
  provider: NoCardMapsProviderId;
  providerLabel: string;
  reason: string;
  dailyUsed: number;
  dailyCap: number;
  monthlyUsed: number;
  monthlyCap: number;
  fallbackActive: string;
  occurredAtIso: string;
}

export interface NoCardProviderConfig {
  apiKey?: string;
  dailyCap?: number;
  monthlyCap?: number;
  /** Override base URLs for deterministic automated testing only */
  baseUrl?: string;
  geocodeBaseUrl?: string;
  routingBaseUrl?: string;
}

export interface MapsGuardrailConfig {
  tomtom?: NoCardProviderConfig;
  geoapify?: NoCardProviderConfig;
  locationiq?: NoCardProviderConfig;
  /** Start with 100% free OSM/ViaCEP/OSRM only (ignores external keys until admin turns off) */
  globalFreeOnlyMode?: boolean;
  /** Require explicit admin unlock even after quota lock (default true for zero-surprise safety) */
  requireExplicitAdminUnlock?: boolean;
  /** Geocode SQLite cache TTL in days (default 30) */
  geocodeCacheTtlDays?: number;
  /** Route SQLite cache TTL in days (default 7) */
  routeCacheTtlDays?: number;
  /** HTTP timeout per external maps call in ms (default 3500) */
  timeoutMs?: number;
  /** Consecutive network/5xx errors before locking provider (default 3) */
  consecutiveFailureLockThreshold?: number;
  /** Optional clock override for deterministic tests */
  now?: () => Date;
  /** Optional fetch override for deterministic tests */
  fetchImpl?: typeof fetch;
  /** Async alert hook (e.g. email admin via Resend) */
  onAlert?: (alert: MapsGuardrailAlertPayload) => void | Promise<void>;
}

export interface MapsProviderDescriptor {
  id: NoCardMapsProviderId;
  rank: number;
  displayName: string;
  requiresCreditCard: false;
  freeTierSummary: string;
  defaultDailyCap: number;
  defaultMonthlyCap: number;
  attributionText: string;
  attributionUrl: string;
  supportsRoutingFallback: boolean;
  termsNote: string;
}

export const NO_CARD_PROVIDER_CATALOG: Record<NoCardMapsProviderId, MapsProviderDescriptor> = {
  tomtom: {
    id: "tomtom",
    rank: 1,
    displayName: "TomTom (Evaluation · Sem Cartão)",
    requiresCreditCard: false,
    freeTierSummary: "Sem cartão · 2.500 req/dia grátis (guardrail padrão: 2.000/dia · 55.000/mês)",
    defaultDailyCap: 2000,
    defaultMonthlyCap: 55_000,
    attributionText: "Busca & Rotas: © TomTom",
    attributionUrl: "https://www.tomtom.com/",
    supportsRoutingFallback: true,
    termsNote:
      "Base comercial automotiva no Brasil (números de porta, condomínios, hospitais e POIs) + fallback de rota com trânsito caso o OSRM falhe.",
  },
  geoapify: {
    id: "geoapify",
    rank: 2,
    displayName: "Geoapify (Free Tier)",
    requiresCreditCard: false,
    freeTierSummary: "Sem cartão · 3.000 créditos/dia (guardrail padrão: 2.400/dia · 65.000/mês)",
    defaultDailyCap: 2400,
    defaultMonthlyCap: 65_000,
    attributionText: "Powered by Geoapify · © OpenStreetMap",
    attributionUrl: "https://www.geoapify.com/",
    supportsRoutingFallback: true,
    termsNote:
      "Multi-fonte (OSM + OpenAddresses + Who's on First) com fallback de rota opcional se o OSRM público falhar.",
  },
  locationiq: {
    id: "locationiq",
    rank: 3,
    displayName: "LocationIQ (Free Tier)",
    requiresCreditCard: false,
    freeTierSummary: "Sem cartão · 5.000 req/dia (guardrail padrão: 4.000/dia · 110.000/mês)",
    defaultDailyCap: 4000,
    defaultMonthlyCap: 110_000,
    attributionText: "Search by LocationIQ.com",
    attributionUrl: "https://locationiq.com/",
    supportsRoutingFallback: false,
    termsNote: "Autocomplete/Geocoding OSM gerenciado sem cartão (exibe crédito obrigatório no rodapé).",
  },
};

export interface MapsProviderDashboardItem {
  provider: NoCardMapsProviderId;
  rank: number;
  displayName: string;
  configured: boolean;
  requiresCreditCard: false;
  freeTierSummary: string;
  termsNote: string;
  supportsRoutingFallback: boolean;
  status: MapsProviderGuardStatus;
  effectiveState: "ACTIVE" | "UNCONFIGURED" | "GLOBAL_FREE_ONLY" | MapsProviderGuardStatus;
  dailyUsed: number;
  dailyCap: number;
  monthlyUsed: number;
  monthlyCap: number;
  cacheHitsToday: number;
  errorsToday: number;
  consecutiveFailures: number;
  lockedReason: string | null;
  lockedAtIso: string | null;
  approvedByAdminAtIso: string | null;
}

export interface MapsGuardrailEventRecord {
  id: number;
  provider: string;
  eventType: string;
  reason: string;
  dailyUsed: number;
  dailyCap: number;
  monthlyUsed: number;
  monthlyCap: number;
  createdAtIso: string;
}

export interface MapsGuardrailDashboardSnapshot {
  policy: {
    googleMapsDisabledByPolicy: true;
    zeroCreditCardPolicy: true;
    requireExplicitAdminUnlock: boolean;
    globalFreeOnlyMode: boolean;
  };
  cascadeOrder: string[];
  cacheStats: {
    geocodeEntries: number;
    routeEntries: number;
    totalGeocodeHits: number;
    totalRouteHits: number;
  };
  providers: MapsProviderDashboardItem[];
  recentEvents: MapsGuardrailEventRecord[];
  generatedAtIso: string;
}

const BR_STATE_TO_UF: Record<string, string> = {
  acre: "AC",
  alagoas: "AL",
  amapa: "AP",
  amazonas: "AM",
  bahia: "BA",
  ceara: "CE",
  "distrito federal": "DF",
  "espirito santo": "ES",
  goias: "GO",
  maranhao: "MA",
  "mato grosso": "MT",
  "mato grosso do sul": "MS",
  "minas gerais": "MG",
  para: "PA",
  paraiba: "PB",
  parana: "PR",
  pernambuco: "PE",
  piaui: "PI",
  "rio de janeiro": "RJ",
  "rio grande do norte": "RN",
  "rio grande do sul": "RS",
  rondonia: "RO",
  roraima: "RR",
  "santa catarina": "SC",
  "sao paulo": "SP",
  sergipe: "SE",
  tocantins: "TO",
};

function normalizeBrUf(raw?: string): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.trim();
  if (/^[A-Za-z]{2}$/.test(cleaned)) {
    return cleaned.toUpperCase();
  }
  const normalized = cleaned
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
  return BR_STATE_TO_UF[normalized];
}

function sanitizeSecretText(raw: string, knownSecrets: readonly string[] = []): string {
  let clean = raw
    .replace(/(apiKey|api_key|key|token)(?:=|%3D)([^&\s"']+)/gi, "$1=[REDACTED]")
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, "$1[REDACTED]");
  for (const secret of knownSecrets) {
    const s = secret.trim();
    if (s.length >= 6) {
      clean = clean.split(s).join("[REDACTED]");
      const enc = encodeURIComponent(s);
      if (enc !== s) {
        clean = clean.split(enc).join("[REDACTED]");
      }
    }
  }
  return clean.slice(0, 320);
}

function parsePositiveIntEnv(name: string): number | undefined {
  const raw = process.env[name]?.trim();
  if (!raw) return undefined;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return undefined;
  return Math.floor(n);
}

export function resolveMapsGuardrailConfigFromEnv(): MapsGuardrailConfig {
  const globalFreeRaw = process.env.OPENRIDE_MAPS_FREE_ONLY_MODE?.trim().toLowerCase();
  const unlockRaw = process.env.OPENRIDE_MAPS_REQUIRE_ADMIN_UNLOCK?.trim().toLowerCase();

  return {
    tomtom: {
      apiKey: process.env.OPENRIDE_TOMTOM_API_KEY?.trim() || undefined,
      dailyCap: parsePositiveIntEnv("OPENRIDE_TOMTOM_DAILY_CAP"),
      monthlyCap: parsePositiveIntEnv("OPENRIDE_TOMTOM_MONTHLY_CAP"),
    },
    geoapify: {
      apiKey: process.env.OPENRIDE_GEOAPIFY_API_KEY?.trim() || undefined,
      dailyCap: parsePositiveIntEnv("OPENRIDE_GEOAPIFY_DAILY_CAP"),
      monthlyCap: parsePositiveIntEnv("OPENRIDE_GEOAPIFY_MONTHLY_CAP"),
    },
    locationiq: {
      apiKey: process.env.OPENRIDE_LOCATIONIQ_API_KEY?.trim() || undefined,
      dailyCap: parsePositiveIntEnv("OPENRIDE_LOCATIONIQ_DAILY_CAP"),
      monthlyCap: parsePositiveIntEnv("OPENRIDE_LOCATIONIQ_MONTHLY_CAP"),
    },
    globalFreeOnlyMode: globalFreeRaw === "true" || globalFreeRaw === "1",
    requireExplicitAdminUnlock: unlockRaw === undefined ? true : unlockRaw !== "false" && unlockRaw !== "0",
    geocodeCacheTtlDays: parsePositiveIntEnv("OPENRIDE_MAPS_GEOCODE_CACHE_TTL_DAYS") ?? 30,
    routeCacheTtlDays: parsePositiveIntEnv("OPENRIDE_MAPS_ROUTE_CACHE_TTL_DAYS") ?? 7,
  };
}

const BILLING_OR_QUOTA_TRIGGERS = [
  "payment",
  "billing",
  "credit card",
  "upgrade",
  "subscription",
  "plan expired",
  "over_query_limit",
  "over_daily_limit",
  "request_denied",
  "quota",
  "daily limit",
  "monthly limit",
  "credits exhausted",
  "unauthorized",
  "forbidden",
  "invalid api key",
  "apikey",
  "account suspended",
  "deprecated",
  "retired",
  "not authorized",
];

/**
 * Distinguishes permanent billing/auth/quota-exhaustion signals (which MUST permanently lock
 * the provider for R$ 0,00 safety) from transient per-second HTTP 429 bursts (which enter a
 * short exponential cooldown instead of permanently disabling all 3 maps tiers on a viral spike).
 */
export function isBillingOrPlanChangeSignal(httpStatus?: number, errorBody?: string): boolean {
  if (httpStatus === 401 || httpStatus === 402 || httpStatus === 403) {
    return true;
  }
  const text = (errorBody ?? "").toLowerCase();
  if (text && BILLING_OR_QUOTA_TRIGGERS.some((token) => text.includes(token))) {
    return true;
  }
  return false;
}

export function isTransientRateLimitSignal(httpStatus?: number, errorBody?: string): boolean {
  if (isBillingOrPlanChangeSignal(httpStatus, errorBody)) {
    return false;
  }
  if (httpStatus === 429) {
    return true;
  }
  const text = (errorBody ?? "").toLowerCase();
  return text.includes("too many requests") || text.includes("rate limit");
}

function getDayKey(now: Date): string {
  return now.toISOString().slice(0, 10);
}

function getMonthKey(now: Date): string {
  return now.toISOString().slice(0, 7);
}

function hashKey(raw: string): string {
  return crypto.createHash("sha256").update(raw).digest("hex");
}

function isDirectCoordsOrMapsUrlQuery(cleaned: string): boolean {
  if (/^https?:\/\//i.test(cleaned)) return true;
  return /^\s*(?:lat\s*[:=]\s*)?(-?\d{1,2}(?:[.,]\d+)?)\s*[,;\s]\s*(?:lon|lng|long)?\s*[:=]?\s*(-?\d{1,3}(?:[.,]\d+)?)\s*$/i.test(
    cleaned,
  );
}

export interface RoutePreviewResult {
  ok: true;
  provider: "osrm" | "tomtom-routing" | "geoapify-routing" | "direct-fallback";
  cached: boolean;
  distanceKm: number;
  durationMin: number;
  coordinates: Array<[number, number]>;
}

/**
 * Persistent SQLite Budget Governor & Zero-Cost-Surprise Circuit Breaker for No-Card Maps Providers.
 *
 * Guarantees:
 * - Google Maps Platform is intentionally NOT supported in this phase (zero credit-card exposure).
 * - Enforces hard daily + monthly caps persisted in SQLite across restarts/deploys.
 * - Immediately locks any provider on quota exhaustion OR HTTP 401/402/403/429 / billing/API changes.
 * - Never auto-unlocks a locked provider without explicit admin approval in /admin/verificacao.
 * - Emits clear async notifications (e.g. email) when reaching 80% warning or when blocking a provider.
 */
export class MapsBudgetGovernor {
  private readonly db: DatabaseSync;
  private readonly cfg: MapsGuardrailConfig;
  private readonly nowFn: () => Date;
  private readonly geocodeTtlMs: number;
  private readonly routeTtlMs: number;
  private readonly consecutiveFailureThreshold: number;
  private closed = false;

  constructor(dbPath: string, config: MapsGuardrailConfig = {}) {
    this.cfg = config;
    this.nowFn = config.now ?? (() => new Date());
    this.geocodeTtlMs = Math.max(1, config.geocodeCacheTtlDays ?? 30) * 86_400_000;
    this.routeTtlMs = Math.max(1, config.routeCacheTtlDays ?? 7) * 86_400_000;
    this.consecutiveFailureThreshold = Math.max(1, config.consecutiveFailureLockThreshold ?? 3);

    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`PRAGMA journal_mode = WAL;`);
    this.db.exec(`PRAGMA busy_timeout = 5000;`);
    this.migrate();
    this.seedDefaults();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS maps_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS maps_provider_state (
        provider TEXT PRIMARY KEY,
        status TEXT NOT NULL DEFAULT 'ACTIVE',
        daily_cap INTEGER NOT NULL,
        monthly_cap INTEGER NOT NULL,
        locked_reason TEXT,
        locked_at_iso TEXT,
        approved_by_admin_at_iso TEXT,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        last_warn_day_key TEXT,
        last_warn_month_key TEXT,
        last_block_alert_iso TEXT,
        updated_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS maps_usage_counters (
        provider TEXT NOT NULL,
        period_type TEXT NOT NULL,
        period_key TEXT NOT NULL,
        calls_count INTEGER NOT NULL DEFAULT 0,
        cache_hits INTEGER NOT NULL DEFAULT 0,
        errors_count INTEGER NOT NULL DEFAULT 0,
        updated_at_iso TEXT NOT NULL,
        PRIMARY KEY (provider, period_type, period_key)
      );

      CREATE TABLE IF NOT EXISTS maps_geocode_cache (
        cache_key TEXT PRIMARY KEY,
        query_normalized TEXT NOT NULL,
        provider TEXT NOT NULL,
        results_json TEXT NOT NULL,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        hits INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_maps_geocode_expires
        ON maps_geocode_cache (expires_at_iso);

      CREATE TABLE IF NOT EXISTS maps_route_cache (
        cache_key TEXT PRIMARY KEY,
        provider TEXT NOT NULL,
        distance_km REAL NOT NULL,
        duration_min INTEGER NOT NULL,
        coordinates_json TEXT NOT NULL,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        hits INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_maps_route_expires
        ON maps_route_cache (expires_at_iso);

      CREATE TABLE IF NOT EXISTS maps_guardrail_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        provider TEXT NOT NULL,
        event_type TEXT NOT NULL,
        reason TEXT NOT NULL,
        daily_used INTEGER NOT NULL DEFAULT 0,
        daily_cap INTEGER NOT NULL DEFAULT 0,
        monthly_used INTEGER NOT NULL DEFAULT 0,
        monthly_cap INTEGER NOT NULL DEFAULT 0,
        created_at_iso TEXT NOT NULL
      );
    `);

    // Cleanup any obsolete Tier-1 'here' cached rows from early Wave 12 builds
    this.db.prepare(`DELETE FROM maps_geocode_cache WHERE provider = 'here'`).run();
    this.db.prepare(`DELETE FROM maps_route_cache WHERE provider = 'here'`).run();
  }

  private getConfiguredSecrets(): string[] {
    const secrets: string[] = [];
    for (const p of NO_CARD_MAPS_PROVIDERS_PRIORITY) {
      const k = this.cfg[p]?.apiKey?.trim();
      if (k) secrets.push(k);
    }
    return secrets;
  }

  sanitizeText(raw: string): string {
    return sanitizeSecretText(raw, this.getConfiguredSecrets());
  }

  private seedDefaults(): void {
    const nowIso = this.nowFn().toISOString();
    const existingFree = this.db
      .prepare(`SELECT value FROM maps_settings WHERE key = 'global_free_only_mode'`)
      .get() as { value: string } | undefined;
    if (!existingFree) {
      this.db
        .prepare(`INSERT INTO maps_settings (key, value, updated_at_iso) VALUES ('global_free_only_mode', ?, ?)`)
        .run(this.cfg.globalFreeOnlyMode ? "true" : "false", nowIso);
    } else if (this.cfg.globalFreeOnlyMode === true && existingFree.value !== "true") {
      // Fail-closed emergency override: explicit OPENRIDE_MAPS_FREE_ONLY_MODE=true ALWAYS enforces free-only mode
      this.db
        .prepare(`UPDATE maps_settings SET value = 'true', updated_at_iso = ? WHERE key = 'global_free_only_mode'`)
        .run(nowIso);
    }

    for (const providerId of NO_CARD_MAPS_PROVIDERS_PRIORITY) {
      const desc = NO_CARD_PROVIDER_CATALOG[providerId];
      const provCfg = this.cfg[providerId];
      const dailyCap = provCfg?.dailyCap ?? desc.defaultDailyCap;
      const monthlyCap = provCfg?.monthlyCap ?? desc.defaultMonthlyCap;
      const existing = this.db
        .prepare(`SELECT provider, daily_cap, monthly_cap FROM maps_provider_state WHERE provider = ?`)
        .get(providerId) as { provider: string; daily_cap: number; monthly_cap: number } | undefined;
      if (!existing) {
        this.db
          .prepare(
            `INSERT INTO maps_provider_state (
              provider, status, daily_cap, monthly_cap, consecutive_failures, updated_at_iso
            ) VALUES (?, 'ACTIVE', ?, ?, 0, ?)`,
          )
          .run(providerId, dailyCap, monthlyCap, nowIso);
      } else {
        // Respect tighter env-configured caps on restart (fail-closed quota reduction)
        const nextDaily = provCfg?.dailyCap ? Math.min(existing.daily_cap, provCfg.dailyCap) : existing.daily_cap;
        const nextMonthly = provCfg?.monthlyCap
          ? Math.min(existing.monthly_cap, provCfg.monthlyCap)
          : existing.monthly_cap;
        if (nextDaily !== existing.daily_cap || nextMonthly !== existing.monthly_cap) {
          this.db
            .prepare(
              `UPDATE maps_provider_state SET daily_cap = ?, monthly_cap = ?, updated_at_iso = ? WHERE provider = ?`,
            )
            .run(nextDaily, nextMonthly, nowIso, providerId);
        }
      }
    }
  }

  getProviderConfig(provider: NoCardMapsProviderId): NoCardProviderConfig {
    return this.cfg[provider] ?? {};
  }

  isProviderConfigured(provider: NoCardMapsProviderId): boolean {
    const key = this.cfg[provider]?.apiKey?.trim();
    return Boolean(key && key.length >= 6);
  }

  isGlobalFreeOnlyMode(): boolean {
    const row = this.db
      .prepare(`SELECT value FROM maps_settings WHERE key = 'global_free_only_mode'`)
      .get() as { value: string } | undefined;
    return row?.value === "true";
  }

  isExplicitAdminUnlockRequired(): boolean {
    return this.cfg.requireExplicitAdminUnlock !== false;
  }

  setGlobalFreeOnlyMode(enabled: boolean, adminNote?: string): void {
    const nowIso = this.nowFn().toISOString();
    this.db
      .prepare(
        `INSERT INTO maps_settings (key, value, updated_at_iso)
         VALUES ('global_free_only_mode', ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_iso = excluded.updated_at_iso`,
      )
      .run(enabled ? "true" : "false", nowIso);

    this.logEvent(
      "all",
      enabled ? "GLOBAL_FREE_ONLY_ON" : "GLOBAL_FREE_ONLY_OFF",
      adminNote?.trim() ||
        (enabled
          ? "Admin ativou o modo 100% gratuito (OSM/ViaCEP/OSRM apenas)."
          : "Admin liberou o uso da cascata sem-cartão sob guardrail."),
      0,
      0,
      0,
      0,
    );
  }

  private getProviderRow(provider: NoCardMapsProviderId): {
    provider: NoCardMapsProviderId;
    status: MapsProviderGuardStatus;
    daily_cap: number;
    monthly_cap: number;
    locked_reason: string | null;
    locked_at_iso: string | null;
    approved_by_admin_at_iso: string | null;
    consecutive_failures: number;
    last_warn_day_key: string | null;
    last_warn_month_key: string | null;
    last_block_alert_iso: string | null;
  } {
    return this.db
      .prepare(`SELECT * FROM maps_provider_state WHERE provider = ?`)
      .get(provider) as {
      provider: NoCardMapsProviderId;
      status: MapsProviderGuardStatus;
      daily_cap: number;
      monthly_cap: number;
      locked_reason: string | null;
      locked_at_iso: string | null;
      approved_by_admin_at_iso: string | null;
      consecutive_failures: number;
      last_warn_day_key: string | null;
      last_warn_month_key: string | null;
      last_block_alert_iso: string | null;
    };
  }

  private getUsageForPeriod(
    provider: NoCardMapsProviderId,
    periodType: "day" | "month",
    periodKey: string,
  ): { callsCount: number; cacheHits: number; errorsCount: number } {
    const row = this.db
      .prepare(
        `SELECT calls_count, cache_hits, errors_count
         FROM maps_usage_counters
         WHERE provider = ? AND period_type = ? AND period_key = ?`,
      )
      .get(provider, periodType, periodKey) as
      | { calls_count: number; cache_hits: number; errors_count: number }
      | undefined;
    return {
      callsCount: row?.calls_count ?? 0,
      cacheHits: row?.cache_hits ?? 0,
      errorsCount: row?.errors_count ?? 0,
    };
  }

  private incrementCounter(
    provider: NoCardMapsProviderId,
    periodType: "day" | "month",
    periodKey: string,
    delta: { calls?: number; cacheHits?: number; errors?: number },
  ): void {
    const nowIso = this.nowFn().toISOString();
    this.db
      .prepare(
        `INSERT INTO maps_usage_counters (
          provider, period_type, period_key, calls_count, cache_hits, errors_count, updated_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(provider, period_type, period_key) DO UPDATE SET
          calls_count = calls_count + excluded.calls_count,
          cache_hits = cache_hits + excluded.cache_hits,
          errors_count = errors_count + excluded.errors_count,
          updated_at_iso = excluded.updated_at_iso`,
      )
      .run(
        provider,
        periodType,
        periodKey,
        delta.calls ?? 0,
        delta.cacheHits ?? 0,
        delta.errors ?? 0,
        nowIso,
      );
  }

  private logEvent(
    provider: string,
    eventType: string,
    reason: string,
    dailyUsed: number,
    dailyCap: number,
    monthlyUsed: number,
    monthlyCap: number,
  ): void {
    const nowIso = this.nowFn().toISOString();
    this.db
      .prepare(
        `INSERT INTO maps_guardrail_events (
          provider, event_type, reason, daily_used, daily_cap, monthly_used, monthly_cap, created_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        provider,
        eventType,
        sanitizeSecretText(reason),
        dailyUsed,
        dailyCap,
        monthlyUsed,
        monthlyCap,
        nowIso,
      );
    // Keep table compact (latest 150 events)
    this.db
      .prepare(
        `DELETE FROM maps_guardrail_events
         WHERE id NOT IN (SELECT id FROM maps_guardrail_events ORDER BY id DESC LIMIT 150)`,
      )
      .run();
  }

  private emitAlert(payload: MapsGuardrailAlertPayload): void {
    if (!this.cfg.onAlert) return;
    try {
      const maybePromise = this.cfg.onAlert(payload);
      if (maybePromise && typeof (maybePromise as Promise<void>).catch === "function") {
        (maybePromise as Promise<void>).catch(() => {
          // Alert email errors must NEVER break live maps serving
        });
      }
    } catch {
      // Never throw into production request path
    }
  }

  private describeNextFallback(blockedProvider: NoCardMapsProviderId): string {
    const idx = NO_CARD_MAPS_PROVIDERS_PRIORITY.indexOf(blockedProvider);
    for (let i = idx + 1; i < NO_CARD_MAPS_PROVIDERS_PRIORITY.length; i++) {
      const nextId = NO_CARD_MAPS_PROVIDERS_PRIORITY[i]!;
      if (this.isProviderConfigured(nextId) && this.getProviderRow(nextId).status === "ACTIVE") {
        return `${NO_CARD_PROVIDER_CATALOG[nextId].displayName} (e depois OSM/ViaCEP/Photon 100% gratuito)`;
      }
    }
    return "Modo 100% gratuito (OSM + ViaCEP + Photon + Nominatim + OSRM)";
  }

  private readonly providerCooldowns = new Map<
    NoCardMapsProviderId,
    { untilMs: number; streak: number }
  >();
  private readonly providerRecentCallTimestamps = new Map<NoCardMapsProviderId, number[]>();

  private static readonly PROVIDER_MAX_QPS: Record<NoCardMapsProviderId, number> = {
    tomtom: 4, // TomTom free tier = 5 QPS; keep 1 req/s safety headroom
    geoapify: 4, // Geoapify free tier = 5 QPS; keep 1 req/s safety headroom
    locationiq: 2, // LocationIQ free tier = 2 QPS
  };

  /**
   * Returns true if provider is currently in a transient burst 429 cooldown or QPS pacing window.
   */
  isProviderInCooldown(provider: NoCardMapsProviderId, nowMs: number = this.nowFn().getTime()): boolean {
    const cd = this.providerCooldowns.get(provider);
    if (!cd) return false;
    if (cd.untilMs > nowMs) return true;
    this.providerCooldowns.delete(provider);
    return false;
  }

  /**
   * Pre-flight atomic guardrail check + reservation BEFORE making any external HTTP request.
   * Returns { allowed: false } without ever spending a single call when locked, in cooldown, or at cap.
   */
  tryConsumeCall(provider: NoCardMapsProviderId): { allowed: boolean; reason?: string } {
    if (this.closed) return { allowed: false, reason: "governor_closed" };
    if (this.isGlobalFreeOnlyMode()) {
      return { allowed: false, reason: "global_free_only_mode" };
    }
    if (!this.isProviderConfigured(provider)) {
      return { allowed: false, reason: "provider_not_configured" };
    }

    const now = this.nowFn();
    const nowMs = now.getTime();
    if (this.isProviderInCooldown(provider, nowMs)) {
      return { allowed: false, reason: "provider_transient_cooldown" };
    }
    // Sliding 1-second QPS window for external providers (allows legitimate bursts like Origin+Dest+Route
    // while strictly staying under each provider's free-tier QPS burst limit)
    const cfg = this.getProviderConfig(provider);
    const isLoopbackBase =
      Boolean(cfg.baseUrl) && /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?\b/i.test(cfg.baseUrl!);
    if (!isLoopbackBase) {
      const maxQps = MapsBudgetGovernor.PROVIDER_MAX_QPS[provider];
      const windowStart = nowMs - 1000;
      const recent = (this.providerRecentCallTimestamps.get(provider) ?? []).filter(
        (ts) => ts > windowStart,
      );
      this.providerRecentCallTimestamps.set(provider, recent);
      if (recent.length >= maxQps) {
        return { allowed: false, reason: "provider_qps_paced" };
      }
    }
    const nowIso = now.toISOString();
    const dayKey = getDayKey(now);
    const monthKey = getMonthKey(now);
    const desc = NO_CARD_PROVIDER_CATALOG[provider];
    let pendingAlert: MapsGuardrailAlertPayload | null = null;
    let allowed = false;
    let denyReason: string | undefined;

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const state = this.getProviderRow(provider);
      const dayUsage = this.getUsageForPeriod(provider, "day", dayKey);
      const monthUsage = this.getUsageForPeriod(provider, "month", monthKey);

      if (state.status !== "ACTIVE") {
        // Optional auto-reset ONLY if explicitly disabled explicit-unlock AND status was LOCKED_QUOTA AND period rolled over
        const canAutoResetQuota =
          !this.isExplicitAdminUnlockRequired() &&
          state.status === "LOCKED_QUOTA" &&
          dayUsage.callsCount < state.daily_cap &&
          monthUsage.callsCount < state.monthly_cap;

        if (canAutoResetQuota) {
          this.db
            .prepare(
              `UPDATE maps_provider_state
               SET status = 'ACTIVE', locked_reason = NULL, locked_at_iso = NULL, updated_at_iso = ?
               WHERE provider = ?`,
            )
            .run(nowIso, provider);
        } else {
          denyReason = `provider_status_${state.status}`;
          this.db.exec("COMMIT");
          return { allowed: false, reason: denyReason };
        }
      }

      if (dayUsage.callsCount >= state.daily_cap || monthUsage.callsCount >= state.monthly_cap) {
        const hitWhich =
          dayUsage.callsCount >= state.daily_cap
            ? `Cota gratuita diária atingida (${dayUsage.callsCount}/${state.daily_cap} chamadas hoje)`
            : `Cota gratuita mensal atingida (${monthUsage.callsCount}/${state.monthly_cap} chamadas no mês)`;
        const lockReason = `${hitWhich}. Bloqueado automaticamente pelo guardrail para garantir custo R$ 0,00; aguardando autorização explícita no painel /admin/verificacao.`;

        this.db
          .prepare(
            `UPDATE maps_provider_state
             SET status = 'LOCKED_QUOTA',
                 locked_reason = ?,
                 locked_at_iso = ?,
                 last_block_alert_iso = ?,
                 updated_at_iso = ?
             WHERE provider = ?`,
          )
          .run(lockReason, nowIso, nowIso, nowIso, provider);

        this.logEvent(
          provider,
          "BLOCKED_QUOTA",
          lockReason,
          dayUsage.callsCount,
          state.daily_cap,
          monthUsage.callsCount,
          state.monthly_cap,
        );

        pendingAlert = {
          kind: "blocked_quota",
          provider,
          providerLabel: desc.displayName,
          reason: lockReason,
          dailyUsed: dayUsage.callsCount,
          dailyCap: state.daily_cap,
          monthlyUsed: monthUsage.callsCount,
          monthlyCap: state.monthly_cap,
          fallbackActive: this.describeNextFallback(provider),
          occurredAtIso: nowIso,
        };
        denyReason = "quota_reached_locked";
      } else {
        // Reserve 1 call atomically BEFORE sending outbound HTTP request
        this.incrementCounter(provider, "day", dayKey, { calls: 1 });
        this.incrementCounter(provider, "month", monthKey, { calls: 1 });
        const nextDaily = dayUsage.callsCount + 1;
        const nextMonthly = monthUsage.callsCount + 1;
        allowed = true;
        if (!isLoopbackBase) {
          const recent = this.providerRecentCallTimestamps.get(provider) ?? [];
          recent.push(nowMs);
          this.providerRecentCallTimestamps.set(provider, recent);
        }

        // Check 80% early warning (at most once per day / per month)
        const dailyRatio = state.daily_cap > 0 ? nextDaily / state.daily_cap : 0;
        const monthlyRatio = state.monthly_cap > 0 ? nextMonthly / state.monthly_cap : 0;
        const shouldWarnDay = dailyRatio >= 0.8 && state.last_warn_day_key !== dayKey;
        const shouldWarnMonth = monthlyRatio >= 0.8 && state.last_warn_month_key !== monthKey;

        if (shouldWarnDay || shouldWarnMonth) {
          const warnMsg = shouldWarnDay
            ? `Uso diário atingiu ${Math.round(dailyRatio * 100)}% do teto gratuito (${nextDaily}/${state.daily_cap}).`
            : `Uso mensal atingiu ${Math.round(monthlyRatio * 100)}% do teto gratuito (${nextMonthly}/${state.monthly_cap}).`;
          this.db
            .prepare(
              `UPDATE maps_provider_state
               SET last_warn_day_key = CASE WHEN ? THEN ? ELSE last_warn_day_key END,
                   last_warn_month_key = CASE WHEN ? THEN ? ELSE last_warn_month_key END,
                   updated_at_iso = ?
               WHERE provider = ?`,
            )
            .run(shouldWarnDay ? 1 : 0, dayKey, shouldWarnMonth ? 1 : 0, monthKey, nowIso, provider);

          this.logEvent(
            provider,
            "WARNING_80",
            warnMsg,
            nextDaily,
            state.daily_cap,
            nextMonthly,
            state.monthly_cap,
          );

          pendingAlert = {
            kind: "warning_80",
            provider,
            providerLabel: desc.displayName,
            reason: warnMsg,
            dailyUsed: nextDaily,
            dailyCap: state.daily_cap,
            monthlyUsed: nextMonthly,
            monthlyCap: state.monthly_cap,
            fallbackActive: this.describeNextFallback(provider),
            occurredAtIso: nowIso,
          };
        }
      }

      this.db.exec("COMMIT");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore rollback error
      }
      return { allowed: false, reason: err instanceof Error ? err.message : "guardrail_tx_error" };
    }

    if (pendingAlert) {
      this.emitAlert(pendingAlert);
    }

    return allowed ? { allowed: true } : { allowed: false, reason: denyReason };
  }

  recordProviderSuccess(provider: NoCardMapsProviderId): void {
    if (this.closed) return;
    this.providerCooldowns.delete(provider);
    const nowIso = this.nowFn().toISOString();
    this.db
      .prepare(
        `UPDATE maps_provider_state
         SET consecutive_failures = 0, updated_at_iso = ?
         WHERE provider = ?`,
      )
      .run(nowIso, provider);
  }

  /**
   * Records an external provider error and IMMEDIATELY locks the provider whenever
   * a billing/plan-change/quota signal (401/402/403/429 or billing keywords) or
   * repeated failures (>= threshold) occur.
   */
  recordProviderFailure(
    provider: NoCardMapsProviderId,
    detail: { httpStatus?: number; errorText?: string },
  ): { locked: boolean; status: MapsProviderGuardStatus } {
    if (this.closed) return { locked: false, status: "PAUSED_MANUAL" };

    const now = this.nowFn();
    const nowIso = now.toISOString();
    const dayKey = getDayKey(now);
    const monthKey = getMonthKey(now);
    const desc = NO_CARD_PROVIDER_CATALOG[provider];
    const cleanErr = this.sanitizeText(detail.errorText || `HTTP ${detail.httpStatus ?? "erro"}`);

    let pendingAlert: MapsGuardrailAlertPayload | null = null;
    let outcome: { locked: boolean; status: MapsProviderGuardStatus };

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      this.incrementCounter(provider, "day", dayKey, { errors: 1 });
      this.incrementCounter(provider, "month", monthKey, { errors: 1 });

      const state = this.getProviderRow(provider);
      const billingSignal = isBillingOrPlanChangeSignal(detail.httpStatus, cleanErr);
      const transientRateLimit = isTransientRateLimitSignal(detail.httpStatus, cleanErr);

      // Viral spike protection: transient burst HTTP 429 (without quota/billing keywords) enters a
      // short exponential cooldown (15s -> 30s -> 60s -> 120s) instead of permanently locking the provider!
      if (transientRateLimit && !billingSignal) {
        const prevCd = this.providerCooldowns.get(provider);
        const streak = (prevCd?.streak ?? 0) + 1;
        const cooldownMs = Math.min(120_000, 15_000 * 2 ** (streak - 1));
        this.providerCooldowns.set(provider, { untilMs: now.getTime() + cooldownMs, streak });
        this.db
          .prepare(`UPDATE maps_provider_state SET updated_at_iso = ? WHERE provider = ?`)
          .run(nowIso, provider);
        this.db.exec("COMMIT;");
        return { locked: false, status: state.status };
      }

      const nextFailures = (state.consecutive_failures ?? 0) + 1;
      const shouldLock = billingSignal || nextFailures >= this.consecutiveFailureThreshold;

      if (!shouldLock) {
        this.db
          .prepare(
            `UPDATE maps_provider_state
             SET consecutive_failures = ?, updated_at_iso = ?
             WHERE provider = ?`,
          )
          .run(nextFailures, nowIso, provider);
        this.db.exec("COMMIT;");
        return { locked: false, status: state.status };
      }

      const lockReason = billingSignal
        ? `API retornou sinal de bloqueio/cobrança/mudança de plano (${detail.httpStatus ? `HTTP ${detail.httpStatus} — ` : ""}${cleanErr}). Provedor travado permanentemente até sua aprovação explícita em /admin/verificacao.`
        : `Provedor falhou ${nextFailures}x consecutivas (${cleanErr}). Travado preventivamente até verificação do admin em /admin/verificacao.`;

      const wasAlreadyLocked = state.status === "LOCKED_BILLING_OR_API_CHANGE";

      this.db
        .prepare(
          `UPDATE maps_provider_state
           SET status = 'LOCKED_BILLING_OR_API_CHANGE',
               locked_reason = ?,
               locked_at_iso = ?,
               consecutive_failures = ?,
               last_block_alert_iso = ?,
               updated_at_iso = ?
           WHERE provider = ?`,
        )
        .run(lockReason, nowIso, nextFailures, nowIso, nowIso, provider);

      const dayUsage = this.getUsageForPeriod(provider, "day", dayKey);
      const monthUsage = this.getUsageForPeriod(provider, "month", monthKey);
      this.logEvent(
        provider,
        "BLOCKED_BILLING_OR_API_CHANGE",
        lockReason,
        dayUsage.callsCount,
        state.daily_cap,
        monthUsage.callsCount,
        state.monthly_cap,
      );

      if (!wasAlreadyLocked) {
        pendingAlert = {
          kind: "blocked_billing_or_api_change",
          provider,
          providerLabel: desc.displayName,
          reason: lockReason,
          dailyUsed: dayUsage.callsCount,
          dailyCap: state.daily_cap,
          monthlyUsed: monthUsage.callsCount,
          monthlyCap: state.monthly_cap,
          fallbackActive: this.describeNextFallback(provider),
          occurredAtIso: nowIso,
        };
      }
      outcome = { locked: true, status: "LOCKED_BILLING_OR_API_CHANGE" };
      this.db.exec("COMMIT;");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {
        // Ignore when BEGIN IMMEDIATE failed (e.g. SQLITE_BUSY during online backup)
      }
      throw err;
    }

    if (pendingAlert) {
      this.emitAlert(pendingAlert);
    }

    return outcome;
  }

  /**
   * Explicit admin approval required to re-enable a locked or paused provider.
   */
  approveAndUnlockProvider(
    provider: NoCardMapsProviderId,
    input: {
      confirmExplicitPermission: boolean;
      dailyCap?: number;
      monthlyCap?: number;
      adminNote?: string;
    },
  ): { ok: true; state: MapsProviderDashboardItem } | { ok: false; error: string } {
    if (!input.confirmExplicitPermission) {
      return {
        ok: false,
        error: "É obrigatório confirmar explicitamente a permissão (confirmExplicitPermission=true) para desbloquear este provedor.",
      };
    }

    const state = this.getProviderRow(provider);
    const now = this.nowFn();
    const nowIso = now.toISOString();
    const nextDailyCap =
      typeof input.dailyCap === "number" && Number.isFinite(input.dailyCap) && input.dailyCap >= 1
        ? Math.min(500_000, Math.floor(input.dailyCap))
        : state.daily_cap;
    const nextMonthlyCap =
      typeof input.monthlyCap === "number" &&
      Number.isFinite(input.monthlyCap) &&
      input.monthlyCap >= 1
        ? Math.min(5_000_000, Math.floor(input.monthlyCap))
        : state.monthly_cap;

    this.db
      .prepare(
        `UPDATE maps_provider_state
         SET status = 'ACTIVE',
             daily_cap = ?,
             monthly_cap = ?,
             locked_reason = NULL,
             locked_at_iso = NULL,
             approved_by_admin_at_iso = ?,
             consecutive_failures = 0,
             updated_at_iso = ?
         WHERE provider = ?`,
      )
      .run(nextDailyCap, nextMonthlyCap, nowIso, nowIso, provider);

    const dayUsage = this.getUsageForPeriod(provider, "day", getDayKey(now));
    const monthUsage = this.getUsageForPeriod(provider, "month", getMonthKey(now));
    this.logEvent(
      provider,
      "ADMIN_APPROVED",
      input.adminNote?.trim() ||
        `Admin autorizou explicitamente a reativação (${nextDailyCap}/dia · ${nextMonthlyCap}/mês).`,
      dayUsage.callsCount,
      nextDailyCap,
      monthUsage.callsCount,
      nextMonthlyCap,
    );

    const snap = this.getDashboardSnapshot();
    const item = snap.providers.find((p) => p.provider === provider)!;
    return { ok: true, state: item };
  }

  pauseProvider(provider: NoCardMapsProviderId, reason?: string): MapsProviderDashboardItem {
    const now = this.nowFn();
    const nowIso = now.toISOString();
    const state = this.getProviderRow(provider);
    const cleanReason =
      reason?.trim() || "Pausado manualmente pelo administrador (fallback gratuito ativo).";

    this.db
      .prepare(
        `UPDATE maps_provider_state
         SET status = 'PAUSED_MANUAL',
             locked_reason = ?,
             locked_at_iso = ?,
             updated_at_iso = ?
         WHERE provider = ?`,
      )
      .run(cleanReason, nowIso, nowIso, provider);

    const dayUsage = this.getUsageForPeriod(provider, "day", getDayKey(now));
    const monthUsage = this.getUsageForPeriod(provider, "month", getMonthKey(now));
    this.logEvent(
      provider,
      "ADMIN_PAUSED",
      cleanReason,
      dayUsage.callsCount,
      state.daily_cap,
      monthUsage.callsCount,
      state.monthly_cap,
    );

    const snap = this.getDashboardSnapshot();
    return snap.providers.find((p) => p.provider === provider)!;
  }

  // ---- Persistent SQLite Caches (Geocode + Route) ----

  getCachedGeocode(normalizedQuery: string, limit: number): { provider: string; places: GeocodedPlace[] } | null {
    if (this.closed) return null;
    const now = this.nowFn();
    const nowIso = now.toISOString();
    const cacheKey = hashKey(`geo:v1:${normalizedQuery}:${limit}`);
    const row = this.db
      .prepare(
        `SELECT provider, results_json, expires_at_iso
         FROM maps_geocode_cache
         WHERE cache_key = ?`,
      )
      .get(cacheKey) as { provider: string; results_json: string; expires_at_iso: string } | undefined;

    if (!row) return null;
    if (row.expires_at_iso <= nowIso) {
      this.db.prepare(`DELETE FROM maps_geocode_cache WHERE cache_key = ?`).run(cacheKey);
      return null;
    }

    try {
      const places = JSON.parse(row.results_json) as GeocodedPlace[];
      if (!Array.isArray(places) || places.length === 0) return null;
      this.db
        .prepare(`UPDATE maps_geocode_cache SET hits = hits + 1 WHERE cache_key = ?`)
        .run(cacheKey);
      if (
        row.provider === "tomtom" ||
        row.provider === "geoapify" ||
        row.provider === "locationiq"
      ) {
        this.incrementCounter(row.provider, "day", getDayKey(now), { cacheHits: 1 });
        this.incrementCounter(row.provider, "month", getMonthKey(now), { cacheHits: 1 });
      }
      return { provider: row.provider, places };
    } catch {
      return null;
    }
  }

  setCachedGeocode(
    normalizedQuery: string,
    limit: number,
    provider: string,
    places: GeocodedPlace[],
    ttlOverrideMs?: number,
  ): void {
    if (this.closed || places.length === 0) return;
    const now = this.nowFn();
    const nowIso = now.toISOString();
    const expiresIso = new Date(now.getTime() + (ttlOverrideMs ?? this.geocodeTtlMs)).toISOString();
    const cacheKey = hashKey(`geo:v1:${normalizedQuery}:${limit}`);

    this.db
      .prepare(
        `INSERT INTO maps_geocode_cache (
          cache_key, query_normalized, provider, results_json, created_at_iso, expires_at_iso, hits
        ) VALUES (?, ?, ?, ?, ?, ?, 0)
        ON CONFLICT(cache_key) DO UPDATE SET
          provider = excluded.provider,
          results_json = excluded.results_json,
          created_at_iso = excluded.created_at_iso,
          expires_at_iso = excluded.expires_at_iso`,
      )
      .run(cacheKey, normalizedQuery.slice(0, 180), provider, JSON.stringify(places), nowIso, expiresIso);

    // Prevent unbounded growth on small VPS disks (cap at 5,000 entries)
    const countRow = this.db
      .prepare(`SELECT COUNT(*) AS c FROM maps_geocode_cache`)
      .get() as { c: number };
    if (countRow.c > 5000) {
      this.db
        .prepare(
          `DELETE FROM maps_geocode_cache
           WHERE cache_key IN (
             SELECT cache_key FROM maps_geocode_cache ORDER BY expires_at_iso ASC LIMIT 500
           )`,
        )
        .run();
    }
  }

  getCachedRoute(
    fromLat: number,
    fromLng: number,
    toLat: number,
    toLng: number,
  ): RoutePreviewResult | null {
    if (this.closed) return null;
    const now = this.nowFn();
    const nowIso = now.toISOString();
    const cacheKey = hashKey(
      `route:v1:${fromLat.toFixed(4)},${fromLng.toFixed(4)}->${toLat.toFixed(4)},${toLng.toFixed(4)}`,
    );
    const row = this.db
      .prepare(
        `SELECT provider, distance_km, duration_min, coordinates_json, expires_at_iso
         FROM maps_route_cache
         WHERE cache_key = ?`,
      )
      .get(cacheKey) as
      | {
          provider: string;
          distance_km: number;
          duration_min: number;
          coordinates_json: string;
          expires_at_iso: string;
        }
      | undefined;

    if (!row) return null;
    if (row.expires_at_iso <= nowIso) {
      this.db.prepare(`DELETE FROM maps_route_cache WHERE cache_key = ?`).run(cacheKey);
      return null;
    }

    try {
      const coordinates = JSON.parse(row.coordinates_json) as Array<[number, number]>;
      if (!Array.isArray(coordinates) || coordinates.length < 2) return null;
      this.db
        .prepare(`UPDATE maps_route_cache SET hits = hits + 1 WHERE cache_key = ?`)
        .run(cacheKey);
      if (row.provider === "tomtom-routing") {
        this.incrementCounter("tomtom", "day", getDayKey(now), { cacheHits: 1 });
        this.incrementCounter("tomtom", "month", getMonthKey(now), { cacheHits: 1 });
      } else if (row.provider === "geoapify-routing") {
        this.incrementCounter("geoapify", "day", getDayKey(now), { cacheHits: 1 });
        this.incrementCounter("geoapify", "month", getMonthKey(now), { cacheHits: 1 });
      }
      return {
        ok: true,
        provider:
          row.provider === "tomtom-routing"
            ? "tomtom-routing"
            : row.provider === "geoapify-routing"
              ? "geoapify-routing"
              : row.provider === "osrm"
                ? "osrm"
                : "direct-fallback",
        cached: true,
        distanceKm: row.distance_km,
        durationMin: row.duration_min,
        coordinates,
      };
    } catch {
      return null;
    }
  }

  setCachedRoute(
    fromLat: number,
    fromLng: number,
    toLat: number,
    toLng: number,
    route: Omit<RoutePreviewResult, "cached">,
  ): void {
    if (this.closed || route.coordinates.length < 2) return;
    const now = this.nowFn();
    const nowIso = now.toISOString();
    const expiresIso = new Date(now.getTime() + this.routeTtlMs).toISOString();
    const cacheKey = hashKey(
      `route:v1:${fromLat.toFixed(4)},${fromLng.toFixed(4)}->${toLat.toFixed(4)},${toLng.toFixed(4)}`,
    );

    this.db
      .prepare(
        `INSERT INTO maps_route_cache (
          cache_key, provider, distance_km, duration_min, coordinates_json, created_at_iso, expires_at_iso, hits
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
        ON CONFLICT(cache_key) DO UPDATE SET
          provider = excluded.provider,
          distance_km = excluded.distance_km,
          duration_min = excluded.duration_min,
          coordinates_json = excluded.coordinates_json,
          created_at_iso = excluded.created_at_iso,
          expires_at_iso = excluded.expires_at_iso`,
      )
      .run(
        cacheKey,
        route.provider,
        route.distanceKm,
        route.durationMin,
        JSON.stringify(route.coordinates),
        nowIso,
        expiresIso,
      );

    const countRow = this.db
      .prepare(`SELECT COUNT(*) AS c FROM maps_route_cache`)
      .get() as { c: number };
    if (countRow.c > 3000) {
      this.db
        .prepare(
          `DELETE FROM maps_route_cache
           WHERE cache_key IN (
             SELECT cache_key FROM maps_route_cache ORDER BY expires_at_iso ASC LIMIT 300
           )`,
        )
        .run();
    }
  }

  clearCaches(): { clearedGeocode: number; clearedRoutes: number } {
    const geoCount = (
      this.db.prepare(`SELECT COUNT(*) AS c FROM maps_geocode_cache`).get() as { c: number }
    ).c;
    const routeCount = (
      this.db.prepare(`SELECT COUNT(*) AS c FROM maps_route_cache`).get() as { c: number }
    ).c;
    this.db.exec(`DELETE FROM maps_geocode_cache; DELETE FROM maps_route_cache;`);
    this.logEvent(
      "cache",
      "CACHE_CLEARED",
      `Cache SQLite limpo pelo admin (${geoCount} endereços, ${routeCount} rotas).`,
      0,
      0,
      0,
      0,
    );
    return { clearedGeocode: geoCount, clearedRoutes: routeCount };
  }

  getDashboardSnapshot(): MapsGuardrailDashboardSnapshot {
    const now = this.nowFn();
    const dayKey = getDayKey(now);
    const monthKey = getMonthKey(now);
    const globalFreeOnly = this.isGlobalFreeOnlyMode();

    const providers: MapsProviderDashboardItem[] = NO_CARD_MAPS_PROVIDERS_PRIORITY.map((id) => {
      const desc = NO_CARD_PROVIDER_CATALOG[id];
      const state = this.getProviderRow(id);
      const dayUsage = this.getUsageForPeriod(id, "day", dayKey);
      const monthUsage = this.getUsageForPeriod(id, "month", monthKey);
      const configured = this.isProviderConfigured(id);
      const effectiveState = !configured
        ? "UNCONFIGURED"
        : globalFreeOnly
          ? "GLOBAL_FREE_ONLY"
          : state.status;

      return {
        provider: id,
        rank: desc.rank,
        displayName: desc.displayName,
        configured,
        requiresCreditCard: false,
        freeTierSummary: desc.freeTierSummary,
        termsNote: desc.termsNote,
        supportsRoutingFallback: desc.supportsRoutingFallback,
        status: state.status,
        effectiveState,
        dailyUsed: dayUsage.callsCount,
        dailyCap: state.daily_cap,
        monthlyUsed: monthUsage.callsCount,
        monthlyCap: state.monthly_cap,
        cacheHitsToday: dayUsage.cacheHits,
        errorsToday: dayUsage.errorsCount,
        consecutiveFailures: state.consecutive_failures,
        lockedReason: state.locked_reason,
        lockedAtIso: state.locked_at_iso,
        approvedByAdminAtIso: state.approved_by_admin_at_iso,
      };
    });

    const geoStats = this.db
      .prepare(`SELECT COUNT(*) AS c, COALESCE(SUM(hits), 0) AS h FROM maps_geocode_cache`)
      .get() as { c: number; h: number };
    const routeStats = this.db
      .prepare(`SELECT COUNT(*) AS c, COALESCE(SUM(hits), 0) AS h FROM maps_route_cache`)
      .get() as { c: number; h: number };

    const eventRows = this.db
      .prepare(`SELECT * FROM maps_guardrail_events ORDER BY id DESC LIMIT 25`)
      .all() as Array<{
      id: number;
      provider: string;
      event_type: string;
      reason: string;
      daily_used: number;
      daily_cap: number;
      monthly_used: number;
      monthly_cap: number;
      created_at_iso: string;
    }>;

    return {
      policy: {
        googleMapsDisabledByPolicy: true,
        zeroCreditCardPolicy: true,
        requireExplicitAdminUnlock: this.isExplicitAdminUnlockRequired(),
        globalFreeOnlyMode: globalFreeOnly,
      },
      cascadeOrder: [
        "0. Cache SQLite persistente (R$ 0)",
        "1. TomTom Evaluation (sem cartão · endereços, números de porta, POIs + fallback rota)",
        "2. Geoapify Free Tier (sem cartão · busca multi-fonte + fallback de rota)",
        "3. LocationIQ Free Tier (sem cartão · busca OSM gerenciada)",
        "4. OSM + ViaCEP + Photon + Nominatim + OSRM (100% gratuito, sem chave, sempre ativo)",
      ],
      cacheStats: {
        geocodeEntries: geoStats.c,
        routeEntries: routeStats.c,
        totalGeocodeHits: geoStats.h,
        totalRouteHits: routeStats.h,
      },
      providers,
      recentEvents: eventRows.map((r) => ({
        id: r.id,
        provider: r.provider,
        eventType: r.event_type,
        reason: r.reason,
        dailyUsed: r.daily_used,
        dailyCap: r.daily_cap,
        monthlyUsed: r.monthly_used,
        monthlyCap: r.monthly_cap,
        createdAtIso: r.created_at_iso,
      })),
      generatedAtIso: now.toISOString(),
    };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}

export interface GuardedGeocodeResponse {
  places: GeocodedPlace[];
  providerUsed: string;
  cached: boolean;
  attribution: { text: string; url?: string } | null;
}

function getAttributionForProvider(provider: string): { text: string; url?: string } | null {
  if (provider === "tomtom" || provider === "tomtom-free") {
    return {
      text: NO_CARD_PROVIDER_CATALOG.tomtom.attributionText,
      url: NO_CARD_PROVIDER_CATALOG.tomtom.attributionUrl,
    };
  }
  if (provider === "geoapify" || provider === "geoapify-free") {
    return {
      text: NO_CARD_PROVIDER_CATALOG.geoapify.attributionText,
      url: NO_CARD_PROVIDER_CATALOG.geoapify.attributionUrl,
    };
  }
  if (provider === "locationiq" || provider === "locationiq-free") {
    return {
      text: NO_CARD_PROVIDER_CATALOG.locationiq.attributionText,
      url: NO_CARD_PROVIDER_CATALOG.locationiq.attributionUrl,
    };
  }
  if (provider === "osm-free" || provider === "nominatim-osm" || provider === "photon-osm" || provider === "viacep-osm") {
    return {
      text: "Dados de endereço: © OpenStreetMap / ViaCEP",
      url: "https://www.openstreetmap.org/copyright",
    };
  }
  return null;
}

/**
 * Multi-provider Brazil geocoder cascading strictly across zero-credit-card providers
 * (HERE -> Geoapify -> LocationIQ -> OsmBrazilGeocoder) behind MapsBudgetGovernor + SQLite cache.
 *
 * Never throws into production routes; always degrades cleanly to free OSM/ViaCEP/Photon.
 */
export class GuardedCascadeGeocoder implements GeocodingPort {
  private readonly governor: MapsBudgetGovernor;
  private readonly fallback: GeocodingPort;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly inFlight = new Map<string, Promise<GuardedGeocodeResponse>>();

  constructor(options: {
    governor: MapsBudgetGovernor;
    fallback: GeocodingPort;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
  }) {
    this.governor = options.governor;
    this.fallback = options.fallback;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 3500;
  }

  async search(query: string, limit = 5): Promise<GeocodedPlace[]> {
    const res = await this.searchWithMeta(query, limit);
    return res.places;
  }

  async searchWithMeta(query: string, limit = 5): Promise<GuardedGeocodeResponse> {
    const cleaned = query.trim();
    if (cleaned.length < 2) {
      return { places: [], providerUsed: "none", cached: false, attribution: null };
    }

    const clampedLimit = Math.max(1, Math.min(8, Math.floor(limit)));
    const normalizedKey = cleaned.toLowerCase().replace(/\s+/g, " ");

    // 0A. Check SQLite persistent cache FIRST (R$ 0,00 and 0 external quota!)
    const cached = this.governor.getCachedGeocode(normalizedKey, clampedLimit);
    if (cached) {
      return {
        places: cached.places,
        providerUsed: cached.provider,
        cached: true,
        attribution: getAttributionForProvider(cached.provider),
      };
    }

    // Singleflight deduplication: 50 concurrent identical uncached searches make 1 upstream call
    const flightKey = `${normalizedKey}:${clampedLimit}`;
    const existingFlight = this.inFlight.get(flightKey);
    if (existingFlight) {
      return existingFlight;
    }

    const work = this.executeSearchWithMeta(cleaned, clampedLimit, normalizedKey);
    this.inFlight.set(flightKey, work);
    try {
      return await work;
    } finally {
      this.inFlight.delete(flightKey);
    }
  }

  private async executeSearchWithMeta(
    cleaned: string,
    clampedLimit: number,
    normalizedKey: string,
  ): Promise<GuardedGeocodeResponse> {

    // 0B. Direct lat,lng or Google Maps/OSM URLs -> handle via free local parser/reverse geocode (0 external quota)
    if (isDirectCoordsOrMapsUrlQuery(cleaned)) {
      const places = await this.safeFallbackSearch(cleaned, clampedLimit);
      if (places.length > 0) {
        this.governor.setCachedGeocode(normalizedKey, clampedLimit, "osm-free", places, 7 * 86_400_000);
      }
      return {
        places,
        providerUsed: places[0]?.source ?? "osm-free",
        cached: false,
        attribution: getAttributionForProvider("osm-free"),
      };
    }

    // 1. Cascade through configured no-card providers in strict priority order: HERE -> Geoapify -> LocationIQ
    for (const providerId of NO_CARD_MAPS_PROVIDERS_PRIORITY) {
      const gate = this.governor.tryConsumeCall(providerId);
      if (!gate.allowed) continue;

      try {
        const places = await this.queryExternalProvider(providerId, cleaned, clampedLimit);
        this.governor.recordProviderSuccess(providerId);
        if (places.length > 0) {
          this.governor.setCachedGeocode(normalizedKey, clampedLimit, providerId, places);
          return {
            places,
            providerUsed: providerId,
            cached: false,
            attribution: getAttributionForProvider(providerId),
          };
        }
        // Empty result from provider -> seamlessly try next provider in cascade
      } catch (err) {
        const status = (err as { httpStatus?: number })?.httpStatus;
        const bodyText = (err as { bodyText?: string })?.bodyText ?? (err instanceof Error ? err.message : String(err));
        try {
          this.governor.recordProviderFailure(providerId, {
            httpStatus: status,
            errorText: bodyText,
          });
        } catch {
          // Never turn a transient SQLite busy lock during backup into an HTTP 500
        }
        // Never fail the request — seamlessly cascade to the next provider or free OSM fallback!
      }
    }

    // 2. Guaranteed 100% Free Fallback (OsmBrazilGeocoder: ViaCEP + Photon + Nominatim + Local BR)
    const fallbackPlaces = await this.safeFallbackSearch(cleaned, clampedLimit);
    if (fallbackPlaces.length > 0) {
      const primarySource = fallbackPlaces[0]?.source ?? "osm-free";
      const ttlMs = primarySource === "local-fallback" ? 86_400_000 : 14 * 86_400_000;
      this.governor.setCachedGeocode(normalizedKey, clampedLimit, "osm-free", fallbackPlaces, ttlMs);
      return {
        places: fallbackPlaces,
        providerUsed: primarySource,
        cached: false,
        attribution: getAttributionForProvider(primarySource),
      };
    }

    return {
      places: [],
      providerUsed: "osm-free",
      cached: false,
      attribution: getAttributionForProvider("osm-free"),
    };
  }

  private async safeFallbackSearch(query: string, limit: number): Promise<GeocodedPlace[]> {
    try {
      return await this.fallback.search(query, limit);
    } catch {
      return [];
    }
  }

  private async queryExternalProvider(
    provider: NoCardMapsProviderId,
    query: string,
    limit: number,
  ): Promise<GeocodedPlace[]> {
    if (provider === "tomtom") return this.queryTomTom(query, limit);
    if (provider === "geoapify") return this.queryGeoapify(query, limit);
    return this.queryLocationIq(query, limit);
  }

  private async fetchJsonStrict(url: string, headers: Record<string, string> = {}): Promise<unknown> {
    const res = await this.fetchImpl(url, {
      method: "GET",
      redirect: "error",
      headers: {
        Accept: "application/json",
        "User-Agent": "OpenRide-Protocol/0.12 (+https://github.com/augustoheiss/openride)",
        ...headers,
      },
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    const text = await res.text();
    const safeText = this.governor.sanitizeText(text);
    if (!res.ok) {
      const err = new Error(`HTTP ${res.status}: ${safeText}`) as Error & {
        httpStatus?: number;
        bodyText?: string;
      };
      err.httpStatus = res.status;
      err.bodyText = safeText;
      throw err;
    }

    try {
      return JSON.parse(text);
    } catch {
      const err = new Error("Resposta JSON inválida do provedor de mapas") as Error & {
        bodyText?: string;
      };
      err.bodyText = safeText;
      throw err;
    }
  }

  private async queryTomTom(query: string, limit: number): Promise<GeocodedPlace[]> {
    const cfg = this.governor.getProviderConfig("tomtom");
    const apiKey = cfg.apiKey?.trim();
    if (!apiKey) return [];

    // TomTom Search API v2 (Fuzzy Search): handles Brazilian street numbers, neighborhoods, and commercial POIs
    const base = (cfg.geocodeBaseUrl || cfg.baseUrl || "https://api.tomtom.com").replace(/\/+$/, "");
    const params = new URLSearchParams({
      key: apiKey,
      countrySet: "BR",
      language: "pt-BR",
      limit: String(limit),
      typeahead: "true",
    });
    const encodedQuery = encodeURIComponent(query);
    const payload = (await this.fetchJsonStrict(
      `${base}/search/2/search/${encodedQuery}.json?${params.toString()}`,
    )) as {
      results?: Array<{
        type?: string;
        poi?: { name?: string };
        position?: { lat?: number; lon?: number };
        address?: {
          streetName?: string;
          streetNumber?: string;
          municipalitySubdivision?: string;
          municipality?: string;
          countrySubdivisionCode?: string;
          countrySubdivision?: string;
          freeformAddress?: string;
        };
      }>;
    };

    const items = Array.isArray(payload.results) ? payload.results : [];
    const results: GeocodedPlace[] = [];
    for (const item of items) {
      const lat = Number(item.position?.lat);
      const lng = Number(item.position?.lon);
      if (!Number.isFinite(lat) || !Number.isFinite(lng)) continue;
      const addr = item.address ?? {};
      const city = addr.municipality?.trim() || undefined;
      const state = normalizeBrUf(addr.countrySubdivisionCode || addr.countrySubdivision);
      const streetPart = [addr.streetName, addr.streetNumber].filter(Boolean).join(", ");
      const primary =
        item.poi?.name?.trim() ||
        streetPart ||
        addr.municipalitySubdivision?.trim() ||
        addr.freeformAddress?.trim();
      const zoneLabel = normalizeZone([primary, city].filter(Boolean).join(", ") || query);
      const rawLabel = item.poi?.name?.trim()
        ? [item.poi.name.trim(), addr.freeformAddress?.trim()].filter(Boolean).join(" — ")
        : addr.freeformAddress?.trim() || zoneLabel;
      results.push({
        label: rawLabel,
        zoneLabel,
        lat,
        lng,
        city,
        state,
        source: "tomtom-free",
      });
    }
    return results.slice(0, limit);
  }

  private async queryGeoapify(query: string, limit: number): Promise<GeocodedPlace[]> {
    const cfg = this.governor.getProviderConfig("geoapify");
    const apiKey = cfg.apiKey?.trim();
    if (!apiKey) return [];

    const base = (cfg.baseUrl || "https://api.geoapify.com").replace(/\/+$/, "");
    const params = new URLSearchParams({
      text: query,
      filter: "countrycode:br",
      lang: "pt",
      limit: String(limit),
      apiKey,
    });
    const payload = (await this.fetchJsonStrict(
      `${base}/v1/geocode/autocomplete?${params.toString()}`,
    )) as {
      features?: Array<{
        geometry?: { coordinates?: [number, number] };
        properties?: {
          formatted?: string;
          street?: string;
          housenumber?: string;
          suburb?: string;
          district?: string;
          city?: string;
          town?: string;
          municipality?: string;
          state_code?: string;
          state?: string;
          lat?: number;
          lon?: number;
        };
      }>;
    };

    const features = Array.isArray(payload.features) ? payload.features : [];
    const results: GeocodedPlace[] = [];
    for (const f of features) {
      const props = f.properties ?? {};
      const lat = Number(props.lat ?? f.geometry?.coordinates?.[1]);
      const lng = Number(props.lon ?? f.geometry?.coordinates?.[0]);
      if (!Number.isFinite(lat) || !Number.isFinite(lng)) continue;
      const city = (props.city || props.town || props.municipality)?.trim() || undefined;
      const state = normalizeBrUf(props.state_code || props.state);
      const streetPart = [props.street, props.housenumber].filter(Boolean).join(", ");
      const primary = streetPart || props.suburb || props.district || props.formatted;
      const zoneLabel = normalizeZone([primary, city].filter(Boolean).join(", ") || query);
      const label = (props.formatted || zoneLabel).trim();
      results.push({
        label,
        zoneLabel,
        lat,
        lng,
        city,
        state,
        source: "geoapify-free",
      });
    }
    return results.slice(0, limit);
  }

  private async queryLocationIq(query: string, limit: number): Promise<GeocodedPlace[]> {
    const cfg = this.governor.getProviderConfig("locationiq");
    const apiKey = cfg.apiKey?.trim();
    if (!apiKey) return [];

    const base = (cfg.baseUrl || "https://api.locationiq.com").replace(/\/+$/, "");
    const params = new URLSearchParams({
      q: query,
      countrycodes: "br",
      "accept-language": "pt",
      limit: String(limit),
      format: "json",
      dedupe: "1",
      key: apiKey,
    });
    const payload = (await this.fetchJsonStrict(
      `${base}/v1/autocomplete?${params.toString()}`,
    )) as Array<{
      display_name?: string;
      display_place?: string;
      lat?: string | number;
      lon?: string | number;
      address?: {
        road?: string;
        house_number?: string;
        suburb?: string;
        neighbourhood?: string;
        city?: string;
        town?: string;
        municipality?: string;
        state?: string;
      };
    }>;

    const items = Array.isArray(payload) ? payload : [];
    const results: GeocodedPlace[] = [];
    for (const item of items) {
      const lat = Number(item.lat);
      const lng = Number(item.lon);
      if (!Number.isFinite(lat) || !Number.isFinite(lng)) continue;
      const addr = item.address ?? {};
      const city = (addr.city || addr.town || addr.municipality)?.trim() || undefined;
      const state = normalizeBrUf(addr.state);
      const streetPart = [addr.road, addr.house_number].filter(Boolean).join(", ");
      const primary =
        streetPart || item.display_place || addr.suburb || addr.neighbourhood || item.display_name;
      const zoneLabel = normalizeZone([primary, city].filter(Boolean).join(", ") || query);
      const label = (item.display_name || zoneLabel).trim();
      results.push({
        label,
        zoneLabel,
        lat,
        lng,
        city,
        state,
        source: "locationiq-free",
      });
    }
    return results.slice(0, limit);
  }
}

/**
 * Route preview service with SQLite persistent cache -> Free OSRM -> optional Geoapify Routing
 * (under MapsBudgetGovernor) -> mathematical Haversine fallback.
 *
 * Never uses HERE Routing (preserves strict HERE Limited Plan compliance) and never errors in prod.
 */
export class GuardedRoutePreviewService {
  private readonly governor: MapsBudgetGovernor;
  private readonly osrmBaseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly inFlightRoutes = new Map<string, Promise<RoutePreviewResult>>();

  constructor(options: {
    governor: MapsBudgetGovernor;
    osrmBaseUrl?: string;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
  }) {
    this.governor = options.governor;
    const rawOsrm = (options.osrmBaseUrl || "https://router.project-osrm.org").replace(/\/+$/, "");
    // Allow loopback OSRM only for self-hosted localhost setups, while ALWAYS blocking cloud metadata / private SSRF in real network mode
    if (!options.fetchImpl) {
      assertSafeAgentUrl(rawOsrm, { allowLoopback: true });
    } else {
      const parsed = new URL(rawOsrm);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error(`Invalid OSRM base URL protocol: ${parsed.protocol}`);
      }
    }
    this.osrmBaseUrl = rawOsrm;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 3000;
  }

  private downsampleRouteCoords(coords: Array<[number, number]>, maxPoints = 1200): Array<[number, number]> {
    if (coords.length <= maxPoints) return coords;
    const step = (coords.length - 1) / (maxPoints - 1);
    const out: Array<[number, number]> = [];
    for (let i = 0; i < maxPoints - 1; i++) {
      out.push(coords[Math.round(i * step)]!);
    }
    out.push(coords[coords.length - 1]!);
    return out;
  }

  async previewRoute(input: {
    fromLat: number;
    fromLng: number;
    toLat: number;
    toLng: number;
  }): Promise<RoutePreviewResult> {
    const { fromLat, fromLng, toLat, toLng } = input;

    // 0. SQLite persistent route cache (0 external calls!)
    const cached = this.governor.getCachedRoute(fromLat, fromLng, toLat, toLng);
    if (cached) return cached;

    const flightKey = `${fromLat.toFixed(4)},${fromLng.toFixed(4)}->${toLat.toFixed(4)},${toLng.toFixed(4)}`;
    const existingFlight = this.inFlightRoutes.get(flightKey);
    if (existingFlight) {
      return existingFlight;
    }

    const work = this.executePreviewRoute(input);
    this.inFlightRoutes.set(flightKey, work);
    try {
      return await work;
    } finally {
      this.inFlightRoutes.delete(flightKey);
    }
  }

  private async executePreviewRoute(input: {
    fromLat: number;
    fromLng: number;
    toLat: number;
    toLng: number;
  }): Promise<RoutePreviewResult> {
    const { fromLat, fromLng, toLat, toLng } = input;

    // 1. Primary 100% Free Road Routing: OSRM (overview=simplified keeps SQLite cache compact)
    try {
      const url = `${this.osrmBaseUrl}/route/v1/driving/${fromLng},${fromLat};${toLng},${toLat}?overview=simplified&geometries=geojson`;
      const resp = await this.fetchImpl(url, {
        redirect: "error",
        headers: { "User-Agent": "OpenRide-Protocol/0.12 (+https://github.com/augustoheiss/openride)" },
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (resp.ok) {
        const data = (await resp.json()) as {
          code?: string;
          routes?: Array<{
            distance: number;
            duration: number;
            geometry?: { coordinates?: Array<[number, number]> };
          }>;
        };
        const route = data.routes?.[0];
        const coords = route?.geometry?.coordinates;
        if (data.code === "Ok" && route && Array.isArray(coords) && coords.length >= 2) {
          const result: Omit<RoutePreviewResult, "cached"> = {
            ok: true,
            provider: "osrm",
            distanceKm: Number((route.distance / 1000).toFixed(2)),
            durationMin: Math.max(1, Math.round(route.duration / 60)),
            coordinates: this.downsampleRouteCoords(coords.map(([lng, lat]) => [lat, lng])),
          };
          this.governor.setCachedRoute(fromLat, fromLng, toLat, toLng, result);
          return { ...result, cached: false };
        }
      }
    } catch {
      // Fall through cleanly
    }

    // 2A. Secondary No-Card Fallback: TomTom Routing (with traffic) ONLY if OSRM failed & TomTom is active under guardrail
    const tomtomGate = this.governor.tryConsumeCall("tomtom");
    if (tomtomGate.allowed) {
      try {
        const cfg = this.governor.getProviderConfig("tomtom");
        const apiKey = cfg.apiKey?.trim();
        if (apiKey) {
          const base = (cfg.routingBaseUrl || cfg.baseUrl || "https://api.tomtom.com").replace(
            /\/+$/,
            "",
          );
          const params = new URLSearchParams({
            key: apiKey,
            travelMode: "car",
            traffic: "true",
          });
          const resp = await this.fetchImpl(
            `${base}/routing/1/calculateRoute/${fromLat},${fromLng}:${toLat},${toLng}/json?${params.toString()}`,
            {
              redirect: "error",
              headers: { Accept: "application/json" },
              signal: AbortSignal.timeout(this.timeoutMs),
            },
          );
          const text = await resp.text();
          if (!resp.ok) {
            this.governor.recordProviderFailure("tomtom", {
              httpStatus: resp.status,
              errorText: text,
            });
          } else {
            const data = JSON.parse(text) as {
              routes?: Array<{
                summary?: { lengthInMeters?: number; travelTimeInSeconds?: number };
                legs?: Array<{ points?: Array<{ latitude?: number; longitude?: number }> }>;
              }>;
            };
            const first = data.routes?.[0];
            const distM = first?.summary?.lengthInMeters;
            const timeSec = first?.summary?.travelTimeInSeconds;
            const pts = first?.legs?.[0]?.points ?? [];
            const coordinates: Array<[number, number]> = pts
              .filter(
                (p): p is { latitude: number; longitude: number } =>
                  typeof p.latitude === "number" && typeof p.longitude === "number",
              )
              .map((p) => [p.latitude, p.longitude]);

            if (typeof distM === "number" && typeof timeSec === "number" && coordinates.length >= 2) {
              this.governor.recordProviderSuccess("tomtom");
              const result: Omit<RoutePreviewResult, "cached"> = {
                ok: true,
                provider: "tomtom-routing",
                distanceKm: Number(Math.max(0.1, distM / 1000).toFixed(2)),
                durationMin: Math.max(1, Math.round(timeSec / 60)),
                coordinates: this.downsampleRouteCoords(coordinates),
              };
              this.governor.setCachedRoute(fromLat, fromLng, toLat, toLng, result);
              return { ...result, cached: false };
            }
            this.governor.recordProviderFailure("tomtom", {
              httpStatus: 200,
              errorText: "Resposta HTTP 200 sem rota válida do TomTom Routing.",
            });
          }
        }
      } catch (err) {
        try {
          this.governor.recordProviderFailure("tomtom", {
            errorText: err instanceof Error ? err.message : String(err),
          });
        } catch {
          // Never propagate transient SQLite lock error
        }
      }
    }

    // 2B. Tertiary No-Card Fallback: Geoapify Routing (ONLY if configured & allowed by guardrail)
    const gate = this.governor.tryConsumeCall("geoapify");
    if (gate.allowed) {
      try {
        const cfg = this.governor.getProviderConfig("geoapify");
        const apiKey = cfg.apiKey?.trim();
        if (apiKey) {
          const base = (cfg.routingBaseUrl || cfg.baseUrl || "https://api.geoapify.com").replace(
            /\/+$/,
            "",
          );
          const params = new URLSearchParams({
            waypoints: `${fromLat},${fromLng}|${toLat},${toLng}`,
            mode: "drive",
            apiKey,
          });
          const resp = await this.fetchImpl(`${base}/v1/routing?${params.toString()}`, {
            redirect: "error",
            headers: { Accept: "application/json" },
            signal: AbortSignal.timeout(this.timeoutMs),
          });
          const text = await resp.text();
          if (!resp.ok) {
            this.governor.recordProviderFailure("geoapify", {
              httpStatus: resp.status,
              errorText: text,
            });
          } else {
            const data = JSON.parse(text) as {
              features?: Array<{
                properties?: { distance?: number; time?: number };
                geometry?: {
                  type?: string;
                  coordinates?: Array<[number, number]> | Array<Array<[number, number]>>;
                };
              }>;
            };
            const feat = data.features?.[0];
            const distM = feat?.properties?.distance;
            const timeSec = feat?.properties?.time;
            const rawCoords = feat?.geometry?.coordinates;
            let flatLngLat: Array<[number, number]> = [];
            if (feat?.geometry?.type === "MultiLineString" && Array.isArray(rawCoords)) {
              for (const seg of rawCoords as Array<Array<[number, number]>>) {
                if (Array.isArray(seg)) flatLngLat.push(...seg);
              }
            } else if (Array.isArray(rawCoords)) {
              flatLngLat = rawCoords as Array<[number, number]>;
            }

            if (typeof distM === "number" && typeof timeSec === "number" && flatLngLat.length >= 2) {
              this.governor.recordProviderSuccess("geoapify");
              const result: Omit<RoutePreviewResult, "cached"> = {
                ok: true,
                provider: "geoapify-routing",
                distanceKm: Number(Math.max(0.1, distM / 1000).toFixed(2)),
                durationMin: Math.max(1, Math.round(timeSec / 60)),
                coordinates: this.downsampleRouteCoords(flatLngLat.map(([lng, lat]) => [lat, lng])),
              };
              this.governor.setCachedRoute(fromLat, fromLng, toLat, toLng, result);
              return { ...result, cached: false };
            }
            this.governor.recordProviderFailure("geoapify", {
              httpStatus: 200,
              errorText: "Resposta HTTP 200 sem rota válida do Geoapify Routing.",
            });
          }
        }
      } catch (err) {
        try {
          this.governor.recordProviderFailure("geoapify", {
            errorText: err instanceof Error ? err.message : String(err),
          });
        } catch {
          // Never propagate transient SQLite lock error
        }
      }
    }

    // 3. Guaranteed Always-On Mathematical Haversine Fallback (R$ 0,00, zero network dependency)
    const toRad = (deg: number) => (deg * Math.PI) / 180;
    const dLat = toRad(toLat - fromLat);
    const dLng = toRad(toLng - fromLng);
    const a =
      Math.sin(dLat / 2) ** 2 +
      Math.cos(toRad(fromLat)) * Math.cos(toRad(toLat)) * Math.sin(dLng / 2) ** 2;
    const straightKm = 6371 * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    const estimatedKm = Math.max(0.5, Number((straightKm * 1.25).toFixed(2)));
    const estimatedMin = Math.max(2, Math.round((estimatedKm / 28) * 60));

    return {
      ok: true,
      provider: "direct-fallback",
      cached: false,
      distanceKm: estimatedKm,
      durationMin: estimatedMin,
      coordinates: [
        [fromLat, fromLng],
        [toLat, toLng],
      ],
    };
  }
}
