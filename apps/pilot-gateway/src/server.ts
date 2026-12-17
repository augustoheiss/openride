import crypto from "node:crypto";
import fs from "node:fs";
import type { Server } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import path from "node:path";
import express from "express";
import { z } from "zod";
import {
  DriverPolicySchema,
  HmacJwtPeerAuth,
  OPENRIDE_APP_VERSION,
  RideConfirmCommandSchema,
  RideQuoteOfferSchema,
  RideQuoteRequestSchema,
  calculateProfitability,
  centsToBrl,
  extractBearerToken,
  formatCancellationPolicySummary,
  generateMandateKeyPair,
  generatePixBrCode,
  signPaymentMandate,
  type CancellationActor,
  type CnhCategory,
  type DriverPolicy,
  type GeocodingPort,
  type KycDocumentKind,
  type KycVerificationMethod,
  type RideBookingReceipt,
  type RideQuoteOffer,
  type VehicleClass,
} from "@openride/protocol";
import {
  BcbPixApiPaymentAdapter,
  OsmBrazilGeocoder,
  OsrmRoutingAdapter,
  SqliteScheduleLedger,
  assertSafePixApiBaseUrl,
  type DriverPixAccountConfig,
} from "@openride/mcp-driver-tools";
import {
  SqliteDriverFinanceStore,
  compileFinanceAnalystContext,
} from "@openride/finance-engine";
import {
  PassengerAgentClient,
  ensureDriverPolicyFile,
  loadDriverPolicyFromFile,
  saveDriverPolicyAtomic,
  startDriverAgentServer,
  type AgentTraceEvent,
  type DriverFinanceActionHandler,
  type RunningDriverAgentServer,
} from "@openride/agents";
import {
  FederatedDirectoryService,
  SsrfBlockedError,
  assertSafeAgentUrlWithDns,
} from "@openride/directory";
import { FleetTelemetrySimulator, TelemetryEngine, snapToH3Center } from "@openride/telemetry";
import {
  CURRENT_TERMS_VERSION,
  DriverAuthService,
  DriverRegisterInputSchema,
  OAUTH_STATE_COOKIE_NAME,
  buildClearOAuthStateCookieHeader,
  buildClearPassengerSessionCookieHeader,
  buildClearReviewerSessionCookieHeader,
  buildClearSessionCookieHeader,
  buildClearTrustedDeviceCookieHeader,
  buildOAuthStateCookieHeader,
  buildPassengerSessionCookieHeader,
  buildReviewerSessionCookieHeader,
  buildSessionCookieHeader,
  buildTrustedDeviceCookieHeader,
  normalizeBrazilLicensePlate,
  parseCookieHeader,
  type AuthenticatedDriver,
  type AuthenticatedPassenger,
  type ModelMatchAlertScope,
} from "./driver-auth.js";
import { AvatarValidationError, DriverAvatarStore, MAX_AVATAR_BYTES } from "./avatar-store.js";
import { RideChatService } from "./ride-chat.js";
import { RecommendationService } from "./recommendations.js";
import {
  LiveNotificationService,
  type LiveActivityCategory,
  type LiveNotificationServiceOptions,
} from "./live-notifications.js";
import {
  BRAZIL_VEHICLE_CATALOG,
  VEHICLE_FEATURE_OPTIONS,
  sanitizeVehicleFeatures,
  type VehicleFeatureCode,
} from "./vehicle-catalog.js";
import {
  buildGoogleAuthUrl,
  createPkcePair,
  exchangeGoogleCodeForIdentity,
  resolveGoogleOAuthConfigFromEnv,
  type GoogleOAuthConfig,
} from "./google-oauth.js";
import {
  GuardedCascadeGeocoder,
  GuardedRoutePreviewService,
  MapsBudgetGovernor,
  NO_CARD_MAPS_PROVIDERS_PRIORITY,
  resolveMapsGuardrailConfigFromEnv,
  type MapsGuardrailConfig,
  type NoCardMapsProviderId,
} from "./maps-guardrail.js";
import { DEFAULT_LANDMARKS, parseNaturalRideIntentAsync } from "./intent-parser.js";
import { EncryptedKycVault, KycDocumentValidationError } from "./kyc-vault.js";
import { extractCdtPdfMetadata } from "./cdt-pdf-parser.js";
import { OpenRideBoardService, type OpenRideRequestPublic } from "./open-ride-board.js";
import { SlidingWindowRateLimiter } from "./rate-limiter.js";
import {
  buildRideNavigationLinks,
  findOpenRidesWithinDriverRadius,
  formatBookingConfirmedDriverMessage,
  formatOpenRidesDigestMessage,
  matchDriversForOpenRide,
  resolveDriverDispatchAnchor,
  type ActiveRideDropoffInfo,
  type DriverDispatchCandidate,
} from "./dispatch-matcher.js";
import {
  createWhatsAppAlertNotifierFromEnv,
  normalizeBrazilWhatsAppE164,
  type WhatsAppAlertNotifierPort,
} from "./whatsapp-alerts.js";
import {
  createEmailAlertNotifierFromEnv,
  formatBookingConfirmedDriverEmail,
  formatKycDecisionDriverEmail,
  formatKycSubmittedReviewerEmail,
  formatMapsGuardrailAlertEmail,
  formatNewRecommendationAdminEmail,
  formatOpenRidesDigestEmail,
  formatPassengerEmailVerificationEmail,
  formatPasswordResetEmail,
  formatTestAlertEmail,
  formatTwoFactorOtpEmail,
  normalizeEmailAddress,
  type EmailAlertNotifierPort,
} from "./email-alerts.js";
import {
  MAX_SUPPORT_AMOUNT_CENTS,
  MIN_SUPPORT_AMOUNT_CENTS,
  buildSupportPixPayload,
  loadLocalDotEnvIfPresent,
  renderPixQrSvgDataUri,
  resolveSupportPixConfigFromEnv,
  type SupportPixConfig,
} from "./support-pix.js";
import { createWhatsAppWebhookRouter } from "./whatsapp-webhook.js";
import {
  createWalletAndMoedaRouter,
  type DriverFinanceContext,
} from "./routes/wallet-routes.js";

const require = createRequire(import.meta.url);

export type PilotGatewayMode = "demo" | "real";

export interface PilotGatewayOptions {
  /**
   * "real": starts with ZERO fake drivers, ZERO simulated cars, ZERO fake passes,
   * and enforces CNH + EAR verification before any driver is published (Secure by Default).
   * "demo": seeds the 3 synthetic demo drivers (Alfa/Beta/Gamma) & fleet simulator for GitHub testing.
   */
  mode?: PilotGatewayMode;
  /** Enforces CNH + EAR KYC verification gate before publishing newly registered drivers (defaults to true in mode="real") */
  requireKyc?: boolean;
  /** Optional invite code required at /api/auth/register to close registration to invited drivers only */
  inviteCode?: string;
  /** Password for the isolated /admin/verificacao reviewer console */
  reviewerPassword?: string;
  /** 32-byte hex key or passphrase for AES-256-GCM ephemeral CNH vault */
  kycVaultKey?: string;
  port?: number;
  host?: string;
  dataDir?: string;
  /** Optional dev-only Bearer token (used only in demo/test mode; real drivers use individual HttpOnly cookie sessions!) */
  adminToken?: string;
  networkSecret?: string;
  osrmBaseUrl?: string;
  geocoder?: GeocodingPort;
  whatsappVerifyToken?: string;
  whatsappAppSecret?: string;
  pixWebhookSecret?: string;
  driverPixConfigs?: Record<string, DriverPixAccountConfig>;
  startFleetSimulator?: boolean;
  loginRateLimitMax?: number;
  loginRateLimitWindowMs?: number;
  /** Optional voluntary community support Pix configuration (pass null to explicitly disable) */
  supportPix?: SupportPixConfig | null;
  /** Optional clock provider (used for cancellation/completion evaluation without trusting client timestamps) */
  now?: () => Date;
  /** Allow in-memory BCB Pix refund simulator fallback when external bank API is absent (defaults to mode !== "real") */
  allowPixSimulatorFallback?: boolean;
  /** Fail-fast if production real-mode secrets are missing, short, or equal to dev placeholders */
  strictProductionSecrets?: boolean;
  /** Periodic heartbeat refresh interval for keeping local drivers alive in the federated directory (default 180_000 ms) */
  directoryRefreshIntervalMs?: number;
  /** Express trust proxy setting (true/number when running behind Caddy reverse proxy) */
  trustProxy?: boolean | number;
  /** Public base URL used in WhatsApp links (e.g. https://openride.network) */
  publicBaseUrl?: string;
  /** Optional custom WhatsApp outbound notifier (defaults to OPENRIDE_WHATSAPP_PROVIDER env) */
  whatsappAlertNotifier?: WhatsAppAlertNotifierPort;
  /** Optional custom Email outbound notifier (defaults to OPENRIDE_EMAIL_PROVIDER env) */
  emailAlertNotifier?: EmailAlertNotifierPort;
  /** Legal operator name displayed on /termos and /privacidade */
  legalOperatorName?: string;
  /** Optional privacy/DPO contact email displayed on /termos and /privacidade */
  legalContactEmail?: string;
  /** Optional operator email notified when a driver finishes uploading CNH+EAR + CRLV for review */
  reviewerAlertEmail?: string;
  /** Legal forum description displayed on /termos and /privacidade */
  legalForum?: string;
  /** Require passengers to log in with a verified email/Google account before requesting rides (default false) */
  requirePassengerAuth?: boolean;
  /** Optional Google OAuth 2.0 credentials (defaults to OPENRIDE_GOOGLE_CLIENT_ID / SECRET env) */
  googleOAuth?: Partial<GoogleOAuthConfig> | null;
  /** Optional Wave 12 zero-card Maps Guardrail configuration (HERE / Geoapify / LocationIQ + SQLite cache) */
  mapsGuardrail?: MapsGuardrailConfig;
  /** Optional Wave 13 Web Push & MSN Live Central configuration */
  liveNotifications?: LiveNotificationServiceOptions;
}

export interface RunningPilotGateway {
  mode: PilotGatewayMode;
  requireKyc: boolean;
  supportPixEnabled: boolean;
  url: string;
  port: number;
  adminToken?: string;
  reviewerPassword: string;
  pixWebhookSecret: string;
  drivers: Map<string, RunningDriverAgentServer>;
  auth: DriverAuthService;
  kycVault: EncryptedKycVault;
  avatarStore: DriverAvatarStore;
  rideChat: RideChatService;
  recommendations: RecommendationService;
  mapsGovernor: MapsBudgetGovernor;
  liveNotifications: LiveNotificationService;
  paymentAdapter: BcbPixApiPaymentAdapter;
  geocoder: GeocodingPort;
  telemetry: TelemetryEngine;
  directory: FederatedDirectoryService;
  openRideBoard: OpenRideBoardService;
  fleetSimulator: FleetTelemetrySimulator;
  traces: AgentTraceEvent[];
  server: Server;
  close(): Promise<void>;
}

const FORBIDDEN_SECRET_SUBSTRINGS = [
  "change-me",
  "dev-only",
  "openride-reviewer-dev-password",
  "openride-pilot-network-secret",
  "openride-pix-webhook-dev-secret",
] as const;

function isWeakOrPlaceholderSecret(value: string | undefined, minLength: number): boolean {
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

const EDITABLE_POLICY_KEYS = [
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

function pickEditablePolicyFields(rawBody: unknown): Record<string, unknown> {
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

function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf-8");
  const bufB = Buffer.from(b, "utf-8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export async function startPilotGateway(
  options: PilotGatewayOptions = {},
): Promise<RunningPilotGateway> {
  const cliModeArg = process.argv.find((a) => a.startsWith("--mode="))?.slice("--mode=".length);
  const envMode = (cliModeArg ?? process.env.OPENRIDE_MODE)?.toLowerCase();
  const mode: PilotGatewayMode =
    options.mode ?? (envMode === "real" ? "real" : "demo");
  const requireKyc =
    options.requireKyc ??
    (process.env.OPENRIDE_REQUIRE_KYC !== undefined
      ? process.env.OPENRIDE_REQUIRE_KYC.toLowerCase() === "true"
      : mode === "real");
  const inviteCode =
    options.inviteCode ?? (process.env.OPENRIDE_INVITE_CODE?.trim() || undefined);
  const reviewerPassword =
    options.reviewerPassword ??
    process.env.OPENRIDE_REVIEWER_PASSWORD ??
    "openride-reviewer-dev-password";
  const supportPixConfig =
    options.supportPix === null
      ? undefined
      : (options.supportPix ?? resolveSupportPixConfigFromEnv());

  const host = options.host ?? process.env.OPENRIDE_HOST ?? "127.0.0.1";
  const nowFn = options.now ?? (() => new Date());
  const requestedPort = options.port ?? Number(process.env.OPENRIDE_PILOT_PORT || 4100);
  const dataDir =
    options.dataDir ??
    (process.env.OPENRIDE_DATA_DIR ? path.resolve(process.env.OPENRIDE_DATA_DIR) : undefined) ??
    path.resolve(import.meta.dirname, `../../../data/${mode === "real" ? "pilot-real" : "pilot"}`);
  const adminToken =
    options.adminToken ??
    (mode === "demo"
      ? process.env.OPENRIDE_ADMIN_TOKEN ?? "openride-pilot-admin-dev-token"
      : process.env.OPENRIDE_ADMIN_TOKEN || undefined);
  const networkSecret =
    options.networkSecret ??
    process.env.OPENRIDE_NETWORK_SECRET ??
    "openride-pilot-network-secret-minimum-32-chars";
  const pixWebhookSecret =
    options.pixWebhookSecret ??
    process.env.OPENRIDE_PIX_WEBHOOK_SECRET ??
    "openride-pix-webhook-dev-secret-min-32-chars";
  const kycVaultKey = options.kycVaultKey ?? process.env.OPENRIDE_KYC_VAULT_KEY ?? networkSecret;
  const allowPixSimulatorFallback = options.allowPixSimulatorFallback ?? (mode !== "real");
  const trustProxy =
    options.trustProxy ??
    (process.env.OPENRIDE_TRUST_PROXY === "true" || process.env.OPENRIDE_TRUST_PROXY === "1"
      ? 1
      : false);

  if (options.strictProductionSecrets) {
    validateRealModeSecrets({
      networkSecret,
      pixWebhookSecret,
      reviewerPassword,
      kycVaultKey,
    });
  }

  fs.mkdirSync(path.join(dataDir, "db"), { recursive: true });
  fs.mkdirSync(path.join(dataDir, "policies"), { recursive: true });

  const auth = new DriverAuthService(path.join(dataDir, "db", "auth.sqlite"), kycVaultKey);
  const kycVault = new EncryptedKycVault(path.join(dataDir, "kyc-vault"), kycVaultKey);
  const avatarStore = new DriverAvatarStore(path.join(dataDir, "avatars"));
  const rideChat = new RideChatService(path.join(dataDir, "db", "chat.sqlite"));
  const recommendations = new RecommendationService(
    path.join(dataDir, "db", "recommendations.sqlite"),
    networkSecret,
  );
  const requirePassengerAuth =
    options.requirePassengerAuth ??
    process.env.OPENRIDE_REQUIRE_PASSENGER_AUTH?.toLowerCase() === "true";
  const googleOAuth =
    options.googleOAuth === null ? null : resolveGoogleOAuthConfigFromEnv(options.googleOAuth);
  // LGPD housekeeping: purge any abandoned KYC documents older than 7 days on startup & periodically,
  // keeping SQLite driver_verification_docs and UNDER_REVIEW status cleanly synchronized!
  const runKycVaultPurgeSync = (nowMs: number = nowFn().getTime()) => {
    const purgedIds = kycVault.purgeExpiredFiles(7 * 24 * 3_600_000, nowMs);
    if (purgedIds.length > 0) {
      auth.reconcilePurgedDocsFromVault(purgedIds, new Date(nowMs).toISOString());
    }
  };
  runKycVaultPurgeSync();
  const kycPurgeTimer = setInterval(() => {
    try {
      runKycVaultPurgeSync();
    } catch {
      // Best-effort periodic LGPD housekeeping
    }
  }, 6 * 3_600_000);
  kycPurgeTimer.unref();

  const loginRateLimiter = new SlidingWindowRateLimiter(
    options.loginRateLimitMax ?? 5,
    options.loginRateLimitWindowMs ?? 15 * 60_000,
  );
  const loginIpRateLimiter = new SlidingWindowRateLimiter(25, 15 * 60_000);
  const reviewerRateLimiter = new SlidingWindowRateLimiter(
    options.loginRateLimitMax ?? 5,
    options.loginRateLimitWindowMs ?? 15 * 60_000,
  );
  const registerRateLimiter = new SlidingWindowRateLimiter(10, 15 * 60_000);
  const openRequestRateLimiter = new SlidingWindowRateLimiter(10, 15 * 60_000);
  const telemetryPingRateLimiter = new SlidingWindowRateLimiter(60, 60_000);
  const a2aProxyRateLimiter = new SlidingWindowRateLimiter(120, 60_000);
  const financeApiKeyRateLimiter = new SlidingWindowRateLimiter(20, 15 * 60_000);
  const kycUploadRateLimiter = new SlidingWindowRateLimiter(15, 15 * 60_000);
  const forgotPasswordRateLimiter = new SlidingWindowRateLimiter(5, 15 * 60_000);
  const forgotIpRateLimiter = new SlidingWindowRateLimiter(10, 15 * 60_000);
  const publicGeocodeRateLimiter = new SlidingWindowRateLimiter(60, 60_000);
  const publicRouteRateLimiter = new SlidingWindowRateLimiter(60, 60_000);
  const publicParseIntentRateLimiter = new SlidingWindowRateLimiter(30, 60_000);
  const publicQuoteRateLimiter = new SlidingWindowRateLimiter(30, 60_000);
  const publicConfirmRateLimiter = new SlidingWindowRateLimiter(20, 60_000);
  const chatRateLimiter = new SlidingWindowRateLimiter(30, 60_000);
  const nudgeRateLimiter = new SlidingWindowRateLimiter(1, 25_000);
  const recommendationRateLimiter = new SlidingWindowRateLimiter(10, 15 * 60_000);
  const twoFaRateLimiter = new SlidingWindowRateLimiter(8, 15 * 60_000);
  const perDriverTwoFaRateLimiter = new SlidingWindowRateLimiter(10, 15 * 60_000);
  const passengerAuthRateLimiter = new SlidingWindowRateLimiter(10, 15 * 60_000);
  const paxLoginIpRateLimiter = new SlidingWindowRateLimiter(25, 15 * 60_000);
  const alertTestIpRateLimiter = new SlidingWindowRateLimiter(6, 10 * 60_000);
  const pushSubRateLimiter = new SlidingWindowRateLimiter(15, 15 * 60_000);
  const oauthRateLimiter = new SlidingWindowRateLimiter(20, 15 * 60_000);
  const avatarUploadRateLimiter = new SlidingWindowRateLimiter(15, 15 * 60_000);
  const driverGpsRateLimiter = new SlidingWindowRateLimiter(30, 60_000);
  const getClientIp = (req: express.Request): string => {
    return req.ip || req.socket.remoteAddress || "unknown";
  };
  const safeWriteSse = (
    clientRes: express.Response,
    payload: string,
    onDead?: () => void,
  ): void => {
    if (clientRes.writableEnded || clientRes.destroyed) {
      onDead?.();
      return;
    }
    try {
      clientRes.write(payload);
    } catch {
      onDead?.();
    }
  };
  const baseGeocoder: GeocodingPort = options.geocoder ?? new OsmBrazilGeocoder();
  const routingPort = new OsrmRoutingAdapter({
    baseUrl: options.osrmBaseUrl ?? process.env.OPENRIDE_OSRM_BASE_URL,
  });

  // Live Driver SSE notification clients (per driverId)
  const driverAlertClients = new Map<string, Set<express.Response>>();
  const pushDriverAlert = (ev: AgentTraceEvent) => {
    const targets = driverAlertClients.get(ev.agentId);
    if (!targets || targets.size === 0) return;
    const payload = `data: ${JSON.stringify(ev)}\n\n`;
    for (const res of [...targets]) {
      safeWriteSse(res, payload, () => targets.delete(res));
    }
  };

  const traces: AgentTraceEvent[] = [];
  const onTrace = (ev: AgentTraceEvent) => {
    traces.push(ev);
    if (traces.length > 200) traces.shift();
    pushDriverAlert(ev);
  };

  // Private Pix resolver: checks real account table first, then explicit options/env (demo)
  const demoPixMap = new Map<string, DriverPixAccountConfig>();
  const paymentAdapter = new BcbPixApiPaymentAdapter(
    (driverId) => auth.getPixConfig(driverId) ?? demoPixMap.get(driverId),
    (driverId) => auth.getPixApiConfig(driverId),
    { allowSimulatorFallback: allowPixSimulatorFallback },
  );
  const paymentPort = paymentAdapter;

  // Allow any registered driver in this closed network to issue/verify peer JWTs
  const peerAuth = new HmacJwtPeerAuth(networkSecret);
  const gatewayMandateKeys = await generateMandateKeyPair();

  const drivers = new Map<string, RunningDriverAgentServer>();
  const driverFinanceStores = new Map<string, SqliteDriverFinanceStore>();
  const getLocalDriverOrigins = (): ReadonlySet<string> => {
    const origins = new Set<string>();
    for (const srv of drivers.values()) {
      try {
        origins.add(new URL(srv.url).origin);
      } catch {
        // Ignore malformed local url
      }
    }
    return origins;
  };

  const getOrCreateDriverFinanceStore = (driverId: string): SqliteDriverFinanceStore => {
    const existing = driverFinanceStores.get(driverId);
    if (existing) return existing;
    const srv = drivers.get(driverId);
    const store =
      srv && srv.ledger instanceof SqliteScheduleLedger
        ? new SqliteDriverFinanceStore(srv.ledger.getDatabase())
        : new SqliteDriverFinanceStore(path.join(dataDir, "db", `${driverId}.sqlite`));
    driverFinanceStores.set(driverId, store);
    return store;
  };

  const buildDriverFinanceActionHandler = (
    driverId: string,
    getPolicy: () => DriverPolicy,
    ledger: SqliteScheduleLedger,
  ): DriverFinanceActionHandler => {
    return (action) => {
      if (!auth.getFinanceCloudSyncEnabled(driverId)) {
        throw new Error(
          "Modo Local-First ativo: os dados financeiros deste motorista ficam somente no aparelho. Ative o Cofre Remoto (opt-in) na aba Carteira para habilitar consultas A2A remotas.",
        );
      }
      const store = getOrCreateDriverFinanceStore(driverId);
      const goals = store.getGoals(driverId);
      const settlements = ledger.listAllBookingSettlements(driverId);
      store.syncFromBookingSettlements(driverId, settlements, goals.timezone);
      const policy = getPolicy();

      if (action.kind === "openride.finance.record_entry") {
        const entry = store.recordEntry(
          driverId,
          {
            entryType: action.entryType,
            category: action.category,
            amountCents: action.amountCents,
            date: action.date,
            description: action.description,
            odometerKm: action.odometerKm,
            liters: action.liters,
            periodStart: action.periodStart,
            periodEnd: action.periodEnd,
            source: "a2a_agent",
            sourceRef: action.sourceRef,
          },
          nowFn().toISOString(),
        );
        return { entry };
      }

      if (action.kind === "openride.finance.cpk_check") {
        const summary = store.computeWalletSummary(driverId, {
          period: "month",
          policyOperatingCostPerKmCents: policy.operatingCostPerKmCents,
          nowMs: nowFn().getTime(),
        });
        return { cpk: summary.cpk };
      }

      const summary = store.computeWalletSummary(driverId, {
        period: action.period,
        anchorDate: action.date,
        from: action.from,
        to: action.to,
        timezone: action.timezone,
        policyOperatingCostPerKmCents: policy.operatingCostPerKmCents,
        nowMs: nowFn().getTime(),
      });

      if (action.kind === "openride.finance.analyst_context") {
        return compileFinanceAnalystContext(summary) as unknown as Record<string, unknown>;
      }
      return summary as unknown as Record<string, unknown>;
    };
  };

  const reconcileLocalTrustedPeerUrls = (): void => {
    for (const srv of drivers.values()) {
      let changed = false;
      const nextPeers = srv.policy.trustedPeers.map((peer) => {
        const localPeer = drivers.get(peer.agentId);
        if (localPeer && peer.url !== localPeer.url) {
          changed = true;
          return {
            ...peer,
            displayName: localPeer.policy.displayName,
            url: localPeer.url,
          };
        }
        return peer;
      });
      if (changed) {
        const updated = srv.updatePolicy({
          ...srv.policy,
          trustedPeers: nextPeers,
        });
        const policyFile = path.join(dataDir, "policies", `${srv.driverId}.json`);
        if (fs.existsSync(policyFile)) {
          saveDriverPolicyAtomic(policyFile, updated);
        }
      }
    }
  };

  const directory = new FederatedDirectoryService({
    nodeId: mode === "real" ? "openride-real-directory" : "openride-demo-directory",
    dbPath: path.join(dataDir, "db", "directory.sqlite"),
    // SEC-C2: External directory sync/register MUST block loopback in real mode;
    // trusted local gateway drivers pass allowLoopbackOverride: true explicitly.
    allowLoopback: mode !== "real",
    defaultTtlSeconds: 600,
  });

  const bootAndRegisterDriver = async (policy: DriverPolicy): Promise<RunningDriverAgentServer> => {
    const existing = drivers.get(policy.driverId);
    if (existing) {
      existing.updatePolicy(policy);
      await directory.registerAgent({
        url: existing.url,
        baseLocation: existing.policy.baseLocation,
        ttlSeconds: 600,
        allowLoopbackOverride: true,
      });
      reconcileLocalTrustedPeerUrls();
      return existing;
    }

    // Close any pre-boot standalone finance store before sharing the live ledger DB handle
    const standaloneStore = driverFinanceStores.get(policy.driverId);
    if (standaloneStore) {
      standaloneStore.close();
      driverFinanceStores.delete(policy.driverId);
    }

    const driverLedger = new SqliteScheduleLedger(path.join(dataDir, "db", `${policy.driverId}.sqlite`));
    let liveSrvRef: RunningDriverAgentServer | undefined;
    const srv = await startDriverAgentServer({
      policy,
      port: 0,
      ledger: driverLedger,
      peerAuth,
      paymentPort,
      routing: routingPort,
      enforceFutureSchedule: mode === "real",
      now: nowFn,
      requirePassengerCancelToken: true,
      trustedMandatePublicKeys: [gatewayMandateKeys.publicKeyJwk as Record<string, unknown>],
      peerNetworkSecurity: {
        allowLoopback: mode !== "real",
        allowedOrigins: getLocalDriverOrigins,
      },
      financeActionHandler: buildDriverFinanceActionHandler(
        policy.driverId,
        () => liveSrvRef?.policy ?? policy,
        driverLedger,
      ),
      onTrace,
    });
    liveSrvRef = srv;
    drivers.set(srv.driverId, srv);
    driverFinanceStores.set(srv.driverId, new SqliteDriverFinanceStore(driverLedger.getDatabase()));
    await directory.registerAgent({
      url: srv.url,
      baseLocation: srv.policy.baseLocation,
      ttlSeconds: 600,
      allowLoopbackOverride: true,
    });
    reconcileLocalTrustedPeerUrls();
    return srv;
  };

  const decommissionDriverAgent = async (driverId: string): Promise<void> => {
    directory.removeAgent(driverId);
    onClearDriverPresence?.(driverId);
    closeDriverSseStreams(driverId);
    const existing = drivers.get(driverId);
    const existingStore = driverFinanceStores.get(driverId);
    if (existingStore) {
      existingStore.close();
      driverFinanceStores.delete(driverId);
    }
    if (existing) {
      drivers.delete(driverId);
      await existing.close();
      existing.ledger.close();
    }
  };

  const refreshLocalDriversInDirectory = async (): Promise<void> => {
    await enforceAllApprovedCnhValidity();
    for (const srv of drivers.values()) {
      try {
        await directory.registerAgent({
          url: srv.url,
          baseLocation: srv.policy.baseLocation,
          ttlSeconds: 600,
          allowLoopbackOverride: true,
        });
      } catch {
        // Keep refreshing remaining healthy drivers
      }
    }
  };

  const directoryRefreshTimer = setInterval(() => {
    void refreshLocalDriversInDirectory().catch(() => {});
  }, options.directoryRefreshIntervalMs ?? 180_000);
  directoryRefreshTimer.unref();

  const enforceAllApprovedCnhValidity = async (nowMs: number = nowFn().getTime()): Promise<void> => {
    if (!requireKyc) return;
    // PERF-01 fix: indexed lookup of ONLY expired APPROVED rows instead of scanning every account!
    const expiredDriverIds = auth.listExpiredApprovedDriverIds(nowMs);
    for (const driverId of expiredDriverIds) {
      const expiredNow = auth.suspendIfCnhExpired(driverId, nowMs);
      if (expiredNow) {
        await decommissionDriverAgent(driverId);
      }
    }
  };

  // 1. Reload previously registered REAL driver accounts from disk (respecting KYC CNH+EAR gate!)
  for (const acc of auth.listAccounts()) {
    const verification = auth.ensureVerificationRecord(
      acc.driverId,
      requireKyc ? "PENDING_DOCUMENTS" : "APPROVED",
    );
    if (requireKyc) {
      if (auth.suspendIfCnhExpired(acc.driverId)) {
        directory.removeAgent(acc.driverId);
        continue;
      }
      if (verification.status !== "APPROVED") {
        directory.removeAgent(acc.driverId);
        continue;
      }
    }
    const policyFile = path.join(dataDir, "policies", `${acc.driverId}.json`);
    if (fs.existsSync(policyFile)) {
      const savedPolicy = loadDriverPolicyFromFile(policyFile);
      await bootAndRegisterDriver(savedPolicy);
    }
  }

  // 2. Only seed synthetic Alfa/Beta/Gamma when explicitly in DEMO mode!
  if (mode === "demo") {
    const fixturePath = path.resolve(
      import.meta.dirname,
      "../../simulator/fixtures/network-demo.json",
    );
    const seed = JSON.parse(fs.readFileSync(fixturePath, "utf-8")) as {
      busyBookingForAlfa: {
        passengerId: string;
        startAtIso: string;
        endAtIso: string;
        fareCents: number;
      };
      drivers: DriverPolicy[];
    };

    const loadedPolicies = seed.drivers.map((seedPolicy) => {
      const policyFile = path.join(dataDir, "policies", `${seedPolicy.driverId}.json`);
      return ensureDriverPolicyFile(policyFile, DriverPolicySchema.parse(seedPolicy));
    });

    for (const p of loadedPolicies) {
      const custom = options.driverPixConfigs?.[p.driverId];
      const envKeyName = `OPENRIDE_PIX_KEY_${p.driverId.replace(/[^A-Za-z0-9]/g, "_").toUpperCase()}`;
      const pixKey =
        custom?.pixKey || process.env[envKeyName] || `openride-demo-${p.driverId}@pix.local`;
      demoPixMap.set(p.driverId, {
        pixKey,
        merchantName: custom?.merchantName ?? p.displayName,
        merchantCity: custom?.merchantCity ?? p.serviceArea.city,
      });
    }

    const pAlfa = loadedPolicies.find((p) => p.driverId === "driver-alfa")!;
    const pBeta = loadedPolicies.find((p) => p.driverId === "driver-beta")!;
    const pGamma = loadedPolicies.find((p) => p.driverId === "driver-gamma")!;

    const beta = await bootAndRegisterDriver(pBeta);
    const gamma = await bootAndRegisterDriver(pGamma);

    pAlfa.trustedPeers = [
      {
        agentId: beta.driverId,
        displayName: beta.policy.displayName,
        url: beta.url,
        referralCreditCents: 300,
      },
      {
        agentId: gamma.driverId,
        displayName: gamma.policy.displayName,
        url: gamma.url,
        referralCreditCents: 300,
      },
    ];

    const alfa = await bootAndRegisterDriver(pAlfa);

    alfa.ledger.confirmSlot({
      driverId: alfa.driverId,
      passengerId: seed.busyBookingForAlfa.passengerId,
      quoteId: "q-seed-alfa-morning",
      requestId: "req-seed-alfa-morning",
      idempotencyKey: "idem-seed-alfa-morning",
      startAtIso: seed.busyBookingForAlfa.startAtIso,
      endAtIso: seed.busyBookingForAlfa.endAtIso,
      fareCents: seed.busyBookingForAlfa.fareCents,
      bookingId: "bk-seed-alfa-morning",
    });
  }

  // Telemetry Engine: in REAL mode, starts completely clean (0 fake baseline passes, simulator OFF!)
  const telemetry = new TelemetryEngine({
    dbPath: path.join(dataDir, "db", "telemetry.sqlite"),
    corridors: mode === "real" ? [] : undefined,
  });
  const fleetSimulator = new FleetTelemetrySimulator(telemetry);
  if (mode === "demo") {
    telemetry.seedBaselinePassesIfEmpty();
    if (options.startFleetSimulator !== false) {
      fleetSimulator.start(1500);
    }
  } else if (options.startFleetSimulator === true) {
    fleetSimulator.start(1500);
  }

  const webhookLedger = new SqliteScheduleLedger(path.join(dataDir, "db", "gateway-webhooks.sqlite"));
  const openRideBoard = new OpenRideBoardService(
    path.join(dataDir, "db", "open-requests.sqlite"),
    kycVaultKey,
  );
  const openRequestStreamClients = new Map<string, Set<express.Response>>();
  const driverLastKnownCoords = new Map<string, { lat: number; lng: number; updatedAtMs: number }>();
  const getLiveDriverCoords = (
    driverId: string,
  ): { lat: number; lng: number; updatedAtMs: number } | undefined => {
    const cached = driverLastKnownCoords.get(driverId);
    if (cached) return cached;
    const persisted = auth.getDriverOnlineState(driverId);
    if (
      persisted.online &&
      typeof persisted.lastLat === "number" &&
      typeof persisted.lastLng === "number"
    ) {
      return {
        lat: persisted.lastLat,
        lng: persisted.lastLng,
        updatedAtMs: persisted.lastUpdatedAtIso
          ? Date.parse(persisted.lastUpdatedAtIso) || nowFn().getTime()
          : nowFn().getTime(),
      };
    }
    return undefined;
  };
  const whatsappAlertNotifier: WhatsAppAlertNotifierPort =
    options.whatsappAlertNotifier ?? createWhatsAppAlertNotifierFromEnv();
  const emailAlertNotifier: EmailAlertNotifierPort =
    options.emailAlertNotifier ?? createEmailAlertNotifierFromEnv();
  const explicitPublicBaseUrl = (
    options.publicBaseUrl ??
    process.env.OPENRIDE_PUBLIC_BASE_URL ??
    (process.env.OPENRIDE_DOMAIN ? `https://${process.env.OPENRIDE_DOMAIN}` : undefined)
  )
    ?.trim()
    .replace(/\/+$/, "");
  const isLocalOrUnspecifiedOrigin = (rawUrl?: string): boolean => {
    if (!rawUrl) return true;
    try {
      const h = new URL(rawUrl).hostname.toLowerCase();
      return h === "127.0.0.1" || h === "localhost" || h === "0.0.0.0" || h === "::1" || h === "[::1]";
    } catch {
      return true;
    }
  };
  let resolvedPublicBaseUrl = (explicitPublicBaseUrl || `http://${host}:${requestedPort}`).replace(
    /\/+$/,
    "",
  );
  const getPublicBaseUrl = (req?: express.Request): string => {
    if (explicitPublicBaseUrl && !isLocalOrUnspecifiedOrigin(explicitPublicBaseUrl)) {
      return explicitPublicBaseUrl;
    }
    if (req) {
      const forwardedHost =
        trustProxy !== false && trustProxy !== 0
          ? (req.get("x-forwarded-host") ?? "").split(",")[0]?.trim() ?? ""
          : "";
      const rawHost = forwardedHost || (req.get("host") ?? "").trim();
      if (/^[a-z0-9.-]+(?::\d{1,5})?$/i.test(rawHost) && !rawHost.startsWith("0.0.0.0")) {
        const proto = req.protocol === "https" ? "https" : "http";
        const reqOrigin = `${proto}://${rawHost}`;
        if (!isLocalOrUnspecifiedOrigin(reqOrigin) || isLocalOrUnspecifiedOrigin(resolvedPublicBaseUrl)) {
          return reqOrigin;
        }
      }
    }
    return resolvedPublicBaseUrl;
  };
  const alertTestRateLimiter = new SlidingWindowRateLimiter(3, 10 * 60_000);
  const legalOperatorName =
    (options.legalOperatorName ?? process.env.OPENRIDE_OPERATOR_NAME ?? "").trim() ||
    "Operador desta Instância OpenRide";
  const rawLegalContactEmail = (
    options.legalContactEmail ??
    process.env.OPENRIDE_LEGAL_CONTACT_EMAIL ??
    ""
  ).trim();
  const legalContactEmail = rawLegalContactEmail
    ? normalizeEmailAddress(rawLegalContactEmail)
    : null;
  const rawReviewerAlertEmail = (
    options.reviewerAlertEmail ??
    process.env.OPENRIDE_REVIEWER_ALERT_EMAIL ??
    ""
  ).trim();
  const reviewerAlertEmail =
    (rawReviewerAlertEmail ? normalizeEmailAddress(rawReviewerAlertEmail) : null) ??
    legalContactEmail;
  const legalForum =
    (options.legalForum ?? process.env.OPENRIDE_LEGAL_FORUM ?? "").trim() ||
    "Foro do domicílio do consumidor (quando aplicável, Art. 101, I, CDC) ou foro competente conforme a legislação brasileira.";

  // Wave 12: Zero-Card Maps Guardrail + SQLite Persistent Cache + 3-Tier Cascade (TomTom -> Geoapify -> LocationIQ -> OSM Free)
  // If tests explicitly inject options.geocoder without options.mapsGuardrail, keep external providers unconfigured so tests stay 100% offline.
  const effectiveMapsGuardrailCfg: MapsGuardrailConfig =
    options.mapsGuardrail !== undefined
      ? options.mapsGuardrail
      : options.geocoder !== undefined
        ? {}
        : resolveMapsGuardrailConfigFromEnv();
  const mapsUserAlertHook = effectiveMapsGuardrailCfg.onAlert;
  const mapsGovernor = new MapsBudgetGovernor(path.join(dataDir, "db", "maps-cache.sqlite"), {
    ...effectiveMapsGuardrailCfg,
    now: effectiveMapsGuardrailCfg.now ?? nowFn,
    onAlert: async (alert) => {
      if (mapsUserAlertHook) {
        try {
          await mapsUserAlertHook(alert);
        } catch {
          // keep request path resilient
        }
      }
      if (reviewerAlertEmail && emailAlertNotifier.providerName !== "disabled") {
        try {
          const emailPayload = formatMapsGuardrailAlertEmail({
            kind: alert.kind,
            providerLabel: alert.providerLabel,
            reason: alert.reason,
            dailyUsed: alert.dailyUsed,
            dailyCap: alert.dailyCap,
            monthlyUsed: alert.monthlyUsed,
            monthlyCap: alert.monthlyCap,
            fallbackActive: alert.fallbackActive,
            publicBaseUrl: resolvedPublicBaseUrl,
          });
          await emailAlertNotifier.sendEmailAlert({
            toEmail: reviewerAlertEmail,
            subject: emailPayload.subject,
            text: emailPayload.text,
            html: emailPayload.html,
            priority: "transactional",
          });
        } catch {
          // Never interrupt live maps serving if alert email fails
        }
      }
    },
  });
  const guardedGeocoder = new GuardedCascadeGeocoder({
    governor: mapsGovernor,
    fallback: baseGeocoder,
    fetchImpl: effectiveMapsGuardrailCfg.fetchImpl,
    timeoutMs: effectiveMapsGuardrailCfg.timeoutMs,
  });
  const geocoder: GeocodingPort = guardedGeocoder;
  const routePreviewService = new GuardedRoutePreviewService({
    governor: mapsGovernor,
    osrmBaseUrl: options.osrmBaseUrl ?? process.env.OPENRIDE_OSRM_BASE_URL,
    fetchImpl: effectiveMapsGuardrailCfg.fetchImpl,
    timeoutMs: effectiveMapsGuardrailCfg.timeoutMs,
  });
  let onClearDriverPresence: ((driverId: string) => void) | undefined;
  const liveNotifications = new LiveNotificationService(
    path.join(dataDir, "db", "live-notifications.sqlite"),
    {
      ...options.liveNotifications,
      vapidEncryptionSecret: options.liveNotifications?.vapidEncryptionSecret ?? kycVaultKey,
      now: options.liveNotifications?.now ?? nowFn,
    },
  );
  const liveFeedSseClients = new Map<string, Set<express.Response>>();
  const closeDriverSseStreams = (driverId: string): void => {
    const feedBucket = liveFeedSseClients.get(driverId);
    if (feedBucket) {
      for (const r of [...feedBucket]) {
        try {
          r.end();
        } catch {
          // ignore
        }
      }
      liveFeedSseClients.delete(driverId);
    }
    const alertBucket = driverAlertClients.get(driverId);
    if (alertBucket) {
      for (const r of [...alertBucket]) {
        try {
          r.end();
        } catch {
          // ignore
        }
      }
      driverAlertClients.delete(driverId);
    }
  };

  const findActiveRideForDriver = (srv: RunningDriverAgentServer): ActiveRideDropoffInfo | undefined => {
    const trackings = srv.ledger.listBookingTrackings(srv.driverId);
    const active =
      trackings.find((t) => t.liveStatus === "IN_PROGRESS") ??
      trackings.find((t) => t.liveStatus === "EN_ROUTE_PICKUP");
    if (!active) return undefined;
    const slot = srv.ledger.listActiveSlots(srv.driverId).find((s) => s.bookingId === active.bookingId);
    return {
      bookingId: active.bookingId,
      liveStatus: active.liveStatus as "EN_ROUTE_PICKUP" | "IN_PROGRESS",
      dropoffLat: active.dropoffLat,
      dropoffLng: active.dropoffLng,
      dropoffLabel: active.dropoffLabel,
      estimatedEndAtIso: slot?.endAtIso,
    };
  };

  const dispatchOpenRidesDigestForDriver = async (input: {
    driverId: string;
    srv: RunningDriverAgentServer;
    pref: ReturnType<typeof auth.getDriverAlertPrefs>;
    openRequests: OpenRideRequestPublic[];
    nowMs: number;
    nowIso: string;
    ignoreCooldown: boolean;
  }): Promise<void> => {
    const { driverId, srv, pref, openRequests, nowMs, nowIso, ignoreCooldown } = input;
    const hasWa = Boolean(pref.whatsappAlertsEnabled && pref.whatsappE164);
    const hasEmail = Boolean(pref.emailAlertsEnabled && pref.alertEmail);
    if ((!hasWa && !hasEmail) || openRequests.length === 0) return;

    if (!ignoreCooldown && pref.minAlertCooldownSec > 0) {
      const lastSentMs = openRideBoard.getLastAlertSentMs(driverId);
      if (lastSentMs !== null && nowMs - lastSentMs < pref.minAlertCooldownSec * 1000) {
        return;
      }
    }

    const live = getLiveDriverCoords(driverId);
    const vehicleInfo = auth.getVehicleInfo(driverId);
    const inRadius = findOpenRidesWithinDriverRadius(
      openRequests,
      {
        anchorInput: {
          baseLocation: {
            lat: srv.policy.baseLocation.lat,
            lng: srv.policy.baseLocation.lng,
            zoneLabel: srv.policy.serviceArea.city,
          },
          liveGps: live,
          activeRide: findActiveRideForDriver(srv),
          allowBaseFallback: pref.alertFromBaseWhenOffline,
          nowMs,
        },
        alertRadiusKm: pref.alertRadiusKm,
        driverId,
        vehicleClass: srv.policy.vehicleClass,
        vehicleModel: vehicleInfo.model,
        vehicleFeatures: vehicleInfo.features,
        driverState: srv.policy.serviceArea.state,
        alertOnModelMatchScope: pref.alertOnModelMatchScope,
      },
      nowMs,
    );
    if (inRadius.length === 0) return;

    const waReady = Boolean(hasWa && whatsappAlertNotifier.providerName !== "disabled");
    const emailReady = Boolean(hasEmail && emailAlertNotifier.providerName !== "disabled");
    const tasks: Array<Promise<unknown>> = [];

    const runChannel = async (channel: "email" | "whatsapp") => {
      const providerName =
        channel === "email" ? emailAlertNotifier.providerName : whatsappAlertNotifier.providerName;
      const notifiedIds = openRideBoard.listNotifiedRequestIdsForDriver(driverId, channel);
      const unnotified = inRadius.filter((item) => !notifiedIds.has(item.request.requestId));
      // Anti-spam invariant: never re-send when every ride in radius was already notified on this channel
      if (unnotified.length === 0) return;

      const newlyReserved: typeof unnotified = [];
      for (const item of unnotified) {
        const reserved = openRideBoard.tryReserveAlertDispatch({
          requestId: item.request.requestId,
          driverId,
          channel,
          anchorSource: item.anchor.source,
          distanceKm: item.distanceKm,
          provider: providerName,
          nowIso,
        });
        if (reserved) newlyReserved.push(item);
      }
      if (newlyReserved.length === 0) return;

      if (providerName === "disabled") {
        const disabledMsg =
          channel === "email"
            ? "Provedor de e-mail não configurado (OPENRIDE_EMAIL_PROVIDER=disabled)."
            : "Provedor WhatsApp não configurado (OPENRIDE_WHATSAPP_PROVIDER=disabled).";
        const finishedIso = nowFn().toISOString();
        for (const item of newlyReserved) {
          openRideBoard.finalizeAlertDispatch({
            requestId: item.request.requestId,
            driverId,
            channel,
            deliveryStatus: "skipped_disabled",
            errorMessage: disabledMsg,
            nowIso: finishedIso,
          });
        }
        return;
      }

      const itemsForMessage = inRadius.map((item) => ({
        ...item,
        isNew: !notifiedIds.has(item.request.requestId),
      }));

      const result =
        channel === "email"
          ? await (async () => {
              const mail = formatOpenRidesDigestEmail(itemsForMessage, resolvedPublicBaseUrl);
              return emailAlertNotifier.sendEmailAlert({
                toEmail: pref.alertEmail!,
                subject: mail.subject,
                text: mail.text,
                html: mail.html,
                priority: "broadcast",
              });
            })()
          : await (async () => {
              const text = formatOpenRidesDigestMessage(itemsForMessage, resolvedPublicBaseUrl);
              return whatsappAlertNotifier.sendTextAlert({
                toE164: pref.whatsappE164!,
                text,
              });
            })();

      const finishedIso = nowFn().toISOString();
      for (const item of newlyReserved) {
        openRideBoard.finalizeAlertDispatch({
          requestId: item.request.requestId,
          driverId,
          channel,
          deliveryStatus: result.ok ? "sent" : "failed",
          externalId: result.externalId,
          errorMessage: result.error,
          nowIso: finishedIso,
        });
      }
    };

    if (hasEmail && (emailReady || !waReady)) {
      tasks.push(runChannel("email"));
    }
    if (hasWa && (waReady || !emailReady)) {
      tasks.push(runChannel("whatsapp"));
    }
    await Promise.allSettled(tasks);
  };

  const dispatchPendingOpenRidesForDriver = async (
    driverId: string,
    options: { ignoreCooldown?: boolean } = {},
  ): Promise<void> => {
    try {
      const srv = drivers.get(driverId);
      if (!srv) return; // Strict KYC gate: only active/verified drivers receive alerts
      const pref = auth.getDriverAlertPrefs(driverId);
      const hasWa = Boolean(pref.whatsappAlertsEnabled && pref.whatsappE164);
      const hasEmail = Boolean(pref.emailAlertsEnabled && pref.alertEmail);
      if (!hasWa && !hasEmail) return;

      const nowMs = nowFn().getTime();
      const nowIso = new Date(nowMs).toISOString();
      const openRequests = openRideBoard.listOpenRequestsForDriver(driverId, nowIso);
      if (openRequests.length === 0) return;

      await dispatchOpenRidesDigestForDriver({
        driverId,
        srv,
        pref,
        openRequests,
        nowMs,
        nowIso,
        ignoreCooldown: Boolean(options.ignoreCooldown),
      });
    } catch {
      // Never propagate outbound alert errors to approval, prefs save, or GPS pings
    }
  };

  const dispatchOpenRideAlerts = async (request: OpenRideRequestPublic): Promise<void> => {
    try {
      const nowMs = nowFn().getTime();
      const nowIso = new Date(nowMs).toISOString();
      const prefsByDriverId = new Map<string, ReturnType<typeof auth.getDriverAlertPrefs>>();
      const candidates: DriverDispatchCandidate[] = [];

      for (const [driverId, srv] of drivers.entries()) {
        const pref = auth.getDriverAlertPrefs(driverId);
        prefsByDriverId.set(driverId, pref);
        const hasWa = Boolean(pref.whatsappAlertsEnabled && pref.whatsappE164);
        const hasEmail = Boolean(pref.emailAlertsEnabled && pref.alertEmail);
        const onlineState = auth.getDriverOnlineState(driverId);
        const hasPushSubs = liveNotifications.listPushSubscriptions("driver", driverId).length > 0;
        const isDirectTarget = request.targetDriverId === driverId;
        if (!hasWa && !hasEmail && !onlineState.online && !hasPushSubs && !isDirectTarget) continue;

        const live = getLiveDriverCoords(driverId);
        const vehicleInfo = auth.getVehicleInfo(driverId);
        candidates.push({
          driverId,
          displayName: srv.policy.displayName,
          whatsappE164: pref.whatsappE164,
          whatsappAlertsEnabled: pref.whatsappAlertsEnabled,
          alertEmail: pref.alertEmail,
          emailAlertsEnabled: pref.emailAlertsEnabled,
          liveCentralOrPushEnabled: onlineState.online || hasPushSubs || isDirectTarget,
          alertRadiusKm: pref.alertRadiusKm,
          minAlertCooldownSec: pref.minAlertCooldownSec,
          lastAlertSentMs: openRideBoard.getLastAlertSentMs(driverId),
          vehicleClass: srv.policy.vehicleClass,
          vehicleModel: vehicleInfo.model,
          vehicleFeatures: vehicleInfo.features,
          driverState: srv.policy.serviceArea.state,
          alertOnModelMatchScope: pref.alertOnModelMatchScope,
          anchorInput: {
            baseLocation: {
              lat: srv.policy.baseLocation.lat,
              lng: srv.policy.baseLocation.lng,
              zoneLabel: srv.policy.serviceArea.city,
            },
            liveGps: live,
            activeRide: findActiveRideForDriver(srv),
            allowBaseFallback: pref.alertFromBaseWhenOffline || onlineState.online,
            nowMs,
          },
        });
      }

      const matches = matchDriversForOpenRide(request, candidates, { nowMs, maxRecipients: 20 });
      if (matches.length === 0) return;

      const isDirectOnly = request.visibility === "direct_only" && Boolean(request.targetDriverId);
      const isTrustedNetwork = request.visibility === "trusted_network";
      const sendOne = async (match: (typeof matches)[number]) => {
        const srv = drivers.get(match.driverId);
        const pref = prefsByDriverId.get(match.driverId);
        if (!srv || !pref) return;

        const hasWa = Boolean(pref.whatsappAlertsEnabled && pref.whatsappE164);
        const hasEmail = Boolean(pref.emailAlertsEnabled && pref.alertEmail);
        const mirroredChannels: string[] = [];
        if (hasEmail && emailAlertNotifier.providerName !== "disabled") mirroredChannels.push("email");
        if (hasWa && whatsappAlertNotifier.providerName !== "disabled") mirroredChannels.push("whatsapp");

        const category: LiveActivityCategory =
          match.matchReason === "direct"
            ? "direct_proposal"
            : match.matchReason === "trusted_network"
              ? "trusted_network_ride"
              : match.matchReason === "vehicle_model"
                ? "open_ride_model_match"
                : "open_ride_radius";

        const titlePrefix =
          category === "direct_proposal"
            ? "⭐ Proposta Direta Exclusiva"
            : category === "trusted_network_ride"
              ? "🤝 Pedido da Rede de Indicação"
              : category === "open_ride_model_match"
                ? "🚘 Pedido para o Modelo do Seu Carro"
                : "🚗 Novo Pedido no Seu Raio";

        const priceRange =
          request.minPriceCents === request.maxPriceCents
            ? `R$ ${centsToBrl(request.maxPriceCents)}`
            : `R$ ${centsToBrl(request.minPriceCents)}–${centsToBrl(request.maxPriceCents)}`;
        const modelInfo = request.preferredVehicleModel ? ` · Carro: ${request.preferredVehicleModel}` : "";
        const distInfo = Number.isFinite(match.distanceKm) ? ` (${match.distanceKm.toFixed(1)} km de você)` : "";

        const mirrorTask = liveNotifications.publish({
          ownerType: "driver",
          ownerId: match.driverId,
          category,
          title: `${titlePrefix} · ${priceRange}`,
          body: `${request.pickup.zoneLabel} → ${request.dropoff.zoneLabel}${distInfo}${modelInfo}`,
          url: "/meu-painel",
          badge: priceRange,
          channels: mirroredChannels,
          pushTag: `open-ride-${request.requestId}`,
          metadata: {
            requestId: request.requestId,
            distanceKm: match.distanceKm,
            matchReason: match.matchReason,
            visibility: request.visibility,
          },
        });

        const driverOpenRequests =
          isDirectOnly || isTrustedNetwork
            ? [request]
            : openRideBoard.listOpenRequestsForDriver(match.driverId, nowIso);
        const digestTask =
          hasWa || hasEmail
            ? dispatchOpenRidesDigestForDriver({
                driverId: match.driverId,
                srv,
                pref,
                openRequests: driverOpenRequests,
                nowMs,
                nowIso,
                ignoreCooldown: isDirectOnly || match.driverId === request.targetDriverId,
              })
            : Promise.resolve();

        await Promise.allSettled([mirrorTask, digestTask]);
      };

      // Paced sequential dispatch to respect provider rate limits (e.g. Resend 2 req/s free tier)
      for (const m of matches) {
        await sendOne(m);
      }
    } catch {
      // Never propagate outbound alert errors to passenger request creation
    }
  };

  const notifyDriverBooking = async (input: {
    driverId: string;
    bookingId: string;
    passengerName: string;
    passengerContact?: string;
    fareCents: number;
    pickup: { lat: number; lng: number; zoneLabel: string };
    dropoff: { lat: number; lng: number; zoneLabel: string };
    scheduledAtIso: string;
    isPixPaid?: boolean;
  }): Promise<void> => {
    try {
      const pref = auth.getDriverAlertPrefs(input.driverId);
      const tasks: Array<Promise<unknown>> = [];

      if (
        whatsappAlertNotifier.providerName !== "disabled" &&
        pref.whatsappAlertsEnabled &&
        pref.whatsappE164
      ) {
        const text = formatBookingConfirmedDriverMessage({
          bookingId: input.bookingId,
          passengerName: input.passengerName,
          passengerContact: input.passengerContact,
          fareCents: input.fareCents,
          pickup: input.pickup,
          dropoff: input.dropoff,
          scheduledAtIso: input.scheduledAtIso,
          publicBaseUrl: resolvedPublicBaseUrl,
          isPixPaid: input.isPixPaid,
        });
        tasks.push(
          whatsappAlertNotifier.sendTextAlert({
            toE164: pref.whatsappE164,
            text,
          }),
        );
      }

      if (
        emailAlertNotifier.providerName !== "disabled" &&
        pref.emailAlertsEnabled &&
        pref.alertEmail
      ) {
        const email = formatBookingConfirmedDriverEmail({
          bookingId: input.bookingId,
          passengerName: input.passengerName,
          passengerContact: input.passengerContact,
          fareCents: input.fareCents,
          pickup: input.pickup,
          dropoff: input.dropoff,
          scheduledAtIso: input.scheduledAtIso,
          publicBaseUrl: resolvedPublicBaseUrl,
          isPixPaid: input.isPixPaid,
        });
        tasks.push(
          emailAlertNotifier.sendEmailAlert({
            toEmail: pref.alertEmail,
            subject: email.subject,
            text: email.text,
            html: email.html,
            priority: "transactional",
          }),
        );
      }

      const mirroredChannels: string[] = [];
      if (emailAlertNotifier.providerName !== "disabled" && pref.emailAlertsEnabled && pref.alertEmail) {
        mirroredChannels.push("email");
      }
      if (whatsappAlertNotifier.providerName !== "disabled" && pref.whatsappAlertsEnabled && pref.whatsappE164) {
        mirroredChannels.push("whatsapp");
      }
      tasks.push(
        liveNotifications.publish({
          ownerType: "driver",
          ownerId: input.driverId,
          category: input.isPixPaid ? "pix_confirmed" : "booking_confirmed",
          title: input.isPixPaid
            ? `💸 Pix Confirmado · R$ ${centsToBrl(input.fareCents)}`
            : `✅ Corrida Confirmada · R$ ${centsToBrl(input.fareCents)}`,
          body: `${input.passengerName}: ${input.pickup.zoneLabel} → ${input.dropoff.zoneLabel} (${input.bookingId})`,
          url: "/meu-painel",
          badge: `R$ ${centsToBrl(input.fareCents)}`,
          channels: mirroredChannels,
          pushTag: `booking-${input.bookingId}`,
          metadata: { bookingId: input.bookingId, isPixPaid: Boolean(input.isPixPaid) },
        }),
      );

      if (tasks.length > 0) {
        await Promise.allSettled(tasks);
      }
    } catch {
      // Best-effort notification — never break booking confirmation or Pix webhook
    }
  };

  const broadcastOpenRequestEvent = (requestId: string, payload: unknown) => {
    const targets = openRequestStreamClients.get(requestId);
    if (!targets || targets.size === 0) return;
    const msg = `data: ${JSON.stringify(payload)}\n\n`;
    for (const clientRes of [...targets]) {
      safeWriteSse(clientRes, msg, () => {
        targets.delete(clientRes);
        if (targets.size === 0) openRequestStreamClients.delete(requestId);
      });
    }
  };

  const broadcastOpenBoardChangeToDrivers = (
    summary: string,
    data?: Record<string, unknown>,
  ) => {
    const timestampIso = nowFn().toISOString();
    for (const [driverId, targets] of driverAlertClients.entries()) {
      if (!drivers.has(driverId) || targets.size === 0) continue;
      const msg = `data: ${JSON.stringify({
        timestampIso,
        agentId: driverId,
        phase: "open_request",
        summary,
        data,
      })}\n\n`;
      for (const clientRes of [...targets]) {
        safeWriteSse(clientRes, msg, () => targets.delete(clientRes));
      }
    }
  };

  const haversineKm = (
    a: { lat: number; lng: number },
    b: { lat: number; lng: number },
  ): number => {
    const toRad = (deg: number) => (deg * Math.PI) / 180;
    const dLat = toRad(b.lat - a.lat);
    const dLng = toRad(b.lng - a.lng);
    const h =
      Math.sin(dLat / 2) ** 2 +
      Math.cos(toRad(a.lat)) * Math.cos(toRad(b.lat)) * Math.sin(dLng / 2) ** 2;
    return 6371 * 2 * Math.atan2(Math.sqrt(h), Math.sqrt(1 - h));
  };

  const deriveBoardingCode = (bookingId: string): string => {
    const clean = String(bookingId || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
    return `#${clean.slice(-4) || "OPEN"}`;
  };

  const OpenRideCreateSchema = z.object({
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
  });
  const passenger = new PassengerAgentClient({
    allowLoopback: mode !== "real",
    allowedOrigins: getLocalDriverOrigins,
  });
  const MAX_RECENT_OFFERS = 2000;
  const recentOffers = new Map<
    string,
    {
      offer: RideQuoteOffer;
      passengerId?: string;
      taskId?: string;
      contextId?: string;
      pickup?: { lat: number; lng: number; zoneLabel: string };
      dropoff?: { lat: number; lng: number; zoneLabel: string };
    }
  >();
  const cancelTokensByIdempotency = new Map<string, string>();
  const driverLiveEphemeralIds = new Map<string, Set<string>>();

  const trackDriverEphemeralId = (driverId: string, ephemeralId: string) => {
    let set = driverLiveEphemeralIds.get(driverId);
    if (!set) {
      set = new Set();
      driverLiveEphemeralIds.set(driverId, set);
    }
    set.add(ephemeralId);
  };

  const pruneRecentOffers = (nowMs: number = Date.now()) => {
    const expiredCutoff = nowMs - 5 * 60_000;
    for (const [quoteId, entry] of recentOffers.entries()) {
      if (Date.parse(entry.offer.expiresAtIso) < expiredCutoff) {
        recentOffers.delete(quoteId);
      }
    }
    while (recentOffers.size > MAX_RECENT_OFFERS) {
      const oldest = recentOffers.keys().next().value;
      if (oldest === undefined) break;
      recentOffers.delete(oldest);
    }
  };

  const rememberCancelToken = (idempotencyKey: string, token: string) => {
    while (cancelTokensByIdempotency.size >= MAX_RECENT_OFFERS) {
      const oldest = cancelTokensByIdempotency.keys().next().value;
      if (oldest === undefined) break;
      cancelTokensByIdempotency.delete(oldest);
    }
    cancelTokensByIdempotency.set(idempotencyKey, token);
  };

  // Live passenger booking tracking SSE clients (keyed by `${driverId}:${bookingId}`)
  const bookingTrackingClients = new Map<string, Set<express.Response>>();
  const buildAvatarScopedToken = (driverId: string, bookingId: string, cancelToken: string): string => {
    return crypto
      .createHmac("sha256", networkSecret)
      .update(`avatar:${driverId}:${bookingId}:${cancelToken}`)
      .digest("base64url");
  };

  const buildDriverAvatarUrl = (
    driverId: string,
    bookingContext?: { bookingId: string; token?: string },
  ): string | undefined => {
    if (!avatarStore.hasAvatar(driverId)) return undefined;
    const base = `/api/public/drivers/${encodeURIComponent(driverId)}/avatar`;
    if (bookingContext?.bookingId && bookingContext?.token) {
      const srv = drivers.get(driverId);
      const settlement = srv?.ledger.getBookingSettlement(driverId, bookingContext.bookingId);
      if (settlement?.cancelTokenHash) {
        const scopedAt = buildAvatarScopedToken(
          driverId,
          bookingContext.bookingId,
          settlement.cancelTokenHash,
        );
        return `${base}?bookingId=${encodeURIComponent(bookingContext.bookingId)}&at=${encodeURIComponent(scopedAt)}`;
      }
      return `${base}?bookingId=${encodeURIComponent(bookingContext.bookingId)}&token=${encodeURIComponent(bookingContext.token)}`;
    }
    const privacy = auth.getDriverProfilePrivacy(driverId);
    return privacy.showAvatarPublicly ? base : undefined;
  };

  const buildBookingTrackingSnapshot = (
    driverId: string,
    bookingId: string,
    passengerToken?: string,
  ) => {
    const srv = drivers.get(driverId);
    if (!srv) return null;
    const slot = srv.ledger.getBookingById(driverId, bookingId);
    const settlement = srv.ledger.getBookingSettlement(driverId, bookingId);
    const tracking = srv.ledger.getBookingTracking(driverId, bookingId);
    if (!slot && !settlement && !tracking) return null;
    const vehicle = auth.getVehicleInfo(driverId);
    const hasVehicle = Boolean(vehicle.model || vehicle.color || vehicle.plate || vehicle.year);
    const completedRidesCount = srv.ledger.countCompletedRides?.(driverId) ?? 0;
    const driverAvatarUrl = buildDriverAvatarUrl(driverId, { bookingId, token: passengerToken });
    return {
      bookingId,
      driverId,
      driverDisplayName: srv.policy.displayName,
      driverVehicle: hasVehicle ? vehicle : undefined,
      driverHasAvatar: avatarStore.hasAvatar(driverId),
      driverAvatarUrl,
      driverCompletedRidesCount: completedRidesCount,
      liveStatus:
        tracking?.liveStatus ??
        (settlement?.rideStatus === "COMPLETED"
          ? "COMPLETED"
          : settlement?.rideStatus === "CANCELLED"
            ? "CANCELLED"
            : "CONFIRMED"),
      paymentMethod: settlement?.paymentMethod ?? "pix_on_pickup",
      paymentStatus: settlement?.paymentStatus ?? "pay_on_pickup",
      fareCents: settlement?.grossFareCents ?? slot?.fareCents ?? 0,
      scheduledAtIso: slot?.startAtIso,
      estimatedEndAtIso: slot?.endAtIso,
      passengerBoardingConfirmedAtIso: tracking?.passengerBoardingConfirmedAtIso,
      driverBoardingConfirmedAtIso: tracking?.driverBoardingConfirmedAtIso,
      terminatedEarlyReason: tracking?.terminatedEarlyReason,
      terminatedAtPosition:
        tracking?.terminatedAtLat !== undefined && tracking?.terminatedAtLng !== undefined
          ? { lat: tracking.terminatedAtLat, lng: tracking.terminatedAtLng }
          : undefined,
      cancelledBy: settlement?.cancelledBy,
      cancelReason: settlement?.cancelReason,
      pickup:
        tracking?.pickupLat !== undefined && tracking?.pickupLng !== undefined
          ? { lat: tracking.pickupLat, lng: tracking.pickupLng, label: tracking.pickupLabel ?? "Embarque" }
          : undefined,
      dropoff:
        tracking?.dropoffLat !== undefined && tracking?.dropoffLng !== undefined
          ? { lat: tracking.dropoffLat, lng: tracking.dropoffLng, label: tracking.dropoffLabel ?? "Destino" }
          : undefined,
      driverPosition:
        tracking?.driverLat !== undefined && tracking?.driverLng !== undefined
          ? {
              lat: tracking.driverLat,
              lng: tracking.driverLng,
              speedKmh: tracking.driverSpeedKmh ?? 0,
              updatedAtIso: tracking.updatedAtIso,
            }
          : undefined,
      updatedAtIso: tracking?.updatedAtIso ?? settlement?.updatedAtIso ?? new Date().toISOString(),
    };
  };

  const pushBookingChatEvent = (driverId: string, bookingId: string, message: unknown) => {
    const key = `${driverId}:${bookingId}`;
    const targets = bookingTrackingClients.get(key);
    if (!targets || targets.size === 0) return;
    const payload = `data: ${JSON.stringify({ eventType: "chat_message", bookingId, message })}\n\n`;
    for (const res of [...targets]) {
      safeWriteSse(res, payload, () => {
        targets.delete(res);
        if (targets.size === 0) bookingTrackingClients.delete(key);
      });
    }
  };

  const pushBookingNudgeEvent = (
    driverId: string,
    bookingId: string,
    nudge: { fromRole: "driver" | "passenger"; fromName: string; message: string; createdAtIso: string },
  ) => {
    const key = `${driverId}:${bookingId}`;
    const targets = bookingTrackingClients.get(key);
    if (!targets || targets.size === 0) return;
    const payload = `data: ${JSON.stringify({ eventType: "nudge", bookingId, ...nudge })}\n\n`;
    for (const res of [...targets]) {
      safeWriteSse(res, payload, () => {
        targets.delete(res);
        if (targets.size === 0) bookingTrackingClients.delete(key);
      });
    }
  };

  const pushBookingTrackingUpdate = (driverId: string, bookingId: string) => {
    const key = `${driverId}:${bookingId}`;
    const targets = bookingTrackingClients.get(key);
    if (!targets || targets.size === 0) return;
    const snap = buildBookingTrackingSnapshot(driverId, bookingId);
    if (!snap) return;
    const payload = `data: ${JSON.stringify(snap)}\n\n`;
    for (const res of [...targets]) {
      safeWriteSse(res, payload, () => {
        targets.delete(res);
        if (targets.size === 0) bookingTrackingClients.delete(key);
      });
    }
  };

  // Throttled 1s telemetry SSE broadcast + immediate push helper for live GPS online/offline transitions
  const telemetrySseClients = new Set<express.Response>();
  const broadcastTelemetrySnapshot = () => {
    if (telemetrySseClients.size === 0) return;
    const payload = `data: ${JSON.stringify({ mode, ...telemetry.getSnapshot() })}\n\n`;
    for (const res of [...telemetrySseClients]) {
      safeWriteSse(res, payload, () => telemetrySseClients.delete(res));
    }
  };
  const telemetryBroadcastTimer = setInterval(broadcastTelemetrySnapshot, 1000);
  telemetryBroadcastTimer.unref();

  const clearDriverLivePresence = (driverId: string): void => {
    try {
      auth.setDriverOnlineState(driverId, { online: false });
    } catch {
      // Account may already be deleted
    }
    driverLastKnownCoords.delete(driverId);
    let removedTelemetry = telemetry.removeVehicle(`drv-live-${driverId}`);
    const trackedIds = driverLiveEphemeralIds.get(driverId);
    if (trackedIds) {
      for (const id of trackedIds) {
        if (telemetry.removeVehicle(id)) removedTelemetry = true;
      }
      driverLiveEphemeralIds.delete(driverId);
    }
    if (removedTelemetry) {
      broadcastTelemetrySnapshot();
    }
  };
  onClearDriverPresence = clearDriverLivePresence;

  const sanitizeInternalRedirectPath = (raw: string, fallback: string): string => {
    const trimmed = raw.trim().slice(0, 140);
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
  };

  const app = express();
  app.disable("x-powered-by");
  if (trustProxy !== false && trustProxy !== 0) {
    app.set("trust proxy", trustProxy === true ? 1 : trustProxy);
  }
  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: blob: https://*.tile.openstreetmap.org https://tile.openstreetmap.org; connect-src 'self'; font-src 'self' data: https://fonts.gstatic.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    );

    // SEC-A6: Defense-in-depth CSRF Origin / Sec-Fetch-Site verification on browser mutating requests
    // (exempts machine-to-machine webhooks, A2A JSON-RPC, and API-key finance endpoints)
    const method = req.method.toUpperCase();
    const isMutating = method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE";
    if (
      isMutating &&
      !req.path.startsWith("/webhooks/") &&
      !req.path.startsWith("/a2a/") &&
      !req.path.startsWith("/api/v1/finance/")
    ) {
      const secFetchSite = String(req.headers["sec-fetch-site"] ?? "").trim().toLowerCase();
      if (secFetchSite === "cross-site") {
        return res.status(403).json({
          code: "CROSS_SITE_REQUEST_BLOCKED",
          error: "Requisição cross-site bloqueada por segurança.",
        });
      }
      const originHeader = typeof req.headers.origin === "string" ? req.headers.origin.trim() : "";
      if (originHeader && originHeader !== "null") {
        try {
          const parsedOrigin = new URL(originHeader).origin;
          const expectedOrigin = new URL(getPublicBaseUrl(req)).origin;
          const reqHost = (req.get("host") ?? "").trim();
          const reqProto = req.secure || req.headers["x-forwarded-proto"] === "https" ? "https" : "http";
          const directOrigin = reqHost ? `${reqProto}://${reqHost}` : expectedOrigin;
          if (parsedOrigin !== expectedOrigin && parsedOrigin !== directOrigin) {
            return res.status(403).json({
              code: "ORIGIN_MISMATCH",
              error: "Origem da requisição incompatível com o domínio desta instância.",
            });
          }
        } catch {
          return res.status(403).json({
            code: "ORIGIN_MISMATCH",
            error: "Cabeçalho Origin inválido.",
          });
        }
      }
    }
    return next();
  });

  // Mount WhatsApp webhook BEFORE express.json() so raw Buffer is preserved for HMAC-SHA256
  app.use(
    "/webhooks/whatsapp",
    createWhatsAppWebhookRouter({
      verifyToken:
        options.whatsappVerifyToken ??
        process.env.WHATSAPP_VERIFY_TOKEN ??
        (mode === "demo" ? "openride-verify-token" : undefined),
      appSecret: options.whatsappAppSecret ?? process.env.WHATSAPP_APP_SECRET,
      requireConfiguredSecrets: mode === "real",
      dedupLedger: webhookLedger,
      onMessage: async (msg) => {
        const primaryDriver = drivers.get("driver-alfa") ?? [...drivers.values()][0];
        if (!primaryDriver) {
          return {
            replyText: "OpenRide: nenhum motorista cadastrado nesta instância ainda.",
          };
        }

        const parsed = await parseNaturalRideIntentAsync(msg.text, geocoder, undefined, {
          defaultCity: primaryDriver.policy.serviceArea.city,
          defaultState: primaryDriver.policy.serviceArea.state,
        });
        if (!parsed.ok) {
          return {
            replyText: `OpenRide: ${parsed.reason}`,
          };
        }

        telemetry.recordQuoteDemand(parsed.pickup);

        const quoteRes = await passenger.requestQuote(primaryDriver.url, {
          kind: "openride.quote_request",
          requestId: `wa_${msg.messageId.slice(-12)}`,
          passengerId: `wa_${crypto.createHash("sha256").update(msg.from).digest("hex").slice(0, 12)}`,
          pickup: parsed.pickup,
          dropoff: parsed.dropoff,
          scheduledAtIso: parsed.scheduledAtIso,
          passengersCount: parsed.passengersCount,
          allowHandoff: true,
        });

        if (quoteRes.response.kind === "openride.quote_offer") {
          recentOffers.set(quoteRes.response.quoteId, {
            offer: quoteRes.response,
            taskId: quoteRes.taskId,
            contextId: quoteRes.contextId,
          });
          const handoffNote = quoteRes.response.viaHandoffFromDriverId
            ? ` (indicado via handoff por ${quoteRes.response.viaHandoffFromDriverId})`
            : "";
          return {
            replyText: `Cotação OpenRide (${quoteRes.response.providerDisplayName}${handoffNote}): R$ ${quoteRes.response.fareBrl.toFixed(2).replace(".", ",")} (${quoteRes.response.estimatedDistanceKm} km, taxa plataforma R$ 0,00). QuoteId: ${quoteRes.response.quoteId}`,
            data: quoteRes.response,
          };
        }

        return {
          replyText: `OpenRide: não foi possível atender esta corrida (${quoteRes.response.kind === "openride.rejection" ? quoteRes.response.reason : "indisponível"}).`,
          data: quoteRes.response,
        };
      },
    }),
  );

  // SEC-A2: Restrict global JSON body limit to 256kb; allow 8mb ONLY on explicit upload/import endpoints
  const largeJsonParser = express.json({ limit: "8mb" });
  app.use("/api/me/verification/documents", largeJsonParser);
  app.use("/api/me/avatar", largeJsonParser);
  app.use("/api/me/wallet/import", largeJsonParser);
  app.use("/api/me/wallet/cloud-sync", largeJsonParser);
  app.use("/api/v1/finance/transactions/batch-sync", largeJsonParser);
  app.use(express.json({ limit: "256kb" }));
  const publicDir = path.resolve(import.meta.dirname, "../public");
  // Prevent serving raw *.html pages under /assets (ensures /admin/verificacao X-Robots-Tag cannot be bypassed)
  app.use("/assets", (req, res, next) => {
    if (/\.html?$/i.test(req.path)) {
      return res.status(404).end();
    }
    return next();
  }, express.static(publicDir));

  // Serve Leaflet locally from node_modules
  const leafletDistDir = path.join(path.dirname(require.resolve("leaflet/package.json")), "dist");
  app.use("/vendor/leaflet", express.static(leafletDistDir));

  // Serve pure browser-safe @openride/finance-engine ESM modules (Local-First IndexedDB Wallet)
  const financeEngineDistDir = path.join(
    path.dirname(require.resolve("@openride/finance-engine/package.json")),
    "dist",
  );
  const ALLOWED_BROWSER_FINANCE_FILES = new Set([
    "browser.js",
    "date-utils.js",
    "metrics.js",
    "hourly.js",
    "vehicle-cpk.js",
    "health.js",
    "moeda-csv.js",
    "analyst-context.js",
  ]);
  app.get("/vendor/finance-engine/:file", (req, res) => {
    const file = String(req.params.file ?? "");
    if (!ALLOWED_BROWSER_FINANCE_FILES.has(file)) {
      return res.status(404).end();
    }
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=3600");
    return res.sendFile(path.join(financeEngineDistDir, file));
  });

  // PWA Manifest & Service Worker
  app.get("/manifest.webmanifest", (_req, res) => {
    res.setHeader("Content-Type", "application/manifest+json");
    res.sendFile(path.join(publicDir, "manifest.webmanifest"));
  });
  app.get("/sw.js", (_req, res) => {
    res.setHeader("Content-Type", "application/javascript");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Service-Worker-Allowed", "/");
    res.sendFile(path.join(publicDir, "sw.js"));
  });

  // ------------------------------------------------------------------
  // Individual Driver Authentication (HttpOnly Cookie + Strict 403 Tenant Isolation)
  // ------------------------------------------------------------------
  const resolveSessionDriver = (req: express.Request): AuthenticatedDriver | null => {
    return auth.verifySessionFromCookieHeader(req.headers.cookie);
  };

  const isLegacyDevAdminToken = (req: express.Request): boolean => {
    if (!adminToken) return false;
    const headerToken = extractBearerToken(req.headers.authorization);
    const queryToken = typeof req.query.token === "string" ? req.query.token : null;
    const token = headerToken ?? queryToken;
    return Boolean(token && timingSafeEqualString(token, adminToken));
  };

  const getDriverSession = (req: unknown): AuthenticatedDriver =>
    (req as { driverSession: AuthenticatedDriver }).driverSession;

  const requireOwnDriverSession: express.RequestHandler = (req, res, next) => {
    const session = resolveSessionDriver(req);
    if (!session) {
      return res.status(401).json({ error: "Faça login com sua conta de motorista." });
    }
    (req as express.Request & { driverSession?: AuthenticatedDriver }).driverSession = session;
    return next();
  };

  const requireReviewerSession: express.RequestHandler = (req, res, next) => {
    if (!auth.verifyReviewerSessionFromCookieHeader(req.headers.cookie)) {
      return res.status(401).json({ error: "Acesso restrito ao revisor autorizado (/admin/verificacao)." });
    }
    return next();
  };

  const requireDriverAccessForParam: express.RequestHandler = (req, res, next) => {
    const targetDriverId = String(req.params.driverId);
    const session = resolveSessionDriver(req);

    // If logged in as a real driver via HttpOnly cookie, strictly enforce tenant isolation (403 on other drivers!)
    if (session) {
      if (session.driverId !== targetDriverId) {
        return res.status(403).json({
          error: "Acesso negado: você só pode acessar o painel da sua própria conta de motorista.",
        });
      }
      return next();
    }

    // Fallback dev admin token ONLY in demo/test mode
    if (isLegacyDevAdminToken(req)) {
      return next();
    }

    return res.status(401).json({ error: "Unauthorized: faça login em /meu-painel." });
  };

  // Lightweight liveness probe for Docker HEALTHCHECK & reverse proxy (zero SQLite/H3 scan!)
  app.get("/healthz", (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    return res.json({
      ok: true,
      status: "healthy",
      mode,
      version: OPENRIDE_APP_VERSION,
      uptimeSec: Math.round(process.uptime()),
    });
  });

  // SEO Crawlers: /robots.txt & /sitemap.xml
  app.get("/robots.txt", (req, res) => {
    const pubBase = getPublicBaseUrl(req);
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=3600");
    return res.send(
      [
        "User-agent: *",
        "Allow: /",
        "Disallow: /admin/",
        "Disallow: /api/",
        "Disallow: /meu-painel",
        "Disallow: /central",
        `Sitemap: ${pubBase}/sitemap.xml`,
        "",
      ].join("\n"),
    );
  });

  app.get("/sitemap.xml", (req, res) => {
    const pubBase = getPublicBaseUrl(req);
    const urls = [
      { loc: "/", priority: "1.0", changefreq: "daily" },
      { loc: "/motoristas", priority: "0.95", changefreq: "daily" },
      { loc: "/cadastro", priority: "0.9", changefreq: "weekly" },
      { loc: "/book", priority: "0.85", changefreq: "daily" },
      { loc: "/map", priority: "0.75", changefreq: "daily" },
      { loc: "/protocolo", priority: "0.6", changefreq: "monthly" },
      { loc: "/apoiar", priority: "0.5", changefreq: "monthly" },
      { loc: "/termos", priority: "0.4", changefreq: "monthly" },
      { loc: "/privacidade", priority: "0.4", changefreq: "monthly" },
    ];
    const xml = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
      ...urls.map(
        (u) =>
          `  <url><loc>${pubBase}${u.loc}</loc><changefreq>${u.changefreq}</changefreq><priority>${u.priority}</priority></url>`,
      ),
      "</urlset>",
    ].join("\n");
    res.setHeader("Content-Type", "application/xml; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=3600");
    return res.send(xml);
  });

  // HTML Pages
  app.get("/", (_req, res) => {
    res.sendFile(path.join(publicDir, "index.html"));
  });
  app.get("/motoristas", (_req, res) => {
    res.sendFile(path.join(publicDir, "index.html"));
  });
  app.get("/protocolo", (_req, res) => {
    res.sendFile(path.join(publicDir, "protocolo.html"));
  });
  app.get("/map", (_req, res) => {
    res.sendFile(path.join(publicDir, "map.html"));
  });
  app.get("/cadastro", (_req, res) => {
    res.sendFile(path.join(publicDir, "cadastro.html"));
  });
  app.get("/meu-painel", (_req, res) => {
    res.sendFile(path.join(publicDir, "driver.html"));
  });
  app.get("/central", (_req, res) => {
    res.sendFile(path.join(publicDir, "central.html"));
  });
  app.get("/book", (_req, res) => {
    res.sendFile(path.join(publicDir, "book.html"));
  });
  app.get("/book/:driverId", (_req, res) => {
    res.sendFile(path.join(publicDir, "book.html"));
  });
  app.get("/driver/:driverId", (_req, res) => {
    res.sendFile(path.join(publicDir, "driver.html"));
  });
  app.get("/favicon.ico", (_req, res) => {
    res.setHeader("Content-Type", "image/svg+xml");
    res.setHeader("Cache-Control", "public, max-age=86400");
    res.send(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#070b14"/><path d="M32 10L50 17V31C50 43 42 51 32 55C22 51 14 43 14 31V17L32 10Z" fill="#0e1525" stroke="#10b981" stroke-width="3.5"/><path d="M23 39C23 28 41 36 41 25" fill="none" stroke="#38bdf8" stroke-width="3.5" stroke-linecap="round"/><circle cx="23" cy="39" r="4" fill="#10b981"/><circle cx="41" cy="25" r="4" fill="#f59e0b"/></svg>`,
    );
  });
  app.get("/admin/verificacao", (_req, res) => {
    res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
    res.sendFile(path.join(publicDir, "admin-kyc.html"));
  });
  app.get("/apoiar", (_req, res) => {
    res.sendFile(path.join(publicDir, "apoiar.html"));
  });
  app.get("/termos", (_req, res) => {
    res.sendFile(path.join(publicDir, "termos.html"));
  });
  app.get("/privacidade", (_req, res) => {
    res.sendFile(path.join(publicDir, "termos.html"));
  });

  // Root Federated Hub A2A Discovery Card
  app.get("/.well-known/agent-card.json", (req, res) => {
    const pubBase = getPublicBaseUrl(req);
    return res.json({
      name: "OpenRide Federated Mobility Hub",
      description:
        "Protocolo aberto A2A + MCP para mobilidade direta com taxa de plataforma R$ 0,00, verificação obrigatória CNH + EAR e pagamento Pix direto ao motorista.",
      url: pubBase,
      version: OPENRIDE_APP_VERSION,
      protocolVersion: "1.0",
      capabilities: {
        streaming: true,
        pushNotifications: false,
      },
      metadata: {
        mode,
        requireKyc,
        directoryEndpoint: `${pubBase}/api/directory/discover`,
        activeVerifiedDrivers: drivers.size,
      },
    });
  });

  // Permanent Stable A2A Proxy Routes (/a2a/:driverId/* — survives ephemeral driver port restarts!)
  app.get("/a2a/:driverId/.well-known/agent-card.json", async (req, res) => {
    await enforceAllApprovedCnhValidity();
    const rawId = String(req.params.driverId ?? "").trim();
    const driverId = auth.resolveDriverIdBySlugOrId(rawId) ?? rawId;
    const srv = drivers.get(driverId);
    if (!srv) {
      return res.status(404).json({ error: "Agente do motorista indisponível ou não verificado." });
    }
    try {
      const upstream = await fetch(`${srv.url}/.well-known/agent-card.json`, {
        signal: AbortSignal.timeout(4000),
      });
      if (!upstream.ok) return res.status(upstream.status).json({ error: "AgentCard indisponível." });
      const card = (await upstream.json()) as Record<string, unknown>;
      const pubBase = getPublicBaseUrl(req);
      const slugOrId = auth.getPublicSlug(driverId) ?? driverId;
      if (Array.isArray(card.supportedInterfaces) && card.supportedInterfaces[0] && typeof card.supportedInterfaces[0] === "object") {
        (card.supportedInterfaces[0] as Record<string, unknown>).url = `${pubBase}/a2a/${encodeURIComponent(driverId)}/jsonrpc`;
      }
      if (card.provider && typeof card.provider === "object") {
        (card.provider as Record<string, unknown>).url = `${pubBase}/book/${encodeURIComponent(slugOrId)}`;
      }
      return res.json(card);
    } catch {
      return res.status(502).json({ error: "Falha ao consultar AgentCard do motorista." });
    }
  });

  app.post("/a2a/:driverId/jsonrpc", async (req, res) => {
    const a2aRateKey = `a2a:${getClientIp(req)}`;
    const a2aRate = a2aProxyRateLimiter.check(a2aRateKey);
    if (!a2aRate.allowed) {
      res.setHeader("Retry-After", String(a2aRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas requisições A2A em sequência. Aguarde ${a2aRate.retryAfterSeconds}s.`,
      });
    }
    a2aProxyRateLimiter.recordFailure(a2aRateKey);

    await enforceAllApprovedCnhValidity();

    const rawId = String(req.params.driverId ?? "").trim();
    const driverId = auth.resolveDriverIdBySlugOrId(rawId) ?? rawId;
    const srv = drivers.get(driverId);
    if (!srv) {
      return res.status(404).json({ error: "Agente do motorista indisponível ou não verificado." });
    }

    // SEC-C1: When requirePassengerAuth is enabled, prevent unauthenticated A2A callers from bypassing it
    if (requirePassengerAuth) {
      const bearer = extractBearerToken(req.headers.authorization);
      let hasPeerJwt = false;
      if (bearer) {
        try {
          await peerAuth.verifyToken(bearer, driverId);
          hasPeerJwt = true;
        } catch {
          hasPeerJwt = false;
        }
      }
      const driverSess = resolveSessionDriver(req);
      const paxSess = auth.verifyPassengerSessionFromCookieHeader(
        req.headers.cookie,
        nowFn().getTime(),
      );
      if (!hasPeerJwt && !driverSess && (!paxSess || !paxSess.emailVerified)) {
        return res.status(401).json({
          code: "PASSENGER_AUTH_REQUIRED",
          error: "Autenticação de passageiro verificada (ou JWT peer autorizado) obrigatória para A2A.",
        });
      }
    }
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (typeof req.headers.authorization === "string") {
        headers.Authorization = req.headers.authorization;
      }
      const a2aVersion = req.header("a2a-version");
      if (a2aVersion) {
        headers["A2A-Version"] = a2aVersion;
      }
      const a2aExt = req.header("a2a-extensions");
      if (a2aExt) {
        headers["A2A-Extensions"] = a2aExt;
      }
      const legacyA2aExt = req.header("x-a2a-extensions");
      if (legacyA2aExt) {
        headers["X-A2A-Extensions"] = legacyA2aExt;
      }
      const upstream = await fetch(`${srv.url}/a2a/jsonrpc`, {
        method: "POST",
        headers,
        body: JSON.stringify(req.body ?? {}),
        signal: AbortSignal.timeout(8000),
      });
      const text = await upstream.text();
      res.status(upstream.status);
      res.setHeader("Content-Type", upstream.headers.get("content-type") ?? "application/json");
      const upExt = upstream.headers.get("a2a-extensions");
      if (upExt) {
        res.setHeader("A2A-Extensions", upExt);
      }
      return res.send(text);
    } catch {
      return res.status(502).json({ error: "Falha ao encaminhar requisição A2A JSON-RPC." });
    }
  });

  app.get("/api/public/config", (req, res) => {
    return res.json({
      mode,
      appVersion: OPENRIDE_APP_VERSION,
      publicBaseUrl: getPublicBaseUrl(req),
      requireKyc,
      requirePassengerAuth,
      googleOAuthEnabled: Boolean(googleOAuth),
      inviteCodeRequired: Boolean(inviteCode),
      supportPixEnabled: Boolean(supportPixConfig),
      whatsappAlertsProvider: whatsappAlertNotifier.providerName,
      emailAlertsProvider: emailAlertNotifier.providerName,
      termsVersion: CURRENT_TERMS_VERSION,
      legalOperatorName,
      legalContactEmail,
      legalForum,
    });
  });

  app.get("/api/public/vehicle-catalog", (_req, res) => {
    res.setHeader("Cache-Control", "public, max-age=3600");
    return res.json({
      models: BRAZIL_VEHICLE_CATALOG,
      features: VEHICLE_FEATURE_OPTIONS,
    });
  });

  // Zero-PII public driver link status (supports both permanent /book/:driverId and custom /book/:publicSlug)
  // Discreet profile: NEVER exposes vehicle plate/model/color/phone/email before driver accepts a booking!
  app.get("/api/public/drivers/:driverId/status", async (req, res) => {
    await enforceAllApprovedCnhValidity();
    const rawParam = String(req.params.driverId ?? "").trim();
    const driverId = auth.resolveDriverIdBySlugOrId(rawParam) ?? rawParam;
    const publicSlug = auth.getPublicSlug(driverId);
    const pubBase = getPublicBaseUrl(req);
    const srv = drivers.get(driverId);
    if (srv) {
      const completedRidesCount = srv.ledger.countCompletedRides?.(srv.driverId) ?? 0;
      const privacy = auth.getDriverProfilePrivacy(srv.driverId);
      const hasAvatar = avatarStore.hasAvatar(srv.driverId);
      const recSummary = recommendations.listApprovedForDriver(srv.driverId);
      return res.json({
        status: "active",
        driverId: srv.driverId,
        publicSlug,
        displayName: srv.policy.displayName,
        vehicleClass: srv.policy.vehicleClass,
        serviceArea: srv.policy.serviceArea,
        defaultPaymentMode: srv.policy.defaultPaymentMode,
        cancellationPolicySummary: formatCancellationPolicySummary(
          srv.policy.cancellationPolicy,
          srv.policy.defaultPaymentMode,
        ),
        completedRidesCount,
        trustedPeersCount: srv.policy.trustedPeers.length,
        publicProfileDiscreet: privacy.publicProfileDiscreet,
        hasAvatar,
        showAvatarPublicly: privacy.showAvatarPublicly,
        publicAvatarUrl:
          hasAvatar && privacy.showAvatarPublicly
            ? `/api/public/drivers/${encodeURIComponent(srv.driverId)}/avatar`
            : undefined,
        approvedRecommendationsCount: recSummary.count,
        approvedRatingAvg: recSummary.avgRating,
        publicBookingUrl: `${pubBase}/book/${encodeURIComponent(publicSlug || srv.driverId)}`,
        a2aCardPublicUrl: `${pubBase}/a2a/${encodeURIComponent(srv.driverId)}/.well-known/agent-card.json`,
      });
    }

    const acc = auth.getAccountPrivacyRecord(driverId);
    if (acc) {
      const verification = auth.getVerificationRecord(driverId);
      const isSuspended = verification?.status === "SUSPENDED";
      return res.json({
        status: isSuspended ? "suspended" : "pending_verification",
        driverId: acc.driverId,
        publicSlug,
        displayName: acc.displayName,
        city: acc.city,
        message: isSuspended
          ? "Este motorista está temporariamente suspenso (CNH em renovação). Você pode publicar sua viagem para outros motoristas verificados da região."
          : "O link deste motorista ainda está em verificação CNH + EAR. Assim que aprovado, o agendamento direto será liberado automaticamente neste mesmo link permanente.",
      });
    }

    return res.status(404).json({
      status: "not_found",
      driverId: rawParam,
      message: "Link de motorista não encontrado nesta instância OpenRide.",
    });
  });

  // Discreet Driver Avatar Delivery: publicly visible ONLY if driver opted in (showAvatarPublicly=true),
  // OR during an active booking with valid passenger token, OR to the driver/reviewer themselves.
  app.get("/api/public/drivers/:driverId/avatar", (req, res) => {
    const rawParam = String(req.params.driverId ?? "").trim();
    const driverId = auth.resolveDriverIdBySlugOrId(rawParam) ?? rawParam;
    let avatar: { buffer: Buffer; mimeType: string; ext: string } | null = null;
    try {
      avatar = avatarStore.readAvatar(driverId);
    } catch (err) {
      if (err instanceof AvatarValidationError) {
        return res.status(err.statusCode).end();
      }
      return res.status(400).end();
    }
    if (!avatar) {
      return res.status(404).end();
    }
    const privacy = auth.getDriverProfilePrivacy(driverId);
    const ownSession = resolveSessionDriver(req);
    const isOwner = ownSession?.driverId === driverId;
    const isReviewer = auth.verifyReviewerSessionFromCookieHeader(req.headers.cookie);
    const qBookingId = typeof req.query.bookingId === "string" ? req.query.bookingId.trim() : "";
    const qToken = typeof req.query.token === "string" ? req.query.token.trim() : "";
    const qAt = typeof req.query.at === "string" ? req.query.at.trim() : "";
    let hasValidBookingAccess =
      Boolean(qBookingId && qToken) && verifyPassengerBookingToken(driverId, qBookingId, qToken);
    if (!hasValidBookingAccess && qBookingId && qAt) {
      const srv = drivers.get(driverId);
      const settlement = srv?.ledger.getBookingSettlement(driverId, qBookingId);
      if (settlement?.cancelTokenHash) {
        const expectedAt = buildAvatarScopedToken(driverId, qBookingId, settlement.cancelTokenHash);
        hasValidBookingAccess = timingSafeEqualString(qAt, expectedAt);
      }
    }

    if (!privacy.showAvatarPublicly && !isOwner && !isReviewer && !hasValidBookingAccess) {
      return res.status(404).end();
    }

    res.setHeader("Content-Type", avatar.mimeType);
    res.setHeader("Content-Disposition", `inline; filename="avatar.${avatar.ext}"`);
    res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", privacy.showAvatarPublicly ? "public, max-age=300" : "private, no-store");
    return res.send(avatar.buffer);
  });

  app.get("/api/public/drivers/:driverId/recommendations", (req, res) => {
    const rawParam = String(req.params.driverId ?? "").trim();
    const driverId = auth.resolveDriverIdBySlugOrId(rawParam) ?? rawParam;
    const result = recommendations.listApprovedForDriver(driverId);
    return res.json({
      driverId,
      count: result.count,
      averageRating: result.avgRating,
      recommendations: result.items,
    });
  });

  app.get("/api/public/support-pix", async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    if (!supportPixConfig) {
      return res.json({ enabled: false });
    }

    const rawAmount = req.query.amountCents;
    let amountCents: number | undefined;
    if (rawAmount !== undefined && String(rawAmount).trim() !== "") {
      const normalized = String(rawAmount).trim();
      if (!/^\d+$/.test(normalized)) {
        return res.status(400).json({
          error: "Valor inválido. Informe amountCents como inteiro positivo em centavos ou omita para valor livre.",
        });
      }
      const parsed = Number(normalized);
      if (
        !Number.isSafeInteger(parsed) ||
        parsed < MIN_SUPPORT_AMOUNT_CENTS ||
        parsed > MAX_SUPPORT_AMOUNT_CENTS
      ) {
        return res.status(400).json({
          error: `Valor fora do limite permitido (mínimo R$ ${(MIN_SUPPORT_AMOUNT_CENTS / 100).toFixed(2)} e máximo R$ ${(MAX_SUPPORT_AMOUNT_CENTS / 100).toFixed(2)}).`,
        });
      }
      amountCents = parsed;
    }

    try {
      const payload = await buildSupportPixPayload(supportPixConfig, amountCents);
      return res.json(payload);
    } catch (err) {
      return res.status(400).json({
        error: err instanceof Error ? err.message : "Erro ao gerar Pix de apoio.",
      });
    }
  });

  // ------------------------------------------------------------------
  // Auth Endpoints (Register real driver, Login, Logout, Me — with Brute-Force Rate Limiting)
  // ------------------------------------------------------------------
  app.post("/api/auth/register", async (req, res) => {
    const ipKey = `reg:${getClientIp(req)}`;
    const rateCheck = registerRateLimiter.check(ipKey);
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de cadastro. Tente novamente em ${rateCheck.retryAfterSeconds}s.`,
      });
    }
    // SEC-A1: Count EVERY registration attempt (including successful ones) to prevent mass account creation
    registerRateLimiter.recordFailure(ipKey);

    try {
      if (inviteCode) {
        const providedInvite = String(req.body?.inviteCode ?? "").trim();
        if (!providedInvite || !timingSafeEqualString(providedInvite, inviteCode)) {
          return res.status(403).json({
            code: "INVITE_CODE_REQUIRED",
            error: "Código de convite inválido ou ausente. Este piloto aceita apenas motoristas convidados.",
          });
        }
      }

      const input = DriverRegisterInputSchema.parse(req.body);
      if (input.termsAccepted !== true) {
        return res.status(400).json({
          code: "TERMS_NOT_ACCEPTED",
          error:
            "É obrigatório ler e aceitar os Termos de Uso e a Política de Privacidade (LGPD) para criar sua conta de motorista.",
        });
      }
      if (input.hasEarDeclaration !== true) {
        return res.status(400).json({
          code: "EAR_DECLARATION_REQUIRED",
          error:
            "É obrigatório declarar que sua CNH possui a observação EAR (Exerce Atividade Remunerada) conforme Lei 13.640/2018.",
        });
      }
      const cleanPix = input.pixKey?.trim() ?? "";
      if (cleanPix.length > 0) {
        try {
          generatePixBrCode({
            pixKey: cleanPix,
            merchantName: input.displayName || "OPENRIDE",
            merchantCity: input.city || "SAO PAULO",
            amountCents: 1000,
            txid: "OPENRIDECHECK",
          });
        } catch (pixErr) {
          return res.status(422).json({
            code: "INVALID_PIX_KEY",
            error:
              pixErr instanceof Error
                ? `Chave Pix incompatível com o padrão EMV BR Code: ${pixErr.message}`
                : "Chave Pix inválida.",
          });
        }
      }
      let normalizedPlate: string | undefined;
      if (input.vehiclePlate && input.vehiclePlate.trim().length > 0) {
        normalizedPlate = normalizeBrazilLicensePlate(input.vehiclePlate);
        if (!normalizedPlate) {
          return res.status(422).json({
            code: "INVALID_LICENSE_PLATE",
            error: "Placa do veículo inválida. Informe padrão Mercosul (ex.: ABC1D23) ou antigo (ex.: ABC-1234).",
          });
        }
      }
      const account = auth.createAccount({
        email: input.email,
        password: input.password,
        displayName: input.displayName,
        city: input.city,
        pixKey: cleanPix || undefined,
        vehicleModel: input.vehicleModel,
        vehicleColor: input.vehicleColor,
        vehiclePlate: normalizedPlate,
        vehicleYear: input.vehicleYear,
        vehicleFeatures: sanitizeVehicleFeatures(input.vehicleFeatures),
        termsVersion: input.termsVersion?.trim() || CURRENT_TERMS_VERSION,
        termsAcceptedAtIso: nowFn().toISOString(),
      });

      if (input.emailAlertsEnabled === true) {
        auth.upsertDriverAlertPrefs(
          account.driverId,
          { emailAlertsEnabled: true, alertRadiusKm: 10, alertFromBaseWhenOffline: true },
          nowFn().toISOString(),
        );
      }

      const policy = DriverPolicySchema.parse({
        driverId: account.driverId,
        displayName: input.displayName,
        vehicleClass: input.vehicleClass,
        serviceArea: {
          city: input.city,
          state: input.state.toUpperCase(),
          coverageZones:
            input.coverageZones && input.coverageZones.length > 0
              ? input.coverageZones
              : [input.city],
        },
        baseLocation: input.baseLocation,
        baseFareCents: 1000,
        pricePerKmCents: input.pricePerKmCents,
        pricePerMinCents: 50,
        minFareCents: input.minFareCents,
        operatingCostPerKmCents: input.operatingCostPerKmCents,
        minNetPerKmCents: input.minNetPerKmCents,
        extraWaitPerMinCents: 100,
        maxDeadheadKm: 25,
        quoteTtlSeconds: 180,
        holdTtlSeconds: 180,
        maxActiveHoldsPerPassenger: 1,
        avoidZones: [],
        timezone: "America/Sao_Paulo",
        workingHours: [],
        trustedPeers: [],
        handoff: { enabled: true, maxHops: 2, timeoutMs: 3000, maxFanOut: 3 },
        compliance: {
          hasEarDeclaration: input.hasEarDeclaration,
          hasAppInsuranceDeclaration: input.hasAppInsuranceDeclaration,
          verificationLevel: "self_declared",
        },
      });

      const policyFile = path.join(dataDir, "policies", `${account.driverId}.json`);
      saveDriverPolicyAtomic(policyFile, policy);

      const verification = auth.ensureVerificationRecord(
        account.driverId,
        requireKyc ? "PENDING_DOCUMENTS" : "APPROVED",
      );

      let runningSrv: RunningDriverAgentServer | undefined;
      if (!requireKyc) {
        runningSrv = await bootAndRegisterDriver(policy);
        if (input.emailAlertsEnabled === true) {
          void dispatchPendingOpenRidesForDriver(account.driverId, { ignoreCooldown: true });
        }
      }

      const session = auth.createSession(account.driverId, input.rememberMe);
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      res.setHeader(
        "Set-Cookie",
        buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
      );

      return res.status(201).json({
        ok: true,
        agentActive: Boolean(runningSrv),
        verificationStatus: verification.status,
        driver: {
          driverId: account.driverId,
          displayName: account.displayName,
          email: account.email,
          city: account.city,
          bookingUrl: `/book/${account.driverId}`,
          publicBookingUrl: `${getPublicBaseUrl(req)}/book/${encodeURIComponent(account.driverId)}`,
          a2aAgentCardUrl: runningSrv ? `${runningSrv.url}/.well-known/agent-card.json` : undefined,
          a2aCardPublicUrl: `${getPublicBaseUrl(req)}/a2a/${encodeURIComponent(account.driverId)}/.well-known/agent-card.json`,
        },
      });
    } catch (err) {
      return res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  app.post("/api/auth/login", (req, res) => {
    const email = String(req.body?.email ?? "");
    const password = String(req.body?.password ?? "");
    const rememberMe = req.body?.rememberMe !== false;

    const ip = getClientIp(req);
    const ipBucketKey = `loginip:${ip}`;
    const ipRateCheck = loginIpRateLimiter.check(ipBucketKey);
    if (!ipRateCheck.allowed) {
      res.setHeader("Retry-After", String(ipRateCheck.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de login deste endereço. Aguarde ${Math.ceil(ipRateCheck.retryAfterSeconds / 60)} minuto(s) e tente novamente.`,
      });
    }

    const rateKey = `login:${ip}:${email.trim().toLowerCase()}`;
    const rateCheck = loginRateLimiter.check(rateKey);
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de login inválidas. Aguarde ${Math.ceil(rateCheck.retryAfterSeconds / 60)} minuto(s) e tente novamente.`,
      });
    }

    // SEC-A2: Reject oversized passwords BEFORE invoking scryptSync
    if (password.length > 128) {
      loginRateLimiter.recordFailure(rateKey);
      loginIpRateLimiter.recordFailure(ipBucketKey);
      return res.status(401).json({ error: "E-mail ou senha inválidos." });
    }

    const driver = auth.authenticateCredentials(email, password);
    if (!driver) {
      const afterFail = loginRateLimiter.recordFailure(rateKey);
      loginIpRateLimiter.recordFailure(ipBucketKey);
      if (!afterFail.allowed) {
        res.setHeader("Retry-After", String(afterFail.retryAfterSeconds));
      }
      return res.status(401).json({ error: "E-mail ou senha inválidos." });
    }

    loginRateLimiter.reset(rateKey);
    const nowMs = nowFn().getTime();
    const twoFaStatus = auth.getTwoFactorStatus(driver.driverId, nowMs);
    const isTrustedDevice = auth.verifyTrustedDeviceFromCookieHeader(
      driver.driverId,
      req.headers.cookie,
      nowMs,
    );

    if (twoFaStatus.enabled && !isTrustedDevice) {
      const challenge = auth.createTwoFactorChallenge(driver.driverId, rememberMe, nowMs);
      if (challenge && "throttled" in challenge && challenge.throttled) {
        res.setHeader("Retry-After", String(challenge.retryAfterSeconds));
        return res.status(429).json({
          error: `Um código de verificação já foi enviado recentemente. Aguarde ${challenge.retryAfterSeconds}s antes de solicitar outro.`,
        });
      }
      if (challenge && !challenge.throttled) {
        if (
          challenge.method === "email" &&
          challenge.emailOtpPlain &&
          emailAlertNotifier.providerName !== "disabled"
        ) {
          const mail = formatTwoFactorOtpEmail({
            displayName: driver.displayName,
            code: challenge.emailOtpPlain,
            expiresMinutes: 10,
          });
          void emailAlertNotifier
            .sendEmailAlert({
              toEmail: driver.email,
              subject: mail.subject,
              text: mail.text,
              html: mail.html,
              priority: "critical",
            })
            .catch(() => {});
        }
        return res.json({
          ok: false,
          twoFactorRequired: true,
          challengeId: challenge.challengeId,
          method: challenge.method,
          expiresAtIso: challenge.expiresAtIso,
          emailDeliveryConfigured: emailAlertNotifier.providerName !== "disabled",
        });
      }
    }

    const session = auth.createSession(driver.driverId, rememberMe, nowMs);
    const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    res.setHeader(
      "Set-Cookie",
      buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
    );
    return res.json({ ok: true, driver, trustedDeviceUsed: twoFaStatus.enabled && isTrustedDevice });
  });

  app.post("/api/auth/login/2fa", (req, res) => {
    const rateKey = `2fa:${getClientIp(req)}`;
    const rate = twoFaRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de verificação 2FA. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
      });
    }

    const challengeId = String(req.body?.challengeId ?? "").trim();
    const challengeDriverId = auth.getTwoFactorChallengeDriverId(challengeId);
    const driverRateKey = challengeDriverId ? `2fa:drv:${challengeDriverId}` : null;
    if (driverRateKey) {
      const drvRate = perDriverTwoFaRateLimiter.check(driverRateKey);
      if (!drvRate.allowed) {
        res.setHeader("Retry-After", String(drvRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de verificação 2FA nesta conta. Aguarde ${Math.ceil(drvRate.retryAfterSeconds / 60)} min.`,
        });
      }
    }

    const code = String(req.body?.code ?? "").trim();
    const trustDevice = req.body?.trustDevice === true;
    const deviceLabel =
      typeof req.body?.deviceLabel === "string" && req.body.deviceLabel.trim()
        ? req.body.deviceLabel.trim().slice(0, 80)
        : String(req.headers["user-agent"] ?? "Navegador").slice(0, 80);

    const nowMs = nowFn().getTime();
    const verified = auth.verifyTwoFactorChallenge(challengeId, code, nowMs);
    if (!verified.ok) {
      twoFaRateLimiter.recordFailure(rateKey);
      if (driverRateKey) perDriverTwoFaRateLimiter.recordFailure(driverRateKey);
      return res.status(401).json({ error: verified.error });
    }

    twoFaRateLimiter.reset(rateKey);
    if (driverRateKey) perDriverTwoFaRateLimiter.reset(driverRateKey);
    const session = auth.createSession(verified.driver.driverId, verified.rememberMe, nowMs);
    const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    const cookiesToSet: string[] = [
      buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
    ];
    if (trustDevice) {
      const trusted = auth.createTrustedDevice(verified.driver.driverId, deviceLabel, 30, nowMs);
      cookiesToSet.push(
        buildTrustedDeviceCookieHeader(trusted.rawToken, trusted.maxAgeSeconds, isHttps),
      );
    }
    res.setHeader("Set-Cookie", cookiesToSet);
    return res.json({
      ok: true,
      driver: verified.driver,
      usedRecoveryCode: verified.usedRecoveryCode,
      deviceTrusted: trustDevice,
    });
  });

  // ------------------------------------------------------------------
  // Optional Google OAuth 2.0 Sign-In (Passengers & Explicitly Linked Drivers)
  // ------------------------------------------------------------------
  app.get("/api/auth/google/start", (req, res) => {
    if (!googleOAuth) {
      return res.status(503).json({
        error:
          "Login com Google não configurado nesta instância (defina OPENRIDE_GOOGLE_CLIENT_ID e OPENRIDE_GOOGLE_CLIENT_SECRET).",
      });
    }
    const oauthKey = `oauth:start:${getClientIp(req)}`;
    const oauthRate = oauthRateLimiter.check(oauthKey);
    if (!oauthRate.allowed) {
      res.setHeader("Retry-After", String(oauthRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas OAuth. Aguarde ${oauthRate.retryAfterSeconds}s.`,
      });
    }
    oauthRateLimiter.recordFailure(oauthKey);

    const rawRole = String(req.query.role ?? "passenger");
    const role: "driver" | "passenger" | "driver_link" =
      rawRole === "driver_link" ? "driver_link" : rawRole === "driver" ? "driver" : "passenger";
    let linkDriverId: string | undefined;
    if (role === "driver_link") {
      const ownSession = resolveSessionDriver(req);
      if (!ownSession) {
        return res.status(401).json({ error: "Faça login com sua senha antes de vincular sua conta Google." });
      }
      linkDriverId = ownSession.driverId;
    }

    const rawNext = typeof req.query.next === "string" ? req.query.next : "";
    const fallbackNext = role === "passenger" ? "/book" : "/meu-painel";
    const safeNext = sanitizeInternalRedirectPath(rawNext, fallbackNext);

    const nowMs = nowFn().getTime();
    const stateNonce = crypto.randomBytes(20).toString("hex");
    const oidcNonce = crypto.randomBytes(16).toString("hex");
    const pkce = createPkcePair();
    const statePayload = JSON.stringify({
      nonce: stateNonce,
      oidcNonce,
      cv: pkce.codeVerifier,
      role,
      driverId: linkDriverId,
      next: safeNext,
      exp: nowMs + 600_000,
    });
    const sig = crypto
      .createHmac("sha256", networkSecret)
      .update(statePayload)
      .digest("base64url");
    const cookieValue = `${Buffer.from(statePayload, "utf-8").toString("base64url")}.${sig}`;
    const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    res.setHeader("Set-Cookie", buildOAuthStateCookieHeader(cookieValue, 600, isHttps));

    const redirectUri = `${getPublicBaseUrl(req)}/api/auth/google/callback`;
    return res.redirect(
      302,
      buildGoogleAuthUrl({
        clientId: googleOAuth.clientId,
        redirectUri,
        state: stateNonce,
        nonce: oidcNonce,
        codeChallenge: pkce.codeChallenge,
      }),
    );
  });

  app.get("/api/auth/google/callback", async (req, res) => {
    if (!googleOAuth) {
      return res.status(503).send("Google OAuth não configurado.");
    }
    const oauthCbKey = `oauth:cb:${getClientIp(req)}`;
    const oauthCbRate = oauthRateLimiter.check(oauthCbKey);
    if (!oauthCbRate.allowed) {
      res.setHeader("Retry-After", String(oauthCbRate.retryAfterSeconds));
      return res.status(429).send("Muitas tentativas OAuth. Tente novamente em instantes.");
    }
    oauthRateLimiter.recordFailure(oauthCbKey);

    const code = typeof req.query.code === "string" ? req.query.code.trim() : "";
    const state = typeof req.query.state === "string" ? req.query.state.trim() : "";
    const cookies = parseCookieHeader(req.headers.cookie);
    const rawCookie = cookies[OAUTH_STATE_COOKIE_NAME] ?? "";
    const parts = rawCookie.split(".");
    if (!code || !state || parts.length !== 2) {
      res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
      return res.status(400).send("Sessão OAuth inválida ou expirada. Tente entrar novamente.");
    }

    const nowMs = nowFn().getTime();
    let parsedState: {
      nonce: string;
      oidcNonce?: string;
      cv?: string;
      role: "driver" | "passenger" | "driver_link";
      driverId?: string;
      next: string;
      exp?: number;
    };
    try {
      const payloadStr = Buffer.from(parts[0]!, "base64url").toString("utf-8");
      const expectedSig = crypto
        .createHmac("sha256", networkSecret)
        .update(payloadStr)
        .digest("base64url");
      if (!timingSafeEqualString(parts[1]!, expectedSig)) {
        throw new Error("Assinatura OAuth inválida.");
      }
      parsedState = JSON.parse(payloadStr) as typeof parsedState;
      if (!timingSafeEqualString(parsedState.nonce, state)) {
        throw new Error("State mismatch.");
      }
      if (typeof parsedState.exp !== "number" || parsedState.exp <= nowMs) {
        throw new Error("Estado OAuth expirado.");
      }
      const singleUseOk = auth.consumeOAuthStateNonce(
        parsedState.nonce,
        new Date(parsedState.exp).toISOString(),
        nowMs,
      );
      if (!singleUseOk) {
        throw new Error("Estado OAuth já consumido.");
      }
    } catch {
      res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
      return res.status(400).send("Falha na validação de segurança OAuth (state). Tente novamente.");
    }

    try {
      const redirectUri = `${getPublicBaseUrl(req)}/api/auth/google/callback`;
      const identity = await exchangeGoogleCodeForIdentity({
        cfg: googleOAuth,
        code,
        redirectUri,
        codeVerifier: parsedState.cv,
        expectedNonce: parsedState.oidcNonce,
      });
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      const safeRedirect = sanitizeInternalRedirectPath(
        parsedState.next,
        parsedState.role === "passenger" ? "/book" : "/meu-painel",
      );

      if (parsedState.role === "driver_link") {
        const ownSession = resolveSessionDriver(req);
        res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
        if (!ownSession || !parsedState.driverId || ownSession.driverId !== parsedState.driverId) {
          return res.status(401).send("Sessão de motorista inválida para vincular conta Google.");
        }
        const linked = auth.linkDriverGoogleSub(ownSession.driverId, identity.sub);
        if (!linked.ok) {
          return res.redirect(302, `/meu-painel?googleLinkError=1`);
        }
        return res.redirect(302, `/meu-painel?googleLinked=1`);
      }

      if (parsedState.role === "driver") {
        const driver = auth.findDriverByGoogleSub(identity.sub);
        if (!driver) {
          res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
          if (auth.driverEmailExists(identity.email)) {
            return res.redirect(302, `/meu-painel?googleLinkRequired=1`);
          }
          const qs = new URLSearchParams({
            googleEmail: identity.email,
            googleName: identity.name,
            googleNotice: "1",
          });
          return res.redirect(302, `/cadastro?${qs.toString()}`);
        }

        // Enforce 2FA on Google OAuth driver sign-in (prevents 2FA bypass!)
        const twoFaStatus = auth.getTwoFactorStatus(driver.driverId, nowMs);
        const isTrustedDevice = auth.verifyTrustedDeviceFromCookieHeader(
          driver.driverId,
          req.headers.cookie,
          nowMs,
        );
        if (twoFaStatus.enabled && !isTrustedDevice) {
          res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
          const challenge = auth.createTwoFactorChallenge(driver.driverId, true, nowMs);
          if (challenge && !("throttled" in challenge && challenge.throttled)) {
            if (
              challenge.method === "email" &&
              challenge.emailOtpPlain &&
              emailAlertNotifier.providerName !== "disabled"
            ) {
              const mail = formatTwoFactorOtpEmail({
                displayName: driver.displayName,
                code: challenge.emailOtpPlain,
                expiresMinutes: 10,
              });
              void emailAlertNotifier
                .sendEmailAlert({
                  toEmail: driver.email,
                  subject: mail.subject,
                  text: mail.text,
                  html: mail.html,
                  priority: "critical",
                })
                .catch(() => {});
            }
            const qs = new URLSearchParams({
              twoFactorChallenge: challenge.challengeId,
              twoFactorMethod: challenge.method,
            });
            return res.redirect(302, `/meu-painel?${qs.toString()}`);
          }
          return res.redirect(302, `/meu-painel?twoFactorRequired=1`);
        }

        const session = auth.createSession(driver.driverId, true, nowMs);
        res.setHeader("Set-Cookie", [
          buildClearOAuthStateCookieHeader(),
          buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
        ]);
        return res.redirect(302, safeRedirect);
      }

      const pax = auth.findOrCreatePassengerFromGoogle(identity, CURRENT_TERMS_VERSION, nowMs);
      const paxSession = auth.createPassengerSession(pax.passengerId, true, nowMs);
      res.setHeader("Set-Cookie", [
        buildClearOAuthStateCookieHeader(),
        buildPassengerSessionCookieHeader(paxSession.rawToken, paxSession.maxAgeSeconds, isHttps),
      ]);
      return res.redirect(302, safeRedirect);
    } catch (err) {
      res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
      return res
        .status(400)
        .send(err instanceof Error ? err.message : "Erro ao concluir login com Google.");
    }
  });

  // ------------------------------------------------------------------
  // Passenger Account Auth (Email + Verification Link / Password / Session)
  // ------------------------------------------------------------------
  const resolveSessionPassenger = (req: express.Request): AuthenticatedPassenger | null => {
    return auth.verifyPassengerSessionFromCookieHeader(req.headers.cookie, nowFn().getTime());
  };

  app.post("/api/passenger/auth/register", async (req, res) => {
    const rateKey = `paxreg:${getClientIp(req)}`;
    const rate = passengerAuthRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de cadastro. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    passengerAuthRateLimiter.recordFailure(rateKey);

    if (req.body?.termsAccepted !== true) {
      return res.status(400).json({
        code: "TERMS_NOT_ACCEPTED",
        error: "É obrigatório concordar com os Termos de Uso e Privacidade para criar sua conta.",
      });
    }

    const email = normalizeEmailAddress(String(req.body?.email ?? ""));
    if (!email) {
      return res.status(400).json({ error: "Informe um endereço de e-mail válido." });
    }
    const password = String(req.body?.password ?? "");
    const displayName = String(req.body?.displayName ?? "").trim();
    const nowMs = nowFn().getTime();
    const created = auth.createPassengerAccount(
      {
        email,
        password,
        displayName,
        termsVersion: CURRENT_TERMS_VERSION,
        termsAcceptedAtIso: new Date(nowMs).toISOString(),
        autoVerify: false,
      },
      nowMs,
    );
    if (!created.ok) {
      return res.status(created.status).json({ error: created.error });
    }

    const emailDeliveryConfigured = emailAlertNotifier.providerName !== "disabled";
    const verifyUrl = `${getPublicBaseUrl(req)}/api/passenger/auth/verify-email?token=${encodeURIComponent(created.verificationToken)}`;
    if (emailDeliveryConfigured) {
      const mail = formatPassengerEmailVerificationEmail({
        displayName: created.passenger.displayName,
        verifyUrl,
      });
      void emailAlertNotifier
        .sendEmailAlert({
          toEmail: created.passenger.email,
          subject: mail.subject,
          text: mail.text,
          html: mail.html,
          priority: "critical",
        })
        .catch(() => {});
    }

    return res.status(201).json({
      ok: true,
      passenger: created.passenger,
      emailVerificationRequired: true,
      emailDeliveryConfigured,
      message: emailDeliveryConfigured
        ? "Conta criada! Enviamos um link de confirmação para o seu e-mail. Confirme para entrar e solicitar viagens."
        : "Conta criada! O servidor de e-mail ainda não está configurado para envio automático.",
    });
  });

  const handlePassengerEmailVerify = (
    rawToken: string,
    req: express.Request,
    res: express.Response,
    redirectOnSuccess: boolean,
  ) => {
    const nowMs = nowFn().getTime();
    const result = auth.verifyPassengerEmailToken(rawToken, nowMs);
    if (!result.ok) {
      if (redirectOnSuccess && !req.headers.accept?.includes("application/json")) {
        return res.status(400).send(`Erro na confirmação de e-mail: ${result.error}`);
      }
      return res.status(400).json({ error: result.error });
    }
    const session = auth.createPassengerSession(result.passenger.passengerId, true, nowMs);
    const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    res.setHeader(
      "Set-Cookie",
      buildPassengerSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
    );
    if (redirectOnSuccess && !req.headers.accept?.includes("application/json")) {
      return res.redirect(302, "/book?emailVerified=1");
    }
    return res.json({
      ok: true,
      passenger: result.passenger,
      requestedRidesCount: openRideBoard.countRequestsByPassenger(result.passenger.passengerId),
    });
  };

  app.get("/api/passenger/auth/verify-email", (req, res) => {
    const rateKey = `paxverify:${getClientIp(req)}`;
    const rate = passengerAuthRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).send("Muitas tentativas de confirmação. Tente novamente mais tarde.");
    }
    passengerAuthRateLimiter.recordFailure(rateKey);
    const token = String(req.query.token ?? "").trim();
    return handlePassengerEmailVerify(token, req, res, true);
  });

  app.post("/api/passenger/auth/verify-email", (req, res) => {
    const rateKey = `paxverify:${getClientIp(req)}`;
    const rate = passengerAuthRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de confirmação. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    passengerAuthRateLimiter.recordFailure(rateKey);
    const token = String(req.body?.token ?? "").trim();
    return handlePassengerEmailVerify(token, req, res, false);
  });

  app.post("/api/passenger/auth/login", (req, res) => {
    const email = String(req.body?.email ?? "");
    const password = String(req.body?.password ?? "");
    const rememberMe = req.body?.rememberMe !== false;
    const ip = getClientIp(req);
    const ipKey = `paxloginip:${ip}`;
    const ipRate = paxLoginIpRateLimiter.check(ipKey);
    if (!ipRate.allowed) {
      res.setHeader("Retry-After", String(ipRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de login deste endereço. Aguarde ${Math.ceil(ipRate.retryAfterSeconds / 60)} min.`,
      });
    }
    const rateKey = `paxlogin:${ip}:${email.trim().toLowerCase()}`;
    const rate = passengerAuthRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas inválidas. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
      });
    }

    if (password.length > 128) {
      passengerAuthRateLimiter.recordFailure(rateKey);
      paxLoginIpRateLimiter.recordFailure(ipKey);
      return res.status(401).json({ error: "E-mail ou senha inválidos." });
    }

    const pax = auth.authenticatePassenger(email, password);
    if (!pax) {
      passengerAuthRateLimiter.recordFailure(rateKey);
      paxLoginIpRateLimiter.recordFailure(ipKey);
      return res.status(401).json({ error: "E-mail ou senha inválidos." });
    }
    if (!pax.emailVerified) {
      return res.status(403).json({
        code: "EMAIL_NOT_VERIFIED",
        error: "Seu e-mail ainda não foi confirmado. Clique no link enviado para a sua caixa de entrada.",
      });
    }

    passengerAuthRateLimiter.reset(rateKey);
    const session = auth.createPassengerSession(pax.passengerId, rememberMe, nowFn().getTime());
    const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    res.setHeader(
      "Set-Cookie",
      buildPassengerSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
    );
    return res.json({
      ok: true,
      passenger: pax,
      requestedRidesCount: openRideBoard.countRequestsByPassenger(pax.passengerId),
    });
  });

  app.post("/api/passenger/auth/resend-verification", async (req, res) => {
    const ip = getClientIp(req);
    const rawEmail = String(req.body?.email ?? "").trim();
    const normEmail = normalizeEmailAddress(rawEmail);
    const ipRate = forgotIpRateLimiter.check(`paxresendip:${ip}`);
    if (!ipRate.allowed) {
      res.setHeader("Retry-After", String(ipRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas solicitações de reenvio. Aguarde ${Math.ceil(ipRate.retryAfterSeconds / 60)} min.`,
      });
    }
    forgotIpRateLimiter.recordFailure(`paxresendip:${ip}`);

    const rateKey = `paxresend:${ip}:${normEmail ?? "invalid"}`;
    const rate = forgotPasswordRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min antes de reenviar o link.`,
      });
    }
    forgotPasswordRateLimiter.recordFailure(rateKey);

    if (!normEmail) {
      return res.status(400).json({ error: "Informe um e-mail válido." });
    }
    const emailDeliveryConfigured = emailAlertNotifier.providerName !== "disabled";
    const reissued = auth.reissuePassengerEmailVerificationToken(normEmail, nowFn().getTime());
    if (reissued.ok && emailDeliveryConfigured) {
      const verifyUrl = `${getPublicBaseUrl(req)}/api/passenger/auth/verify-email?token=${encodeURIComponent(reissued.verificationToken)}`;
      const mail = formatPassengerEmailVerificationEmail({
        displayName: reissued.passenger.displayName,
        verifyUrl,
      });
      void emailAlertNotifier
        .sendEmailAlert({
          toEmail: reissued.passenger.email,
          subject: mail.subject,
          text: mail.text,
          html: mail.html,
          priority: "critical",
        })
        .catch(() => {});
    }
    return res.json({
      ok: true,
      emailDeliveryConfigured,
      message: emailDeliveryConfigured
        ? "Se existir uma conta pendente de confirmação com este e-mail, reenviamos um novo link agora."
        : "O envio automático de e-mail não está configurado neste servidor no momento.",
    });
  });

  app.post("/api/passenger/auth/forgot-password", async (req, res) => {
    const ip = getClientIp(req);
    const rawEmail = String(req.body?.email ?? "").trim();
    const normEmail = normalizeEmailAddress(rawEmail);
    const ipRate = forgotIpRateLimiter.check(`paxforgotip:${ip}`);
    if (!ipRate.allowed) {
      res.setHeader("Retry-After", String(ipRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas solicitações de redefinição. Aguarde ${Math.ceil(ipRate.retryAfterSeconds / 60)} min.`,
      });
    }
    forgotIpRateLimiter.recordFailure(`paxforgotip:${ip}`);

    const rateKey = `paxforgot:${ip}:${normEmail ?? "invalid"}`;
    const rate = forgotPasswordRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas solicitações de redefinição. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
      });
    }
    forgotPasswordRateLimiter.recordFailure(rateKey);

    if (!normEmail) {
      return res.status(400).json({ error: "Informe um e-mail válido." });
    }
    const emailDeliveryConfigured = emailAlertNotifier.providerName !== "disabled";
    const resetData = auth.createPassengerPasswordResetToken(normEmail, 30, nowFn().getTime());
    if (resetData && emailDeliveryConfigured) {
      const resetUrl = `${getPublicBaseUrl(req)}/book?paxResetToken=${encodeURIComponent(resetData.rawToken)}`;
      const mail = formatPasswordResetEmail({
        displayName: resetData.displayName,
        resetUrl,
        expiresMinutes: 30,
      });
      void emailAlertNotifier
        .sendEmailAlert({
          toEmail: resetData.email,
          subject: mail.subject,
          text: mail.text,
          html: mail.html,
          priority: "critical",
        })
        .catch(() => {});
    }
    return res.json({
      ok: true,
      emailDeliveryConfigured,
      message: emailDeliveryConfigured
        ? "Se existir uma conta de passageiro com este e-mail, enviamos um link para criar uma nova senha."
        : "O envio automático de e-mail não está configurado neste servidor no momento.",
    });
  });

  app.post("/api/passenger/auth/reset-password", (req, res) => {
    const rateKey = `paxreset:${getClientIp(req)}`;
    const rate = forgotPasswordRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de redefinição. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
      });
    }
    const token = String(req.body?.token ?? "").trim();
    const newPassword = String(req.body?.newPassword ?? "");
    const consumed = auth.consumePassengerPasswordResetToken(token, newPassword, nowFn().getTime());
    if (!consumed.ok) {
      forgotPasswordRateLimiter.recordFailure(rateKey);
      return res.status(400).json({ error: consumed.error });
    }
    forgotPasswordRateLimiter.reset(rateKey);
    return res.json({
      ok: true,
      message: "Senha da conta de passageiro atualizada! Agora você já pode entrar com a nova senha.",
    });
  });

  app.post("/api/passenger/auth/logout", (req, res) => {
    auth.revokePassengerSessionFromCookieHeader(req.headers.cookie);
    res.setHeader("Set-Cookie", buildClearPassengerSessionCookieHeader());
    return res.json({ ok: true });
  });

  app.get("/api/passenger/auth/me", (req, res) => {
    const pax = resolveSessionPassenger(req);
    if (!pax) {
      return res.json({
        authenticated: false,
        requirePassengerAuth,
        googleOAuthEnabled: Boolean(googleOAuth),
      });
    }
    return res.json({
      authenticated: true,
      requirePassengerAuth,
      googleOAuthEnabled: Boolean(googleOAuth),
      passenger: pax,
      requestedRidesCount: openRideBoard.countRequestsByPassenger(pax.passengerId),
    });
  });

  app.get("/api/passenger/privacy/export", (req, res) => {
    const pax = resolveSessionPassenger(req);
    if (!pax) {
      return res.status(401).json({ error: "Faça login como passageiro para exportar seus dados." });
    }
    res.setHeader("Cache-Control", "no-store");
    const payload = {
      exportedAtIso: nowFn().toISOString(),
      termsVersion: CURRENT_TERMS_VERSION,
      legalOperatorName,
      account: auth.getPassengerPrivacyRecord(pax.passengerId) ?? null,
      openRideRequests: openRideBoard.listRequestsByPassenger(pax.passengerId),
      chatMessages: rideChat.listByPassenger(pax.passengerId),
      recommendations: recommendations.listByPassengerForExport(pax.passengerId),
    };
    if (req.query.download === "1") {
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="openride-lgpd-passenger-${pax.passengerId}.json"`,
      );
    }
    return res.json(payload);
  });

  app.delete("/api/passenger/account", (req, res) => {
    const pax = resolveSessionPassenger(req);
    if (!pax) {
      return res.status(401).json({ error: "Faça login como passageiro para excluir sua conta." });
    }
    const rateKey = `paxdel:${pax.passengerId}`;
    const rate = passengerAuthRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas inválidas. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }

    const record = auth.getPassengerPrivacyRecord(pax.passengerId);
    if (!record) {
      return res.status(404).json({ error: "Conta de passageiro não encontrada." });
    }
    if (record.hasPasswordConfigured) {
      const password = typeof req.body?.password === "string" ? req.body.password : "";
      if (!auth.verifyPassengerPassword(pax.passengerId, password)) {
        passengerAuthRateLimiter.recordFailure(rateKey);
        return res.status(403).json({
          error: "Senha incorreta. Confirme sua senha atual para excluir a conta de passageiro.",
        });
      }
    } else {
      const confirm = String(req.body?.confirmText ?? "").trim().toUpperCase();
      if (confirm !== "EXCLUIR") {
        passengerAuthRateLimiter.recordFailure(rateKey);
        return res.status(400).json({
          error: 'Para contas Google sem senha, envie confirmText: "EXCLUIR" para confirmar a exclusão.',
        });
      }
    }
    passengerAuthRateLimiter.reset(rateKey);

    const nowIso = nowFn().toISOString();
    const boardPurge = openRideBoard.purgePassengerData(pax.passengerId, nowIso);
    let purgedPushSubs = 0;
    for (const bk of boardPurge.relatedBookings) {
      purgedPushSubs += liveNotifications.purgeByBooking(bk.driverId, bk.bookingId).deletedSubs;
    }
    const purgedChatMessages = rideChat.purgeByPassenger(pax.passengerId);
    const purgedRecommendations = recommendations.purgeByPassenger(pax.passengerId);
    auth.deletePassengerAccount(pax.passengerId);
    const verifiedZeroAccount = !auth.getPassengerPrivacyRecord(pax.passengerId);

    res.setHeader("Set-Cookie", buildClearPassengerSessionCookieHeader());
    const erasureId = `lgpd_pax_${crypto.randomBytes(8).toString("hex")}`;
    const subjectHash = crypto
      .createHash("sha256")
      .update(`erasure-pax:${pax.passengerId}`)
      .digest("hex");

    return res.json({
      ok: true,
      erasureReceipt: {
        erasureId,
        subjectHash,
        purgedRequests: boardPurge.purgedRequests,
        purgedChatMessages,
        purgedRecommendations,
        purgedPushSubs,
        verifiedZeroAccount,
        deletedAtIso: nowIso,
      },
    });
  });

  app.post("/api/auth/logout", (req, res) => {
    const session = resolveSessionDriver(req);
    if (session) {
      clearDriverLivePresence(session.driverId);
      closeDriverSseStreams(session.driverId);
      const pushEndpoint = typeof req.body?.pushEndpoint === "string" ? req.body.pushEndpoint.trim() : "";
      if (pushEndpoint) {
        liveNotifications.removePushSubscription("driver", session.driverId, pushEndpoint);
      }
    }
    auth.revokeSessionFromCookieHeader(req.headers.cookie);
    res.setHeader("Set-Cookie", buildClearSessionCookieHeader());
    return res.json({ ok: true });
  });

  app.get("/api/auth/me", (req, res) => {
    const session = resolveSessionDriver(req);
    if (!session) {
      return res.status(401).json({ authenticated: false, mode });
    }
    return res.json({ authenticated: true, mode, driver: session });
  });

  app.post("/api/auth/forgot-password", async (req, res) => {
    const ip = getClientIp(req);
    const ipRate = forgotIpRateLimiter.check(`forgotip:${ip}`);
    if (!ipRate.allowed) {
      res.setHeader("Retry-After", String(ipRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas solicitações de redefinição deste endereço. Aguarde ${Math.ceil(ipRate.retryAfterSeconds / 60)} minuto(s).`,
      });
    }
    forgotIpRateLimiter.recordFailure(`forgotip:${ip}`);

    const rawEmail = String(req.body?.email ?? "").trim();
    const normEmail = normalizeEmailAddress(rawEmail);
    const rateKey = `forgot:${ip}:${normEmail ?? "invalid"}`;
    const rate = forgotPasswordRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas solicitações de redefinição. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} minuto(s).`,
      });
    }
    forgotPasswordRateLimiter.recordFailure(rateKey);

    if (!normEmail) {
      return res.status(400).json({ error: "Informe um endereço de e-mail válido." });
    }

    const emailDeliveryConfigured = emailAlertNotifier.providerName !== "disabled";
    const genericMessage = emailDeliveryConfigured
      ? "Se existir uma conta cadastrada com este e-mail, enviamos um link de redefinição válido por 15 minutos."
      : "O envio automático de e-mail não está configurado neste servidor no momento. Entre em contato com o operador do piloto para redefinir seu acesso.";

    const acc = auth.findAccountByEmail(normEmail);
    if (acc && emailDeliveryConfigured) {
      const { rawToken } = auth.createPasswordResetToken(acc.driverId, 900, nowFn().getTime());
      const resetUrl = `${getPublicBaseUrl(req)}/meu-painel?resetToken=${encodeURIComponent(rawToken)}`;
      const mail = formatPasswordResetEmail({
        displayName: acc.displayName,
        resetUrl,
        expiresMinutes: 15,
      });
      void emailAlertNotifier
        .sendEmailAlert({
          toEmail: acc.email,
          subject: mail.subject,
          text: mail.text,
          html: mail.html,
          priority: "critical",
        })
        .catch(() => {});
    }

    return res.json({
      ok: true,
      emailDeliveryConfigured,
      message: genericMessage,
    });
  });

  app.post("/api/auth/reset-password", (req, res) => {
    const rateKey = `reset:${getClientIp(req)}`;
    const rate = forgotPasswordRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de redefinição. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} minuto(s).`,
      });
    }

    const token = String(req.body?.token ?? "").trim();
    const newPassword = String(req.body?.newPassword ?? "");
    if (newPassword.length < 8 || newPassword.length > 128) {
      return res.status(400).json({
        error: "A nova senha deve ter entre 8 e 128 caracteres.",
      });
    }

    const consumed = auth.consumePasswordResetToken(token, newPassword, nowFn().getTime());
    if (!consumed.ok) {
      forgotPasswordRateLimiter.recordFailure(rateKey);
      return res.status(400).json({ error: consumed.error });
    }
    // SEC-A6: Immediately close any open SSE alert/live-feed streams for this driver on password reset
    closeDriverSseStreams(consumed.driverId);
    forgotPasswordRateLimiter.reset(rateKey);
    return res.json({
      ok: true,
      message: "Senha redefinida com sucesso! Todas as sessões anteriores foram encerradas. Faça login com a nova senha.",
    });
  });

  app.post("/api/me/password", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `chpw:${session.driverId}`;
    const rate = loginRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas inválidas. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} minuto(s).`,
      });
    }

    const currentPassword = String(req.body?.currentPassword ?? "");
    const newPassword = String(req.body?.newPassword ?? "");
    if (currentPassword.length > 128 || !auth.verifyDriverPassword(session.driverId, currentPassword)) {
      loginRateLimiter.recordFailure(rateKey);
      return res.status(403).json({ error: "Senha atual incorreta." });
    }
    if (newPassword.length < 8 || newPassword.length > 128) {
      return res.status(400).json({ error: "A nova senha deve ter entre 8 e 128 caracteres." });
    }
    if (newPassword === currentPassword) {
      return res.status(400).json({ error: "A nova senha deve ser diferente da senha atual." });
    }

    loginRateLimiter.reset(rateKey);
    auth.updatePassword(session.driverId, newPassword, true);
    // SEC-A6: Close open SSE streams on other devices immediately
    closeDriverSseStreams(session.driverId);
    const freshSession = auth.createSession(session.driverId, true, nowFn().getTime());
    const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    res.setHeader(
      "Set-Cookie",
      buildSessionCookieHeader(freshSession.rawToken, freshSession.maxAgeSeconds, isHttps),
    );
    return res.json({
      ok: true,
      message: "Senha alterada com sucesso. Outros dispositivos foram desconectados.",
    });
  });

  app.put("/api/me/vehicle", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    try {
      const updated = auth.updateVehicleInfo(session.driverId, {
        model: req.body?.model === undefined ? undefined : (req.body.model === null ? null : String(req.body.model)),
        color: req.body?.color === undefined ? undefined : (req.body.color === null ? null : String(req.body.color)),
        plate: req.body?.plate === undefined ? undefined : (req.body.plate === null ? null : String(req.body.plate)),
        year:
          req.body?.year === undefined
            ? undefined
            : req.body.year === null || req.body.year === ""
              ? null
              : Number(req.body.year),
        features:
          req.body?.features === undefined
            ? undefined
            : req.body.features === null
              ? null
              : Array.isArray(req.body.features)
                ? req.body.features.map(String)
                : [],
      });
      return res.json({ ok: true, vehicle: updated });
    } catch (err) {
      return res.status(422).json({
        error: err instanceof Error ? err.message : "Dados do veículo inválidos.",
      });
    }
  });

  app.post("/api/me/avatar", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `avatar:${session.driverId}`;
    const rate = avatarUploadRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitos envios de foto em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    avatarUploadRateLimiter.recordFailure(rateKey);

    const rawBase64 = String(req.body?.dataBase64 ?? "").trim();
    if (!rawBase64) {
      return res.status(400).json({ error: "Envie a foto de perfil em base64 (JPEG, PNG ou WebP)." });
    }
    const cleanB64 = rawBase64.replace(/^data:[^;]+;base64,/i, "");
    const maxB64Chars = Math.ceil((MAX_AVATAR_BYTES * 4) / 3) + 64;
    if (cleanB64.length > maxB64Chars) {
      return res.status(413).json({ error: "Foto muito grande (máximo 2 MB)." });
    }
    const buffer = Buffer.from(cleanB64, "base64");
    try {
      const saved = avatarStore.saveAvatar(session.driverId, buffer);
      return res.status(201).json({
        ok: true,
        avatar: saved,
        avatarUrl: `/api/public/drivers/${encodeURIComponent(session.driverId)}/avatar`,
      });
    } catch (err) {
      if (err instanceof AvatarValidationError) {
        return res.status(err.statusCode).json({ error: err.message });
      }
      return res.status(400).json({ error: err instanceof Error ? err.message : "Foto inválida." });
    }
  });

  app.delete("/api/me/avatar", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const removed = avatarStore.deleteAvatar(session.driverId);
    return res.json({ ok: true, removed });
  });

  app.put("/api/me/profile-privacy", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const updated = auth.updateDriverProfilePrivacy(session.driverId, {
      publicProfileDiscreet:
        typeof req.body?.publicProfileDiscreet === "boolean"
          ? req.body.publicProfileDiscreet
          : undefined,
      showAvatarPublicly:
        typeof req.body?.showAvatarPublicly === "boolean"
          ? req.body.showAvatarPublicly
          : undefined,
    });
    return res.json({ ok: true, profilePrivacy: updated });
  });

  // Optional Driver Two-Factor Authentication (2FA) & Trusted Device Management
  app.get("/api/me/2fa", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const nowMs = nowFn().getTime();
    return res.json({
      status: auth.getTwoFactorStatus(session.driverId, nowMs),
      trustedDevices: auth.listTrustedDevices(session.driverId, nowMs),
      emailDeliveryConfigured: emailAlertNotifier.providerName !== "disabled",
    });
  });

  app.post("/api/me/2fa/setup", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `2fa-manage:${session.driverId}`;
    const rate = loginRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas inválidas. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }

    const currentPassword = String(req.body?.currentPassword ?? "");
    if (!auth.verifyDriverPassword(session.driverId, currentPassword)) {
      loginRateLimiter.recordFailure(rateKey);
      return res.status(403).json({
        error: "Confirme sua senha atual para configurar ou alterar o 2FA.",
      });
    }
    loginRateLimiter.reset(rateKey);

    const nowMs = nowFn().getTime();
    const existing2fa = auth.getTwoFactorStatus(session.driverId, nowMs);
    if (existing2fa.enabled) {
      return res.status(409).json({
        code: "TWOFA_ALREADY_ENABLED",
        error: "O 2FA já está ativo. Desative o 2FA atual antes de configurar um novo método.",
      });
    }

    const method = req.body?.method === "email" ? "email" : "totp";
    if (method === "email") {
      if (emailAlertNotifier.providerName === "disabled") {
        return res.status(503).json({
          error:
            "O envio automático de e-mail não está configurado neste servidor. Use o modo Aplicativo Autenticador (TOTP), que funciona 100% offline.",
        });
      }
      const enabled = auth.enableEmailTwoFactor(session.driverId);
      return res.json({
        ok: true,
        method: "email",
        recoveryCodes: enabled.recoveryCodes,
        status: auth.getTwoFactorStatus(session.driverId, nowFn().getTime()),
      });
    }

    const setup = auth.prepareTotpSetup(session.driverId, nowMs);
    const qrSvgDataUri = await renderPixQrSvgDataUri(setup.otpAuthUri);
    return res.json({
      ok: true,
      method: "totp",
      secretBase32: setup.secretBase32,
      otpAuthUri: setup.otpAuthUri,
      expiresAtIso: setup.expiresAtIso,
      qrSvgDataUri,
    });
  });

  app.post("/api/me/2fa/confirm-totp", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `2fa-manage:${session.driverId}`;
    const rate = loginRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas inválidas. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }

    const currentPassword = String(req.body?.currentPassword ?? "");
    if (!auth.verifyDriverPassword(session.driverId, currentPassword)) {
      loginRateLimiter.recordFailure(rateKey);
      return res.status(403).json({
        error: "Confirme sua senha atual para concluir a ativação do 2FA.",
      });
    }

    const nowMs = nowFn().getTime();
    if (auth.getTwoFactorStatus(session.driverId, nowMs).enabled) {
      return res.status(409).json({
        code: "TWOFA_ALREADY_ENABLED",
        error: "O 2FA já está ativo. Desative o 2FA atual antes de reconfigurar.",
      });
    }

    // Security: strictly validates against server-side pending secret (ignores any client secretBase32!)
    const code = String(req.body?.code ?? "").trim();
    const result = auth.enableTotpTwoFactor(session.driverId, code, nowMs);
    if (!result.ok) {
      loginRateLimiter.recordFailure(rateKey);
      return res.status(422).json({ error: result.error });
    }
    loginRateLimiter.reset(rateKey);
    return res.json({
      ok: true,
      method: "totp",
      recoveryCodes: result.recoveryCodes,
      status: auth.getTwoFactorStatus(session.driverId, nowFn().getTime()),
    });
  });

  app.post("/api/me/2fa/disable", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `disable2fa:${session.driverId}`;
    const rate = loginRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas inválidas. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    const currentPassword = String(req.body?.currentPassword ?? "");
    if (!auth.verifyDriverPassword(session.driverId, currentPassword)) {
      loginRateLimiter.recordFailure(rateKey);
      return res.status(403).json({ error: "Senha atual incorreta." });
    }
    loginRateLimiter.reset(rateKey);
    auth.disableTwoFactor(session.driverId);
    res.setHeader("Set-Cookie", buildClearTrustedDeviceCookieHeader());
    return res.json({
      ok: true,
      status: auth.getTwoFactorStatus(session.driverId, nowFn().getTime()),
    });
  });

  app.delete("/api/me/2fa/devices", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const revokedCount = auth.revokeTrustedDevices(session.driverId);
    res.setHeader("Set-Cookie", buildClearTrustedDeviceCookieHeader());
    return res.json({ ok: true, revokedCount });
  });

  app.delete("/api/me/2fa/devices/:deviceId", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const revokedCount = auth.revokeTrustedDevices(session.driverId, String(req.params.deviceId));
    return res.json({ ok: true, revokedCount });
  });

  // ------------------------------------------------------------------
  // Shared Atomic Cancellation & Automatic BCB Pix Refund Helper
  // ------------------------------------------------------------------
  const executeSafeCancellation = async (input: {
    srv: RunningDriverAgentServer;
    bookingId: string;
    actor: CancellationActor;
    reason: string;
    cancelledAtIso?: string;
  }) => {
    const began = input.srv.ledger.beginBookingCancellation({
      driverId: input.srv.driverId,
      bookingId: input.bookingId,
      actor: input.actor,
      reason: input.reason,
      policy: input.srv.policy.cancellationPolicy,
      cancelledAtIso: input.cancelledAtIso,
    });

    if (!began.ok) {
      return {
        ok: false as const,
        httpStatus: began.code === "BOOKING_NOT_FOUND" ? 404 : 409,
        code: began.code,
        error: began.reason,
      };
    }

    let finalStatus = began.settlement.paymentStatus;
    let explanation = began.explanation;

    if (began.needsPixApiRefund && began.endToEndId && began.refundId && began.refundCents > 0) {
      const refundRes = await paymentAdapter.refundPixPayment({
        providerDriverId: input.srv.driverId,
        bookingId: input.bookingId,
        endToEndId: began.endToEndId,
        refundId: began.refundId,
        amountCents: began.refundCents,
        reason: input.reason,
      });

      if (refundRes.ok) {
        finalStatus = "refunded";
        input.srv.ledger.completeBookingRefund({
          driverId: input.srv.driverId,
          bookingId: input.bookingId,
          status: "refunded",
          refundId: began.refundId,
          refundedCents: began.refundCents,
          note: `Estorno Pix BCB confirmado (${refundRes.providerReference}).`,
        });
        explanation = `${began.explanation} Estorno Pix automático concluído (${refundRes.providerReference}).`;
      } else {
        finalStatus = "refund_pending";
        input.srv.ledger.completeBookingRefund({
          driverId: input.srv.driverId,
          bookingId: input.bookingId,
          status: "refund_pending",
          refundId: began.refundId,
          refundedCents: began.refundCents,
          note: refundRes.reason,
        });
        explanation = `${began.explanation} Atenção: estorno ficou PENDENTE (${refundRes.reason}).`;
      }
    }

    const cancelledAtIso = began.settlement.cancelledAtIso ?? new Date().toISOString();
    liveNotifications.purgeByBooking(input.srv.driverId, input.bookingId);
    pushBookingTrackingUpdate(input.srv.driverId, input.bookingId);
    onTrace({
      timestampIso: new Date().toISOString(),
      agentId: input.srv.driverId,
      phase: "rejected",
      summary: `Reserva ${input.bookingId} cancelada (${input.actor}) — status pagamento: ${finalStatus}.`,
    });

    return {
      ok: true as const,
      receipt: {
        kind: "openride.cancellation_receipt" as const,
        bookingId: input.bookingId,
        providerDriverId: input.srv.driverId,
        cancelledBy: input.actor,
        cancelledAtIso,
        reason: input.reason,
        paymentStatus: finalStatus,
        refundRequired: began.needsPixApiRefund,
        refundAmountCents: began.refundCents,
        retainedAmountCents: began.retainedCents,
        refundPercent: began.refundPercent,
        refundId: began.refundId,
        endToEndId: began.endToEndId,
        explanation,
      },
    };
  };

  // ------------------------------------------------------------------
  // Sovereign Self-Service Driver API (/api/me/* — identity ALWAYS from HttpOnly Cookie!)
  // ------------------------------------------------------------------
  app.get("/api/me/dashboard", requireOwnDriverSession, async (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    await enforceAllApprovedCnhValidity();
    const srv = drivers.get(session.driverId);
    const policyFile = path.join(dataDir, "policies", `${session.driverId}.json`);
    const policy =
      srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
    if (!policy) {
      return res.status(404).json({ error: "Perfil do motorista não encontrado." });
    }
    const pix = auth.getPixConfig(session.driverId);
    const pixApi = auth.getPixApiConfig(session.driverId);
    const verification = auth.ensureVerificationRecord(
      session.driverId,
      requireKyc ? "PENDING_DOCUMENTS" : "APPROVED",
    );
    const activeSlots = srv ? srv.ledger.listActiveSlots(srv.driverId) : [];
    const activeBookingIds = activeSlots
      .filter((s) => s.status === "CONFIRMED")
      .map((s) => s.bookingId)
      .filter((id): id is string => Boolean(id));
    const pubBase = getPublicBaseUrl(req);
    const publicSlug = auth.getPublicSlug(session.driverId);
    const financeCloudSyncEnabled = auth.getFinanceCloudSyncEnabled(session.driverId);
    return res.json({
      mode,
      appVersion: OPENRIDE_APP_VERSION,
      publicBaseUrl: pubBase,
      publicSlug,
      publicBookingUrl: `${pubBase}/book/${encodeURIComponent(publicSlug || session.driverId)}`,
      fallbackBookingUrl: `${pubBase}/book/${encodeURIComponent(session.driverId)}`,
      a2aCardPublicUrl: `${pubBase}/a2a/${encodeURIComponent(session.driverId)}/.well-known/agent-card.json`,
      financeStorageMode: financeCloudSyncEnabled ? "cloud_opt_in" : "local_first",
      financeCloudSyncEnabled,
      requireKyc,
      agentActive: Boolean(srv),
      driverId: session.driverId,
      email: session.email,
      url: srv?.url,
      hasPixKeyConfigured: Boolean(pix?.pixKey),
      pixApiProvider: pixApi?.provider ?? "bcb_simulator",
      hasExternalPixApiConfigured: Boolean(
        pixApi && pixApi.provider !== "bcb_simulator" && pixApi.apiBaseUrl && pixApi.apiToken,
      ),
      verification,
      verificationDocs: auth.listVerificationDocs(session.driverId, true),
      missingRequiredKinds: auth.getMissingRequiredKycKinds(session.driverId),
      vehicle: auth.getVehicleInfo(session.driverId),
      profilePrivacy: auth.getDriverProfilePrivacy(session.driverId),
      hasAvatar: avatarStore.hasAvatar(session.driverId),
      avatarUrl: avatarStore.hasAvatar(session.driverId)
        ? `/api/public/drivers/${encodeURIComponent(session.driverId)}/avatar`
        : undefined,
      completedRidesCount: srv ? (srv.ledger.countCompletedRides?.(srv.driverId) ?? 0) : 0,
      twoFactor: auth.getTwoFactorStatus(session.driverId, nowFn().getTime()),
      trustedDevices: auth.listTrustedDevices(session.driverId, nowFn().getTime()),
      onlineState: auth.getDriverOnlineState(session.driverId),
      pushSubscriptionsCount: liveNotifications.listPushSubscriptions("driver", session.driverId).length,
      hasGoogleLinked: Boolean(auth.getDriverExtendedPrivacyExport(session.driverId, nowFn().getTime())?.hasGoogleLinked),
      googleOAuthEnabled: Boolean(googleOAuth),
      policy,
      activeSlots,
      passengerContactsByBooking: srv
        ? openRideBoard.getClaimedContactsForDriver(srv.driverId, activeBookingIds)
        : {},
      settlements: srv
        ? srv.ledger.listBookingSettlements(srv.driverId).map((s) => ({
            ...s,
            cancelTokenHash: undefined,
          }))
        : [],
      trackings: srv
        ? srv.ledger.listBookingTrackings(srv.driverId).map((t) => ({
            ...t,
            navigationLinks:
              t.pickupLat !== undefined && t.pickupLng !== undefined
                ? buildRideNavigationLinks(
                    { lat: t.pickupLat, lng: t.pickupLng },
                    t.dropoffLat !== undefined && t.dropoffLng !== undefined
                      ? { lat: t.dropoffLat, lng: t.dropoffLng }
                      : undefined,
                  )
                : undefined,
          }))
        : [],
      alertPrefs: auth.getDriverAlertPrefs(session.driverId),
      whatsappProvider: whatsappAlertNotifier.providerName,
      emailProvider: emailAlertNotifier.providerName,
      recentTraces: traces.filter((t) => t.agentId === session.driverId).slice(-25),
    });
  });

  // ------------------------------------------------------------------
  // Editable Custom Public Booking Link (/api/me/public-link)
  // ------------------------------------------------------------------
  app.put("/api/me/public-link", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rawSlug =
      req.body && typeof req.body.publicSlug === "string" ? req.body.publicSlug : null;
    const result = auth.updatePublicSlug(session.driverId, rawSlug);
    if (!result.ok) {
      return res.status(result.status).json({ error: result.error });
    }
    const pubBase = getPublicBaseUrl(req);
    const slugOrId = result.publicSlug || session.driverId;
    return res.json({
      ok: true,
      driverId: session.driverId,
      publicSlug: result.publicSlug,
      publicBookingUrl: `${pubBase}/book/${encodeURIComponent(slugOrId)}`,
      fallbackBookingUrl: `${pubBase}/book/${encodeURIComponent(session.driverId)}`,
    });
  });

  // ------------------------------------------------------------------
  // Driver Email & WhatsApp Dispatch Alert Preferences (/api/me/alerts)
  // ------------------------------------------------------------------
  app.get("/api/me/alerts", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    return res.json({
      prefs: auth.getDriverAlertPrefs(session.driverId),
      whatsappProvider: whatsappAlertNotifier.providerName,
      emailProvider: emailAlertNotifier.providerName,
    });
  });

  app.put("/api/me/alerts", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rawPhone =
      req.body?.whatsapp !== undefined
        ? String(req.body.whatsapp ?? "").trim()
        : undefined;

    let normalizedE164: string | null | undefined;
    if (rawPhone !== undefined) {
      if (rawPhone === "") {
        normalizedE164 = null;
      } else {
        const parsed = normalizeBrazilWhatsAppE164(rawPhone);
        if (!parsed) {
          return res.status(422).json({
            error: "Número de WhatsApp inválido. Informe DDD + número (ex.: (11) 99999-8888).",
          });
        }
        normalizedE164 = parsed;
      }
    }

    const rawAlertEmail =
      req.body?.alertEmail !== undefined
        ? String(req.body.alertEmail ?? "").trim()
        : undefined;

    let normalizedAlertEmail: string | null | undefined;
    if (rawAlertEmail !== undefined) {
      if (rawAlertEmail === "") {
        normalizedAlertEmail = null;
      } else {
        const parsedEmail = normalizeEmailAddress(rawAlertEmail);
        if (!parsedEmail) {
          return res.status(422).json({
            error: "Endereço de e-mail inválido para alertas (ex.: motorista@example.com).",
          });
        }
        normalizedAlertEmail = parsedEmail;
      }
    }

    const radiusKm = Number(req.body?.alertRadiusKm ?? 10);
    if (!Number.isFinite(radiusKm) || radiusKm < 1 || radiusKm > 80) {
      return res.status(422).json({ error: "O raio de alerta deve estar entre 1 km e 80 km." });
    }

    const existing = auth.getDriverAlertPrefs(session.driverId);
    const nextWhatsappEnabled =
      req.body?.whatsappAlertsEnabled !== undefined
        ? req.body.whatsappAlertsEnabled === true
        : existing.whatsappAlertsEnabled;
    const nextEmailEnabled =
      req.body?.emailAlertsEnabled !== undefined
        ? req.body.emailAlertsEnabled === true
        : existing.emailAlertsEnabled;
    const fromBase = req.body?.alertFromBaseWhenOffline !== false;

    const effectivePhone =
      normalizedE164 === undefined ? existing.whatsappE164 : normalizedE164 ?? undefined;
    const effectiveEmail =
      normalizedAlertEmail === undefined
        ? existing.alertEmail
        : normalizedAlertEmail === null
          ? session.email.trim().toLowerCase()
          : normalizedAlertEmail;

    if (nextWhatsappEnabled && !effectivePhone && req.body?.whatsappAlertsEnabled === true) {
      return res.status(422).json({
        error: "Informe seu número de WhatsApp com DDD para ativar os alertas automáticos.",
      });
    }
    if (nextEmailEnabled && !effectiveEmail && req.body?.emailAlertsEnabled === true) {
      return res.status(422).json({
        error: "Informe um e-mail válido para ativar os alertas automáticos por e-mail.",
      });
    }

    const rawModelScope = req.body?.alertOnModelMatchScope;
    const alertOnModelMatchScope: ModelMatchAlertScope | undefined =
      rawModelScope === "anywhere" || rawModelScope === "state" || rawModelScope === "off"
        ? rawModelScope
        : undefined;

    const saved = auth.upsertDriverAlertPrefs(
      session.driverId,
      {
        whatsappE164: normalizedE164,
        whatsappAlertsEnabled: nextWhatsappEnabled,
        alertEmail: normalizedAlertEmail,
        emailAlertsEnabled: nextEmailEnabled,
        alertRadiusKm: radiusKm,
        alertFromBaseWhenOffline: fromBase,
        alertOnModelMatchScope,
      },
      nowFn().toISOString(),
    );

    if (saved.emailAlertsEnabled || saved.whatsappAlertsEnabled) {
      void dispatchPendingOpenRidesForDriver(session.driverId, { ignoreCooldown: true });
    }

    return res.json({
      ok: true,
      prefs: saved,
      whatsappProvider: whatsappAlertNotifier.providerName,
      emailProvider: emailAlertNotifier.providerName,
    });
  });

  app.post("/api/me/alerts/test", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    // SEC-A1: Prevent open spam relay by unverified accounts + enforce per-IP rate limit
    if (requireKyc && !drivers.has(session.driverId)) {
      return res.status(403).json({
        code: "KYC_REQUIRED_FOR_ALERT_TEST",
        error:
          "O disparo de alerta de teste é liberado automaticamente assim que sua verificação CNH+EAR e CRLV-e for aprovada. Suas preferências já estão salvas!",
      });
    }
    const ipBucketKey = `alerttestip:${getClientIp(req)}`;
    const ipRate = alertTestIpRateLimiter.check(ipBucketKey);
    if (!ipRate.allowed) {
      res.setHeader("Retry-After", String(ipRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitos testes de alerta deste endereço. Aguarde ${ipRate.retryAfterSeconds}s.`,
      });
    }
    const channel = req.body?.channel === "email" ? "email" : "whatsapp";
    const bucketKey = channel === "email" ? `emailtest:${session.driverId}` : `watest:${session.driverId}`;
    const rate = alertTestRateLimiter.check(bucketKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitos testes de ${channel === "email" ? "e-mail" : "WhatsApp"} seguidos. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    alertTestRateLimiter.recordFailure(bucketKey);
    alertTestIpRateLimiter.recordFailure(ipBucketKey);

    const pref = auth.getDriverAlertPrefs(session.driverId);

    if (channel === "email") {
      if (!pref.alertEmail) {
        return res.status(422).json({ error: "Salve primeiro um endereço de e-mail válido." });
      }
      if (emailAlertNotifier.providerName === "disabled") {
        return res.status(503).json({
          error:
            "Envio automático por e-mail ainda não está ativado neste servidor. Suas preferências já estão salvas!",
        });
      }
      const mail = formatTestAlertEmail(pref.alertRadiusKm, resolvedPublicBaseUrl);
      const result = await emailAlertNotifier.sendEmailAlert({
        toEmail: pref.alertEmail,
        subject: mail.subject,
        text: mail.text,
        html: mail.html,
        priority: "broadcast",
      });
      if (!result.ok) {
        return res.status(502).json({ error: result.error || "Falha ao enviar teste por e-mail." });
      }
      return res.json({
        ok: true,
        channel: "email",
        provider: result.provider,
        externalId: result.externalId,
      });
    }

    if (!pref.whatsappE164) {
      return res.status(422).json({ error: "Salve primeiro seu número de WhatsApp com DDD." });
    }
    if (whatsappAlertNotifier.providerName === "disabled") {
      return res.status(503).json({
        error:
          "Envio automático WhatsApp ainda não foi ativado no servidor (configure OPENRIDE_WHATSAPP_PROVIDER no .env da Hostinger). Suas preferências já estão salvas!",
      });
    }

    const result = await whatsappAlertNotifier.sendTextAlert({
      toE164: pref.whatsappE164,
      text: `✅ Teste OpenRide: seus alertas automáticos de viagem avulsa estão ativos para um raio de ${pref.alertRadiusKm} km (${resolvedPublicBaseUrl}/meu-painel).`,
    });
    if (!result.ok) {
      return res.status(502).json({ error: result.error || "Falha ao enviar teste no WhatsApp." });
    }
    return res.json({
      ok: true,
      channel: "whatsapp",
      provider: result.provider,
      externalId: result.externalId,
    });
  });

  // ------------------------------------------------------------------
  // LGPD Art. 18 Self-Service Rights (Data Export & Account Erasure)
  // ------------------------------------------------------------------
  app.get("/api/me/privacy/export", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    res.setHeader("Cache-Control", "no-store");
    const nowMs = nowFn().getTime();
    const srv = drivers.get(session.driverId);
    const policyFile = path.join(dataDir, "policies", `${session.driverId}.json`);
    const policy =
      srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
    const prefs = auth.getDriverAlertPrefs(session.driverId);
    const cloudFinanceOptIn = auth.getFinanceCloudSyncEnabled(session.driverId);
    let cloudFinanceData: Record<string, unknown> | null = null;
    if (cloudFinanceOptIn) {
      const fStore = getOrCreateDriverFinanceStore(session.driverId);
      cloudFinanceData = {
        entries: fStore.listEntries(session.driverId),
        workSessions: fStore.listWorkSessions(session.driverId),
        goals: fStore.getGoals(session.driverId),
        vehicleProfile: fStore.getVehicleProfile(session.driverId),
        apiKeys: fStore.listFinanceApiKeys(session.driverId),
      };
    }

    // Read operational ledger even if driver agent is currently suspended/offline in RAM
    let activeSlots: unknown[] = [];
    let settlements: unknown[] = [];
    let liveTrackings: unknown[] = [];
    if (srv) {
      activeSlots = srv.ledger.listActiveSlots(session.driverId);
      settlements = srv.ledger
        .listBookingSettlements(session.driverId)
        .map((s) => ({ ...s, cancelTokenHash: undefined }));
      liveTrackings = srv.ledger.listBookingTrackings(session.driverId);
    } else {
      const driverDbPath = path.join(dataDir, "db", `${session.driverId}.sqlite`);
      if (fs.existsSync(driverDbPath)) {
        const tmpLedger = new SqliteScheduleLedger(driverDbPath);
        try {
          activeSlots = tmpLedger.listActiveSlots(session.driverId);
          settlements = tmpLedger
            .listBookingSettlements(session.driverId)
            .map((s) => ({ ...s, cancelTokenHash: undefined }));
          liveTrackings = tmpLedger.listBookingTrackings(session.driverId);
        } finally {
          tmpLedger.close();
        }
      }
    }

    const extendedAccount = auth.getDriverExtendedPrivacyExport(session.driverId, nowMs);
    const pushSubscriptions = liveNotifications
      .listPushSubscriptions("driver", session.driverId)
      .map((s) => ({
        subId: s.subId,
        endpointHost: (() => {
          try {
            return new URL(s.endpoint).host;
          } catch {
            return "unknown";
          }
        })(),
        userAgent: s.userAgent ?? null,
        createdAtIso: s.createdAtIso,
        updatedAtIso: s.updatedAtIso,
      }));

    const payload = {
      exportedAtIso: new Date(nowMs).toISOString(),
      termsVersion: CURRENT_TERMS_VERSION,
      legalOperatorName,
      account: auth.getAccountPrivacyRecord(session.driverId) ?? null,
      profileAndSecurity: extendedAccount,
      hasAvatarOnDisk: avatarStore.hasAvatar(session.driverId),
      vehicle: auth.getVehicleInfo(session.driverId),
      policy,
      verification: auth.getVerificationRecord(session.driverId) ?? null,
      verificationDocuments: auth.listVerificationDocs(session.driverId, false),
      alertPreferences: {
        whatsappAlertsEnabled: prefs.whatsappAlertsEnabled,
        whatsappMasked: prefs.whatsappMasked ?? null,
        emailAlertsEnabled: prefs.emailAlertsEnabled,
        alertEmail: prefs.alertEmail ?? null,
        alertEmailMasked: prefs.alertEmailMasked ?? null,
        alertRadiusKm: prefs.alertRadiusKm,
        alertFromBaseWhenOffline: prefs.alertFromBaseWhenOffline,
        alertOnModelMatchScope: prefs.alertOnModelMatchScope,
        minAlertCooldownSec: prefs.minAlertCooldownSec,
        updatedAtIso: prefs.updatedAtIso ?? null,
      },
      alertDeliveryLogs: openRideBoard.listAlertsForDriver(session.driverId),
      chatMessages: rideChat.listByDriver(session.driverId),
      recommendations: recommendations.listByDriverForExport(session.driverId),
      webPushSubscriptions: pushSubscriptions,
      centralActivityLogs: liveNotifications.listLogs("driver", session.driverId, 250),
      financeStorageMode: cloudFinanceOptIn ? "cloud_opt_in" : "local_first",
      financeStorageNote: cloudFinanceOptIn
        ? "Cofre Remoto (opt-in) ativo: dados financeiros pessoais no servidor incluídos abaixo."
        : "Modo Local-First ativo: seus lançamentos da Carteira ficam apenas no IndexedDB do seu dispositivo (zero cópia no servidor).",
      cloudFinanceData,
      activeSlots,
      settlements,
      bookingLiveTrackings: liveTrackings,
      telemetryStorage:
        "Mapa público usa RAM TTL 60s + agregação H3 anônima; enquanto Online, o último ponto de turno fica em auth.sqlite (limpo ao ficar Offline/Sair) e pontos de corridas ativas em booking_live_tracking (expurgados na exclusão de conta).",
    };

    if (req.query.download === "1") {
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="openride-lgpd-export-${session.driverId}.json"`,
      );
    }
    return res.json(payload);
  });

  app.delete("/api/me/account", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `del:${session.driverId}`;
    const rate = loginRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas inválidas. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }

    const password = typeof req.body?.password === "string" ? req.body.password : "";
    if (!auth.verifyDriverPassword(session.driverId, password)) {
      loginRateLimiter.recordFailure(rateKey);
      return res.status(403).json({
        error: "Senha incorreta. Confirme sua senha atual para excluir a conta.",
      });
    }
    loginRateLimiter.reset(rateKey);

    const srv = drivers.get(session.driverId);
    if (srv) {
      const trackings = srv.ledger.listBookingTrackings(session.driverId);
      const hasActiveRide = trackings.some(
        (t) => t.liveStatus === "EN_ROUTE_PICKUP" || t.liveStatus === "IN_PROGRESS",
      );
      if (hasActiveRide) {
        return res.status(409).json({
          code: "ACTIVE_RIDE_IN_PROGRESS",
          error: "Finalize ou cancele sua corrida em andamento antes de excluir sua conta.",
        });
      }
    }

    // 1. Purge any remaining encrypted KYC vault documents from disk
    let purgedVaultDocs = 0;
    for (const doc of auth.listVerificationDocs(session.driverId, true)) {
      if (kycVault.purgeDocument(doc.docId)) {
        purgedVaultDocs += 1;
      }
    }

    // 2. Purge live GPS, ephemeral telemetry from RAM, and close live SSE streams
    clearDriverLivePresence(session.driverId);
    closeDriverSseStreams(session.driverId);

    // 3. Purge any personal cloud wallet records + persisted GPS tracking rows per LGPD Art. 18
    let purgedFinanceRows = 0;
    let purgedTrackingRows = 0;
    const driverDbFile = path.join(dataDir, "db", `${session.driverId}.sqlite`);
    if (srv) {
      purgedTrackingRows = srv.ledger.purgeLiveTrackingByDriver?.(session.driverId) ?? 0;
    } else if (fs.existsSync(driverDbFile)) {
      const tmpLedger = new SqliteScheduleLedger(driverDbFile);
      try {
        purgedTrackingRows = tmpLedger.purgeLiveTrackingByDriver(session.driverId);
      } finally {
        tmpLedger.close();
      }
    }
    if (driverFinanceStores.has(session.driverId) || fs.existsSync(driverDbFile)) {
      try {
        const fStore = getOrCreateDriverFinanceStore(session.driverId);
        purgedFinanceRows = fStore.purgeAllPersonalFinanceData(session.driverId).deletedRows;
        fStore.close();
      } finally {
        driverFinanceStores.delete(session.driverId);
      }
    }

    // 4. Decommission live A2A agent and remove from federated directory
    await decommissionDriverAgent(session.driverId);

    // 5. Remove policy JSON file on disk
    const policyFile = path.join(dataDir, "policies", `${session.driverId}.json`);
    if (fs.existsSync(policyFile)) {
      fs.rmSync(policyFile, { force: true });
    }

    // 6. Delete SQLite account + avatar + chat + recommendations + live push/logs (driver + booking subs) + alert logs (LGPD Art. 18)
    avatarStore.deleteAvatar(session.driverId);
    rideChat.purgeByDriver(session.driverId);
    recommendations.purgeByDriver(session.driverId);
    const purgedLive = liveNotifications.purgeDriverAndRelatedBookings(session.driverId);
    const purgedBoard = openRideBoard.purgeDriverData(session.driverId);
    auth.deleteAccount(session.driverId);

    // 7. Postcondition verification
    const verifiedZeroAccount = !auth.getAccountPrivacyRecord(session.driverId);

    // 8. Clear session + trusted device cookies and return zero-PII SHA-256 erasure receipt
    res.setHeader("Set-Cookie", [
      buildClearSessionCookieHeader(),
      buildClearTrustedDeviceCookieHeader(),
    ]);
    const erasureId = `lgpd_${crypto.randomBytes(8).toString("hex")}`;
    const subjectHash = crypto
      .createHash("sha256")
      .update(`erasure-audit:${session.driverId}`)
      .digest("hex");

    return res.json({
      ok: true,
      erasureReceipt: {
        erasureId,
        subjectHash,
        purgedVaultDocs,
        purgedFinanceRows,
        purgedTrackingRows,
        purgedPushSubs: purgedLive.deletedSubs,
        purgedActivityLogs: purgedLive.deletedLogs,
        purgedAlertLogs: purgedBoard.deletedAlertLogs,
        verifiedZeroAccount,
        deletedAtIso: nowFn().toISOString(),
        retentionNote:
          "Registros fiscais/financeiros estritamente necessários ao cumprimento de obrigação legal ou defesa regular de direitos podem ser retidos conforme Art. 16, I da LGPD.",
      },
    });
  });

  app.put("/api/me/policy", requireOwnDriverSession, async (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const srv = drivers.get(session.driverId);
    const policyFile = path.join(dataDir, "policies", `${session.driverId}.json`);
    const currentPolicy =
      srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
    if (!currentPolicy) return res.status(404).json({ error: "Perfil não encontrado." });
    try {
      const editable = pickEditablePolicyFields(req.body);
      const merged = DriverPolicySchema.parse({
        ...currentPolicy,
        ...editable,
        driverId: session.driverId,
        // Never allow self-forging compliance or bypassing anti-SSRF via trustedPeers here
        compliance: currentPolicy.compliance,
        trustedPeers: currentPolicy.trustedPeers,
      });
      const updated = srv ? srv.updatePolicy(merged) : merged;
      saveDriverPolicyAtomic(policyFile, updated);
      // BUG-03 fix: keep auth.sqlite display_name and city synchronized with policy JSON
      auth.updateAccountProfile(session.driverId, {
        displayName: updated.displayName,
        city: updated.serviceArea.city,
      });
      if (srv) {
        await directory.registerAgent({
          url: srv.url,
          baseLocation: srv.policy.baseLocation,
          ttlSeconds: 600,
        }).catch(() => {});
      }
      return res.json({ ok: true, policy: updated });
    } catch (err) {
      return res.status(422).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // ------------------------------------------------------------------
  // Driver Self-Service KYC Document Upload (CNH EAR + Seguro APP -> AES-256-GCM Vault)
  // ------------------------------------------------------------------
  app.get("/api/me/verification", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    await enforceAllApprovedCnhValidity();
    const verification = auth.ensureVerificationRecord(
      session.driverId,
      requireKyc ? "PENDING_DOCUMENTS" : "APPROVED",
    );
    return res.json({
      requireKyc,
      agentActive: drivers.has(session.driverId),
      verification,
      activeDocuments: auth.listVerificationDocs(session.driverId, true),
      missingRequiredKinds: auth.getMissingRequiredKycKinds(session.driverId),
    });
  });

  app.post("/api/me/verification/documents", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `kyc:${session.driverId}`;
    const rate = kycUploadRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitos envios de documentos em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    kycUploadRateLimiter.recordFailure(rateKey);

    const kind = String(req.body?.kind ?? "") as KycDocumentKind;
    if (kind !== "cnh_ear" && kind !== "app_insurance" && kind !== "vehicle_crlv") {
      return res.status(400).json({
        error: "Tipo de documento inválido. Use 'cnh_ear', 'app_insurance' ou 'vehicle_crlv'.",
      });
    }

    const rawBase64 = String(req.body?.dataBase64 ?? "").trim();
    if (!rawBase64) {
      return res.status(400).json({ error: "Envie o conteúdo do arquivo em base64." });
    }
    // Strip optional Data URL prefix ("data:application/pdf;base64,...")
    const cleanB64 = rawBase64.replace(/^data:[^;]+;base64,/i, "");
    const buffer = Buffer.from(cleanB64, "base64");

    try {
      const stored = kycVault.storeDocument(buffer);
      const { doc, verification, replacedDocIds, missingRequiredKinds, readyForReview } =
        auth.attachVerificationDoc({
          docId: stored.docId,
          driverId: session.driverId,
          kind,
          mimeType: stored.mimeType,
          byteSize: stored.byteSize,
          sha256: stored.sha256,
        });

      for (const oldDocId of replacedDocIds) {
        kycVault.purgeDocument(oldDocId);
      }

      // Wave 14 (Onda 2): Zero-dependency CDT PDF metadata extractor (auto-fills blank vehicle fields!)
      let extractedMetadata: ReturnType<typeof extractCdtPdfMetadata> | undefined;
      const autoFilledVehicleFields: string[] = [];
      if (stored.mimeType === "application/pdf") {
        extractedMetadata = extractCdtPdfMetadata(buffer, kind);
        if (kind === "vehicle_crlv" && extractedMetadata.detectedAny) {
          try {
            const currentVeh = auth.getVehicleInfo(session.driverId);
            const patch: { model?: string; color?: string; plate?: string; year?: number } = {};
            if (!currentVeh.plate && extractedMetadata.vehiclePlate) {
              patch.plate = extractedMetadata.vehiclePlate;
              autoFilledVehicleFields.push("plate");
            }
            if (!currentVeh.model && extractedMetadata.vehicleModel) {
              patch.model = extractedMetadata.vehicleModel;
              autoFilledVehicleFields.push("model");
            }
            if (!currentVeh.color && extractedMetadata.vehicleColor) {
              patch.color = extractedMetadata.vehicleColor;
              autoFilledVehicleFields.push("color");
            }
            if (!currentVeh.year && extractedMetadata.vehicleYear) {
              patch.year = extractedMetadata.vehicleYear;
              autoFilledVehicleFields.push("year");
            }
            if (autoFilledVehicleFields.length > 0) {
              auth.updateVehicleInfo(session.driverId, patch);
            }
          } catch {
            // Best-effort auto-fill: never fail KYC upload if extracted plate/year doesn't match strict format
          }
        }
      }

      onTrace({
        timestampIso: nowFn().toISOString(),
        agentId: session.driverId,
        phase: "discovery",
        summary: `Documento KYC '${kind}' enviado ao cofre criptografado AES-256-GCM (status: ${verification.status}).`,
      });

      if (reviewerAlertEmail && emailAlertNotifier.providerName !== "disabled") {
        const uploadedKinds = auth
          .listVerificationDocs(session.driverId, true)
          .map((d) => d.kind);
        const mail = formatKycSubmittedReviewerEmail({
          driverId: session.driverId,
          displayName: session.displayName,
          city: session.city,
          uploadedKinds,
          justUploadedKind: kind,
          missingRequiredKinds,
          readyForReview,
          publicBaseUrl: getPublicBaseUrl(req),
        });
        void emailAlertNotifier
          .sendEmailAlert({
            toEmail: reviewerAlertEmail,
            subject: mail.subject,
            text: mail.text,
            html: mail.html,
            priority: "transactional",
          })
          .catch(() => {});
      }

      return res.status(201).json({
        ok: true,
        doc,
        verification,
        missingRequiredKinds,
        readyForReview,
        extractedMetadata,
        autoFilledVehicleFields,
      });
    } catch (err) {
      if (err instanceof KycDocumentValidationError) {
        return res.status(err.statusCode).json({ error: err.message });
      }
      return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // ------------------------------------------------------------------
  // Isolated Reviewer / Operator KYC Verification API (/api/admin/*)
  // ------------------------------------------------------------------
  app.post("/api/admin/auth/login", (req, res) => {
    const ipKey = `rev:${getClientIp(req)}`;
    const rateCheck = reviewerRateLimiter.check(ipKey);
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas inválidas de revisor. Aguarde ${Math.ceil(rateCheck.retryAfterSeconds / 60)} min.`,
      });
    }

    const password = String(req.body?.password ?? "");
    if (!password || !timingSafeEqualString(password, reviewerPassword)) {
      const afterFail = reviewerRateLimiter.recordFailure(ipKey);
      if (!afterFail.allowed) {
        res.setHeader("Retry-After", String(afterFail.retryAfterSeconds));
      }
      return res.status(401).json({ error: "Senha de revisor inválida." });
    }

    reviewerRateLimiter.reset(ipKey);
    const session = auth.createReviewerSession(8 * 3600);
    const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    res.setHeader(
      "Set-Cookie",
      buildReviewerSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
    );
    return res.json({ ok: true });
  });

  app.post("/api/admin/auth/logout", (req, res) => {
    auth.revokeReviewerSessionFromCookieHeader(req.headers.cookie);
    res.setHeader("Set-Cookie", buildClearReviewerSessionCookieHeader());
    return res.json({ ok: true });
  });

  app.get("/api/admin/auth/me", (req, res) => {
    const authenticated = auth.verifyReviewerSessionFromCookieHeader(req.headers.cookie);
    if (!authenticated) return res.status(401).json({ authenticated: false });
    return res.json({ authenticated: true, mode, requireKyc });
  });

  app.get("/api/admin/verifications", requireReviewerSession, async (_req, res) => {
    await enforceAllApprovedCnhValidity();
    const queue = auth.listVerificationQueue().map((item) => ({
      ...item,
      agentActive: drivers.has(item.driverId),
    }));
    return res.json({ requireKyc, queue });
  });

  app.get("/api/admin/verifications/:driverId/docs/:docId", requireReviewerSession, (req, res) => {
    const driverId = String(req.params.driverId);
    const docId = String(req.params.docId);
    const meta = auth.getVerificationDoc(driverId, docId);
    if (!meta) {
      return res.status(404).json({ error: "Documento não encontrado ou já expurgado (LGPD)." });
    }
    const decrypted = kycVault.readDocument(docId);
    if (!decrypted) {
      return res.status(404).json({ error: "Arquivo já expurgado do cofre." });
    }
    res.setHeader("Content-Type", meta.mimeType);
    res.setHeader("Content-Disposition", "inline");
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader(
      "Content-Security-Policy",
      meta.mimeType === "application/pdf"
        ? "default-src 'none'; object-src 'self'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"
        : "default-src 'none'; img-src 'self'; frame-ancestors 'none'",
    );
    return res.send(decrypted);
  });

  app.post("/api/admin/verifications/:driverId/decision", requireReviewerSession, async (req, res) => {
    const driverId = String(req.params.driverId);
    const decision = String(req.body?.decision ?? "").toUpperCase();
    if (decision !== "APPROVED" && decision !== "REJECTED" && decision !== "SUSPENDED") {
      return res.status(400).json({ error: "Decisão inválida. Use APPROVED, REJECTED ou SUSPENDED." });
    }

    const policyFile = path.join(dataDir, "policies", `${driverId}.json`);
    if (!fs.existsSync(policyFile)) {
      return res.status(404).json({ error: "Motorista não encontrado." });
    }

    const earConfirmed = req.body?.earConfirmed === true;
    const crlvConfirmed = req.body?.crlvConfirmed === true;
    const appInsuranceConfirmed = req.body?.appInsuranceConfirmed === true;
    const cnhCategory = req.body?.cnhCategory ? String(req.body.cnhCategory).toUpperCase() : undefined;
    const cnhExpiresAtIso = req.body?.cnhExpiresAtIso
      ? String(req.body.cnhExpiresAtIso).trim()
      : undefined;
    const rawCrlvYear = req.body?.crlvExerciseYear;
    const crlvExerciseYear =
      rawCrlvYear !== undefined && rawCrlvYear !== null && String(rawCrlvYear).trim() !== ""
        ? Number(rawCrlvYear)
        : undefined;
    const crlvExpiresAtIso = req.body?.crlvExpiresAtIso
      ? String(req.body.crlvExpiresAtIso).trim()
      : undefined;
    const reviewerNote = req.body?.reviewerNote ? String(req.body.reviewerNote).trim().slice(0, 300) : undefined;
    const verificationMethod = (req.body?.verificationMethod ?? "cdt_vio_manual") as KycVerificationMethod;

    const validCategories = new Set(["B", "C", "D", "E", "AB", "AC", "AD", "AE"]);
    const nowMs = nowFn().getTime();

    if (decision === "APPROVED") {
      const missingDocs = auth.getMissingRequiredKycKinds(driverId);
      if (missingDocs.length > 0) {
        const labels = missingDocs.map((k) =>
          k === "cnh_ear" ? "CNH Digital com EAR" : "CRLV-e (Licenciamento do Veículo)",
        );
        return res.status(422).json({
          code: "MISSING_REQUIRED_KYC_DOCS",
          missingRequiredKinds: missingDocs,
          error: `Aprovação bloqueada: faltam documentos obrigatórios no cofre cifrado (${labels.join(" e ")}).`,
        });
      }
      if (!earConfirmed) {
        return res.status(422).json({
          error: "Aprovação bloqueada: é obrigatório confirmar a observação EAR na CNH válida.",
        });
      }
      if (!crlvConfirmed) {
        return res.status(422).json({
          error: "Aprovação bloqueada: é obrigatório confirmar o CRLV-e (licenciamento em dia) do veículo.",
        });
      }
      if (!cnhCategory || !validCategories.has(cnhCategory)) {
        return res.status(422).json({
          error: "Informe uma categoria de CNH válida para transporte de passageiros (B, C, D, E, AB, AC, AD ou AE).",
        });
      }
      const expMs = cnhExpiresAtIso ? Date.parse(cnhExpiresAtIso) : Number.NaN;
      if (!cnhExpiresAtIso || !Number.isFinite(expMs) || expMs <= nowMs) {
        return res.status(422).json({
          error: "Informe uma data de validade da CNH estritamente futura (ISO 8601).",
        });
      }
      if (
        crlvExerciseYear !== undefined &&
        (!Number.isInteger(crlvExerciseYear) || crlvExerciseYear < 2020 || crlvExerciseYear > 2035)
      ) {
        return res.status(422).json({
          error: "Informe um ano de exercício do CRLV válido (entre 2020 e 2035).",
        });
      }
      if (crlvExpiresAtIso) {
        const crlvExpMs = Date.parse(crlvExpiresAtIso);
        if (!Number.isFinite(crlvExpMs) || crlvExpMs <= nowMs) {
          return res.status(422).json({
            error: "A validade do CRLV (se informada) deve ser uma data futura (ISO 8601).",
          });
        }
      }
    } else if (!reviewerNote || reviewerNote.length < 4) {
      return res.status(422).json({
        error: "Informe o motivo da rejeição/suspensão (mínimo 4 caracteres).",
      });
    }

    const verification = auth.decideVerification({
      driverId,
      status: decision,
      earConfirmed: decision === "APPROVED",
      crlvConfirmed: decision === "APPROVED",
      appInsuranceConfirmed: decision === "APPROVED" ? appInsuranceConfirmed : false,
      cnhCategory: decision === "APPROVED" ? (cnhCategory as CnhCategory) : undefined,
      cnhExpiresAtIso: decision === "APPROVED" ? new Date(cnhExpiresAtIso!).toISOString() : undefined,
      crlvExerciseYear: decision === "APPROVED" ? crlvExerciseYear : undefined,
      crlvExpiresAtIso:
        decision === "APPROVED" && crlvExpiresAtIso
          ? new Date(crlvExpiresAtIso).toISOString()
          : undefined,
      verificationMethod,
      reviewerNote:
        reviewerNote ??
        (decision === "APPROVED" ? "CNH Digital com EAR e CRLV-e do veículo conferidos e validados." : undefined),
      nowIso: new Date(nowMs).toISOString(),
    });

    // LGPD MINIMIZATION:
    // - On APPROVED or SUSPENDED (or full REJECTED), zero-fill and unlink ALL active docs immediately.
    // - On REJECTED with optional partial `rejectedKinds` (e.g. ["vehicle_crlv"]), purge ONLY the rejected
    //   document(s) so the driver does not need to re-upload valid documents (e.g. CNH already OK)!
    const rawRejectedKinds = Array.isArray(req.body?.rejectedKinds) ? req.body.rejectedKinds : [];
    const validRejectedKinds = rawRejectedKinds.filter(
      (k: unknown): k is KycDocumentKind =>
        k === "cnh_ear" || k === "vehicle_crlv" || k === "app_insurance",
    );
    const partialKinds =
      decision === "REJECTED" && validRejectedKinds.length > 0 ? validRejectedKinds : undefined;
    const purgedDocIds = auth.markDriverDocsPurged(
      driverId,
      new Date(nowMs).toISOString(),
      partialKinds,
    );
    for (const id of purgedDocIds) {
      kycVault.purgeDocument(id);
    }

    if (decision === "APPROVED") {
      const currentPolicy = loadDriverPolicyFromFile(policyFile);
      const verifiedPolicy = DriverPolicySchema.parse({
        ...currentPolicy,
        compliance: {
          hasEarDeclaration: true,
          hasAppInsuranceDeclaration: appInsuranceConfirmed,
          verificationLevel: "kyc_verified",
        },
      });
      saveDriverPolicyAtomic(policyFile, verifiedPolicy);
      await bootAndRegisterDriver(verifiedPolicy);
      void dispatchPendingOpenRidesForDriver(driverId, { ignoreCooldown: true });

      onTrace({
        timestampIso: new Date(nowMs).toISOString(),
        agentId: driverId,
        phase: "discovery",
        summary: `Verificação CNH+EAR + CRLV-e APROVADA! Agente A2A publicado e ${purgedDocIds.length} documento(s) expurgados (LGPD).`,
      });
    } else {
      await decommissionDriverAgent(driverId);
    }

    // Notify driver by email about the KYC decision (best-effort)
    const accInfo = auth.getAccountPrivacyRecord(driverId);
    if (accInfo?.email && emailAlertNotifier.providerName !== "disabled") {
      const pubBase = getPublicBaseUrl(req);
      const slugOrId = auth.getPublicSlug(driverId) || driverId;
      const mail = formatKycDecisionDriverEmail({
        displayName: accInfo.displayName,
        decision,
        reviewerNote: verification.reviewerNote,
        publicBookingUrl:
          decision === "APPROVED" ? `${pubBase}/book/${encodeURIComponent(slugOrId)}` : undefined,
        publicBaseUrl: pubBase,
      });
      void emailAlertNotifier
        .sendEmailAlert({
          toEmail: accInfo.email,
          subject: mail.subject,
          text: mail.text,
          html: mail.html,
          priority: "transactional",
        })
        .catch(() => {});
    }

    const latestVerification = auth.getVerificationRecord(driverId) ?? verification;
    return res.json({
      ok: true,
      agentActive: drivers.has(driverId),
      purgedDocumentsCount: purgedDocIds.length,
      partialRejectedKinds: partialKinds,
      remainingActiveDocuments: auth.listVerificationDocs(driverId, true),
      verification: latestVerification,
    });
  });

  // ------------------------------------------------------------------
  // Admin Moderation Queue for Anonymous Bidirectional Recommendations
  // ------------------------------------------------------------------
  app.get("/api/admin/recommendations", requireReviewerSession, (req, res) => {
    const rawStatus = typeof req.query.status === "string" ? req.query.status.toUpperCase() : "";
    const statusFilter =
      rawStatus === "PENDING" || rawStatus === "APPROVED" || rawStatus === "REJECTED"
        ? rawStatus
        : undefined;
    return res.json({
      recommendations: recommendations.listForAdmin(statusFilter),
    });
  });

  app.post("/api/admin/recommendations/:recId/decision", requireReviewerSession, (req, res) => {
    const recId = String(req.params.recId ?? "").trim();
    const decision = String(req.body?.decision ?? "").toUpperCase();
    if (decision !== "APPROVED" && decision !== "REJECTED") {
      return res.status(400).json({ error: "Decisão inválida. Use APPROVED ou REJECTED." });
    }
    const moderatorNote =
      typeof req.body?.moderatorNote === "string" ? req.body.moderatorNote : undefined;
    const updated = recommendations.moderate({
      recId,
      decision,
      moderatorNote,
      nowIso: nowFn().toISOString(),
    });
    if (!updated) {
      return res.status(404).json({ error: "Recomendação não encontrada." });
    }
    return res.json({ ok: true, recommendation: updated });
  });

  // ------------------------------------------------------------------
  // Wave 12: Admin Zero-Card Maps Guardrail Control Panel APIs
  // ------------------------------------------------------------------
  app.get("/api/admin/maps/status", requireReviewerSession, (_req, res) => {
    return res.json(mapsGovernor.getDashboardSnapshot());
  });

  app.post("/api/admin/maps/mode", requireReviewerSession, (req, res) => {
    const freeOnlyMode = Boolean(req.body?.freeOnlyMode);
    const adminNote =
      typeof req.body?.adminNote === "string" ? req.body.adminNote.slice(0, 200) : undefined;
    mapsGovernor.setGlobalFreeOnlyMode(freeOnlyMode, adminNote);
    return res.json({ ok: true, snapshot: mapsGovernor.getDashboardSnapshot() });
  });

  app.post("/api/admin/maps/providers/:provider/approve", requireReviewerSession, (req, res) => {
    const rawProvider = String(req.params.provider ?? "").trim().toLowerCase();
    if (!(NO_CARD_MAPS_PROVIDERS_PRIORITY as readonly string[]).includes(rawProvider)) {
      return res.status(400).json({
        error: "Provedor inválido. Provedores sem-cartão permitidos: tomtom, geoapify, locationiq.",
      });
    }
    const confirmExplicitPermission = req.body?.confirmExplicitPermission === true;
    const dailyCap =
      req.body?.dailyCap !== undefined && req.body?.dailyCap !== ""
        ? Number(req.body.dailyCap)
        : undefined;
    const monthlyCap =
      req.body?.monthlyCap !== undefined && req.body?.monthlyCap !== ""
        ? Number(req.body.monthlyCap)
        : undefined;
    const adminNote =
      typeof req.body?.adminNote === "string" ? req.body.adminNote.slice(0, 200) : undefined;

    const result = mapsGovernor.approveAndUnlockProvider(rawProvider as NoCardMapsProviderId, {
      confirmExplicitPermission,
      dailyCap,
      monthlyCap,
      adminNote,
    });
    if (!result.ok) {
      return res.status(400).json({ error: result.error });
    }
    return res.json({ ok: true, provider: result.state, snapshot: mapsGovernor.getDashboardSnapshot() });
  });

  app.post("/api/admin/maps/providers/:provider/pause", requireReviewerSession, (req, res) => {
    const rawProvider = String(req.params.provider ?? "").trim().toLowerCase();
    if (!(NO_CARD_MAPS_PROVIDERS_PRIORITY as readonly string[]).includes(rawProvider)) {
      return res.status(400).json({
        error: "Provedor inválido. Provedores sem-cartão permitidos: tomtom, geoapify, locationiq.",
      });
    }
    const reason = typeof req.body?.reason === "string" ? req.body.reason.slice(0, 200) : undefined;
    const updated = mapsGovernor.pauseProvider(rawProvider as NoCardMapsProviderId, reason);
    return res.json({ ok: true, provider: updated, snapshot: mapsGovernor.getDashboardSnapshot() });
  });

  app.post("/api/admin/maps/cache/clear", requireReviewerSession, (_req, res) => {
    const cleared = mapsGovernor.clearCaches();
    return res.json({ ok: true, cleared, snapshot: mapsGovernor.getDashboardSnapshot() });
  });

  app.put("/api/me/pix", requireOwnDriverSession, async (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const pixKey = String(req.body?.pixKey ?? "").trim();
    // BUG-04 fix: BCB EMV Tag 26 sub-payload limit caps Pix keys at 77 characters + dry-run validation
    if (pixKey.length > 77) {
      return res.status(422).json({
        error: "Chave Pix muito longa (máximo 77 caracteres conforme padrão EMV do Banco Central).",
      });
    }
    if (pixKey.length > 0) {
      try {
        generatePixBrCode({
          pixKey,
          merchantName: session.displayName || "OPENRIDE",
          merchantCity: session.city || "SAO PAULO",
          amountCents: 1000,
          txid: "OPENRIDECHECK",
        });
      } catch (err) {
        return res.status(422).json({
          error:
            err instanceof Error
              ? `Chave Pix incompatível com o padrão EMV BR Code: ${err.message}`
              : "Chave Pix inválida.",
        });
      }
    }

    let validatedApiBaseUrl: string | undefined;
    if (req.body?.pixApiProvider) {
      const allowed = new Set(["bcb_simulator", "efi", "inter", "asaas", "generic_bcb"]);
      const provider = String(req.body.pixApiProvider);
      if (!allowed.has(provider)) {
        return res.status(422).json({ error: "Provedor de API Pix inválido." });
      }
      const rawBaseUrl = req.body?.apiBaseUrl ? String(req.body.apiBaseUrl).trim() : "";
      if (rawBaseUrl) {
        try {
          // SEC-04 fix: anti-SSRF + HTTPS enforcement before persisting apiBaseUrl
          await assertSafePixApiBaseUrl(rawBaseUrl, {
            allowLoopback: mode !== "real",
            requireHttps: mode === "real",
            allowUnresolvedHostname: true,
          });
          validatedApiBaseUrl = rawBaseUrl;
        } catch (err) {
          return res.status(403).json({
            code: "SSRF_BLOCKED",
            error:
              err instanceof Error
                ? err.message
                : "URL da API Pix bloqueada por proteção anti-SSRF.",
          });
        }
      }
      auth.updatePixApiConfig(session.driverId, {
        provider: provider as "bcb_simulator" | "efi" | "inter" | "asaas" | "generic_bcb",
        apiBaseUrl: validatedApiBaseUrl,
        apiToken: req.body?.apiToken ? String(req.body.apiToken) : undefined,
      });
    }

    auth.updatePixKey(session.driverId, pixKey);
    return res.json({ ok: true, hasPixKeyConfigured: Boolean(pixKey) });
  });

  // Trusted Handoff Peers Management (UI-driven, anti-SSRF & anti-self-loop!)
  app.get("/api/me/peers", requireOwnDriverSession, (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

    const existingIds = new Set(srv.policy.trustedPeers.map((p) => p.agentId));
    const candidates = directory
      .discover()
      .filter((a) => a.driverId !== session.driverId && !existingIds.has(a.driverId))
      .map((a) => ({
        driverId: a.driverId,
        displayName: a.displayName,
        city: a.city,
        state: a.state,
        vehicleClass: a.vehicleClass,
        url: a.url,
      }));

    return res.json({
      trustedPeers: srv.policy.trustedPeers,
      availablePeers: candidates,
    });
  });

  app.post("/api/me/peers", requireOwnDriverSession, async (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

    try {
      const requestedDriverId =
        typeof req.body?.driverId === "string" ? req.body.driverId.trim() : "";
      const requestedUrl = typeof req.body?.url === "string" ? req.body.url.trim() : "";
      const referralCreditCents = Math.max(
        0,
        Math.min(10_000, Math.round(Number(req.body?.referralCreditCents ?? 300))),
      );

      let targetUrl = requestedUrl;
      let isTrustedLocalTarget = false;
      if (!targetUrl && requestedDriverId) {
        const localTarget = drivers.get(requestedDriverId);
        const dirTarget = directory.discover().find((a) => a.driverId === requestedDriverId);
        if (localTarget) {
          targetUrl = localTarget.url;
          isTrustedLocalTarget = true;
        } else {
          targetUrl = dirTarget?.url ?? "";
        }
      }

      if (!targetUrl) {
        return res.status(400).json({ error: "Informe um motorista da rede ou a URL A2A do colega." });
      }

      // Anti-SSRF check with DNS verification (always blocks cloud metadata & RFC1918 private IPs!)
      if (!isTrustedLocalTarget) {
        await assertSafeAgentUrlWithDns(targetUrl, { allowLoopback: mode !== "real" });
      }

      const discovered = await passenger.discoverDriver(targetUrl);
      const peerAgentId = discovered.metadata?.driverId;
      const peerDisplayName = discovered.metadata?.displayName;
      if (!peerAgentId || !peerDisplayName) {
        return res.status(422).json({
          error: "A URL informada não publicou um AgentCard OpenRide válido.",
        });
      }

      if (peerAgentId === session.driverId) {
        return res.status(400).json({
          error: "Você não pode adicionar a si mesmo como colega de handoff.",
        });
      }

      const nextPeers = [
        ...srv.policy.trustedPeers.filter((p) => p.agentId !== peerAgentId),
        {
          agentId: peerAgentId,
          displayName: peerDisplayName,
          url: targetUrl,
          referralCreditCents,
        },
      ];

      const updated = srv.updatePolicy({
        ...srv.policy,
        driverId: session.driverId,
        trustedPeers: nextPeers,
      });
      saveDriverPolicyAtomic(path.join(dataDir, "policies", `${session.driverId}.json`), updated);

      return res.status(201).json({ ok: true, trustedPeers: updated.trustedPeers });
    } catch (err) {
      const status = err instanceof SsrfBlockedError ? 403 : 422;
      return res.status(status).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.delete("/api/me/peers/:peerAgentId", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

    const peerId = String(req.params.peerAgentId);
    const nextPeers = srv.policy.trustedPeers.filter((p) => p.agentId !== peerId);
    const updated = srv.updatePolicy({
      ...srv.policy,
      driverId: session.driverId,
      trustedPeers: nextPeers,
    });
    saveDriverPolicyAtomic(path.join(dataDir, "policies", `${session.driverId}.json`), updated);
    return res.json({ ok: true, trustedPeers: updated.trustedPeers });
  });

  // Driver Booking Completion, Cancellation (100% refund if prepaid) & Idempotent Refund Retry
  app.post("/api/me/bookings/:bookingId/complete", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

    const bookingId = String(req.params.bookingId);
    const completed = srv.ledger.markBookingCompleted(
      session.driverId,
      bookingId,
      nowFn().toISOString(),
    );
    if (!completed.ok) {
      const status = completed.code === "BOOKING_NOT_FOUND" ? 404 : 409;
      return res.status(status).json({ code: completed.code, error: completed.reason });
    }

    // Auto-sync completed ride into server Finance Engine ONLY if driver explicitly opted into Cloud Vault!
    // In default Local-First mode, ZERO personal financial rows are written on the server; the browser pulls
    // operational completed rides from /api/me/wallet/ride-feed into local IndexedDB.
    try {
      if (auth.getFinanceCloudSyncEnabled(session.driverId)) {
        const financeStore = getOrCreateDriverFinanceStore(session.driverId);
        const goals = financeStore.getGoals(session.driverId);
        financeStore.syncFromBookingSettlements(
          session.driverId,
          [completed.settlement],
          goals.timezone,
        );
      }
      if (
        completed.settlement.viaHandoffFromDriverId &&
        completed.settlement.referralCreditCents &&
        completed.settlement.referralCreditCents > 0 &&
        auth.getFinanceCloudSyncEnabled(completed.settlement.viaHandoffFromDriverId)
      ) {
        const refDriverId = completed.settlement.viaHandoffFromDriverId;
        const refStore = getOrCreateDriverFinanceStore(refDriverId);
        const occurredAt = completed.settlement.completedAtIso ?? nowFn().toISOString();
        refStore.recordEntry(
          refDriverId,
          {
            entryType: "partner_in",
            category: "Crédito Handoff Recebido",
            amountCents: completed.settlement.referralCreditCents,
            date: occurredAt.slice(0, 10),
            occurredAtIso: occurredAt,
            description: `Indicação concluída por ${srv.policy.displayName} (${bookingId})`,
            source: "openride_handoff",
            sourceRef: `handoff_in:${bookingId}`,
          },
          occurredAt,
        );
      }
    } catch {
      // Wallet sync is best-effort; never fail ride completion
    }

    liveNotifications.purgeByBooking(session.driverId, bookingId);
    pushBookingTrackingUpdate(session.driverId, bookingId);
    onTrace({
      timestampIso: new Date().toISOString(),
      agentId: session.driverId,
      phase: "booking_confirmed",
      summary: `Corrida ${bookingId} marcada como CONCLUÍDA (cancelamento/estorno travados por segurança).`,
    });
    return res.json({
      ok: true,
      settlement: { ...completed.settlement, cancelTokenHash: undefined },
    });
  });

  // Live Ride Progress Transitions (EN_ROUTE_PICKUP / IN_PROGRESS) & GPS Location Updates
  app.post("/api/me/bookings/:bookingId/status", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

    const bookingId = String(req.params.bookingId);
    const nextStatus = String(req.body?.status ?? "").toUpperCase();
    if (nextStatus !== "EN_ROUTE_PICKUP" && nextStatus !== "IN_PROGRESS") {
      return res.status(400).json({
        error: "Status inválido. Use 'EN_ROUTE_PICKUP' ou 'IN_PROGRESS' (para finalizar use /complete).",
      });
    }

    const settlement = srv.ledger.getBookingSettlement(session.driverId, bookingId);
    const slot = srv.ledger.getBookingById(session.driverId, bookingId);
    if (!slot && !settlement) {
      return res.status(404).json({ error: "Reserva não encontrada." });
    }
    if (settlement?.rideStatus === "COMPLETED" || settlement?.rideStatus === "CANCELLED") {
      return res.status(409).json({
        error: `Não é possível alterar o status de uma corrida já ${settlement.rideStatus}.`,
      });
    }

    const existing = srv.ledger.getBookingTracking(session.driverId, bookingId);
    const lat =
      req.body?.lat !== undefined && Number.isFinite(Number(req.body.lat))
        ? Number(req.body.lat)
        : nextStatus === "IN_PROGRESS" && existing?.pickupLat !== undefined
          ? existing.pickupLat
          : existing?.driverLat ?? srv.policy.baseLocation.lat;
    const lng =
      req.body?.lng !== undefined && Number.isFinite(Number(req.body.lng))
        ? Number(req.body.lng)
        : nextStatus === "IN_PROGRESS" && existing?.pickupLng !== undefined
          ? existing.pickupLng
          : existing?.driverLng ?? srv.policy.baseLocation.lng;
    const speedKmh =
      req.body?.speedKmh !== undefined && Number.isFinite(Number(req.body.speedKmh))
        ? Math.max(0, Math.min(180, Number(req.body.speedKmh)))
        : nextStatus === "IN_PROGRESS"
          ? 38
          : 30;

    const tracking = srv.ledger.upsertBookingTracking({
      bookingId,
      driverId: session.driverId,
      liveStatus: nextStatus,
      driverLat: lat,
      driverLng: lng,
      driverSpeedKmh: speedKmh,
    });
    if (nextStatus === "IN_PROGRESS") {
      srv.ledger.markBookingStarted?.(session.driverId, bookingId, nowFn().toISOString());
    }

    pushBookingTrackingUpdate(session.driverId, bookingId);
    onTrace({
      timestampIso: new Date().toISOString(),
      agentId: session.driverId,
      phase: "booking_confirmed",
      summary:
        nextStatus === "EN_ROUTE_PICKUP"
          ? `Motorista a caminho do embarque (${bookingId}).`
          : `Corrida ${bookingId} INICIADA — a caminho do destino (cancelamento automático bloqueado).`,
    });

    return res.json({ ok: true, tracking });
  });

  app.post("/api/me/bookings/:bookingId/location", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

    const bookingId = String(req.params.bookingId);
    const lat = Number(req.body?.lat);
    const lng = Number(req.body?.lng);
    const speedKmh =
      req.body?.speedKmh !== undefined && Number.isFinite(Number(req.body.speedKmh))
        ? Math.max(0, Math.min(180, Number(req.body.speedKmh)))
        : 36;

    if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) {
      return res.status(400).json({ error: "Coordenadas lat/lng inválidas." });
    }

    const slot = srv.ledger.getBookingById(session.driverId, bookingId);
    const settlement = srv.ledger.getBookingSettlement(session.driverId, bookingId);
    const existing = srv.ledger.getBookingTracking(session.driverId, bookingId);
    if (!slot && !settlement && !existing) {
      return res.status(404).json({ error: "Reserva não encontrada." });
    }
    if (
      settlement?.rideStatus === "COMPLETED" ||
      settlement?.rideStatus === "CANCELLED" ||
      existing?.liveStatus === "COMPLETED" ||
      existing?.liveStatus === "CANCELLED"
    ) {
      return res.status(409).json({
        error: "Não é possível atualizar a localização de uma corrida já concluída ou cancelada.",
      });
    }
    const liveStatus = existing?.liveStatus ?? "IN_PROGRESS";

    const tracking = srv.ledger.upsertBookingTracking({
      bookingId,
      driverId: session.driverId,
      liveStatus,
      driverLat: lat,
      driverLng: lng,
      driverSpeedKmh: speedKmh,
    });

    pushBookingTrackingUpdate(session.driverId, bookingId);
    return res.json({ ok: true, tracking });
  });

  app.post("/api/me/bookings/:bookingId/cancel", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

    const bookingId = String(req.params.bookingId);
    const rawReason = typeof req.body?.reason === "string" ? req.body.reason.trim() : "";
    const existingTracking = srv.ledger.getBookingTracking(session.driverId, bookingId);
    const nowIso = nowFn().toISOString();

    if (existingTracking?.liveStatus === "IN_PROGRESS") {
      if (rawReason.length < 5 || rawReason === "driver_requested") {
        return res.status(422).json({
          code: "REASON_REQUIRED_IN_PROGRESS",
          error:
            "Para interromper uma viagem já em andamento, informe obrigatoriamente o motivo real (mínimo 5 caracteres) para registro de segurança e auditoria.",
        });
      }
      const lat = Number.isFinite(Number(req.body?.lat)) ? Number(req.body.lat) : undefined;
      const lng = Number.isFinite(Number(req.body?.lng)) ? Number(req.body.lng) : undefined;
      srv.ledger.recordEarlyTerminationAudit?.({
        driverId: session.driverId,
        bookingId,
        reason: rawReason,
        lat,
        lng,
        nowIso,
      });
    }

    const reason = (rawReason || "driver_requested").slice(0, 240);
    const result = await executeSafeCancellation({
      srv,
      bookingId,
      actor: "driver",
      reason,
      cancelledAtIso: nowIso,
    });

    if (!result.ok) {
      return res.status(result.httpStatus).json({ code: result.code, error: result.error });
    }
    return res.json({ ok: true, response: result.receipt });
  });

  // In-Ride Private Chat (Driver Side)
  app.get("/api/me/bookings/:bookingId/chat", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });
    const bookingId = String(req.params.bookingId ?? "").trim();
    const slot = srv.ledger.getBookingById(session.driverId, bookingId);
    const settlement = srv.ledger.getBookingSettlement(session.driverId, bookingId);
    if (!slot && !settlement) {
      return res.status(404).json({ error: "Reserva não encontrada." });
    }
    return res.json({
      bookingId,
      messages: rideChat.listMessages(session.driverId, bookingId, 100),
    });
  });

  app.post("/api/me/bookings/:bookingId/chat", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `chat:drv:${session.driverId}`;
    const rate = chatRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas mensagens enviadas em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    chatRateLimiter.recordFailure(rateKey);

    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });
    const bookingId = String(req.params.bookingId ?? "").trim();
    const slot = srv.ledger.getBookingById(session.driverId, bookingId);
    const settlement = srv.ledger.getBookingSettlement(session.driverId, bookingId);
    if (!slot && !settlement) {
      return res.status(404).json({ error: "Reserva não encontrada." });
    }
    if (settlement?.rideStatus === "CANCELLED") {
      return res.status(409).json({ error: "O chat foi encerrado porque esta corrida foi cancelada." });
    }
    if (settlement?.rideStatus === "COMPLETED" && settlement.completedAtIso) {
      const elapsedAfterComplete = nowFn().getTime() - Date.parse(settlement.completedAtIso);
      if (Number.isFinite(elapsedAfterComplete) && elapsedAfterComplete > 24 * 3600_000) {
        return res.status(409).json({ error: "O chat foi encerrado após 24h da conclusão da corrida." });
      }
    }
    const text = String(req.body?.text ?? "").trim();
    if (!text) {
      return res.status(400).json({ error: "Digite uma mensagem para enviar." });
    }
    let message;
    try {
      message = rideChat.postMessage({
        bookingId,
        driverId: session.driverId,
        passengerId: settlement?.passengerId ?? slot?.passengerId,
        senderRole: "driver",
        senderName: srv.policy.displayName,
        body: text,
        nowIso: nowFn().toISOString(),
      });
    } catch (err) {
      return res.status(409).json({ error: err instanceof Error ? err.message : "Erro ao enviar mensagem." });
    }
    pushBookingChatEvent(session.driverId, bookingId, message);
    void liveNotifications.publish({
      ownerType: "passenger_booking",
      ownerId: `${session.driverId}:${bookingId}`,
      category: "chat_message",
      title: `💬 Mensagem de ${srv.policy.displayName}`,
      body: text.slice(0, 180),
      url: `/book/${encodeURIComponent(session.driverId)}`,
      pushTag: `chat-${bookingId}`,
      metadata: { bookingId, driverId: session.driverId },
    });
    return res.status(201).json({ ok: true, message });
  });

  // Wave 13: MSN-style "Chamar Atenção" (Nudge) from Driver -> Passenger
  app.post("/api/me/bookings/:bookingId/nudge", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    const bookingId = String(req.params.bookingId ?? "").trim();
    const rateKey = `nudge:drv:${session.driverId}:${bookingId}`;
    const rate = nudgeRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Aguarde ${rate.retryAfterSeconds}s antes de chamar atenção novamente.`,
      });
    }
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });
    const slot = srv.ledger.getBookingById(session.driverId, bookingId);
    const settlement = srv.ledger.getBookingSettlement(session.driverId, bookingId);
    if (!slot && !settlement) {
      return res.status(404).json({ error: "Reserva não encontrada." });
    }
    if (settlement?.rideStatus === "COMPLETED" || settlement?.rideStatus === "CANCELLED") {
      return res.status(409).json({
        error: "Não é possível enviar 'Chamar Atenção' para uma corrida já concluída ou cancelada.",
      });
    }
    nudgeRateLimiter.recordFailure(rateKey);

    const nowIso = nowFn().toISOString();
    const note =
      typeof req.body?.message === "string" && req.body.message.trim()
        ? req.body.message.trim().slice(0, 120)
        : "chamou sua atenção na corrida!";
    let chatMsg: ReturnType<RideChatService["postMessage"]> | null = null;
    try {
      chatMsg = rideChat.postMessage({
        bookingId,
        driverId: session.driverId,
        passengerId: settlement?.passengerId ?? slot?.passengerId,
        senderRole: "system",
        senderName: srv.policy.displayName,
        body: `👋 ${srv.policy.displayName} ${note}`,
        nowIso,
      });
      pushBookingChatEvent(session.driverId, bookingId, chatMsg);
    } catch {
      // Keep nudge delivery functional even if chat reached the 200-message cap
    }
    pushBookingNudgeEvent(session.driverId, bookingId, {
      fromRole: "driver",
      fromName: srv.policy.displayName,
      message: note,
      createdAtIso: nowIso,
    });
    const pushed = await liveNotifications.publish({
      ownerType: "passenger_booking",
      ownerId: `${session.driverId}:${bookingId}`,
      category: "nudge",
      title: `👋 ${srv.policy.displayName} chamou sua atenção!`,
      body: `${note} (Corrida ${bookingId})`,
      url: `/book/${encodeURIComponent(session.driverId)}`,
      nudge: true,
      pushTag: `nudge-${bookingId}`,
      metadata: { bookingId, driverId: session.driverId, fromRole: "driver" },
    });
    return res.json({ ok: true, nudgeSent: true, pushSent: pushed.pushSent, message: chatMsg });
  });

  // Wave 13: Public VAPID key + Driver Live Central Feed & Web Push Subscriptions
  app.get("/api/public/push/vapid-key", (_req, res) => {
    return res.json({
      enabled: true,
      publicKey: liveNotifications.getVapidPublicKey(),
    });
  });

  app.get("/api/me/live-feed", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const limit = Number(req.query.limit ?? 80);
    return res.json({
      ok: true,
      driverId: session.driverId,
      onlineState: auth.getDriverOnlineState(session.driverId),
      pushSubscriptionsCount: liveNotifications.listPushSubscriptions("driver", session.driverId).length,
      vapidPublicKey: liveNotifications.getVapidPublicKey(),
      logs: liveNotifications.listLogs("driver", session.driverId, Number.isFinite(limit) ? limit : 80),
    });
  });

  app.get("/api/me/live-feed/stream", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    let bucket = liveFeedSseClients.get(session.driverId);
    if (!bucket) {
      bucket = new Set();
      liveFeedSseClients.set(session.driverId, bucket);
    }
    if (bucket.size >= 5) {
      return res.status(429).json({
        error: "Muitas abas simultâneas conectadas à Central Ao Vivo. Feche uma aba e tente novamente.",
      });
    }

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();
    bucket.add(res);

    let cleaned = false;
    let keepAlive: ReturnType<typeof setInterval> | undefined;
    let unsubscribe: (() => void) | undefined;
    const cleanup = () => {
      if (cleaned) return;
      cleaned = true;
      if (keepAlive) clearInterval(keepAlive);
      unsubscribe?.();
      const b = liveFeedSseClients.get(session.driverId);
      if (b) {
        b.delete(res);
        if (b.size === 0) liveFeedSseClients.delete(session.driverId);
      }
    };

    safeWriteSse(
      res,
      `data: ${JSON.stringify({
        type: "snapshot",
        onlineState: auth.getDriverOnlineState(session.driverId),
        pushSubscriptionsCount: liveNotifications.listPushSubscriptions("driver", session.driverId).length,
        logs: liveNotifications.listLogs("driver", session.driverId, 50),
      })}\n\n`,
      cleanup,
    );

    unsubscribe = liveNotifications.subscribeLiveFeed("driver", session.driverId, (record) => {
      safeWriteSse(
        res,
        `data: ${JSON.stringify({
          type: record.nudge ? "nudge" : "log",
          record,
          onlineState: auth.getDriverOnlineState(session.driverId),
        })}\n\n`,
        cleanup,
      );
    });

    keepAlive = setInterval(() => {
      safeWriteSse(res, `: ping\n\n`, cleanup);
    }, 25_000);
    keepAlive.unref();

    req.on("close", cleanup);
    res.on("close", cleanup);
  });

  app.post("/api/me/push/subscribe", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `pushsub:drv:${session.driverId}`;
    const rate = pushSubRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas inscrições Web Push em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    pushSubRateLimiter.recordFailure(rateKey);

    const sub = req.body?.subscription ?? req.body;
    if (!sub || typeof sub.endpoint !== "string" || !sub.keys) {
      return res.status(400).json({ error: "Inscrição Web Push inválida (endpoint e keys obrigatórios)." });
    }
    try {
      const saved = await liveNotifications.savePushSubscription({
        ownerType: "driver",
        ownerId: session.driverId,
        subscription: {
          endpoint: sub.endpoint,
          keys: {
            p256dh: String(sub.keys.p256dh ?? ""),
            auth: String(sub.keys.auth ?? ""),
          },
        },
        userAgent: typeof req.headers["user-agent"] === "string" ? req.headers["user-agent"] : undefined,
      });
      return res.status(201).json({
        ok: true,
        subId: saved.subId,
        pushSubscriptionsCount: liveNotifications.listPushSubscriptions("driver", session.driverId).length,
      });
    } catch (err) {
      return res.status(400).json({
        error: err instanceof Error ? err.message : "Falha ao salvar inscrição Web Push.",
      });
    }
  });

  app.post("/api/me/push/unsubscribe", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `pushunsub:drv:${session.driverId}`;
    const rate = pushSubRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas operações Web Push em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    pushSubRateLimiter.recordFailure(rateKey);

    const endpoint = typeof req.body?.endpoint === "string" ? req.body.endpoint.trim() : undefined;
    const removed = liveNotifications.removePushSubscription("driver", session.driverId, endpoint);
    return res.json({
      ok: true,
      removed,
      pushSubscriptionsCount: liveNotifications.listPushSubscriptions("driver", session.driverId).length,
    });
  });

  app.post("/api/me/push/test", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `push-test:${session.driverId}`;
    const rate = alertTestRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Aguarde ${rate.retryAfterSeconds}s antes de enviar outro teste de notificação.`,
      });
    }
    alertTestRateLimiter.recordFailure(rateKey);
    const result = await liveNotifications.publish({
      ownerType: "driver",
      ownerId: session.driverId,
      category: "nudge",
      title: "👋 Teste OpenRide — Central Ao Vivo & Push Ativos!",
      body: "Seus alertas no navegador e celular (mesmo com a aba fechada) estão funcionando perfeitamente.",
      url: "/central",
      nudge: true,
      pushTag: "openride-push-test",
    });
    return res.json({
      ok: true,
      pushSent: result.pushSent,
      pushFailed: result.pushFailed,
      record: result.record,
    });
  });

  // Driver -> Passenger Anonymous Moderated Recommendation (after ride completion)
  app.post("/api/me/bookings/:bookingId/recommendation", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const rateKey = `rec:drv:${session.driverId}`;
    const rate = recommendationRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas recomendações enviadas em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    recommendationRateLimiter.recordFailure(rateKey);

    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });
    const bookingId = String(req.params.bookingId ?? "").trim();
    const settlement = srv.ledger.getBookingSettlement(session.driverId, bookingId);
    if (!settlement) {
      return res.status(404).json({ error: "Reserva não encontrada." });
    }
    if (settlement.rideStatus !== "COMPLETED") {
      return res.status(409).json({
        error: "Recomendações só podem ser enviadas após a conclusão da corrida.",
      });
    }
    const rating = Number(req.body?.rating);
    const comment = String(req.body?.comment ?? "").trim();
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({ error: "Informe uma nota inteira entre 1 e 5 estrelas." });
    }
    if (comment.length < 4) {
      return res.status(400).json({ error: "Escreva um breve comentário (mínimo 4 caracteres)." });
    }
    const submitted = recommendations.submit({
      bookingId,
      driverId: session.driverId,
      passengerId: settlement.passengerId,
      authorRole: "driver",
      rating,
      comment,
      nowIso: nowFn().toISOString(),
    });
    if (!submitted.ok) {
      const status =
        submitted.code === "COMMENT_TOO_SHORT" || submitted.code === "INVALID_RATING" ? 400 : 409;
      return res.status(status).json({ error: submitted.error });
    }
    if (reviewerAlertEmail && emailAlertNotifier.providerName !== "disabled") {
      const mail = formatNewRecommendationAdminEmail({
        authorRole: "driver",
        targetId: settlement.passengerId,
        rating,
        comment,
        publicBaseUrl: getPublicBaseUrl(req),
      });
      void emailAlertNotifier
        .sendEmailAlert({
          toEmail: reviewerAlertEmail,
          subject: mail.subject,
          text: mail.text,
          html: mail.html,
          priority: "transactional",
        })
        .catch(() => {});
    }
    return res.status(201).json({
      ok: true,
      recommendationId: submitted.record.recId,
      status: submitted.record.status,
      message:
        "Recomendação anônima enviada com sucesso! Ela ficará aguardando aprovação de um administrador antes de ser publicada.",
    });
  });

  app.post("/api/me/bookings/:bookingId/retry-refund", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

    const bookingId = String(req.params.bookingId);
    const settlement = srv.ledger.getBookingSettlement(session.driverId, bookingId);
    if (!settlement) {
      return res.status(404).json({ error: "Reserva não encontrada." });
    }
    if (settlement.rideStatus === "COMPLETED") {
      return res.status(409).json({
        code: "BOOKING_ALREADY_COMPLETED",
        error: "Estorno bloqueado por segurança: corrida já concluída.",
      });
    }
    if (
      settlement.paymentStatus !== "refund_pending" ||
      !settlement.endToEndId ||
      !settlement.refundId ||
      settlement.refundedCents <= 0
    ) {
      return res.status(409).json({
        error: `Esta reserva não possui estorno pendente (status atual: ${settlement.paymentStatus}).`,
      });
    }

    const retryRes = await paymentAdapter.refundPixPayment({
      providerDriverId: session.driverId,
      bookingId,
      endToEndId: settlement.endToEndId,
      refundId: settlement.refundId,
      amountCents: settlement.refundedCents,
      reason: settlement.cancelReason ?? "retry_refund",
    });

    if (!retryRes.ok) {
      return res.status(502).json({ code: retryRes.code, error: retryRes.reason });
    }

    const updated = srv.ledger.completeBookingRefund({
      driverId: session.driverId,
      bookingId,
      status: "refunded",
      refundId: settlement.refundId,
      refundedCents: settlement.refundedCents,
      note: `Estorno Pix BCB reprocessado com sucesso (${retryRes.providerReference}).`,
    });

    return res.json({
      ok: true,
      refund: retryRes,
      settlement: updated ? { ...updated, cancelTokenHash: undefined } : undefined,
    });
  });

  app.get("/api/me/gps/status", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    return res.json({
      ok: true,
      ...auth.getDriverOnlineState(session.driverId),
    });
  });

  // Authenticated Live GPS Broadcast for the logged-in verified driver (anti-spoofing + auto-syncs active rides!)
  app.post("/api/me/gps", requireOwnDriverSession, async (req, res) => {
    const session = getDriverSession(req);
    const gpsRateKey = `gps:${session.driverId}`;
    const gpsRate = driverGpsRateLimiter.check(gpsRateKey);
    if (!gpsRate.allowed) {
      res.setHeader("Retry-After", String(gpsRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas atualizações de GPS em sequência. Aguarde ${gpsRate.retryAfterSeconds}s.`,
      });
    }
    driverGpsRateLimiter.recordFailure(gpsRateKey);

    await enforceAllApprovedCnhValidity();
    const srv = drivers.get(session.driverId);
    if (!srv) {
      const v = auth.getVerificationRecord(session.driverId);
      const nowMs = nowFn().getTime();
      const isCnhExpired = v?.status === "SUSPENDED" && Boolean(v.cnhExpiresAtIso && Date.parse(v.cnhExpiresAtIso) <= nowMs);
      const isCrlvExpired = v?.status === "SUSPENDED" && Boolean(v.crlvExpiresAtIso && Date.parse(v.crlvExpiresAtIso) <= nowMs);
      return res.status(403).json({
        code: isCnhExpired ? "DRIVER_CNH_EXPIRED" : isCrlvExpired ? "DRIVER_CRLV_EXPIRED" : "DRIVER_NOT_VERIFIED",
        error: isCnhExpired
          ? "Sua CNH venceu e o perfil foi suspenso. Reenvie a CNH renovada (e CRLV-e em dia) para ficar online."
          : isCrlvExpired
            ? "O CRLV-e do seu veículo venceu e o perfil foi suspenso. Reenvie a documentação atualizada para ficar online."
            : "Seu perfil precisa estar aprovado na verificação CNH + EAR e CRLV-e antes de ficar online no mapa.",
      });
    }

    const lat = Number(req.body?.lat);
    const lng = Number(req.body?.lng);
    if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) {
      return res.status(400).json({ error: "Coordenadas lat/lng inválidas." });
    }

    const rawSpeed = Number(req.body?.speedKmh);
    const speedKmh = Number.isFinite(rawSpeed) ? Math.max(0, Math.min(160, rawSpeed)) : 0;
    const rawHeading = Number(req.body?.headingDeg);
    const headingDeg = Number.isFinite(rawHeading)
      ? ((rawHeading % 360) + 360) % 360
      : 0;

    const nowIso = nowFn().toISOString();
    const wasOnlineBefore = auth.getDriverOnlineState(session.driverId).online;
    driverLastKnownCoords.set(session.driverId, { lat, lng, updatedAtMs: nowFn().getTime() });
    const onlineState = auth.setDriverOnlineState(session.driverId, {
      online: true,
      lat,
      lng,
      nowIso,
    });
    if (!wasOnlineBefore) {
      void liveNotifications.publish({
        ownerType: "driver",
        ownerId: session.driverId,
        category: "status_online",
        title: "🟢 Você ficou Online (Turno Ativo)",
        body: "Turno online ativado com GPS. Você permanecerá Online mesmo se fechar a aba — só sai ao clicar em 'Ficar Offline' ou sair da conta.",
        url: "/central",
        badge: "ONLINE",
        sendWebPush: false,
      });
    }
    if (auth.getFinanceCloudSyncEnabled(session.driverId)) {
      try {
        getOrCreateDriverFinanceStore(session.driverId).touchWorkSessionFromGps(
          session.driverId,
          nowIso,
        );
      } catch {
        // Never block live GPS telemetry
      }
    }

    // Auto-sync any active ride (EN_ROUTE_PICKUP / IN_PROGRESS) for this driver so passenger sees live movement!
    const activeTrackings = srv.ledger
      .listBookingTrackings(session.driverId)
      .filter((t) => t.liveStatus === "EN_ROUTE_PICKUP" || t.liveStatus === "IN_PROGRESS");

    const updatedBookingIds: string[] = [];
    for (const trk of activeTrackings) {
      srv.ledger.upsertBookingTracking({
        bookingId: trk.bookingId,
        driverId: session.driverId,
        liveStatus: trk.liveStatus,
        driverLat: lat,
        driverLng: lng,
        driverSpeedKmh: speedKmh,
      });
      pushBookingTrackingUpdate(session.driverId, trk.bookingId);
      updatedBookingIds.push(trk.bookingId);
    }

    const requestedStatus = req.body?.status === "on_trip" ? "on_trip" : "available";
    const effectiveStatus = updatedBookingIds.length > 0 ? "on_trip" : requestedStatus;
    const directEphemeralId = `drv-live-${session.driverId}`;

    let vehicle;
    if (effectiveStatus === "on_trip") {
      // LGPD privacy: while on a ride, keep EXACT coordinates only in private booking_live_tracking;
      // on the public /map snapshot, hide bookableDriverId and snap to the H3 Res-9 cell center!
      telemetry.removeVehicle(directEphemeralId);
      const hourKey = nowFn().toISOString().slice(0, 13);
      const tripHash = crypto
        .createHash("sha256")
        .update(`${session.driverId}:${hourKey}`)
        .digest("hex")
        .slice(0, 10);
      const tripEphemeralId = `eph-trip-${tripHash}`;
      const snapped = snapToH3Center(lat, lng);
      trackDriverEphemeralId(session.driverId, tripEphemeralId);
      vehicle = telemetry.ingestPing({
        ephemeralId: tripEphemeralId,
        lat: snapped.lat,
        lng: snapped.lng,
        speedKmh,
        headingDeg,
        status: "on_trip",
        vehicleClass: srv.policy.vehicleClass,
      });
    } else {
      const trackedIds = driverLiveEphemeralIds.get(session.driverId);
      if (trackedIds) {
        for (const id of trackedIds) {
          if (id !== directEphemeralId) telemetry.removeVehicle(id);
        }
      }
      trackDriverEphemeralId(session.driverId, directEphemeralId);
      vehicle = telemetry.ingestPing({
        ephemeralId: directEphemeralId,
        lat,
        lng,
        speedKmh,
        headingDeg,
        status: "available",
        vehicleClass: srv.policy.vehicleClass,
        bookableDriverId: session.driverId,
      });
    }
    broadcastTelemetrySnapshot();
    void dispatchPendingOpenRidesForDriver(session.driverId, { ignoreCooldown: false });

    return res.json({
      ok: true,
      online: true,
      onlineState,
      vehicle,
      syncedActiveBookings: updatedBookingIds,
    });
  });

  app.post("/api/me/gps/offline", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const wasOnline = auth.getDriverOnlineState(session.driverId).online;
    driverLastKnownCoords.delete(session.driverId);
    auth.setDriverOnlineState(session.driverId, { online: false });
    if (wasOnline) {
      void liveNotifications.publish({
        ownerType: "driver",
        ownerId: session.driverId,
        category: "status_offline",
        title: "⏹ Você ficou Offline",
        body: "Turno encerrado manualmente e localização removida do Mapa Vivo.",
        url: "/central",
        badge: "OFFLINE",
        sendWebPush: false,
      });
    }
    if (auth.getFinanceCloudSyncEnabled(session.driverId)) {
      try {
        getOrCreateDriverFinanceStore(session.driverId).closeActiveWorkSession(
          session.driverId,
          nowFn().toISOString(),
        );
      } catch {
        // Never block offline toggle
      }
    }
    let removed = telemetry.removeVehicle(`drv-live-${session.driverId}`);
    const trackedIds = driverLiveEphemeralIds.get(session.driverId);
    if (trackedIds) {
      for (const id of trackedIds) {
        if (telemetry.removeVehicle(id)) removed = true;
      }
      driverLiveEphemeralIds.delete(session.driverId);
    }
    if (removed) {
      broadcastTelemetrySnapshot();
    }
    return res.json({ ok: true, online: false, removed });
  });

  app.delete("/api/me/block/:slotId", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });
    const removed = srv.ledger.removeManualBlock(session.driverId, String(req.params.slotId));
    if (!removed) {
      return res.status(404).json({ error: "Bloqueio manual não encontrado." });
    }
    return res.json({ ok: true });
  });

  app.post("/api/me/block", requireOwnDriverSession, (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });
    try {
      const result = srv.ledger.blockSlot({
        driverId: session.driverId,
        startAtIso: String(req.body?.startAtIso ?? ""),
        endAtIso: String(req.body?.endAtIso ?? ""),
        reason: req.body?.reason ? String(req.body.reason) : "bloqueio_manual",
      });
      return res.status(result.ok ? 200 : 409).json(result);
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get("/api/me/events", requireOwnDriverSession, (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const driverId = session.driverId;

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders();

    let bucket = driverAlertClients.get(driverId);
    if (!bucket) {
      bucket = new Set();
      driverAlertClients.set(driverId, bucket);
    }
    bucket.add(res);

    res.write(
      `data: ${JSON.stringify({
        timestampIso: new Date().toISOString(),
        agentId: driverId,
        phase: "discovery",
        summary: "Central de notificações privada conectada via Cookie HttpOnly (SSE).",
      })}\n\n`,
    );

    req.on("close", () => {
      bucket?.delete(res);
    });
  });

  // ------------------------------------------------------------------
  // Telemetry & Road Corridor Intelligence API
  // ------------------------------------------------------------------
  app.get("/api/telemetry/snapshot", (_req, res) => {
    res.json({
      mode,
      simulatorRunning: fleetSimulator.isRunning(),
      ...telemetry.getSnapshot(),
    });
  });

  app.get("/api/telemetry/point", (req, res) => {
    const lat = Number(req.query.lat);
    const lng = Number(req.query.lng);
    const heading = req.query.heading !== undefined ? Number(req.query.heading) : undefined;
    const rawRings = req.query.radiusRings !== undefined ? Number(req.query.radiusRings) : undefined;
    const radiusRings =
      rawRings !== undefined && Number.isFinite(rawRings)
        ? Math.max(1, Math.min(5, Math.round(rawRings)))
        : 2;
    if (!Number.isFinite(lat) || !Number.isFinite(lng)) {
      return res.status(400).json({ error: "lat and lng query parameters are required numbers" });
    }
    return res.json(telemetry.queryPointIntelligence({ lat, lng }, heading, radiusRings));
  });

  const telemetrySseByIp = new Map<string, number>();
  const MAX_GLOBAL_TELEMETRY_SSE = 250;
  const MAX_PER_IP_TELEMETRY_SSE = 4;

  app.post("/api/telemetry/ping", (req, res) => {
    // Viral/DoS defense: in real mode, disallow anonymous pings from exhausting maxActivePings=2000
    // (real drivers publish authenticated GPS via /api/me/gps).
    if (mode === "real") {
      const driverSess = resolveSessionDriver(req);
      const isAuthorized =
        Boolean(driverSess) ||
        auth.verifyReviewerSessionFromCookieHeader(req.headers.cookie) ||
        isLegacyDevAdminToken(req);
      if (!isAuthorized) {
        return res.status(401).json({
          code: "TELEMETRY_AUTH_REQUIRED",
          error: "Telemetria anônima desabilitada em modo real. Motoristas autenticados usam /api/me/gps.",
        });
      }
    }
    const pingKey = `ping:${getClientIp(req)}`;
    const rateCheck = telemetryPingRateLimiter.check(pingKey);
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitos pings de telemetria. Tente novamente em ${rateCheck.retryAfterSeconds}s.`,
      });
    }
    telemetryPingRateLimiter.recordFailure(pingKey);
    try {
      const payload =
        mode === "real" && req.body && typeof req.body === "object"
          ? { ...(req.body as Record<string, unknown>), bookableDriverId: undefined }
          : req.body;
      const view = telemetry.ingestPing(payload);
      return res.json({ ok: true, vehicle: view });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const status = message.includes("capacity exceeded") ? 429 : 400;
      return res.status(status).json({ error: message });
    }
  });

  app.post("/api/telemetry/sim/toggle", (_req, res) => {
    if (mode === "real") {
      return res.status(403).json({
        error: "Simulador de frota fictícia desabilitado em OPENRIDE_MODE=real.",
        simulatorRunning: false,
      });
    }
    if (fleetSimulator.isRunning()) {
      fleetSimulator.stop();
    } else {
      fleetSimulator.start(1500);
    }
    return res.json({ ok: true, simulatorRunning: fleetSimulator.isRunning() });
  });

  app.get("/api/telemetry/stream", (req, res) => {
    const ip = getClientIp(req);
    if (telemetrySseClients.size >= MAX_GLOBAL_TELEMETRY_SSE) {
      return res.status(503).json({
        error: "Limite temporário de conexões ao vivo no mapa atingido. Tente novamente em instantes.",
      });
    }
    const perIpCount = telemetrySseByIp.get(ip) ?? 0;
    if (perIpCount >= MAX_PER_IP_TELEMETRY_SSE) {
      return res.status(429).json({
        error: "Muitas abas do mapa abertas simultaneamente neste dispositivo.",
      });
    }
    telemetrySseByIp.set(ip, perIpCount + 1);

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders();

    telemetrySseClients.add(res);
    const cleanup = () => {
      if (telemetrySseClients.delete(res)) {
        const cur = telemetrySseByIp.get(ip) ?? 1;
        if (cur <= 1) telemetrySseByIp.delete(ip);
        else telemetrySseByIp.set(ip, cur - 1);
      }
    };
    safeWriteSse(res, `data: ${JSON.stringify({ mode, ...telemetry.getSnapshot() })}\n\n`, cleanup);
    req.on("close", cleanup);
  });

  // ------------------------------------------------------------------
  // Federated A2A Directory API
  // ------------------------------------------------------------------
  app.get("/api/directory/discover", async (req, res) => {
    await enforceAllApprovedCnhValidity();
    const lat = req.query.lat !== undefined ? Number(req.query.lat) : undefined;
    const lng = req.query.lng !== undefined ? Number(req.query.lng) : undefined;
    const radiusRings =
      req.query.radiusRings !== undefined ? Number(req.query.radiusRings) : undefined;
    const vehicleClass =
      typeof req.query.vehicleClass === "string" &&
      ["sedan", "suv", "executive", "van"].includes(req.query.vehicleClass)
        ? (req.query.vehicleClass as VehicleClass)
        : undefined;

    const agents = directory.discover({
      city: typeof req.query.city === "string" ? req.query.city : undefined,
      state: typeof req.query.state === "string" ? req.query.state : undefined,
      zone: typeof req.query.zone === "string" ? req.query.zone : undefined,
      vehicleClass,
      lat: Number.isFinite(lat) ? lat : undefined,
      lng: Number.isFinite(lng) ? lng : undefined,
      radiusRings: Number.isFinite(radiusRings) ? radiusRings : undefined,
    });

    res.json({
      mode,
      nodeId: directory.nodeId,
      peerDirectories: directory.listPeerDirectories(),
      agents,
    });
  });

  app.post("/api/directory/register", async (req, res) => {
    if (
      mode === "real" &&
      !auth.verifyReviewerSessionFromCookieHeader(req.headers.cookie) &&
      !isLegacyDevAdminToken(req)
    ) {
      return res.status(401).json({
        error: "Acesso restrito ao operador autorizado (/admin/verificacao) em modo real.",
      });
    }
    try {
      const targetUrl = String(req.body?.url ?? "");
      await assertSafeAgentUrlWithDns(targetUrl, { allowLoopback: mode !== "real" });
      const record = await directory.registerAgent({
        url: targetUrl,
        baseLocation: req.body?.baseLocation,
        ttlSeconds: req.body?.ttlSeconds ? Number(req.body.ttlSeconds) : undefined,
      });
      return res.status(201).json({ ok: true, agent: record });
    } catch (err) {
      const status = err instanceof SsrfBlockedError ? 403 : 422;
      return res.status(status).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post("/api/directory/sync", async (req, res) => {
    if (
      mode === "real" &&
      !auth.verifyReviewerSessionFromCookieHeader(req.headers.cookie) &&
      !isLegacyDevAdminToken(req)
    ) {
      return res.status(401).json({
        error: "Acesso restrito ao operador autorizado (/admin/verificacao) em modo real.",
      });
    }
    try {
      const peerDirectoryUrl = String(req.body?.peerDirectoryUrl ?? "");
      await assertSafeAgentUrlWithDns(peerDirectoryUrl, { allowLoopback: mode !== "real" });
      const result = await directory.syncFromPeerDirectory(peerDirectoryUrl);
      return res.json({ ok: true, ...result });
    } catch (err) {
      const status = err instanceof SsrfBlockedError ? 403 : 502;
      return res.status(status).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // ------------------------------------------------------------------
  // Public Passenger Discovery, Keyless Brazil Geocoding & AP2 Booking API
  // ------------------------------------------------------------------
  app.get("/api/public/geocode", async (req, res) => {
    const geoKey = `geo:${getClientIp(req)}`;
    const geoRate = publicGeocodeRateLimiter.check(geoKey);
    if (!geoRate.allowed) {
      res.setHeader("Retry-After", String(geoRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas buscas de endereço em sequência. Aguarde ${geoRate.retryAfterSeconds}s.`,
      });
    }
    publicGeocodeRateLimiter.recordFailure(geoKey);
    const q = String(req.query.q ?? "").trim().slice(0, 200);
    if (q.length < 2) {
      return res.json({ places: [], providerUsed: "none", cached: false, attribution: null });
    }
    const result = await guardedGeocoder.searchWithMeta(q, 5);
    return res.json({
      places: result.places,
      providerUsed: result.providerUsed,
      cached: result.cached,
      attribution: result.attribution,
    });
  });

  app.get("/api/public/route-preview", async (req, res) => {
    const routeKey = `route:${getClientIp(req)}`;
    const routeRate = publicRouteRateLimiter.check(routeKey);
    if (!routeRate.allowed) {
      res.setHeader("Retry-After", String(routeRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas consultas de rota em sequência. Aguarde ${routeRate.retryAfterSeconds}s.`,
      });
    }
    publicRouteRateLimiter.recordFailure(routeKey);
    const fromLat = Number(req.query.fromLat);
    const fromLng = Number(req.query.fromLng);
    const toLat = Number(req.query.toLat);
    const toLng = Number(req.query.toLng);

    if (
      !Number.isFinite(fromLat) ||
      !Number.isFinite(fromLng) ||
      !Number.isFinite(toLat) ||
      !Number.isFinite(toLng) ||
      Math.abs(fromLat) > 90 ||
      Math.abs(toLat) > 90 ||
      Math.abs(fromLng) > 180 ||
      Math.abs(toLng) > 180
    ) {
      return res.status(400).json({ error: "Coordenadas de origem e destino inválidas." });
    }

    const preview = await routePreviewService.previewRoute({
      fromLat,
      fromLng,
      toLat,
      toLng,
    });
    return res.json(preview);
  });

  app.get("/api/me/open-requests", requireOwnDriverSession, async (req, res) => {
    await enforceAllApprovedCnhValidity();
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) {
      return res.status(403).json({
        error: "Seu cadastro precisa estar verificado (CNH + EAR aprovada) para acessar o Mural de Pedidos Abertos.",
      });
    }
    const nowMs = nowFn().getTime();
    const nowIso = new Date(nowMs).toISOString();
    const alertPrefs = auth.getDriverAlertPrefs(session.driverId);
    const resolvedAnchor =
      resolveDriverDispatchAnchor({
        baseLocation: {
          lat: srv.policy.baseLocation.lat,
          lng: srv.policy.baseLocation.lng,
          zoneLabel: srv.policy.serviceArea.city,
        },
        liveGps: getLiveDriverCoords(session.driverId),
        activeRide: findActiveRideForDriver(srv),
        allowBaseFallback: true,
        nowMs,
      }) ?? {
        lat: srv.policy.baseLocation.lat,
        lng: srv.policy.baseLocation.lng,
        source: "base_location" as const,
        label: srv.policy.serviceArea.city,
      };

    const openRequests = openRideBoard.listOpenRequestsForDriver(session.driverId, nowIso).map((r) => {
      const deadheadKm = Number(haversineKm(resolvedAnchor, r.pickup).toFixed(2));
      const prof = calculateProfitability(
        {
          tripKm: Math.max(0.5, r.estimatedDistanceKm),
          tripMinutes: Math.max(1, r.estimatedDurationMin),
          deadheadKm,
        },
        srv.policy,
      );
      const driverMinFloorCents = Math.max(
        srv.policy.minFareCents,
        prof.operatingCostCents + Math.ceil(prof.totalKm * srv.policy.minNetPerKmCents),
      );
      const belowFloor = r.maxPriceCents < driverMinFloorCents;
      const floorWarning = belowFloor
        ? `Abaixo do seu piso estimado (R$ ${(driverMinFloorCents / 100).toFixed(2).replace(".", ",")}) considerando ${deadheadKm.toFixed(1)} km até o embarque — você pode aceitar mesmo assim.`
        : undefined;
      const hasScheduleConflict = !srv.ledger.isAvailable(
        srv.driverId,
        r.scheduledAtIso,
        r.estimatedEndAtIso,
        nowIso,
      );
      // SEC-C1: Mask real passengerId on the open board before a driver claims/accepts the ride
      const maskedPassengerId = `anon_${crypto
        .createHash("sha256")
        .update(`${r.requestId}:${r.passengerId}`)
        .digest("hex")
        .slice(0, 8)}`;
      return {
        ...r,
        passengerId: maskedPassengerId,
        deadheadKm,
        anchorSource: resolvedAnchor.source,
        anchorLabel: resolvedAnchor.label,
        withinAlertRadius: deadheadKm <= alertPrefs.alertRadiusKm,
        driverMinFloorCents,
        belowFloor,
        floorWarning,
        hasScheduleConflict,
      };
    });
    return res.json({
      openRequests,
      anchor: resolvedAnchor,
      alertRadiusKm: alertPrefs.alertRadiusKm,
    });
  });

  app.post("/api/me/open-requests/:requestId/accept", requireOwnDriverSession, async (req, res) => {
    await enforceAllApprovedCnhValidity();
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) {
      return res.status(403).json({
        error: "Seu cadastro precisa estar verificado (CNH + EAR aprovada) para aceitar pedidos abertos.",
      });
    }
    const requestId = String(req.params.requestId ?? "").trim();
    const acceptedFareCents = Number(req.body?.acceptedFareCents);
    if (!Number.isSafeInteger(acceptedFareCents) || acceptedFareCents <= 0) {
      return res.status(400).json({ error: "Informe acceptedFareCents válido (inteiro em centavos)." });
    }

    const nowIso = nowFn().toISOString();
    const claim = openRideBoard.beginClaim(requestId, srv.driverId, acceptedFareCents, nowIso);
    if (!claim.ok) {
      const status =
        claim.code === "NOT_FOUND"
          ? 404
          : claim.code === "FORBIDDEN_DIRECT_TARGET"
            ? 403
            : claim.code === "PRICE_OUT_OF_RANGE"
              ? 400
              : 409;
      return res.status(status).json({ error: claim.reason, code: claim.code });
    }

    const r = claim.request;
    const bookingId = `bk_${srv.driverId}_${crypto.randomBytes(16).toString("hex")}`;
    const quoteId = `q_open_${r.requestId}`;
    const idempotencyKey = `idem_open_${r.requestId}_${srv.driverId}`;

    const holdRes = srv.ledger.holdSlot(
      {
        driverId: srv.driverId,
        passengerId: r.passengerId,
        quoteId,
        requestId: r.requestId,
        startAtIso: r.scheduledAtIso,
        endAtIso: r.estimatedEndAtIso,
        fareCents: acceptedFareCents,
        ttlSeconds: 120,
        maxActiveHoldsPerPassenger: 10,
      },
      nowIso,
    );
    if (!holdRes.ok) {
      openRideBoard.revertClaim(r.requestId, srv.driverId, nowIso);
      return res.status(409).json({
        error: `Conflito na sua agenda: ${holdRes.reason}`,
        code: holdRes.code,
      });
    }

    const confirmRes = srv.ledger.confirmSlot(
      {
        driverId: srv.driverId,
        passengerId: r.passengerId,
        quoteId,
        requestId: r.requestId,
        idempotencyKey,
        startAtIso: r.scheduledAtIso,
        endAtIso: r.estimatedEndAtIso,
        fareCents: acceptedFareCents,
        bookingId,
      },
      nowIso,
    );
    if (!confirmRes.ok) {
      srv.ledger.releaseHold(srv.driverId, quoteId);
      openRideBoard.revertClaim(r.requestId, srv.driverId, nowIso);
      return res.status(409).json({
        error: `Não foi possível confirmar o horário na sua agenda: ${confirmRes.reason}`,
        code: confirmRes.code,
      });
    }

    let settlement: Awaited<ReturnType<typeof paymentAdapter.prepareSettlement>>;
    let pixQrSvgDataUri: string | undefined;
    let passengerCancelToken: string;
    let receipt: RideBookingReceipt;
    let navigationLinks: ReturnType<typeof buildRideNavigationLinks>;
    let confirmedBooking: {
      response: RideBookingReceipt;
      whatsappShareText: string;
      passengerCancelToken: string;
      cancellationPolicySummary: string;
      pixQrSvgDataUri?: string;
      navigationLinks: ReturnType<typeof buildRideNavigationLinks>;
      driverVehicle?: {
        model?: string;
        color?: string;
        plate?: string;
        year?: number;
        features?: VehicleFeatureCode[];
      };
      driverAvatarUrl?: string;
      driverCompletedRidesCount?: number;
    };
    let finalized: OpenRideRequestPublic | null = null;

    try {
      settlement = await paymentAdapter.prepareSettlement({
        bookingId,
        providerDriverId: srv.driverId,
        grossFareCents: acceptedFareCents,
        referralCreditCents: 0,
        method: "pix_on_pickup",
      });

      pixQrSvgDataUri = settlement.pixPayload
        ? await renderPixQrSvgDataUri(settlement.pixPayload)
        : undefined;
      passengerCancelToken = crypto.randomBytes(32).toString("hex");
      const cancelTokenHash = crypto.createHash("sha256").update(passengerCancelToken).digest("hex");

      const driverLocForCost = getLiveDriverCoords(srv.driverId) ?? srv.policy.baseLocation;
      const estDeadheadKm = Number(haversineKm(driverLocForCost, r.pickup).toFixed(2));
      const estOperatingCostCents = Math.round(
        (r.estimatedDistanceKm + estDeadheadKm) * srv.policy.operatingCostPerKmCents,
      );

      srv.ledger.upsertBookingSettlement({
        bookingId,
        driverId: srv.driverId,
        passengerId: r.passengerId,
        paymentMethod: settlement.method,
        paymentStatus: settlement.status,
        referenceCode: settlement.referenceCode,
        grossFareCents: acceptedFareCents,
        cancelTokenHash,
        bookedAtIso: nowIso,
        tripKm: r.estimatedDistanceKm,
        deadheadKm: estDeadheadKm,
        estimatedDurationMin: r.estimatedDurationMin,
        operatingCostCents: estOperatingCostCents,
        referralCreditCents: 0,
      });

      const driverLoc = getLiveDriverCoords(srv.driverId) ?? srv.policy.baseLocation;
      srv.ledger.upsertBookingTracking({
        bookingId,
        driverId: srv.driverId,
        liveStatus: "CONFIRMED",
        pickupLat: r.pickup.lat,
        pickupLng: r.pickup.lng,
        pickupLabel: r.pickup.zoneLabel,
        dropoffLat: r.dropoff.lat,
        dropoffLng: r.dropoff.lng,
        dropoffLabel: r.dropoff.zoneLabel,
        driverLat: driverLoc.lat,
        driverLng: driverLoc.lng,
        driverSpeedKmh: 0,
        updatedAtIso: nowIso,
      });

      receipt = {
        kind: "openride.booking_receipt",
        bookingId,
        idempotencyKey,
        quoteId,
        requestId: r.requestId,
        providerDriverId: srv.driverId,
        providerDisplayName: srv.policy.displayName,
        handoffChain: [srv.driverId],
        passengerId: r.passengerId,
        scheduledAtIso: r.scheduledAtIso,
        estimatedEndAtIso: r.estimatedEndAtIso,
        fareCents: acceptedFareCents,
        fareBrl: centsToBrl(acceptedFareCents),
        paymentSettlement: settlement,
        confirmedAtIso: nowIso,
      };

      navigationLinks = buildRideNavigationLinks(r.pickup, r.dropoff);
      const vehicleInfo = auth.getVehicleInfo(srv.driverId);
      const hasVehicle = Boolean(
        vehicleInfo.model || vehicleInfo.color || vehicleInfo.plate || vehicleInfo.year,
      );
      const driverCompletedRidesCount = srv.ledger.countCompletedRides?.(srv.driverId) ?? 0;
      const driverAvatarUrl = buildDriverAvatarUrl(srv.driverId, {
        bookingId,
        token: passengerCancelToken,
      });
      const whatsappShareText = [
        `Olá! Minha corrida avulsa via OpenRide (${bookingId}) foi aceita por ${srv.policy.displayName} para ${r.scheduledAtIso} — R$ ${centsToBrl(acceptedFareCents).toFixed(2).replace(".", ",")} (Pix direto, 0% taxa).`,
        `📍 Embarque (Maps): ${navigationLinks.pickupNavigationUrl}`,
        `🗺️ Rota completa (Maps): ${navigationLinks.fullRouteUrl}`,
      ].join("\n");
      const cancellationPolicySummary = formatCancellationPolicySummary(
        srv.policy.cancellationPolicy,
        "pix_on_pickup",
      );

      confirmedBooking = {
        response: receipt,
        whatsappShareText,
        passengerCancelToken,
        cancellationPolicySummary,
        pixQrSvgDataUri,
        navigationLinks,
        driverVehicle: hasVehicle ? vehicleInfo : undefined,
        driverAvatarUrl,
        driverCompletedRidesCount,
      };

      finalized = openRideBoard.finalizeClaim(r.requestId, srv.driverId, {
        bookingId,
        driverDisplayName: srv.policy.displayName,
        confirmedBookingPayload: confirmedBooking,
        nowIso,
      });
    } catch (acceptErr) {
      // Compensating rollback so an open request never stays orphaned in CLAIMED with booking_id = NULL
      try {
        srv.ledger.beginBookingCancellation({
          driverId: srv.driverId,
          bookingId,
          actor: "driver",
          reason: "accept_internal_error_rollback",
          policy: srv.policy.cancellationPolicy,
          cancelledAtIso: nowFn().toISOString(),
        });
      } catch {
        // Ignore rollback ledger error if slot wasn't persisted
      }
      openRideBoard.revertClaim(r.requestId, srv.driverId, nowFn().toISOString());
      return res.status(500).json({
        error:
          acceptErr instanceof Error
            ? `Falha ao finalizar aceite da corrida (reaberta automaticamente): ${acceptErr.message}`
            : "Falha interna ao finalizar aceite da corrida.",
      });
    }

    broadcastOpenRequestEvent(r.requestId, {
      type: "claimed",
      request: finalized ?? r,
      confirmedBooking,
    });
    broadcastOpenBoardChangeToDrivers(
      `Pedido aberto ${r.requestId} fechado por ${srv.policy.displayName}.`,
      { requestId: r.requestId, status: "CLAIMED" },
    );
    pushDriverAlert({
      timestampIso: nowIso,
      agentId: srv.driverId,
      phase: "booking_confirmed",
      summary: `Você aceitou a corrida avulsa ${bookingId} por R$ ${centsToBrl(acceptedFareCents).toFixed(2)} (${r.pickup.zoneLabel} → ${r.dropoff.zoneLabel}).`,
      data: { bookingId, requestId: r.requestId, acceptedFareCents, navigationLinks },
    });

    // Fire-and-forget Email & WhatsApp confirmation to driver with both Google Maps links + passenger contact!
    void notifyDriverBooking({
      driverId: srv.driverId,
      bookingId,
      passengerName: r.passengerName,
      passengerContact: claim.passengerContact,
      fareCents: acceptedFareCents,
      pickup: r.pickup,
      dropoff: r.dropoff,
      scheduledAtIso: r.scheduledAtIso,
      isPixPaid: false,
    });

    return res.json({
      ok: true,
      bookingId,
      acceptedFareCents,
      boardingCode: deriveBoardingCode(bookingId),
      passengerName: r.passengerName,
      passengerContact: claim.passengerContact,
      navigationLinks,
      booking: receipt,
    });
  });

  // Wave 9.2: Driver declines an exclusive direct proposal (passenger is notified via SSE and may promote to open board)
  app.post("/api/me/open-requests/:requestId/decline", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const srv = drivers.get(session.driverId);
    if (!srv) {
      return res.status(403).json({
        error: "Seu cadastro precisa estar verificado para gerenciar propostas diretas.",
      });
    }
    const requestId = String(req.params.requestId ?? "").trim();
    const reason = typeof req.body?.reason === "string" ? req.body.reason : undefined;
    const nowIso = nowFn().toISOString();
    const declined = openRideBoard.declineDirectRequest(requestId, srv.driverId, reason, nowIso);
    if (!declined.ok) {
      const status =
        declined.code === "NOT_FOUND"
          ? 404
          : declined.code === "FORBIDDEN_DIRECT_TARGET"
            ? 403
            : 409;
      return res.status(status).json({ error: declined.reason, code: declined.code });
    }
    broadcastOpenRequestEvent(requestId, {
      type: "declined",
      request: declined.request,
    });
    return res.json({ ok: true, request: declined.request });
  });

  app.get("/api/public/open-requests/:requestId", (req, res) => {
    const requestId = String(req.params.requestId ?? "").trim();
    const token = String(req.query.token ?? "").trim();
    const result = openRideBoard.getRequestForPassenger(requestId, token, nowFn().toISOString());
    if (result === null) {
      return res.status(404).json({ error: "Pedido aberto não encontrado." });
    }
    if (!result.authorized) {
      return res.status(403).json({ error: "Token inválido para acompanhar este pedido." });
    }
    return res.json({
      request: result.request,
      confirmedBooking: result.confirmedBooking,
    });
  });

  app.get("/api/public/open-requests/:requestId/stream", (req, res) => {
    const requestId = String(req.params.requestId ?? "").trim();
    const token = String(req.query.token ?? "").trim();
    const initial = openRideBoard.getRequestForPassenger(requestId, token, nowFn().toISOString());
    if (initial === null) {
      return res.status(404).json({ error: "Pedido aberto não encontrado." });
    }
    if (!initial.authorized) {
      return res.status(403).json({ error: "Token inválido para acompanhar este pedido." });
    }

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders();

    res.write(
      `data: ${JSON.stringify({
        type:
          initial.request.status === "CLAIMED"
            ? "claimed"
            : initial.request.status === "DECLINED"
              ? "declined"
              : "snapshot",
        request: initial.request,
        confirmedBooking: initial.confirmedBooking,
      })}\n\n`,
    );

    // Keep SSE open if CLAIMED is still mid-finalization (!confirmedBooking) so passenger gets the final payload!
    const isTerminal =
      initial.request.status === "EXPIRED" ||
      initial.request.status === "CANCELLED" ||
      (initial.request.status === "CLAIMED" && Boolean(initial.confirmedBooking));
    if (isTerminal) {
      res.end();
      return;
    }

    let bucket = openRequestStreamClients.get(requestId);
    if (!bucket) {
      bucket = new Set();
      openRequestStreamClients.set(requestId, bucket);
    }
    bucket.add(res);
    req.on("close", () => {
      bucket?.delete(res);
      if (bucket && bucket.size === 0) {
        openRequestStreamClients.delete(requestId);
      }
    });
  });

  app.post("/api/public/open-requests", async (req, res) => {
    const limitKey = `openreq:${getClientIp(req)}`;
    const rateCheck = openRequestRateLimiter.check(limitKey);
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitos pedidos abertos enviados em sequência. Aguarde ${rateCheck.retryAfterSeconds}s.`,
      });
    }
    // SEC-03 fix: record every public open-request submission against the sliding window rate limiter
    openRequestRateLimiter.recordFailure(limitKey);

    try {
      await enforceAllApprovedCnhValidity();
      const paxSession = resolveSessionPassenger(req);
      if (requirePassengerAuth && (!paxSession || !paxSession.emailVerified)) {
        return res.status(401).json({
          code: "PASSENGER_AUTH_REQUIRED",
          error:
            "Faça login com sua conta de passageiro verificada (e-mail ou Google) antes de solicitar uma viagem.",
        });
      }

      const parsed = OpenRideCreateSchema.parse(req.body);
      if (parsed.maxPriceCents < parsed.minPriceCents) {
        return res.status(400).json({ error: "O preço máximo deve ser maior ou igual ao mínimo." });
      }

      const nowMs = nowFn().getTime();
      const nowIso = new Date(nowMs).toISOString();
      const scheduledMs = Date.parse(parsed.scheduledAtIso);
      // FUNC-01 fix: reject schedules more than 10 minutes in the past
      if (!Number.isFinite(scheduledMs) || scheduledMs < nowMs - 10 * 60_000) {
        return res.status(400).json({
          code: "SCHEDULE_IN_PAST",
          error: "Informe uma data e horário futuros para sua viagem.",
        });
      }

      // Wave 9.2 + Wave 10: direct_only | trusted_network | open (with optional referenced driver & priority window)
      const requestedVisibility =
        parsed.visibility ?? (parsed.targetDriverId ? "direct_only" : "open");
      const rawTarget = (parsed.targetDriverId ?? parsed.referenceDriverId)?.trim();
      let targetDriverId = rawTarget
        ? (auth.resolveDriverIdBySlugOrId(rawTarget) ?? rawTarget)
        : undefined;
      let targetDriverDisplayName: string | undefined;
      let allowedDriverIds: string[] | undefined;

      if (requestedVisibility === "direct_only" || requestedVisibility === "trusted_network") {
        if (!targetDriverId) {
          return res.status(400).json({
            error:
              requestedVisibility === "trusted_network"
                ? "Informe targetDriverId para enviar o pedido ao motorista e à rede de indicação dele."
                : "Informe targetDriverId para enviar uma proposta direta exclusiva.",
          });
        }
        const targetSrv = drivers.get(targetDriverId);
        if (!targetSrv) {
          const acc = auth.getAccountPrivacyRecord(targetDriverId);
          return res.status(acc ? 403 : 404).json({
            code: acc ? "DRIVER_NOT_VERIFIED" : "DRIVER_NOT_FOUND",
            error: acc
              ? "Este motorista ainda não está ativo/verificado para receber propostas diretas."
              : "Motorista selecionado não encontrado.",
          });
        }
        targetDriverDisplayName = targetSrv.policy.displayName;
        if (requestedVisibility === "trusted_network") {
          allowedDriverIds = [
            targetDriverId,
            ...targetSrv.policy.trustedPeers.map((p) => p.agentId),
          ];
        }
      } else if (targetDriverId) {
        const targetSrv = drivers.get(targetDriverId);
        if (targetSrv) {
          targetDriverDisplayName = targetSrv.policy.displayName;
        } else {
          targetDriverId = undefined;
        }
      }

      const rawRefDriver = parsed.referenceDriverId?.trim();
      const referenceDriverId = rawRefDriver
        ? (auth.resolveDriverIdBySlugOrId(rawRefDriver) ?? rawRefDriver)
        : targetDriverId;

      let estimatedDistanceKm: number;
      let estimatedDurationMin: number;
      try {
        const route = await routingPort.estimateRoute({
          driverBase: { lat: parsed.pickup.lat, lng: parsed.pickup.lng },
          pickup: { lat: parsed.pickup.lat, lng: parsed.pickup.lng },
          dropoff: { lat: parsed.dropoff.lat, lng: parsed.dropoff.lng },
          scheduledAtIso: parsed.scheduledAtIso,
        });
        estimatedDistanceKm = Math.max(0.5, Number(route.tripKm.toFixed(2)));
        estimatedDurationMin = Math.max(2, Math.round(route.tripMinutes));
      } catch {
        const straightKm = haversineKm(parsed.pickup, parsed.dropoff);
        estimatedDistanceKm = Math.max(0.5, Number((straightKm * 1.25).toFixed(2)));
        estimatedDurationMin = Math.max(2, Math.round((estimatedDistanceKm / 28) * 60));
      }

      const estimatedEndAtIso = new Date(
        scheduledMs + (estimatedDurationMin + 10) * 60_000,
      ).toISOString();

      // SEC-A3: Never allow unauthenticated callers to spoof a registered pax_* passengerId
      const effectivePassengerId = paxSession
        ? paxSession.passengerId
        : `guest_${crypto.randomBytes(8).toString("hex")}`;
      const effectivePassengerName = paxSession ? paxSession.displayName : parsed.passengerName;

      const created = openRideBoard.createRequest(
        {
          passengerId: effectivePassengerId,
          passengerName: effectivePassengerName,
          passengerContact: parsed.passengerContact,
          pickup: parsed.pickup,
          dropoff: parsed.dropoff,
          estimatedDistanceKm,
          estimatedDurationMin,
          scheduledAtIso: new Date(scheduledMs).toISOString(),
          estimatedEndAtIso,
          minPriceCents: parsed.minPriceCents,
          maxPriceCents: parsed.maxPriceCents,
          notes: parsed.notes,
          visibility: requestedVisibility,
          targetDriverId,
          targetDriverDisplayName,
          referenceDriverId,
          allowedDriverIds,
          priorityWindowSeconds: parsed.priorityWindowSeconds,
          preferredVehicleClass: parsed.preferredVehicleClass,
          preferredVehicleModel: parsed.preferredVehicleModel,
          preferredFeatures: sanitizeVehicleFeatures(parsed.preferredFeatures),
          allowOtherVehiclesInRadius: parsed.allowOtherVehiclesInRadius,
        },
        nowIso,
      );

      if (!created.ok) {
        return res.status(created.code === "TOO_MANY_OPEN_REQUESTS" ? 429 : 400).json({
          error: created.reason,
          code: created.code,
        });
      }

      telemetry.recordQuoteDemand(parsed.pickup);
      const notifyDriverIdsPrivate = (recipientIds: string[], summaryText: string) => {
        for (const recipientId of recipientIds) {
          const targets = driverAlertClients.get(recipientId);
          if (!targets || targets.size === 0) continue;
          const msg = `data: ${JSON.stringify({
            timestampIso: nowIso,
            agentId: recipientId,
            phase: "open_request",
            summary: summaryText,
            data: {
              requestId: created.request.requestId,
              status: "OPEN",
              visibility: created.request.visibility,
              targetDriverId,
            },
          })}\n\n`;
          for (const clientRes of [...targets]) {
            safeWriteSse(clientRes, msg, () => targets.delete(clientRes));
          }
        }
      };

      const priceRangeTxt = `R$ ${centsToBrl(created.request.minPriceCents).toFixed(2)}–R$ ${centsToBrl(created.request.maxPriceCents).toFixed(2)}`;
      if (created.request.visibility === "direct_only" && targetDriverId) {
        notifyDriverIdsPrivate(
          [targetDriverId],
          `⭐ Proposta Direta Exclusiva: ${created.request.pickup.zoneLabel} → ${created.request.dropoff.zoneLabel} (${priceRangeTxt}).`,
        );
      } else if (created.request.visibility === "trusted_network" && allowedDriverIds) {
        const recipients =
          created.request.priorityUntilIso && targetDriverId ? [targetDriverId] : allowedDriverIds;
        notifyDriverIdsPrivate(
          recipients,
          `🤝 Convite Rede de Indicação: ${created.request.pickup.zoneLabel} → ${created.request.dropoff.zoneLabel} (${priceRangeTxt}).`,
        );
      } else if (created.request.priorityUntilIso && targetDriverId) {
        notifyDriverIdsPrivate(
          [targetDriverId],
          `⭐ Convite Prioritário para você: ${created.request.pickup.zoneLabel} → ${created.request.dropoff.zoneLabel} (${priceRangeTxt}).`,
        );
      } else {
        broadcastOpenBoardChangeToDrivers(
          `Novo pedido aberto: ${created.request.pickup.zoneLabel} → ${created.request.dropoff.zoneLabel} (${priceRangeTxt}).`,
          { requestId: created.request.requestId, status: "OPEN" },
        );
      }

      // Async Email & WhatsApp dispatch (exclusively to targetDriverId when direct_only!)
      void dispatchOpenRideAlerts(created.request);

      return res.status(201).json({
        ok: true,
        request: created.request,
        passengerToken: created.passengerToken,
      });
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // Wave 9.2: Passenger promotes a pending or declined direct proposal to the open verified-driver board
  app.post("/api/public/open-requests/:requestId/promote-open", (req, res) => {
    const requestId = String(req.params.requestId ?? "").trim();
    const token = String(req.body?.token ?? "").trim();
    const nowIso = nowFn().toISOString();
    const promoted = openRideBoard.promoteToOpenBoard(requestId, token, nowIso);
    if (!promoted.ok) {
      const status =
        promoted.code === "NOT_FOUND"
          ? 404
          : promoted.code === "UNAUTHORIZED"
            ? 403
            : 409;
      return res.status(status).json({ error: promoted.reason, code: promoted.code });
    }
    broadcastOpenRequestEvent(requestId, {
      type: "promoted",
      request: promoted.request,
    });
    broadcastOpenBoardChangeToDrivers(
      `Proposta aberta para a região: ${promoted.request.pickup.zoneLabel} → ${promoted.request.dropoff.zoneLabel} (R$ ${centsToBrl(promoted.request.minPriceCents).toFixed(2)}–R$ ${centsToBrl(promoted.request.maxPriceCents).toFixed(2)}).`,
      { requestId: promoted.request.requestId, status: "OPEN" },
    );
    void dispatchOpenRideAlerts(promoted.request);
    return res.json({ ok: true, request: promoted.request });
  });

  app.post("/api/public/open-requests/:requestId/cancel", (req, res) => {
    const requestId = String(req.params.requestId ?? "").trim();
    const token = String(req.body?.token ?? "").trim();
    const cancelled = openRideBoard.cancelByPassenger(requestId, token, nowFn().toISOString());
    if (!cancelled.ok) {
      const status =
        cancelled.code === "NOT_FOUND" ? 404 : cancelled.code === "UNAUTHORIZED" ? 403 : 409;
      return res.status(status).json({ error: cancelled.reason, code: cancelled.code });
    }
    broadcastOpenRequestEvent(requestId, {
      type: "cancelled",
      request: cancelled.request,
    });
    broadcastOpenBoardChangeToDrivers(
      `Pedido aberto ${requestId} cancelado pelo passageiro.`,
      { requestId, status: "CANCELLED" },
    );
    return res.json({ ok: true, request: cancelled.request });
  });

  app.get("/api/public/drivers", async (req, res) => {
    await enforceAllApprovedCnhValidity();
    const pubBase = getPublicBaseUrl(req);
    const list = await Promise.all(
      [...drivers.values()].map(async (srv) => {
        const discovered = await passenger.discoverDriver(srv.url);
        const publicSlug = auth.getPublicSlug(srv.driverId);
        const privacy = auth.getDriverProfilePrivacy(srv.driverId);
        const hasAvatar = avatarStore.hasAvatar(srv.driverId);
        const completedRidesCount = srv.ledger.countCompletedRides?.(srv.driverId) ?? 0;
        const recSummary = recommendations.listApprovedForDriver(srv.driverId);
        return {
          driverId: srv.driverId,
          publicSlug,
          publicBookingUrl: `${pubBase}/book/${encodeURIComponent(publicSlug || srv.driverId)}`,
          displayName: discovered.metadata?.displayName ?? srv.policy.displayName,
          vehicleClass: discovered.metadata?.vehicleClass ?? srv.policy.vehicleClass,
          serviceArea: discovered.metadata?.serviceArea ?? srv.policy.serviceArea,
          supportsHandoff: discovered.metadata?.supportsHandoff ?? true,
          trustedPeersCount: srv.policy.trustedPeers.length,
          completedRidesCount,
          publicProfileDiscreet: privacy.publicProfileDiscreet,
          hasAvatar,
          showAvatarPublicly: privacy.showAvatarPublicly,
          publicAvatarUrl:
            hasAvatar && privacy.showAvatarPublicly
              ? `/api/public/drivers/${encodeURIComponent(srv.driverId)}/avatar`
              : undefined,
          approvedRecommendationsCount: recSummary.count,
          approvedRatingAvg: recSummary.avgRating,
          compliance: discovered.metadata?.compliance,
          defaultPaymentMode: srv.policy.defaultPaymentMode,
          cancellationPolicy: srv.policy.cancellationPolicy,
          cancellationPolicySummary: formatCancellationPolicySummary(
            srv.policy.cancellationPolicy,
            srv.policy.defaultPaymentMode,
          ),
          agentCardUrl: `${pubBase}/a2a/${encodeURIComponent(srv.driverId)}/.well-known/agent-card.json`,
        };
      }),
    );
    res.json({
      mode,
      drivers: list,
      landmarks: mode === "real" ? [] : DEFAULT_LANDMARKS,
    });
  });

  app.post("/api/public/parse-intent", async (req, res) => {
    const parseKey = `parseintent:${getClientIp(req)}`;
    const parseRate = publicParseIntentRateLimiter.check(parseKey);
    if (!parseRate.allowed) {
      res.setHeader("Retry-After", String(parseRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas interpretações de trajeto em sequência. Aguarde ${parseRate.retryAfterSeconds}s.`,
      });
    }
    publicParseIntentRateLimiter.recordFailure(parseKey);
    const text = String(req.body?.text ?? "").slice(0, 320);
    const driverId = typeof req.body?.driverId === "string" ? req.body.driverId : undefined;
    const srv = driverId ? drivers.get(driverId) : undefined;
    const parsed = await parseNaturalRideIntentAsync(text, geocoder, undefined, {
      defaultCity: srv?.policy.serviceArea.city,
      defaultState: srv?.policy.serviceArea.state,
    });
    if (!parsed.ok) {
      return res.status(422).json(parsed);
    }
    return res.json(parsed);
  });

  app.post("/api/public/quote", async (req, res) => {
    const quoteRateKey = `quote:${getClientIp(req)}`;
    const quoteRate = publicQuoteRateLimiter.check(quoteRateKey);
    if (!quoteRate.allowed) {
      res.setHeader("Retry-After", String(quoteRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas solicitações de cotação em sequência. Aguarde ${quoteRate.retryAfterSeconds}s.`,
      });
    }
    publicQuoteRateLimiter.recordFailure(quoteRateKey);
    try {
      await enforceAllApprovedCnhValidity();
      const rawTargetDriverId = String(req.body?.driverId ?? "").trim();
      const targetDriverId = rawTargetDriverId
        ? (auth.resolveDriverIdBySlugOrId(rawTargetDriverId) ?? rawTargetDriverId)
        : "";

      if (requireKyc && targetDriverId) {
        const kycRec = auth.getVerificationRecord(targetDriverId);
        if (kycRec && kycRec.status !== "APPROVED") {
          const nowMs = nowFn().getTime();
          const isCnhExpired =
            kycRec.status === "SUSPENDED" &&
            Boolean(kycRec.cnhExpiresAtIso && Date.parse(kycRec.cnhExpiresAtIso) <= nowMs);
          const isCrlvExpired =
            kycRec.status === "SUSPENDED" &&
            Boolean(kycRec.crlvExpiresAtIso && Date.parse(kycRec.crlvExpiresAtIso) <= nowMs);
          return res.status(403).json({
            code: isCnhExpired
              ? "DRIVER_CNH_EXPIRED"
              : isCrlvExpired
                ? "DRIVER_CRLV_EXPIRED"
                : "DRIVER_NOT_VERIFIED",
            error: isCnhExpired
              ? "Este motorista está temporariamente suspenso por CNH vencida."
              : isCrlvExpired
                ? "Este motorista está temporariamente suspenso por CRLV-e vencido."
                : "Este motorista ainda não teve a CNH + EAR e CRLV-e verificados e aprovados.",
          });
        }
      }

      const localSrv = targetDriverId
        ? drivers.get(targetDriverId)
        : [...drivers.values()][0];
      const dirEntry =
        !localSrv && targetDriverId
          ? directory.discover().find((a) => a.driverId === targetDriverId)
          : undefined;
      const targetUrl = localSrv?.url ?? dirEntry?.url;

      if (!targetUrl) {
        return res.status(404).json({
          error: targetDriverId
            ? `Motorista '${targetDriverId}' não encontrado.`
            : "Nenhum motorista real cadastrado ainda. Cadastre um em /cadastro.",
        });
      }

      const sanitizePlace = (raw: unknown) => {
        if (!raw || typeof raw !== "object") return raw;
        const p = raw as Record<string, unknown>;
        return {
          ...p,
          zoneLabel:
            typeof p.zoneLabel === "string" ? p.zoneLabel.trim().slice(0, 120) : p.zoneLabel,
          addressDetail:
            typeof p.addressDetail === "string"
              ? p.addressDetail.trim().slice(0, 240)
              : p.addressDetail,
        };
      };

      const paxSession = resolveSessionPassenger(req);
      if (requirePassengerAuth && (!paxSession || !paxSession.emailVerified)) {
        return res.status(401).json({
          code: "PASSENGER_AUTH_REQUIRED",
          error:
            "Faça login com sua conta de passageiro verificada (e-mail ou Google) antes de solicitar uma cotação.",
        });
      }

      // SEC-A3: Always issue server-side guest_<random> for unauthenticated callers (never trust client pax_*)
      const effectiveQuotePassengerId = paxSession
        ? paxSession.passengerId
        : `guest_${crypto.randomBytes(8).toString("hex")}`;
      const quoteReq = RideQuoteRequestSchema.parse({
        kind: "openride.quote_request",
        requestId: req.body?.requestId ?? `pub_${crypto.randomUUID().slice(0, 8)}`,
        passengerId: effectiveQuotePassengerId,
        pickup: sanitizePlace(req.body?.pickup),
        dropoff: sanitizePlace(req.body?.dropoff),
        scheduledAtIso: req.body?.scheduledAtIso,
        passengersCount: Number(req.body?.passengersCount ?? 1),
        maxBudgetCents: req.body?.maxBudgetCents,
        allowHandoff: req.body?.allowHandoff ?? true,
      });

      // FUNC-01 fix: reject past dates (> 10 min ago) in real mode
      if (mode === "real") {
        const schedMs = Date.parse(quoteReq.scheduledAtIso);
        if (!Number.isFinite(schedMs) || schedMs < nowFn().getTime() - 10 * 60_000) {
          return res.status(400).json({
            code: "SCHEDULE_IN_PAST",
            error: "Informe uma data e horário futuros para solicitar cotação.",
          });
        }
      }

      telemetry.recordQuoteDemand(quoteReq.pickup);

      const result = await passenger.requestQuote(targetUrl, quoteReq);
      if (result.response.kind === "openride.quote_offer") {
        pruneRecentOffers();
        recentOffers.set(result.response.quoteId, {
          offer: result.response,
          passengerId: quoteReq.passengerId,
          taskId: result.taskId,
          contextId: result.contextId,
          pickup: {
            lat: quoteReq.pickup.lat,
            lng: quoteReq.pickup.lng,
            zoneLabel: quoteReq.pickup.zoneLabel,
          },
          dropoff: {
            lat: quoteReq.dropoff.lat,
            lng: quoteReq.dropoff.lng,
            zoneLabel: quoteReq.dropoff.zoneLabel,
          },
        });
      }

      return res.json({
        response: result.response,
        guestPassengerId: paxSession ? undefined : effectiveQuotePassengerId,
        taskId: result.taskId,
        contextId: result.contextId,
      });
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post("/api/public/confirm", async (req, res) => {
    const confirmRateKey = `confirm:${getClientIp(req)}`;
    const confirmRate = publicConfirmRateLimiter.check(confirmRateKey);
    if (!confirmRate.allowed) {
      res.setHeader("Retry-After", String(confirmRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas confirmações em sequência. Aguarde ${confirmRate.retryAfterSeconds}s.`,
      });
    }
    publicConfirmRateLimiter.recordFailure(confirmRateKey);
    try {
      pruneRecentOffers();
      const quoteId = String(req.body?.quoteId ?? "");
      const cached = recentOffers.get(quoteId);
      let offer: RideQuoteOffer;
      if (cached) {
        offer = cached.offer;
      } else {
        if (mode === "real") {
          return res.status(404).json({
            error: "Cotação expirada ou não encontrada nesta instância. Solicite uma nova cotação.",
          });
        }
        offer = RideQuoteOfferSchema.parse(req.body?.offer);
        const knownUrl =
          drivers.get(offer.providerDriverId)?.url ??
          directory.discover().find((a) => a.driverId === offer.providerDriverId)?.url;
        if (!knownUrl || knownUrl.replace(/\/+$/, "") !== offer.providerUrl.replace(/\/+$/, "")) {
          await assertSafeAgentUrlWithDns(offer.providerUrl, { allowLoopback: true });
        }
      }
      const paxSession = resolveSessionPassenger(req);
      if (requirePassengerAuth && (!paxSession || !paxSession.emailVerified)) {
        return res.status(401).json({
          code: "PASSENGER_AUTH_REQUIRED",
          error:
            "Faça login com sua conta de passageiro verificada (e-mail ou Google) antes de confirmar a corrida.",
        });
      }
      const rawBodyPassengerId = String(req.body?.passengerId ?? "").trim();
      // SEC-A3: Reject any unauthenticated caller attempting to spoof a registered pax_* account ID
      if (!paxSession && rawBodyPassengerId.toLowerCase().startsWith("pax_")) {
        return res.status(403).json({
          code: "PASSENGER_ID_SPOOF_BLOCKED",
          error: "Identificador de conta de passageiro (pax_*) exige sessão autenticada.",
        });
      }
      if (!paxSession && cached?.passengerId?.startsWith("pax_")) {
        return res.status(403).json({
          code: "QUOTE_PASSENGER_MISMATCH",
          error: "Esta cotação pertence a uma conta de passageiro autenticada.",
        });
      }
      const passengerId = paxSession
        ? paxSession.passengerId
        : rawBodyPassengerId || (cached?.passengerId?.startsWith("guest_") ? cached.passengerId : "");
      if (!passengerId) {
        return res.status(400).json({ error: "Identificador de passageiro ausente." });
      }
      if (cached?.passengerId && cached.passengerId !== passengerId) {
        return res.status(403).json({
          code: "QUOTE_PASSENGER_MISMATCH",
          error: "Esta cotação pertence a outro passageiro.",
        });
      }

      const mandateId = `mnd_${crypto.randomUUID().slice(0, 12)}`;
      const paymentMandateJws = await signPaymentMandate(
        {
          mandateId,
          passengerId,
          quoteId: offer.quoteId,
          providerDriverId: offer.providerDriverId,
          maxAmountCents: offer.fareCents,
          issuedAtIso: new Date().toISOString(),
          expiresAtIso: new Date(Date.now() + 5 * 60_000).toISOString(),
        },
        gatewayMandateKeys.privateKeyJwk,
      );

      const targetSrv = drivers.get(offer.providerDriverId);
      const requestedPaymentMethod =
        typeof req.body?.paymentMethod === "string" ? req.body.paymentMethod.trim() : undefined;
      if (
        targetSrv?.policy.defaultPaymentMode === "pix_api_prepaid" &&
        requestedPaymentMethod &&
        requestedPaymentMethod !== "pix_api_prepaid"
      ) {
        return res.status(422).json({
          code: "PAYMENT_MODE_REQUIRED",
          error:
            "Este motorista exige Pix antecipado (pix_api_prepaid) para confirmar a reserva.",
        });
      }
      const chosenPaymentMethod =
        requestedPaymentMethod ?? targetSrv?.policy.defaultPaymentMode ?? "pix_on_pickup";
      const rawPassengerContact =
        typeof req.body?.passengerContact === "string"
          ? req.body.passengerContact.trim().slice(0, 40)
          : undefined;
      const passengerContact = rawPassengerContact && rawPassengerContact.length > 0 ? rawPassengerContact : undefined;

      const cmd = RideConfirmCommandSchema.parse({
        kind: "openride.confirm_booking",
        idempotencyKey: req.body?.idempotencyKey ?? `idem_${crypto.randomUUID()}`,
        quoteId: offer.quoteId,
        passengerId,
        acceptedFareCents: offer.fareCents,
        paymentMethod: chosenPaymentMethod,
        paymentMandateJws,
        passengerPublicKeyJwk: gatewayMandateKeys.publicKeyJwk as Record<string, unknown>,
      });

      const confirmed = await passenger.confirmBooking(offer, cmd, {
        taskId: cancelTokensByIdempotency.has(cmd.idempotencyKey) ? undefined : cached?.taskId,
        contextId: cached?.contextId,
      });
      if (cached) {
        // Confirm transitions the A2A task to a terminal state (COMPLETED/REJECTED); clear taskId so retries reach idempotency replay cleanly.
        cached.taskId = undefined;
      }

      let whatsappShareText: string | undefined;
      let passengerCancelToken: string | undefined;
      let cancellationPolicySummary: string | undefined;
      let pixQrSvgDataUri: string | undefined;
      let navigationLinks: ReturnType<typeof buildRideNavigationLinks> | undefined;
      let driverVehicle:
        | {
            model?: string;
            color?: string;
            plate?: string;
            year?: number;
            features?: VehicleFeatureCode[];
          }
        | undefined;
      let driverAvatarUrl: string | undefined;
      let driverCompletedRidesCount: number | undefined;
      if (confirmed.response.kind === "openride.booking_receipt") {
        const r = confirmed.response;
        const vInfo = auth.getVehicleInfo(r.providerDriverId);
        if (vInfo.model || vInfo.color || vInfo.plate || vInfo.year) {
          driverVehicle = vInfo;
        }
        driverCompletedRidesCount = targetSrv?.ledger.countCompletedRides?.(r.providerDriverId) ?? 0;
        if (cached?.pickup) {
          navigationLinks = buildRideNavigationLinks(cached.pickup, cached.dropoff);
        }
        whatsappShareText = [
          `Olá! Confirmei minha corrida via OpenRide (${r.bookingId}) com ${r.providerDisplayName} para ${r.scheduledAtIso} — R$ ${centsToBrl(r.fareCents).toFixed(2).replace(".", ",")} (Pix direto, 0% taxa).`,
          ...(navigationLinks
            ? [
                `📍 Embarque (Maps): ${navigationLinks.pickupNavigationUrl}`,
                `🗺️ Rota completa (Maps): ${navigationLinks.fullRouteUrl}`,
              ]
            : []),
        ].join("\n");
        if (r.paymentSettlement.pixPayload) {
          pixQrSvgDataUri = await renderPixQrSvgDataUri(r.paymentSettlement.pixPayload);
        }

        if (targetSrv) {
          const existingSettlement = targetSrv.ledger.getBookingSettlement(
            r.providerDriverId,
            r.bookingId,
          );
          if (existingSettlement?.cancelTokenHash) {
            if (existingSettlement.passengerId === passengerId) {
              passengerCancelToken = cancelTokensByIdempotency.get(cmd.idempotencyKey);
            }
          } else {
            passengerCancelToken = crypto.randomBytes(32).toString("hex");
            const cancelTokenHash = crypto
              .createHash("sha256")
              .update(passengerCancelToken)
              .digest("hex");

            targetSrv.ledger.upsertBookingSettlement({
              bookingId: r.bookingId,
              driverId: r.providerDriverId,
              passengerId: r.passengerId,
              paymentMethod: r.paymentSettlement.method,
              paymentStatus: r.paymentSettlement.status,
              referenceCode: r.paymentSettlement.referenceCode,
              grossFareCents: r.fareCents,
              cancelTokenHash,
              bookedAtIso: r.confirmedAtIso,
              tripKm: offer.estimatedDistanceKm,
              deadheadKm: offer.deadheadKm,
              estimatedDurationMin: offer.estimatedDurationMin,
              referralCreditCents: offer.referralCreditCents,
              viaHandoffFromDriverId: r.viaHandoffFromDriverId,
            });
            rememberCancelToken(cmd.idempotencyKey, passengerCancelToken);

            targetSrv.ledger.upsertBookingTracking({
              bookingId: r.bookingId,
              driverId: r.providerDriverId,
              liveStatus: "CONFIRMED",
              pickupLat: cached?.pickup?.lat,
              pickupLng: cached?.pickup?.lng,
              pickupLabel: cached?.pickup?.zoneLabel,
              dropoffLat: cached?.dropoff?.lat,
              dropoffLng: cached?.dropoff?.lng,
              dropoffLabel: cached?.dropoff?.zoneLabel,
              driverLat: targetSrv.policy.baseLocation.lat,
              driverLng: targetSrv.policy.baseLocation.lng,
              driverSpeedKmh: 0,
              updatedAtIso: r.confirmedAtIso,
            });
          }

          const effectivePayMode =
            r.paymentSettlement.method === "pix_api_prepaid" ? "pix_api_prepaid" : "pix_on_pickup";
          cancellationPolicySummary = formatCancellationPolicySummary(
            targetSrv.policy.cancellationPolicy,
            effectivePayMode,
          );

          if (cached?.pickup && cached?.dropoff) {
            void notifyDriverBooking({
              driverId: r.providerDriverId,
              bookingId: r.bookingId,
              passengerName: r.passengerId,
              passengerContact,
              fareCents: r.fareCents,
              pickup: {
                lat: cached.pickup.lat,
                lng: cached.pickup.lng,
                zoneLabel: cached.pickup.zoneLabel,
              },
              dropoff: {
                lat: cached.dropoff.lat,
                lng: cached.dropoff.lng,
                zoneLabel: cached.dropoff.zoneLabel,
              },
              scheduledAtIso: r.scheduledAtIso,
              isPixPaid: false,
            });
          }
        }
      }

      if (confirmed.response.kind === "openride.booking_receipt" && passengerCancelToken) {
        driverAvatarUrl = buildDriverAvatarUrl(confirmed.response.providerDriverId, {
          bookingId: confirmed.response.bookingId,
          token: passengerCancelToken,
        });
      }

      return res.json({
        response: confirmed.response,
        whatsappShareText,
        passengerCancelToken,
        cancellationPolicySummary,
        pixQrSvgDataUri,
        navigationLinks,
        driverVehicle,
        driverAvatarUrl,
        driverCompletedRidesCount,
      });
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // Public Passenger Cancellation (requires cryptographic cancelToken issued at booking time!)
  app.post("/api/public/cancel", async (req, res) => {
    const bookingId = String(req.body?.bookingId ?? "").trim();
    const driverId = String(req.body?.driverId ?? "").trim();
    const cancelToken = String(req.body?.cancelToken ?? "").trim();
    const reason = String(req.body?.reason ?? "passenger_requested").slice(0, 240);

    if (!bookingId || !driverId || !cancelToken) {
      return res.status(400).json({
        error: "bookingId, driverId e cancelToken são obrigatórios para cancelar.",
      });
    }

    const srv = drivers.get(driverId);
    if (!srv) {
      return res.status(404).json({ error: "Motorista não encontrado." });
    }

    const settlement = srv.ledger.getBookingSettlement(driverId, bookingId);
    if (!settlement || !settlement.cancelTokenHash) {
      return res.status(404).json({ error: "Reserva não encontrada." });
    }

    const providedHash = crypto.createHash("sha256").update(cancelToken).digest("hex");
    if (!timingSafeEqualString(providedHash, settlement.cancelTokenHash)) {
      return res.status(403).json({
        error: "Token de cancelamento inválido. Apenas o passageiro titular da reserva pode cancelar.",
      });
    }

    const result = await executeSafeCancellation({
      srv,
      bookingId,
      actor: "passenger",
      reason,
      cancelledAtIso: nowFn().toISOString(),
    });
    if (!result.ok) {
      return res.status(result.httpStatus).json({ code: result.code, error: result.error });
    }
    return res.json({ ok: true, response: result.receipt });
  });

  // Token-authenticated Live Passenger Booking Status & SSE Stream (shows status + car moving on route!)
  const verifyPassengerBookingToken = (
    driverId: string,
    bookingId: string,
    token: string,
  ): boolean => {
    const srv = drivers.get(driverId);
    if (!srv || !token) return false;
    const settlement = srv.ledger.getBookingSettlement(driverId, bookingId);
    if (!settlement?.cancelTokenHash) return false;
    const providedHash = crypto.createHash("sha256").update(token).digest("hex");
    return timingSafeEqualString(providedHash, settlement.cancelTokenHash);
  };

  app.get("/api/public/booking-status/:driverId/:bookingId", (req, res) => {
    const driverId = String(req.params.driverId);
    const bookingId = String(req.params.bookingId);
    const token = String(req.query.token ?? "").trim();
    if (!verifyPassengerBookingToken(driverId, bookingId, token)) {
      return res.status(403).json({ error: "Token da reserva inválido." });
    }
    const snap = buildBookingTrackingSnapshot(driverId, bookingId, token);
    if (!snap) return res.status(404).json({ error: "Reserva não encontrada." });
    return res.json(snap);
  });

  app.get("/api/public/booking-stream/:driverId/:bookingId", (req, res) => {
    const driverId = String(req.params.driverId);
    const bookingId = String(req.params.bookingId);
    const token = String(req.query.token ?? "").trim();
    if (!verifyPassengerBookingToken(driverId, bookingId, token)) {
      return res.status(403).json({ error: "Token da reserva inválido." });
    }

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders();

    const key = `${driverId}:${bookingId}`;
    let bucket = bookingTrackingClients.get(key);
    if (!bucket) {
      bucket = new Set();
      bookingTrackingClients.set(key, bucket);
    }
    bucket.add(res);

    const initial = buildBookingTrackingSnapshot(driverId, bookingId, token);
    if (initial) {
      res.write(`data: ${JSON.stringify(initial)}\n\n`);
    }

    req.on("close", () => {
      bucket?.delete(res);
      if (bucket && bucket.size === 0) {
        bookingTrackingClients.delete(key);
      }
    });
  });

  // Bilateral Boarding Check-In (Passenger inspects vehicle/driver at pickup before Pix payment at trip start)
  app.post("/api/public/bookings/:driverId/:bookingId/confirm-boarding", (req, res) => {
    const driverId = String(req.params.driverId);
    const bookingId = String(req.params.bookingId);
    const token = String(req.body?.cancelToken ?? req.body?.token ?? req.query.token ?? "").trim();
    if (!verifyPassengerBookingToken(driverId, bookingId, token)) {
      return res.status(403).json({ error: "Token da reserva inválido." });
    }
    const srv = drivers.get(driverId);
    if (!srv) return res.status(404).json({ error: "Motorista não encontrado." });
    const nowIso = nowFn().toISOString();
    const updated = srv.ledger.confirmPassengerBoarding?.(driverId, bookingId, nowIso);
    if (!updated) {
      return res.status(409).json({
        error: "Não foi possível confirmar o embarque (reserva cancelada ou não encontrada).",
      });
    }
    pushBookingTrackingUpdate(driverId, bookingId);
    pushDriverAlert({
      timestampIso: nowIso,
      agentId: driverId,
      phase: "booking_confirmed",
      summary: `✅ Passageiro confirmou embarque e dados do veículo na reserva ${bookingId} — pronto para Pix no início da viagem.`,
      data: { bookingId, passengerBoardingConfirmedAtIso: updated.passengerBoardingConfirmedAtIso },
    });
    void liveNotifications.publish({
      ownerType: "driver",
      ownerId: driverId,
      category: "boarding_confirmed",
      title: "✅ Passageiro Confirmou Embarque!",
      body: `Dados do veículo e motorista conferidos na reserva ${bookingId}. Pronto para Pix e início da viagem.`,
      url: "/meu-painel",
      badge: "EMBARQUE",
      pushTag: `boarding-${bookingId}`,
      metadata: { bookingId },
    });
    return res.json({
      ok: true,
      passengerBoardingConfirmedAtIso: updated.passengerBoardingConfirmedAtIso,
      tracking: buildBookingTrackingSnapshot(driverId, bookingId, token),
    });
  });

  // In-Ride Private Chat (Passenger Side — authenticated by booking cancelToken)
  app.get("/api/public/bookings/:driverId/:bookingId/chat", (req, res) => {
    const driverId = String(req.params.driverId);
    const bookingId = String(req.params.bookingId);
    const token = String(req.query.token ?? "").trim();
    if (!verifyPassengerBookingToken(driverId, bookingId, token)) {
      return res.status(403).json({ error: "Token da reserva inválido." });
    }
    return res.json({
      bookingId,
      messages: rideChat.listMessages(driverId, bookingId, 100),
    });
  });

  app.post("/api/public/bookings/:driverId/:bookingId/chat", (req, res) => {
    const driverId = String(req.params.driverId);
    const bookingId = String(req.params.bookingId);
    const token = String(req.body?.cancelToken ?? req.body?.token ?? req.query.token ?? "").trim();
    if (!verifyPassengerBookingToken(driverId, bookingId, token)) {
      return res.status(403).json({ error: "Token da reserva inválido." });
    }
    const rateKey = `chat:pax:${getClientIp(req)}:${bookingId}`;
    const rate = chatRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas mensagens enviadas em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    chatRateLimiter.recordFailure(rateKey);

    const srv = drivers.get(driverId);
    const settlement = srv?.ledger.getBookingSettlement(driverId, bookingId);
    if (settlement?.rideStatus === "CANCELLED") {
      return res.status(409).json({ error: "O chat foi encerrado porque esta corrida foi cancelada." });
    }
    if (settlement?.rideStatus === "COMPLETED" && settlement.completedAtIso) {
      const elapsedAfterComplete = nowFn().getTime() - Date.parse(settlement.completedAtIso);
      if (Number.isFinite(elapsedAfterComplete) && elapsedAfterComplete > 24 * 3600_000) {
        return res.status(409).json({ error: "O chat foi encerrado após 24h da conclusão da corrida." });
      }
    }

    const text = String(req.body?.text ?? "").trim();
    if (!text) {
      return res.status(400).json({ error: "Digite uma mensagem para enviar." });
    }
    const paxSession = resolveSessionPassenger(req);
    const senderLabel =
      paxSession?.displayName ||
      openRideBoard.getPassengerNameByBooking(driverId, bookingId) ||
      "Passageiro";
    const nowIso = nowFn().toISOString();
    let message;
    try {
      message = rideChat.postMessage({
        bookingId,
        driverId,
        passengerId: paxSession?.passengerId ?? settlement?.passengerId,
        senderRole: "passenger",
        senderName: senderLabel,
        body: text,
        nowIso,
      });
    } catch (err) {
      return res.status(409).json({ error: err instanceof Error ? err.message : "Erro ao enviar mensagem." });
    }
    pushBookingChatEvent(driverId, bookingId, message);
    pushDriverAlert({
      timestampIso: nowIso,
      agentId: driverId,
      phase: "booking_confirmed",
      summary: `💬 Nova mensagem do passageiro (${bookingId}): "${message.body.slice(0, 80)}"`,
      data: { eventType: "chat_message", bookingId, message },
    });
    void liveNotifications.publish({
      ownerType: "driver",
      ownerId: driverId,
      category: "chat_message",
      title: `💬 ${senderLabel} (${bookingId})`,
      body: message.body.slice(0, 200),
      url: "/meu-painel",
      badge: "CHAT",
      pushTag: `chat-${bookingId}`,
      metadata: { bookingId, senderLabel },
    });
    return res.status(201).json({ ok: true, message });
  });

  // Wave 13: Passenger Web Push subscription for an active booking
  app.post("/api/public/bookings/:driverId/:bookingId/push/subscribe", async (req, res) => {
    const driverId = String(req.params.driverId);
    const bookingId = String(req.params.bookingId);
    const token = String(req.body?.cancelToken ?? req.body?.token ?? req.query.token ?? "").trim();
    if (!verifyPassengerBookingToken(driverId, bookingId, token)) {
      return res.status(403).json({ error: "Token da reserva inválido." });
    }
    const rateKey = `pushsub:pax:${getClientIp(req)}:${bookingId}`;
    const rate = pushSubRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas inscrições Web Push em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    pushSubRateLimiter.recordFailure(rateKey);

    const srv = drivers.get(driverId);
    const settlement = srv?.ledger.getBookingSettlement(driverId, bookingId);
    if (settlement?.rideStatus === "COMPLETED" || settlement?.rideStatus === "CANCELLED") {
      return res.status(409).json({
        error: "Não é possível ativar alertas Push para uma corrida já concluída ou cancelada.",
      });
    }

    const sub = req.body?.subscription;
    if (!sub || typeof sub.endpoint !== "string" || !sub.keys) {
      return res.status(400).json({ error: "Inscrição Web Push inválida." });
    }
    try {
      const saved = await liveNotifications.savePushSubscription({
        ownerType: "passenger_booking",
        ownerId: `${driverId}:${bookingId}`,
        subscription: {
          endpoint: sub.endpoint,
          keys: {
            p256dh: String(sub.keys.p256dh ?? ""),
            auth: String(sub.keys.auth ?? ""),
          },
        },
        userAgent: typeof req.headers["user-agent"] === "string" ? req.headers["user-agent"] : undefined,
      });
      return res.status(201).json({ ok: true, subId: saved.subId });
    } catch (err) {
      return res.status(400).json({
        error: err instanceof Error ? err.message : "Falha ao salvar inscrição Web Push.",
      });
    }
  });

  // Wave 13: MSN-style "Chamar Atenção" (Nudge) from Passenger -> Driver
  app.post("/api/public/bookings/:driverId/:bookingId/nudge", async (req, res) => {
    const driverId = String(req.params.driverId);
    const bookingId = String(req.params.bookingId);
    const token = String(req.body?.cancelToken ?? req.body?.token ?? req.query.token ?? "").trim();
    if (!verifyPassengerBookingToken(driverId, bookingId, token)) {
      return res.status(403).json({ error: "Token da reserva inválido." });
    }
    const srv = drivers.get(driverId);
    const settlement = srv?.ledger.getBookingSettlement(driverId, bookingId);
    if (settlement?.rideStatus === "COMPLETED" || settlement?.rideStatus === "CANCELLED") {
      return res.status(409).json({
        error: "Não é possível enviar 'Chamar Atenção' para uma corrida já concluída ou cancelada.",
      });
    }
    const rateKey = `nudge:pax:${driverId}:${bookingId}`;
    const rate = nudgeRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Aguarde ${rate.retryAfterSeconds}s antes de chamar atenção novamente.`,
      });
    }
    nudgeRateLimiter.recordFailure(rateKey);

    const paxSession = resolveSessionPassenger(req);
    const senderLabel =
      paxSession?.displayName ||
      openRideBoard.getPassengerNameByBooking(driverId, bookingId) ||
      "Passageiro";
    const note =
      typeof req.body?.message === "string" && req.body.message.trim()
        ? req.body.message.trim().slice(0, 120)
        : "chamou sua atenção na corrida!";
    const nowIso = nowFn().toISOString();
    let chatMsg: ReturnType<RideChatService["postMessage"]> | null = null;
    try {
      chatMsg = rideChat.postMessage({
        bookingId,
        driverId,
        passengerId: paxSession?.passengerId ?? settlement?.passengerId,
        senderRole: "system",
        senderName: senderLabel,
        body: `👋 ${senderLabel} ${note}`,
        nowIso,
      });
      pushBookingChatEvent(driverId, bookingId, chatMsg);
    } catch {
      // Keep nudge delivery functional even if chat reached the 200-message cap
    }
    pushDriverAlert({
      timestampIso: nowIso,
      agentId: driverId,
      phase: "booking_confirmed",
      summary: `👋 ${senderLabel} chamou sua atenção na corrida ${bookingId}!`,
      data: { eventType: "nudge", bookingId, fromRole: "passenger", fromName: senderLabel, message: note },
    });
    const pushed = await liveNotifications.publish({
      ownerType: "driver",
      ownerId: driverId,
      category: "nudge",
      title: `👋 ${senderLabel} chamou sua atenção!`,
      body: `${note} (Corrida ${bookingId})`,
      url: "/meu-painel",
      badge: "MSN NUDGE",
      nudge: true,
      pushTag: `nudge-${bookingId}`,
      metadata: { bookingId, fromRole: "passenger", fromName: senderLabel },
    });
    return res.json({ ok: true, nudgeSent: true, pushSent: pushed.pushSent, message: chatMsg });
  });

  // Passenger -> Driver Anonymous Moderated Recommendation (after ride completion)
  app.post("/api/public/bookings/:driverId/:bookingId/recommendation", (req, res) => {
    const driverId = String(req.params.driverId);
    const bookingId = String(req.params.bookingId);
    const token = String(req.body?.cancelToken ?? req.body?.token ?? "").trim();
    if (!verifyPassengerBookingToken(driverId, bookingId, token)) {
      return res.status(403).json({ error: "Token da reserva inválido." });
    }
    const rateKey = `rec:pax:${getClientIp(req)}`;
    const rate = recommendationRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas recomendações enviadas em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    recommendationRateLimiter.recordFailure(rateKey);

    const srv = drivers.get(driverId);
    if (!srv) return res.status(404).json({ error: "Motorista não encontrado." });
    const settlement = srv.ledger.getBookingSettlement(driverId, bookingId);
    if (!settlement) return res.status(404).json({ error: "Reserva não encontrada." });
    if (settlement.rideStatus !== "COMPLETED") {
      return res.status(409).json({
        error: "Recomendações só podem ser enviadas após a corrida ser concluída.",
      });
    }
    const rating = Number(req.body?.rating);
    const comment = String(req.body?.comment ?? "").trim();
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({ error: "Informe uma nota inteira entre 1 e 5 estrelas." });
    }
    if (comment.length < 4) {
      return res.status(400).json({ error: "Escreva um breve comentário (mínimo 4 caracteres)." });
    }
    const submitted = recommendations.submit({
      bookingId,
      driverId,
      passengerId: settlement.passengerId,
      authorRole: "passenger",
      rating,
      comment,
      nowIso: nowFn().toISOString(),
    });
    if (!submitted.ok) {
      const status =
        submitted.code === "COMMENT_TOO_SHORT" || submitted.code === "INVALID_RATING" ? 400 : 409;
      return res.status(status).json({ error: submitted.error });
    }
    if (reviewerAlertEmail && emailAlertNotifier.providerName !== "disabled") {
      const mail = formatNewRecommendationAdminEmail({
        authorRole: "passenger",
        targetId: driverId,
        rating,
        comment,
        publicBaseUrl: getPublicBaseUrl(req),
      });
      void emailAlertNotifier
        .sendEmailAlert({
          toEmail: reviewerAlertEmail,
          subject: mail.subject,
          text: mail.text,
          html: mail.html,
          priority: "transactional",
        })
        .catch(() => {});
    }
    return res.status(201).json({
      ok: true,
      recommendationId: submitted.record.recId,
      status: submitted.record.status,
      message:
        "Recomendação anônima enviada com sucesso! Ela passará por aprovação da moderação antes de ser exibida.",
    });
  });

  // Authenticated Pix Payment Confirmation Webhook (records official BCB e2eid for automatic refunds)
  app.post("/webhooks/pix", (req, res) => {
    const providedSecret = String(req.headers["x-openride-pix-secret"] ?? "");
    if (!providedSecret || !timingSafeEqualString(providedSecret, pixWebhookSecret)) {
      return res.status(401).json({ error: "Assinatura/segredo do webhook Pix inválido." });
    }

    const driverId = String(req.body?.driverId ?? "").trim();
    const bookingId = req.body?.bookingId ? String(req.body.bookingId).trim() : undefined;
    const referenceCode = req.body?.referenceCode ? String(req.body.referenceCode).trim() : undefined;
    const endToEndId = String(req.body?.endToEndId ?? "").trim();
    const paidAmountCents = Math.round(Number(req.body?.paidAmountCents ?? 0));

    if (!driverId || (!bookingId && !referenceCode) || endToEndId.length < 8 || paidAmountCents <= 0) {
      return res.status(400).json({
        error: "Payload Pix inválido: informe driverId, bookingId/referenceCode, endToEndId e paidAmountCents.",
      });
    }

    const srv = drivers.get(driverId);
    if (!srv) return res.status(404).json({ error: "Motorista não encontrado." });

    const updated = srv.ledger.recordPixPaymentPaid({
      driverId,
      bookingId,
      referenceCode,
      endToEndId,
      paidAmountCents,
    });
    if (!updated) {
      return res.status(422).json({
        error: "Reserva não encontrada, já cancelada ou valor pago divergente da tarifa fechada.",
      });
    }

    onTrace({
      timestampIso: new Date().toISOString(),
      agentId: driverId,
      phase: "booking_confirmed",
      summary: `Pix confirmado via webhook BCB (${endToEndId}) para ${updated.bookingId} — R$ ${centsToBrl(paidAmountCents).toFixed(2)}.`,
    });

    // Notify driver on Email & WhatsApp that Pix payment was confirmed + resend both Google Maps links!
    const trk = srv.ledger.getBookingTracking(driverId, updated.bookingId);
    if (
      trk &&
      trk.pickupLat !== undefined &&
      trk.pickupLng !== undefined &&
      trk.dropoffLat !== undefined &&
      trk.dropoffLng !== undefined
    ) {
      const contacts = openRideBoard.getClaimedContactsForDriver(driverId, [updated.bookingId]);
      const paidSlot = srv.ledger.getBookingById(driverId, updated.bookingId);
      void notifyDriverBooking({
        driverId,
        bookingId: updated.bookingId,
        passengerName: updated.passengerId,
        passengerContact: contacts[updated.bookingId],
        fareCents: paidAmountCents,
        pickup: {
          lat: trk.pickupLat,
          lng: trk.pickupLng,
          zoneLabel: trk.pickupLabel ?? "Embarque",
        },
        dropoff: {
          lat: trk.dropoffLat,
          lng: trk.dropoffLng,
          zoneLabel: trk.dropoffLabel ?? "Destino",
        },
        // BUG-07 fix: use actual ride scheduled start time rather than booking creation timestamp
        scheduledAtIso: paidSlot?.startAtIso ?? updated.bookedAtIso,
        isPixPaid: true,
      });
    }

    return res.json({
      ok: true,
      settlement: { ...updated, cancelTokenHash: undefined },
    });
  });

  // ------------------------------------------------------------------
  // Backwards-Compatible Param Driver API (Strictly Tenant-Isolated with 403!)
  // ------------------------------------------------------------------
  app.get("/api/driver/:driverId/events", requireDriverAccessForParam, (req, res) => {
    const driverId = String(req.params.driverId);
    if (!drivers.has(driverId)) {
      return res.status(404).json({ error: "Driver not found" });
    }
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders();

    let bucket = driverAlertClients.get(driverId);
    if (!bucket) {
      bucket = new Set();
      driverAlertClients.set(driverId, bucket);
    }
    bucket.add(res);

    res.write(
      `data: ${JSON.stringify({
        timestampIso: new Date().toISOString(),
        agentId: driverId,
        phase: "discovery",
        summary: "Central de notificações ao vivo conectada (SSE).",
      })}\n\n`,
    );

    req.on("close", () => {
      bucket?.delete(res);
    });
  });

  app.get("/api/driver/:driverId/dashboard", requireDriverAccessForParam, (req, res) => {
    const srv = drivers.get(String(req.params.driverId));
    if (!srv) return res.status(404).json({ error: "Driver not found" });
    const pix = auth.getPixConfig(srv.driverId) ?? demoPixMap.get(srv.driverId);
    return res.json({
      mode,
      driverId: srv.driverId,
      url: srv.url,
      hasPixKeyConfigured: Boolean(pix?.pixKey),
      policy: srv.policy,
      activeSlots: srv.ledger.listActiveSlots(srv.driverId),
      settlements: srv.ledger.listBookingSettlements(srv.driverId).map((s) => ({
        ...s,
        cancelTokenHash: undefined,
      })),
      trackings: srv.ledger.listBookingTrackings(srv.driverId),
      recentTraces: traces.filter((t) => t.agentId === srv.driverId).slice(-25),
    });
  });

  app.put("/api/driver/:driverId/policy", requireDriverAccessForParam, async (req, res) => {
    const driverId = String(req.params.driverId);
    const srv = drivers.get(driverId);
    if (!srv) return res.status(404).json({ error: "Driver not found" });
    try {
      const editable = pickEditablePolicyFields(req.body);
      const updated = srv.updatePolicy({
        ...srv.policy,
        ...editable,
        driverId,
        // Never allow overriding compliance or bypassing anti-SSRF via trustedPeers here
        compliance: srv.policy.compliance,
        trustedPeers: srv.policy.trustedPeers,
      });
      saveDriverPolicyAtomic(path.join(dataDir, "policies", `${driverId}.json`), updated);
      await directory.registerAgent({
        url: srv.url,
        baseLocation: srv.policy.baseLocation,
        ttlSeconds: 600,
      }).catch(() => {});
      return res.json({ ok: true, policy: updated });
    } catch (err) {
      return res.status(422).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post("/api/driver/:driverId/block", requireDriverAccessForParam, (req, res) => {
    const driverId = String(req.params.driverId);
    const srv = drivers.get(driverId);
    if (!srv) return res.status(404).json({ error: "Driver not found" });
    try {
      const result = srv.ledger.blockSlot({
        driverId,
        startAtIso: String(req.body?.startAtIso ?? ""),
        endAtIso: String(req.body?.endAtIso ?? ""),
        reason: req.body?.reason ? String(req.body.reason) : "bloqueio_manual",
      });
      return res.status(result.ok ? 200 : 409).json(result);
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // Mount Wave 9.3 Sovereign Driver Wallet + Assistente Moeda / Sekundo API Router
  const buildDriverFinanceContext = (driverId: string): DriverFinanceContext | undefined => {
    const srv = drivers.get(driverId);
    const policyFile = path.join(dataDir, "policies", `${driverId}.json`);
    const policy =
      srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
    if (!policy) return undefined;
    const financeStore = getOrCreateDriverFinanceStore(driverId);
    const fallbackLedger = srv?.ledger ?? webhookLedger;
    return {
      driverId,
      policy,
      ledger: fallbackLedger,
      financeStore,
      savePolicyOperatingCostPerKmCents: (nextCents: number) => {
        const clamped = Math.max(0, Math.min(5000, Math.round(nextCents)));
        const merged = DriverPolicySchema.parse({
          ...policy,
          operatingCostPerKmCents: clamped,
        });
        const updated = srv ? srv.updatePolicy(merged) : merged;
        if (fs.existsSync(policyFile)) {
          saveDriverPolicyAtomic(policyFile, updated);
        }
        return updated;
      },
    };
  };

  app.use(
    createWalletAndMoedaRouter({
      requireDriverSession: (req, res) => {
        const session = resolveSessionDriver(req);
        if (!session) {
          res.status(401).json({ error: "Faça login com sua conta de motorista." });
          return null;
        }
        return session;
      },
      getDriverFinanceContext: buildDriverFinanceContext,
      listAllDriverFinanceContexts: () => {
        // Only inspect accounts that explicitly opted into Cloud Vault so unapproved / Local-First accounts never spawn empty SQLite files on disk!
        const ids = new Set<string>([
          ...drivers.keys(),
          ...auth.listAccounts().map((a) => a.driverId),
        ]);
        const list: DriverFinanceContext[] = [];
        for (const id of ids) {
          if (!auth.getFinanceCloudSyncEnabled(id)) continue;
          const ctx = buildDriverFinanceContext(id);
          if (ctx) list.push(ctx);
        }
        return list;
      },
      isCloudSyncEnabled: (driverId) => auth.getFinanceCloudSyncEnabled(driverId),
      setCloudSyncEnabled: (driverId, enabled) => auth.setFinanceCloudSyncEnabled(driverId, enabled),
      peerAuth,
      apiKeyRateLimiter: financeApiKeyRateLimiter,
      getClientIp,
      nowMs: () => nowFn().getTime(),
    }),
  );

  // Global Express 5 JSON error handler (ensures 413/400/500 always return clean JSON, never HTML stack traces)
  app.use(
    (
      err: Error & { status?: number; statusCode?: number; type?: string },
      _req: express.Request,
      res: express.Response,
      _next: express.NextFunction,
    ) => {
      if (res.headersSent) return;
      if (err?.type === "entity.too.large" || err?.status === 413) {
        return res.status(413).json({
          code: "PAYLOAD_TOO_LARGE",
          error: "Corpo da requisição excede o limite permitido.",
        });
      }
      if (err?.type === "entity.parse.failed" || (err instanceof SyntaxError && err?.status === 400)) {
        return res.status(400).json({
          code: "INVALID_JSON",
          error: "JSON malformado no corpo da requisição.",
        });
      }
      const status =
        typeof err?.statusCode === "number" && err.statusCode >= 400 && err.statusCode < 600
          ? err.statusCode
          : typeof err?.status === "number" && err.status >= 400 && err.status < 600
            ? err.status
            : 500;
      return res.status(status).json({
        code: status >= 500 ? "INTERNAL_ERROR" : "REQUEST_ERROR",
        error:
          status >= 500
            ? "Erro interno temporário. Tente novamente em instantes."
            : err?.message || "Erro ao processar requisição.",
      });
    },
  );

  const server = await new Promise<Server>((resolve, reject) => {
    const srv = app.listen(requestedPort, host, () => resolve(srv));
    srv.on("error", reject);
  });

  const addr = server.address() as AddressInfo;
  const url = `http://${host}:${addr.port}`;
  if (!explicitPublicBaseUrl) {
    resolvedPublicBaseUrl = url;
  }

  return {
    mode,
    requireKyc,
    supportPixEnabled: Boolean(supportPixConfig),
    url,
    port: addr.port,
    adminToken,
    reviewerPassword,
    pixWebhookSecret,
    drivers,
    auth,
    kycVault,
    avatarStore,
    rideChat,
    recommendations,
    mapsGovernor,
    liveNotifications,
    paymentAdapter,
    geocoder,
    telemetry,
    directory,
    openRideBoard,
    fleetSimulator,
    traces,
    server,
    async close() {
      fleetSimulator.stop();
      clearInterval(telemetryBroadcastTimer);
      clearInterval(directoryRefreshTimer);
      clearInterval(kycPurgeTimer);
      for (const res of telemetrySseClients) res.end();
      telemetrySseClients.clear();
      telemetrySseByIp.clear();
      for (const bucket of liveFeedSseClients.values()) {
        for (const res of bucket) res.end();
        bucket.clear();
      }
      liveFeedSseClients.clear();
      for (const bucket of driverAlertClients.values()) {
        for (const res of bucket) res.end();
        bucket.clear();
      }
      for (const bucket of bookingTrackingClients.values()) {
        for (const res of bucket) res.end();
        bucket.clear();
      }
      for (const bucket of openRequestStreamClients.values()) {
        for (const res of bucket) res.end();
        bucket.clear();
      }
      openRequestStreamClients.clear();
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await Promise.all(
        [...drivers.values()].map(async (d) => {
          await d.close();
          d.ledger.close();
        }),
      );
      for (const store of driverFinanceStores.values()) {
        store.close();
      }
      driverFinanceStores.clear();
      auth.close();
      rideChat.close();
      recommendations.close();
      mapsGovernor.close();
      liveNotifications.close();
      telemetry.close();
      directory.close();
      webhookLedger.close();
      openRideBoard.close();
    },
  };
}

const isDirectEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(import.meta.filename);

if (isDirectEntry) {
  loadLocalDotEnvIfPresent();
  const cliModeArg = process.argv.find((a) => a.startsWith("--mode="))?.slice("--mode=".length);
  const effectiveMode = (cliModeArg ?? process.env.OPENRIDE_MODE)?.toLowerCase() === "real" ? "real" : "demo";
  const isProdReal = effectiveMode === "real" && process.env.NODE_ENV === "production";
  if (effectiveMode === "real" && !isProdReal) {
    try {
      validateRealModeSecrets({
        networkSecret: process.env.OPENRIDE_NETWORK_SECRET,
        pixWebhookSecret: process.env.OPENRIDE_PIX_WEBHOOK_SECRET,
        reviewerPassword: process.env.OPENRIDE_REVIEWER_PASSWORD,
        kycVaultKey: process.env.OPENRIDE_KYC_VAULT_KEY ?? process.env.OPENRIDE_NETWORK_SECRET,
      });
    } catch (err) {
      console.warn(
        `[OpenRide Warning] ${err instanceof Error ? err.message : String(err)} (em NODE_ENV=production o boot será bloqueado).`,
      );
    }
  }
  startPilotGateway({ strictProductionSecrets: isProdReal })
    .then((gw) => {
      console.log(`\nOpenRide Pilot Gateway v${OPENRIDE_APP_VERSION} [MODO=${gw.mode.toUpperCase()} · KYC_CNH_EAR=${gw.requireKyc ? "ON" : "OFF"}] em ${gw.url}`);
      console.log(`  • Mapa Vivo & Raio-X da Via:   ${gw.url}/map`);
      console.log(`  • Cadastro de Motorista Real:  ${gw.url}/cadastro`);
      console.log(`  • Painel Privado (Cookie):     ${gw.url}/meu-painel`);
      console.log(`  • Painel Revisor CNH/EAR:      ${gw.url}/admin/verificacao`);
      if (gw.supportPixEnabled) {
        console.log(`  • Apoie o OpenRide (Pix):      ${gw.url}/apoiar`);
      }
      console.log(`  • Diretório Federado A2A:      ${gw.url}/api/directory/discover`);
      if (gw.mode === "demo" && gw.adminToken) {
        console.log(`  • Link Demo (Alfa):            ${gw.url}/book/driver-alfa`);
        console.log(`  • Token Admin Demo (dev only): ${gw.adminToken}`);
      } else {
        console.log(`  • MODO REAL: 0 motoristas fictícios, 0 carros simulados.`);
        if (!process.env.OPENRIDE_PUBLIC_BASE_URL && !process.env.OPENRIDE_DOMAIN) {
          console.warn(
            "[OpenRide Warning] Defina OPENRIDE_PUBLIC_BASE_URL (ex.: https://openride.network) para evitar Host header poisoning.",
          );
        }
        if (!process.env.OPENRIDE_OPERATOR_NAME || !process.env.OPENRIDE_LEGAL_CONTACT_EMAIL) {
          console.warn(
            "[OpenRide Warning] Defina OPENRIDE_OPERATOR_NAME e OPENRIDE_LEGAL_CONTACT_EMAIL no deploy/.env para exibir responsável legal/DPO em /termos e /privacidade.",
          );
        }
      }
      console.log("");

      const shutdown = async () => {
        await gw.close();
        process.exit(0);
      };
      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);
    })
    .catch((err) => {
      console.error("Erro ao iniciar Pilot Gateway:", err);
      process.exit(1);
    });
}
