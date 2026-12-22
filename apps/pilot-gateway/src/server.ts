import crypto from "node:crypto";
import fs from "node:fs";
import type { Server } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import path from "node:path";
import express from "express";
import { AgentCard } from "@a2a-js/sdk";
import {
  CANONICAL_SERVICE_ROLES,
  DriverPolicySchema,
  HmacJwtPeerAuth,
  OPENRIDE_APP_VERSION,
  OPENRIDE_DISPATCH_EXTENSION_URI,
  OPENRIDE_DISPATCH_PROTOCOL_VERSION,
  aggregateRoleCompliance,
  centsToBrl,
  extractBearerToken,
  generateMandateKeyPair,
  isRoleEnabled,
  parseEnabledRolesEnv,
  type CancellationActor,
  type DriverPolicy,
  type Ed25519PublicKeyJwk,
  type GeocodingPort,
  type KycDocumentKind,
  type RideQuoteOffer,
} from "@openride/protocol";
import {
  BcbPixApiPaymentAdapter,
  ByokCardGatewayAdapter,
  OsmBrazilGeocoder,
  OsrmRoutingAdapter,
  SqliteScheduleLedger,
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
  signAgentCardInPlace,
  type AgentTraceEvent,
  type DriverFinanceActionHandler,
  type RunningDriverAgentServer,
} from "@openride/agents";
import { FederatedDirectoryService } from "@openride/directory";
import { FleetTelemetrySimulator, TelemetryEngine } from "@openride/telemetry";
import {
  DriverAuthService,
  type AuthenticatedDriver,
  type AuthenticatedPassenger,
} from "./driver-auth.js";
import { DriverAvatarStore } from "./avatar-store.js";
import { RideChatService } from "./ride-chat.js";
import { RecommendationService } from "./recommendations.js";
import {
  LiveNotificationService,
  type LiveActivityCategory,
  type LiveNotificationServiceOptions,
} from "./live-notifications.js";
import {
  resolveGoogleOAuthConfigFromEnv,
  type GoogleOAuthConfig,
} from "./google-oauth.js";
import {
  GuardedCascadeGeocoder,
  GuardedRoutePreviewService,
  MapsBudgetGovernor,
  resolveMapsGuardrailConfigFromEnv,
  type MapsGuardrailConfig,
} from "./maps-guardrail.js";
import { parseNaturalRideIntentAsync } from "./intent-parser.js";
import { EncryptedKycVault } from "./kyc-vault.js";
import { SAFETY_VAULT_DEFAULT_TTL_MS, SafetyRecordingVault } from "./safety-recording-vault.js";
import { startRideLifecycleMonitor, type RideLifecycleMonitorHandle } from "./ride-monitor.js";
import { decryptBookingSecret } from "./passenger-reputation.js";
import {
  buildDriverDiscoveryProfile,
  buildHubRootAgentCard,
  createGatewayA2aPassengerHooks,
  ensureApprovedDriverAttestations,
} from "./a2a-discovery-helpers.js";
import { OpenRideBoardService, type OpenRideRequestPublic } from "./open-ride-board.js";
import {
  createGatewayPreParseAuthGuard,
  enforceA2aJsonRpcRateLimit,
  isAuthorizedA2aPeerJwt,
} from "./pre-parse-guards.js";
import { SlidingWindowRateLimiter } from "./rate-limiter.js";
import {
  findOpenRidesWithinDriverRadius,
  formatBookingConfirmedDriverMessage,
  formatOpenRidesDigestMessage,
  matchDriversForOpenRide,
  type ActiveRideDropoffInfo,
  type DriverDispatchCandidate,
} from "./dispatch-matcher.js";
import {
  createWhatsAppAlertNotifierFromEnv,
  type WhatsAppAlertNotifierPort,
} from "./whatsapp-alerts.js";
import {
  createEmailAlertNotifierFromEnv,
  formatBookingConfirmedDriverEmail,
  formatMapsGuardrailAlertEmail,
  formatOpenRidesDigestEmail,
  normalizeEmailAddress,
  type EmailAlertNotifierPort,
} from "./email-alerts.js";
import {
  loadLocalDotEnvIfPresent,
  resolveSupportPixConfigFromEnv,
  type SupportPixConfig,
} from "./support-pix.js";
import { createWhatsAppWebhookRouter } from "./whatsapp-webhook.js";
import { DriverAgentMultiplexer } from "./driver-multiplexer.js";
import {
  AgentIdentityStore,
  deriveIssuerDidFromBaseUrl,
} from "./agent-identity-store.js";
import { SqliteCarpoolStore } from "./carpool-store.js";
import { createCarpoolRouter } from "./routes/carpool-routes.js";
import {
  createWalletAndMoedaRouter,
  type DriverFinanceContext,
} from "./routes/wallet-routes.js";
import {
  buildAvatarScopedToken as signAvatarScopedToken,
  computeDynamicEtaKmMin,
  getClientIp,
  resolveIsolatedVaultDir,
  safeWriteSse,
  sweepExpiredShareTrackingStreams,
  timingSafeEqualString,
  validateRealModeSecrets,
} from "./gateway-helpers.js";
import type { GatewayRouteContext, PassengerBookingAuthResult } from "./routes/gateway-context.js";
import { createAdminRouter } from "./routes/admin-routes.js";
import { createDriverAuthRouter } from "./routes/driver-auth-routes.js";
import { createDriverOpsRouter } from "./routes/driver-ops-routes.js";
import { createOpenRequestsRouter } from "./routes/open-requests-routes.js";
import { createPassengerAuthRouter } from "./routes/passenger-auth-routes.js";
import { createPublicBookingRouter } from "./routes/public-booking-routes.js";
import {
  createSafetyRecordingRouter,
  summarizeBookingRecordingStatus,
} from "./routes/safety-recording-routes.js";
import { createTelemetryDirectoryRouter } from "./routes/telemetry-directory-routes.js";
import { createPaymentByokDriverRouter, createPaymentByokWebhookRouter, releaseByokPreAuthOnCancellation } from "./routes/payment-byok-routes.js";

export { validateRealModeSecrets };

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
  /** Require passengers to log in with a verified email/Google account before requesting rides */
  requirePassengerAuth?: boolean;
  /** Enforce monotonic ride lifecycle (CONFIRMED -> EN_ROUTE_PICKUP -> ARRIVED_PICKUP -> IN_PROGRESS -> COMPLETED + boarding PIN) */
  strictRideLifecycle?: boolean;
  /** Periodic interval (ms) for scheduled ride reminders & stale-GPS watchdog (default 60_000) */
  rideMonitorIntervalMs?: number;
  /** Optional custom fetch implementation for Google OAuth & Google Drive uploads (for tests) */
  googleOAuthFetchImpl?: typeof fetch;
  byokCardFetchImpl?: typeof fetch;
  allowByokSimulator?: boolean;
  /** Optional Google OAuth 2.0 credentials (defaults to OPENRIDE_GOOGLE_CLIENT_ID / SECRET env) */
  googleOAuth?: Partial<GoogleOAuthConfig> | null;
  /** Optional Wave 12 zero-card Maps Guardrail configuration (HERE / Geoapify / LocationIQ + SQLite cache) */
  mapsGuardrail?: MapsGuardrailConfig;
  /** Optional Wave 13 Web Push & MSN Live Central configuration */
  liveNotifications?: LiveNotificationServiceOptions;
  /** Optional Wave 3 LRU cap for simultaneously warm in-process A2A driver runtimes (default 100) */
  maxWarmDriverRuntimes?: number;
  /** Optional Wave 16/18 gradual rollout allowlist (comma-separated roles/wildcards, or array; defaults to OPENRIDE_ENABLED_ROLES env) */
  enabledRoles?: string | ReadonlyArray<string> | null;
  /** Optional global disk cap (bytes) for the SafetyRecordingVault (default 2 GB) */
  safetyVaultMaxTotalBytes?: number;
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
  multiplexer: DriverAgentMultiplexer;
  auth: DriverAuthService;
  agentIdentities: AgentIdentityStore;
  carpoolStore: SqliteCarpoolStore;
  kycVault: EncryptedKycVault;
  safetyVault: SafetyRecordingVault;
  rideMonitor: RideLifecycleMonitorHandle;
  avatarStore: DriverAvatarStore;
  rideChat: RideChatService;
  recommendations: RecommendationService;
  mapsGovernor: MapsBudgetGovernor;
  liveNotifications: LiveNotificationService;
  paymentAdapter: BcbPixApiPaymentAdapter;
  byokCardGateway: ByokCardGatewayAdapter;
  geocoder: GeocodingPort;
  telemetry: TelemetryEngine;
  directory: FederatedDirectoryService;
  openRideBoard: OpenRideBoardService;
  fleetSimulator: FleetTelemetrySimulator;
  traces: AgentTraceEvent[];
  server: Server;
  close(): Promise<void>;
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
  const initialIssuerDisplayName =
    (options.legalOperatorName ?? process.env.OPENRIDE_OPERATOR_NAME ?? "").trim() ||
    "OpenRide Pilot Verifier";
  const initialIssuerBase =
    (options.publicBaseUrl ?? process.env.OPENRIDE_PUBLIC_BASE_URL ?? "").trim() ||
    (process.env.OPENRIDE_DOMAIN ? `https://${process.env.OPENRIDE_DOMAIN.trim()}` : "https://openride.network");
  const agentIdentities = new AgentIdentityStore(
    path.join(dataDir, "db", "agent-identities.sqlite"),
    kycVaultKey,
    initialIssuerDisplayName,
  );
  await agentIdentities.ensureIssuerIdentity(deriveIssuerDidFromBaseUrl(initialIssuerBase));
  const kycVault = new EncryptedKycVault(
    resolveIsolatedVaultDir(process.env.OPENRIDE_KYC_VAULT_DIR, path.join(dataDir, "kyc-vault")),
    kycVaultKey,
  );
  const safetyVault = new SafetyRecordingVault(
    resolveIsolatedVaultDir(process.env.OPENRIDE_SAFETY_VAULT_DIR, path.join(dataDir, "safety-vault")),
    kycVaultKey,
    { maxTotalBytes: options.safetyVaultMaxTotalBytes },
  );
  const avatarStore = new DriverAvatarStore(path.join(dataDir, "avatars"));
  const rideChat = new RideChatService(path.join(dataDir, "db", "chat.sqlite"));
  const recommendations = new RecommendationService(
    path.join(dataDir, "db", "recommendations.sqlite"),
    networkSecret,
  );
  const isProdDefault = process.env.NODE_ENV === "production";
  const requirePassengerAuth =
    options.requirePassengerAuth ??
    (process.env.OPENRIDE_REQUIRE_PASSENGER_AUTH !== undefined
      ? process.env.OPENRIDE_REQUIRE_PASSENGER_AUTH.toLowerCase() === "true"
      : isProdDefault);
  const strictRideLifecycle =
    options.strictRideLifecycle ??
    (process.env.OPENRIDE_STRICT_RIDE_LIFECYCLE !== undefined
      ? process.env.OPENRIDE_STRICT_RIDE_LIFECYCLE.toLowerCase() === "true"
      : isProdDefault);
  const googleOAuthFetchImpl = options.googleOAuthFetchImpl;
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

  const loginRateLimiter = new SlidingWindowRateLimiter(options.loginRateLimitMax ?? 5, options.loginRateLimitWindowMs ?? 15 * 60_000);
  const loginIpRateLimiter = new SlidingWindowRateLimiter(25, 15 * 60_000);
  const reviewerRateLimiter = new SlidingWindowRateLimiter(options.loginRateLimitMax ?? 5, options.loginRateLimitWindowMs ?? 15 * 60_000);
  const adminGlobalRateLimiter = new SlidingWindowRateLimiter(15, 15 * 60_000);
  const emailLoginRateLimiter = new SlidingWindowRateLimiter(12, 15 * 60_000);
  const emailResetRateLimiter = new SlidingWindowRateLimiter(3, 15 * 60_000);
  const registerRateLimiter = new SlidingWindowRateLimiter(10, 15 * 60_000);
  const openRequestRateLimiter = new SlidingWindowRateLimiter(10, 15 * 60_000);
  const telemetryPingRateLimiter = new SlidingWindowRateLimiter(60, 60_000);
  const a2aProxyRateLimiter = new SlidingWindowRateLimiter(120, 60_000);
  const peerA2aRateLimiter = new SlidingWindowRateLimiter(240, 60_000);
  const mediaUploadRateLimiter = new SlidingWindowRateLimiter(6, 60_000);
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
    (driverId) => auth.getDirectPaymentConfig(driverId) ?? demoPixMap.get(driverId),
    (driverId) => auth.getPixApiConfig(driverId),
    { allowSimulatorFallback: allowPixSimulatorFallback },
  );
  const allowByokSimulator = options.allowByokSimulator ?? (mode !== "real");
  const byokCardGateway = new ByokCardGatewayAdapter((id) => auth.getDriverByokGatewayConfig(id), { fetchImpl: options.byokCardFetchImpl, allowSimulatorFallback: allowByokSimulator });
  const paymentPort = paymentAdapter;

  // Allow any registered driver in this closed network to issue/verify peer JWTs
  const peerAuth = new HmacJwtPeerAuth(networkSecret);
  const gatewayMandateKeys = await generateMandateKeyPair();
  const internalGatewaySecret = crypto.randomBytes(24).toString("hex");
  let gatewayListening = false;
  let boundGatewayOrigin: string | null = null;

  const getLocalDriverOrigins = (): ReadonlySet<string> => {
    const origins = new Set<string>();
    if (boundGatewayOrigin) {
      origins.add(boundGatewayOrigin);
    }
    for (const srv of drivers.values()) {
      try {
        origins.add(new URL(srv.url).origin);
      } catch {
        // Ignore malformed local url
      }
    }
    return origins;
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

  let multiplexerRef: DriverAgentMultiplexer | undefined;
  const buildAgentDiscoveryProfile = (driverId: string, policyOverride?: DriverPolicy) => {
    const srv = multiplexerRef?.drivers.get(driverId);
    const policy = policyOverride ?? srv?.policy;
    if (!policy) return undefined;
    return buildDriverDiscoveryProfile({
      driverId,
      policy,
      srv,
      auth,
      recommendations,
      requirePassengerAuth,
    });
  };
  const a2aPassengerHooks = createGatewayA2aPassengerHooks({
    auth,
    nowFn,
    getLedger: () => multiplexer.sharedLedger,
    kycVaultKey,
    getPublicBaseUrlFallback: () =>
      explicitPublicBaseUrl || resolvedPublicBaseUrl || "https://openride.network",
    buildBookingTrackingSnapshot: (dId, bId, opts) =>
      buildBookingTrackingSnapshot(dId, bId, opts),
  });

  const rawEnabledRoles: string | null | undefined =
    options.enabledRoles === undefined
      ? process.env.OPENRIDE_ENABLED_ROLES
      : options.enabledRoles === null || typeof options.enabledRoles === "string"
        ? options.enabledRoles
        : [...options.enabledRoles].join(",");
  const enabledRoles: ReadonlySet<string> | null = parseEnabledRolesEnv(rawEnabledRoles);

  // Wave 3 — Single-router A2A driver multiplexer + shared SQLite ledger (db/drivers-ledger.sqlite)
  const multiplexer = new DriverAgentMultiplexer({
    dataDir,
    routing: routingPort,
    paymentPort,
    peerAuth,
    enforceFutureSchedule: mode === "real",
    now: nowFn,
    requirePassengerCancelToken: true,
    trustedMandatePublicKeys: [gatewayMandateKeys.publicKeyJwk as Record<string, unknown>],
    enabledRoles,
    getPeerNetworkSecurity: () => ({
      allowLoopback: mode !== "real",
      allowedOrigins: getLocalDriverOrigins,
    }),
    buildFinanceActionHandler: buildDriverFinanceActionHandler,
    getDiscoveryProfile: (driverId, policy) => buildAgentDiscoveryProfile(driverId, policy),
    requireAuthenticatedPassenger: requirePassengerAuth,
    gatewayInternalAuth: (req) => {
      const hdr = req.headers["x-openride-gateway-auth"];
      if (typeof hdr !== "string" || !timingSafeEqualString(hdr, internalGatewaySecret)) {
        return null;
      }
      const rawPaxId = req.headers["x-openride-gateway-passenger-id"];
      const passengerId =
        typeof rawPaxId === "string" && rawPaxId.trim().length > 0 && rawPaxId.trim().length <= 120
          ? rawPaxId.trim()
          : "__gateway_internal__";
      return {
        passengerId,
        scopes: ["openride:passenger:*"],
      };
    },
    ...a2aPassengerHooks,
    onTrace,
    maxWarmRuntimes: options.maxWarmDriverRuntimes ?? 100,
  });
  multiplexerRef = multiplexer;
  multiplexer.migrateLegacyPerDriverDatabases(nowFn().toISOString());
  const carpoolStore = new SqliteCarpoolStore(multiplexer.sharedLedger.getDatabase());

  const drivers = multiplexer.drivers;
  const getOrCreateDriverFinanceStore = (_driverId: string): SqliteDriverFinanceStore => {
    return multiplexer.sharedFinanceStore;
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

  const getRequiredKycKindsForDriver = (driverId: string): KycDocumentKind[] => {
    const srv = drivers.get(driverId);
    const policyFile = path.join(dataDir, "policies", `${driverId}.json`);
    const policy =
      srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
    if (!policy) return ["cnh_ear", "vehicle_crlv"];
    const primaryRole = policy.primaryRole ?? "mobility.passenger.private";
    const allRoles =
      policy.serviceRoles && policy.serviceRoles.length > 0
        ? Array.from(new Set([primaryRole, ...policy.serviceRoles]))
        : [primaryRole];
    return aggregateRoleCompliance(allRoles).requiredKycDocKinds;
  };

  const directory = new FederatedDirectoryService({
    nodeId: mode === "real" ? "openride-real-directory" : "openride-demo-directory",
    dbPath: path.join(dataDir, "db", "directory.sqlite"),
    // SEC-C2: External directory sync/register MUST block loopback in real mode;
    // trusted local gateway drivers pass allowLoopbackOverride: true explicitly.
    allowLoopback: mode !== "real",
    defaultTtlSeconds: 600,
    trustedIssuerKeys: () => {
      const doc = agentIdentities.getCachedIssuerPublicDocument();
      if (!doc) return new Map<string, Ed25519PublicKeyJwk>();
      return new Map<string, Ed25519PublicKeyJwk>([[doc.issuerDid, doc.publicKeyJwk]]);
    },
    revokedAttestationIds: () =>
      new Set(agentIdentities.listRevocations(5000, nowFn().toISOString()).map((r) => r.attestationId)),
  });

  const bootAndRegisterDriver = async (policy: DriverPolicy): Promise<RunningDriverAgentServer> => {
    const identity = await agentIdentities.getOrCreateAgentIdentity(policy.driverId);
    const attestations = await ensureApprovedDriverAttestations({
      policy,
      auth,
      agentIdentities,
      nowMs: nowFn().getTime(),
    });
    const srv = multiplexer.registerDriver(policy, { identity, attestations });
    await signAgentCardInPlace(srv.agentCard, identity, nowFn().toISOString());
    if (gatewayListening) {
      await directory.registerAgent({
        url: srv.url,
        baseLocation: srv.policy.baseLocation,
        ttlSeconds: 600,
        allowLoopbackOverride: true,
        trustedLocalRegistration: true,
      });
      reconcileLocalTrustedPeerUrls();
    }
    return srv;
  };

  const decommissionDriverAgent = async (driverId: string): Promise<void> => {
    directory.removeAgent(driverId);
    onClearDriverPresence?.(driverId);
    closeDriverSseStreams(driverId);
    await multiplexer.unregisterDriver(driverId);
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
          trustedLocalRegistration: true,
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
        agentIdentities.revokeDriverAttestations(
          driverId,
          "cnh_or_crlv_expired",
          new Date(nowMs).toISOString(),
        );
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
        serviceRoles: srv.policy.serviceRoles ?? [srv.policy.primaryRole ?? "mobility.passenger.private"],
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
          serviceRoles: srv.policy.serviceRoles ?? [srv.policy.primaryRole ?? "mobility.passenger.private"],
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
  const passenger = new PassengerAgentClient({
    allowLoopback: mode !== "real",
    allowedOrigins: getLocalDriverOrigins,
    getTrustedHeadersForOrigin: (origin) =>
      boundGatewayOrigin && origin === boundGatewayOrigin
        ? { "x-openride-gateway-auth": internalGatewaySecret }
        : undefined,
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

  const bookingTrackingClients = new Map<string, Set<express.Response>>();
  const shareTrackingClients = new Map<string, Set<express.Response>>();
  const buildAvatarScopedToken = (driverId: string, bookingId: string, cancelToken: string): string =>
    signAvatarScopedToken(networkSecret, driverId, bookingId, cancelToken, Math.floor(nowFn().getTime() / 1000) + 4 * 3600);

  // SEC-P1-4 fix: ALWAYS derive scoped `?at=` from settlement.cancelTokenHash when bookingId is present (even on SSE without raw token)
  const buildDriverAvatarUrl = (
    driverId: string,
    bookingContext?: { bookingId: string; token?: string },
  ): string | undefined => {
    if (!avatarStore.hasAvatar(driverId)) return undefined;
    const base = `/api/public/drivers/${encodeURIComponent(driverId)}/avatar`;
    if (bookingContext?.bookingId) {
      const ledger = drivers.get(driverId)?.ledger ?? multiplexer.sharedLedger;
      const settlement = ledger.getBookingSettlement(driverId, bookingContext.bookingId);
      if (settlement?.cancelTokenHash) {
        const scopedAt = buildAvatarScopedToken(
          driverId,
          bookingContext.bookingId,
          settlement.cancelTokenHash,
        );
        return `${base}?bookingId=${encodeURIComponent(bookingContext.bookingId)}&at=${encodeURIComponent(scopedAt)}`;
      }
      if (bookingContext.token) {
        return `${base}?bookingId=${encodeURIComponent(bookingContext.bookingId)}&token=${encodeURIComponent(bookingContext.token)}`;
      }
    }
    const privacy = auth.getDriverProfilePrivacy(driverId);
    return privacy.showAvatarPublicly ? base : undefined;
  };

  const buildBookingTrackingSnapshot = (
    driverId: string,
    bookingId: string,
    passengerTokenOrOpts?: string | { passengerToken?: string; includePrivateSecrets?: boolean; publicShareMode?: boolean },
  ) => {
    const opts = typeof passengerTokenOrOpts === "string"
      ? { passengerToken: passengerTokenOrOpts, includePrivateSecrets: true, publicShareMode: false }
      : {
          passengerToken: passengerTokenOrOpts?.passengerToken,
          includePrivateSecrets: passengerTokenOrOpts?.includePrivateSecrets ?? false,
          publicShareMode: passengerTokenOrOpts?.publicShareMode ?? false,
        };
    const srv = drivers.get(driverId);
    // BUG-BE-4: Fall back to sharedLedger when driver is offline/suspended so passenger booking history stays accessible.
    const ledger = srv?.ledger ?? multiplexer.sharedLedger;
    const slot = ledger.getBookingById(driverId, bookingId);
    const settlement = ledger.getBookingSettlement(driverId, bookingId);
    const tracking = ledger.getBookingTracking(driverId, bookingId);
    if (!slot && !settlement && !tracking) return null;
    const driverDisplayName =
      srv?.policy.displayName ?? auth.getAccountPrivacyRecord(driverId)?.displayName ?? driverId;
    const vehicle = auth.getVehicleInfo(driverId);
    const hasVehicle = Boolean(vehicle.model || vehicle.color || vehicle.plate || vehicle.year);
    const liveStatus =
      tracking?.liveStatus ??
      (settlement?.rideStatus === "COMPLETED" ? "COMPLETED" : settlement?.rideStatus === "CANCELLED" ? "CANCELLED" : "CONFIRMED");
    // SEC-P0-3: Only expose live driver GPS position when actively en-route / arrived / in-progress!
    const exposeDriverPos =
      (liveStatus === "EN_ROUTE_PICKUP" || liveStatus === "ARRIVED_PICKUP" || liveStatus === "IN_PROGRESS") &&
      tracking?.driverLat !== undefined &&
      tracking?.driverLng !== undefined;
    const driverPosition = exposeDriverPos
      ? { lat: tracking!.driverLat!, lng: tracking!.driverLng!, speedKmh: tracking!.driverSpeedKmh ?? 0, headingDeg: tracking!.driverHeadingDeg, updatedAtIso: tracking!.updatedAtIso }
      : undefined;
    const etaTarget =
      driverPosition && liveStatus === "EN_ROUTE_PICKUP" && tracking?.pickupLat !== undefined && tracking?.pickupLng !== undefined
        ? { target: "pickup" as const, to: { lat: tracking.pickupLat, lng: tracking.pickupLng } }
        : driverPosition && liveStatus === "IN_PROGRESS" && tracking?.dropoffLat !== undefined && tracking?.dropoffLng !== undefined
          ? { target: "dropoff" as const, to: { lat: tracking.dropoffLat, lng: tracking.dropoffLng } }
          : null;
    const dynamicEta = etaTarget && driverPosition
      ? { target: etaTarget.target, ...computeDynamicEtaKmMin(driverPosition, etaTarget.to, driverPosition.speedKmh) }
      : undefined;
    const breadcrumbs = liveStatus === "CONFIRMED"
      ? []
      : multiplexer.sharedLedger.listRouteBreadcrumbs(driverId, bookingId, 60).map((b) => ({
          lat: b.lat, lng: b.lng, speedKmh: b.speedKmh, headingDeg: b.headingDeg, recordedAtIso: b.recordedAtIso,
        }));
    const recordingStatus = summarizeBookingRecordingStatus(
      multiplexer.sharedLedger.listSafetyRecordingsForBooking(driverId, bookingId),
    );
    const includeSecrets = Boolean(opts.includePrivateSecrets && !opts.publicShareMode);
    const rawPin = includeSecrets ? decryptBookingSecret(tracking?.boardingPinEnc, kycVaultKey) : undefined;
    const rawShare = includeSecrets ? decryptBookingSecret(tracking?.shareTokenEnc, kycVaultKey) : undefined;
    return {
      bookingId,
      driverId,
      driverDisplayName,
      driverVehicle: hasVehicle ? vehicle : undefined,
      driverHasAvatar: avatarStore.hasAvatar(driverId),
      driverAvatarUrl: buildDriverAvatarUrl(driverId, { bookingId, token: opts.passengerToken }),
      driverCompletedRidesCount: ledger.countCompletedRides?.(driverId) ?? 0,
      liveStatus,
      paymentMethod: settlement?.paymentMethod ?? "pix_on_pickup",
      paymentStatus: settlement?.paymentStatus ?? "pay_on_pickup",
      paymentConfirmedByDriverAtIso: settlement?.paymentConfirmedByDriverAtIso,
      fareCents: settlement?.grossFareCents ?? slot?.fareCents ?? 0,
      scheduledAtIso: slot?.startAtIso,
      estimatedEndAtIso: slot?.endAtIso,
      arrivedPickupAtIso: tracking?.arrivedPickupAtIso,
      boardingPin: rawPin,
      boardingPinVerifiedAtIso: tracking?.boardingPinVerifiedAtIso,
      shareTrackingUrl: rawShare ? `${resolvedPublicBaseUrl}/track/${rawShare}` : undefined,
      passengerBoardingConfirmedAtIso: tracking?.passengerBoardingConfirmedAtIso,
      driverBoardingConfirmedAtIso: tracking?.driverBoardingConfirmedAtIso,
      terminatedEarlyReason: tracking?.terminatedEarlyReason,
      terminatedAtPosition:
        tracking?.terminatedAtLat !== undefined && tracking?.terminatedAtLng !== undefined
          ? { lat: tracking.terminatedAtLat, lng: tracking.terminatedAtLng }
          : undefined,
      sosAlert: tracking?.sosTriggeredAtIso
        ? { triggeredAtIso: tracking.sosTriggeredAtIso, triggeredBy: tracking.sosTriggeredBy ?? "passenger", lat: tracking.sosLat, lng: tracking.sosLng }
        : undefined,
      gpsStaleWarning: rideMonitor.isGpsStale(driverId, bookingId, nowFn().getTime()),
      recordingStatus,
      dynamicEta,
      breadcrumbs,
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
      driverPosition,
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
    if (targets && targets.size > 0) {
      const snap = buildBookingTrackingSnapshot(driverId, bookingId, {
        includePrivateSecrets: true,
      });
      if (snap) {
        const payload = `data: ${JSON.stringify(snap)}\n\n`;
        for (const res of [...targets]) {
          safeWriteSse(res, payload, () => {
            targets.delete(res);
            if (targets.size === 0) bookingTrackingClients.delete(key);
          });
        }
      }
    }
    const shareTargets = shareTrackingClients.get(key);
    if (shareTargets && shareTargets.size > 0) {
      const pubSnap = buildBookingTrackingSnapshot(driverId, bookingId, {
        publicShareMode: true,
        includePrivateSecrets: false,
      });
      if (pubSnap) {
        const payload = `data: ${JSON.stringify(pubSnap)}\n\n`;
        for (const res of [...shareTargets]) {
          safeWriteSse(res, payload, () => {
            shareTargets.delete(res);
            if (shareTargets.size === 0) shareTrackingClients.delete(key);
          });
        }
      }
    }
  };

  // Wave 21/22 background housekeeping: 7-day encrypted safety vault purge (respects SOS legal hold) + scheduled ride monitor
  const runSafetyVaultPurgeSync = (nowMs: number = nowFn().getTime()) => {
    const protectedIds = multiplexer.sharedLedger.listLegalHoldVaultFileIds();
    const purgedIds = safetyVault.purgeExpiredFiles(SAFETY_VAULT_DEFAULT_TTL_MS, nowMs, protectedIds);
    if (purgedIds.length > 0) {
      multiplexer.sharedLedger.reconcilePurgedSafetyVaultFiles(purgedIds, new Date(nowMs).toISOString());
    }
    multiplexer.sharedLedger.purgeOldRouteBreadcrumbs(nowMs);
  };
  runSafetyVaultPurgeSync();
  const safetyVaultPurgeTimer = setInterval(() => {
    try {
      runSafetyVaultPurgeSync();
    } catch {
      // Best-effort periodic LGPD housekeeping
    }
  }, 6 * 3_600_000);
  safetyVaultPurgeTimer.unref();

  const rideMonitor = startRideLifecycleMonitor({
    sharedLedger: multiplexer.sharedLedger,
    liveNotifications,
    onTrackingChanged: pushBookingTrackingUpdate,
    onSweepExpiredShareStreams: (nowMs) =>
      sweepExpiredShareTrackingStreams({
        shareTrackingClients,
        getBookingSettlement: (d, b) => multiplexer.sharedLedger.getBookingSettlement(d, b),
        getBookingTracking: (d, b) => multiplexer.sharedLedger.getBookingTracking(d, b),
        nowMs,
      }),
    nowFn,
    intervalMs: options.rideMonitorIntervalMs,
  });

  // Throttled 1s telemetry SSE broadcast + immediate push helper for live GPS online/offline transitions
  const telemetrySseClients = new Set<express.Response>();
  const telemetrySseByIp = new Map<string, number>();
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
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: blob: https://*.tile.openstreetmap.org https://tile.openstreetmap.org; media-src 'self' blob:; connect-src 'self'; font-src 'self' data: https://fonts.gstatic.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
    );
    res.setHeader(
      "Permissions-Policy",
      "microphone=(self), camera=(self), geolocation=(self), payment=(), usb=()",
    );

    // SEC-A6: Defense-in-depth CSRF Origin / Sec-Fetch-Site verification on browser mutating requests
    // (exempts machine-to-machine webhooks, Bearer/internal A2A JSON-RPC, and API-key finance endpoints;
    //  cookie-authenticated browser requests to /a2a/* ARE checked against CSRF!)
    const method = req.method.toUpperCase();
    const isMutating = method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE";
    const isCookieOnlyA2a =
      req.path.startsWith("/a2a/") &&
      Boolean(req.headers.cookie) &&
      !req.headers.authorization &&
      !req.headers["x-openride-gateway-auth"];
    if (
      isMutating &&
      !req.path.startsWith("/webhooks/") &&
      !req.path.startsWith("/api/v1/finance/") &&
      (!req.path.startsWith("/a2a/") || isCookieOnlyA2a)
    ) {
      const secFetchSite = String(req.headers["sec-fetch-site"] ?? "").trim().toLowerCase();
      if (secFetchSite === "cross-site") {
        return res.status(403).json({
          code: "CROSS_SITE_REQUEST_BLOCKED",
          error: "Requisição cross-site bloqueada por segurança.",
        });
      }
      const originHeader = typeof req.headers.origin === "string" ? req.headers.origin.trim() : "";
      if (originHeader) {
        if (originHeader.toLowerCase() === "null") {
          return res.status(403).json({
            code: "ORIGIN_MISMATCH",
            error: "Origem nula (sandbox/iframe) bloqueada por segurança CSRF.",
          });
        }
        try {
          const parsedOrigin = new URL(originHeader).origin;
          const expectedOrigin = new URL(getPublicBaseUrl(req)).origin;
          const reqHost = (req.get("host") ?? "").trim();
          // Use Express `req.protocol` (honors `trust proxy` safely instead of blindly trusting raw X-Forwarded-Proto)
          const reqProto = req.secure || req.protocol === "https" ? "https" : "http";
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

  // Mount WhatsApp & BYOK payment webhooks BEFORE express.json() so raw Buffer is preserved for HMAC-SHA256
  app.use(createPaymentByokWebhookRouter({ mode, allowByokSimulator, auth, drivers, multiplexer, byokCardGateway, liveNotifications, nowFn, pushBookingTrackingUpdate, onTrace }));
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

  // SEC-A2 / RT-P1-6 / RT-P1-7 / Wave-29: Cryptographically authenticate, rate-limit & enforce Content-Length BEFORE large JSON body parsers!
  const createPreParseAuthGuard = createGatewayPreParseAuthGuard({
    auth,
    nowFn,
    getClientIp,
    mediaUploadRateLimiter,
    getLedgerForDriver: (driverId) => drivers.get(driverId)?.ledger ?? multiplexer.sharedLedger,
    sharedFinanceStore: multiplexer.sharedFinanceStore,
  });
  const safetyMediaJsonParser = express.json({ limit: "22mb" });
  const safetyPreGuard = createPreParseAuthGuard("safety_media", 22 * 1024 * 1024);
  app.use("/api/bookings/:driverId/:bookingId/recordings/:recordingId/upload-vault", safetyPreGuard, safetyMediaJsonParser);
  app.use("/api/bookings/:driverId/:bookingId/recordings/:recordingId/upload-drive", safetyPreGuard, safetyMediaJsonParser);
  const largeJsonParser = express.json({ limit: "8mb" });
  const driverUploadPreGuard = createPreParseAuthGuard("driver_upload", 8 * 1024 * 1024);
  app.use("/api/me/verification/documents", driverUploadPreGuard, largeJsonParser);
  app.use("/api/me/avatar", driverUploadPreGuard, largeJsonParser);
  const walletJsonParser = express.json({ limit: "2mb" });
  const walletDriverPreGuard = createPreParseAuthGuard("wallet_driver", 2 * 1024 * 1024);
  const walletApiKeyPreGuard = createPreParseAuthGuard("wallet_apikey", 2 * 1024 * 1024);
  app.use("/api/me/wallet/import", walletDriverPreGuard, walletJsonParser);
  app.use("/api/me/wallet/cloud-sync", walletDriverPreGuard, walletJsonParser);
  app.use("/api/v1/finance/transactions/batch-sync", walletApiKeyPreGuard, walletJsonParser);
  app.use(express.json({ limit: "256kb" }));
  const publicDir = path.resolve(import.meta.dirname, "../public");
  // Prevent serving raw *.html pages under /assets (ensures /admin/verificacao X-Robots-Tag cannot be bypassed)
  app.use("/assets", (req, res, next) => {
    if (/\.html?$/i.test(req.path)) {
      return res.status(404).end();
    }
    return next();
  }, express.static(publicDir, { maxAge: "1h", etag: true }));

  // Serve Leaflet locally from node_modules
  const leafletDistDir = path.join(path.dirname(require.resolve("leaflet/package.json")), "dist");
  app.use("/vendor/leaflet", express.static(leafletDistDir, { maxAge: "7d", etag: true }));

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
  const cachedIndexHtmlPath = path.join(publicDir, "index.html");
  app.get("/", (_req, res) => {
    res.sendFile(cachedIndexHtmlPath);
  });
  app.get("/motoristas", (_req, res) => {
    // Driver-focused Open Graph metadata when shared in WhatsApp driver groups
    try {
      const raw = fs.readFileSync(cachedIndexHtmlPath, "utf-8");
      const driverHtml = raw
        .replace(
          /<title>[\s\S]*?<\/title>/,
          "<title>OpenRide para Motoristas — 0% de Taxa · 100% no Seu Pix</title>",
        )
        .replace(
          /content="OpenRide — Chame direto quem presta o serviço \(0% Taxa\)"/,
          'content="OpenRide para Motoristas — 0% de Comissão · 100% no Seu Pix"',
        )
        .replace(
          /content="Motoristas particulares, guinchos 24h, caronas solidárias, entregas e fretes com Pix direto e 0% de comissão\."/,
          'content="Chega de perder 30% a 40% em apps. Crie seu link próprio para o WhatsApp em 30s, controle seu lucro real (R$/h) e receba 100% direto no Pix."',
        )
        .replace(
          /content="https:\/\/openride\.network\/"/,
          'content="https://openride.network/motoristas"',
        );
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      return res.send(driverHtml);
    } catch {
      return res.sendFile(cachedIndexHtmlPath);
    }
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
  app.get("/track/:shareToken", (_req, res) => {
    res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
    res.sendFile(path.join(publicDir, "track.html"));
  });
  app.get("/driver/:driverId", (_req, res) => {
    res.sendFile(path.join(publicDir, "driver.html"));
  });
  app.get("/favicon.ico", (_req, res) => {
    res.setHeader("Content-Type", "image/svg+xml");
    res.setHeader("Cache-Control", "public, max-age=86400");
    res.send(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#10b981"/><stop offset="100%" stop-color="#38bdf8"/></linearGradient></defs><rect width="64" height="64" rx="16" fill="#070b14"/><polygon points="32,8 53,20 53,44 32,56 11,44 11,20" fill="none" stroke="url(#g)" stroke-width="4" stroke-linejoin="round"/><line x1="32" y1="22" x2="21.5" y2="40" stroke="url(#g)" stroke-width="3.5" stroke-linecap="round"/><line x1="32" y1="22" x2="42.5" y2="40" stroke="url(#g)" stroke-width="3.5" stroke-linecap="round"/><line x1="21.5" y1="40" x2="42.5" y2="40" stroke="url(#g)" stroke-width="3.5" stroke-linecap="round"/><circle cx="32" cy="22" r="5" fill="#070b14" stroke="#10b981" stroke-width="3.2"/><circle cx="21.5" cy="40" r="5" fill="#070b14" stroke="#14b8a6" stroke-width="3.2"/><circle cx="42.5" cy="40" r="5" fill="#070b14" stroke="#38bdf8" stroke-width="3.2"/></svg>`,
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

  // Root Federated Hub A2A Discovery Card (RFC-0001 + RFC-0002)
  app.get("/.well-known/agent-card.json", (req, res) => {
    const pubBase = getPublicBaseUrl(req);
    const issuerDoc = agentIdentities.getCachedIssuerPublicDocument();
    return res.json(
      buildHubRootAgentCard({
        pubBase,
        mode,
        requireKyc,
        requirePassengerAuth,
        enabledRoles,
        activeVerifiedDrivers: drivers.size,
        issuerDid: issuerDoc?.issuerDid,
      }),
    );
  });

  // RFC-0002 Verifier Node Public Identity Document (Zero PII)
  app.get("/.well-known/openride-issuer.json", (req, res) => {
    const pubBase = getPublicBaseUrl(req);
    const issuerDoc = agentIdentities.getCachedIssuerPublicDocument();
    if (!issuerDoc) {
      return res.status(503).json({ error: "Issuer identity initializing" });
    }
    res.setHeader("Cache-Control", "public, max-age=300");
    return res.json({
      protocolVersion: OPENRIDE_DISPATCH_PROTOCOL_VERSION,
      issuerDid: issuerDoc.issuerDid,
      displayName: issuerDoc.displayName,
      keyThumbprint: issuerDoc.keyThumbprint,
      publicKeyJwk: issuerDoc.publicKeyJwk,
      revocationsUrl: `${pubBase}/.well-known/openride-revocations.json`,
      directoryUrl: `${pubBase}/api/directory/discover`,
    });
  });

  // RFC-0002 Zero-PII Compliance Attestation Revocation List
  app.get("/.well-known/openride-revocations.json", (_req, res) => {
    const issuerDoc = agentIdentities.getCachedIssuerPublicDocument();
    res.setHeader("Cache-Control", "public, max-age=60");
    const nowIso = nowFn().toISOString();
    return res.json({
      protocolVersion: OPENRIDE_DISPATCH_PROTOCOL_VERSION,
      issuerDid: issuerDoc?.issuerDid ?? "did:web:openride.network",
      updatedAtIso: nowIso,
      revocations: agentIdentities.listRevocations(5000, nowIso),
    });
  });

  // Wave 3 — Single-Router Multiplexed A2A Driver Endpoints (in-process, lazy-loaded, zero loopback proxy!)
  app.get("/a2a/:driverId/health", async (req, res) => {
    await enforceAllApprovedCnhValidity();
    const rawId = String(req.params.driverId ?? "").trim();
    const driverId = auth.resolveDriverIdBySlugOrId(rawId) ?? rawId;
    const srv = drivers.get(driverId);
    if (!srv) {
      return res.status(404).json({ error: "Agente do motorista indisponível ou não verificado." });
    }
    return res.json({
      ok: true,
      driverId: srv.policy.driverId,
      displayName: srv.policy.displayName,
      protocolVersion: OPENRIDE_APP_VERSION,
    });
  });

  app.get("/a2a/:driverId/.well-known/agent-card.json", async (req, res) => {
    const reqHost = (req.get("host") ?? "").trim();
    const hasForwardedHost = Boolean(req.get("x-forwarded-host"));
    const isDirectLoopback =
      !hasForwardedHost &&
      /^(127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/i.test(reqHost);
    if (!isDirectLoopback) {
      const cardRateKey = `a2acard:${getClientIp(req)}`;
      const cardRate = a2aProxyRateLimiter.check(cardRateKey);
      if (!cardRate.allowed) {
        res.setHeader("Retry-After", String(cardRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas consultas de AgentCard em sequência. Aguarde ${cardRate.retryAfterSeconds}s.`,
        });
      }
      a2aProxyRateLimiter.recordFailure(cardRateKey);
    }

    await enforceAllApprovedCnhValidity();
    const rawId = String(req.params.driverId ?? "").trim();
    const driverId = auth.resolveDriverIdBySlugOrId(rawId) ?? rawId;
    const srv = drivers.get(driverId);
    if (!srv) {
      return res.status(404).json({ error: "Agente do motorista indisponível ou não verificado." });
    }
    const pubBase = getPublicBaseUrl(req);
    const interfaceBase = isDirectLoopback ? `http://${reqHost}` : pubBase;
    const slugOrId = auth.getPublicSlug(driverId) ?? driverId;
    const signedJson = await multiplexer.getSignedAgentCardJson({
      driverId,
      interfaceBase,
      pubBase,
      slugOrId,
      nowIso: nowFn().toISOString(),
    });
    if (!signedJson) {
      return res.status(404).json({ error: "Agente do motorista indisponível ou não verificado." });
    }
    res.setHeader("Cache-Control", "public, max-age=30");
    return res.json(signedJson);
  });

  const handleMultiplexedDriverJsonRpc: express.RequestHandler = async (req, res, next) => {
    const rawInternalHeader = req.header("x-openride-gateway-auth") ?? "";
    const hasInternalGatewayAuth =
      rawInternalHeader.length > 0 &&
      timingSafeEqualString(rawInternalHeader, internalGatewaySecret);

    const rawId = String(req.params.driverId ?? "").trim();
    const driverId = auth.resolveDriverIdBySlugOrId(rawId) ?? rawId;

    const bearer = extractBearerToken(req.headers.authorization);
    let hasPeerJwt = false;
    let verifiedPeerSubject: string | null = null;
    let verifiedPaxToken: ReturnType<typeof auth.verifyPassengerA2aToken> = null;
    if (bearer) {
      if (bearer.startsWith("orp_")) {
        verifiedPaxToken = auth.verifyPassengerA2aToken(bearer, nowFn().getTime());
      } else {
        try {
          const verifiedPeer = await peerAuth.verifyToken(bearer, driverId);
          if (isAuthorizedA2aPeerJwt(verifiedPeer, driverId)) {
            hasPeerJwt = true;
            verifiedPeerSubject = verifiedPeer.agentId;
          }
        } catch {
          hasPeerJwt = false;
        }
      }
    }

    if (
      !enforceA2aJsonRpcRateLimit({
        req,
        res,
        hasInternalGatewayAuth,
        hasPeerJwt,
        verifiedPeerSubject,
        peerA2aRateLimiter,
        a2aProxyRateLimiter,
        getClientIp,
      })
    ) {
      return;
    }

    await enforceAllApprovedCnhValidity();

    const srv = drivers.get(driverId);
    if (!srv) {
      return res.status(404).json({ error: "Agente do motorista indisponível ou não verificado." });
    }

    // SEC-C1 / SEC-P0-A: When requirePassengerAuth is enabled, prevent unauthenticated or driver-cookie callers from bypassing it
    if (requirePassengerAuth && !hasInternalGatewayAuth) {
      const paxSess = auth.verifyPassengerSessionFromCookieHeader(
        req.headers.cookie,
        nowFn().getTime(),
      );
      if (!hasPeerJwt && !verifiedPaxToken && (!paxSess || !paxSess.emailVerified)) {
        return res.status(401).json({
          code: "PASSENGER_AUTH_REQUIRED",
          error:
            "Autenticação de passageiro verificada (Cookie, Bearer orp_... ou JWT peer autorizado) obrigatória para A2A.",
        });
      }
    }

    const runtime = await multiplexer.getOrWarmRuntime(driverId);
    if (!runtime) {
      return res.status(404).json({ error: "Agente do motorista indisponível ou não verificado." });
    }

    const origUrl = req.url;
    req.url = "/jsonrpc";
    return runtime.router(req, res, (err?: unknown) => {
      req.url = origUrl;
      if (err) {
        next(err);
      } else if (!res.headersSent) {
        next();
      }
    });
  };

  app.post("/a2a/:driverId/jsonrpc", handleMultiplexedDriverJsonRpc);
  app.post("/a2a/:driverId/a2a/jsonrpc", handleMultiplexedDriverJsonRpc);
  const resolveSessionPassenger = (req: express.Request): AuthenticatedPassenger | null => {
      return auth.verifyPassengerSessionFromCookieHeader(req.headers.cookie, nowFn().getTime());
    };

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

  const authorizePassengerBookingAccess = (
      req: express.Request,
      driverId: string,
      bookingId: string,
    ): PassengerBookingAuthResult => {
      const srv = drivers.get(driverId);
      const ledger = srv?.ledger ?? multiplexer.sharedLedger;
      const settlement = ledger.getBookingSettlement(driverId, bookingId);
      const paxSession = resolveSessionPassenger(req);
      if (paxSession && settlement && settlement.passengerId === paxSession.passengerId) {
        return {
          authorized: true,
          mode: "session",
          passengerId: paxSession.passengerId,
        };
      }
      const headerToken =
        typeof req.headers["x-openride-booking-token"] === "string"
          ? req.headers["x-openride-booking-token"].trim()
          : "";
      const bodyToken =
        typeof req.body?.cancelToken === "string"
          ? req.body.cancelToken.trim()
          : typeof req.body?.token === "string"
            ? req.body.token.trim()
            : "";
      const queryToken = typeof req.query.token === "string" ? req.query.token.trim() : "";
      const rawToken = headerToken || bodyToken || queryToken;
      if (rawToken && verifyPassengerBookingToken(driverId, bookingId, rawToken)) {
        return {
          authorized: true,
          mode: "token",
          token: rawToken,
          passengerId: settlement?.passengerId,
        };
      }
      return { authorized: false };
    };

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
      } else if (began.needsByokPreAuthRelease && began.externalPaymentId) {
        const rel = await releaseByokPreAuthOnCancellation({ byokCardGateway, nowFn }, { srv: input.srv, bookingId: input.bookingId, externalPaymentId: began.externalPaymentId, retainedCents: began.retainedCents, refundCents: began.refundCents, baseExplanation: began.explanation });
        finalStatus = rel.finalStatus; explanation = rel.explanation;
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

  const routeCtx: GatewayRouteContext = {
    mode,
    requireKyc,
    enabledRoles,
    getRequiredKycKindsForDriver,
    inviteCode,
    reviewerPassword,
    supportPixConfig,
    dataDir,
    networkSecret,
    kycVaultKey,
    pixWebhookSecret,
    requirePassengerAuth,
    strictRideLifecycle,
    googleOAuthFetchImpl,
    legalOperatorName,
    legalContactEmail,
    reviewerAlertEmail,
    legalForum,
    nowFn,
    getPublicBaseUrl,
    getResolvedPublicBaseUrl: () => resolvedPublicBaseUrl,
    auth,
    agentIdentities,
    carpoolStore,
    kycVault,
    safetyVault,
    rideMonitor,
    avatarStore,
    rideChat,
    recommendations,
    googleOAuth,
    multiplexer,
    drivers,
    directory,
    telemetry,
    fleetSimulator,
    openRideBoard,
    mapsGovernor,
    guardedGeocoder,
    geocoder,
    routingPort,
    routePreviewService,
    liveNotifications,
    passenger,
    paymentAdapter,
    byokCardGateway,
    allowByokSimulator,
    whatsappAlertNotifier,
    emailAlertNotifier,
    gatewayMandateKeys,
    demoPixMap,
    traces,
    loginRateLimiter,
    loginIpRateLimiter,
    reviewerRateLimiter,
    adminGlobalRateLimiter,
    emailLoginRateLimiter,
    emailResetRateLimiter,
    registerRateLimiter,
    openRequestRateLimiter,
    telemetryPingRateLimiter,
    kycUploadRateLimiter,
    forgotPasswordRateLimiter,
    forgotIpRateLimiter,
    publicGeocodeRateLimiter,
    publicRouteRateLimiter,
    publicParseIntentRateLimiter,
    publicQuoteRateLimiter,
    publicConfirmRateLimiter,
    chatRateLimiter,
    nudgeRateLimiter,
    recommendationRateLimiter,
    twoFaRateLimiter,
    perDriverTwoFaRateLimiter,
    passengerAuthRateLimiter,
    paxLoginIpRateLimiter,
    alertTestRateLimiter,
    alertTestIpRateLimiter,
    pushSubRateLimiter,
    oauthRateLimiter,
    avatarUploadRateLimiter,
    driverGpsRateLimiter,
    recentOffers,
    cancelTokensByIdempotency,
    driverLiveEphemeralIds,
    driverLastKnownCoords,
    driverAlertClients,
    liveFeedSseClients,
    openRequestStreamClients,
    bookingTrackingClients,
    shareTrackingClients,
    telemetrySseClients,
    telemetrySseByIp,
    resolveSessionDriver,
    resolveSessionPassenger,
    isLegacyDevAdminToken,
    getDriverSession,
    requireOwnDriverSession,
    requireReviewerSession,
    requireDriverAccessForParam,
    onTrace,
    pushDriverAlert,
    getOrCreateDriverFinanceStore,
    bootAndRegisterDriver,
    decommissionDriverAgent,
    enforceAllApprovedCnhValidity,
    getLiveDriverCoords,
    closeDriverSseStreams,
    findActiveRideForDriver,
    dispatchPendingOpenRidesForDriver,
    dispatchOpenRideAlerts,
    notifyDriverBooking,
    broadcastOpenRequestEvent,
    broadcastOpenBoardChangeToDrivers,
    trackDriverEphemeralId,
    pruneRecentOffers,
    rememberCancelToken,
    buildAvatarScopedToken,
    buildDriverAvatarUrl,
    buildBookingTrackingSnapshot,
    pushBookingChatEvent,
    pushBookingNudgeEvent,
    pushBookingTrackingUpdate,
    broadcastTelemetrySnapshot,
    clearDriverLivePresence,
    executeSafeCancellation,
    verifyPassengerBookingToken,
    authorizePassengerBookingAccess,
    buildAgentDiscoveryProfile,
  };

  // Mount cohesive domain routers (order preserves exact middleware & route semantics)
  app.use(createPublicBookingRouter(routeCtx));
  app.use(createDriverAuthRouter(routeCtx));
  app.use(createPassengerAuthRouter(routeCtx));
  app.use(createDriverOpsRouter(routeCtx));
  app.use(createAdminRouter(routeCtx));
  app.use(createTelemetryDirectoryRouter(routeCtx));
  app.use(createOpenRequestsRouter(routeCtx));
  app.use(createCarpoolRouter(routeCtx));
  app.use(createSafetyRecordingRouter(routeCtx));
  app.use(createPaymentByokDriverRouter(routeCtx));


  // Mount Wave 9.3 Sovereign Driver Wallet + Assistente Moeda / Sekundo API Router
  const buildDriverFinanceContext = (driverId: string): DriverFinanceContext | undefined => {
    const srv = drivers.get(driverId);
    const policyFile = path.join(dataDir, "policies", `${driverId}.json`);
    const policy =
      srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
    if (!policy) return undefined;
    const financeStore = getOrCreateDriverFinanceStore(driverId);
    const fallbackLedger = srv?.ledger ?? multiplexer.sharedLedger;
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
        if (!session) { res.status(401).json({ error: "Faça login com sua conta de motorista." }); return null; }
        return session;
      },
      getDriverFinanceContext: buildDriverFinanceContext,
      listAllDriverFinanceContexts: () => {
        const ids = new Set<string>([...drivers.keys(), ...auth.listAccounts().map((a) => a.driverId)]);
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
      isDriverActiveForA2a: (driverId) => !requireKyc || drivers.has(driverId),
      verifySharedFinanceApiKey: (rawKey, nowIso) => multiplexer.sharedFinanceStore.verifyFinanceApiKey(rawKey, nowIso),
      peerAuth, apiKeyRateLimiter: financeApiKeyRateLimiter, getClientIp, nowMs: () => nowFn().getTime(),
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
  const internalLoopbackHost =
    host === "0.0.0.0" || host === "::" || host === "[::]" ? "127.0.0.1" : host;
  const internalGatewayUrl = `http://${internalLoopbackHost}:${addr.port}`;
  boundGatewayOrigin = new URL(internalGatewayUrl).origin;
  if (!explicitPublicBaseUrl) {
    resolvedPublicBaseUrl = url;
  }

  // Bind multiplexed in-process driver handles to the reachable loopback gateway origin
  // (never wildcard bind addresses like 0.0.0.0 / :: which SSRF guards rightly block!)
  multiplexer.bindGatewayServer(internalGatewayUrl, addr.port, server);
  gatewayListening = true;
  reconcileLocalTrustedPeerUrls();
  for (const srv of drivers.values()) {
    await directory.registerAgent({
      url: srv.url,
      baseLocation: srv.policy.baseLocation,
      ttlSeconds: 600,
      allowLoopbackOverride: true,
      trustedLocalRegistration: true,
    });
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
    multiplexer,
    auth,
    agentIdentities,
    carpoolStore,
    kycVault,
    safetyVault,
    rideMonitor,
    avatarStore,
    rideChat,
    recommendations,
    mapsGovernor,
    liveNotifications,
    paymentAdapter,
    byokCardGateway,
    geocoder,
    telemetry,
    directory,
    openRideBoard,
    fleetSimulator,
    traces,
    server,
    async close() {
      fleetSimulator.stop();
      rideMonitor.stop();
      clearInterval(telemetryBroadcastTimer);
      clearInterval(directoryRefreshTimer);
      clearInterval(kycPurgeTimer);
      clearInterval(safetyVaultPurgeTimer);
      for (const res of telemetrySseClients) res.end();
      telemetrySseClients.clear();
      telemetrySseByIp.clear();
      for (const bucketMap of [
        liveFeedSseClients,
        driverAlertClients,
        bookingTrackingClients,
        shareTrackingClients,
        openRequestStreamClients,
      ]) {
        for (const bucket of bucketMap.values()) {
          for (const res of bucket) res.end();
          bucket.clear();
        }
        bucketMap.clear();
      }
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await multiplexer.closeAll();
      agentIdentities.close();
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
  const allowInsecureDev = process.argv.includes("--allow-insecure-dev-secrets");
  const strictRealBoot = effectiveMode === "real" && !allowInsecureDev;
  startPilotGateway({
    strictProductionSecrets: strictRealBoot,
    requirePassengerAuth:
      process.env.OPENRIDE_REQUIRE_PASSENGER_AUTH !== undefined
        ? process.env.OPENRIDE_REQUIRE_PASSENGER_AUTH.toLowerCase() === "true"
        : effectiveMode === "real",
    strictRideLifecycle:
      process.env.OPENRIDE_STRICT_RIDE_LIFECYCLE !== undefined
        ? process.env.OPENRIDE_STRICT_RIDE_LIFECYCLE.toLowerCase() === "true"
        : effectiveMode === "real",
  })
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
