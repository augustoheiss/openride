import crypto from "node:crypto";
import fs from "node:fs";
import type { Server } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import path from "node:path";
import express from "express";
import {
  DriverPolicySchema,
  HmacJwtPeerAuth,
  RideConfirmCommandSchema,
  RideQuoteOfferSchema,
  RideQuoteRequestSchema,
  centsToBrl,
  extractBearerToken,
  formatCancellationPolicySummary,
  generateMandateKeyPair,
  signPaymentMandate,
  type CancellationActor,
  type CnhCategory,
  type DriverPolicy,
  type GeocodingPort,
  type KycDocumentKind,
  type KycVerificationMethod,
  type RideQuoteOffer,
  type VehicleClass,
} from "@openride/protocol";
import {
  BcbPixApiPaymentAdapter,
  OsmBrazilGeocoder,
  OsrmRoutingAdapter,
  SqliteScheduleLedger,
  type DriverPixAccountConfig,
} from "@openride/mcp-driver-tools";
import {
  PassengerAgentClient,
  ensureDriverPolicyFile,
  loadDriverPolicyFromFile,
  saveDriverPolicyAtomic,
  startDriverAgentServer,
  type AgentTraceEvent,
  type RunningDriverAgentServer,
} from "@openride/agents";
import {
  FederatedDirectoryService,
  SsrfBlockedError,
  assertSafeAgentUrl,
} from "@openride/directory";
import { FleetTelemetrySimulator, TelemetryEngine } from "@openride/telemetry";
import {
  DriverAuthService,
  DriverRegisterInputSchema,
  buildClearReviewerSessionCookieHeader,
  buildClearSessionCookieHeader,
  buildReviewerSessionCookieHeader,
  buildSessionCookieHeader,
  type AuthenticatedDriver,
} from "./driver-auth.js";
import { DEFAULT_LANDMARKS, parseNaturalRideIntentAsync } from "./intent-parser.js";
import { EncryptedKycVault, KycDocumentValidationError } from "./kyc-vault.js";
import { SlidingWindowRateLimiter } from "./rate-limiter.js";
import { createWhatsAppWebhookRouter } from "./whatsapp-webhook.js";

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
}

export interface RunningPilotGateway {
  mode: PilotGatewayMode;
  requireKyc: boolean;
  url: string;
  port: number;
  adminToken?: string;
  reviewerPassword: string;
  pixWebhookSecret: string;
  drivers: Map<string, RunningDriverAgentServer>;
  auth: DriverAuthService;
  kycVault: EncryptedKycVault;
  paymentAdapter: BcbPixApiPaymentAdapter;
  geocoder: GeocodingPort;
  telemetry: TelemetryEngine;
  directory: FederatedDirectoryService;
  fleetSimulator: FleetTelemetrySimulator;
  traces: AgentTraceEvent[];
  server: Server;
  close(): Promise<void>;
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

  const host = options.host ?? "127.0.0.1";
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

  fs.mkdirSync(path.join(dataDir, "db"), { recursive: true });
  fs.mkdirSync(path.join(dataDir, "policies"), { recursive: true });

  const auth = new DriverAuthService(path.join(dataDir, "db", "auth.sqlite"));
  const kycVault = new EncryptedKycVault(
    path.join(dataDir, "kyc-vault"),
    options.kycVaultKey ?? process.env.OPENRIDE_KYC_VAULT_KEY ?? networkSecret,
  );
  // LGPD housekeeping: purge any abandoned KYC documents older than 7 days on startup
  kycVault.purgeExpiredFiles();

  const loginRateLimiter = new SlidingWindowRateLimiter(
    options.loginRateLimitMax ?? 5,
    options.loginRateLimitWindowMs ?? 15 * 60_000,
  );
  const reviewerRateLimiter = new SlidingWindowRateLimiter(
    options.loginRateLimitMax ?? 5,
    options.loginRateLimitWindowMs ?? 15 * 60_000,
  );
  const registerRateLimiter = new SlidingWindowRateLimiter(10, 15 * 60_000);
  const geocoder: GeocodingPort = options.geocoder ?? new OsmBrazilGeocoder();
  const routingPort = new OsrmRoutingAdapter({
    baseUrl: options.osrmBaseUrl ?? process.env.OPENRIDE_OSRM_BASE_URL,
  });

  // Live Driver SSE notification clients (per driverId)
  const driverAlertClients = new Map<string, Set<express.Response>>();
  const pushDriverAlert = (ev: AgentTraceEvent) => {
    const targets = driverAlertClients.get(ev.agentId);
    if (!targets || targets.size === 0) return;
    const payload = `data: ${JSON.stringify(ev)}\n\n`;
    for (const res of targets) {
      res.write(payload);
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
  );
  const paymentPort = paymentAdapter;

  // Allow any registered driver in this closed network to issue/verify peer JWTs
  const peerAuth = new HmacJwtPeerAuth(networkSecret);

  const drivers = new Map<string, RunningDriverAgentServer>();
  const directory = new FederatedDirectoryService({
    nodeId: mode === "real" ? "openride-real-directory" : "openride-demo-directory",
    dbPath: path.join(dataDir, "db", "directory.sqlite"),
    allowLoopback: true,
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
      });
      return existing;
    }
    const srv = await startDriverAgentServer({
      policy,
      port: 0,
      dbPath: path.join(dataDir, "db", `${policy.driverId}.sqlite`),
      peerAuth,
      paymentPort,
      routing: routingPort,
      onTrace,
    });
    drivers.set(srv.driverId, srv);
    await directory.registerAgent({
      url: srv.url,
      baseLocation: srv.policy.baseLocation,
      ttlSeconds: 600,
    });
    return srv;
  };

  const decommissionDriverAgent = async (driverId: string): Promise<void> => {
    directory.removeAgent(driverId);
    const existing = drivers.get(driverId);
    if (existing) {
      drivers.delete(driverId);
      await existing.close();
    }
  };

  const enforceAllApprovedCnhValidity = async (nowMs: number = Date.now()): Promise<void> => {
    if (!requireKyc) return;
    for (const acc of auth.listAccounts()) {
      const expiredNow = auth.suspendIfCnhExpired(acc.driverId, nowMs);
      if (expiredNow) {
        await decommissionDriverAgent(acc.driverId);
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

  const gatewayMandateKeys = await generateMandateKeyPair();
  const webhookLedger = new SqliteScheduleLedger(path.join(dataDir, "db", "gateway-webhooks.sqlite"));
  const passenger = new PassengerAgentClient();
  const recentOffers = new Map<
    string,
    {
      offer: RideQuoteOffer;
      taskId?: string;
      contextId?: string;
      pickup?: { lat: number; lng: number; zoneLabel: string };
      dropoff?: { lat: number; lng: number; zoneLabel: string };
    }
  >();

  // Live passenger booking tracking SSE clients (keyed by `${driverId}:${bookingId}`)
  const bookingTrackingClients = new Map<string, Set<express.Response>>();
  const buildBookingTrackingSnapshot = (driverId: string, bookingId: string) => {
    const srv = drivers.get(driverId);
    if (!srv) return null;
    const slot = srv.ledger.getBookingById(driverId, bookingId);
    const settlement = srv.ledger.getBookingSettlement(driverId, bookingId);
    const tracking = srv.ledger.getBookingTracking(driverId, bookingId);
    if (!slot && !settlement && !tracking) return null;
    return {
      bookingId,
      driverId,
      driverDisplayName: srv.policy.displayName,
      liveStatus:
        tracking?.liveStatus ??
        (settlement?.rideStatus === "COMPLETED"
          ? "COMPLETED"
          : settlement?.rideStatus === "CANCELLED"
            ? "CANCELLED"
            : "CONFIRMED"),
      paymentStatus: settlement?.paymentStatus ?? "pay_on_pickup",
      fareCents: settlement?.grossFareCents ?? slot?.fareCents ?? 0,
      scheduledAtIso: slot?.startAtIso,
      estimatedEndAtIso: slot?.endAtIso,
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

  const pushBookingTrackingUpdate = (driverId: string, bookingId: string) => {
    const key = `${driverId}:${bookingId}`;
    const targets = bookingTrackingClients.get(key);
    if (!targets || targets.size === 0) return;
    const snap = buildBookingTrackingSnapshot(driverId, bookingId);
    if (!snap) return;
    const payload = `data: ${JSON.stringify(snap)}\n\n`;
    for (const res of targets) {
      res.write(payload);
    }
  };

  // Throttled 1s telemetry SSE broadcast
  const telemetrySseClients = new Set<express.Response>();
  const telemetryBroadcastTimer = setInterval(() => {
    if (telemetrySseClients.size === 0) return;
    const payload = `data: ${JSON.stringify({ mode, ...telemetry.getSnapshot() })}\n\n`;
    for (const res of telemetrySseClients) {
      res.write(payload);
    }
  }, 1000);
  telemetryBroadcastTimer.unref();

  const app = express();

  // Mount WhatsApp webhook BEFORE express.json() so raw Buffer is preserved for HMAC-SHA256
  app.use(
    "/webhooks/whatsapp",
    createWhatsAppWebhookRouter({
      verifyToken:
        options.whatsappVerifyToken ??
        process.env.WHATSAPP_VERIFY_TOKEN ??
        "openride-verify-token",
      appSecret: options.whatsappAppSecret ?? process.env.WHATSAPP_APP_SECRET,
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

  app.use(express.json({ limit: "8mb" }));
  const publicDir = path.resolve(import.meta.dirname, "../public");
  app.use("/assets", express.static(publicDir));

  // Serve Leaflet locally from node_modules
  const leafletDistDir = path.join(path.dirname(require.resolve("leaflet/package.json")), "dist");
  app.use("/vendor/leaflet", express.static(leafletDistDir));

  // PWA Manifest & Service Worker
  app.get("/manifest.webmanifest", (_req, res) => {
    res.setHeader("Content-Type", "application/manifest+json");
    res.sendFile(path.join(publicDir, "manifest.webmanifest"));
  });
  app.get("/sw.js", (_req, res) => {
    res.setHeader("Content-Type", "application/javascript");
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

  // HTML Pages
  app.get("/", (_req, res) => {
    res.redirect("/map");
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
  app.get("/book", (_req, res) => {
    res.sendFile(path.join(publicDir, "book.html"));
  });
  app.get("/book/:driverId", (_req, res) => {
    res.sendFile(path.join(publicDir, "book.html"));
  });
  app.get("/driver/:driverId", (_req, res) => {
    res.sendFile(path.join(publicDir, "driver.html"));
  });
  app.get("/admin/verificacao", (_req, res) => {
    res.sendFile(path.join(publicDir, "admin-kyc.html"));
  });

  app.get("/api/public/config", (_req, res) => {
    return res.json({
      mode,
      requireKyc,
      inviteCodeRequired: Boolean(inviteCode),
    });
  });

  // ------------------------------------------------------------------
  // Auth Endpoints (Register real driver, Login, Logout, Me — with Brute-Force Rate Limiting)
  // ------------------------------------------------------------------
  const getClientIp = (req: express.Request): string => {
    const fwd = req.headers["x-forwarded-for"];
    if (typeof fwd === "string" && fwd.trim().length > 0) {
      return fwd.split(",")[0]!.trim();
    }
    return req.ip || req.socket.remoteAddress || "unknown";
  };

  app.post("/api/auth/register", async (req, res) => {
    const ipKey = `reg:${getClientIp(req)}`;
    const rateCheck = registerRateLimiter.check(ipKey);
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de cadastro. Tente novamente em ${rateCheck.retryAfterSeconds}s.`,
      });
    }

    try {
      if (inviteCode) {
        const providedInvite = String(req.body?.inviteCode ?? "").trim();
        if (!providedInvite || !timingSafeEqualString(providedInvite, inviteCode)) {
          registerRateLimiter.recordFailure(ipKey);
          return res.status(403).json({
            code: "INVITE_CODE_REQUIRED",
            error: "Código de convite inválido ou ausente. Este piloto aceita apenas motoristas convidados.",
          });
        }
      }

      const input = DriverRegisterInputSchema.parse(req.body);
      const account = auth.createAccount({
        email: input.email,
        password: input.password,
        displayName: input.displayName,
        city: input.city,
        pixKey: input.pixKey,
      });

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
          a2aAgentCardUrl: runningSrv ? `${runningSrv.url}/.well-known/agent-card.json` : undefined,
        },
      });
    } catch (err) {
      registerRateLimiter.recordFailure(ipKey);
      return res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  app.post("/api/auth/login", (req, res) => {
    const email = String(req.body?.email ?? "");
    const password = String(req.body?.password ?? "");
    const rememberMe = req.body?.rememberMe !== false;

    const rateKey = `login:${getClientIp(req)}:${email.trim().toLowerCase()}`;
    const rateCheck = loginRateLimiter.check(rateKey);
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas tentativas de login inválidas. Aguarde ${Math.ceil(rateCheck.retryAfterSeconds / 60)} minuto(s) e tente novamente.`,
      });
    }

    const driver = auth.authenticateCredentials(email, password);
    if (!driver) {
      const afterFail = loginRateLimiter.recordFailure(rateKey);
      if (!afterFail.allowed) {
        res.setHeader("Retry-After", String(afterFail.retryAfterSeconds));
      }
      return res.status(401).json({ error: "E-mail ou senha inválidos." });
    }

    loginRateLimiter.reset(rateKey);
    const session = auth.createSession(driver.driverId, rememberMe);
    const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    res.setHeader(
      "Set-Cookie",
      buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
    );
    return res.json({ ok: true, driver });
  });

  app.post("/api/auth/logout", (req, res) => {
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
    return res.json({
      mode,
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
      policy,
      activeSlots: srv ? srv.ledger.listActiveSlots(srv.driverId) : [],
      settlements: srv
        ? srv.ledger.listBookingSettlements(srv.driverId).map((s) => ({
            ...s,
            cancelTokenHash: undefined,
          }))
        : [],
      trackings: srv ? srv.ledger.listBookingTrackings(srv.driverId) : [],
      recentTraces: traces.filter((t) => t.agentId === session.driverId).slice(-25),
    });
  });

  app.put("/api/me/policy", requireOwnDriverSession, (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const srv = drivers.get(session.driverId);
    const policyFile = path.join(dataDir, "policies", `${session.driverId}.json`);
    const currentPolicy =
      srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
    if (!currentPolicy) return res.status(404).json({ error: "Perfil não encontrado." });
    try {
      const merged = DriverPolicySchema.parse({
        ...currentPolicy,
        ...req.body,
        driverId: session.driverId,
        // Prevent driver from self-forging kyc_verified compliance level!
        compliance: currentPolicy.compliance,
      });
      const updated = srv ? srv.updatePolicy(merged) : merged;
      saveDriverPolicyAtomic(policyFile, updated);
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
    });
  });

  app.post("/api/me/verification/documents", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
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
      const { doc, verification } = auth.attachVerificationDoc({
        docId: stored.docId,
        driverId: session.driverId,
        kind,
        mimeType: stored.mimeType,
        byteSize: stored.byteSize,
        sha256: stored.sha256,
      });

      onTrace({
        timestampIso: new Date().toISOString(),
        agentId: session.driverId,
        phase: "discovery",
        summary: `Documento KYC '${kind}' enviado ao cofre criptografado AES-256-GCM (status: ${verification.status}).`,
      });

      return res.status(201).json({ ok: true, doc, verification });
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
    res.setHeader("Content-Security-Policy", "sandbox");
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
    const appInsuranceConfirmed = req.body?.appInsuranceConfirmed !== false;
    const cnhCategory = req.body?.cnhCategory ? String(req.body.cnhCategory).toUpperCase() : undefined;
    const cnhExpiresAtIso = req.body?.cnhExpiresAtIso
      ? String(req.body.cnhExpiresAtIso).trim()
      : undefined;
    const reviewerNote = req.body?.reviewerNote ? String(req.body.reviewerNote).trim().slice(0, 300) : undefined;
    const verificationMethod = (req.body?.verificationMethod ?? "cdt_vio_manual") as KycVerificationMethod;

    const validCategories = new Set(["B", "C", "D", "E", "AB", "AC", "AD", "AE"]);

    if (decision === "APPROVED") {
      if (!earConfirmed) {
        return res.status(422).json({
          error: "Aprovação bloqueada: é obrigatório confirmar a observação EAR na CNH válida.",
        });
      }
      if (!cnhCategory || !validCategories.has(cnhCategory)) {
        return res.status(422).json({
          error: "Informe uma categoria de CNH válida para transporte de passageiros (B, C, D, E, AB, AC, AD ou AE).",
        });
      }
      const expMs = cnhExpiresAtIso ? Date.parse(cnhExpiresAtIso) : Number.NaN;
      if (!cnhExpiresAtIso || !Number.isFinite(expMs) || expMs <= Date.now()) {
        return res.status(422).json({
          error: "Informe uma data de validade da CNH estritamente futura (ISO 8601).",
        });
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
      appInsuranceConfirmed: decision === "APPROVED" ? appInsuranceConfirmed : false,
      cnhCategory: decision === "APPROVED" ? (cnhCategory as CnhCategory) : undefined,
      cnhExpiresAtIso: decision === "APPROVED" ? new Date(cnhExpiresAtIso!).toISOString() : undefined,
      verificationMethod,
      reviewerNote:
        reviewerNote ??
        (decision === "APPROVED" ? "CNH Digital com EAR conferida e validada." : undefined),
    });

    // LGPD MINIMIZATION: zero-fill and unlink all uploaded CNH/APP docs immediately upon decision!
    const purgedDocIds = auth.markDriverDocsPurged(driverId);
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

      onTrace({
        timestampIso: new Date().toISOString(),
        agentId: driverId,
        phase: "discovery",
        summary: `Verificação CNH + EAR APROVADA! Agente A2A publicado e ${purgedDocIds.length} documento(s) expurgados (LGPD).`,
      });
    } else {
      await decommissionDriverAgent(driverId);
    }

    const latestVerification = auth.getVerificationRecord(driverId) ?? verification;
    return res.json({
      ok: true,
      agentActive: drivers.has(driverId),
      purgedDocumentsCount: purgedDocIds.length,
      verification: latestVerification,
    });
  });

  app.put("/api/me/pix", requireOwnDriverSession, (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const pixKey = String(req.body?.pixKey ?? "").trim();
    if (pixKey.length > 120) {
      return res.status(422).json({ error: "Chave Pix inválida." });
    }
    auth.updatePixKey(session.driverId, pixKey);
    if (req.body?.pixApiProvider) {
      const allowed = new Set(["bcb_simulator", "efi", "inter", "asaas", "generic_bcb"]);
      const provider = String(req.body.pixApiProvider);
      if (allowed.has(provider)) {
        auth.updatePixApiConfig(session.driverId, {
          provider: provider as "bcb_simulator" | "efi" | "inter" | "asaas" | "generic_bcb",
          apiBaseUrl: req.body?.apiBaseUrl ? String(req.body.apiBaseUrl) : undefined,
          apiToken: req.body?.apiToken ? String(req.body.apiToken) : undefined,
        });
      }
    }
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
      if (!targetUrl && requestedDriverId) {
        const localTarget = drivers.get(requestedDriverId);
        const dirTarget = directory.discover().find((a) => a.driverId === requestedDriverId);
        targetUrl = localTarget?.url ?? dirTarget?.url ?? "";
      }

      if (!targetUrl) {
        return res.status(400).json({ error: "Informe um motorista da rede ou a URL A2A do colega." });
      }

      // Anti-SSRF check (always blocks cloud metadata & RFC1918 private IPs!)
      assertSafeAgentUrl(targetUrl, { allowLoopback: true });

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
      typeof req.body?.completedAtIso === "string" ? req.body.completedAtIso : undefined,
    );
    if (!completed.ok) {
      const status = completed.code === "BOOKING_NOT_FOUND" ? 404 : 409;
      return res.status(status).json({ code: completed.code, error: completed.reason });
    }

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

    const existing = srv.ledger.getBookingTracking(session.driverId, bookingId);
    const liveStatus =
      existing && existing.liveStatus !== "COMPLETED" && existing.liveStatus !== "CANCELLED"
        ? existing.liveStatus
        : "IN_PROGRESS";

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
    const reason = String(req.body?.reason ?? "driver_requested").slice(0, 240);
    const result = await executeSafeCancellation({
      srv,
      bookingId,
      actor: "driver",
      reason,
      cancelledAtIso:
        typeof req.body?.cancelledAtIso === "string" ? req.body.cancelledAtIso : undefined,
    });

    if (!result.ok) {
      return res.status(result.httpStatus).json({ code: result.code, error: result.error });
    }
    return res.json({ ok: true, response: result.receipt });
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
    if (!Number.isFinite(lat) || !Number.isFinite(lng)) {
      return res.status(400).json({ error: "lat and lng query parameters are required numbers" });
    }
    return res.json(telemetry.queryPointIntelligence({ lat, lng }, heading));
  });

  app.post("/api/telemetry/ping", (req, res) => {
    try {
      const view = telemetry.ingestPing(req.body);
      return res.json({ ok: true, vehicle: view });
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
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
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders();

    telemetrySseClients.add(res);
    res.write(`data: ${JSON.stringify({ mode, ...telemetry.getSnapshot() })}\n\n`);

    req.on("close", () => {
      telemetrySseClients.delete(res);
    });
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
    try {
      const record = await directory.registerAgent({
        url: String(req.body?.url ?? ""),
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
    try {
      const result = await directory.syncFromPeerDirectory(String(req.body?.peerDirectoryUrl ?? ""));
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
    const q = String(req.query.q ?? "").trim();
    if (q.length < 2) {
      return res.json({ places: [] });
    }
    const places = await geocoder.search(q, 5);
    return res.json({ places });
  });

  app.get("/api/public/route-preview", async (req, res) => {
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

    const osrmBase = (
      options.osrmBaseUrl ??
      process.env.OPENRIDE_OSRM_BASE_URL ??
      "https://router.project-osrm.org"
    ).replace(/\/+$/, "");

    try {
      const url = `${osrmBase}/route/v1/driving/${fromLng},${fromLat};${toLng},${toLat}?overview=full&geometries=geojson`;
      const resp = await fetch(url, {
        headers: { "User-Agent": "OpenRide-Protocol/0.4 (+https://github.com/augustoheiss/openride)" },
        signal: AbortSignal.timeout(3000),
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
          return res.json({
            ok: true,
            provider: "osrm",
            distanceKm: Number((route.distance / 1000).toFixed(2)),
            durationMin: Math.max(1, Math.round(route.duration / 60)),
            // Convert GeoJSON [lng, lat] -> Leaflet [lat, lng]
            coordinates: coords.map(([lng, lat]) => [lat, lng]),
          });
        }
      }
    } catch {
      // Fallback gracefully below
    }

    // Haversine direct fallback when OSRM is unavailable
    const toRad = (deg: number) => (deg * Math.PI) / 180;
    const dLat = toRad(toLat - fromLat);
    const dLng = toRad(toLng - fromLng);
    const a =
      Math.sin(dLat / 2) ** 2 +
      Math.cos(toRad(fromLat)) * Math.cos(toRad(toLat)) * Math.sin(dLng / 2) ** 2;
    const straightKm = 6371 * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    const estimatedKm = Math.max(0.5, Number((straightKm * 1.25).toFixed(2)));
    const estimatedMin = Math.max(2, Math.round((estimatedKm / 28) * 60));

    return res.json({
      ok: true,
      provider: "direct-fallback",
      distanceKm: estimatedKm,
      durationMin: estimatedMin,
      coordinates: [
        [fromLat, fromLng],
        [toLat, toLng],
      ],
    });
  });

  app.get("/api/public/drivers", async (_req, res) => {
    await enforceAllApprovedCnhValidity();
    const list = await Promise.all(
      [...drivers.values()].map(async (srv) => {
        const discovered = await passenger.discoverDriver(srv.url);
        return {
          driverId: srv.driverId,
          displayName: discovered.metadata?.displayName ?? srv.policy.displayName,
          vehicleClass: discovered.metadata?.vehicleClass ?? srv.policy.vehicleClass,
          serviceArea: discovered.metadata?.serviceArea ?? srv.policy.serviceArea,
          supportsHandoff: discovered.metadata?.supportsHandoff ?? true,
          compliance: discovered.metadata?.compliance,
          defaultPaymentMode: srv.policy.defaultPaymentMode,
          cancellationPolicy: srv.policy.cancellationPolicy,
          cancellationPolicySummary: formatCancellationPolicySummary(
            srv.policy.cancellationPolicy,
            srv.policy.defaultPaymentMode,
          ),
          agentCardUrl: `${srv.url}/.well-known/agent-card.json`,
        };
      }),
    );
    res.json({ mode, drivers: list, landmarks: DEFAULT_LANDMARKS });
  });

  app.post("/api/public/parse-intent", async (req, res) => {
    const text = String(req.body?.text ?? "");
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
    try {
      await enforceAllApprovedCnhValidity();
      const targetDriverId = String(req.body?.driverId ?? "");

      if (requireKyc && targetDriverId) {
        const kycRec = auth.getVerificationRecord(targetDriverId);
        if (kycRec && kycRec.status !== "APPROVED") {
          const isExpired =
            kycRec.status === "SUSPENDED" &&
            Boolean(kycRec.cnhExpiresAtIso && Date.parse(kycRec.cnhExpiresAtIso) <= Date.now());
          return res.status(403).json({
            code: isExpired ? "DRIVER_CNH_EXPIRED" : "DRIVER_NOT_VERIFIED",
            error: isExpired
              ? "Este motorista está temporariamente suspenso por CNH vencida."
              : "Este motorista ainda não teve a CNH + EAR verificada e aprovada.",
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

      const quoteReq = RideQuoteRequestSchema.parse({
        kind: "openride.quote_request",
        requestId: req.body?.requestId ?? `pub_${crypto.randomUUID().slice(0, 8)}`,
        passengerId: req.body?.passengerId ?? `pax_${crypto.randomUUID().slice(0, 8)}`,
        pickup: sanitizePlace(req.body?.pickup),
        dropoff: sanitizePlace(req.body?.dropoff),
        scheduledAtIso: req.body?.scheduledAtIso,
        passengersCount: Number(req.body?.passengersCount ?? 1),
        maxBudgetCents: req.body?.maxBudgetCents,
        allowHandoff: req.body?.allowHandoff ?? true,
      });

      telemetry.recordQuoteDemand(quoteReq.pickup);

      const result = await passenger.requestQuote(targetUrl, quoteReq);
      if (result.response.kind === "openride.quote_offer") {
        recentOffers.set(result.response.quoteId, {
          offer: result.response,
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
        taskId: result.taskId,
        contextId: result.contextId,
      });
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post("/api/public/confirm", async (req, res) => {
    try {
      const quoteId = String(req.body?.quoteId ?? "");
      const cached = recentOffers.get(quoteId);
      const offer = cached?.offer ?? RideQuoteOfferSchema.parse(req.body?.offer);
      const passengerId = String(req.body?.passengerId ?? "");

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
      const chosenPaymentMethod =
        req.body?.paymentMethod ?? targetSrv?.policy.defaultPaymentMode ?? "pix_on_pickup";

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
        taskId: cached?.taskId,
        contextId: cached?.contextId,
      });

      let whatsappShareText: string | undefined;
      let passengerCancelToken: string | undefined;
      let cancellationPolicySummary: string | undefined;
      if (confirmed.response.kind === "openride.booking_receipt") {
        const r = confirmed.response;
        whatsappShareText = `Olá! Confirmei minha corrida via OpenRide (${r.bookingId}) com ${r.providerDisplayName} para ${r.scheduledAtIso} — R$ ${centsToBrl(r.fareCents).toFixed(2).replace(".", ",")} (Pix direto, 0% taxa).`;

        if (targetSrv) {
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
          });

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

          cancellationPolicySummary = formatCancellationPolicySummary(
            targetSrv.policy.cancellationPolicy,
            targetSrv.policy.defaultPaymentMode,
          );
        }
      }

      return res.json({
        response: confirmed.response,
        whatsappShareText,
        passengerCancelToken,
        cancellationPolicySummary,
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
    const cancelledAtIso =
      typeof req.body?.cancelledAtIso === "string" ? req.body.cancelledAtIso : undefined;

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
      cancelledAtIso,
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
    const snap = buildBookingTrackingSnapshot(driverId, bookingId);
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

    const initial = buildBookingTrackingSnapshot(driverId, bookingId);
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

  app.put("/api/driver/:driverId/policy", requireDriverAccessForParam, (req, res) => {
    const driverId = String(req.params.driverId);
    const srv = drivers.get(driverId);
    if (!srv) return res.status(404).json({ error: "Driver not found" });
    try {
      const updated = srv.updatePolicy({ ...srv.policy, ...req.body, driverId });
      saveDriverPolicyAtomic(path.join(dataDir, "policies", `${driverId}.json`), updated);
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

  const server = await new Promise<Server>((resolve, reject) => {
    const srv = app.listen(requestedPort, host, () => resolve(srv));
    srv.on("error", reject);
  });

  const addr = server.address() as AddressInfo;
  const url = `http://${host}:${addr.port}`;

  return {
    mode,
    requireKyc,
    url,
    port: addr.port,
    adminToken,
    reviewerPassword,
    pixWebhookSecret,
    drivers,
    auth,
    kycVault,
    paymentAdapter,
    geocoder,
    telemetry,
    directory,
    fleetSimulator,
    traces,
    server,
    async close() {
      fleetSimulator.stop();
      clearInterval(telemetryBroadcastTimer);
      for (const res of telemetrySseClients) res.end();
      telemetrySseClients.clear();
      for (const bucket of driverAlertClients.values()) {
        for (const res of bucket) res.end();
        bucket.clear();
      }
      for (const bucket of bookingTrackingClients.values()) {
        for (const res of bucket) res.end();
        bucket.clear();
      }
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await Promise.all([...drivers.values()].map((d) => d.close()));
      auth.close();
      telemetry.close();
      directory.close();
      webhookLedger.close();
    },
  };
}

const isDirectEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(import.meta.filename);

if (isDirectEntry) {
  startPilotGateway()
    .then((gw) => {
      console.log(`\nOpenRide Pilot Gateway v0.5 [MODO=${gw.mode.toUpperCase()} · KYC_CNH_EAR=${gw.requireKyc ? "ON" : "OFF"}] em ${gw.url}`);
      console.log(`  • Mapa Vivo & Raio-X da Via:   ${gw.url}/map`);
      console.log(`  • Cadastro de Motorista Real:  ${gw.url}/cadastro`);
      console.log(`  • Painel Privado (Cookie):     ${gw.url}/meu-painel`);
      console.log(`  • Painel Revisor CNH/EAR:      ${gw.url}/admin/verificacao`);
      console.log(`  • Diretório Federado A2A:      ${gw.url}/api/directory/discover`);
      if (gw.mode === "demo" && gw.adminToken) {
        console.log(`  • Link Demo (Alfa):            ${gw.url}/book/driver-alfa`);
        console.log(`  • Token Admin Demo (dev only): ${gw.adminToken}`);
      } else {
        console.log(`  • MODO REAL: 0 motoristas fictícios, 0 carros simulados.`);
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
