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
  generateMandateKeyPair,
  signPaymentMandate,
  type DriverPolicy,
  type GeocodingPort,
  type RideQuoteOffer,
  type VehicleClass,
} from "@openride/protocol";
import {
  BrCodePixPaymentAdapter,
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
import { FederatedDirectoryService, SsrfBlockedError } from "@openride/directory";
import { FleetTelemetrySimulator, TelemetryEngine } from "@openride/telemetry";
import {
  DriverAuthService,
  DriverRegisterInputSchema,
  buildClearSessionCookieHeader,
  buildSessionCookieHeader,
  type AuthenticatedDriver,
} from "./driver-auth.js";
import { DEFAULT_LANDMARKS, parseNaturalRideIntentAsync } from "./intent-parser.js";
import { createWhatsAppWebhookRouter } from "./whatsapp-webhook.js";

const require = createRequire(import.meta.url);

export type PilotGatewayMode = "demo" | "real";

export interface PilotGatewayOptions {
  /**
   * "real": starts with ZERO fake drivers, ZERO simulated cars, ZERO fake passes.
   * "demo": seeds the 3 synthetic demo drivers (Alfa/Beta/Gamma) & fleet simulator for GitHub testing.
   */
  mode?: PilotGatewayMode;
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
  driverPixConfigs?: Record<string, DriverPixAccountConfig>;
  startFleetSimulator?: boolean;
}

export interface RunningPilotGateway {
  mode: PilotGatewayMode;
  url: string;
  port: number;
  adminToken?: string;
  drivers: Map<string, RunningDriverAgentServer>;
  auth: DriverAuthService;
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

  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? Number(process.env.OPENRIDE_PILOT_PORT || 4100);
  const dataDir =
    options.dataDir ??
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

  fs.mkdirSync(path.join(dataDir, "db"), { recursive: true });
  fs.mkdirSync(path.join(dataDir, "policies"), { recursive: true });

  const auth = new DriverAuthService(path.join(dataDir, "db", "auth.sqlite"));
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
  const paymentPort = new BrCodePixPaymentAdapter((driverId) => {
    return auth.getPixConfig(driverId) ?? demoPixMap.get(driverId);
  });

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

  // 1. Reload any previously registered REAL driver accounts from disk!
  for (const acc of auth.listAccounts()) {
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
  const recentOffers = new Map<string, { offer: RideQuoteOffer; taskId?: string; contextId?: string }>();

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

  app.use(express.json());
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

  const requireOwnDriverSession: express.RequestHandler = (req, res, next) => {
    const session = resolveSessionDriver(req);
    if (!session) {
      return res.status(401).json({ error: "Faça login com sua conta de motorista." });
    }
    (req as express.Request & { driverSession?: AuthenticatedDriver }).driverSession = session;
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

  // ------------------------------------------------------------------
  // Auth Endpoints (Register real driver, Login, Logout, Me)
  // ------------------------------------------------------------------
  app.post("/api/auth/register", async (req, res) => {
    try {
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

      const runningSrv = await bootAndRegisterDriver(policy);

      const session = auth.createSession(account.driverId, input.rememberMe);
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      res.setHeader(
        "Set-Cookie",
        buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
      );

      return res.status(201).json({
        ok: true,
        driver: {
          driverId: account.driverId,
          displayName: account.displayName,
          email: account.email,
          city: account.city,
          bookingUrl: `/book/${account.driverId}`,
          a2aAgentCardUrl: `${runningSrv.url}/.well-known/agent-card.json`,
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

    const driver = auth.authenticateCredentials(email, password);
    if (!driver) {
      return res.status(401).json({ error: "E-mail ou senha inválidos." });
    }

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
  // Sovereign Self-Service Driver API (/api/me/* — identity ALWAYS from HttpOnly Cookie!)
  // ------------------------------------------------------------------
  app.get("/api/me/dashboard", requireOwnDriverSession, (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const srv = drivers.get(session.driverId);
    if (!srv) {
      return res.status(404).json({ error: "Agente do motorista não encontrado." });
    }
    const pix = auth.getPixConfig(session.driverId);
    return res.json({
      mode,
      driverId: srv.driverId,
      email: session.email,
      url: srv.url,
      hasPixKeyConfigured: Boolean(pix?.pixKey),
      policy: srv.policy,
      activeSlots: srv.ledger.listActiveSlots(srv.driverId),
      recentTraces: traces.filter((t) => t.agentId === srv.driverId).slice(-25),
    });
  });

  app.put("/api/me/policy", requireOwnDriverSession, (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const srv = drivers.get(session.driverId);
    if (!srv) return res.status(404).json({ error: "Agente não encontrado." });
    try {
      const updated = srv.updatePolicy({ ...srv.policy, ...req.body, driverId: session.driverId });
      saveDriverPolicyAtomic(path.join(dataDir, "policies", `${session.driverId}.json`), updated);
      return res.json({ ok: true, policy: updated });
    } catch (err) {
      return res.status(422).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.put("/api/me/pix", requireOwnDriverSession, (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
    const pixKey = String(req.body?.pixKey ?? "").trim();
    if (pixKey.length > 120) {
      return res.status(422).json({ error: "Chave Pix inválida." });
    }
    auth.updatePixKey(session.driverId, pixKey);
    return res.json({ ok: true, hasPixKeyConfigured: Boolean(pixKey) });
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
  app.get("/api/directory/discover", (req, res) => {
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

  app.get("/api/public/drivers", async (_req, res) => {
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
      const targetDriverId = String(req.body?.driverId ?? "");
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

      const quoteReq = RideQuoteRequestSchema.parse({
        kind: "openride.quote_request",
        requestId: req.body?.requestId ?? `pub_${crypto.randomUUID().slice(0, 8)}`,
        passengerId: req.body?.passengerId ?? `pax_${crypto.randomUUID().slice(0, 8)}`,
        pickup: req.body?.pickup,
        dropoff: req.body?.dropoff,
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

      const cmd = RideConfirmCommandSchema.parse({
        kind: "openride.confirm_booking",
        idempotencyKey: req.body?.idempotencyKey ?? `idem_${crypto.randomUUID()}`,
        quoteId: offer.quoteId,
        passengerId,
        acceptedFareCents: offer.fareCents,
        paymentMethod: req.body?.paymentMethod ?? "pix_direct",
        paymentMandateJws,
        passengerPublicKeyJwk: gatewayMandateKeys.publicKeyJwk as Record<string, unknown>,
      });

      const confirmed = await passenger.confirmBooking(offer, cmd, {
        taskId: cached?.taskId,
        contextId: cached?.contextId,
      });

      let whatsappShareText: string | undefined;
      if (confirmed.response.kind === "openride.booking_receipt") {
        const r = confirmed.response;
        whatsappShareText = `Olá! Confirmei minha corrida via OpenRide (${r.bookingId}) com ${r.providerDisplayName} para ${r.scheduledAtIso} — R$ ${centsToBrl(r.fareCents).toFixed(2).replace(".", ",")} (Pix direto, 0% taxa).`;
      }

      return res.json({ response: confirmed.response, whatsappShareText });
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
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
    url,
    port: addr.port,
    adminToken,
    drivers,
    auth,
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
      console.log(`\nOpenRide Pilot Gateway v0.3.5 [MODO=${gw.mode.toUpperCase()}] em ${gw.url}`);
      console.log(`  • Mapa Vivo & Raio-X da Via:   ${gw.url}/map`);
      console.log(`  • Cadastro de Motorista Real:  ${gw.url}/cadastro`);
      console.log(`  • Painel Privado (Cookie):     ${gw.url}/meu-painel`);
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
