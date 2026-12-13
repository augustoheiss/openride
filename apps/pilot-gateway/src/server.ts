import crypto from "node:crypto";
import fs from "node:fs";
import type { Server } from "node:http";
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
  type DriverPolicy,
  type RideQuoteOffer,
} from "@openride/protocol";
import {
  BrCodePixPaymentAdapter,
  OsrmRoutingAdapter,
  SqliteScheduleLedger,
  type DriverPixAccountConfig,
} from "@openride/mcp-driver-tools";
import {
  PassengerAgentClient,
  ensureDriverPolicyFile,
  saveDriverPolicyAtomic,
  startDriverAgentServer,
  type AgentTraceEvent,
  type RunningDriverAgentServer,
} from "@openride/agents";
import { DEFAULT_LANDMARKS, parseNaturalRideIntent } from "./intent-parser.js";
import { createWhatsAppWebhookRouter } from "./whatsapp-webhook.js";

export interface PilotGatewayOptions {
  port?: number;
  host?: string;
  dataDir?: string;
  adminToken?: string;
  networkSecret?: string;
  osrmBaseUrl?: string;
  whatsappVerifyToken?: string;
  whatsappAppSecret?: string;
  driverPixConfigs?: Record<string, DriverPixAccountConfig>;
}

export interface RunningPilotGateway {
  url: string;
  port: number;
  adminToken: string;
  drivers: Map<string, RunningDriverAgentServer>;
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
  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? Number(process.env.OPENRIDE_PILOT_PORT || 4100);
  const dataDir =
    options.dataDir ?? path.resolve(import.meta.dirname, "../../../data/pilot");
  const adminToken =
    options.adminToken ?? process.env.OPENRIDE_ADMIN_TOKEN ?? "openride-pilot-admin-dev-token";
  const networkSecret =
    options.networkSecret ??
    process.env.OPENRIDE_NETWORK_SECRET ??
    "openride-pilot-network-secret-minimum-32-chars";

  fs.mkdirSync(path.join(dataDir, "db"), { recursive: true });
  fs.mkdirSync(path.join(dataDir, "policies"), { recursive: true });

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

  // Load or seed persistent policies in dataDir/policies/<driverId>.json
  const loadedPolicies = seed.drivers.map((seedPolicy) => {
    const policyFile = path.join(dataDir, "policies", `${seedPolicy.driverId}.json`);
    return ensureDriverPolicyFile(policyFile, DriverPolicySchema.parse(seedPolicy));
  });

  const peerAuth = new HmacJwtPeerAuth(
    networkSecret,
    loadedPolicies.map((p) => p.driverId),
  );

  // Private Pix config resolved strictly from options/env — NEVER exposed in AgentCard
  const pixMap = new Map<string, DriverPixAccountConfig>();
  for (const p of loadedPolicies) {
    const custom = options.driverPixConfigs?.[p.driverId];
    const envKeyName = `OPENRIDE_PIX_KEY_${p.driverId.replace(/[^A-Za-z0-9]/g, "_").toUpperCase()}`;
    const pixKey = custom?.pixKey || process.env[envKeyName] || `openride-demo-${p.driverId}@pix.local`;
    pixMap.set(p.driverId, {
      pixKey,
      merchantName: custom?.merchantName ?? p.displayName,
      merchantCity: custom?.merchantCity ?? p.serviceArea.city,
    });
  }

  const paymentPort = new BrCodePixPaymentAdapter((driverId) => pixMap.get(driverId));
  const routingPort = new OsrmRoutingAdapter({
    baseUrl: options.osrmBaseUrl ?? process.env.OPENRIDE_OSRM_BASE_URL,
  });

  const traces: AgentTraceEvent[] = [];
  const onTrace = (ev: AgentTraceEvent) => {
    traces.push(ev);
    if (traces.length > 200) traces.shift();
  };

  const pAlfa = loadedPolicies.find((p) => p.driverId === "driver-alfa")!;
  const pBeta = loadedPolicies.find((p) => p.driverId === "driver-beta")!;
  const pGamma = loadedPolicies.find((p) => p.driverId === "driver-gamma")!;

  const beta = await startDriverAgentServer({
    policy: pBeta,
    port: 0,
    dbPath: path.join(dataDir, "db", "driver-beta.sqlite"),
    peerAuth,
    paymentPort,
    routing: routingPort,
    onTrace,
  });
  const gamma = await startDriverAgentServer({
    policy: pGamma,
    port: 0,
    dbPath: path.join(dataDir, "db", "driver-gamma.sqlite"),
    peerAuth,
    paymentPort,
    routing: routingPort,
    onTrace,
  });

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

  const alfa = await startDriverAgentServer({
    policy: pAlfa,
    port: 0,
    dbPath: path.join(dataDir, "db", "driver-alfa.sqlite"),
    peerAuth,
    paymentPort,
    routing: routingPort,
    onTrace,
  });

  // Seed Alfa's busy morning slot idempotently (safe on restarts!)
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

  const drivers = new Map<string, RunningDriverAgentServer>([
    [alfa.driverId, alfa],
    [beta.driverId, beta],
    [gamma.driverId, gamma],
  ]);

  const webhookLedger = new SqliteScheduleLedger(path.join(dataDir, "db", "gateway-webhooks.sqlite"));
  const passenger = new PassengerAgentClient();
  const recentOffers = new Map<string, { offer: RideQuoteOffer; taskId?: string; contextId?: string }>();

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
        const parsed = parseNaturalRideIntent(msg.text);
        if (!parsed.ok) {
          return {
            replyText: `OpenRide: ${parsed.reason} Exemplo: "Do Centro pro Aeroporto amanhã às 08h15"`,
          };
        }

        const quoteRes = await passenger.requestQuote(alfa.url, {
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

  // Admin auth middleware for /api/driver/*
  const requireDriverAdmin: express.RequestHandler = (req, res, next) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!token || !timingSafeEqualString(token, adminToken)) {
      return res.status(401).json({ error: "Unauthorized driver admin token" });
    }
    return next();
  };

  // HTML Pages
  app.get("/", (_req, res) => {
    res.redirect("/book/driver-alfa");
  });
  app.get("/book/:driverId", (_req, res) => {
    res.sendFile(path.join(publicDir, "book.html"));
  });
  app.get("/driver/:driverId", (_req, res) => {
    res.sendFile(path.join(publicDir, "driver.html"));
  });

  // Public Discovery API (Zero PII — AgentCard metadata only)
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
    res.json({ drivers: list, landmarks: DEFAULT_LANDMARKS });
  });

  app.post("/api/public/parse-intent", (req, res) => {
    const text = String(req.body?.text ?? "");
    const parsed = parseNaturalRideIntent(text);
    if (!parsed.ok) {
      return res.status(422).json(parsed);
    }
    return res.json(parsed);
  });

  app.post("/api/public/quote", async (req, res) => {
    try {
      const targetDriverId = String(req.body?.driverId ?? "driver-alfa");
      const target = drivers.get(targetDriverId);
      if (!target) {
        return res.status(404).json({ error: `Driver '${targetDriverId}' not found` });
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

      const result = await passenger.requestQuote(target.url, quoteReq);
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
      return res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  app.post("/api/public/confirm", async (req, res) => {
    try {
      const quoteId = String(req.body?.quoteId ?? "");
      const cached = recentOffers.get(quoteId);
      const offer = cached?.offer ?? RideQuoteOfferSchema.parse(req.body?.offer);

      const cmd = RideConfirmCommandSchema.parse({
        kind: "openride.confirm_booking",
        idempotencyKey: req.body?.idempotencyKey ?? `idem_${crypto.randomUUID()}`,
        quoteId: offer.quoteId,
        passengerId: req.body?.passengerId,
        acceptedFareCents: offer.fareCents,
        paymentMethod: req.body?.paymentMethod ?? "pix_direct",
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

      return res.json({
        response: confirmed.response,
        whatsappShareText,
      });
    } catch (err) {
      return res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  // Protected Driver Admin API
  app.get("/api/driver/:driverId/dashboard", requireDriverAdmin, (req, res) => {
    const srv = drivers.get(String(req.params.driverId));
    if (!srv) {
      return res.status(404).json({ error: "Driver not found" });
    }
    return res.json({
      driverId: srv.driverId,
      url: srv.url,
      policy: srv.policy,
      activeSlots: srv.ledger.listActiveSlots(srv.driverId),
      recentTraces: traces.filter((t) => t.agentId === srv.driverId).slice(-25),
    });
  });

  app.put("/api/driver/:driverId/policy", requireDriverAdmin, (req, res) => {
    const driverId = String(req.params.driverId);
    const srv = drivers.get(driverId);
    if (!srv) {
      return res.status(404).json({ error: "Driver not found" });
    }
    try {
      const merged = {
        ...srv.policy,
        ...req.body,
        driverId, // prevent driverId tampering
      };
      const updated = srv.updatePolicy(merged);
      const policyFile = path.join(dataDir, "policies", `${driverId}.json`);
      saveDriverPolicyAtomic(policyFile, updated);
      return res.json({ ok: true, policy: updated });
    } catch (err) {
      return res.status(422).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  app.post("/api/driver/:driverId/block", requireDriverAdmin, (req, res) => {
    const driverId = String(req.params.driverId);
    const srv = drivers.get(driverId);
    if (!srv) {
      return res.status(404).json({ error: "Driver not found" });
    }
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
    url,
    port: addr.port,
    adminToken,
    drivers,
    traces,
    server,
    async close() {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await Promise.all([...drivers.values()].map((d) => d.close()));
      webhookLedger.close();
    },
  };
}

// Run standalone only when executed directly
const isDirectEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(import.meta.filename);

if (isDirectEntry) {
  startPilotGateway()
    .then((gw) => {
      console.log(`\nOpenRide Pilot Gateway ativo em ${gw.url}`);
      console.log(`  • Link do Passageiro (Alfa): ${gw.url}/book/driver-alfa`);
      console.log(`  • Painel do Motorista (Alfa): ${gw.url}/driver/driver-alfa`);
      console.log(`  • Webhook WhatsApp Cloud API: ${gw.url}/webhooks/whatsapp`);
      console.log(`  • Token Admin (dev): ${gw.adminToken}\n`);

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
