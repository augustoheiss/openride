import express from "express";
import { type VehicleClass } from "@openride/protocol";
import { SsrfBlockedError, assertSafeAgentUrlWithDns } from "@openride/directory";
import { getClientIp, safeWriteSse } from "../gateway-helpers.js";
import { formatDirectoryAgentForPublicDiscovery } from "../a2a-discovery-helpers.js";
import { type GatewayRouteContext } from "./gateway-context.js";

export function createTelemetryDirectoryRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const {
    agentIdentities,
    auth,
    buildAgentDiscoveryProfile,
    directory,
    drivers,
    enforceAllApprovedCnhValidity,
    fleetSimulator,
    getPublicBaseUrl,
    isLegacyDevAdminToken,
    mode,
    nowFn,
    resolveSessionDriver,
    telemetry,
    telemetryPingRateLimiter,
    telemetrySseClients,
    telemetrySseByIp,
  } = ctx;

  router.get("/api/telemetry/snapshot", (_req, res) => {
      res.json({
        mode,
        simulatorRunning: fleetSimulator.isRunning(),
        ...telemetry.getSnapshot(),
      });
    });

  router.get("/api/telemetry/point", (req, res) => {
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

  const MAX_GLOBAL_TELEMETRY_SSE = 250;

  const MAX_PER_IP_TELEMETRY_SSE = 4;

  router.post("/api/telemetry/ping", (req, res) => {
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

  router.post("/api/telemetry/sim/toggle", (_req, res) => {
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

  router.get("/api/telemetry/stream", (req, res) => {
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

  router.get("/api/directory/discover", async (req, res) => {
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

      const role =
        typeof req.query.role === "string" && req.query.role.trim().length > 0
          ? req.query.role.trim()
          : undefined;
      const agentDid =
        typeof req.query.agentDid === "string" && req.query.agentDid.trim().length > 0
          ? req.query.agentDid.trim()
          : undefined;
      const verifiedOnly =
        req.query.verifiedOnly === "true" || req.query.verifiedOnly === "1";
      const onlineOnly =
        req.query.onlineOnly === "true" || req.query.onlineOnly === "1";
      const feature =
        typeof req.query.feature === "string" && req.query.feature.trim().length > 0
          ? req.query.feature.trim().toLowerCase()
          : undefined;
      const minPassengersRaw =
        req.query.minPassengers !== undefined ? Number(req.query.minPassengers) : undefined;
      const minPassengers =
        minPassengersRaw !== undefined && Number.isFinite(minPassengersRaw) && minPassengersRaw > 0
          ? Math.floor(minPassengersRaw)
          : undefined;
      const paymentMode =
        req.query.paymentMode === "pix_on_pickup" ||
        req.query.paymentMode === "tap_to_pay_on_pickup" ||
        req.query.paymentMode === "pix_api_prepaid" ||
        req.query.paymentMode === "card_preauth_byok"
          ? req.query.paymentMode
          : undefined;
      const paymentMethod =
        typeof req.query.paymentMethod === "string" && req.query.paymentMethod.trim().length > 0
          ? req.query.paymentMethod.trim()
          : undefined;
      const minRatingRaw =
        req.query.minRating !== undefined ? Number(req.query.minRating) : undefined;
      const minRating =
        minRatingRaw !== undefined && Number.isFinite(minRatingRaw) && minRatingRaw >= 1
          ? minRatingRaw
          : undefined;

      const rawAgents = directory.discover({
        city: typeof req.query.city === "string" ? req.query.city : undefined,
        state: typeof req.query.state === "string" ? req.query.state : undefined,
        zone: typeof req.query.zone === "string" ? req.query.zone : undefined,
        role,
        agentDid,
        verifiedOnly: verifiedOnly || undefined,
        vehicleClass,
        lat: Number.isFinite(lat) ? lat : undefined,
        lng: Number.isFinite(lng) ? lng : undefined,
        radiusRings: Number.isFinite(radiusRings) ? radiusRings : undefined,
      });

      const pubBase = getPublicBaseUrl(req);
      const nowMs = nowFn().getTime();
      const agents = rawAgents
        .map((rec) => {
          const localDriver = drivers.get(rec.driverId);
          return formatDirectoryAgentForPublicDiscovery({
            record: rec,
            pubBase,
            localDriver,
            publicSlug: localDriver ? (auth.getPublicSlug(rec.driverId) ?? undefined) : undefined,
            liveProfile: localDriver ? buildAgentDiscoveryProfile(rec.driverId) : undefined,
            activeAttestations: localDriver
              ? agentIdentities.listActiveAttestationJws(rec.driverId, nowMs)
              : undefined,
          });
        })
        .filter((agent) => {
          if (onlineOnly && agent.availabilityStatus !== "online_available") return false;
          if (feature) {
            const feats = agent.vehicleSpecs?.features ?? [];
            if (!feats.some((f) => f.toLowerCase() === feature)) return false;
          }
          if (minPassengers !== undefined) {
            const cap =
              agent.vehicleSpecs?.maxPassengers ??
              (agent.vehicleClass === "van" ? 7 : 4);
            if (cap < minPassengers) return false;
          }
          if (paymentMode && agent.paymentPolicy?.defaultMode !== paymentMode) return false;
          if (paymentMethod) {
            const accepted = agent.paymentPolicy?.acceptedMethods ?? [
              agent.paymentPolicy?.defaultMode ?? "pix_on_pickup",
            ];
            if (!accepted.includes(paymentMethod as never)) return false;
          }
          if (minRating !== undefined) {
            const avg = agent.reputation?.approvedRatingAvg;
            if (avg === null || avg === undefined || avg < minRating) return false;
          }
          return true;
        });

      res.json({
        mode,
        nodeId: directory.nodeId,
        peerDirectories: directory.listPeerDirectories(),
        agents,
      });
    });

  router.post("/api/directory/register", async (req, res) => {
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

  router.post("/api/directory/sync", async (req, res) => {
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

  return router;
}
