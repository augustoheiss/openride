import crypto from "node:crypto";
import express from "express";
import { z } from "zod";
import {
  CarpoolRoutePublishInputSchema,
  formatShortDid,
  generatePixBrCode,
  isRoleEnabled,
  matchesServiceRoleFilter,
} from "@openride/protocol";
import { formatMissingVehicleFieldsPtBr } from "../driver-auth.js";
import { getClientIp } from "../gateway-helpers.js";
import { type GatewayRouteContext } from "./gateway-context.js";

const ReserveCarpoolBodySchema = z.object({
  passengerName: z.string().trim().min(2).max(80),
  seatsRequested: z.number().int().min(1).max(6).default(1),
  pickupPointId: z.string().min(2).max(48),
  dropoffPointId: z.string().min(2).max(48),
  idempotencyKey: z.string().min(4).max(128).optional(),
});

export function createCarpoolRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const {
    agentIdentities,
    auth,
    carpoolStore,
    drivers,
    emailAlertNotifier,
    enabledRoles,
    enforceAllApprovedCnhValidity,
    getDriverSession,
    getDriverVehicleReadiness,
    getPublicBaseUrl,
    liveNotifications,
    nowFn,
    openRequestRateLimiter,
    publicConfirmRateLimiter,
    requireKyc,
    requireOwnDriverSession,
    requirePassengerAuth,
    resolveSessionPassenger,
  } = ctx;

  // Driver publishes a non-profit cost-sharing intercity/commuter carpool route (BlaBlaCar model)
  router.post("/api/me/carpool/routes", requireOwnDriverSession, async (req, res) => {
    if (!isRoleEnabled("mobility.carpool.cost_share", enabledRoles)) {
      return res.status(403).json({
        code: "ROLE_DISABLED_BY_ROLLOUT",
        error: "Carona Solidária ainda não está habilitada nesta instância (OPENRIDE_ENABLED_ROLES).",
      });
    }
    const session = getDriverSession(req);
    const pubRateKey = `carpool-pub:${session.driverId}`;
    const pubRate = openRequestRateLimiter.check(pubRateKey);
    if (!pubRate.allowed) {
      res.setHeader("Retry-After", String(pubRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas publicações de carona em sequência. Aguarde ${pubRate.retryAfterSeconds}s.`,
      });
    }
    openRequestRateLimiter.recordFailure(pubRateKey);

    await enforceAllApprovedCnhValidity();
    const srv = drivers.get(session.driverId);
    if (!srv) {
      const ver = auth.getVerificationRecord(session.driverId);
      const vehReady = getDriverVehicleReadiness(session.driverId);
      if ((!requireKyc || ver?.status === "APPROVED") && !vehReady.complete) {
        return res.status(403).json({
          code: "DRIVER_VEHICLE_INCOMPLETE",
          missingVehicleFields: vehReady.missingFields,
          error: `Cadastre ${formatMissingVehicleFieldsPtBr(vehReady.missingFields)} em Configurações → Veículo antes de publicar rotas de carona solidária.`,
        });
      }
      return res.status(403).json({
        code: "DRIVER_NOT_VERIFIED",
        error: "Sua CNH e CRLV-e precisam estar verificados para publicar rotas de carona solidária.",
      });
    }

    const driverRoles =
      srv.policy.serviceRoles && srv.policy.serviceRoles.length > 0
        ? srv.policy.serviceRoles
        : [srv.policy.primaryRole ?? "mobility.passenger.private"];
    if (!matchesServiceRoleFilter(driverRoles, "mobility.carpool.cost_share")) {
      return res.status(403).json({
        code: "ROLE_MISMATCH",
        error: "Esta conta não possui o papel 'mobility.carpool.cost_share' habilitado para publicar caronas solidárias.",
      });
    }

    try {
      const parsed = CarpoolRoutePublishInputSchema.parse(req.body);
      const nowMs = nowFn().getTime();
      if (Date.parse(parsed.departureAtIso) <= nowMs - 5 * 60_000) {
        return res.status(400).json({
          code: "SCHEDULE_IN_PAST",
          error: "Informe uma data e horário futuros para a saída da carona.",
        });
      }

      const published = carpoolStore.publishRoute(
        srv.driverId,
        srv.policy.displayName,
        parsed,
        new Date(nowMs).toISOString(),
      );
      if (!published.ok) {
        const status =
          published.code === "CARPOOL_DAILY_CAP_EXCEEDED" ||
          published.code === "CARPOOL_ACTIVE_LIMIT_EXCEEDED"
            ? 429
            : published.code === "CARPOOL_COST_CAP_EXCEEDED"
              ? 422
              : 400;
        return res.status(status).json({
          code: published.code,
          error: published.reason,
          maxAllowedSeatCents: published.maxAllowedSeatCents,
        });
      }

      return res.status(201).json({
        ok: true,
        pricingMode: "cost_share_capped",
        route: published.route,
      });
    } catch (err) {
      return res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  router.get("/api/me/carpool/routes", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    return res.json({
      routes: carpoolStore.listByDriver(session.driverId),
    });
  });

  router.delete("/api/me/carpool/routes/:routeId", requireOwnDriverSession, (req, res) => {
    const session = getDriverSession(req);
    const routeId = String(req.params.routeId ?? "").trim();
    const nowIso = nowFn().toISOString();
    const result = carpoolStore.cancelRouteWithAffectedBookings(routeId, session.driverId, nowIso);
    if (!result.cancelled) {
      return res.status(404).json({ error: "Rota de carona não encontrada ou já cancelada." });
    }
    // Wave-29: Notify confirmed passengers whose carpool route was cancelled by the driver
    const routeSummary = result.route
      ? `${result.route.originCity} → ${result.route.destinationCity} (${result.route.departureAtIso})`
      : routeId;
    for (const bk of result.affectedBookings) {
      void liveNotifications
        .publish({
          ownerType: "passenger_booking",
          ownerId: `${session.driverId}:${bk.bookingId}`,
          category: "ride_status",
          title: "❌ Carona cancelada pelo motorista",
          body: `A carona ${routeSummary} foi cancelada pelo condutor. Sua reserva (${bk.bookingId}) foi encerrada.`,
          url: "/book",
          badge: "CANCELADA",
          pushTag: `carpool-cancel-${bk.bookingId}`,
          metadata: { routeId, bookingId: bk.bookingId },
        })
        .catch(() => {});
      if (emailAlertNotifier.providerName !== "disabled" && !bk.passengerId.startsWith("guest_")) {
        const paxRec = auth.getPassengerPrivacyRecord(bk.passengerId);
        if (paxRec?.email) {
          void emailAlertNotifier
            .sendEmailAlert({
              toEmail: paxRec.email,
              subject: `❌ [OpenRide Carona] Rota cancelada pelo motorista (${result.route?.originCity ?? ""} → ${result.route?.destinationCity ?? ""})`,
              text: [
                `Olá, ${paxRec.displayName}!`,
                "",
                `O motorista cancelou a carona solidária ${routeSummary}.`,
                `Sua reserva ${bk.bookingId} (${bk.seatsReserved} vaga(s)) foi cancelada automaticamente.`,
              ].join("\n"),
              priority: "transactional",
            })
            .catch(() => {});
        }
      }
    }
    return res.json({
      ok: true,
      routeId,
      notifiedPassengersCount: result.affectedBookings.length,
    });
  });

  // Public H3 corridor + city carpool discovery (Zero PII)
  router.get("/api/public/carpool/routes", async (req, res) => {
    if (!isRoleEnabled("mobility.carpool.cost_share", enabledRoles)) {
      return res.json({ routes: [] });
    }
    await enforceAllApprovedCnhValidity();
    const pubBase = getPublicBaseUrl(req);
    const originLat = req.query.originLat !== undefined ? Number(req.query.originLat) : undefined;
    const originLng = req.query.originLng !== undefined ? Number(req.query.originLng) : undefined;
    const destLat = req.query.destLat !== undefined ? Number(req.query.destLat) : undefined;
    const destLng = req.query.destLng !== undefined ? Number(req.query.destLng) : undefined;
    const minSeats = req.query.minSeats !== undefined ? Number(req.query.minSeats) : undefined;
    const radiusRings =
      req.query.radiusRings !== undefined ? Number(req.query.radiusRings) : undefined;

    const routes = carpoolStore
      .searchRoutes({
        originCity: typeof req.query.originCity === "string" ? req.query.originCity : undefined,
        destinationCity:
          typeof req.query.destinationCity === "string" ? req.query.destinationCity : undefined,
        originLat: Number.isFinite(originLat) ? originLat : undefined,
        originLng: Number.isFinite(originLng) ? originLng : undefined,
        destLat: Number.isFinite(destLat) ? destLat : undefined,
        destLng: Number.isFinite(destLng) ? destLng : undefined,
        corridorRadiusRings: Number.isFinite(radiusRings) ? radiusRings : undefined,
        minSeats: Number.isFinite(minSeats) ? minSeats : undefined,
        date: typeof req.query.date === "string" ? req.query.date : undefined,
        nowIso: nowFn().toISOString(),
      })
      .filter((r) => drivers.has(r.driverId))
      .map((r) => {
        const pubId = agentIdentities.getPublicIdentity(r.driverId);
        const srv = drivers.get(r.driverId);
        return {
          ...r,
          pricingMode: "cost_share_capped" as const,
          agentDid: pubId?.agentDid,
          agentDidShort: pubId?.agentDid ? formatShortDid(pubId.agentDid) : undefined,
          jobTitle: srv?.policy.jobTitle ?? "Carona Solidária (Rateio de Custos)",
          a2aCardPublicUrl: `${pubBase}/a2a/${encodeURIComponent(r.driverId)}/.well-known/agent-card.json`,
        };
      });

    return res.json({ routes });
  });

  // Public atomic seat reservation choosing driver's fixed pickup/dropoff waypoints + direct Pix (0% fee)
  router.post("/api/public/carpool/routes/:routeId/reserve", async (req, res) => {
    if (!isRoleEnabled("mobility.carpool.cost_share", enabledRoles)) {
      return res.status(403).json({
        code: "ROLE_DISABLED_BY_ROLLOUT",
        error: "Carona Solidária ainda não está habilitada nesta instância (OPENRIDE_ENABLED_ROLES).",
      });
    }
    const clientIp = getClientIp(req);
    const routeIdParam = String(req.params.routeId ?? "").trim();
    const rateKey = `carpool-res:${clientIp}`;
    const routeRateKey = `carpool-rt:${routeIdParam}:${clientIp}`;
    const rate = publicConfirmRateLimiter.check(rateKey);
    const routeRate = publicConfirmRateLimiter.check(routeRateKey);
    if (!rate.allowed || !routeRate.allowed) {
      const wait = Math.max(rate.retryAfterSeconds, routeRate.retryAfterSeconds);
      res.setHeader("Retry-After", String(wait));
      return res.status(429).json({
        error: `Muitas reservas em sequência. Aguarde ${wait}s.`,
      });
    }
    publicConfirmRateLimiter.recordFailure(rateKey);
    publicConfirmRateLimiter.recordFailure(routeRateKey);

    try {
      await enforceAllApprovedCnhValidity();
      const paxSession = resolveSessionPassenger(req);
      if (requirePassengerAuth && (!paxSession || !paxSession.emailVerified)) {
        return res.status(401).json({
          code: "PASSENGER_AUTH_REQUIRED",
          error:
            "Faça login com sua conta de passageiro verificada (e-mail ou Google) antes de reservar uma carona.",
        });
      }
      const routeId = String(req.params.routeId ?? "").trim();
      const parsed = ReserveCarpoolBodySchema.parse(req.body);
      const idempotencyKey =
        parsed.idempotencyKey?.trim() || `idem_cp_${crypto.randomBytes(12).toString("hex")}`;
      // Wave-29: Bind unauthenticated guest IDs deterministically to client IP so guest reservations
      // remain subject to the 5-active-reservations anti-griefing cap while preserving idempotent replays.
      const passengerId = paxSession
        ? paxSession.passengerId
        : `guest_ip_${crypto
            .createHash("sha256")
            .update(`carpool-guest-ip:${clientIp}`)
            .digest("hex")
            .slice(0, 16)}`;
      const passengerName = paxSession ? paxSession.displayName : parsed.passengerName;

      const targetRoute = carpoolStore.getRoute(routeId);
      const targetSrv = targetRoute ? drivers.get(targetRoute.driverId) : undefined;
      if (!targetRoute || !targetSrv) {
        return res.status(404).json({ code: "NOT_FOUND", error: "Rota de carona indisponível." });
      }
      // Wave-35 mandatory plate & vehicle check on carpool reservation (100% of motorized rides)
      const carpoolVehReadiness = getDriverVehicleReadiness(targetRoute.driverId, targetSrv.policy);
      const carpoolVehInfo = auth.getVehicleInfo(targetRoute.driverId);
      if (
        !carpoolVehReadiness.complete ||
        (carpoolVehReadiness.required && !carpoolVehInfo.plate)
      ) {
        return res.status(403).json({
          code: "DRIVER_VEHICLE_INCOMPLETE",
          missingVehicleFields: carpoolVehReadiness.missingFields,
          error: `Não é possível reservar: o condutor precisa manter ${formatMissingVehicleFieldsPtBr(carpoolVehReadiness.missingFields)} cadastrados para conferência no embarque.`,
        });
      }
      // Wave-29 anti-self-farming: block driver reserving seats on their own carpool route
      if (paxSession && auth.isSameIdentityAsDriver(targetRoute.driverId, paxSession.passengerId)) {
        return res.status(403).json({
          code: "SELF_BOOKING_FORBIDDEN",
          error: "Não é permitido reservar vagas na sua própria carona.",
        });
      }
      const pixCfg = auth.getPixConfig(targetRoute.driverId);

      const result = carpoolStore.reserveSeats({
        routeId,
        passengerId,
        passengerName,
        seatsRequested: parsed.seatsRequested,
        pickupPointId: parsed.pickupPointId,
        dropoffPointId: parsed.dropoffPointId,
        idempotencyKey,
        nowIso: nowFn().toISOString(),
        pixPayloadBuilder: (amountCents, bookingId) => {
          if (!pixCfg?.pixKey) return undefined;
          try {
            return generatePixBrCode({
              pixKey: pixCfg.pixKey,
              merchantName: targetRoute.driverDisplayName,
              merchantCity: targetRoute.originCity,
              amountCents,
              txid: bookingId.replace(/[^A-Za-z0-9]/g, "").slice(0, 25),
            });
          } catch {
            return undefined;
          }
        },
      });

      if (!result.ok) {
        const status =
          result.code === "NOT_FOUND"
            ? 404
            : result.code === "INVALID_WAYPOINT"
              ? 400
              : 409;
        return res.status(status).json({ code: result.code, error: result.reason });
      }

      const hasVehicleInfo = Boolean(
        carpoolVehInfo.model || carpoolVehInfo.color || carpoolVehInfo.plate || carpoolVehInfo.year,
      );
      return res.status(result.idempotentReplay ? 200 : 201).json({
        ok: true,
        idempotentReplay: result.idempotentReplay,
        booking: result.booking,
        route: result.route,
        driverVehicle: hasVehicleInfo
          ? {
              model: carpoolVehInfo.model,
              color: carpoolVehInfo.color,
              plate: carpoolVehInfo.plate,
              year: carpoolVehInfo.year,
            }
          : undefined,
      });
    } catch (err) {
      return res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  // P3: Authenticated passenger cancels their own future carpool booking and restores seats atomically
  router.delete("/api/public/carpool/bookings/:bookingId", (req, res) => {
    const paxSession = resolveSessionPassenger(req);
    if (!paxSession) {
      return res.status(401).json({
        code: "PASSENGER_AUTH_REQUIRED",
        error: "Faça login com sua conta de passageiro para cancelar sua vaga de carona.",
      });
    }
    const bookingId = String(req.params.bookingId ?? "").trim();
    const cancelled = carpoolStore.cancelSeatBooking(
      bookingId,
      paxSession.passengerId,
      nowFn().toISOString(),
    );
    if (!cancelled.ok) {
      const status = cancelled.code === "NOT_FOUND" ? 404 : 409;
      return res.status(status).json({ code: cancelled.code, error: cancelled.reason });
    }
    return res.json({
      ok: true,
      booking: cancelled.booking,
      route: cancelled.route,
    });
  });

  return router;
}
