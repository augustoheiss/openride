import express from "express";
import {
  buildRideNavigationLinks,
  resolveDriverDispatchAnchors,
} from "../dispatch-matcher.js";
import { formatMissingVehicleFieldsPtBr } from "../driver-auth.js";
import {
  calculateProfitability,
  centsToBrl,
  checkTowTruckCapabilityMatch,
  evaluateTowTruckPolicy,
  formatCancellationPolicySummary,
  isRoleEnabled,
  matchesServiceRoleFilter,
  type RideBookingReceipt,
} from "@openride/protocol";
import crypto from "node:crypto";
import { snapToH3Center } from "@openride/telemetry";
import { sanitizeVehicleFeatures, type VehicleFeatureCode } from "../vehicle-catalog.js";
import { type OpenRideRequestPublic } from "../open-ride-board.js";
import { renderPixQrSvgDataUri } from "../support-pix.js";
import {
  OpenRideCreateSchema,
  deriveBoardingCode,
  getClientIp,
  haversineKm,
  registerManagedSseClient,
  safeWriteSse,
} from "../gateway-helpers.js";
import {
  buildPassengerReputationSummary,
  encryptBookingSecret,
  generateBoardingPin,
  generateTrackingShareToken,
} from "../passenger-reputation.js";
import { type GatewayRouteContext } from "./gateway-context.js";

export function createOpenRequestsRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const {
    auth,
    broadcastOpenBoardChangeToDrivers,
    broadcastOpenRequestEvent,
    buildDriverAvatarUrl,
    carpoolStore,
    dispatchManualHandoffAlert,
    dispatchOpenRideAlerts,
    driverAlertClients,
    drivers,
    enabledRoles,
    enforceAllApprovedCnhValidity,
    enrichOpenRequestWithDispatchSummary,
    findActiveRideForDriver,
    getDriverSession,
    getDriverVehicleReadiness,
    getLiveDriverCoords,
    getPublicBaseUrl,
    kycVaultKey,
    multiplexer,
    notifyDriverBooking,
    nowFn,
    openRequestRateLimiter,
    openRequestStreamClients,
    openRideBoard,
    paymentAdapter,
    pushDriverAlert,
    recommendations,
    requireKyc,
    requireOwnDriverSession,
    requirePassengerAuth,
    resolveSessionPassenger,
    routingPort,
    telemetry,
  } = ctx;

  router.get("/api/me/open-requests", requireOwnDriverSession, async (req, res) => {
      await enforceAllApprovedCnhValidity();
      const session = getDriverSession(req);
      const srv = drivers.get(session.driverId);
      const vehicleReadiness = getDriverVehicleReadiness(session.driverId, srv?.policy);
      const verification = auth.getVerificationRecord(session.driverId);
      const kycReady = !requireKyc || verification?.status === "APPROVED";
      if (!vehicleReadiness.complete && kycReady) {
        return res.status(403).json({
          code: "DRIVER_VEHICLE_INCOMPLETE",
          missingVehicleFields: vehicleReadiness.missingFields,
          error: `Para acessar o Mural e aceitar corridas, cadastre primeiro ${formatMissingVehicleFieldsPtBr(vehicleReadiness.missingFields)} em Configurações → Veículo (esses dados só aparecem ao passageiro após a confirmação).`,
        });
      }
      if (!srv) {
        return res.status(403).json({
          error: "Seu cadastro precisa estar verificado para acessar o Mural de Pedidos Abertos.",
        });
      }
      const nowMs = nowFn().getTime();
      const nowIso = new Date(nowMs).toISOString();
      const alertPrefs = auth.getDriverAlertPrefs(session.driverId);
      const watchCenterInput =
        alertPrefs.watchCenterEnabled &&
        typeof alertPrefs.watchCenterLat === "number" &&
        typeof alertPrefs.watchCenterLng === "number" &&
        Number.isFinite(alertPrefs.watchCenterLat) &&
        Number.isFinite(alertPrefs.watchCenterLng)
          ? {
              enabled: true,
              lat: alertPrefs.watchCenterLat,
              lng: alertPrefs.watchCenterLng,
              label: alertPrefs.watchCenterLabel || "ponto central escolhido",
              radiusKm: alertPrefs.watchCenterRadiusKm ?? alertPrefs.alertRadiusKm,
            }
          : undefined;
      const baseFallbackAnchor = {
        lat: srv.policy.baseLocation.lat,
        lng: srv.policy.baseLocation.lng,
        source: "base_location" as const,
        label: srv.policy.serviceArea.city,
        radiusKm: alertPrefs.alertRadiusKm,
      };
      const resolvedAnchors = resolveDriverDispatchAnchors(
        {
          baseLocation: {
            lat: srv.policy.baseLocation.lat,
            lng: srv.policy.baseLocation.lng,
            zoneLabel: srv.policy.serviceArea.city,
          },
          liveGps: getLiveDriverCoords(session.driverId),
          watchCenter: watchCenterInput,
          activeRide: findActiveRideForDriver(srv),
          allowBaseFallback: true,
          nowMs,
        },
        alertPrefs.alertRadiusKm,
      );
      const activeAnchors = resolvedAnchors.length > 0 ? resolvedAnchors : [baseFallbackAnchor];
      const primaryAnchor = activeAnchors[0]!;

      const driverRoles =
        srv.policy.serviceRoles && srv.policy.serviceRoles.length > 0
          ? srv.policy.serviceRoles
          : [srv.policy.primaryRole ?? "mobility.passenger.private"];
      const openRequests = openRideBoard
        .listOpenRequestsForDriver(session.driverId, nowIso, driverRoles)
        .filter((r) => {
          if (r.serviceRole !== "roadside.tow_truck" || r.visibility === "direct_only" || !r.rolePayload) {
            return true;
          }
          return checkTowTruckCapabilityMatch(
            srv.policy.capabilities?.["roadside.tow_truck"] as Record<string, unknown> | undefined,
            r.rolePayload,
          ).compatible;
        })
        .map((r) => {
          let bestWithin: { anchor: (typeof activeAnchors)[number]; distKm: number } | null = null;
          let bestAny: { anchor: (typeof activeAnchors)[number]; distKm: number } | null = null;
          for (const a of activeAnchors) {
            const distKm = Number(haversineKm(a, r.pickup).toFixed(2));
            if (!bestAny || distKm < bestAny.distKm) {
              bestAny = { anchor: a, distKm };
            }
            if (distKm <= a.radiusKm) {
              if (!bestWithin || distKm < bestWithin.distKm) {
                bestWithin = { anchor: a, distKm };
              }
            }
          }
          const chosen = bestWithin ?? bestAny ?? { anchor: primaryAnchor, distKm: 0 };
          const maxBoardKm = Math.min(150, Math.max(chosen.anchor.radiusKm * 2, 60));
          return {
            r,
            deadheadKm: chosen.distKm,
            matchedAnchor: chosen.anchor,
            withinAlertRadius: Boolean(bestWithin),
            withinBoardRange: chosen.distKm <= maxBoardKm,
          };
        })
        // RT-P1-8: Enforce server-side metro geographic filter on open_board rides (direct/trusted/personal target or custom_center radius passes)
        .filter(
          ({ r, withinAlertRadius, withinBoardRange }) =>
            r.visibility === "direct_only" ||
            r.visibility === "trusted_network" ||
            r.targetDriverId === session.driverId ||
            withinAlertRadius ||
            withinBoardRange,
        )
        .map(({ r, deadheadKm, matchedAnchor, withinAlertRadius }) => {
        let driverMinFloorCents: number;
        if (r.serviceRole === "roadside.tow_truck") {
          const rp = r.rolePayload ?? {};
          const towEval = evaluateTowTruckPolicy(
            {
              targetVehicleType:
                typeof rp.targetVehicleType === "string"
                  ? (rp.targetVehicleType as "moto" | "carro_passeio" | "suv_4x4" | "utilitario" | "pesado")
                  : "carro_passeio",
              targetVehicleWeightKg:
                typeof rp.targetVehicleWeightKg === "number" ? rp.targetVehicleWeightKg : undefined,
              wheelsLocked: rp.wheelsLocked === true || rp.requiresWheelSkates === true,
              needsWinch: rp.needsWinch === true || rp.requiresWinch === true,
              inUndergroundGarage: rp.inUndergroundGarage === true || typeof rp.garageHeightCm === "number",
              garageHeightCm: typeof rp.garageHeightCm === "number" ? rp.garageHeightCm : undefined,
              isNightEmergency: rp.isNightEmergency === true,
              extraWaitMinutes:
                typeof rp.extraWaitMinutes === "number" && Number.isFinite(rp.extraWaitMinutes)
                  ? Math.max(0, Math.min(1440, Math.round(rp.extraWaitMinutes)))
                  : 0,
              estimatedTollsCents:
                typeof rp.estimatedTollsCents === "number" && Number.isFinite(rp.estimatedTollsCents)
                  ? Math.max(0, Math.min(500_000, Math.round(rp.estimatedTollsCents)))
                  : 0,
              pickupZone: r.pickup.zoneLabel,
              dropoffZone: r.dropoff.zoneLabel,
              tripKm: Math.max(0.5, r.estimatedDistanceKm),
              deadheadKm,
              referralCreditCents: 0,
            },
            srv.policy,
          );
          driverMinFloorCents = towEval.breakdown.fareCents;
        } else {
          const prof = calculateProfitability(
            {
              tripKm: Math.max(0.5, r.estimatedDistanceKm),
              tripMinutes: Math.max(1, r.estimatedDurationMin),
              deadheadKm,
            },
            srv.policy,
          );
          driverMinFloorCents = Math.max(
            srv.policy.minFareCents,
            prof.operatingCostCents + Math.ceil(prof.totalKm * srv.policy.minNetPerKmCents),
          );
        }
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
        const paxProfile = buildPassengerReputationSummary({
          passengerId: r.passengerId,
          auth,
          openRideBoard,
          sharedLedger: multiplexer.sharedLedger,
          carpoolStore,
          recommendations,
          maxRecommendations: 3,
        });
        // RT-P1-8 (LGPD): Before atomic accept, approximate pickup/dropoff to H3 Res-8 (~460 m) and withhold free-text notes
        const pickupApprox = snapToH3Center(r.pickup.lat, r.pickup.lng, 8);
        const dropoffApprox = snapToH3Center(r.dropoff.lat, r.dropoff.lng, 8);
        const hasNotes = Boolean(r.notes && r.notes.trim().length > 0);
        return {
          ...r,
          pickup: {
            ...r.pickup,
            lat: pickupApprox.lat,
            lng: pickupApprox.lng,
          },
          dropoff: {
            ...r.dropoff,
            lat: dropoffApprox.lat,
            lng: dropoffApprox.lng,
          },
          coordinatesApproximate: true,
          notes: undefined,
          hasNotes,
          passengerId: maskedPassengerId,
          passengerRequestedRidesCount: paxProfile.totalRequestedRides,
          passengerProfile: {
            verifiedAccount: paxProfile.verifiedAccount,
            authProvider: paxProfile.authProvider,
            memberSinceIso: paxProfile.memberSinceIso,
            totalRequestedRides: paxProfile.totalRequestedRides,
            completedRidesCount: paxProfile.completedRidesCount,
            approvedRecommendationsCount: paxProfile.approvedRecommendationsCount,
            approvedRatingAvg: paxProfile.approvedRatingAvg,
            anonymousRecommendations: paxProfile.anonymousRecommendations,
          },
          deadheadKm,
          anchorSource: matchedAnchor.source,
          anchorLabel: matchedAnchor.label,
          anchorRadiusKm: matchedAnchor.radiusKm,
          withinAlertRadius,
          driverMinFloorCents,
          belowFloor,
          floorWarning,
          hasScheduleConflict,
        };
      });
      return res.json({
        openRequests,
        anchor: primaryAnchor,
        activeAnchors,
        alertRadiusKm: alertPrefs.alertRadiusKm,
        watchCenter: watchCenterInput ?? null,
      });
    });

  router.post("/api/me/open-requests/:requestId/accept", requireOwnDriverSession, async (req, res) => {
      await enforceAllApprovedCnhValidity();
      const session = getDriverSession(req);
      const acceptRateKey = `openreq-accept:${session.driverId}`;
      const acceptRate = openRequestRateLimiter.check(acceptRateKey);
      if (!acceptRate.allowed) {
        res.setHeader("Retry-After", String(acceptRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de aceite em sequência. Aguarde ${acceptRate.retryAfterSeconds}s.`,
        });
      }
      openRequestRateLimiter.recordFailure(acceptRateKey);
      const srv = drivers.get(session.driverId);
      const acceptVehReadiness = getDriverVehicleReadiness(session.driverId, srv?.policy);
      const acceptVehInfo = auth.getVehicleInfo(session.driverId);
      const acceptVerification = auth.getVerificationRecord(session.driverId);
      const acceptKycReady = !requireKyc || acceptVerification?.status === "APPROVED";
      if ((!acceptVehReadiness.complete || (acceptVehReadiness.required && !acceptVehInfo.plate)) && acceptKycReady) {
        return res.status(403).json({
          code: "DRIVER_VEHICLE_INCOMPLETE",
          missingVehicleFields: acceptVehReadiness.missingFields,
          error: `Para confirmar corridas avulsas, cadastre primeiro ${formatMissingVehicleFieldsPtBr(acceptVehReadiness.missingFields)} em Configurações → Veículo (conferência obrigatória para o passageiro no embarque).`,
        });
      }
      if (!srv) {
        return res.status(403).json({
          error: "Seu cadastro precisa estar verificado para aceitar pedidos abertos.",
        });
      }
      const requestId = String(req.params.requestId ?? "").trim();
      const acceptedFareCents = Number(req.body?.acceptedFareCents);
      if (!Number.isSafeInteger(acceptedFareCents) || acceptedFareCents <= 0) {
        return res.status(400).json({ error: "Informe acceptedFareCents válido (inteiro em centavos)." });
      }
      // Wave-29 anti-self-farming: block driver accepting their own passenger account's ride request
      const reqPassengerId = openRideBoard.getRequestPassengerId(requestId);
      if (reqPassengerId && auth.isSameIdentityAsDriver(srv.driverId, reqPassengerId)) {
        return res.status(403).json({
          code: "SELF_BOOKING_FORBIDDEN",
          error: "Não é permitido aceitar o seu próprio pedido de corrida.",
        });
      }

      const nowIso = nowFn().toISOString();
      const driverRoles =
        srv.policy.serviceRoles && srv.policy.serviceRoles.length > 0
          ? srv.policy.serviceRoles
          : [srv.policy.primaryRole ?? "mobility.passenger.private"];
      const claim = openRideBoard.beginClaim(
        requestId,
        srv.driverId,
        acceptedFareCents,
        nowIso,
        driverRoles,
      );
      if (!claim.ok) {
        const status =
          claim.code === "NOT_FOUND"
            ? 404
            : claim.code === "FORBIDDEN_DIRECT_TARGET" || claim.code === "ROLE_MISMATCH"
              ? 403
              : claim.code === "PRICE_OUT_OF_RANGE"
                ? 400
                : 409;
        return res.status(status).json({ error: claim.reason, code: claim.code });
      }

      const r = claim.request;
      if (r.serviceRole === "roadside.tow_truck" && r.rolePayload) {
        const capMatch = checkTowTruckCapabilityMatch(
          srv.policy.capabilities?.["roadside.tow_truck"] as Record<string, unknown> | undefined,
          r.rolePayload,
        );
        if (!capMatch.compatible) {
          openRideBoard.revertClaim(r.requestId, srv.driverId, nowIso);
          return res.status(409).json({
            code: "CAPABILITY_MISMATCH",
            error: capMatch.violations[0]?.reason ?? "Equipamento do guincho incompatível com este chamado.",
          });
        }
      }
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
        boardingPin: string;
        shareTrackingUrl: string;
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
      let shareTrackingUrlForDriver: string | undefined;

      const openBoardPaymentMethod =
        srv.policy.defaultPaymentMode === "tap_to_pay_on_pickup"
          ? "tap_to_pay_on_pickup"
          : "pix_on_pickup";

      try {
        settlement = await paymentAdapter.prepareSettlement({
          bookingId,
          providerDriverId: srv.driverId,
          grossFareCents: acceptedFareCents,
          referralCreditCents: 0,
          method: openBoardPaymentMethod,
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

        const boardingPin = generateBoardingPin(kycVaultKey, bookingId);
        const shareToken = generateTrackingShareToken();
        shareTrackingUrlForDriver = `${getPublicBaseUrl(req)}/track/${shareToken.rawToken}`;
        const encryptedContact = claim.passengerContact
          ? encryptBookingSecret(claim.passengerContact, kycVaultKey)
          : undefined;

        // SEC-P0-3: Do NOT store/expose driver home baseLocation while booking is only CONFIRMED!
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
          boardingPinHash: boardingPin.pinHash,
          boardingPinEnc: encryptBookingSecret(boardingPin.rawPin, kycVaultKey),
          shareTokenHash: shareToken.tokenHash,
          shareTokenEnc: encryptBookingSecret(shareToken.rawToken, kycVaultKey),
          passengerNotes: r.notes,
          passengerContactEnc: encryptedContact,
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
          `🛡️ Acompanhar ao vivo: ${shareTrackingUrlForDriver}`,
        ].join("\n");
        const cancellationPolicySummary = formatCancellationPolicySummary(
          srv.policy.cancellationPolicy,
          openBoardPaymentMethod,
        );

        confirmedBooking = {
          response: receipt,
          whatsappShareText,
          passengerCancelToken,
          boardingPin: boardingPin.rawPin,
          shareTrackingUrl: shareTrackingUrlForDriver,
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
        shareTrackingUrl: shareTrackingUrlForDriver,
        passengerName: r.passengerName,
        passengerContact: claim.passengerContact,
        navigationLinks,
        driverVehicle: confirmedBooking.driverVehicle,
        booking: receipt,
      });
    });

  router.post("/api/me/open-requests/:requestId/handoff", requireOwnDriverSession, async (req, res) => {
      await enforceAllApprovedCnhValidity();
      const session = getDriverSession(req);
      const handoffRateKey = `handoff:${session.driverId}`;
      const handoffRate = openRequestRateLimiter.check(handoffRateKey);
      if (!handoffRate.allowed) {
        res.setHeader("Retry-After", String(handoffRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitos repasses manuais em sequência. Aguarde ${handoffRate.retryAfterSeconds}s.`,
        });
      }
      openRequestRateLimiter.recordFailure(handoffRateKey);

      const srv = drivers.get(session.driverId);
      if (!srv) {
        return res.status(403).json({
          error: "Seu cadastro precisa estar verificado e ativo para repassar pedidos.",
        });
      }

      const requestId = String(req.params.requestId ?? "").trim();
      const rawTargetDriverId =
        typeof req.body?.targetDriverId === "string" ? req.body.targetDriverId.trim() : "";
      const rawContactId =
        typeof req.body?.contactId === "string" ? req.body.contactId.trim() : "";
      if ((rawTargetDriverId && rawContactId) || (!rawTargetDriverId && !rawContactId)) {
        return res.status(400).json({
          error: "Informe exatamente um destino de repasse: targetDriverId (parceiro OpenRide) ou contactId (contato privado).",
        });
      }

      const nowIso = nowFn().toISOString();
      const snapshot = openRideBoard.getOpenRequestSnapshotForDriver(
        requestId,
        session.driverId,
        nowIso,
      );
      if (!snapshot) {
        return res.status(404).json({
          code: "NOT_FOUND",
          error: "Pedido aberto não encontrado, já fechado ou indisponível para o seu perfil.",
        });
      }

      if (rawTargetDriverId) {
        const resolvedTargetId =
          auth.resolveDriverIdBySlugOrId(rawTargetDriverId) ?? rawTargetDriverId;
        if (resolvedTargetId === session.driverId) {
          return res.status(400).json({
            code: "SAME_DRIVER",
            error: "Não é possível repassar um pedido para a sua própria conta.",
          });
        }
        const targetSrv = drivers.get(resolvedTargetId);
        if (!targetSrv) {
          return res.status(404).json({
            code: "TARGET_DRIVER_UNAVAILABLE",
            error: "O parceiro escolhido não está ativo/verificado na rede OpenRide neste momento.",
          });
        }
        if (auth.isSameIdentityAsDriver(resolvedTargetId, snapshot.passengerId)) {
          return res.status(403).json({
            code: "SELF_BOOKING_FORBIDDEN",
            error: "Não é permitido repassar um pedido para a conta do próprio passageiro.",
          });
        }

        // Mandatory plate/vehicle readiness gate on the target partner as well
        const targetVehReadiness = getDriverVehicleReadiness(resolvedTargetId, targetSrv.policy);
        const targetVehInfo = auth.getVehicleInfo(resolvedTargetId);
        if (
          !targetVehReadiness.complete ||
          (targetVehReadiness.required && !targetVehInfo.plate)
        ) {
          return res.status(409).json({
            code: "TARGET_VEHICLE_INCOMPLETE",
            missingVehicleFields: targetVehReadiness.missingFields,
            error: `Não é possível repassar para ${targetSrv.policy.displayName}: este parceiro ainda precisa concluir o cadastro obrigatório do veículo (${formatMissingVehicleFieldsPtBr(targetVehReadiness.missingFields)}).`,
          });
        }

        const reqRole = snapshot.serviceRole ?? "mobility.passenger.private";
        const targetRoles =
          targetSrv.policy.serviceRoles && targetSrv.policy.serviceRoles.length > 0
            ? targetSrv.policy.serviceRoles
            : [targetSrv.policy.primaryRole ?? "mobility.passenger.private"];
        if (!matchesServiceRoleFilter(targetRoles, reqRole)) {
          return res.status(409).json({
            code: "ROLE_MISMATCH",
            error: `${targetSrv.policy.displayName} não atua na categoria '${reqRole}'.`,
          });
        }
        if (reqRole === "roadside.tow_truck" && snapshot.rolePayload) {
          const capMatch = checkTowTruckCapabilityMatch(
            targetSrv.policy.capabilities?.["roadside.tow_truck"] as Record<string, unknown> | undefined,
            snapshot.rolePayload,
          );
          if (!capMatch.compatible) {
            return res.status(409).json({
              code: "CAPABILITY_MISMATCH",
              error:
                capMatch.violations[0]?.reason ??
                `O equipamento de ${targetSrv.policy.displayName} não é compatível com este chamado de guincho.`,
            });
          }
        }

        const handoffRes = openRideBoard.handoffOpenRequestToDriver({
          requestId,
          fromDriverId: session.driverId,
          targetDriverId: resolvedTargetId,
          targetDriverDisplayName: targetSrv.policy.displayName,
          nowIso,
        });
        if (!handoffRes.ok) {
          const status =
            handoffRes.code === "NOT_FOUND"
              ? 404
              : handoffRes.code === "FORBIDDEN_DIRECT_TARGET"
                ? 403
                : handoffRes.code === "SAME_DRIVER"
                  ? 400
                  : 409;
          return res.status(status).json({ code: handoffRes.code, error: handoffRes.reason });
        }

        const enriched = enrichOpenRequestWithDispatchSummary(handoffRes.request);
        const priceRangeTxt = `R$ ${centsToBrl(enriched.minPriceCents).toFixed(2)}–R$ ${centsToBrl(enriched.maxPriceCents).toFixed(2)}`;
        const targets = driverAlertClients.get(resolvedTargetId);
        if (targets && targets.size > 0) {
          const msg = `data: ${JSON.stringify({
            timestampIso: nowIso,
            agentId: resolvedTargetId,
            phase: "open_request",
            summary: `🤝 Repasse de ${srv.policy.displayName}: ${enriched.pickup.zoneLabel} → ${enriched.dropoff.zoneLabel} (${priceRangeTxt}).`,
            data: {
              requestId: enriched.requestId,
              status: "OPEN",
              visibility: enriched.visibility,
              handoffFromDriverId: session.driverId,
              handoffFromDisplayName: srv.policy.displayName,
            },
          })}\n\n`;
          for (const clientRes of [...targets]) {
            safeWriteSse(clientRes, msg, () => targets.delete(clientRes));
          }
        }

        broadcastOpenRequestEvent(requestId, {
          type: "dispatch_update",
          request: enriched,
        });

        void dispatchManualHandoffAlert({
          request: enriched,
          fromDriverDisplayName: srv.policy.displayName,
          targetDriverId: resolvedTargetId,
        });

        return res.json({
          ok: true,
          mode: "openride_network",
          targetDriverId: resolvedTargetId,
          targetDisplayName: targetSrv.policy.displayName,
          request: enriched,
        });
      }

      // Branch B: private partner contact stored encrypted in auth.sqlite (LGPD-safe WhatsApp handoff, zero customer phone leak)
      const contact = auth.getPartnerContact(session.driverId, rawContactId);
      if (!contact) {
        return res.status(404).json({
          code: "CONTACT_NOT_FOUND",
          error: "Contato parceiro não encontrado na sua agenda privada.",
        });
      }

      const pubBase = getPublicBaseUrl(req).replace(/\/+$/, "");
      const claimUrl = `${pubBase}/meu-painel?request=${encodeURIComponent(snapshot.requestId)}`;
      const priceRange = `R$ ${(snapshot.minPriceCents / 100).toFixed(2).replace(".", ",")} a R$ ${(snapshot.maxPriceCents / 100).toFixed(2).replace(".", ",")}`;
      const whenBr = new Date(snapshot.scheduledAtIso).toLocaleString("pt-BR", {
        timeZone: "America/Sao_Paulo",
        day: "2-digit",
        month: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
      const roleLabels: Record<string, string> = {
        "roadside.tow_truck": "Guincho 24h / Reboque",
        "mobility.passenger.private": "Corrida Particular",
        "mobility.passenger.pet": "Pet Friendly",
        "mobility.passenger.accessible": "Acessível (PCD)",
        "mobility.passenger.van": "Van / Grupo",
        "logistics.delivery": "Entrega Rápida",
        "logistics.freight": "Frete / Mudança",
      };
      const roleLabel =
        roleLabels[snapshot.serviceRole ?? "mobility.passenger.private"] ??
        snapshot.serviceRole ??
        "Serviço OpenRide";

      const towSpecLines: string[] = [];
      if (snapshot.serviceRole === "roadside.tow_truck" && snapshot.rolePayload) {
        const rp = snapshot.rolePayload;
        const specs: string[] = [];
        if (typeof rp.targetVehicleType === "string") specs.push(`Veículo: ${rp.targetVehicleType}`);
        if (rp.wheelsLocked || rp.requiresWheelSkates) specs.push("Rodas travadas/Patins");
        if (rp.needsWinch || rp.requiresWinch) specs.push("Guincho/Cabo");
        if (rp.inUndergroundGarage || typeof rp.garageHeightCm === "number") specs.push("Subsolo/Garagem");
        if (rp.isNightEmergency) specs.push("Emergência noturna");
        if (specs.length > 0) {
          towSpecLines.push(`🚚 Detalhes técnicos: ${specs.join(" · ")}`);
        }
      }

      const shareText = [
        `🤝 Repasse de chamado OpenRide (Taxa R$ 0,00) — indicado por ${srv.policy.displayName}`,
        `🏷️ Categoria: ${roleLabel}`,
        `🟢 Origem aproximada: ${snapshot.pickup.zoneLabel}`,
        `🏁 Destino aproximado: ${snapshot.dropoff.zoneLabel}`,
        `🛣️ Trajeto: ~${snapshot.estimatedDistanceKm.toFixed(1).replace(".", ",")} km (${snapshot.estimatedDurationMin} min)`,
        `💰 Faixa proposta pelo cliente: ${priceRange} (100% seu)`,
        ...towSpecLines,
        `🕒 Horário: ${whenBr} (Brasília)`,
        "",
        `👉 Ver e aceitar no OpenRide (com placa cadastrada): ${claimUrl}`,
      ].join("\n");

      const waDigits = contact.phoneE164.replace(/\D/g, "");
      const whatsappUrl = `https://wa.me/${waDigits}?text=${encodeURIComponent(shareText)}`;

      return res.json({
        ok: true,
        mode: "private_contact",
        contact: {
          contactId: contact.contactId,
          displayName: contact.displayName,
          phoneMasked: contact.phoneMasked,
          category: contact.category,
          linkedDriverId: contact.linkedDriverId,
        },
        shareText,
        whatsappUrl,
      });
    });

  router.post("/api/me/open-requests/:requestId/decline", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const srv = drivers.get(session.driverId);
      if (!srv) {
        return res.status(403).json({
          error: "Seu cadastro precisa estar verificado para gerenciar solicitações.",
        });
      }
      const requestId = String(req.params.requestId ?? "").trim();
      const reason = typeof req.body?.reason === "string" ? req.body.reason : undefined;
      const nowIso = nowFn().toISOString();
      const declined = openRideBoard.recordDriverDeclineForOpenRequest(
        requestId,
        srv.driverId,
        reason,
        nowIso,
      );
      if (!declined.ok) {
        const status =
          declined.code === "NOT_FOUND"
            ? 404
            : declined.code === "FORBIDDEN_DIRECT_TARGET"
              ? 403
              : 409;
        return res.status(status).json({ error: declined.reason, code: declined.code });
      }
      const enriched = enrichOpenRequestWithDispatchSummary(declined.request);
      if (enriched.status === "DECLINED") {
        broadcastOpenRequestEvent(requestId, {
          type: "declined",
          request: enriched,
        });
      } else {
        broadcastOpenRequestEvent(requestId, {
          type: "dispatch_update",
          request: enriched,
        });
      }
      return res.json({ ok: true, request: enriched, alreadyDeclined: declined.alreadyDeclined });
    });

  router.get("/api/public/open-requests/:requestId", (req, res) => {
      const requestId = String(req.params.requestId ?? "").trim();
      const token = String(req.query.token ?? "").trim();
      const paxSession = resolveSessionPassenger(req);
      const result = openRideBoard.getRequestForPassenger(
        requestId,
        token,
        nowFn().toISOString(),
        paxSession?.passengerId,
      );
      if (result === null) {
        return res.status(404).json({ error: "Pedido aberto não encontrado." });
      }
      if (!result.authorized) {
        return res.status(403).json({ error: "Token inválido para acompanhar este pedido." });
      }
      return res.json({
        request: enrichOpenRequestWithDispatchSummary(result.request),
        confirmedBooking: result.confirmedBooking,
      });
    });

  router.get("/api/public/open-requests/:requestId/stream", (req, res) => {
      const requestId = String(req.params.requestId ?? "").trim();
      const token = String(req.query.token ?? "").trim();
      const paxSession = resolveSessionPassenger(req);
      const initial = openRideBoard.getRequestForPassenger(
        requestId,
        token,
        nowFn().toISOString(),
        paxSession?.passengerId,
      );
      if (initial === null) {
        return res.status(404).json({ error: "Pedido aberto não encontrado." });
      }
      if (!initial.authorized) {
        return res.status(403).json({ error: "Token inválido para acompanhar este pedido." });
      }

      const initialRequest = enrichOpenRequestWithDispatchSummary(initial.request);
      const initialPayload = `data: ${JSON.stringify({
        type:
          initialRequest.status === "CLAIMED"
            ? "claimed"
            : initialRequest.status === "DECLINED"
              ? "declined"
              : "snapshot",
        request: initialRequest,
        confirmedBooking: initial.confirmedBooking,
      })}\n\n`;

      // Keep SSE open if CLAIMED is still mid-finalization (!confirmedBooking) so passenger gets the final payload!
      const isTerminal =
        initial.request.status === "EXPIRED" ||
        initial.request.status === "CANCELLED" ||
        (initial.request.status === "CLAIMED" && Boolean(initial.confirmedBooking));
      if (isTerminal) {
        res.setHeader("Content-Type", "text/event-stream");
        res.setHeader("Cache-Control", "no-cache");
        res.setHeader("Connection", "keep-alive");
        res.flushHeaders();
        res.write(initialPayload);
        res.end();
        return;
      }

      const sse = registerManagedSseClient({
        req,
        res,
        bucketMap: openRequestStreamClients,
        bucketKey: requestId,
        maxPerBucket: 5,
        maxTotalClients: 250,
      });
      if (!sse.ok) {
        return res.status(sse.status).json({ error: sse.error });
      }
      safeWriteSse(res, initialPayload, sse.cleanup);
    });

  router.post("/api/public/open-requests", async (req, res) => {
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
        const requestedRole = parsed.serviceRole ?? "mobility.passenger.private";
        if (!isRoleEnabled(requestedRole, enabledRoles)) {
          return res.status(403).json({
            code: "ROLE_DISABLED_BY_ROLLOUT",
            error: `A modalidade '${requestedRole}' não está habilitada nesta instância no momento.`,
          });
        }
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
        // Wave-29 anti-self-farming: block sending direct/referenced request to own driver account
        if (paxSession && targetDriverId && auth.isSameIdentityAsDriver(targetDriverId, paxSession.passengerId)) {
          return res.status(403).json({
            code: "SELF_BOOKING_FORBIDDEN",
            error: "Não é permitido enviar uma solicitação de corrida para a sua própria conta de motorista.",
          });
        }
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
            if (acc) {
              const targetVer = auth.getVerificationRecord(targetDriverId);
              const targetVehReadiness = getDriverVehicleReadiness(targetDriverId);
              if ((!requireKyc || targetVer?.status === "APPROVED") && !targetVehReadiness.complete) {
                return res.status(403).json({
                  code: "DRIVER_VEHICLE_INCOMPLETE",
                  missingVehicleFields: targetVehReadiness.missingFields,
                  error: `Este motorista ainda não cadastrou os dados obrigatórios do veículo (${formatMissingVehicleFieldsPtBr(targetVehReadiness.missingFields)}) para receber propostas diretas. Você pode publicar um Pedido Aberto para outros motoristas verificados.`,
                });
              }
            }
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
            serviceRole: parsed.serviceRole,
            rolePayload: parsed.rolePayload,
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

        const enrichedCreated = enrichOpenRequestWithDispatchSummary(created.request, {
          persistEligibleCount: true,
          nowMs,
        });

        // Async Email & WhatsApp dispatch (exclusively to targetDriverId when direct_only!)
        void dispatchOpenRideAlerts(enrichedCreated);

        return res.status(201).json({
          ok: true,
          request: enrichedCreated,
          passengerToken: created.passengerToken,
        });
      } catch (err) {
        return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
      }
    });

  router.post("/api/public/open-requests/:requestId/promote-open", (req, res) => {
      const promoteRateKey = `promote:${getClientIp(req)}`;
      const promoteRate = openRequestRateLimiter.check(promoteRateKey);
      if (!promoteRate.allowed) {
        res.setHeader("Retry-After", String(promoteRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas reaberturas de pedidos em sequência. Aguarde ${promoteRate.retryAfterSeconds}s.`,
        });
      }
      openRequestRateLimiter.recordFailure(promoteRateKey);

      const requestId = String(req.params.requestId ?? "").trim();
      const token = String(req.body?.token ?? "").trim();
      const paxSession = resolveSessionPassenger(req);
      const nowIso = nowFn().toISOString();
      const promoted = openRideBoard.promoteToOpenBoard(
        requestId,
        token,
        nowIso,
        paxSession?.passengerId,
      );
      if (!promoted.ok) {
        const status =
          promoted.code === "NOT_FOUND"
            ? 404
            : promoted.code === "UNAUTHORIZED"
              ? 403
              : promoted.code === "TOO_MANY_OPEN_REQUESTS"
                ? 429
                : 409;
        return res.status(status).json({ error: promoted.reason, code: promoted.code });
      }
      const enrichedPromoted = enrichOpenRequestWithDispatchSummary(promoted.request, {
        persistEligibleCount: true,
      });
      broadcastOpenRequestEvent(requestId, {
        type: "promoted",
        request: enrichedPromoted,
      });
      broadcastOpenBoardChangeToDrivers(
        `Proposta aberta para a região: ${enrichedPromoted.pickup.zoneLabel} → ${enrichedPromoted.dropoff.zoneLabel} (R$ ${centsToBrl(enrichedPromoted.minPriceCents).toFixed(2)}–R$ ${centsToBrl(enrichedPromoted.maxPriceCents).toFixed(2)}).`,
        { requestId: enrichedPromoted.requestId, status: "OPEN" },
      );
      void dispatchOpenRideAlerts(enrichedPromoted);
      return res.json({ ok: true, request: enrichedPromoted });
    });

  router.post("/api/public/open-requests/:requestId/cancel", (req, res) => {
      const cancelRateKey = `cancelreq:${getClientIp(req)}`;
      const cancelRate = openRequestRateLimiter.check(cancelRateKey);
      if (!cancelRate.allowed) {
        res.setHeader("Retry-After", String(cancelRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitos cancelamentos de pedidos em sequência. Aguarde ${cancelRate.retryAfterSeconds}s.`,
        });
      }
      openRequestRateLimiter.recordFailure(cancelRateKey);

      const requestId = String(req.params.requestId ?? "").trim();
      const token = String(req.body?.token ?? "").trim();
      const paxSession = resolveSessionPassenger(req);
      const cancelled = openRideBoard.cancelByPassenger(
        requestId,
        token,
        nowFn().toISOString(),
        paxSession?.passengerId,
      );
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

  return router;
}
