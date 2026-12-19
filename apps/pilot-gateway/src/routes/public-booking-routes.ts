import express from "express";
import {
  CANONICAL_SERVICE_ROLES,
  OPENRIDE_APP_VERSION,
  OPENRIDE_DISPATCH_PROTOCOL_VERSION,
  ROLE_COMPLIANCE_MATRIX,
  RideConfirmCommandSchema,
  RideQuoteOfferSchema,
  RideQuoteRequestSchema,
  centsToBrl,
  formatCancellationPolicySummary,
  formatShortDid,
  matchesServiceRoleFilter,
  resolveDefaultJobTitle,
  signPaymentMandate,
  type RideQuoteOffer,
} from "@openride/protocol";
import { CURRENT_TERMS_VERSION } from "../driver-auth.js";
import { BRAZIL_VEHICLE_CATALOG, VEHICLE_FEATURE_OPTIONS, type VehicleFeatureCode } from "../vehicle-catalog.js";
import { AvatarValidationError } from "../avatar-store.js";
import {
  MAX_SUPPORT_AMOUNT_CENTS,
  MIN_SUPPORT_AMOUNT_CENTS,
  buildSupportPixPayload,
  renderPixQrSvgDataUri,
} from "../support-pix.js";
import { DEFAULT_LANDMARKS, parseNaturalRideIntentAsync } from "../intent-parser.js";
import crypto from "node:crypto";
import { assertSafeAgentUrlWithDns } from "@openride/directory";
import { buildRideNavigationLinks } from "../dispatch-matcher.js";
import { RideChatService } from "../ride-chat.js";
import { formatNewRecommendationAdminEmail } from "../email-alerts.js";
import { getClientIp, timingSafeEqualString } from "../gateway-helpers.js";
import { type GatewayRouteContext } from "./gateway-context.js";

export function createPublicBookingRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const {
    agentIdentities,
    auth,
    avatarStore,
    bookingTrackingClients,
    buildAvatarScopedToken,
    buildBookingTrackingSnapshot,
    buildDriverAvatarUrl,
    cancelTokensByIdempotency,
    carpoolStore,
    chatRateLimiter,
    directory,
    drivers,
    emailAlertNotifier,
    enforceAllApprovedCnhValidity,
    executeSafeCancellation,
    gatewayMandateKeys,
    geocoder,
    getPublicBaseUrl,
    googleOAuth,
    guardedGeocoder,
    inviteCode,
    legalContactEmail,
    legalForum,
    legalOperatorName,
    liveNotifications,
    mode,
    notifyDriverBooking,
    nowFn,
    nudgeRateLimiter,
    onTrace,
    openRideBoard,
    passenger,
    pixWebhookSecret,
    pruneRecentOffers,
    publicConfirmRateLimiter,
    publicGeocodeRateLimiter,
    publicParseIntentRateLimiter,
    publicQuoteRateLimiter,
    publicRouteRateLimiter,
    pushBookingChatEvent,
    pushBookingTrackingUpdate,
    pushDriverAlert,
    pushSubRateLimiter,
    recentOffers,
    recommendationRateLimiter,
    recommendations,
    rememberCancelToken,
    requireKyc,
    requirePassengerAuth,
    resolveSessionDriver,
    resolveSessionPassenger,
    reviewerAlertEmail,
    rideChat,
    routePreviewService,
    supportPixConfig,
    telemetry,
    verifyPassengerBookingToken,
    whatsappAlertNotifier,
  } = ctx;

  router.get("/api/public/config", (req, res) => {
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

  router.get("/api/public/vehicle-catalog", (_req, res) => {
      res.setHeader("Cache-Control", "public, max-age=3600");
      return res.json({
        models: BRAZIL_VEHICLE_CATALOG,
        features: VEHICLE_FEATURE_OPTIONS,
      });
    });

  router.get("/api/public/roles", async (_req, res) => {
      await enforceAllApprovedCnhValidity();
      const nowIso = nowFn().toISOString();
      const activeDrivers = [...drivers.values()];
      const countByRole = new Map<string, number>();
      for (const srv of activeDrivers) {
        const roles =
          srv.policy.serviceRoles && srv.policy.serviceRoles.length > 0
            ? srv.policy.serviceRoles
            : [srv.policy.primaryRole ?? "mobility.passenger.private"];
        for (const r of new Set(roles)) {
          countByRole.set(r, (countByRole.get(r) ?? 0) + 1);
        }
      }
      const openCarpoolRoutes = carpoolStore.searchRoutes({ nowIso });
      const roles = CANONICAL_SERVICE_ROLES.map((role) => {
        const rule = ROLE_COMPLIANCE_MATRIX[role];
        const category = role.split(".")[0] ?? "mobility";
        return {
          role,
          category,
          defaultJobTitle: resolveDefaultJobTitle(role),
          complianceLabel: rule.labelPtBr,
          earRequired: rule.earRequired,
          cnhRequired: rule.cnhRequired,
          crlvRequired: rule.crlvRequired,
          allowedCnhCategories: rule.allowedCnhCategories,
          pricingMode: rule.pricingMode,
          activeAgentsCount: countByRole.get(role) ?? 0,
        };
      });
      return res.json({
        protocolVersion: OPENRIDE_DISPATCH_PROTOCOL_VERSION,
        mode,
        totalActiveAgents: activeDrivers.length,
        totalOpenCarpoolRoutes: openCarpoolRoutes.length,
        roles,
      });
    });

  router.get("/api/public/drivers/:driverId/status", async (req, res) => {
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
        const pubId = agentIdentities.getPublicIdentity(srv.driverId);
        const primaryRole = srv.policy.primaryRole ?? "mobility.passenger.private";
        const serviceRoles =
          srv.policy.serviceRoles && srv.policy.serviceRoles.length > 0
            ? srv.policy.serviceRoles
            : [primaryRole];
        const jobTitle = srv.policy.jobTitle?.trim() || resolveDefaultJobTitle(primaryRole);
        const activeAttestations = agentIdentities.listActiveAttestationJws(
          srv.driverId,
          nowFn().getTime(),
        );
        return res.json({
          status: "active",
          driverId: srv.driverId,
          agentDid: pubId?.agentDid ?? srv.agentDid,
          agentDidShort: (pubId?.agentDid ?? srv.agentDid)
            ? formatShortDid((pubId?.agentDid ?? srv.agentDid)!)
            : undefined,
          keyThumbprint: pubId?.keyThumbprint,
          publicKeyJwk: pubId?.publicKeyJwk,
          primaryRole,
          serviceRoles,
          jobTitle,
          capabilities: srv.policy.capabilities ?? {},
          attestationsCount: activeAttestations.length,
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

  router.get("/api/public/drivers/:driverId/avatar", (req, res) => {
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

  router.get("/api/public/drivers/:driverId/recommendations", (req, res) => {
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

  router.get("/api/public/support-pix", async (req, res) => {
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

  router.get("/api/public/geocode", async (req, res) => {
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

  router.get("/api/public/route-preview", async (req, res) => {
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

  router.get("/api/public/drivers", async (req, res) => {
      await enforceAllApprovedCnhValidity();
      const pubBase = getPublicBaseUrl(req);
      const roleFilter =
        typeof req.query.role === "string" && req.query.role.trim().length > 0
          ? req.query.role.trim()
          : undefined;
      const nowMs = nowFn().getTime();
      const matchingServers = [...drivers.values()].filter((srv) => {
        if (!roleFilter) return true;
        const roles =
          srv.policy.serviceRoles && srv.policy.serviceRoles.length > 0
            ? srv.policy.serviceRoles
            : [srv.policy.primaryRole ?? "mobility.passenger.private"];
        return matchesServiceRoleFilter(roles, roleFilter);
      });
      const list = await Promise.all(
        matchingServers.map(async (srv) => {
          const discovered = await passenger.discoverDriver(srv.url);
          const publicSlug = auth.getPublicSlug(srv.driverId);
          const privacy = auth.getDriverProfilePrivacy(srv.driverId);
          const hasAvatar = avatarStore.hasAvatar(srv.driverId);
          const completedRidesCount = srv.ledger.countCompletedRides?.(srv.driverId) ?? 0;
          const recSummary = recommendations.listApprovedForDriver(srv.driverId);
          const pubId = agentIdentities.getPublicIdentity(srv.driverId);
          const primaryRole =
            discovered.universalMetadata?.primaryRole ??
            srv.policy.primaryRole ??
            "mobility.passenger.private";
          const serviceRoles =
            discovered.universalMetadata?.serviceRoles ??
            (srv.policy.serviceRoles && srv.policy.serviceRoles.length > 0
              ? srv.policy.serviceRoles
              : [primaryRole]);
          const jobTitle =
            discovered.universalMetadata?.jobTitle ??
            srv.policy.jobTitle?.trim() ??
            resolveDefaultJobTitle(primaryRole);
          const resolvedDid =
            discovered.universalMetadata?.agentDid ?? pubId?.agentDid ?? srv.agentDid;
          const activeAttestations = agentIdentities.listActiveAttestationJws(srv.driverId, nowMs);
          return {
            driverId: srv.driverId,
            agentDid: resolvedDid,
            agentDidShort: resolvedDid ? formatShortDid(resolvedDid) : undefined,
            keyThumbprint: discovered.universalMetadata?.keyThumbprint ?? pubId?.keyThumbprint,
            publicKeyJwk: discovered.universalMetadata?.publicKeyJwk ?? pubId?.publicKeyJwk,
            primaryRole,
            serviceRoles,
            jobTitle,
            capabilities: discovered.universalMetadata?.capabilities ?? srv.policy.capabilities ?? {},
            attestationsCount:
              discovered.universalMetadata?.attestations.length ?? activeAttestations.length,
            cardSignatureVerified: discovered.signatureVerified,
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

  router.post("/api/public/parse-intent", async (req, res) => {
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

  router.post("/api/public/quote", async (req, res) => {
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
          serviceRole:
            typeof req.body?.serviceRole === "string" && req.body.serviceRole.trim().length > 0
              ? req.body.serviceRole.trim()
              : undefined,
          rolePayload:
            req.body?.rolePayload && typeof req.body.rolePayload === "object" && !Array.isArray(req.body.rolePayload)
              ? (req.body.rolePayload as Record<string, unknown>)
              : undefined,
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

  router.post("/api/public/confirm", async (req, res) => {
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

  router.post("/api/public/cancel", async (req, res) => {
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

  router.get("/api/public/booking-status/:driverId/:bookingId", (req, res) => {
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

  router.get("/api/public/booking-stream/:driverId/:bookingId", (req, res) => {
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

  router.post("/api/public/bookings/:driverId/:bookingId/confirm-boarding", (req, res) => {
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

  router.get("/api/public/bookings/:driverId/:bookingId/chat", (req, res) => {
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

  router.post("/api/public/bookings/:driverId/:bookingId/chat", (req, res) => {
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

  router.post("/api/public/bookings/:driverId/:bookingId/push/subscribe", async (req, res) => {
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

  router.post("/api/public/bookings/:driverId/:bookingId/nudge", async (req, res) => {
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

  router.post("/api/public/bookings/:driverId/:bookingId/recommendation", (req, res) => {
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

  router.post("/webhooks/pix", (req, res) => {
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

  return router;
}
