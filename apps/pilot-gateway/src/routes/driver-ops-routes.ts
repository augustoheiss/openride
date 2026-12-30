import express from "express";
import { rateLimit } from "express-rate-limit";
import {
  CURRENT_TERMS_VERSION,
  buildClearSessionCookieHeader,
  buildClearTrustedDeviceCookieHeader,
  formatMissingVehicleFieldsPtBr,
  type AuthenticatedDriver,
  type ModelMatchAlertScope,
} from "../driver-auth.js";
import path from "node:path";
import fs from "node:fs";
import { z } from "zod";
import { loadDriverPolicyFromFile, saveDriverPolicyAtomic } from "@openride/agents";
import {
  CANONICAL_SERVICE_ROLES,
  DriverPolicySchema,
  OPENRIDE_APP_VERSION,
  ROLE_COMPLIANCE_MATRIX,
  ServiceRoleSchema,
  TowTruckCapabilitiesSchema,
  aggregateRoleCompliance,
  assertNoPiiInAgentCardMetadata,
  formatShortDid,
  generatePixBrCode,
  getRoleComplianceRule,
  isRoleEnabled,
  resolveDefaultJobTitle,
  resolveDriverAcceptedPaymentMethods,
  validateSafeDriverPaymentLink,
  type KycDocumentKind,
  type PaymentMethod,
  type ServiceRole,
} from "@openride/protocol";
import { buildRideNavigationLinks } from "../dispatch-matcher.js";
import { normalizeBrazilWhatsAppE164 } from "../whatsapp-alerts.js";
import {
  formatKycSubmittedReviewerEmail,
  formatNewRecommendationAdminEmail,
  formatTestAlertEmail,
  normalizeEmailAddress,
} from "../email-alerts.js";
import crypto from "node:crypto";
import { extractCdtPdfMetadata } from "../cdt-pdf-parser.js";
import { KycDocumentValidationError } from "../kyc-vault.js";
import { assertSafePixApiBaseUrl } from "@openride/mcp-driver-tools";
import { SsrfBlockedError, assertSafeAgentUrlWithDns } from "@openride/directory";
import { RideChatService } from "../ride-chat.js";
import { snapToH3Center } from "@openride/telemetry";
import {
  getClientIp,
  haversineKm,
  pickEditablePolicyFields,
  registerManagedSseClient,
  safeWriteSse,
} from "../gateway-helpers.js";
import {
  buildPassengerReputationSummary,
  decryptBookingSecret,
  verifyBookingPinHash,
} from "../passenger-reputation.js";
import { summarizeBookingRecordingStatus } from "./safety-recording-routes.js";
import { captureByokCardHoldOnBoarding, releaseByokPreAuthOnCancellation } from "./payment-byok-routes.js";
import { type GatewayRouteContext } from "./gateway-context.js";

export function createDriverOpsRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const bookingOpsRateLimit = rateLimit({
    windowMs: 60_000,
    limit: 120,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    validate: { xForwardedForHeader: false },
    message: { error: "Muitas operações de corrida em sequência. Aguarde um instante." },
  });
  const paymentConfigRateLimit = rateLimit({
    windowMs: 60_000,
    limit: 30,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    validate: { xForwardedForHeader: false },
    message: { error: "Muitas alterações de pagamento em sequência. Aguarde um minuto." },
  });
  const {
    agentIdentities,
    alertTestIpRateLimiter,
    alertTestRateLimiter,
    auth,
    avatarStore,
    broadcastTelemetrySnapshot,
    carpoolStore,
    chatRateLimiter,
    clearDriverLivePresence,
    closeDriverSseStreams,
    dataDir,
    decommissionDriverAgent,
    demoPixMap,
    directory,
    dispatchPendingOpenRidesForDriver,
    driverAlertClients,
    driverGpsRateLimiter,
    driverLastKnownCoords,
    driverLiveEphemeralIds,
    drivers,
    emailAlertNotifier,
    enabledRoles,
    enforceAllApprovedCnhValidity,
    executeSafeCancellation,
    getDriverSession,
    getDriverVehicleReadiness,
    getOrCreateDriverFinanceStore,
    getPublicBaseUrl,
    getRequiredKycKindsForDriver,
    getResolvedPublicBaseUrl,
    googleOAuth,
    kycUploadRateLimiter,
    kycVault,
    kycVaultKey,
    legalOperatorName,
    liveFeedSseClients,
    liveNotifications,
    loginRateLimiter,
    mode,
    multiplexer,
    nowFn,
    nudgeRateLimiter,
    onTrace,
    openRequestRateLimiter,
    openRideBoard,
    passenger,
    paymentAdapter,
    pushBookingChatEvent,
    pushBookingNudgeEvent,
    pushBookingTrackingUpdate,
    pushSubRateLimiter,
    recommendationRateLimiter,
    recommendations,
    requireDriverAccessForParam,
    requireKyc,
    requireOwnDriverSession,
    reviewerAlertEmail,
    rideChat,
    safetyVault,
    strictRideLifecycle,
    syncDriverPublishState,
    telemetry,
    traces,
    trackDriverEphemeralId,
    whatsappAlertNotifier,
  } = ctx;

  router.get("/api/me/dashboard", requireOwnDriverSession, async (req, res) => {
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
      const vehicleReadiness = getDriverVehicleReadiness(session.driverId, policy);
      const driverLedger = srv?.ledger ?? multiplexer.sharedLedger;
      const activeSlots = driverLedger.listActiveSlots(session.driverId);
      const activeBookingIds = activeSlots
        .filter((s) => s.status === "CONFIRMED")
        .map((s) => s.bookingId)
        .filter((id): id is string => Boolean(id));
      const pubBase = getPublicBaseUrl(req);
      const publicSlug = auth.getPublicSlug(session.driverId);
      const financeCloudSyncEnabled = auth.getFinanceCloudSyncEnabled(session.driverId);
      const agentIdRecord = await agentIdentities.getOrCreateAgentIdentity(session.driverId);
      const activeAttestations = agentIdentities.listActiveAttestationJws(
        session.driverId,
        nowFn().getTime(),
      );
      const primaryRole = policy.primaryRole ?? "mobility.passenger.private";
      const serviceRoles =
        policy.serviceRoles && policy.serviceRoles.length > 0
          ? policy.serviceRoles
          : [primaryRole];
      const jobTitle = policy.jobTitle?.trim() || resolveDefaultJobTitle(primaryRole);
      const isApprovedKyc = verification.status === "APPROVED";
      const hasVerifiedEar = Boolean(verification.earConfirmed);
      const hasVerifiedCrlv = Boolean(verification.crlvConfirmed);
      const verifiedCnhCat = verification.cnhCategory;
      const roleEligibility = CANONICAL_SERVICE_ROLES.map((role) => {
        const rule = ROLE_COMPLIANCE_MATRIX[role];
        let allowedNow = true;
        let reasonPtBr: string | undefined;
        if (!isRoleEnabled(role, enabledRoles)) {
          allowedNow = false;
          reasonPtBr = "Serviço temporariamente indisponível nesta instância (rollout gradual).";
        } else if (requireKyc && isApprovedKyc) {
          if (rule.earRequired && !hasVerifiedEar) {
            allowedNow = false;
            reasonPtBr = "Requer CNH com EAR aprovada (Lei 13.640/2018).";
          } else if (
            rule.cnhRequired &&
            (!verifiedCnhCat ||
              (rule.allowedCnhCategories.length > 0 &&
                !rule.allowedCnhCategories.includes(verifiedCnhCat)))
          ) {
            allowedNow = false;
            reasonPtBr = verifiedCnhCat
              ? `Requer CNH categoria ${rule.allowedCnhCategories.join("/")} (sua CNH verificada: ${verifiedCnhCat}).`
              : `Requer CNH verificada (categoria ${rule.allowedCnhCategories.join("/")}).`;
          } else if (rule.crlvRequired && !hasVerifiedCrlv) {
            allowedNow = false;
            reasonPtBr = "Requer CRLV-e (licenciamento do veículo) verificado.";
          }
        }
        return {
          role,
          defaultJobTitle: resolveDefaultJobTitle(role),
          complianceLabel: rule.labelPtBr,
          earRequired: rule.earRequired,
          pricingMode: rule.pricingMode,
          allowedNow,
          reasonPtBr,
        };
      });
      return res.json({
        mode,
        appVersion: OPENRIDE_APP_VERSION,
        publicBaseUrl: pubBase,
        publicSlug,
        publicBookingUrl: `${pubBase}/book/${encodeURIComponent(publicSlug || session.driverId)}`,
        fallbackBookingUrl: `${pubBase}/book/${encodeURIComponent(session.driverId)}`,
        a2aCardPublicUrl: `${pubBase}/a2a/${encodeURIComponent(session.driverId)}/.well-known/agent-card.json`,
        agentDid: agentIdRecord.agentDid,
        agentDidShort: formatShortDid(agentIdRecord.agentDid),
        keyThumbprint: agentIdRecord.keyThumbprint,
        publicKeyJwk: agentIdRecord.publicKeyJwk,
        primaryRole,
        serviceRoles,
        jobTitle,
        roleCompliance: aggregateRoleCompliance(serviceRoles),
        roleEligibility,
        attestationsCount: activeAttestations.length,
        financeStorageMode: financeCloudSyncEnabled ? "cloud_opt_in" : "local_first",
        financeCloudSyncEnabled,
        requireKyc,
        agentActive: Boolean(srv),
        driverId: session.driverId,
        email: session.email,
        url: srv?.url,
        hasPixKeyConfigured: Boolean(pix?.pixKey),
        directPaymentOptions: {
          ...auth.getDriverDirectPaymentSummary(session.driverId),
          acceptedPaymentMethods: resolveDriverAcceptedPaymentMethods(policy),
        },
        byokGateway: (() => {
          const sum = auth.getDriverByokGatewaySummary(session.driverId);
          return {
            ...sum,
            webhookUrl: `${pubBase}/api/webhooks/payment/${encodeURIComponent(session.driverId)}/${encodeURIComponent(sum.provider || "stripe")}`,
          };
        })(),
        pixApiProvider: pixApi?.provider ?? "bcb_simulator",
        hasExternalPixApiConfigured: Boolean(
          pixApi && pixApi.provider !== "bcb_simulator" && pixApi.apiBaseUrl && pixApi.apiToken,
        ),
        verification,
        verificationDocs: auth.listVerificationDocs(session.driverId, true),
        missingRequiredKinds: auth.getMissingRequiredKycKinds(
          session.driverId,
          getRequiredKycKindsForDriver(session.driverId),
        ),
        vehicle: auth.getVehicleInfo(session.driverId),
        vehicleReadiness,
        profilePrivacy: auth.getDriverProfilePrivacy(session.driverId),
        hasAvatar: avatarStore.hasAvatar(session.driverId),
        avatarUrl: avatarStore.hasAvatar(session.driverId)
          ? `/api/public/drivers/${encodeURIComponent(session.driverId)}/avatar`
          : undefined,
        completedRidesCount: driverLedger.countCompletedRides?.(session.driverId) ?? 0,
        twoFactor: auth.getTwoFactorStatus(session.driverId, nowFn().getTime()),
        trustedDevices: auth.listTrustedDevices(session.driverId, nowFn().getTime()),
        onlineState: auth.getDriverOnlineState(session.driverId),
        pushSubscriptionsCount: liveNotifications.listPushSubscriptions("driver", session.driverId).length,
        hasGoogleLinked: Boolean(auth.getDriverExtendedPrivacyExport(session.driverId, nowFn().getTime())?.hasGoogleLinked),
        googleDriveConnected: auth.getDriverGoogleDriveConfig(session.driverId).connected,
        googleOAuthEnabled: Boolean(googleOAuth),
        policy,
        activeSlots,
        ...(() => {
          const rawSettlements = driverLedger.listBookingSettlements(session.driverId);
          const rawTrackings = driverLedger.listBookingTrackings(session.driverId);
          const activeBookingIdSet = new Set(activeBookingIds);
          const contactsByBooking: Record<string, string> =
            activeBookingIds.length > 0
              ? { ...openRideBoard.getClaimedContactsForDriver(session.driverId, activeBookingIds) }
              : {};
          const notesByBooking: Record<string, string> = {};
          for (const t of rawTrackings) {
            const isActiveBooking =
              activeBookingIdSet.has(t.bookingId) &&
              t.liveStatus !== "COMPLETED" &&
              t.liveStatus !== "CANCELLED";
            if (isActiveBooking && t.passengerNotes) notesByBooking[t.bookingId] = t.passengerNotes;
            if (isActiveBooking && !contactsByBooking[t.bookingId] && t.passengerContactEnc) {
              const dec = decryptBookingSecret(t.passengerContactEnc, kycVaultKey);
              if (dec) contactsByBooking[t.bookingId] = dec;
            }
          }
          const passengerProfilesByBooking: Record<string, unknown> = {};
          const repCache = new Map<string, ReturnType<typeof buildPassengerReputationSummary>>();
          for (const s of rawSettlements.slice(0, 30)) {
            let rep = repCache.get(s.passengerId);
            if (!rep) {
              rep = buildPassengerReputationSummary({
                passengerId: s.passengerId,
                auth,
                openRideBoard,
                sharedLedger: multiplexer.sharedLedger,
                carpoolStore,
                recommendations,
                maxRecommendations: 3,
              });
              repCache.set(s.passengerId, rep);
            }
            passengerProfilesByBooking[s.bookingId] = {
              displayName:
                rep.displayName ??
                openRideBoard.getPassengerNameByBooking(session.driverId, s.bookingId) ??
                "Passageiro",
              verifiedAccount: rep.verifiedAccount,
              authProvider: rep.authProvider,
              totalRequestedRides: rep.totalRequestedRides,
              completedRidesCount: rep.completedRidesCount,
              approvedRecommendationsCount: rep.approvedRecommendationsCount,
              approvedRatingAvg: rep.approvedRatingAvg,
              anonymousRecommendations: rep.anonymousRecommendations,
            };
          }
          const trackingsOut = rawTrackings.map((t) => {
            const rawShare = decryptBookingSecret(t.shareTokenEnc, kycVaultKey);
            const recs = multiplexer.sharedLedger.listSafetyRecordingsForBooking(
              session.driverId,
              t.bookingId,
            );
            return {
              bookingId: t.bookingId,
              driverId: t.driverId,
              liveStatus: t.liveStatus,
              pickupLat: t.pickupLat,
              pickupLng: t.pickupLng,
              pickupLabel: t.pickupLabel,
              dropoffLat: t.dropoffLat,
              dropoffLng: t.dropoffLng,
              dropoffLabel: t.dropoffLabel,
              driverLat: t.driverLat,
              driverLng: t.driverLng,
              driverSpeedKmh: t.driverSpeedKmh,
              driverHeadingDeg: t.driverHeadingDeg,
              arrivedPickupAtIso: t.arrivedPickupAtIso,
              hasBoardingPin: Boolean(t.boardingPinHash),
              boardingPinVerifiedAtIso: t.boardingPinVerifiedAtIso,
              shareTrackingUrl: rawShare ? `${pubBase}/track/${rawShare}` : undefined,
              passengerBoardingConfirmedAtIso: t.passengerBoardingConfirmedAtIso,
              driverBoardingConfirmedAtIso: t.driverBoardingConfirmedAtIso,
              terminatedEarlyReason: t.terminatedEarlyReason,
              sosAlert: t.sosTriggeredAtIso
                ? {
                    triggeredAtIso: t.sosTriggeredAtIso,
                    triggeredBy: t.sosTriggeredBy ?? "passenger",
                    lat: t.sosLat,
                    lng: t.sosLng,
                  }
                : undefined,
              recordingStatus: summarizeBookingRecordingStatus(recs),
              updatedAtIso: t.updatedAtIso,
              navigationLinks:
                t.pickupLat !== undefined && t.pickupLng !== undefined
                  ? buildRideNavigationLinks(
                      { lat: t.pickupLat, lng: t.pickupLng },
                      t.dropoffLat !== undefined && t.dropoffLng !== undefined
                        ? { lat: t.dropoffLat, lng: t.dropoffLng }
                        : undefined,
                    )
                  : undefined,
            };
          });
          return {
            passengerContactsByBooking: contactsByBooking,
            passengerNotesByBooking: notesByBooking,
            passengerProfilesByBooking,
            settlements: rawSettlements.map((s) => ({
              ...s,
              cancelTokenHash: undefined,
            })),
            trackings: trackingsOut,
          };
        })(),
        alertPrefs: auth.getDriverAlertPrefs(session.driverId),
        partnerContacts: auth.listPartnerContacts(session.driverId),
        whatsappProvider: whatsappAlertNotifier.providerName,
        emailProvider: emailAlertNotifier.providerName,
        recentTraces: traces.filter((t) => t.agentId === session.driverId).slice(-25),
        ...(() => {
          const privRec = auth.getAccountPrivacyRecord(session.driverId);
          return {
            termsVersion: privRec?.termsVersion,
            termsAcceptedAtIso: privRec?.termsAcceptedAtIso,
            currentTermsVersion: CURRENT_TERMS_VERSION,
            needsTermsReacceptance: privRec?.termsVersion !== CURRENT_TERMS_VERSION,
          };
        })(),
      });
    });

  router.post("/api/me/terms/accept", paymentConfigRateLimit, requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      if (req.body?.accepted !== true) {
        return res.status(400).json({
          error: "Confirme o aceite explícito dos Termos de Uso atuais (accepted: true).",
        });
      }
      const recorded = auth.recordDriverTermsAcceptance(
        session.driverId,
        CURRENT_TERMS_VERSION,
        nowFn().toISOString(),
      );
      if (!recorded.ok) {
        return res.status(404).json({ error: "Conta não encontrada." });
      }
      return res.json({
        ok: true,
        termsVersion: recorded.termsVersion,
        termsAcceptedAtIso: recorded.termsAcceptedAtIso,
        currentTermsVersion: CURRENT_TERMS_VERSION,
        needsTermsReacceptance: false,
      });
    });

  router.put("/api/me/public-link", requireOwnDriverSession, (req, res) => {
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

  router.get("/api/me/alerts", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      return res.json({
        prefs: auth.getDriverAlertPrefs(session.driverId),
        whatsappProvider: whatsappAlertNotifier.providerName,
        emailProvider: emailAlertNotifier.providerName,
      });
    });

  router.put("/api/me/alerts", requireOwnDriverSession, (req, res) => {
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

      const nextWatchCenterEnabled =
        req.body?.watchCenterEnabled !== undefined
          ? req.body.watchCenterEnabled === true
          : existing.watchCenterEnabled;

      let nextWatchCenterLat: number | null | undefined;
      if (req.body?.watchCenterLat !== undefined) {
        if (req.body.watchCenterLat === null || req.body.watchCenterLat === "") {
          nextWatchCenterLat = null;
        } else {
          const parsedLat = Number(req.body.watchCenterLat);
          if (!Number.isFinite(parsedLat) || Math.abs(parsedLat) > 90) {
            return res.status(422).json({
              error: "Latitude inválida para o Ponto Central Fixo.",
            });
          }
          nextWatchCenterLat = parsedLat;
        }
      }

      let nextWatchCenterLng: number | null | undefined;
      if (req.body?.watchCenterLng !== undefined) {
        if (req.body.watchCenterLng === null || req.body.watchCenterLng === "") {
          nextWatchCenterLng = null;
        } else {
          const parsedLng = Number(req.body.watchCenterLng);
          if (!Number.isFinite(parsedLng) || Math.abs(parsedLng) > 180) {
            return res.status(422).json({
              error: "Longitude inválida para o Ponto Central Fixo.",
            });
          }
          nextWatchCenterLng = parsedLng;
        }
      }

      let nextWatchCenterLabel: string | null | undefined;
      if (req.body?.watchCenterLabel !== undefined) {
        if (req.body.watchCenterLabel === null) {
          nextWatchCenterLabel = null;
        } else {
          const cleanLabel = String(req.body.watchCenterLabel).trim().slice(0, 120);
          nextWatchCenterLabel = cleanLabel.length > 0 ? cleanLabel : null;
        }
      }

      let nextWatchCenterRadiusKm: number | undefined;
      if (req.body?.watchCenterRadiusKm !== undefined) {
        const parsedWatchRadius = Number(req.body.watchCenterRadiusKm);
        if (!Number.isFinite(parsedWatchRadius) || parsedWatchRadius < 1 || parsedWatchRadius > 80) {
          return res.status(422).json({
            error: "O raio do Ponto Central Fixo deve estar entre 1 km e 80 km.",
          });
        }
        nextWatchCenterRadiusKm = parsedWatchRadius;
      }

      const effectiveWatchLat =
        nextWatchCenterLat === undefined ? existing.watchCenterLat : nextWatchCenterLat ?? undefined;
      const effectiveWatchLng =
        nextWatchCenterLng === undefined ? existing.watchCenterLng : nextWatchCenterLng ?? undefined;
      if (
        nextWatchCenterEnabled &&
        (typeof effectiveWatchLat !== "number" ||
          typeof effectiveWatchLng !== "number" ||
          !Number.isFinite(effectiveWatchLat) ||
          !Number.isFinite(effectiveWatchLng))
      ) {
        return res.status(422).json({
          error:
            "Escolha ou busque uma localização válida (coordenadas) para ativar o Ponto Central Fixo.",
        });
      }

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
          watchCenterEnabled: nextWatchCenterEnabled,
          watchCenterLat: nextWatchCenterLat,
          watchCenterLng: nextWatchCenterLng,
          watchCenterLabel: nextWatchCenterLabel,
          watchCenterRadiusKm: nextWatchCenterRadiusKm,
        },
        nowFn().toISOString(),
      );

      if (saved.emailAlertsEnabled || saved.whatsappAlertsEnabled || saved.watchCenterEnabled) {
        void dispatchPendingOpenRidesForDriver(session.driverId, { ignoreCooldown: true });
      }

      return res.json({
        ok: true,
        prefs: saved,
        whatsappProvider: whatsappAlertNotifier.providerName,
        emailProvider: emailAlertNotifier.providerName,
      });
    });

  router.get("/api/me/partner-contacts", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      return res.json({
        ok: true,
        contacts: auth.listPartnerContacts(session.driverId),
      });
    });

  router.post("/api/me/partner-contacts", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const rateKey = `pcontact:${session.driverId}`;
      const rate = openRequestRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitos cadastros de contatos em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }
      openRequestRateLimiter.recordFailure(rateKey);

      const displayName = String(req.body?.displayName ?? "").trim();
      if (displayName.length < 2 || displayName.length > 80) {
        return res.status(422).json({
          error: "Informe o nome do parceiro (entre 2 e 80 caracteres).",
        });
      }
      const rawPhone = String(req.body?.phone ?? req.body?.phoneE164 ?? "").trim();
      const phoneE164 = normalizeBrazilWhatsAppE164(rawPhone);
      if (!phoneE164) {
        return res.status(422).json({
          error: "Telefone/WhatsApp inválido. Informe DDD + número (ex.: (11) 99999-8888).",
        });
      }
      const rawCategory =
        typeof req.body?.category === "string" ? req.body.category.trim().slice(0, 64) : undefined;
      const rawNotes =
        typeof req.body?.notes === "string" ? req.body.notes.trim().slice(0, 240) : undefined;
      const rawLinked =
        typeof req.body?.linkedDriverId === "string" ? req.body.linkedDriverId.trim() : "";
      const linkedDriverId = rawLinked
        ? (auth.resolveDriverIdBySlugOrId(rawLinked) ?? rawLinked).slice(0, 80)
        : undefined;

      try {
        const contact = auth.createPartnerContact(
          session.driverId,
          {
            displayName,
            phoneE164,
            category: rawCategory || undefined,
            notes: rawNotes || undefined,
            linkedDriverId,
          },
          nowFn().toISOString(),
        );
        return res.status(201).json({ ok: true, contact });
      } catch (err) {
        return res.status(422).json({
          error: err instanceof Error ? err.message : "Não foi possível salvar o contato parceiro.",
        });
      }
    });

  router.delete("/api/me/partner-contacts/:contactId", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const contactId = String(req.params.contactId ?? "").trim();
      if (!contactId) {
        return res.status(400).json({ error: "Identificador do contato ausente." });
      }
      const removed = auth.deletePartnerContact(session.driverId, contactId);
      if (!removed) {
        return res.status(404).json({ error: "Contato parceiro não encontrado." });
      }
      return res.json({ ok: true, removedContactId: contactId });
    });

  router.post("/api/me/alerts/test", requireOwnDriverSession, async (req, res) => {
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
        const mail = formatTestAlertEmail(pref.alertRadiusKm, getResolvedPublicBaseUrl());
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
        text: `✅ Teste OpenRide: seus alertas automáticos de viagem avulsa estão ativos para um raio de ${pref.alertRadiusKm} km (${getResolvedPublicBaseUrl()}/meu-painel).`,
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

  router.get("/api/me/privacy/export", requireOwnDriverSession, (req, res) => {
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
      const activeSlots = multiplexer.sharedLedger.listActiveSlots(session.driverId);
      const settlements = multiplexer.sharedLedger
        .listBookingSettlements(session.driverId)
        .map((s) => ({ ...s, cancelTokenHash: undefined }));
      const liveTrackings = multiplexer.sharedLedger.listBookingTrackings(session.driverId);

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

      const pubAgentIdentity = agentIdentities.getPublicIdentity(session.driverId);
      const payload = {
        exportedAtIso: new Date(nowMs).toISOString(),
        termsVersion: CURRENT_TERMS_VERSION,
        legalOperatorName,
        account: auth.getAccountPrivacyRecord(session.driverId) ?? null,
        directPaymentSummary: auth.getDriverDirectPaymentSummary(session.driverId),
        byokGatewaySummary: auth.getDriverByokGatewaySummary(session.driverId),
        agentIdentityPublic: pubAgentIdentity
          ? {
              agentDid: pubAgentIdentity.agentDid,
              keyThumbprint: pubAgentIdentity.keyThumbprint,
              publicKeyJwk: pubAgentIdentity.publicKeyJwk,
              activeAttestationsCount: agentIdentities.listActiveAttestationJws(
                session.driverId,
                nowMs,
              ).length,
              activeAttestations: agentIdentities.listActiveAttestationsSummary(
                session.driverId,
                nowMs,
              ),
            }
          : null,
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
          watchCenterEnabled: prefs.watchCenterEnabled,
          watchCenterLat: prefs.watchCenterLat ?? null,
          watchCenterLng: prefs.watchCenterLng ?? null,
          watchCenterLabel: prefs.watchCenterLabel ?? null,
          watchCenterRadiusKm: prefs.watchCenterRadiusKm,
          minAlertCooldownSec: prefs.minAlertCooldownSec,
          updatedAtIso: prefs.updatedAtIso ?? null,
        },
        partnerContacts: auth.listPartnerContacts(session.driverId),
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
        bookingLiveTrackings: liveTrackings.map((t) => ({
          ...t,
          boardingPinHash: undefined,
          boardingPinEnc: undefined,
          shareTokenHash: undefined,
          shareTokenEnc: undefined,
          passengerContactEnc: undefined,
        })),
        safetyRecordings: multiplexer.sharedLedger
          .listSafetyRecordingsByDriver(session.driverId, 500)
          .map((r) => ({ ...r, vaultFileId: r.vaultFileId ? "[encrypted-vault]" : undefined })),
        carpoolRoutes: carpoolStore.listByDriver(session.driverId),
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

  router.delete("/api/me/account", paymentConfigRateLimit, requireOwnDriverSession, async (req, res) => {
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
      const trackings = srv
        ? srv.ledger.listBookingTrackings(session.driverId)
        : multiplexer.sharedLedger.listBookingTrackings(session.driverId);
      const hasActiveRide = trackings.some(
        (t) =>
          t.liveStatus === "EN_ROUTE_PICKUP" ||
          t.liveStatus === "ARRIVED_PICKUP" ||
          t.liveStatus === "IN_PROGRESS",
      );
      if (hasActiveRide) {
        return res.status(409).json({
          code: "ACTIVE_RIDE_IN_PROGRESS",
          error: "Finalize ou cancele sua corrida em andamento antes de excluir sua conta.",
        });
      }

      const nowIso = nowFn().toISOString();

      // 0. Auto-cancel any remaining future CONFIRMED bookings (voiding BYOK card holds / refunding Pix API & notifying passengers)
      const driverSettlements = multiplexer.sharedLedger.listAllBookingSettlements(session.driverId);
      let cancelledFutureBookings = 0;
      for (const s of driverSettlements) {
        if (s.rideStatus !== "CONFIRMED") continue;
        // Notify passenger's booking live channel BEFORE cancellation/erasure purges booking subscriptions
        await liveNotifications
          .publish({
            ownerType: "passenger_booking",
            ownerId: `${session.driverId}:${s.bookingId}`,
            category: "ride_status",
            title: "🗓️ Reserva cancelada pelo motorista",
            body: `A reserva futura ${s.bookingId} foi cancelada porque o motorista encerrou sua conta (LGPD). Qualquer pré-autorização/estorno foi disparado automaticamente.`,
            url: "/book",
            badge: "CANCELADA",
            pushTag: `drv-del-cancel-${s.bookingId}`,
            metadata: { bookingId: s.bookingId },
          })
          .catch(() => {});
        let didCancel = false;
        if (srv) {
          const cancelRes = await executeSafeCancellation({
            srv,
            bookingId: s.bookingId,
            actor: "driver",
            reason: "driver_account_deleted_lgpd",
            cancelledAtIso: nowIso,
          });
          didCancel = cancelRes.ok;
        } else {
          const began = multiplexer.sharedLedger.beginBookingCancellation({
            driverId: session.driverId,
            bookingId: s.bookingId,
            actor: "driver",
            reason: "driver_account_deleted_lgpd",
            policy: {
              freeGraceMinutesAfterBooking: 10,
              freeCancelMinHoursBeforePickup: 2,
              latePassengerRefundPercent: 100,
              driverCancelRefundPercent: 100,
            },
            cancelledAtIso: nowIso,
          });
          didCancel = began.ok;
        }
        if (didCancel) {
          cancelledFutureBookings += 1;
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

      // 3. Purge any personal cloud wallet records + persisted GPS tracking rows + breadcrumbs + safety recordings + ledger PII per LGPD Art. 18
      const purgedTrackingRows = multiplexer.sharedLedger.purgeLiveTrackingByDriver(session.driverId);
      const purgedBreadcrumbs = multiplexer.sharedLedger.purgeRouteBreadcrumbsByDriver(session.driverId);
      const purgedSafety = multiplexer.sharedLedger.purgeSafetyRecordingsByDriver(session.driverId);
      let purgedSafetyVaultFiles = 0;
      for (const vfId of purgedSafety.vaultFileIds) {
        if (safetyVault.purgeRecording(vfId)) {
          purgedSafetyVaultFiles += 1;
        }
      }
      const purgedLedger = multiplexer.sharedLedger.purgeDriverLedgerData(session.driverId, nowIso);
      const purgedFinanceRows = multiplexer.sharedFinanceStore.purgeAllPersonalFinanceData(
        session.driverId,
      ).deletedRows;
      multiplexer.purgeLegacyDriverFileIfPresent(session.driverId);

      // 4. Decommission live A2A agent, revoke attestations, purge Ed25519 private key & remove from federated directory
      const revokedAttestations = agentIdentities.deleteAgentIdentity(session.driverId, nowIso);
      await decommissionDriverAgent(session.driverId);

      // 5. Remove policy JSON file on disk
      const policyFile = path.join(dataDir, "policies", `${session.driverId}.json`);
      if (fs.existsSync(policyFile)) {
        fs.rmSync(policyFile, { force: true });
      }

      // 6. Delete SQLite account (cascades sessions, Pix API, Stripe/MP BYOK, KYC, 2FA, alert prefs) + avatar + chat + recommendations + live push/logs
      avatarStore.deleteAvatar(session.driverId);
      rideChat.purgeByDriver(session.driverId);
      recommendations.purgeByDriver(session.driverId);
      const purgedLive = liveNotifications.purgeDriverAndRelatedBookings(session.driverId);
      const purgedBoard = openRideBoard.purgeDriverData(session.driverId);
      carpoolStore.purgeDriverRoutes(session.driverId);
      auth.deleteAccount(session.driverId);

      // 7. Postcondition verification across auth, finance & Ed25519 agent key stores
      const verifiedZeroAccount = !auth.getAccountPrivacyRecord(session.driverId);
      const verifiedZeroFinance =
        multiplexer.sharedFinanceStore.countPersonalFinanceRecords(session.driverId).total === 0;
      const verifiedZeroAgentKey = !agentIdentities.hasAgentIdentity(session.driverId);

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
          cancelledFutureBookings,
          purgedVaultDocs,
          purgedFinanceRows,
          purgedTrackingRows,
          purgedBreadcrumbs,
          purgedSafetyRecordings: purgedSafety.deletedRows,
          purgedSafetyVaultFiles,
          anonymizedSettlements: purgedLedger.anonymizedSettlements,
          deletedScheduleSlots: purgedLedger.deletedSlots,
          purgedMandates: purgedLedger.purgedMandates,
          purgedPushSubs: purgedLive.deletedSubs,
          purgedActivityLogs: purgedLive.deletedLogs,
          purgedAlertLogs: purgedBoard.deletedAlertLogs,
          revokedAttestations,
          purgedAgentPrivateKey: verifiedZeroAgentKey,
          verifiedZeroAccount,
          verifiedZeroFinance,
          verifiedZeroAgentKey,
          deletedAtIso: nowIso,
          retentionNote:
            "Conta, dados financeiros pessoais (SQLite), credenciais Pix/BYOK e chave privada Ed25519 do agente foram apagados permanentemente. Registros de corridas históricas foram anonimizados irreversivelmente (Art. 16 e Art. 18 da LGPD).",
        },
      });
    });

  router.put("/api/me/policy", requireOwnDriverSession, async (req, res) => {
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
        // Payment configuration integrity guard: never allow enabling BYOK or payment link via policy without verified setup!
        const nextAccepted = resolveDriverAcceptedPaymentMethods(merged);
        if (
          (merged.defaultPaymentMode === "card_preauth_byok" ||
            nextAccepted.includes("card_preauth_byok")) &&
          !auth.getDriverByokGatewaySummary(session.driverId).ready
        ) {
          return res.status(422).json({
            code: "BYOK_GATEWAY_NOT_READY",
            error:
              "Configure e ative seu gateway próprio (Stripe ou Mercado Pago) antes de habilitar 'card_preauth_byok'.",
          });
        }
        if (
          nextAccepted.includes("driver_payment_link") &&
          !auth.getDirectPaymentConfig(session.driverId)?.paymentLinkUrl
        ) {
          return res.status(422).json({
            code: "PAYMENT_LINK_NOT_CONFIGURED",
            error:
              "Cadastre primeiro um link oficial de pagamento validado antes de habilitar 'driver_payment_link'.",
          });
        }
        // LGPD Zero-PII guard: block CPF/phone/license plate even on direct policy edits (incl. pending accounts)
        assertNoPiiInAgentCardMetadata({
          displayName: merged.displayName,
          jobTitle: merged.jobTitle,
          serviceArea: merged.serviceArea,
          capabilities: merged.capabilities,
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
            allowLoopbackOverride: true,
            trustedLocalRegistration: true,
          }).catch(() => {});
        }
        return res.json({ ok: true, policy: updated });
      } catch (err) {
        return res.status(422).json({ error: err instanceof Error ? err.message : String(err) });
      }
    });

  const AgentProfileUpdateSchema = z.object({
    primaryRole: ServiceRoleSchema,
    serviceRoles: z.array(ServiceRoleSchema).min(1).max(6).optional(),
    jobTitle: z.string().trim().min(2).max(80).optional(),
    towTruckCapabilities: TowTruckCapabilitiesSchema.partial().optional(),
    capabilities: z.record(z.string(), z.unknown()).optional(),
  });

  /**
   * Wave 17A — Multi-Role Agent Identity & Job Function Switcher on the SAME account / did:key.
   * Allows a verified agent (e.g. CNH+EAR+CRLV-e driver) to activate additional compliant roles
   * (Delivery, Freight, Carpool, Pet, Tow) without creating another account, while strictly
   * enforcing ROLE_COMPLIANCE_MATRIX so non-EAR accounts can NEVER self-escalate to EAR roles.
   */
  router.put("/api/me/agent-profile", requireOwnDriverSession, async (req, res) => {
      const session = getDriverSession(req);
      await enforceAllApprovedCnhValidity();
      const parsedBody = AgentProfileUpdateSchema.safeParse(req.body);
      if (!parsedBody.success) {
        return res.status(422).json({
          error: "Dados inválidos para perfil do agente A2A.",
          details: parsedBody.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`),
        });
      }
      const { primaryRole, jobTitle, towTruckCapabilities, capabilities } = parsedBody.data;
      const requestedRoles: ServiceRole[] = [
        primaryRole,
        ...(parsedBody.data.serviceRoles ?? []).filter((r) => r !== primaryRole),
      ].slice(0, 6);

      const srv = drivers.get(session.driverId);
      const policyFile = path.join(dataDir, "policies", `${session.driverId}.json`);
      const currentPolicy =
        srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
      if (!currentPolicy) {
        return res.status(404).json({ error: "Perfil do agente não encontrado." });
      }

      const verification = auth.ensureVerificationRecord(
        session.driverId,
        requireKyc ? "PENDING_DOCUMENTS" : "APPROVED",
      );
      const isApprovedKyc = verification.status === "APPROVED";

      const disabledRole = requestedRoles.find((r) => !isRoleEnabled(r, enabledRoles));
      if (disabledRole) {
        return res.status(403).json({
          code: "ROLE_DISABLED_BY_ROLLOUT",
          role: disabledRole,
          error: `O papel '${resolveDefaultJobTitle(disabledRole)}' ainda não está habilitado nesta instância (OPENRIDE_ENABLED_ROLES).`,
        });
      }

      if (requireKyc && isApprovedKyc) {
        const hasVerifiedEar = Boolean(verification.earConfirmed);
        const hasVerifiedCrlv = Boolean(verification.crlvConfirmed);
        const verifiedCnhCat = verification.cnhCategory;
        for (const role of requestedRoles) {
          const rule = getRoleComplianceRule(role);
          if (rule.earRequired && !hasVerifiedEar) {
            return res.status(403).json({
              code: "ROLE_COMPLIANCE_UPGRADE_REQUIRED",
              role,
              error: `O papel '${resolveDefaultJobTitle(role)}' exige CNH com EAR verificada (Lei 13.640/2018). Envie sua CNH Digital com EAR para habilitar transporte remunerado de passageiros.`,
            });
          }
          if (
            rule.cnhRequired &&
            (!verifiedCnhCat ||
              (rule.allowedCnhCategories.length > 0 &&
                !rule.allowedCnhCategories.includes(verifiedCnhCat)))
          ) {
            return res.status(403).json({
              code: verifiedCnhCat
                ? "ROLE_COMPLIANCE_CNH_CATEGORY_MISMATCH"
                : "ROLE_COMPLIANCE_UPGRADE_REQUIRED",
              role,
              error: verifiedCnhCat
                ? `O papel '${resolveDefaultJobTitle(role)}' exige CNH categoria ${rule.allowedCnhCategories.join("/")} (sua CNH verificada é categoria ${verifiedCnhCat}).`
                : `O papel '${resolveDefaultJobTitle(role)}' exige CNH verificada (categoria ${rule.allowedCnhCategories.join("/")}). Envie sua CNH Digital para habilitar este serviço.`,
            });
          }
          if (rule.crlvRequired && !hasVerifiedCrlv) {
            return res.status(403).json({
              code: "ROLE_COMPLIANCE_UPGRADE_REQUIRED",
              role,
              error: `O papel '${resolveDefaultJobTitle(role)}' exige CRLV-e do veículo verificado. Envie o CRLV-e para habilitar este serviço.`,
            });
          }
        }
      }

      const effectiveJobTitle = jobTitle?.trim() || resolveDefaultJobTitle(primaryRole);
      const mergedCapabilities: Record<string, unknown> = {
        ...(currentPolicy.capabilities ?? {}),
        ...(capabilities ?? {}),
      };
      if (requestedRoles.includes("roadside.tow_truck") && towTruckCapabilities) {
        mergedCapabilities["roadside.tow_truck"] = TowTruckCapabilitiesSchema.parse({
          ...((mergedCapabilities["roadside.tow_truck"] as Record<string, unknown> | undefined) ?? {}),
          ...towTruckCapabilities,
        });
      }

      try {
        assertNoPiiInAgentCardMetadata({
          displayName: currentPolicy.displayName,
          jobTitle: effectiveJobTitle,
          capabilities: mergedCapabilities,
        });
      } catch (err) {
        return res.status(422).json({
          code: "LGPD_PII_IN_PUBLIC_METADATA",
          error:
            err instanceof Error
              ? `LGPD Zero-PII: remova telefone, CPF ou placa do título público (${err.message}).`
              : "LGPD Zero-PII: dados pessoais não são permitidos no título público.",
        });
      }

      const nextPolicy = DriverPolicySchema.parse({
        ...currentPolicy,
        driverId: session.driverId,
        primaryRole,
        serviceRoles: requestedRoles,
        jobTitle: effectiveJobTitle,
        capabilities: mergedCapabilities,
        compliance: currentPolicy.compliance,
        trustedPeers: currentPolicy.trustedPeers,
      });

      const nowMs = nowFn().getTime();
      const agentIdRecord = await agentIdentities.getOrCreateAgentIdentity(session.driverId);

      // Issue compliant attestations for newly added roles when account is already active/approved
      if (srv && (!requireKyc || isApprovedKyc)) {
        const attestedRoles = agentIdentities.listActiveAttestedRoles(session.driverId, nowMs);
        // P3: Respect the earliest valid expiration across CNH and CRLV-e when reissuing attestations
        const candidateExpiries = [verification.cnhExpiresAtIso, verification.crlvExpiresAtIso]
          .filter((iso): iso is string => Boolean(iso) && Number.isFinite(Date.parse(iso!)) && Date.parse(iso!) > nowMs)
          .sort((a, b) => Date.parse(a) - Date.parse(b));
        const expiresAtIso =
          candidateExpiries[0] ?? new Date(nowMs + 365 * 86_400_000).toISOString();
        const hasVerifiedCnhFact = Boolean(
          verification.cnhCategory &&
            verification.cnhExpiresAtIso &&
            Date.parse(verification.cnhExpiresAtIso) > nowMs,
        );
        const hasVerifiedCrlvFact = Boolean(verification.crlvConfirmed);
        for (const role of requestedRoles) {
          if (attestedRoles.has(role)) continue;
          await agentIdentities.issueComplianceAttestation({
            driverId: session.driverId,
            serviceRole: role,
            verificationLevel: isApprovedKyc ? "kyc_verified" : "network_vouched",
            claims: {
              identityVerified: true,
              cnhValid: hasVerifiedCnhFact ? true : undefined,
              cnhCategory: verification.cnhCategory,
              earConfirmed: Boolean(verification.earConfirmed),
              crlvConfirmed: hasVerifiedCrlvFact,
              appInsuranceConfirmed: Boolean(verification.appInsuranceConfirmed),
            },
            expiresAtIso,
          });
        }
      }

      const activeAttestations = agentIdentities.listActiveAttestationJws(session.driverId, nowMs);
      const vehicleReadinessAfter = getDriverVehicleReadiness(session.driverId, nextPolicy);
      const updated =
        srv && vehicleReadinessAfter.complete
          ? multiplexer.registerDriver(nextPolicy, {
              identity: agentIdRecord,
              attestations: activeAttestations,
            }).policy
          : nextPolicy;
      saveDriverPolicyAtomic(policyFile, updated);

      let agentActive = Boolean(srv);
      if (srv && !vehicleReadinessAfter.complete) {
        await decommissionDriverAgent(session.driverId);
        agentActive = false;
      } else if (!srv && vehicleReadinessAfter.complete) {
        agentActive = await syncDriverPublishState(session.driverId, updated);
      } else if (srv) {
        await directory
          .registerAgent({
            url: srv.url,
            baseLocation: updated.baseLocation,
            ttlSeconds: 600,
            allowLoopbackOverride: true,
            trustedLocalRegistration: true,
          })
          .catch(() => {});
      }

      const pubBase = getPublicBaseUrl(req);
      return res.json({
        ok: true,
        agentActive,
        vehicleReadiness: vehicleReadinessAfter,
        primaryRole: updated.primaryRole,
        serviceRoles: updated.serviceRoles,
        jobTitle: updated.jobTitle,
        capabilities: updated.capabilities,
        agentDid: agentIdRecord.agentDid,
        agentDidShort: formatShortDid(agentIdRecord.agentDid),
        a2aCardPublicUrl: `${pubBase}/a2a/${encodeURIComponent(session.driverId)}/.well-known/agent-card.json`,
        attestationsCount: activeAttestations.length,
        policy: updated,
      });
    });

  router.get("/api/me/verification", requireOwnDriverSession, async (req, res) => {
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
        missingRequiredKinds: auth.getMissingRequiredKycKinds(
          session.driverId,
          getRequiredKycKindsForDriver(session.driverId),
        ),
      });
    });

  router.post("/api/me/verification/documents", requireOwnDriverSession, async (req, res) => {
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
            requiredKinds: getRequiredKycKindsForDriver(session.driverId),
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
                await syncDriverPublishState(session.driverId);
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
          vehicleReadiness: getDriverVehicleReadiness(session.driverId),
          agentActive: drivers.has(session.driverId),
        });
      } catch (err) {
        if (err instanceof KycDocumentValidationError) {
          return res.status(err.statusCode).json({ error: err.message });
        }
        return res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
      }
    });

  const handleUpdatePaymentMethods: express.RequestHandler = async (req, res) => {
      const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
      const hasPixKeyField = Object.prototype.hasOwnProperty.call(req.body ?? {}, "pixKey");
      const pixKey = hasPixKeyField ? String(req.body?.pixKey ?? "").trim() : undefined;
      // BUG-04 fix: BCB EMV Tag 26 sub-payload limit caps Pix keys at 77 characters + dry-run validation
      if (pixKey !== undefined) {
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
      }

      // Wave 29 BYOP: optional allowlisted direct payment link (InfinitePay / Mercado Pago / PagBank / SumUp / Stripe / Asaas)
      const hasLinkField = Object.prototype.hasOwnProperty.call(
        req.body ?? {},
        "driverPaymentLinkUrl",
      );
      let validatedLinkUrl: string | undefined;
      let validatedLinkProvider: string | undefined;
      if (hasLinkField) {
        const rawLink = String(req.body?.driverPaymentLinkUrl ?? "").trim();
        if (rawLink.length === 0) {
          validatedLinkUrl = "";
          validatedLinkProvider = "";
        } else {
          const check = validateSafeDriverPaymentLink(rawLink, { allowSandbox: mode !== "real" });
          if (!check.ok) {
            return res.status(422).json({
              code: "INVALID_PAYMENT_LINK",
              error: check.reason,
            });
          }
          validatedLinkUrl = check.normalizedUrl;
          validatedLinkProvider = check.providerLabel;
        }
      }

      const tapToPayEnabled =
        typeof req.body?.tapToPayEnabled === "boolean" ? req.body.tapToPayEnabled : undefined;
      const cashEnabled =
        typeof req.body?.cashEnabled === "boolean" ? req.body.cashEnabled : undefined;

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

      if (pixKey !== undefined) {
        auth.updatePixKey(session.driverId, pixKey);
      }

      const touchedDirectOptions =
        hasLinkField || tapToPayEnabled !== undefined || cashEnabled !== undefined;
      if (touchedDirectOptions) {
        auth.updateDirectPaymentOptions(session.driverId, {
          tapToPayEnabled,
          cashEnabled,
          paymentLinkUrl: validatedLinkUrl,
          paymentLinkProviderLabel: validatedLinkProvider,
        });

        // Keep policy.acceptedPaymentMethods synchronized with the driver's direct payment choices
        const srv = drivers.get(session.driverId);
        const policyFile = path.join(dataDir, "policies", `${session.driverId}.json`);
        const currentPolicy =
          srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
        if (currentPolicy) {
          const summaryNow = auth.getDriverDirectPaymentSummary(session.driverId);
          const methods: PaymentMethod[] =
            currentPolicy.defaultPaymentMode === "pix_api_prepaid"
              ? ["pix_api_prepaid"]
              : ["pix_on_pickup"];
          if (
            summaryNow.tapToPayEnabled ||
            currentPolicy.defaultPaymentMode === "tap_to_pay_on_pickup"
          ) {
            if (!methods.includes("tap_to_pay_on_pickup")) methods.push("tap_to_pay_on_pickup");
          }
          if (summaryNow.hasPaymentLink && !methods.includes("driver_payment_link")) {
            methods.push("driver_payment_link");
          }
          if (summaryNow.cashEnabled && !methods.includes("cash_on_pickup")) {
            methods.push("cash_on_pickup");
          }
          if (
            auth.getDriverByokGatewaySummary(session.driverId).ready &&
            !methods.includes("card_preauth_byok")
          ) {
            methods.push("card_preauth_byok");
          }
          const mergedPolicy = DriverPolicySchema.parse({
            ...currentPolicy,
            acceptedPaymentMethods: methods,
          });
          const updatedPolicy = srv ? srv.updatePolicy(mergedPolicy) : mergedPolicy;
          saveDriverPolicyAtomic(policyFile, updatedPolicy);
          if (srv) {
            await directory
              .registerAgent({
                url: srv.url,
                baseLocation: srv.policy.baseLocation,
                ttlSeconds: 600,
                allowLoopbackOverride: true,
                trustedLocalRegistration: true,
              })
              .catch(() => {});
          }
        }
      }

      // Security audit alert whenever payment destination credentials change (anti-account-takeover defense!)
      if (hasPixKeyField || hasLinkField || Boolean(req.body?.pixApiProvider)) {
        const changedParts: string[] = [];
        if (hasPixKeyField) changedParts.push("Chave Pix");
        if (hasLinkField) changedParts.push("Link Oficial de Pagamento");
        if (req.body?.pixApiProvider) changedParts.push("API Pix Bancária");
        const summaryTxt = changedParts.join(", ");
        void liveNotifications
          .publish({
            ownerType: "driver",
            ownerId: session.driverId,
            category: "security_alert",
            title: "🔐 Dados de recebimento atualizados",
            body: `Alteração registrada em: ${summaryTxt}. Se não foi você, altere sua senha e ative 2FA imediatamente.`,
            url: "/meu-painel",
            badge: "SEGURANÇA",
            metadata: { changedFields: changedParts },
          })
          .catch(() => {});
        if (emailAlertNotifier.providerName !== "disabled" && session.email) {
          const pubBase = getPublicBaseUrl(req).replace(/\/+$/, "");
          void emailAlertNotifier
            .sendEmailAlert({
              toEmail: session.email,
              subject: "[OpenRide Segurança] Seus dados de recebimento (Pix/Pagamento) foram alterados",
              text:
                `Olá, ${session.displayName}!\n\n` +
                `Seus dados de pagamento direto (${summaryTxt}) foram alterados em ${nowFn().toISOString()}.\n\n` +
                `Se você não reconhece esta alteração, acesse ${pubBase}/meu-painel imediatamente, troque sua senha e ative a autenticação em 2 fatores (2FA).`,
              priority: "critical",
            })
            .catch(() => {});
        }
      }

      const directPaymentOptions = auth.getDriverDirectPaymentSummary(session.driverId);
      const srvAfter = drivers.get(session.driverId);
      const policyFileAfter = path.join(dataDir, "policies", `${session.driverId}.json`);
      const policyAfter =
        srvAfter?.policy ??
        (fs.existsSync(policyFileAfter) ? loadDriverPolicyFromFile(policyFileAfter) : null);
      return res.json({
        ok: true,
        hasPixKeyConfigured: directPaymentOptions.hasPixKey,
        directPaymentOptions: {
          ...directPaymentOptions,
          acceptedPaymentMethods: policyAfter
            ? resolveDriverAcceptedPaymentMethods(policyAfter)
            : ["pix_on_pickup"],
        },
      });
    };

  router.put("/api/me/pix", paymentConfigRateLimit, requireOwnDriverSession, handleUpdatePaymentMethods);
  router.put("/api/me/payment-methods", paymentConfigRateLimit, requireOwnDriverSession, handleUpdatePaymentMethods);

  router.get("/api/me/peers", requireOwnDriverSession, (req, res) => {
      const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
      const srv = drivers.get(session.driverId);
      if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

      const existingIds = new Set(srv.policy.trustedPeers.map((p) => p.agentId));
      const myRoles = new Set(
        srv.policy.serviceRoles && srv.policy.serviceRoles.length > 0
          ? srv.policy.serviceRoles
          : [srv.policy.primaryRole ?? "mobility.passenger.private"],
      );
      const candidates = directory
        .discover()
        .filter((a) => a.driverId !== session.driverId && !existingIds.has(a.driverId))
        .map((a) => {
          const peerSrv = drivers.get(a.driverId);
          const peerPrimaryRole = peerSrv?.policy.primaryRole ?? a.primaryRole ?? "mobility.passenger.private";
          const peerRoles =
            peerSrv?.policy.serviceRoles && peerSrv.policy.serviceRoles.length > 0
              ? peerSrv.policy.serviceRoles
              : a.serviceRoles && a.serviceRoles.length > 0
                ? a.serviceRoles
                : [peerPrimaryRole];
          const peerJobTitle =
            peerSrv?.policy.jobTitle?.trim() || a.jobTitle || resolveDefaultJobTitle(peerPrimaryRole);
          const sameCategory = peerRoles.some((r) => myRoles.has(r));
          return {
            driverId: a.driverId,
            displayName: a.displayName,
            city: a.city,
            state: a.state,
            vehicleClass: a.vehicleClass,
            primaryRole: peerPrimaryRole,
            serviceRoles: peerRoles,
            jobTitle: peerJobTitle,
            sameCategory,
            url: a.url,
          };
        })
        .sort((a, b) => Number(b.sameCategory) - Number(a.sameCategory) || a.displayName.localeCompare(b.displayName));

      return res.json({
        trustedPeers: srv.policy.trustedPeers,
        availablePeers: candidates,
      });
    });

  router.post("/api/me/peers", requireOwnDriverSession, async (req, res) => {
      const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
      const peerRateKey = `peers:${session.driverId}`;
      const peerRate = openRequestRateLimiter.check(peerRateKey);
      if (!peerRate.allowed) {
        res.setHeader("Retry-After", String(peerRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas alterações de colegas em sequência. Aguarde ${peerRate.retryAfterSeconds}s.`,
        });
      }
      openRequestRateLimiter.recordFailure(peerRateKey);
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

  router.delete("/api/me/peers/:peerAgentId", requireOwnDriverSession, (req, res) => {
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

  router.post("/api/me/bookings/:bookingId/complete", bookingOpsRateLimit, requireOwnDriverSession, async (req, res) => {
      const session = getDriverSession(req);
      const srv = drivers.get(session.driverId);
      if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

      const bookingId = String(req.params.bookingId);
      const existingTrackingForComplete = srv.ledger.getBookingTracking(session.driverId, bookingId);
      if (strictRideLifecycle && existingTrackingForComplete?.liveStatus !== "IN_PROGRESS") {
        return res.status(409).json({
          code: "RIDE_NOT_IN_PROGRESS",
          error:
            "Inicie a corrida (status Em Andamento com embarque confirmado) antes de marcá-la como concluída.",
        });
      }
      // Idempotent safety capture: if a BYOK card hold wasn't captured yet on PIN start, capture now
      const byokCapture = await captureByokCardHoldOnBoarding(ctx, {
        driverId: session.driverId,
        bookingId,
      });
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

      await liveNotifications
        .publish({
          ownerType: "passenger_booking",
          ownerId: `${session.driverId}:${bookingId}`,
          category: "ride_status",
          title: "🏁 Corrida concluída!",
          body: `${srv.policy.displayName} finalizou a viagem. Você já pode deixar uma recomendação anônima.`,
          url: "/book",
          badge: "CONCLUÍDA",
          pushTag: `status-${bookingId}-done`,
          metadata: { bookingId, driverId: session.driverId, liveStatus: "COMPLETED" },
        })
        .catch(() => undefined);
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
        byokCapture,
        settlement: { ...completed.settlement, cancelTokenHash: undefined },
      });
    });

  router.post(
    "/api/me/bookings/:bookingId/confirm-payment-received",
    bookingOpsRateLimit,
    requireOwnDriverSession,
    async (req, res) => {
      const session = getDriverSession(req);
      const srv = drivers.get(session.driverId);
      if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

      const bookingId = String(req.params.bookingId);
      const note = typeof req.body?.note === "string" ? req.body.note.trim().slice(0, 160) : undefined;
      if (typeof srv.ledger.markPaymentReceivedByDriver !== "function") {
        return res.status(501).json({ error: "Ledger não suporta confirmação bilateral de pagamento." });
      }
      const marked = srv.ledger.markPaymentReceivedByDriver(
        session.driverId,
        bookingId,
        nowFn().toISOString(),
        note,
      );
      if (!marked.ok) {
        const status = marked.code === "BOOKING_NOT_FOUND" ? 404 : 409;
        return res.status(status).json({ code: marked.code, error: marked.reason });
      }

      await liveNotifications
        .publish({
          ownerType: "passenger_booking",
          ownerId: `${session.driverId}:${bookingId}`,
          category: "ride_status",
          title: "✅ Pagamento confirmado pelo motorista",
          body: `${srv.policy.displayName} confirmou o recebimento direto da corrida.`,
          url: "/book",
          badge: "PAGO",
          pushTag: `paid-${bookingId}`,
          metadata: {
            bookingId,
            driverId: session.driverId,
            paymentStatus: marked.settlement.paymentStatus,
          },
        })
        .catch(() => undefined);
      pushBookingTrackingUpdate(session.driverId, bookingId);
      onTrace({
        timestampIso: nowFn().toISOString(),
        agentId: session.driverId,
        phase: "booking_confirmed",
        summary: `Motorista confirmou recebimento direto do pagamento da reserva ${bookingId}.`,
      });
      return res.json({
        ok: true,
        settlement: { ...marked.settlement, cancelTokenHash: undefined },
      });
    },
  );

  router.post("/api/me/bookings/:bookingId/status", bookingOpsRateLimit, requireOwnDriverSession, async (req, res) => {
      const session = getDriverSession(req);
      const statusRateKey = `bstatus:${session.driverId}`;
      const statusRate = driverGpsRateLimiter.check(statusRateKey);
      if (!statusRate.allowed) {
        res.setHeader("Retry-After", String(statusRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas atualizações de status em sequência. Aguarde ${statusRate.retryAfterSeconds}s.`,
        });
      }
      driverGpsRateLimiter.recordFailure(statusRateKey);

      const srv = drivers.get(session.driverId);
      if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

      const bookingId = String(req.params.bookingId);
      const nextStatus = String(req.body?.status ?? "").toUpperCase();
      if (
        nextStatus !== "EN_ROUTE_PICKUP" &&
        nextStatus !== "ARRIVED_PICKUP" &&
        nextStatus !== "IN_PROGRESS"
      ) {
        return res.status(400).json({
          error:
            "Status inválido. Use 'EN_ROUTE_PICKUP', 'ARRIVED_PICKUP' ou 'IN_PROGRESS' (para finalizar use /complete).",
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
      const currentStatus = existing?.liveStatus ?? "CONFIRMED";
      const rank: Record<string, number> = {
        CONFIRMED: 0,
        EN_ROUTE_PICKUP: 1,
        ARRIVED_PICKUP: 2,
        IN_PROGRESS: 3,
      };
      if ((rank[nextStatus] ?? 0) < (rank[currentStatus] ?? 0)) {
        return res.status(409).json({
          code: "INVALID_STATUS_TRANSITION",
          error: `Transição de status inválida: não é possível voltar de ${currentStatus} para ${nextStatus}.`,
        });
      }

      const nowMs = nowFn().getTime();
      const nowIso = new Date(nowMs).toISOString();
      const rawPin = typeof req.body?.boardingPin === "string" ? req.body.boardingPin.trim() : "";
      const MAX_LIFETIME_PIN_ATTEMPTS = 15;
      let pinVerifiedNow = false;
      if (rawPin) {
        if ((existing?.boardingPinTotalFailedAttempts ?? 0) >= MAX_LIFETIME_PIN_ATTEMPTS) {
          return res.status(423).json({
            code: "BOARDING_PIN_EXHAUSTED",
            error:
              "PIN de embarque bloqueado permanentemente após excesso de tentativas incorretas. Peça ao passageiro para confirmar o embarque diretamente no app dele.",
          });
        }
        if (
          existing?.boardingPinLockedUntilIso &&
          Date.parse(existing.boardingPinLockedUntilIso) > nowMs
        ) {
          const retryAfterSeconds = Math.max(
            1,
            Math.ceil((Date.parse(existing.boardingPinLockedUntilIso) - nowMs) / 1000),
          );
          res.setHeader("Retry-After", String(retryAfterSeconds));
          return res.status(429).json({
            code: "BOARDING_PIN_LOCKED",
            error: `Muitas tentativas incorretas de PIN para esta corrida. Aguarde ${retryAfterSeconds}s ou peça ao passageiro para confirmar o embarque no app dele.`,
          });
        }
        if (
          !existing?.boardingPinHash ||
          !verifyBookingPinHash(rawPin, existing.boardingPinHash, kycVaultKey, bookingId)
        ) {
          const attempt = srv.ledger.recordFailedBoardingPinAttempt?.({
            driverId: session.driverId,
            bookingId,
            nowIso,
            maxAttempts: 5,
            maxLifetimeAttempts: MAX_LIFETIME_PIN_ATTEMPTS,
            lockMinutes: 15,
          });
          if (attempt?.justTriggeredLockout) {
            void liveNotifications
              .publish({
                ownerType: "passenger_booking",
                ownerId: `${session.driverId}:${bookingId}`,
                category: "security_alert",
                title: attempt.permanentlyLocked
                  ? "Alerta de segurança: PIN de embarque bloqueado"
                  : "Alerta: múltiplas tentativas incorretas de PIN",
                body: attempt.permanentlyLocked
                  ? "O PIN de embarque atingiu o limite máximo de erros e foi desativado. Caso esteja no veículo, confirme o embarque manualmente no seu app."
                  : "Foram detectadas 5 tentativas incorretas do seu PIN de embarque. Só forneça o código presencialmente ao embarcar.",
                url: "/book",
                badge: "SEGURANCA",
                pushTag: `openride-pin-lock-${bookingId}-${attempt.totalFailedAttempts}`,
                metadata: {
                  bookingId,
                  driverId: session.driverId,
                  totalFailedAttempts: attempt.totalFailedAttempts,
                  permanentlyLocked: attempt.permanentlyLocked,
                },
              })
              .catch(() => undefined);
          }
          if (attempt?.permanentlyLocked) {
            return res.status(423).json({
              code: "BOARDING_PIN_EXHAUSTED",
              totalFailedAttempts: attempt.totalFailedAttempts,
              error:
                "PIN de embarque bloqueado permanentemente após 15 tentativas incorretas. O passageiro foi notificado e precisa confirmar o embarque no app dele.",
            });
          }
          if (attempt?.locked) {
            const retryAfterSeconds = attempt.lockedUntilIso
              ? Math.max(1, Math.ceil((Date.parse(attempt.lockedUntilIso) - nowMs) / 1000))
              : 15 * 60;
            res.setHeader("Retry-After", String(retryAfterSeconds));
            return res.status(429).json({
              code: "BOARDING_PIN_LOCKED",
              totalFailedAttempts: attempt.totalFailedAttempts,
              error: `PIN bloqueado temporariamente após 5 tentativas incorretas (${attempt.totalFailedAttempts}/${MAX_LIFETIME_PIN_ATTEMPTS}). Aguarde ${retryAfterSeconds}s ou peça ao passageiro para confirmar o embarque no app dele.`,
            });
          }
          return res.status(422).json({
            code: "INVALID_BOARDING_PIN",
            remainingAttempts: Math.max(0, 5 - (attempt?.failedAttempts ?? 1)),
            totalFailedAttempts: attempt?.totalFailedAttempts ?? 1,
            error: "PIN de embarque incorreto. Peça ao passageiro o código de 4 dígitos exibido na tela dele.",
          });
        }
        srv.ledger.resetBoardingPinAttempts?.(session.driverId, bookingId, nowIso);
        pinVerifiedNow = true;
      }

      if (strictRideLifecycle && slot) {
        const schedMs = Date.parse(slot.startAtIso);
        const hasPassengerExplicitConfirm = Boolean(existing?.passengerBoardingConfirmedAtIso);
        // Wave-29 / RT-P2-1: Block >3h early status escalation (EN_ROUTE_PICKUP, ARRIVED_PICKUP, IN_PROGRESS)
        // unless passenger explicitly confirmed boarding in their app (prevents premature push spam & SOS gate bypass)
        if (
          Number.isFinite(schedMs) &&
          nowMs < schedMs - 180 * 60_000 &&
          !hasPassengerExplicitConfirm
        ) {
          return res.status(409).json({
            code: "TOO_EARLY_TO_START",
            error:
              "Faltam mais de 3 horas para o horário agendado. Aguarde entrar na janela de 3 horas ou peça ao passageiro para confirmar o embarque adiantado no app dele.",
          });
        }
      }

      if (nextStatus === "IN_PROGRESS" && strictRideLifecycle) {
        const hasPassengerExplicitConfirm = Boolean(existing?.passengerBoardingConfirmedAtIso);
        const hasBoardingProof =
          pinVerifiedNow ||
          Boolean(existing?.boardingPinVerifiedAtIso) ||
          hasPassengerExplicitConfirm;
        if (existing?.boardingPinHash && !hasBoardingProof) {
          return res.status(422).json({
            code: "BOARDING_PIN_REQUIRED",
            error:
              "Informe o PIN de embarque de 4 dígitos do passageiro (ou aguarde o passageiro confirmar o embarque no app) para iniciar a corrida.",
          });
        }
        if (slot) {
          const schedMs = Date.parse(slot.startAtIso);
          if (Number.isFinite(schedMs) && nowMs < schedMs - 60 * 60_000 && !hasBoardingProof) {
            return res.status(409).json({
              code: "TOO_EARLY_TO_START",
              error:
                "Ainda falta mais de 1 hora para o horário agendado. Peça o PIN de embarque ao passageiro caso estejam saindo adiantados.",
            });
          }
        }
      }

      const hasExplicitCoords = req.body?.lat !== undefined || req.body?.lng !== undefined;
      let lat: number | undefined;
      let lng: number | undefined;
      if (hasExplicitCoords) {
        const parsedLat = Number(req.body?.lat);
        const parsedLng = Number(req.body?.lng);
        if (
          !Number.isFinite(parsedLat) ||
          !Number.isFinite(parsedLng) ||
          Math.abs(parsedLat) > 90 ||
          Math.abs(parsedLng) > 180
        ) {
          return res.status(400).json({ error: "Coordenadas lat/lng inválidas." });
        }
        lat = parsedLat;
        lng = parsedLng;
      } else if (
        nextStatus === "IN_PROGRESS" &&
        existing?.pickupLat !== undefined &&
        existing?.pickupLng !== undefined
      ) {
        lat = existing.pickupLat;
        lng = existing.pickupLng;
      } else {
        // SEC-P1-8: NEVER fall back to driver home baseLocation when transitioning status without GPS!
        const liveCoords = driverLastKnownCoords.get(session.driverId);
        const freshLive =
          liveCoords && nowMs - liveCoords.updatedAtMs <= 10 * 60_000 ? liveCoords : undefined;
        lat = freshLive?.lat ?? existing?.driverLat;
        lng = freshLive?.lng ?? existing?.driverLng;
      }
      const speedKmh =
        req.body?.speedKmh !== undefined && Number.isFinite(Number(req.body.speedKmh))
          ? Math.max(0, Math.min(180, Number(req.body.speedKmh)))
          : nextStatus === "ARRIVED_PICKUP"
            ? 0
            : nextStatus === "IN_PROGRESS"
              ? 38
              : 30;
      const headingDeg =
        req.body?.headingDeg !== undefined && Number.isFinite(Number(req.body.headingDeg))
          ? ((Number(req.body.headingDeg) % 360) + 360) % 360
          : undefined;

      const tracking = srv.ledger.upsertBookingTracking({
        bookingId,
        driverId: session.driverId,
        liveStatus: nextStatus,
        driverLat: lat,
        driverLng: lng,
        driverSpeedKmh: lat !== undefined && lng !== undefined ? speedKmh : undefined,
        driverHeadingDeg: headingDeg,
        arrivedPickupAtIso: nextStatus === "ARRIVED_PICKUP" ? nowIso : undefined,
        boardingPinVerifiedAtIso: pinVerifiedNow ? nowIso : undefined,
        updatedAtIso: nowIso,
      });
      if (lat !== undefined && lng !== undefined && Number.isFinite(lat) && Number.isFinite(lng)) {
        srv.ledger.appendRouteBreadcrumb?.({
          bookingId,
          driverId: session.driverId,
          passengerId: settlement?.passengerId ?? slot?.passengerId,
          lat,
          lng,
          speedKmh,
          headingDeg,
          recordedAtIso: nowIso,
        });
      }
      let byokCapture: Awaited<ReturnType<typeof captureByokCardHoldOnBoarding>> | undefined;
      if (nextStatus === "IN_PROGRESS") {
        srv.ledger.markBookingStarted?.(session.driverId, bookingId, nowIso);
        // Wave 29B: automatically capture BYOK card/Google Pay hold upon verified boarding!
        byokCapture = await captureByokCardHoldOnBoarding(ctx, {
          driverId: session.driverId,
          bookingId,
        });
      }

      pushBookingTrackingUpdate(session.driverId, bookingId);
      const statusPushMap = {
        EN_ROUTE_PICKUP: {
          title: `🚗 ${srv.policy.displayName} está a caminho!`,
          body: "Acompanhe a chegada do motorista em tempo real pelo mapa e tenha seu PIN de 4 dígitos em mãos.",
          badge: "A CAMINHO",
        },
        ARRIVED_PICKUP: {
          title: `📍 ${srv.policy.displayName} chegou ao ponto de embarque!`,
          body: "Confira placa/modelo do veículo e informe seu PIN de embarque de 4 dígitos ao entrar.",
          badge: "CHEGOU",
        },
        IN_PROGRESS: {
          title: `▶️ Corrida iniciada com ${srv.policy.displayName}`,
          body: "Boa viagem! O trajeto está sendo monitorado ao vivo e pode ser compartilhado com familiares.",
          badge: "EM VIAGEM",
        },
      }[nextStatus];

      await liveNotifications
        .publish({
          ownerType: "passenger_booking",
          ownerId: `${session.driverId}:${bookingId}`,
          category: "ride_status",
          title: statusPushMap.title,
          body: statusPushMap.body,
          url: "/book",
          badge: statusPushMap.badge,
          pushTag: `status-${bookingId}-${nextStatus}`,
          metadata: { bookingId, driverId: session.driverId, liveStatus: nextStatus },
        })
        .catch(() => undefined);

      onTrace({
        timestampIso: nowIso,
        agentId: session.driverId,
        phase: "booking_confirmed",
        summary:
          nextStatus === "EN_ROUTE_PICKUP"
            ? `Motorista a caminho do embarque (${bookingId}).`
            : nextStatus === "ARRIVED_PICKUP"
              ? `Motorista chegou ao ponto de embarque (${bookingId}).`
              : `Corrida ${bookingId} INICIADA — a caminho do destino (cancelamento automático bloqueado).`,
      });

      return res.json({
        ok: true,
        byokCapture,
        tracking: {
          ...tracking,
          boardingPinHash: undefined,
          boardingPinEnc: undefined,
          shareTokenHash: undefined,
          shareTokenEnc: undefined,
          passengerContactEnc: undefined,
        },
      });
    });

  router.post("/api/me/bookings/:bookingId/location", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const locRateKey = `bloc:${session.driverId}`;
      const locRate = driverGpsRateLimiter.check(locRateKey);
      if (!locRate.allowed) {
        res.setHeader("Retry-After", String(locRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas atualizações de localização em sequência. Aguarde ${locRate.retryAfterSeconds}s.`,
        });
      }
      driverGpsRateLimiter.recordFailure(locRateKey);

      const srv = drivers.get(session.driverId);
      if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

      const bookingId = String(req.params.bookingId);
      const lat = Number(req.body?.lat);
      const lng = Number(req.body?.lng);
      const speedKmh =
        req.body?.speedKmh !== undefined && Number.isFinite(Number(req.body.speedKmh))
          ? Math.max(0, Math.min(180, Number(req.body.speedKmh)))
          : 36;
      const headingDeg =
        req.body?.headingDeg !== undefined && Number.isFinite(Number(req.body.headingDeg))
          ? ((Number(req.body.headingDeg) % 360) + 360) % 360
          : undefined;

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
      // Wave-29: Never inject breadcrumbs while CONFIRMED or fabricate IN_PROGRESS when tracking is absent
      if (
        !existing ||
        (existing.liveStatus !== "EN_ROUTE_PICKUP" &&
          existing.liveStatus !== "ARRIVED_PICKUP" &&
          existing.liveStatus !== "IN_PROGRESS")
      ) {
        return res.status(409).json({
          code: "RIDE_NOT_ACTIVE_FOR_LOCATION",
          error:
            "Inicie o deslocamento (A caminho do embarque) antes de enviar a localização da corrida.",
        });
      }
      const liveStatus = existing.liveStatus;
      const nowIso = nowFn().toISOString();

      const tracking = srv.ledger.upsertBookingTracking({
        bookingId,
        driverId: session.driverId,
        liveStatus,
        driverLat: lat,
        driverLng: lng,
        driverSpeedKmh: speedKmh,
        driverHeadingDeg: headingDeg,
        updatedAtIso: nowIso,
      });
      srv.ledger.appendRouteBreadcrumb?.({
        bookingId,
        driverId: session.driverId,
        passengerId: settlement?.passengerId ?? slot?.passengerId,
        lat,
        lng,
        speedKmh,
        headingDeg,
        recordedAtIso: nowIso,
      });

      pushBookingTrackingUpdate(session.driverId, bookingId);
      return res.json({
        ok: true,
        tracking: {
          ...tracking,
          boardingPinHash: undefined,
          boardingPinEnc: undefined,
          shareTokenHash: undefined,
          shareTokenEnc: undefined,
          passengerContactEnc: undefined,
        },
      });
    });

  router.post("/api/me/bookings/:bookingId/sos", requireOwnDriverSession, async (req, res) => {
      const session = getDriverSession(req);
      const sosRateKey = `sos:drv:${session.driverId}`;
      const sosRate = alertTestIpRateLimiter.check(sosRateKey);
      if (!sosRate.allowed) {
        res.setHeader("Retry-After", String(sosRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitos alertas SOS em sequência. Aguarde ${sosRate.retryAfterSeconds}s.`,
        });
      }
      alertTestIpRateLimiter.recordFailure(sosRateKey);

      const srv = drivers.get(session.driverId);
      if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

      const bookingId = String(req.params.bookingId);
      const lat = Number.isFinite(Number(req.body?.lat)) ? Number(req.body.lat) : undefined;
      const lng = Number.isFinite(Number(req.body?.lng)) ? Number(req.body.lng) : undefined;
      const nowMs = nowFn().getTime();
      const nowIso = new Date(nowMs).toISOString();

      const existingBefore = srv.ledger.getBookingTracking(session.driverId, bookingId);
      const settlement = srv.ledger.getBookingSettlement(session.driverId, bookingId);
      const slot = srv.ledger.getBookingById(session.driverId, bookingId);
      const liveStatus = existingBefore?.liveStatus ?? settlement?.rideStatus ?? "CONFIRMED";
      if (!existingBefore?.sosTriggeredAtIso) {
        if (liveStatus === "CONFIRMED") {
          const startMs = slot?.startAtIso ? Date.parse(slot.startAtIso) : Number.NaN;
          if (
            Number.isFinite(startMs) &&
            (startMs - nowMs > 60 * 60_000 || nowMs - startMs > 4 * 3_600_000)
          ) {
            return res.status(409).json({
              code: "SOS_RIDE_NOT_ACTIVE",
              error:
                "O SOS só pode ser acionado quando a corrida está ativa ou dentro de 60 minutos do horário agendado.",
            });
          }
        } else if (liveStatus === "EN_ROUTE_PICKUP" || liveStatus === "ARRIVED_PICKUP") {
          const startMs = slot?.startAtIso ? Date.parse(slot.startAtIso) : Number.NaN;
          const hasPassengerExplicitConfirm = Boolean(
            existingBefore?.passengerBoardingConfirmedAtIso,
          );
          if (
            Number.isFinite(startMs) &&
            ((startMs - nowMs > 180 * 60_000 && !hasPassengerExplicitConfirm) ||
              nowMs - startMs > 24 * 3_600_000)
          ) {
            return res.status(409).json({
              code: "SOS_RIDE_NOT_ACTIVE",
              error:
                "O SOS não pode ser acionado fora da janela válida da corrida agendada.",
            });
          }
        } else if (liveStatus === "COMPLETED" || liveStatus === "CANCELLED") {
          const endedRef =
            settlement?.completedAtIso ?? settlement?.cancelledAtIso ?? existingBefore?.updatedAtIso;
          const endedMs = endedRef ? Date.parse(endedRef) : Number.NaN;
          if (Number.isFinite(endedMs) && nowMs - endedMs > 30 * 60_000) {
            return res.status(409).json({
              code: "SOS_RIDE_EXPIRED",
              error:
                "Esta corrida foi encerrada há mais de 30 minutos e não aceita novo acionamento de SOS.",
            });
          }
        }
      }
      const isFirstSos = !existingBefore?.sosTriggeredAtIso;

      const updated = srv.ledger.recordSosAlert?.({
        driverId: session.driverId,
        bookingId,
        triggeredBy: "driver",
        lat,
        lng,
        nowIso,
      });
      if (!updated) {
        return res.status(404).json({ error: "Corrida não encontrada para registro de SOS." });
      }
      const lockedRecordings = multiplexer.sharedLedger.setLegalHoldOnBookingRecordings(
        session.driverId,
        bookingId,
        nowIso,
      );
      pushBookingTrackingUpdate(session.driverId, bookingId);
      if (isFirstSos) {
        await liveNotifications.publish({
          ownerType: "passenger_booking",
          ownerId: `${session.driverId}:${bookingId}`,
          category: "safety_sos",
          title: "🚨 Alerta SOS acionado pelo motorista",
          body: `O motorista acionou alerta de emergência na corrida ${bookingId}.`,
          url: "/book",
          badge: "SOS",
          nudge: true,
          pushTag: `sos-${bookingId}`,
          metadata: { bookingId, triggeredBy: "driver", lat, lng },
        });
        if (reviewerAlertEmail && emailAlertNotifier.providerName !== "disabled") {
          void emailAlertNotifier
            .sendEmailAlert({
              toEmail: reviewerAlertEmail,
              subject: `🚨 [OpenRide SOS] Emergência acionada pelo motorista na corrida ${bookingId}`,
              text: `Alerta SOS acionado pelo MOTORISTA.\nCorrida: ${bookingId}\nMotorista: ${session.driverId}\nHorário: ${nowIso}\nCoordenadas: ${lat ?? "N/D"}, ${lng ?? "N/D"}\nGravações em retenção legal: ${lockedRecordings}`,
              priority: "critical",
            })
            .catch(() => {});
        }
      }
      return res.status(201).json({
        ok: true,
        sosTriggeredAtIso: updated.sosTriggeredAtIso,
        lockedRecordingsCount: lockedRecordings,
      });
    });

  router.post("/api/me/bookings/:bookingId/cancel", requireOwnDriverSession, async (req, res) => {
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

  router.get("/api/me/bookings/:bookingId/chat", requireOwnDriverSession, (req, res) => {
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

  router.post("/api/me/bookings/:bookingId/chat", requireOwnDriverSession, (req, res) => {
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

  router.post("/api/me/bookings/:bookingId/nudge", requireOwnDriverSession, async (req, res) => {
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

  router.get("/api/public/push/vapid-key", (_req, res) => {
      return res.json({
        enabled: true,
        publicKey: liveNotifications.getVapidPublicKey(),
      });
    });

  router.get("/api/me/live-feed", requireOwnDriverSession, (req, res) => {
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

  router.get("/api/me/live-feed/stream", requireOwnDriverSession, (req, res) => {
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

  router.post("/api/me/push/subscribe", requireOwnDriverSession, async (req, res) => {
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

  router.post("/api/me/push/unsubscribe", requireOwnDriverSession, (req, res) => {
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

  router.post("/api/me/push/test", requireOwnDriverSession, async (req, res) => {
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

  router.post("/api/me/bookings/:bookingId/recommendation", requireOwnDriverSession, (req, res) => {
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

  router.post("/api/me/bookings/:bookingId/retry-refund", bookingOpsRateLimit, requireOwnDriverSession, async (req, res) => {
      const session = getDriverSession(req);
      const srv = drivers.get(session.driverId);
      if (!srv) return res.status(404).json({ error: "Agente não encontrado." });

      const bookingId = String(req.params.bookingId);
      // RT-P2-6: Rate-limit refund retries per driver+booking to prevent PSP flooding
      const retryRateKey = `retry-refund:${session.driverId}:${bookingId}`;
      const retryRate = alertTestRateLimiter.check(retryRateKey);
      if (!retryRate.allowed) {
        res.setHeader("Retry-After", String(retryRate.retryAfterSeconds));
        return res.status(429).json({
          code: "RETRY_REFUND_RATE_LIMITED",
          error: `Muitas tentativas de reenvio de estorno. Aguarde ${retryRate.retryAfterSeconds}s.`,
        });
      }
      alertTestRateLimiter.recordFailure(retryRateKey);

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
        settlement.paymentStatus !== "refund_pending"
      ) {
        return res.status(409).json({
          code: "REFUND_ALREADY_IN_PROGRESS_OR_NOT_PENDING",
          error: `Esta reserva não possui estorno pendente (status atual: ${settlement.paymentStatus}).`,
        });
      }

      // Support retrying pending BYOK card voids/refunds too!
      if (settlement.paymentMethod === "card_preauth_byok" && settlement.externalPaymentId) {
        const claimedByok = srv.ledger.claimByokRefundRetry?.(
          session.driverId,
          bookingId,
          nowFn().toISOString(),
        );
        if (srv.ledger.claimByokRefundRetry && !claimedByok) {
          return res.status(409).json({
            code: "REFUND_ALREADY_IN_PROGRESS_OR_NOT_PENDING",
            error: "Estorno/liberação BYOK já está em processamento ou não está mais pendente.",
          });
        }
        const isCapturedRefund = Boolean(settlement.refundId);
        // CRITICAL SAFETY: Never treat a failed preauth_pending/free-cancel void (refundedCents === 0 or cs_*) as a 100% late-fee capture!
        const isLateFeePartialCapturePending =
          !isCapturedRefund &&
          !settlement.externalPaymentId.startsWith("cs_") &&
          ((settlement.refundedCents > 0 && settlement.refundedCents < settlement.grossFareCents) ||
            Boolean(settlement.refundNote?.startsWith("Ajuste BYOK pendente:")));
        const retainedCents =
          isCapturedRefund || isLateFeePartialCapturePending
            ? Math.max(0, settlement.grossFareCents - settlement.refundedCents)
            : 0;
        let rel: Awaited<ReturnType<typeof releaseByokPreAuthOnCancellation>>;
        try {
          rel = await releaseByokPreAuthOnCancellation(
            { byokCardGateway: ctx.byokCardGateway, nowFn },
            {
              srv,
              bookingId,
              externalPaymentId: settlement.externalPaymentId,
              retainedCents,
              refundCents: settlement.refundedCents,
              isCapturedRefund,
              baseExplanation: settlement.refundNote ?? "Reprocessamento de estorno BYOK.",
            },
          );
        } catch (err) {
          srv.ledger.releaseRefundRetryToPending?.(
            session.driverId,
            bookingId,
            nowFn().toISOString(),
          );
          return res.status(502).json({
            code: "BYOK_REFUND_RETRY_FAILED",
            error: err instanceof Error ? err.message : "Erro ao contatar gateway BYOK para reenvio do estorno.",
          });
        }
        if (rel.finalStatus === "refund_pending") {
          return res.status(502).json({
            code: "BYOK_REFUND_RETRY_FAILED",
            error: rel.explanation,
          });
        }
        const updatedByok = srv.ledger.getBookingSettlement(session.driverId, bookingId);
        pushBookingTrackingUpdate(session.driverId, bookingId);
        return res.json({
          ok: true,
          paymentStatus: rel.finalStatus,
          explanation: rel.explanation,
          settlement: updatedByok ? { ...updatedByok, cancelTokenHash: undefined } : undefined,
        });
      }

      if (
        !settlement.endToEndId ||
        !settlement.refundId ||
        settlement.refundedCents <= 0
      ) {
        return res.status(409).json({
          code: "REFUND_ALREADY_IN_PROGRESS_OR_NOT_PENDING",
          error: `Esta reserva não possui estorno pendente elegível (status atual: ${settlement.paymentStatus}).`,
        });
      }

      // RT-P2-6: Atomic BEGIN IMMEDIATE claim (`refund_pending -> refunding`) BEFORE awaiting bank PSP HTTP
      const claimed = srv.ledger.claimRefundRetry?.(
        session.driverId,
        bookingId,
        nowFn().toISOString(),
      );
      if (srv.ledger.claimRefundRetry && !claimed) {
        return res.status(409).json({
          code: "REFUND_ALREADY_IN_PROGRESS_OR_NOT_PENDING",
          error: "Estorno já está em processamento por outra requisição ou não está mais pendente.",
        });
      }

      let retryRes;
      try {
        retryRes = await paymentAdapter.refundPixPayment({
          providerDriverId: session.driverId,
          bookingId,
          endToEndId: settlement.endToEndId,
          refundId: settlement.refundId,
          amountCents: settlement.refundedCents,
          reason: settlement.cancelReason ?? "retry_refund",
        });
      } catch (err) {
        srv.ledger.releaseRefundRetryToPending?.(
          session.driverId,
          bookingId,
          nowFn().toISOString(),
        );
        return res.status(502).json({
          code: "PSP_NETWORK_ERROR",
          error: err instanceof Error ? err.message : "Erro ao contatar PSP para reenvio do estorno.",
        });
      }

      if (!retryRes.ok) {
        srv.ledger.releaseRefundRetryToPending?.(
          session.driverId,
          bookingId,
          nowFn().toISOString(),
        );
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

  router.get("/api/me/gps/status", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      return res.json({
        ok: true,
        ...auth.getDriverOnlineState(session.driverId),
      });
    });

  router.post("/api/me/gps", requireOwnDriverSession, async (req, res) => {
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
        const gpsVehReadiness = getDriverVehicleReadiness(session.driverId);
        const kycReady = !requireKyc || v?.status === "APPROVED";
        if (kycReady && !gpsVehReadiness.complete) {
          return res.status(403).json({
            code: "DRIVER_VEHICLE_INCOMPLETE",
            missingVehicleFields: gpsVehReadiness.missingFields,
            error: `Cadastre ${formatMissingVehicleFieldsPtBr(gpsVehReadiness.missingFields)} em Configurações → Veículo antes de ficar online para receber corridas.`,
          });
        }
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

      const nowMs = nowFn().getTime();
      const prevCoords = driverLastKnownCoords.get(session.driverId);
      if (prevCoords) {
        const deltaMs = nowMs - prevCoords.updatedAtMs;
        if (deltaMs >= 0 && deltaMs < 60 * 60_000) {
          const distKm = haversineKm(prevCoords, { lat, lng });
          const impliedSpeedKmh =
            deltaMs < 1000 ? Number.POSITIVE_INFINITY : distKm / (deltaMs / 3_600_000);
          // Wave-29 anti-teleportation: reject physically impossible cross-region jumps (>80 km at >250 km/h)
          if (distKm > 80 && impliedSpeedKmh > 250) {
            return res.status(422).json({
              code: "GPS_TELEPORT_REJECTED",
              error:
                "Deslocamento de GPS fisicamente incompatível detectado. Fique offline antes de mudar de cidade ou aguarde estabilizar o sinal.",
            });
          }
        }
      }

      const nowIso = new Date(nowMs).toISOString();
      const wasOnlineBefore = auth.getDriverOnlineState(session.driverId).online;
      driverLastKnownCoords.set(session.driverId, { lat, lng, updatedAtMs: nowMs });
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
          driverHeadingDeg: headingDeg,
          updatedAtIso: nowIso,
        });
        const stl = srv.ledger.getBookingSettlement(session.driverId, trk.bookingId);
        srv.ledger.appendRouteBreadcrumb?.({
          bookingId: trk.bookingId,
          driverId: session.driverId,
          passengerId: stl?.passengerId,
          lat,
          lng,
          speedKmh,
          headingDeg,
          recordedAtIso: nowIso,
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
        const profilePrivacy = auth.getDriverProfilePrivacy(session.driverId);
        if (!profilePrivacy.showLiveOnPublicMap) {
          // RT-P1-8: Discreet drivers stay online for private radius dispatch without appearing on public /map
          telemetry.removeVehicle(directEphemeralId);
          vehicle = undefined;
        } else {
          // RT-P1-8 (LGPD): Never publish exact home/garage GPS on public /map — snap available pins to H3 Res-8 (~460 m)
          const snapped = snapToH3Center(lat, lng, 8);
          trackDriverEphemeralId(session.driverId, directEphemeralId);
          vehicle = telemetry.ingestPing({
            ephemeralId: directEphemeralId,
            lat: snapped.lat,
            lng: snapped.lng,
            speedKmh: 0,
            headingDeg: undefined,
            status: "available",
            vehicleClass: srv.policy.vehicleClass,
            bookableDriverId: session.driverId,
          });
        }
      }
      broadcastTelemetrySnapshot();
      void dispatchPendingOpenRidesForDriver(session.driverId, { ignoreCooldown: !wasOnlineBefore });

      return res.json({
        ok: true,
        online: true,
        onlineState,
        vehicle,
        syncedActiveBookings: updatedBookingIds,
      });
    });

  router.post("/api/me/gps/offline", requireOwnDriverSession, (req, res) => {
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

  router.delete("/api/me/block/:slotId", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const srv = drivers.get(session.driverId);
      if (!srv) return res.status(404).json({ error: "Agente não encontrado." });
      const removed = srv.ledger.removeManualBlock(session.driverId, String(req.params.slotId));
      if (!removed) {
        return res.status(404).json({ error: "Bloqueio manual não encontrado." });
      }
      return res.json({ ok: true });
    });

  router.post("/api/me/block", requireOwnDriverSession, (req, res) => {
      const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
      const blockRateKey = `block:${session.driverId}`;
      const blockRate = openRequestRateLimiter.check(blockRateKey);
      if (!blockRate.allowed) {
        res.setHeader("Retry-After", String(blockRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitos bloqueios de agenda em sequência. Aguarde ${blockRate.retryAfterSeconds}s.`,
        });
      }
      openRequestRateLimiter.recordFailure(blockRateKey);
      const srv = drivers.get(session.driverId);
      if (!srv) return res.status(404).json({ error: "Agente não encontrado." });
      const activeManualBlocks = srv.ledger
        .listActiveSlots(session.driverId)
        .filter((s) => s.passengerId.startsWith("manual:")).length;
      if (activeManualBlocks >= 50) {
        return res.status(429).json({
          code: "MANUAL_BLOCK_LIMIT_REACHED",
          error: "Limite de 50 bloqueios manuais ativos na agenda atingido. Remova bloqueios antigos antes de criar novos.",
        });
      }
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

  router.get("/api/me/events", requireOwnDriverSession, (req, res) => {
      const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;
      const driverId = session.driverId;
      const sse = registerManagedSseClient({
        req,
        res,
        bucketMap: driverAlertClients,
        bucketKey: driverId,
        maxPerBucket: 5,
        maxTotalClients: 250,
      });
      if (!sse.ok) {
        return res.status(sse.status).json({ error: sse.error });
      }
      safeWriteSse(
        res,
        `data: ${JSON.stringify({
          timestampIso: new Date().toISOString(),
          agentId: driverId,
          phase: "discovery",
          summary: "Central de notificações privada conectada via Cookie HttpOnly (SSE).",
        })}\n\n`,
        sse.cleanup,
      );
    });

  router.get("/api/driver/:driverId/events", requireDriverAccessForParam, (req, res) => {
      const driverId = String(req.params.driverId);
      if (!drivers.has(driverId)) {
        return res.status(404).json({ error: "Driver not found" });
      }
      const sse = registerManagedSseClient({
        req,
        res,
        bucketMap: driverAlertClients,
        bucketKey: driverId,
        maxPerBucket: 5,
        maxTotalClients: 250,
      });
      if (!sse.ok) {
        return res.status(sse.status).json({ error: sse.error });
      }
      safeWriteSse(
        res,
        `data: ${JSON.stringify({
          timestampIso: new Date().toISOString(),
          agentId: driverId,
          phase: "discovery",
          summary: "Central de notificações ao vivo conectada (SSE).",
        })}\n\n`,
        sse.cleanup,
      );
    });

  router.get("/api/driver/:driverId/dashboard", requireDriverAccessForParam, (req, res) => {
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
        // SEC-P0-C: Sanitize tracking secrets (boardingPinHash/Enc, shareTokenHash/Enc, passengerContactEnc)
        trackings: srv.ledger.listBookingTrackings(srv.driverId).map((t) => ({
          ...t,
          boardingPinHash: undefined,
          boardingPinEnc: undefined,
          boardingPinRequired: Boolean(t.boardingPinHash),
          shareTokenHash: undefined,
          shareTokenEnc: undefined,
          passengerContactEnc: undefined,
        })),
        recentTraces: traces.filter((t) => t.agentId === srv.driverId).slice(-25),
      });
    });

  router.put("/api/driver/:driverId/policy", requireDriverAccessForParam, async (req, res) => {
      const driverId = String(req.params.driverId);
      const srv = drivers.get(driverId);
      if (!srv) return res.status(404).json({ error: "Driver not found" });
      try {
        const editable = pickEditablePolicyFields(req.body);
        const candidatePolicy = DriverPolicySchema.parse({
          ...srv.policy,
          ...editable,
          driverId,
          // Never allow overriding compliance or bypassing anti-SSRF via trustedPeers here
          compliance: srv.policy.compliance,
          trustedPeers: srv.policy.trustedPeers,
        });
        const nextAccepted = resolveDriverAcceptedPaymentMethods(candidatePolicy);
        if (
          (candidatePolicy.defaultPaymentMode === "card_preauth_byok" ||
            nextAccepted.includes("card_preauth_byok")) &&
          !auth.getDriverByokGatewaySummary(driverId).ready
        ) {
          return res.status(422).json({
            code: "BYOK_GATEWAY_NOT_READY",
            error:
              "Configure e ative seu gateway próprio (Stripe ou Mercado Pago) antes de habilitar 'card_preauth_byok'.",
          });
        }
        if (
          nextAccepted.includes("driver_payment_link") &&
          !auth.getDirectPaymentConfig(driverId)?.paymentLinkUrl
        ) {
          return res.status(422).json({
            code: "PAYMENT_LINK_NOT_CONFIGURED",
            error:
              "Cadastre primeiro um link oficial de pagamento validado antes de habilitar 'driver_payment_link'.",
          });
        }
        assertNoPiiInAgentCardMetadata(candidatePolicy);
        const updated = srv.updatePolicy(candidatePolicy);
        auth.updateAccountProfile(driverId, {
          displayName: updated.displayName,
          city: updated.serviceArea.city,
        });
        saveDriverPolicyAtomic(path.join(dataDir, "policies", `${driverId}.json`), updated);
        await directory
          .registerAgent({
            url: srv.url,
            baseLocation: srv.policy.baseLocation,
            ttlSeconds: 600,
            allowLoopbackOverride: true,
            trustedLocalRegistration: true,
          })
          .catch(() => {});
        return res.json({ ok: true, policy: updated });
      } catch (err) {
        return res.status(422).json({ error: err instanceof Error ? err.message : String(err) });
      }
    });

  router.post("/api/driver/:driverId/block", requireDriverAccessForParam, (req, res) => {
      const driverId = String(req.params.driverId);
      const blockRateKey = `block:${driverId}`;
      const blockRate = openRequestRateLimiter.check(blockRateKey);
      if (!blockRate.allowed) {
        res.setHeader("Retry-After", String(blockRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitos bloqueios de agenda em sequência. Aguarde ${blockRate.retryAfterSeconds}s.`,
        });
      }
      openRequestRateLimiter.recordFailure(blockRateKey);
      const srv = drivers.get(driverId);
      if (!srv) return res.status(404).json({ error: "Driver not found" });
      const activeManualBlocks = srv.ledger
        .listActiveSlots(driverId)
        .filter((s) => s.passengerId.startsWith("manual:")).length;
      if (activeManualBlocks >= 50) {
        return res.status(429).json({
          code: "MANUAL_BLOCK_LIMIT_REACHED",
          error: "Limite de 50 bloqueios manuais ativos na agenda atingido. Remova bloqueios antigos antes de criar novos.",
        });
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

  return router;
}
