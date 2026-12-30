import type express from "express";
import { centsToBrl } from "@openride/protocol";
import type { RunningDriverAgentServer } from "@openride/agents";
import type { DriverAuthService } from "./driver-auth.js";
import type { OpenRideBoardService, OpenRideRequestPublic } from "./open-ride-board.js";
import type { LiveActivityCategory, LiveNotificationService } from "./live-notifications.js";
import {
  findOpenRidesWithinDriverRadius,
  formatBookingConfirmedDriverMessage,
  formatOpenRideAlertMessage,
  formatOpenRidesDigestMessage,
  haversineDistanceKm,
  matchDriversForOpenRide,
  resolveDriverDispatchAnchors,
  type ActiveRideDropoffInfo,
  type DriverDispatchCandidate,
  type WatchCenterAnchorInput,
} from "./dispatch-matcher.js";
import {
  formatBookingConfirmedDriverEmail,
  formatOpenRideAlertEmail,
  formatOpenRidesDigestEmail,
  type EmailAlertNotifierPort,
} from "./email-alerts.js";
import type { WhatsAppAlertNotifierPort } from "./whatsapp-alerts.js";

export interface OpenRequestDispatcherDeps {
  drivers: Map<string, RunningDriverAgentServer>;
  auth: DriverAuthService;
  openRideBoard: OpenRideBoardService;
  liveNotifications: LiveNotificationService;
  driverAlertClients: Map<string, Set<express.Response>>;
  emailAlertNotifier: EmailAlertNotifierPort;
  whatsappAlertNotifier: WhatsAppAlertNotifierPort;
  getResolvedPublicBaseUrl: () => string;
  nowFn: () => Date;
  getLiveDriverCoords: (driverId: string) => { lat: number; lng: number; updatedAtMs: number } | undefined;
  broadcastOpenRequestEvent: (requestId: string, payload: unknown) => void;
}

export function createOpenRequestDispatcher(deps: OpenRequestDispatcherDeps) {
  const {
    drivers,
    auth,
    openRideBoard,
    liveNotifications,
    driverAlertClients,
    emailAlertNotifier,
    whatsappAlertNotifier,
    getResolvedPublicBaseUrl,
    nowFn,
    getLiveDriverCoords,
    broadcastOpenRequestEvent,
  } = deps;

  // In-memory dedup guard preventing double Live Central publish during same-ms concurrent GPS + create calls
  const inFlightLiveCentralKeys = new Set<string>();
  const hasAlreadyPublishedLiveCentral = (driverId: string, requestId: string): boolean => {
    const key = `${driverId}:${requestId}`;
    if (inFlightLiveCentralKeys.has(key)) return true;
    const recent = liveNotifications.listLogs("driver", driverId, 200);
    return recent.some((entry) => entry.metadata?.requestId === requestId);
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

  const buildWatchCenterFromPref = (
    pref: ReturnType<typeof auth.getDriverAlertPrefs>,
  ): WatchCenterAnchorInput | undefined => {
    if (
      !pref.watchCenterEnabled ||
      typeof pref.watchCenterLat !== "number" ||
      typeof pref.watchCenterLng !== "number" ||
      !Number.isFinite(pref.watchCenterLat) ||
      !Number.isFinite(pref.watchCenterLng)
    ) {
      return undefined;
    }
    return {
      enabled: true,
      lat: pref.watchCenterLat,
      lng: pref.watchCenterLng,
      label: pref.watchCenterLabel || "ponto central escolhido",
      radiusKm: pref.watchCenterRadiusKm ?? pref.alertRadiusKm,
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
    includeLiveCentral?: boolean;
  }): Promise<void> => {
    const { driverId, srv, pref, openRequests, nowMs, nowIso, ignoreCooldown, includeLiveCentral } = input;
    const hasWa = Boolean(pref.whatsappAlertsEnabled && pref.whatsappE164);
    const hasEmail = Boolean(pref.emailAlertsEnabled && pref.alertEmail);
    if ((!hasWa && !hasEmail && !includeLiveCentral) || openRequests.length === 0) return;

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
          watchCenter: buildWatchCenterFromPref(pref),
          activeRide: findActiveRideForDriver(srv),
          allowBaseFallback: pref.alertFromBaseWhenOffline,
          nowMs,
        },
        alertRadiusKm: pref.alertRadiusKm,
        driverId,
        serviceRoles: srv.policy.serviceRoles ?? [srv.policy.primaryRole ?? "mobility.passenger.private"],
        capabilities: srv.policy.capabilities,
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

    if (includeLiveCentral) {
      const recentLogs = liveNotifications.listLogs("driver", driverId, 200);
      const notifiedLive = new Set<string>();
      for (const entry of recentLogs) {
        if (typeof entry.metadata?.requestId === "string") {
          notifiedLive.add(entry.metadata.requestId);
        }
      }
      const unnotifiedLive = inRadius.filter((item) => {
        const k = `${driverId}:${item.request.requestId}`;
        return !notifiedLive.has(item.request.requestId) && !inFlightLiveCentralKeys.has(k);
      });
      const mirroredChannels: string[] = [];
      if (emailReady) mirroredChannels.push("email");
      if (waReady) mirroredChannels.push("whatsapp");

      for (const item of unnotifiedLive) {
        const req = item.request;
        const lockKey = `${driverId}:${req.requestId}`;
        inFlightLiveCentralKeys.add(lockKey);

        const category: LiveActivityCategory =
          item.matchReason === "direct"
            ? "direct_proposal"
            : item.matchReason === "trusted_network"
              ? "trusted_network_ride"
              : item.matchReason === "vehicle_model"
                ? "open_ride_model_match"
                : "open_ride_radius";
        const titlePrefix =
          category === "direct_proposal"
            ? "⭐ Proposta Direta Exclusiva"
            : category === "trusted_network_ride"
              ? "🤝 Pedido da Rede de Indicação"
              : category === "open_ride_model_match"
                ? "🚘 Pedido para o Modelo do Seu Carro"
                : item.anchor.source === "custom_center"
                  ? "🎯 Pedido no Seu Ponto Central"
                  : "🚗 Pedido Disponível no Seu Raio";
        const priceRange =
          req.minPriceCents === req.maxPriceCents
            ? `R$ ${centsToBrl(req.maxPriceCents)}`
            : `R$ ${centsToBrl(req.minPriceCents)}–${centsToBrl(req.maxPriceCents)}`;
        const distInfo =
          item.anchor.source === "custom_center"
            ? ` (${item.distanceKm.toFixed(1)} km do ponto central: ${item.anchor.label})`
            : ` (${item.distanceKm.toFixed(1)} km do seu GPS/base)`;

        tasks.push(
          liveNotifications
            .publish({
              ownerType: "driver",
              ownerId: driverId,
              category,
              title: `${titlePrefix} · ${priceRange}`,
              body: `${req.pickup.zoneLabel} → ${req.dropoff.zoneLabel}${distInfo}`,
              url: `/meu-painel?request=${encodeURIComponent(req.requestId)}`,
              badge: priceRange,
              channels: mirroredChannels,
              pushTag: `open-ride-${req.requestId}`,
              metadata: {
                requestId: req.requestId,
                distanceKm: item.distanceKm,
                matchReason: item.matchReason,
                anchorSource: item.anchor.source,
                anchorLabel: item.anchor.label,
                visibility: req.visibility,
              },
            })
            .finally(() => {
              inFlightLiveCentralKeys.delete(lockKey);
            }),
        );
      }
    }

    const externalAllowedByCooldown =
      ignoreCooldown ||
      pref.minAlertCooldownSec <= 0 ||
      (() => {
        const lastSentMs = openRideBoard.getLastAlertSentMs(driverId);
        return lastSentMs === null || nowMs - lastSentMs >= pref.minAlertCooldownSec * 1000;
      })();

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
              const mail = formatOpenRidesDigestEmail(itemsForMessage, getResolvedPublicBaseUrl());
              return emailAlertNotifier.sendEmailAlert({
                toEmail: pref.alertEmail!,
                subject: mail.subject,
                text: mail.text,
                html: mail.html,
                priority: "broadcast",
              });
            })()
          : await (async () => {
              const text = formatOpenRidesDigestMessage(itemsForMessage, getResolvedPublicBaseUrl());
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

    if (externalAllowedByCooldown) {
      if (hasEmail && (emailReady || !waReady)) {
        tasks.push(runChannel("email"));
      }
      if (hasWa && (waReady || !emailReady)) {
        tasks.push(runChannel("whatsapp"));
      }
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
      const onlineState = auth.getDriverOnlineState(driverId);
      const hasPushSubs = liveNotifications.listPushSubscriptions("driver", driverId).length > 0;
      const hasLiveSse = (driverAlertClients.get(driverId)?.size ?? 0) > 0;
      const hasLiveCentral =
        onlineState.online || hasPushSubs || hasLiveSse || Boolean(pref.watchCenterEnabled);
      if (!hasWa && !hasEmail && !hasLiveCentral) return;

      const nowMs = nowFn().getTime();
      const nowIso = new Date(nowMs).toISOString();
      const driverRoles =
        srv.policy.serviceRoles && srv.policy.serviceRoles.length > 0
          ? srv.policy.serviceRoles
          : [srv.policy.primaryRole ?? "mobility.passenger.private"];
      const openRequests = openRideBoard.listOpenRequestsForDriver(driverId, nowIso, driverRoles);
      if (openRequests.length === 0) return;

      await dispatchOpenRidesDigestForDriver({
        driverId,
        srv,
        pref,
        openRequests,
        nowMs,
        nowIso,
        ignoreCooldown: Boolean(options.ignoreCooldown),
        includeLiveCentral: hasLiveCentral,
      });
    } catch {
      // Never propagate outbound alert errors to approval, prefs save, or GPS pings
    }
  };

  const computeEligibleDriversCountForRequest = (
    request: OpenRideRequestPublic,
    nowMs: number = nowFn().getTime(),
  ): { eligibleCount: number; priorityWindowActive: boolean } => {
    const priorityWindowActive =
      request.status === "OPEN" &&
      Boolean(request.priorityUntilIso) &&
      Number.isFinite(Date.parse(request.priorityUntilIso!)) &&
      Date.parse(request.priorityUntilIso!) > nowMs;

    if (request.visibility === "direct_only" && request.targetDriverId) {
      const targetExists = drivers.has(request.targetDriverId);
      return {
        eligibleCount: targetExists ? 1 : 0,
        priorityWindowActive: false,
      };
    }

    const candidates: DriverDispatchCandidate[] = [];
    for (const [driverId, srv] of drivers.entries()) {
      // Never count the passenger's own driver account as a candidate
      if (request.passengerId && auth.isSameIdentityAsDriver(driverId, request.passengerId)) {
        continue;
      }
      const pref = auth.getDriverAlertPrefs(driverId);
      const live = getLiveDriverCoords(driverId);
      const vehicleInfo = auth.getVehicleInfo(driverId);
      const maxBoardKm = Math.min(150, Math.max(pref.alertRadiusKm * 2, 60));
      candidates.push({
        driverId,
        displayName: srv.policy.displayName,
        whatsappAlertsEnabled: false,
        emailAlertsEnabled: false,
        liveCentralOrPushEnabled: true,
        alertRadiusKm: maxBoardKm,
        minAlertCooldownSec: 0,
        lastAlertSentMs: null,
        vehicleClass: srv.policy.vehicleClass,
        serviceRoles: srv.policy.serviceRoles ?? [srv.policy.primaryRole ?? "mobility.passenger.private"],
        capabilities: srv.policy.capabilities,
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
          watchCenter: buildWatchCenterFromPref(pref),
          activeRide: findActiveRideForDriver(srv),
          allowBaseFallback: true,
          nowMs,
        },
      });
    }

    const eligible = matchDriversForOpenRide(request, candidates, { nowMs, maxRecipients: 500 });
    return {
      eligibleCount: eligible.length,
      priorityWindowActive,
    };
  };

  const enrichOpenRequestWithDispatchSummary = (
    request: OpenRideRequestPublic,
    options?: { persistEligibleCount?: boolean; nowMs?: number },
  ): OpenRideRequestPublic => {
    const nowMs = options?.nowMs ?? nowFn().getTime();
    const nowIso = new Date(nowMs).toISOString();
    const declinedSet = openRideBoard.listDeclinedDriverIdsForRequest(request.requestId);
    const declinedDriversCount =
      request.status === "DECLINED" ? Math.max(1, declinedSet.size) : declinedSet.size;
    const prevSummary = request.dispatchSummary;

    if (request.status === "CLAIMED") {
      return {
        ...request,
        dispatchSummary: {
          phase: "matched",
          eligibleDriversCount: Math.max(prevSummary?.eligibleDriversCount ?? 1, 1),
          notifiedDriversCount: Math.max(prevSummary?.notifiedDriversCount ?? 1, 1),
          declinedDriversCount,
          awaitingDriversCount: 0,
          priorityWindowActive: false,
          priorityUntilIso: request.priorityUntilIso,
          dispatchedAtIso: prevSummary?.dispatchedAtIso,
        },
      };
    }
    if (request.status === "DECLINED" || request.status === "CANCELLED" || request.status === "EXPIRED") {
      const phase =
        request.status === "DECLINED"
          ? "declined"
          : request.status === "CANCELLED"
            ? "cancelled"
            : "expired";
      return {
        ...request,
        dispatchSummary: {
          phase,
          eligibleDriversCount: prevSummary?.eligibleDriversCount ?? (request.visibility === "direct_only" ? 1 : 0),
          notifiedDriversCount: prevSummary?.notifiedDriversCount ?? 0,
          declinedDriversCount,
          awaitingDriversCount: 0,
          priorityWindowActive: false,
          priorityUntilIso: request.priorityUntilIso,
          dispatchedAtIso: prevSummary?.dispatchedAtIso,
        },
      };
    }

    const { eligibleCount, priorityWindowActive } = computeEligibleDriversCountForRequest(request, nowMs);
    const persisted = options?.persistEligibleCount
      ? openRideBoard.updateDispatchMetrics(request.requestId, {
          eligibleDriversCount: eligibleCount,
          nowIso,
        })
      : null;
    const baseReq = persisted ?? request;
    const notifiedDriversCount = Math.max(
      0,
      baseReq.dispatchSummary?.notifiedDriversCount ?? prevSummary?.notifiedDriversCount ?? 0,
    );
    const dispatchedAtIso = baseReq.dispatchSummary?.dispatchedAtIso ?? prevSummary?.dispatchedAtIso;
    const isDirectOnly = baseReq.visibility === "direct_only" && Boolean(baseReq.targetDriverId);
    const pool = isDirectOnly
      ? Math.max(1, eligibleCount)
      : priorityWindowActive && baseReq.targetDriverId
        ? 1
        : Math.max(eligibleCount, notifiedDriversCount);
    const awaitingDriversCount = isDirectOnly ? 1 : Math.max(0, pool - declinedDriversCount);
    const phase = priorityWindowActive
      ? "priority_window"
      : pool === 0
        ? "no_drivers_nearby"
        : !dispatchedAtIso
          ? "dispatching"
          : awaitingDriversCount > 0
            ? "awaiting_drivers"
            : "no_drivers_nearby";

    return {
      ...baseReq,
      dispatchSummary: {
        phase,
        eligibleDriversCount: eligibleCount,
        notifiedDriversCount,
        declinedDriversCount,
        awaitingDriversCount,
        priorityWindowActive,
        priorityUntilIso: baseReq.priorityUntilIso,
        dispatchedAtIso,
      },
    };
  };

  const dispatchOpenRideAlerts = async (request: OpenRideRequestPublic): Promise<void> => {
    try {
      const nowMs = nowFn().getTime();
      const nowIso = new Date(nowMs).toISOString();
      const prefsByDriverId = new Map<string, ReturnType<typeof auth.getDriverAlertPrefs>>();
      const candidates: DriverDispatchCandidate[] = [];
      const { eligibleCount } = computeEligibleDriversCountForRequest(request, nowMs);

      for (const [driverId, srv] of drivers.entries()) {
        if (request.passengerId && auth.isSameIdentityAsDriver(driverId, request.passengerId)) {
          continue;
        }
        const pref = auth.getDriverAlertPrefs(driverId);
        prefsByDriverId.set(driverId, pref);
        const hasWa = Boolean(pref.whatsappAlertsEnabled && pref.whatsappE164);
        const hasEmail = Boolean(pref.emailAlertsEnabled && pref.alertEmail);
        const onlineState = auth.getDriverOnlineState(driverId);
        const hasPushSubs = liveNotifications.listPushSubscriptions("driver", driverId).length > 0;
        const hasLiveSse = (driverAlertClients.get(driverId)?.size ?? 0) > 0;
        const isDirectTarget = request.targetDriverId === driverId;
        const hasWatchCenter = Boolean(buildWatchCenterFromPref(pref));
        if (
          !hasWa &&
          !hasEmail &&
          !onlineState.online &&
          !hasPushSubs &&
          !hasLiveSse &&
          !isDirectTarget &&
          !hasWatchCenter
        ) {
          continue;
        }

        const live = getLiveDriverCoords(driverId);
        const vehicleInfo = auth.getVehicleInfo(driverId);
        candidates.push({
          driverId,
          displayName: srv.policy.displayName,
          whatsappE164: pref.whatsappE164,
          whatsappAlertsEnabled: pref.whatsappAlertsEnabled,
          alertEmail: pref.alertEmail,
          emailAlertsEnabled: pref.emailAlertsEnabled,
          liveCentralOrPushEnabled:
            onlineState.online || hasPushSubs || hasLiveSse || isDirectTarget || hasWatchCenter,
          alertRadiusKm: pref.alertRadiusKm,
          minAlertCooldownSec: pref.minAlertCooldownSec,
          lastAlertSentMs: openRideBoard.getLastAlertSentMs(driverId),
          vehicleClass: srv.policy.vehicleClass,
          serviceRoles: srv.policy.serviceRoles ?? [srv.policy.primaryRole ?? "mobility.passenger.private"],
          capabilities: srv.policy.capabilities,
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
            watchCenter: buildWatchCenterFromPref(pref),
            activeRide: findActiveRideForDriver(srv),
            allowBaseFallback: pref.alertFromBaseWhenOffline || onlineState.online || hasLiveSse,
            nowMs,
          },
        });
      }

      const matches = matchDriversForOpenRide(request, candidates, { nowMs, maxRecipients: 20 });
      const effectiveNotifiedCount = Math.max(
        matches.length,
        request.visibility === "direct_only" && request.targetDriverId && drivers.has(request.targetDriverId)
          ? 1
          : 0,
      );
      const updatedAfterMatch = openRideBoard.updateDispatchMetrics(request.requestId, {
        eligibleDriversCount: Math.max(eligibleCount, effectiveNotifiedCount),
        notifiedDriversCount: effectiveNotifiedCount,
        dispatchedAtIso: nowIso,
        nowIso,
      });
      if (updatedAfterMatch && updatedAfterMatch.status === "OPEN") {
        broadcastOpenRequestEvent(request.requestId, {
          type: "dispatch_update",
          request: enrichOpenRequestWithDispatchSummary(updatedAfterMatch, { nowMs }),
        });
      }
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
                : match.anchor.source === "custom_center"
                  ? "🎯 Novo Pedido no Seu Ponto Central"
                  : "🚗 Novo Pedido no Seu Raio";

        const priceRange =
          request.minPriceCents === request.maxPriceCents
            ? `R$ ${centsToBrl(request.maxPriceCents)}`
            : `R$ ${centsToBrl(request.minPriceCents)}–${centsToBrl(request.maxPriceCents)}`;
        const modelInfo = request.preferredVehicleModel ? ` · Carro: ${request.preferredVehicleModel}` : "";
        const distInfo = Number.isFinite(match.distanceKm)
          ? match.anchor.source === "custom_center"
            ? ` (${match.distanceKm.toFixed(1)} km do ponto central: ${match.anchor.label})`
            : ` (${match.distanceKm.toFixed(1)} km de você)`
          : "";

        const liveLockKey = `${match.driverId}:${request.requestId}`;
        const shouldPublishLive = !hasAlreadyPublishedLiveCentral(match.driverId, request.requestId);
        if (shouldPublishLive) {
          inFlightLiveCentralKeys.add(liveLockKey);
        }

        const mirrorTask = shouldPublishLive
          ? liveNotifications
              .publish({
                ownerType: "driver",
                ownerId: match.driverId,
                category,
                title: `${titlePrefix} · ${priceRange}`,
                body: `${request.pickup.zoneLabel} → ${request.dropoff.zoneLabel}${distInfo}${modelInfo}`,
                url: `/meu-painel?request=${encodeURIComponent(request.requestId)}`,
                badge: priceRange,
                channels: mirroredChannels,
                pushTag: `open-ride-${request.requestId}`,
                metadata: {
                  requestId: request.requestId,
                  distanceKm: match.distanceKm,
                  matchReason: match.matchReason,
                  anchorSource: match.anchor.source,
                  anchorLabel: match.anchor.label,
                  visibility: request.visibility,
                },
              })
              .finally(() => {
                inFlightLiveCentralKeys.delete(liveLockKey);
              })
          : Promise.resolve();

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
          publicBaseUrl: getResolvedPublicBaseUrl(),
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
          publicBaseUrl: getResolvedPublicBaseUrl(),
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

  const dispatchManualHandoffAlert = async (input: {
    request: OpenRideRequestPublic;
    fromDriverDisplayName: string;
    targetDriverId: string;
  }): Promise<void> => {
    try {
      const targetSrv = drivers.get(input.targetDriverId);
      if (!targetSrv) return;
      const nowMs = nowFn().getTime();
      const pref = auth.getDriverAlertPrefs(input.targetDriverId);
      const live = getLiveDriverCoords(input.targetDriverId);
      const anchors = resolveDriverDispatchAnchors(
        {
          baseLocation: {
            lat: targetSrv.policy.baseLocation.lat,
            lng: targetSrv.policy.baseLocation.lng,
            zoneLabel: targetSrv.policy.serviceArea.city,
          },
          liveGps: live,
          watchCenter: buildWatchCenterFromPref(pref),
          activeRide: findActiveRideForDriver(targetSrv),
          allowBaseFallback: true,
          nowMs,
        },
        pref.alertRadiusKm,
      );
      const primaryAnchor = anchors[0] ?? {
        lat: targetSrv.policy.baseLocation.lat,
        lng: targetSrv.policy.baseLocation.lng,
        source: "base_location" as const,
        label: targetSrv.policy.serviceArea.city,
      };
      const distanceKm = Number(haversineDistanceKm(primaryAnchor, input.request.pickup).toFixed(2));
      const priceRange =
        input.request.minPriceCents === input.request.maxPriceCents
          ? `R$ ${centsToBrl(input.request.maxPriceCents)}`
          : `R$ ${centsToBrl(input.request.minPriceCents)}–${centsToBrl(input.request.maxPriceCents)}`;

      const hasWa = Boolean(pref.whatsappAlertsEnabled && pref.whatsappE164 && whatsappAlertNotifier.providerName !== "disabled");
      const hasEmail = Boolean(pref.emailAlertsEnabled && pref.alertEmail && emailAlertNotifier.providerName !== "disabled");
      const mirroredChannels: string[] = [];
      if (hasEmail) mirroredChannels.push("email");
      if (hasWa) mirroredChannels.push("whatsapp");

      const tasks: Array<Promise<unknown>> = [
        liveNotifications.publish({
          ownerType: "driver",
          ownerId: input.targetDriverId,
          category: "trusted_network_ride",
          title: `🤝 Repasse de ${input.fromDriverDisplayName} · ${priceRange}`,
          body: `${input.request.pickup.zoneLabel} → ${input.request.dropoff.zoneLabel} (${distanceKm.toFixed(1)} km)`,
          url: `/meu-painel?request=${encodeURIComponent(input.request.requestId)}`,
          badge: priceRange,
          channels: mirroredChannels,
          pushTag: `handoff-${input.request.requestId}-${input.targetDriverId}`,
          metadata: {
            requestId: input.request.requestId,
            handoffFromDisplayName: input.fromDriverDisplayName,
            distanceKm,
            anchorSource: primaryAnchor.source,
            visibility: input.request.visibility,
          },
        }),
      ];

      const matchObj = {
        driverId: input.targetDriverId,
        displayName: targetSrv.policy.displayName,
        whatsappE164: pref.whatsappE164,
        whatsappAlertsEnabled: Boolean(pref.whatsappAlertsEnabled && pref.whatsappE164),
        alertEmail: pref.alertEmail,
        emailAlertsEnabled: Boolean(pref.emailAlertsEnabled && pref.alertEmail),
        anchor: primaryAnchor,
        distanceKm,
        matchReason: "trusted_network" as const,
      };
      if (hasEmail && pref.alertEmail) {
        const mail = formatOpenRideAlertEmail(input.request, matchObj, getResolvedPublicBaseUrl());
        tasks.push(
          emailAlertNotifier.sendEmailAlert({
            toEmail: pref.alertEmail,
            subject: `🤝 Repasse de ${input.fromDriverDisplayName} — ${mail.subject}`,
            text: `Repasse manual indicado por ${input.fromDriverDisplayName}.\n\n${mail.text}`,
            html: mail.html,
            priority: "transactional",
          }),
        );
      }
      if (hasWa && pref.whatsappE164) {
        const text = `🤝 *Repasse manual de ${input.fromDriverDisplayName}*\n\n${formatOpenRideAlertMessage(input.request, matchObj, getResolvedPublicBaseUrl())}`;
        tasks.push(
          whatsappAlertNotifier.sendTextAlert({
            toE164: pref.whatsappE164,
            text,
          }),
        );
      }
      await Promise.allSettled(tasks);
    } catch {
      // Best-effort handoff alert
    }
  };

  return {
    findActiveRideForDriver,
    dispatchOpenRidesDigestForDriver,
    dispatchPendingOpenRidesForDriver,
    computeEligibleDriversCountForRequest,
    enrichOpenRequestWithDispatchSummary,
    dispatchOpenRideAlerts,
    dispatchManualHandoffAlert,
    notifyDriverBooking,
  };
}
