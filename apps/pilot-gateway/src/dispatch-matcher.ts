import {
  checkTowTruckCapabilityMatch,
  matchesServiceRoleFilter,
  type ServiceRole,
  type VehicleClass,
} from "@openride/protocol";
import type { OpenRidePoint, OpenRideRequestPublic, OpenRideVisibility } from "./open-ride-board.js";
import { normalizeVehicleModelKey, type VehicleFeatureCode } from "./vehicle-catalog.js";
import type { ModelMatchAlertScope } from "./driver-auth.js";
import { sanitizeExternalAlertField } from "./gateway-helpers.js";

export type DispatchAnchorSource =
  | "active_ride_dropoff"
  | "live_gps"
  | "custom_center"
  | "base_location";

export interface DispatchAnchor {
  lat: number;
  lng: number;
  source: DispatchAnchorSource;
  label: string;
  activeBookingId?: string;
  radiusKm?: number;
}

export interface WatchCenterAnchorInput {
  enabled: boolean;
  lat?: number;
  lng?: number;
  label?: string;
  radiusKm: number;
}

export interface ActiveRideDropoffInfo {
  bookingId: string;
  liveStatus: "EN_ROUTE_PICKUP" | "IN_PROGRESS";
  dropoffLat?: number;
  dropoffLng?: number;
  dropoffLabel?: string;
  estimatedEndAtIso?: string;
}

export interface DriverAnchorInput {
  baseLocation: { lat: number; lng: number; zoneLabel?: string };
  liveGps?: { lat: number; lng: number; updatedAtMs: number };
  watchCenter?: WatchCenterAnchorInput;
  activeRide?: ActiveRideDropoffInfo;
  allowBaseFallback: boolean;
  nowMs?: number;
  maxLiveGpsAgeMs?: number;
}

export interface DriverDispatchCandidate {
  driverId: string;
  displayName: string;
  whatsappE164?: string;
  whatsappAlertsEnabled?: boolean;
  alertEmail?: string;
  emailAlertsEnabled?: boolean;
  /** True when the driver is currently Online or has browser Web Push / Live Central active */
  liveCentralOrPushEnabled?: boolean;
  alertRadiusKm: number;
  minAlertCooldownSec: number;
  lastAlertSentMs: number | null;
  anchorInput: DriverAnchorInput;
  serviceRoles?: ReadonlyArray<ServiceRole | string>;
  capabilities?: Record<string, unknown>;
  vehicleClass?: VehicleClass;
  vehicleModel?: string;
  vehicleFeatures?: VehicleFeatureCode[];
  driverState?: string;
  alertOnModelMatchScope?: ModelMatchAlertScope;
}

export type DispatchMatchReason = "direct" | "trusted_network" | "radius" | "vehicle_model";

export interface MatchedDriverAlert {
  driverId: string;
  displayName: string;
  whatsappE164?: string;
  whatsappAlertsEnabled: boolean;
  alertEmail?: string;
  emailAlertsEnabled: boolean;
  anchor: DispatchAnchor;
  distanceKm: number;
  matchReason?: DispatchMatchReason;
}

export interface OpenRideInDriverRadius {
  request: OpenRideRequestPublic;
  anchor: DispatchAnchor;
  distanceKm: number;
  isNew?: boolean;
  matchReason?: DispatchMatchReason;
}

export interface RideNavigationLinks {
  /** Turn-by-turn navigation from the driver's current device GPS to the passenger pickup point */
  pickupNavigationUrl: string;
  /** Exact Google Maps pin of the passenger's pickup coordinates */
  pickupPinUrl: string;
  /** Complete driving route starting from pickup (A) straight to destination (B) */
  fullRouteUrl: string;
}

export function haversineDistanceKm(
  a: { lat: number; lng: number },
  b: { lat: number; lng: number },
): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(b.lat - a.lat);
  const dLng = toRad(b.lng - a.lng);
  const h =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(a.lat)) * Math.cos(toRad(b.lat)) * Math.sin(dLng / 2) ** 2;
  const clamped = Math.min(1, Math.max(0, h));
  return 6371 * 2 * Math.atan2(Math.sqrt(clamped), Math.sqrt(1 - clamped));
}

export function buildRideNavigationLinks(
  pickup: { lat: number; lng: number },
  dropoff?: { lat: number; lng: number },
): RideNavigationLinks {
  const pLat = pickup.lat.toFixed(6);
  const pLng = pickup.lng.toFixed(6);
  const pickupNavigationUrl = `https://www.google.com/maps/dir/?api=1&destination=${pLat},${pLng}&travelmode=driving`;
  const pickupPinUrl = `https://www.google.com/maps/search/?api=1&query=${pLat},${pLng}`;
  const fullRouteUrl = dropoff
    ? `https://www.google.com/maps/dir/?api=1&origin=${pLat},${pLng}&destination=${dropoff.lat.toFixed(6)},${dropoff.lng.toFixed(6)}&travelmode=driving`
    : pickupNavigationUrl;

  return {
    pickupNavigationUrl,
    pickupPinUrl,
    fullRouteUrl,
  };
}

/**
 * Resolves ALL simultaneously active geographic radar anchors for a driver (Wave 35 Dual Radar):
 * 1. Dynamic anchor:
 *    - If currently executing a ride (EN_ROUTE_PICKUP / IN_PROGRESS) with a known dropoff:
 *      uses ACTIVE RIDE'S DROPOFF (back-to-back chained dispatch, radius = defaultRadiusKm).
 *    - Else if live GPS was updated recently (<= 15 min):
 *      uses LIVE GPS (the driver is the central point, radius = defaultRadiusKm).
 * 2. Always-on Custom Central Point (independent & simultaneous):
 *    - Whenever watchCenter.enabled is true with valid coordinates, ALWAYS adds `custom_center`
 *      with its own `watchCenter.radiusKm` — works simultaneously with live GPS OR even when offline!
 * 3. Base location fallback:
 *    - If neither active ride nor live GPS is active and allowBaseFallback is true, adds `base_location`.
 */
export function resolveDriverDispatchAnchors(
  input: DriverAnchorInput,
  defaultRadiusKm = 10,
): Array<DispatchAnchor & { radiusKm: number }> {
  const nowMs = input.nowMs ?? Date.now();
  const maxLiveGpsAgeMs = input.maxLiveGpsAgeMs ?? 15 * 60_000;
  const safeDefaultRadius =
    Number.isFinite(defaultRadiusKm) && defaultRadiusKm > 0 ? defaultRadiusKm : 10;

  const anchors: Array<DispatchAnchor & { radiusKm: number }> = [];
  let hasDynamicLiveAnchor = false;

  if (
    input.activeRide &&
    (input.activeRide.liveStatus === "EN_ROUTE_PICKUP" ||
      input.activeRide.liveStatus === "IN_PROGRESS") &&
    Number.isFinite(input.activeRide.dropoffLat) &&
    Number.isFinite(input.activeRide.dropoffLng)
  ) {
    anchors.push({
      lat: input.activeRide.dropoffLat!,
      lng: input.activeRide.dropoffLng!,
      source: "active_ride_dropoff",
      label: input.activeRide.dropoffLabel || "ponto final da corrida atual",
      activeBookingId: input.activeRide.bookingId,
      radiusKm: safeDefaultRadius,
    });
    hasDynamicLiveAnchor = true;
  } else if (
    input.liveGps &&
    Number.isFinite(input.liveGps.lat) &&
    Number.isFinite(input.liveGps.lng) &&
    nowMs - input.liveGps.updatedAtMs <= maxLiveGpsAgeMs
  ) {
    anchors.push({
      lat: input.liveGps.lat,
      lng: input.liveGps.lng,
      source: "live_gps",
      label: "seu GPS atual",
      radiusKm: safeDefaultRadius,
    });
    hasDynamicLiveAnchor = true;
  }

  if (
    input.watchCenter?.enabled &&
    typeof input.watchCenter.lat === "number" &&
    typeof input.watchCenter.lng === "number" &&
    Number.isFinite(input.watchCenter.lat) &&
    Number.isFinite(input.watchCenter.lng)
  ) {
    const watchRadius =
      Number.isFinite(input.watchCenter.radiusKm) && input.watchCenter.radiusKm > 0
        ? input.watchCenter.radiusKm
        : safeDefaultRadius;
    anchors.push({
      lat: input.watchCenter.lat,
      lng: input.watchCenter.lng,
      source: "custom_center",
      label: input.watchCenter.label?.trim() || "ponto central escolhido",
      radiusKm: watchRadius,
    });
  }

  if (
    !hasDynamicLiveAnchor &&
    input.allowBaseFallback &&
    Number.isFinite(input.baseLocation.lat) &&
    Number.isFinite(input.baseLocation.lng)
  ) {
    anchors.push({
      lat: input.baseLocation.lat,
      lng: input.baseLocation.lng,
      source: "base_location",
      label: input.baseLocation.zoneLabel || "sua região base",
      radiusKm: safeDefaultRadius,
    });
  }

  return anchors;
}

/**
 * Resolves the primary geographic anchor for a driver (backward-compatible helper).
 * Prefers active ride dropoff > live GPS > always-on custom central point > base location.
 */
export function resolveDriverDispatchAnchor(input: DriverAnchorInput): DispatchAnchor | null {
  const anchors = resolveDriverDispatchAnchors(input);
  return anchors[0] ?? null;
}

const BRAZIL_STATE_NAMES_BY_UF: Record<string, string> = {
  AC: "ACRE",
  AL: "ALAGOAS",
  AP: "AMAPA",
  AM: "AMAZONAS",
  BA: "BAHIA",
  CE: "CEARA",
  DF: "DISTRITO FEDERAL",
  ES: "ESPIRITO SANTO",
  GO: "GOIAS",
  MA: "MARANHAO",
  MT: "MATO GROSSO",
  MS: "MATO GROSSO DO SUL",
  MG: "MINAS GERAIS",
  PA: "PARA",
  PB: "PARAIBA",
  PR: "PARANA",
  PE: "PERNAMBUCO",
  PI: "PIAUI",
  RJ: "RIO DE JANEIRO",
  RN: "RIO GRANDE DO NORTE",
  RS: "RIO GRANDE DO SUL",
  RO: "RONDONIA",
  RR: "RORAIMA",
  SC: "SANTA CATARINA",
  SP: "SAO PAULO",
  SE: "SERGIPE",
  TO: "TOCANTINS",
};

/**
 * Matches a Brazilian UF code (e.g. "SP", "RO", "CE") only at explicit state boundaries
 * (like ", SP", " - RO", "/RJ", "(CE)") or full state name, preventing false substring matches
 * inside ordinary words such as "AEROPORTO" (RO), "CENTRO" (CE/RO), "HOSPITAL" (SP) or "PAULISTA" (PA).
 */
export function matchesBrazilianStateInLabel(zoneLabel: string | undefined, rawUf: string | undefined): boolean {
  const uf = rawUf?.trim().toUpperCase() ?? "";
  if (!/^[A-Z]{2}$/.test(uf) || !zoneLabel) return false;
  const asciiUpper = zoneLabel
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toUpperCase();
  const stateBoundaryRe = new RegExp(`(?:,|\\s[-/–—]\\s|\\/|\\()\\s*${uf}(?=\\s*(?:$|\\)|,|[-/–—]|BRASIL\\b))`);
  if (stateBoundaryRe.test(asciiUpper)) return true;
  const fullName = BRAZIL_STATE_NAMES_BY_UF[uf];
  if (fullName) {
    const fullNameRe = new RegExp(`(?:^|[,\\-/–—(\\s])${fullName}(?:$|[,\\-/–—)\\s])`);
    if (fullNameRe.test(asciiUpper)) return true;
  }
  return false;
}

function evaluateVehiclePreferenceMatch(
  req: {
    preferredVehicleClass?: VehicleClass;
    preferredVehicleModel?: string;
    preferredFeatures?: VehicleFeatureCode[];
    allowOtherVehiclesInRadius?: boolean;
    pickup: { zoneLabel?: string };
  },
  driver: {
    vehicleClass?: VehicleClass;
    vehicleModel?: string;
    vehicleFeatures?: VehicleFeatureCode[];
    driverState?: string;
    alertOnModelMatchScope?: ModelMatchAlertScope;
  },
  distanceKm: number,
): {
  allowed: boolean;
  bypassRadiusByVehicleMatch: boolean;
} {
  const reqClass = req.preferredVehicleClass;
  const reqModelKey = normalizeVehicleModelKey(req.preferredVehicleModel);
  const reqFeatures = req.preferredFeatures ?? [];
  const driverModelKey = normalizeVehicleModelKey(driver.vehicleModel);
  const driverFeatureSet = new Set(driver.vehicleFeatures ?? []);

  const classMatches = !reqClass || driver.vehicleClass === reqClass;
  const modelMatches =
    !reqModelKey ||
    (Boolean(driverModelKey) &&
      (driverModelKey === reqModelKey ||
        driverModelKey.includes(reqModelKey) ||
        reqModelKey.includes(driverModelKey)));
  const featuresMatch = reqFeatures.every((f) => driverFeatureSet.has(f));

  const strictlySatisfies = classMatches && modelMatches && featuresMatch;
  if (req.allowOtherVehiclesInRadius === false && !strictlySatisfies) {
    return { allowed: false, bypassRadiusByVehicleMatch: false };
  }

  const hasSpecificRequest = Boolean(reqModelKey) || reqFeatures.length > 0;
  let bypassRadiusByVehicleMatch = false;
  if (hasSpecificRequest && strictlySatisfies) {
    if (driver.alertOnModelMatchScope === "anywhere") {
      bypassRadiusByVehicleMatch = true;
    } else if (driver.alertOnModelMatchScope === "state") {
      const sameStateByLabel = matchesBrazilianStateInLabel(
        req.pickup.zoneLabel,
        driver.driverState,
      );
      if (sameStateByLabel || distanceKm <= 250) {
        bypassRadiusByVehicleMatch = true;
      }
    }
  }

  return { allowed: true, bypassRadiusByVehicleMatch };
}

function selectBestAnchorForRequest(input: {
  anchors: Array<DispatchAnchor & { radiusKm: number }>;
  baseLocation: { lat: number; lng: number; zoneLabel?: string };
  activeRide?: ActiveRideDropoffInfo;
  alertRadiusKm: number;
  pickup: { lat: number; lng: number };
  reqScheduledMs: number;
  isDirectOnly: boolean;
  isPersonalTarget: boolean;
  isTrustedNetwork: boolean;
  allowAnywhereFallback: boolean;
}): { anchor: DispatchAnchor & { radiusKm: number }; distanceKm: number; withinRadius: boolean } | null {
  let effectiveAnchors = input.anchors;
  if (
    effectiveAnchors.length === 0 &&
    (input.isDirectOnly ||
      input.isPersonalTarget ||
      input.isTrustedNetwork ||
      input.allowAnywhereFallback)
  ) {
    effectiveAnchors = [
      {
        lat: input.baseLocation.lat,
        lng: input.baseLocation.lng,
        source: "base_location",
        label: input.baseLocation.zoneLabel || "sua região base",
        radiusKm: input.alertRadiusKm,
      },
    ];
  }
  if (effectiveAnchors.length === 0) return null;

  let bestWithin: { anchor: DispatchAnchor & { radiusKm: number }; distanceKm: number } | null = null;
  let bestAny: { anchor: DispatchAnchor & { radiusKm: number }; distanceKm: number } | null = null;

  for (const anchor of effectiveAnchors) {
    // If chaining after an active ride with known end time, skip the active_ride_dropoff anchor
    // when the request starts >20 min before the active ride ends (without blocking custom_center).
    if (
      !input.isDirectOnly &&
      !input.isPersonalTarget &&
      anchor.source === "active_ride_dropoff" &&
      input.activeRide?.estimatedEndAtIso &&
      Number.isFinite(input.reqScheduledMs)
    ) {
      const activeEndMs = Date.parse(input.activeRide.estimatedEndAtIso);
      if (Number.isFinite(activeEndMs) && activeEndMs > input.reqScheduledMs + 20 * 60_000) {
        continue;
      }
    }

    const distanceKm = Number(haversineDistanceKm(anchor, input.pickup).toFixed(2));
    if (!bestAny || distanceKm < bestAny.distanceKm) {
      bestAny = { anchor, distanceKm };
    }
    if (distanceKm <= anchor.radiusKm) {
      if (!bestWithin || distanceKm < bestWithin.distanceKm) {
        bestWithin = { anchor, distanceKm };
      }
    }
  }

  if (bestWithin) {
    return { anchor: bestWithin.anchor, distanceKm: bestWithin.distanceKm, withinRadius: true };
  }
  if (bestAny) {
    return { anchor: bestAny.anchor, distanceKm: bestAny.distanceKm, withinRadius: false };
  }
  return null;
}

export function matchDriversForOpenRide(
  request: Pick<OpenRideRequestPublic, "pickup" | "scheduledAtIso"> & {
    serviceRole?: ServiceRole;
    rolePayload?: Record<string, unknown>;
    visibility?: OpenRideVisibility;
    targetDriverId?: string;
    allowedDriverIds?: string[];
    priorityUntilIso?: string;
    preferredVehicleClass?: VehicleClass;
    preferredVehicleModel?: string;
    preferredFeatures?: VehicleFeatureCode[];
    allowOtherVehiclesInRadius?: boolean;
  },
  candidates: DriverDispatchCandidate[],
  options: { nowMs?: number; maxRecipients?: number } = {},
): MatchedDriverAlert[] {
  const nowMs = options.nowMs ?? Date.now();
  const maxRecipients = options.maxRecipients ?? 15;
  const reqScheduledMs = Date.parse(request.scheduledAtIso);
  const isDirectOnly = request.visibility === "direct_only" && Boolean(request.targetDriverId);
  const isTrustedNetwork = request.visibility === "trusted_network";
  const allowedSet = new Set(request.allowedDriverIds ?? []);
  if (request.targetDriverId) allowedSet.add(request.targetDriverId);
  const priorityActive =
    Boolean(request.priorityUntilIso) &&
    Number.isFinite(Date.parse(request.priorityUntilIso!)) &&
    Date.parse(request.priorityUntilIso!) > nowMs;

  const matched: MatchedDriverAlert[] = [];

  for (const c of candidates) {
    const reqRole = request.serviceRole ?? "mobility.passenger.private";
    const candidateRoles =
      c.serviceRoles && c.serviceRoles.length > 0
        ? c.serviceRoles
        : ["mobility.passenger.private"];
    if (!matchesServiceRoleFilter(candidateRoles, reqRole)) {
      continue;
    }
    if (
      reqRole === "roadside.tow_truck" &&
      !isDirectOnly &&
      request.rolePayload &&
      !checkTowTruckCapabilityMatch(
        c.capabilities?.["roadside.tow_truck"] as Record<string, unknown> | undefined,
        request.rolePayload,
      ).compatible
    ) {
      continue;
    }
    if (isDirectOnly && c.driverId !== request.targetDriverId) {
      continue;
    }
    if (isTrustedNetwork && !allowedSet.has(c.driverId)) {
      continue;
    }
    if (priorityActive && request.targetDriverId && c.driverId !== request.targetDriverId) {
      continue;
    }

    const isPersonalTarget =
      Boolean(request.targetDriverId) && c.driverId === request.targetDriverId;

    const hasWhatsApp = Boolean(c.whatsappE164 && c.whatsappAlertsEnabled !== false);
    const hasEmail = Boolean(c.alertEmail && c.emailAlertsEnabled);
    const hasLivePush = Boolean(c.liveCentralOrPushEnabled);
    if (!hasWhatsApp && !hasEmail && !hasLivePush) continue;

    // Anti-spam cooldown per driver (skip cooldown for direct/priority target so client isn't ignored)
    if (
      !isDirectOnly &&
      !isPersonalTarget &&
      c.lastAlertSentMs !== null &&
      c.minAlertCooldownSec > 0 &&
      nowMs - c.lastAlertSentMs < c.minAlertCooldownSec * 1000
    ) {
      continue;
    }

    const anchors = resolveDriverDispatchAnchors({ ...c.anchorInput, nowMs }, c.alertRadiusKm);
    const picked = selectBestAnchorForRequest({
      anchors,
      baseLocation: c.anchorInput.baseLocation,
      activeRide: c.anchorInput.activeRide,
      alertRadiusKm: c.alertRadiusKm,
      pickup: request.pickup,
      reqScheduledMs,
      isDirectOnly,
      isPersonalTarget,
      isTrustedNetwork,
      allowAnywhereFallback: c.alertOnModelMatchScope === "anywhere",
    });
    if (!picked) continue;

    const { anchor, distanceKm, withinRadius } = picked;
    const vehEval = evaluateVehiclePreferenceMatch(request, c, distanceKm);
    if (!isDirectOnly && !isPersonalTarget && !vehEval.allowed) {
      continue;
    }

    const canBypassRadius =
      isDirectOnly ||
      isPersonalTarget ||
      isTrustedNetwork ||
      vehEval.bypassRadiusByVehicleMatch;

    if (!withinRadius && !canBypassRadius) continue;

    const matchReason: DispatchMatchReason = isDirectOnly
      ? "direct"
      : isTrustedNetwork
        ? "trusted_network"
        : !withinRadius && vehEval.bypassRadiusByVehicleMatch
          ? "vehicle_model"
          : "radius";

    matched.push({
      driverId: c.driverId,
      displayName: c.displayName,
      whatsappE164: hasWhatsApp ? c.whatsappE164 : undefined,
      whatsappAlertsEnabled: hasWhatsApp,
      alertEmail: hasEmail ? c.alertEmail : undefined,
      emailAlertsEnabled: hasEmail,
      anchor,
      distanceKm,
      matchReason,
    });
  }

  matched.sort((a, b) => a.distanceKm - b.distanceKm);
  return matched.slice(0, maxRecipients);
}

/**
 * Finds ALL currently open rides eligible for a driver (within any active radar radius — live GPS,
 * active dropoff, always-on custom central point, or base fallback — OR matching extended vehicle-model
 * alerts, plus direct/trusted_network invites).
 */
export function findOpenRidesWithinDriverRadius(
  requests: OpenRideRequestPublic[],
  input: {
    anchorInput: DriverAnchorInput;
    alertRadiusKm: number;
    driverId?: string;
    serviceRoles?: ReadonlyArray<ServiceRole | string>;
    capabilities?: Record<string, unknown>;
    vehicleClass?: VehicleClass;
    vehicleModel?: string;
    vehicleFeatures?: VehicleFeatureCode[];
    driverState?: string;
    alertOnModelMatchScope?: ModelMatchAlertScope;
  },
  nowMs: number = Date.now(),
): OpenRideInDriverRadius[] {
  const anchors = resolveDriverDispatchAnchors({ ...input.anchorInput, nowMs }, input.alertRadiusKm);

  const matches: OpenRideInDriverRadius[] = [];
  for (const req of requests) {
    if (req.status !== "OPEN") continue;
    const reqRole = req.serviceRole ?? "mobility.passenger.private";
    const driverRoles =
      input.serviceRoles && input.serviceRoles.length > 0
        ? input.serviceRoles
        : ["mobility.passenger.private"];
    if (!matchesServiceRoleFilter(driverRoles, reqRole)) {
      continue;
    }
    const isDirectOnly =
      req.visibility === "direct_only" &&
      (!input.driverId || req.targetDriverId === input.driverId);

    if (
      reqRole === "roadside.tow_truck" &&
      !isDirectOnly &&
      req.rolePayload &&
      !checkTowTruckCapabilityMatch(
        input.capabilities?.["roadside.tow_truck"] as Record<string, unknown> | undefined,
        req.rolePayload,
      ).compatible
    ) {
      continue;
    }

    // Non-direct requests targeted at another driver must never match
    if (req.visibility === "direct_only" && input.driverId && req.targetDriverId !== input.driverId) {
      continue;
    }
    const isTrustedNetwork = req.visibility === "trusted_network";
    if (isTrustedNetwork && input.driverId) {
      const allowed = new Set(req.allowedDriverIds ?? []);
      if (req.targetDriverId) allowed.add(req.targetDriverId);
      if (!allowed.has(input.driverId)) continue;
    }
    if (
      req.priorityUntilIso &&
      Number.isFinite(Date.parse(req.priorityUntilIso)) &&
      Date.parse(req.priorityUntilIso) > nowMs &&
      req.targetDriverId &&
      input.driverId &&
      req.targetDriverId !== input.driverId
    ) {
      continue;
    }

    const isPersonalTarget = Boolean(input.driverId && req.targetDriverId === input.driverId);
    const reqScheduledMs = Date.parse(req.scheduledAtIso);
    const picked = selectBestAnchorForRequest({
      anchors,
      baseLocation: input.anchorInput.baseLocation,
      activeRide: input.anchorInput.activeRide,
      alertRadiusKm: input.alertRadiusKm,
      pickup: req.pickup,
      reqScheduledMs,
      isDirectOnly,
      isPersonalTarget,
      isTrustedNetwork,
      allowAnywhereFallback: input.alertOnModelMatchScope === "anywhere",
    });
    if (!picked) continue;

    const { anchor, distanceKm, withinRadius } = picked;
    const vehEval = evaluateVehiclePreferenceMatch(req, input, distanceKm);
    if (!isDirectOnly && !isPersonalTarget && !vehEval.allowed) continue;

    const canBypass =
      isDirectOnly || isPersonalTarget || isTrustedNetwork || vehEval.bypassRadiusByVehicleMatch;
    if (!withinRadius && !canBypass) continue;

    const matchReason: DispatchMatchReason = isDirectOnly
      ? "direct"
      : isTrustedNetwork
        ? "trusted_network"
        : !withinRadius && vehEval.bypassRadiusByVehicleMatch
          ? "vehicle_model"
          : "radius";

    matches.push({ request: req, anchor, distanceKm, matchReason });
  }

  matches.sort((a, b) => {
    const rank = (v?: OpenRideVisibility) =>
      v === "direct_only" ? 0 : v === "trusted_network" ? 1 : 2;
    const rDiff = rank(a.request.visibility) - rank(b.request.visibility);
    if (rDiff !== 0) return rDiff;
    if (a.distanceKm !== b.distanceKm) return a.distanceKm - b.distanceKm;
    return Date.parse(b.request.createdAtIso) - Date.parse(a.request.createdAtIso);
  });
  return matches;
}

function formatBrlCents(cents: number): string {
  return `R$ ${(cents / 100).toFixed(2).replace(".", ",")}`;
}

export function describeAnchorSourcePtBr(anchor: DispatchAnchor, distanceKm: number): string {
  const kmTxt = distanceKm.toFixed(1).replace(".", ",");
  if (anchor.source === "active_ride_dropoff") {
    return `${kmTxt} km do seu ponto de entrega atual (${anchor.label})`;
  }
  if (anchor.source === "live_gps") {
    return `${kmTxt} km do seu GPS atual`;
  }
  if (anchor.source === "custom_center") {
    return `${kmTxt} km do seu ponto central (${anchor.label})`;
  }
  return `${kmTxt} km da sua região base (${anchor.label})`;
}

/**
 * LGPD-safe WhatsApp alert sent to eligible drivers inside radius BEFORE claim.
 * NEVER includes passenger phone/contact before atomic claim!
 */
export function formatOpenRideAlertMessage(
  request: OpenRideRequestPublic,
  match: MatchedDriverAlert,
  publicBaseUrl: string,
): string {
  const base = publicBaseUrl.replace(/\/+$/, "");
  const claimUrl = `${base}/meu-painel?request=${encodeURIComponent(request.requestId)}`;
  const anchorLine = describeAnchorSourcePtBr(match.anchor, match.distanceKm);
  const priceRange = `${formatBrlCents(request.minPriceCents)} a ${formatBrlCents(request.maxPriceCents)}`;
  const when = new Date(request.scheduledAtIso).toLocaleString("pt-BR", {
    timeZone: "America/Sao_Paulo",
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });

  const headerLine =
    request.visibility === "direct_only"
      ? "⭐ *Proposta Direta Exclusiva para você no OpenRide (0% taxa)*"
      : request.visibility === "trusted_network"
        ? "🤝 *Convite da Rede de Indicação no OpenRide (0% taxa)*"
        : match.matchReason === "vehicle_model"
          ? "🚘 *Passageiro pediu o modelo/perfil do seu veículo no OpenRide (0% taxa)*"
          : "🚗 *Nova viagem avulsa no OpenRide (0% taxa)*";

  const safePickupLabel = sanitizeExternalAlertField(request.pickup.zoneLabel, 120) || "Embarque";
  const safeDropoffLabel = sanitizeExternalAlertField(request.dropoff.zoneLabel, 120) || "Destino";
  const safePrefModel = request.preferredVehicleModel
    ? sanitizeExternalAlertField(request.preferredVehicleModel, 60)
    : "";
  const prefParts: string[] = [];
  if (safePrefModel) prefParts.push(safePrefModel);
  if (request.preferredVehicleClass) prefParts.push(request.preferredVehicleClass.toUpperCase());
  const prefLine = prefParts.length > 0 ? [`🚘 *Preferência de veículo:* ${prefParts.join(" · ")}`] : [];

  return [
    headerLine,
    `📍 *Distância até o embarque:* ${anchorLine}`,
    `🟢 *Origem:* ${safePickupLabel}`,
    `🏁 *Destino:* ${safeDropoffLabel}`,
    `🛣️ *Trajeto:* ~${request.estimatedDistanceKm.toFixed(1).replace(".", ",")} km (${request.estimatedDurationMin} min)`,
    `💰 *Faixa do passageiro:* ${priceRange} (100% seu)`,
    ...prefLine,
    `🕒 *Horário:* ${when} (Brasília)`,
    "",
    `👉 *Ver e aceitar agora:* ${claimUrl}`,
  ].join("\n");
}

/**
 * Unified LGPD-safe WhatsApp digest listing ALL open rides currently available inside a driver's radius.
 * Delegates to formatOpenRideAlertMessage when only 1 ride is available.
 * NEVER includes passenger phone/contact before atomic claim!
 */
export function formatOpenRidesDigestMessage(
  items: OpenRideInDriverRadius[],
  publicBaseUrl: string,
  maxListed = 15,
): string {
  if (items.length === 0) return "";
  if (items.length === 1) {
    const item = items[0]!;
    return formatOpenRideAlertMessage(
      item.request,
      {
        driverId: "",
        displayName: "",
        whatsappAlertsEnabled: true,
        emailAlertsEnabled: false,
        anchor: item.anchor,
        distanceKm: item.distanceKm,
      },
      publicBaseUrl,
    );
  }

  const base = publicBaseUrl.replace(/\/+$/, "");
  const shown = items.slice(0, maxListed);
  const remaining = items.length - shown.length;
  const lines = [
    `🚗 *${items.length} viagens avulsas disponíveis no seu raio (OpenRide · 0% taxa)*`,
    "",
  ];

  shown.forEach((item, idx) => {
    const req = item.request;
    const claimUrl = `${base}/meu-painel?request=${encodeURIComponent(req.requestId)}`;
    const priceRange = `${formatBrlCents(req.minPriceCents)} a ${formatBrlCents(req.maxPriceCents)}`;
    const anchorLine = describeAnchorSourcePtBr(item.anchor, item.distanceKm);
    const when = new Date(req.scheduledAtIso).toLocaleString("pt-BR", {
      timeZone: "America/Sao_Paulo",
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
    const newBadge = item.isNew ? "🆕 " : "";
    const safePickup = sanitizeExternalAlertField(req.pickup.zoneLabel, 120) || "Embarque";
    const safeDropoff = sanitizeExternalAlertField(req.dropoff.zoneLabel, 120) || "Destino";
    lines.push(
      `*${idx + 1}. ${newBadge}${safePickup} → ${safeDropoff}*`,
      `📍 ${anchorLine} · ~${req.estimatedDistanceKm.toFixed(1).replace(".", ",")} km (${req.estimatedDurationMin} min)`,
      `💰 ${priceRange} (100% seu) · 🕒 ${when}`,
      `👉 ${claimUrl}`,
      "",
    );
  });

  if (remaining > 0) {
    lines.push(`_+ ${remaining} outra(s) viagem(ns) aberta(s) no seu painel._`, "");
  }
  lines.push(`📋 *Ver todas no painel:* ${base}/meu-painel`);
  return lines.join("\n");
}

/**
 * Full navigation + contact message sent ONLY to the winning driver AFTER accepting a ride.
 */
export function formatBookingConfirmedDriverMessage(input: {
  bookingId: string;
  passengerName: string;
  passengerContact?: string;
  fareCents: number;
  pickup: OpenRidePoint;
  dropoff: OpenRidePoint;
  scheduledAtIso: string;
  publicBaseUrl: string;
  isPixPaid?: boolean;
}): string {
  const links = buildRideNavigationLinks(input.pickup, input.dropoff);
  const base = input.publicBaseUrl.replace(/\/+$/, "");
  const cleanLine = (s: string) => sanitizeExternalAlertField(s, 120);
  const safePickup = sanitizeExternalAlertField(input.pickup.zoneLabel, 120) || "Embarque";
  const safeDropoff = sanitizeExternalAlertField(input.dropoff.zoneLabel, 120) || "Destino";
  const when = new Date(input.scheduledAtIso).toLocaleString("pt-BR", {
    timeZone: "America/Sao_Paulo",
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
  const header = input.isPixPaid
    ? "✅ *Pix Confirmado — Corrida OpenRide (0% taxa)*"
    : "✅ *Corrida Confirmada no OpenRide (0% taxa)*";

  const lines = [
    header,
    `🔖 *Reserva:* ${cleanLine(input.bookingId)}`,
    `👤 *Passageiro:* ${cleanLine(input.passengerName)}`,
    `🕒 *Horário:* ${when} (Brasília)`,
  ];

  if (input.passengerContact) {
    lines.push(`📱 *Contato do passageiro:* ${cleanLine(input.passengerContact)}`);
  }

  lines.push(
    `💰 *Valor fechado:* ${formatBrlCents(input.fareCents)} (100% seu)`,
    `🟢 *Embarque:* ${safePickup} (${input.pickup.lat.toFixed(5)}, ${input.pickup.lng.toFixed(5)})`,
    `🏁 *Destino:* ${safeDropoff}`,
    "",
    `📍 *1. Ir até o embarque / GPS do cliente (Maps):*`,
    links.pickupNavigationUrl,
    "",
    `🗺️ *2. Rota completa (Embarque → Destino no Maps):*`,
    links.fullRouteUrl,
    "",
    `⚙️ *Painel da corrida:* ${base}/meu-painel`,
  );

  return lines.join("\n");
}
