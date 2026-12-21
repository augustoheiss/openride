import {
  matchesServiceRoleFilter,
  type ServiceRole,
  type VehicleClass,
} from "@openride/protocol";
import type { OpenRidePoint, OpenRideRequestPublic, OpenRideVisibility } from "./open-ride-board.js";
import { normalizeVehicleModelKey, type VehicleFeatureCode } from "./vehicle-catalog.js";
import type { ModelMatchAlertScope } from "./driver-auth.js";
import { sanitizeExternalAlertField } from "./gateway-helpers.js";

export type DispatchAnchorSource = "active_ride_dropoff" | "live_gps" | "base_location";

export interface DispatchAnchor {
  lat: number;
  lng: number;
  source: DispatchAnchorSource;
  label: string;
  activeBookingId?: string;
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
 * Resolves the smartest geographic anchor for a driver:
 * 1. If currently executing a ride (EN_ROUTE_PICKUP / IN_PROGRESS) with a known dropoff:
 *    use the ACTIVE RIDE'S DROPOFF point (back-to-back chained dispatch!).
 * 2. Else if live GPS was updated recently (<= 15 min): use LIVE GPS.
 * 3. Else if offline alerts at base are enabled: use BASE LOCATION.
 */
export function resolveDriverDispatchAnchor(input: DriverAnchorInput): DispatchAnchor | null {
  const nowMs = input.nowMs ?? Date.now();
  const maxLiveGpsAgeMs = input.maxLiveGpsAgeMs ?? 15 * 60_000;

  if (
    input.activeRide &&
    (input.activeRide.liveStatus === "EN_ROUTE_PICKUP" ||
      input.activeRide.liveStatus === "IN_PROGRESS") &&
    Number.isFinite(input.activeRide.dropoffLat) &&
    Number.isFinite(input.activeRide.dropoffLng)
  ) {
    return {
      lat: input.activeRide.dropoffLat!,
      lng: input.activeRide.dropoffLng!,
      source: "active_ride_dropoff",
      label: input.activeRide.dropoffLabel || "ponto final da corrida atual",
      activeBookingId: input.activeRide.bookingId,
    };
  }

  if (
    input.liveGps &&
    Number.isFinite(input.liveGps.lat) &&
    Number.isFinite(input.liveGps.lng) &&
    nowMs - input.liveGps.updatedAtMs <= maxLiveGpsAgeMs
  ) {
    return {
      lat: input.liveGps.lat,
      lng: input.liveGps.lng,
      source: "live_gps",
      label: "seu GPS atual",
    };
  }

  if (
    input.allowBaseFallback &&
    Number.isFinite(input.baseLocation.lat) &&
    Number.isFinite(input.baseLocation.lng)
  ) {
    return {
      lat: input.baseLocation.lat,
      lng: input.baseLocation.lng,
      source: "base_location",
      label: input.baseLocation.zoneLabel || "sua região base",
    };
  }

  return null;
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

export function matchDriversForOpenRide(
  request: Pick<OpenRideRequestPublic, "pickup" | "scheduledAtIso"> & {
    serviceRole?: ServiceRole;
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

    const anchor =
      resolveDriverDispatchAnchor({ ...c.anchorInput, nowMs }) ??
      (isDirectOnly || isPersonalTarget || isTrustedNetwork || c.alertOnModelMatchScope === "anywhere"
        ? {
            lat: c.anchorInput.baseLocation.lat,
            lng: c.anchorInput.baseLocation.lng,
            source: "base_location" as const,
            label: c.anchorInput.baseLocation.zoneLabel || "sua região base",
          }
        : null);
    if (!anchor) continue;

    // If chaining after an active ride with known end time, skip rides starting >20 min before current ride ends
    if (
      !isDirectOnly &&
      !isPersonalTarget &&
      anchor.source === "active_ride_dropoff" &&
      c.anchorInput.activeRide?.estimatedEndAtIso &&
      Number.isFinite(reqScheduledMs)
    ) {
      const activeEndMs = Date.parse(c.anchorInput.activeRide.estimatedEndAtIso);
      if (Number.isFinite(activeEndMs) && activeEndMs > reqScheduledMs + 20 * 60_000) {
        continue;
      }
    }

    const distanceKm = Number(haversineDistanceKm(anchor, request.pickup).toFixed(2));
    const vehEval = evaluateVehiclePreferenceMatch(request, c, distanceKm);
    if (!isDirectOnly && !isPersonalTarget && !vehEval.allowed) {
      continue;
    }

    const withinRadius = distanceKm <= c.alertRadiusKm;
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
 * Finds ALL currently open rides eligible for a driver (within radius OR matching extended vehicle-model alerts,
 * plus direct/trusted_network invites), anchored at active ride dropoff > live GPS > base location.
 */
export function findOpenRidesWithinDriverRadius(
  requests: OpenRideRequestPublic[],
  input: {
    anchorInput: DriverAnchorInput;
    alertRadiusKm: number;
    driverId?: string;
    serviceRoles?: ReadonlyArray<ServiceRole | string>;
    vehicleClass?: VehicleClass;
    vehicleModel?: string;
    vehicleFeatures?: VehicleFeatureCode[];
    driverState?: string;
    alertOnModelMatchScope?: ModelMatchAlertScope;
  },
  nowMs: number = Date.now(),
): OpenRideInDriverRadius[] {
  const resolvedAnchor = resolveDriverDispatchAnchor({ ...input.anchorInput, nowMs });
  const baseFallbackAnchor: DispatchAnchor = {
    lat: input.anchorInput.baseLocation.lat,
    lng: input.anchorInput.baseLocation.lng,
    source: "base_location",
    label: input.anchorInput.baseLocation.zoneLabel || "sua região base",
  };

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
    const anchor =
      resolvedAnchor ??
      (isDirectOnly || isPersonalTarget || isTrustedNetwork || input.alertOnModelMatchScope === "anywhere"
        ? baseFallbackAnchor
        : null);
    if (!anchor) continue;

    const reqScheduledMs = Date.parse(req.scheduledAtIso);
    if (
      !isDirectOnly &&
      !isPersonalTarget &&
      anchor.source === "active_ride_dropoff" &&
      input.anchorInput.activeRide?.estimatedEndAtIso &&
      Number.isFinite(reqScheduledMs)
    ) {
      const activeEndMs = Date.parse(input.anchorInput.activeRide.estimatedEndAtIso);
      if (Number.isFinite(activeEndMs) && activeEndMs > reqScheduledMs + 20 * 60_000) {
        continue;
      }
    }

    const distanceKm = Number(haversineDistanceKm(anchor, req.pickup).toFixed(2));
    const vehEval = evaluateVehiclePreferenceMatch(req, input, distanceKm);
    if (!isDirectOnly && !isPersonalTarget && !vehEval.allowed) continue;

    const withinRadius = distanceKm <= input.alertRadiusKm;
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
