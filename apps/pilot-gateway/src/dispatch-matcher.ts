import type { OpenRidePoint, OpenRideRequestPublic } from "./open-ride-board.js";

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
  alertRadiusKm: number;
  minAlertCooldownSec: number;
  lastAlertSentMs: number | null;
  anchorInput: DriverAnchorInput;
}

export interface MatchedDriverAlert {
  driverId: string;
  displayName: string;
  whatsappE164?: string;
  whatsappAlertsEnabled: boolean;
  alertEmail?: string;
  emailAlertsEnabled: boolean;
  anchor: DispatchAnchor;
  distanceKm: number;
}

export interface OpenRideInDriverRadius {
  request: OpenRideRequestPublic;
  anchor: DispatchAnchor;
  distanceKm: number;
  isNew?: boolean;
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

export function matchDriversForOpenRide(
  request: Pick<OpenRideRequestPublic, "pickup" | "scheduledAtIso"> & {
    visibility?: "open" | "direct_only";
    targetDriverId?: string;
  },
  candidates: DriverDispatchCandidate[],
  options: { nowMs?: number; maxRecipients?: number } = {},
): MatchedDriverAlert[] {
  const nowMs = options.nowMs ?? Date.now();
  const maxRecipients = options.maxRecipients ?? 15;
  const reqScheduledMs = Date.parse(request.scheduledAtIso);
  const isDirectOnly = request.visibility === "direct_only" && Boolean(request.targetDriverId);

  const matched: MatchedDriverAlert[] = [];

  for (const c of candidates) {
    if (isDirectOnly && c.driverId !== request.targetDriverId) {
      continue;
    }

    const hasWhatsApp = Boolean(c.whatsappE164 && c.whatsappAlertsEnabled !== false);
    const hasEmail = Boolean(c.alertEmail && c.emailAlertsEnabled);
    if (!hasWhatsApp && !hasEmail) continue;

    // Anti-spam cooldown per driver (skip cooldown check for direct personal proposals so client isn't ignored)
    if (
      !isDirectOnly &&
      c.lastAlertSentMs !== null &&
      c.minAlertCooldownSec > 0 &&
      nowMs - c.lastAlertSentMs < c.minAlertCooldownSec * 1000
    ) {
      continue;
    }

    const anchor =
      resolveDriverDispatchAnchor({ ...c.anchorInput, nowMs }) ??
      (isDirectOnly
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
    if (!isDirectOnly && distanceKm > c.alertRadiusKm) continue;

    matched.push({
      driverId: c.driverId,
      displayName: c.displayName,
      whatsappE164: hasWhatsApp ? c.whatsappE164 : undefined,
      whatsappAlertsEnabled: hasWhatsApp,
      alertEmail: hasEmail ? c.alertEmail : undefined,
      emailAlertsEnabled: hasEmail,
      anchor,
      distanceKm,
    });
  }

  matched.sort((a, b) => a.distanceKm - b.distanceKm);
  return matched.slice(0, maxRecipients);
}

/**
 * Finds ALL currently open rides whose pickup falls inside a driver's configured radius,
 * anchored at active ride dropoff > live GPS > base location. Sorted closest first.
 */
export function findOpenRidesWithinDriverRadius(
  requests: OpenRideRequestPublic[],
  input: { anchorInput: DriverAnchorInput; alertRadiusKm: number; driverId?: string },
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
    const isDirectOnly =
      req.visibility === "direct_only" &&
      (!input.driverId || req.targetDriverId === input.driverId);

    // Non-direct requests targeted at another driver must never match
    if (req.visibility === "direct_only" && input.driverId && req.targetDriverId !== input.driverId) {
      continue;
    }

    const anchor = resolvedAnchor ?? (isDirectOnly ? baseFallbackAnchor : null);
    if (!anchor) continue;

    const reqScheduledMs = Date.parse(req.scheduledAtIso);
    if (
      !isDirectOnly &&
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
    if (!isDirectOnly && distanceKm > input.alertRadiusKm) continue;
    matches.push({ request: req, anchor, distanceKm });
  }

  matches.sort((a, b) => {
    const aDirect = a.request.visibility === "direct_only" ? 0 : 1;
    const bDirect = b.request.visibility === "direct_only" ? 0 : 1;
    if (aDirect !== bDirect) return aDirect - bDirect;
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
      : "🚗 *Nova viagem avulsa no OpenRide (0% taxa)*";

  return [
    headerLine,
    `📍 *Distância até o embarque:* ${anchorLine}`,
    `🟢 *Origem:* ${request.pickup.zoneLabel}`,
    `🏁 *Destino:* ${request.dropoff.zoneLabel}`,
    `🛣️ *Trajeto:* ~${request.estimatedDistanceKm.toFixed(1).replace(".", ",")} km (${request.estimatedDurationMin} min)`,
    `💰 *Faixa do passageiro:* ${priceRange} (100% seu)`,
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
    lines.push(
      `*${idx + 1}. ${newBadge}${req.pickup.zoneLabel} → ${req.dropoff.zoneLabel}*`,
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
  const cleanLine = (s: string) => s.replace(/[\r\n]+/g, " ").trim();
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
    `🟢 *Embarque:* ${cleanLine(input.pickup.zoneLabel)} (${input.pickup.lat.toFixed(5)}, ${input.pickup.lng.toFixed(5)})`,
    `🏁 *Destino:* ${cleanLine(input.dropoff.zoneLabel)}`,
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
