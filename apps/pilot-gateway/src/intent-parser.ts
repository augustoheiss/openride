import { normalizeZone, type GeocodingPort, type RidePlace } from "@openride/protocol";

export interface KnownLandmark {
  zoneLabel: string;
  aliases: string[];
  lat: number;
  lng: number;
}

export const DEFAULT_LANDMARKS: readonly KnownLandmark[] = [
  {
    zoneLabel: "Centro",
    aliases: ["centro", "praca tiradentes", "xv de novembro"],
    lat: -25.432,
    lng: -49.271,
  },
  {
    zoneLabel: "Batel",
    aliases: ["batel", "shopping batel", "patio batel"],
    lat: -25.4422,
    lng: -49.2896,
  },
  {
    zoneLabel: "Água Verde",
    aliases: ["agua verde", "arena da baixada"],
    lat: -25.4525,
    lng: -49.2804,
  },
  {
    zoneLabel: "Cabral",
    aliases: ["cabral", "terminal cabral"],
    lat: -25.4067,
    lng: -49.2528,
  },
  {
    zoneLabel: "Ecoville",
    aliases: ["ecoville", "parkshopping barigui", "barigui"],
    lat: -25.4372,
    lng: -49.3358,
  },
  {
    zoneLabel: "Aeroporto Afonso Pena",
    aliases: ["aeroporto", "afonso pena", "cwb", "aeroporto afonso pena"],
    lat: -25.5317,
    lng: -49.1758,
  },
  {
    zoneLabel: "Rodoviária",
    aliases: ["rodoviaria", "rodoferroviaria"],
    lat: -25.4375,
    lng: -49.2564,
  },
];

export type ParsedIntentResult =
  | {
      ok: true;
      pickup: RidePlace;
      dropoff: RidePlace;
      scheduledAtIso: string;
      passengersCount: number;
      deterministic: true;
      tokensUsed: 0;
    }
  | {
      ok: false;
      reason: string;
    };

function findLandmarksInOrder(
  normalizedText: string,
  landmarks: readonly KnownLandmark[],
): KnownLandmark[] {
  const hits: Array<{ idx: number; landmark: KnownLandmark }> = [];

  for (const lm of landmarks) {
    let bestIdx = Number.POSITIVE_INFINITY;
    for (const alias of [normalizeZone(lm.zoneLabel), ...lm.aliases.map(normalizeZone)]) {
      const idx = normalizedText.indexOf(alias);
      if (idx !== -1 && idx < bestIdx) {
        bestIdx = idx;
      }
    }
    if (Number.isFinite(bestIdx)) {
      hits.push({ idx: bestIdx, landmark: lm });
    }
  }

  hits.sort((a, b) => a.idx - b.idx);
  return hits.map((h) => h.landmark);
}

/**
 * Deterministic PT-BR natural-language ride intent parser (zero LLM tokens).
 * Example: "Preciso ir do Centro pro Aeroporto amanhã às 08h15, 2 passageiros"
 */
export function parseNaturalRideIntent(
  text: string,
  referenceNowIso: string = new Date().toISOString(),
  landmarks: readonly KnownLandmark[] = DEFAULT_LANDMARKS,
): ParsedIntentResult {
  const normalized = normalizeZone(text);
  if (normalized.length < 6) {
    return { ok: false, reason: "Mensagem muito curta para identificar origem e destino." };
  }

  const found = findLandmarksInOrder(normalized, landmarks);
  if (found.length < 2) {
    return {
      ok: false,
      reason: `Informe origem e destino conhecidos (ex.: Centro, Batel, Água Verde, Aeroporto Afonso Pena). Encontrados: ${found.map((l) => l.zoneLabel).join(", ") || "nenhum"}.`,
    };
  }

  const pickupLm = found[0]!;
  const dropoffLm = found[1]!;

  const refDate = new Date(referenceNowIso);
  // Shift to BRT (UTC-3) before computing "today" / "tomorrow" so 21:00-23:59 BRT never jumps +1 day
  const baseDate = new Date(refDate.getTime() - 3 * 3_600_000);
  if (normalized.includes("amanha")) {
    baseDate.setUTCDate(baseDate.getUTCDate() + 1);
  } else if (!normalized.includes("hoje")) {
    const isoDateMatch = /\b(\d{4})-(\d{2})-(\d{2})\b/.exec(normalized);
    if (isoDateMatch) {
      baseDate.setUTCFullYear(
        Number(isoDateMatch[1]),
        Number(isoDateMatch[2]) - 1,
        Number(isoDateMatch[3]),
      );
    }
  }

  // Extract time like "8h15", "08:15", "14h", "as 9h30" (interpreted as BRT UTC-3)
  const timeMatch = /\b(\d{1,2})\s*(?:h|:)\s*(\d{2})?\b/.exec(normalized);
  let brtHour = 8;
  let minute = 15;
  if (timeMatch) {
    const h = Number(timeMatch[1]);
    const m = timeMatch[2] ? Number(timeMatch[2]) : 0;
    if (h >= 0 && h <= 23 && m >= 0 && m <= 59) {
      brtHour = h;
      minute = m;
    }
  }

  // Convert BRT (UTC-3) to UTC ISO timestamp cleanly
  const utcDate = new Date(
    Date.UTC(
      baseDate.getUTCFullYear(),
      baseDate.getUTCMonth(),
      baseDate.getUTCDate(),
      brtHour + 3,
      minute,
      0,
      0,
    ),
  );

  const paxMatch = /\b([1-6])\s*(?:passageiro|passageiros|pessoa|pessoas|pax)\b/.exec(normalized);
  const passengersCount = paxMatch ? Number(paxMatch[1]) : 1;

  return {
    ok: true,
    pickup: { lat: pickupLm.lat, lng: pickupLm.lng, zoneLabel: pickupLm.zoneLabel },
    dropoff: { lat: dropoffLm.lat, lng: dropoffLm.lng, zoneLabel: dropoffLm.zoneLabel },
    scheduledAtIso: utcDate.toISOString(),
    passengersCount,
    deterministic: true,
    tokensUsed: 0,
  };
}

function extractScheduledTimeAndPax(
  normalized: string,
  referenceNowIso: string,
): { scheduledAtIso: string; passengersCount: number; cleanedPlaceText: string } {
  const refDate = new Date(referenceNowIso);
  // Shift to BRT (UTC-3) before computing "today" / "tomorrow" so 21:00-23:59 BRT never jumps +1 day
  const baseDate = new Date(refDate.getTime() - 3 * 3_600_000);
  if (normalized.includes("amanha")) {
    baseDate.setUTCDate(baseDate.getUTCDate() + 1);
  } else if (!normalized.includes("hoje")) {
    const isoDateMatch = /\b(\d{4})-(\d{2})-(\d{2})\b/.exec(normalized);
    if (isoDateMatch) {
      baseDate.setUTCFullYear(
        Number(isoDateMatch[1]),
        Number(isoDateMatch[2]) - 1,
        Number(isoDateMatch[3]),
      );
    }
  }

  const timeMatch = /\b(\d{1,2})\s*(?:h|:)\s*(\d{2})?\b/.exec(normalized);
  const hasExplicitDate = normalized.includes("amanha") || normalized.includes("hoje") || /\b\d{4}-\d{2}-\d{2}\b/.test(normalized);
  let utcDate: Date;
  if (timeMatch) {
    const h = Number(timeMatch[1]);
    const m = timeMatch[2] ? Number(timeMatch[2]) : 0;
    const brtHour = h >= 0 && h <= 23 ? h : 8;
    const minute = m >= 0 && m <= 59 ? m : 15;
    utcDate = new Date(
      Date.UTC(
        baseDate.getUTCFullYear(),
        baseDate.getUTCMonth(),
        baseDate.getUTCDate(),
        brtHour + 3,
        minute,
        0,
        0,
      ),
    );
    // If user said a clock time without "hoje"/explicit date and that time already passed today, bump to tomorrow
    if (!hasExplicitDate && utcDate.getTime() < refDate.getTime() - 5 * 60_000) {
      utcDate = new Date(utcDate.getTime() + 24 * 3_600_000);
    }
  } else if (normalized.includes("amanha") || /\b\d{4}-\d{2}-\d{2}\b/.test(normalized)) {
    utcDate = new Date(
      Date.UTC(
        baseDate.getUTCFullYear(),
        baseDate.getUTCMonth(),
        baseDate.getUTCDate(),
        8 + 3,
        15,
        0,
        0,
      ),
    );
  } else {
    // No time specified for today -> default to +30 min from reference time (never SCHEDULE_IN_PAST)
    const plus30 = new Date(refDate.getTime() + 30 * 60_000);
    plus30.setSeconds(0, 0);
    utcDate = plus30;
  }

  const paxMatch = /\b([1-6])\s*(?:passageiro|passageiros|pessoa|pessoas|pax)\b/.exec(normalized);
  const passengersCount = paxMatch ? Number(paxMatch[1]) : 1;

  const cleanedPlaceText = normalized
    .replace(/\b(amanha|hoje)\b/g, " ")
    .replace(/\b\d{4}-\d{2}-\d{2}\b/g, " ")
    .replace(/\b(?:as\s*)?\d{1,2}\s*(?:h|:)\s*\d{0,2}\b/g, " ")
    .replace(/\b[1-6]\s*(?:passageiro|passageiros|pessoa|pessoas|pax)\b/g, " ")
    .replace(/\b(quero ir|preciso ir|corrida|agendar|me leva|leva eu)\b/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  return { scheduledAtIso: utcDate.toISOString(), passengersCount, cleanedPlaceText };
}

export interface ParseIntentAsyncOptions {
  defaultCity?: string;
  defaultState?: string;
}

const GENERIC_LOCAL_TERMS = new Set([
  "centro",
  "rodoviaria",
  "rodoferroviaria",
  "estacao",
  "shopping",
  "hospital",
  "prefeitura",
  "aeroporto",
]);

function matchExactLandmark(
  term: string,
  landmarks: readonly KnownLandmark[],
): KnownLandmark | undefined {
  const norm = normalizeZone(term);
  return landmarks.find((lm) => {
    const candidates = [normalizeZone(lm.zoneLabel), ...lm.aliases.map(normalizeZone)];
    return candidates.includes(norm);
  });
}

/**
 * Full-Brazil async intent parser: parses "de <origem> para/pro/pra/ate <destino>"
 * with driver city-bias disambiguation for generic terms like "Centro",
 * fast exact local landmark shortcuts for Curitiba demo, and keyless OSM geocoding
 * for ANY Brazilian street, neighborhood, airport or city!
 */
export async function parseNaturalRideIntentAsync(
  text: string,
  geocoder: GeocodingPort,
  referenceNowIso: string = new Date().toISOString(),
  options: ParseIntentAsyncOptions = {},
): Promise<ParsedIntentResult> {
  const normalized = normalizeZone(text);
  if (normalized.length < 4) {
    return { ok: false, reason: "Mensagem muito curta para identificar origem e destino." };
  }

  const { scheduledAtIso, passengersCount, cleanedPlaceText } = extractScheduledTimeAndPax(
    normalized,
    referenceNowIso,
  );

  const defaultCityNorm = options.defaultCity ? normalizeZone(options.defaultCity) : undefined;
  const allowCuritibaShortcut = defaultCityNorm === "curitiba";

  const resolveEndpoint = async (rawTerm: string): Promise<RidePlace | null> => {
    if (allowCuritibaShortcut) {
      const exactLm = matchExactLandmark(rawTerm, DEFAULT_LANDMARKS);
      if (exactLm) {
        return { lat: exactLm.lat, lng: exactLm.lng, zoneLabel: exactLm.zoneLabel };
      }
    }

    const normTerm = normalizeZone(rawTerm);
    const queryWithBias =
      GENERIC_LOCAL_TERMS.has(normTerm) && options.defaultCity
        ? `${rawTerm}, ${options.defaultCity}${options.defaultState ? ` ${options.defaultState}` : ""}`
        : rawTerm;

    const hits = await geocoder.search(queryWithBias, 1);
    if (hits[0]) {
      return { lat: hits[0].lat, lng: hits[0].lng, zoneLabel: hits[0].zoneLabel };
    }

    // Retry without city bias in case the biased query had no match
    if (queryWithBias !== rawTerm) {
      const fallbackHits = await geocoder.search(rawTerm, 1);
      if (fallbackHits[0]) {
        return {
          lat: fallbackHits[0].lat,
          lng: fallbackHits[0].lng,
          zoneLabel: fallbackHits[0].zoneLabel,
        };
      }
    }
    return null;
  };

  // Match patterns like "de avenida paulista para aeroporto de congonhas" or "paulista -> congonhas"
  const routeMatch = /^(?:(?:de|do|da|dos|das)\s+)?(.+?)\s+(?:para\s+o|para\s+a|para|pro|pra|ate\s+o|ate\s+a|ate|->)\s+(.+)$/i.exec(
    cleanedPlaceText,
  );

  if (routeMatch) {
    const rawOrigin = routeMatch[1]!.replace(/^(de|do|da|dos|das)\s+/i, "").trim();
    const rawDest = routeMatch[2]!.replace(/^(o|a|os|as)\s+/i, "").trim();

    if (rawOrigin.length >= 2 && rawDest.length >= 2) {
      const [pickup, dropoff] = await Promise.all([
        resolveEndpoint(rawOrigin),
        resolveEndpoint(rawDest),
      ]);
      if (pickup && dropoff) {
        return {
          ok: true,
          pickup,
          dropoff,
          scheduledAtIso,
          passengersCount,
          deterministic: true,
          tokensUsed: 0,
        };
      }
    }
  }

  // Fallback to fast local Curitiba demo landmarks if present and compatible
  if (allowCuritibaShortcut) {
    const local = parseNaturalRideIntent(text, referenceNowIso);
    if (local.ok) {
      return local;
    }
  }

  return {
    ok: false,
    reason:
      'Use o formato "De <origem> para <destino> às <horário>" (ex.: "De Avenida Paulista, São Paulo para Aeroporto de Congonhas amanhã às 08h15") ou pesquise diretamente nos campos Origem e Destino abaixo.',
  };
}
