import { normalizeZone, type RidePlace } from "@openride/protocol";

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
  // Default: next day at 08:15 BRT (11:15 UTC) if no explicit date/time given
  const baseDate = new Date(refDate.getTime());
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
