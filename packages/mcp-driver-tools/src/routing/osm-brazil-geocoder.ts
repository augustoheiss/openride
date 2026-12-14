import { normalizeZone, type GeocodedPlace, type GeocodingPort } from "@openride/protocol";

export interface OsmBrazilGeocoderOptions {
  nominatimBaseUrl?: string;
  photonBaseUrl?: string;
  userAgent?: string;
  timeoutMs?: number;
  /** Minimum interval between live Nominatim requests to respect OSM 1 req/s policy (default 1100 ms) */
  minNominatimIntervalMs?: number;
  /** Disable remote HTTP calls (useful for deterministic offline unit tests) */
  offlineOnly?: boolean;
  fetchImpl?: typeof fetch;
}

interface LocalBrPlace {
  zoneLabel: string;
  label: string;
  city: string;
  state: string;
  lat: number;
  lng: number;
  aliases: string[];
}

const LOCAL_BR_FALLBACK_PLACES: readonly LocalBrPlace[] = [
  {
    zoneLabel: "Avenida Paulista, São Paulo",
    label: "Avenida Paulista, São Paulo, SP, Brasil",
    city: "São Paulo",
    state: "SP",
    lat: -23.5614,
    lng: -46.6559,
    aliases: ["paulista", "av paulista", "avenida paulista", "sao paulo", "sp"],
  },
  {
    zoneLabel: "Centro, São Paulo",
    label: "Centro, São Paulo, SP, Brasil",
    city: "São Paulo",
    state: "SP",
    lat: -23.5505,
    lng: -46.6333,
    aliases: ["centro sao paulo", "praca da se", "centro sp"],
  },
  {
    zoneLabel: "Pinheiros, São Paulo",
    label: "Pinheiros, São Paulo, SP, Brasil",
    city: "São Paulo",
    state: "SP",
    lat: -23.5667,
    lng: -46.7019,
    aliases: ["pinheiros", "pinheiros sp", "faria lima"],
  },
  {
    zoneLabel: "Aeroporto de Congonhas (CGH)",
    label: "Aeroporto de Congonhas (CGH), São Paulo, SP, Brasil",
    city: "São Paulo",
    state: "SP",
    lat: -23.6261,
    lng: -46.6564,
    aliases: ["congonhas", "cgh", "aeroporto de congonhas", "aeroporto congonhas"],
  },
  {
    zoneLabel: "Aeroporto de Guarulhos (GRU)",
    label: "Aeroporto Internacional de Guarulhos (GRU), SP, Brasil",
    city: "Guarulhos",
    state: "SP",
    lat: -23.4356,
    lng: -46.4731,
    aliases: ["aeroporto de guarulhos", "guarulhos", "gru", "cumbica"],
  },
  {
    zoneLabel: "Centro, Curitiba",
    label: "Centro, Curitiba, PR, Brasil",
    city: "Curitiba",
    state: "PR",
    lat: -25.432,
    lng: -49.271,
    aliases: ["centro curitiba", "centro"],
  },
  {
    zoneLabel: "Batel, Curitiba",
    label: "Batel, Curitiba, PR, Brasil",
    city: "Curitiba",
    state: "PR",
    lat: -25.4422,
    lng: -49.2896,
    aliases: ["batel"],
  },
  {
    zoneLabel: "Água Verde, Curitiba",
    label: "Água Verde, Curitiba, PR, Brasil",
    city: "Curitiba",
    state: "PR",
    lat: -25.4525,
    lng: -49.2804,
    aliases: ["agua verde"],
  },
  {
    zoneLabel: "Aeroporto Afonso Pena (CWB)",
    label: "Aeroporto Internacional Afonso Pena, São José dos Pinhais, PR",
    city: "São José dos Pinhais",
    state: "PR",
    lat: -25.5317,
    lng: -49.1758,
    aliases: ["afonso pena", "cwb", "aeroporto afonso pena", "aeroporto curitiba"],
  },
  {
    zoneLabel: "Rio de Janeiro, RJ",
    label: "Centro, Rio de Janeiro, RJ, Brasil",
    city: "Rio de Janeiro",
    state: "RJ",
    lat: -22.9068,
    lng: -43.1729,
    aliases: ["rio de janeiro", "rj"],
  },
  {
    zoneLabel: "Belo Horizonte, MG",
    label: "Centro, Belo Horizonte, MG, Brasil",
    city: "Belo Horizonte",
    state: "MG",
    lat: -19.9167,
    lng: -43.9345,
    aliases: ["belo horizonte", "bh"],
  },
  {
    zoneLabel: "Brasília, DF",
    label: "Plano Piloto, Brasília, DF, Brasil",
    city: "Brasília",
    state: "DF",
    lat: -15.7939,
    lng: -47.8828,
    aliases: ["brasilia", "df"],
  },
];

const BR_STATE_NAME_TO_UF: Readonly<Record<string, string>> = {
  acre: "AC",
  alagoas: "AL",
  amapa: "AP",
  amazonas: "AM",
  bahia: "BA",
  ceara: "CE",
  "distrito federal": "DF",
  "espirito santo": "ES",
  goias: "GO",
  maranhao: "MA",
  "mato grosso": "MT",
  "mato grosso do sul": "MS",
  "minas gerais": "MG",
  para: "PA",
  paraiba: "PB",
  parana: "PR",
  pernambuco: "PE",
  piaui: "PI",
  "rio de janeiro": "RJ",
  "rio grande do norte": "RN",
  "rio grande do sul": "RS",
  rondonia: "RO",
  roraima: "RR",
  "santa catarina": "SC",
  "sao paulo": "SP",
  sergipe: "SE",
  tocantins: "TO",
};

export function normalizeBrazilStateToUf(raw?: string): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (/^[A-Za-z]{2}$/.test(trimmed)) return trimmed.toUpperCase();
  const norm = normalizeZone(trimmed);
  return BR_STATE_NAME_TO_UF[norm] ?? trimmed;
}

interface NominatimItem {
  display_name?: string;
  lat?: string;
  lon?: string;
  name?: string;
  address?: {
    city?: string;
    town?: string;
    municipality?: string;
    village?: string;
    suburb?: string;
    neighbourhood?: string;
    road?: string;
    state?: string;
  };
}

interface PhotonResponse {
  features?: Array<{
    geometry?: { coordinates?: [number, number] };
    properties?: {
      name?: string;
      street?: string;
      city?: string;
      state?: string;
      countrycode?: string;
    };
  }>;
}

/**
 * 100% free, keyless OpenStreetMap Brazil geocoder implementing GeocodingPort.
 * Respects OSM Nominatim Usage Policy (custom User-Agent, <= 1 req/s throttle, 10-min TTL cache),
 * falls back to Photon (Komoot), and gracefully degrades to a local BR fallback dictionary offline.
 */
export class OsmBrazilGeocoder implements GeocodingPort {
  private readonly nominatimBaseUrl: string;
  private readonly photonBaseUrl: string;
  private readonly userAgent: string;
  private readonly timeoutMs: number;
  private readonly minNominatimIntervalMs: number;
  private readonly offlineOnly: boolean;
  private readonly fetchImpl: typeof fetch;

  private readonly cache = new Map<string, { places: GeocodedPlace[]; expiresAtMs: number }>();
  private lastNominatimCallMs = 0;

  constructor(options: OsmBrazilGeocoderOptions = {}) {
    this.nominatimBaseUrl = (
      options.nominatimBaseUrl ?? "https://nominatim.openstreetmap.org"
    ).replace(/\/+$/, "");
    this.photonBaseUrl = (options.photonBaseUrl ?? "https://photon.komoot.io").replace(/\/+$/, "");
    this.userAgent =
      options.userAgent ?? "OpenRide-Protocol/0.3 (+https://github.com/augustoheiss/openride)";
    this.timeoutMs = options.timeoutMs ?? 3500;
    this.minNominatimIntervalMs = options.minNominatimIntervalMs ?? 1100;
    this.offlineOnly = options.offlineOnly ?? false;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private searchLocalFallback(query: string, limit: number): GeocodedPlace[] {
    const q = normalizeZone(query);
    if (q.length < 2) return [];

    const scored: Array<{ score: number; place: LocalBrPlace }> = [];
    for (const p of LOCAL_BR_FALLBACK_PLACES) {
      const hay = [
        normalizeZone(p.zoneLabel),
        normalizeZone(p.label),
        normalizeZone(p.city),
        ...p.aliases.map(normalizeZone),
      ];
      let score = 0;
      for (const term of hay) {
        if (term === q) score = Math.max(score, 100);
        else if (term.includes(q) || q.includes(term)) score = Math.max(score, 70);
      }
      if (score > 0) scored.push({ score, place: p });
    }

    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, limit).map(({ place }) => ({
      label: place.label,
      zoneLabel: place.zoneLabel,
      lat: place.lat,
      lng: place.lng,
      city: place.city,
      state: place.state,
      source: "local-fallback" as const,
    }));
  }

  private async queryNominatim(query: string, limit: number): Promise<GeocodedPlace[]> {
    const waitMs = this.minNominatimIntervalMs - (Date.now() - this.lastNominatimCallMs);
    if (waitMs > 0) {
      await new Promise((r) => setTimeout(r, waitMs));
    }
    this.lastNominatimCallMs = Date.now();

    const params = new URLSearchParams({
      q: query,
      format: "jsonv2",
      addressdetails: "1",
      countrycodes: "br",
      limit: String(limit),
    });

    const res = await this.fetchImpl(`${this.nominatimBaseUrl}/search?${params.toString()}`, {
      method: "GET",
      headers: {
        "User-Agent": this.userAgent,
        Accept: "application/json",
        "Accept-Language": "pt-BR,pt;q=0.9",
      },
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!res.ok) {
      throw new Error(`Nominatim HTTP ${res.status}`);
    }

    const items = (await res.json()) as NominatimItem[];
    return items
      .filter((it) => it.lat && it.lon)
      .map((it) => {
        const addr = it.address ?? {};
        const city = addr.city ?? addr.town ?? addr.municipality ?? addr.village;
        const primary =
          it.name || addr.road || addr.suburb || addr.neighbourhood || city || it.display_name || query;
        const zoneLabel = city && primary !== city ? `${primary}, ${city}` : primary;
        return {
          label: it.display_name ?? zoneLabel,
          zoneLabel: zoneLabel.slice(0, 120),
          lat: Number(it.lat),
          lng: Number(it.lon),
          city,
          state: normalizeBrazilStateToUf(addr.state),
          source: "nominatim-osm" as const,
        };
      });
  }

  private async queryPhoton(query: string, limit: number): Promise<GeocodedPlace[]> {
    const params = new URLSearchParams({
      q: `${query}, Brasil`,
      limit: String(limit),
    });

    const res = await this.fetchImpl(`${this.photonBaseUrl}/api/?${params.toString()}`, {
      method: "GET",
      headers: { "User-Agent": this.userAgent, Accept: "application/json" },
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!res.ok) {
      throw new Error(`Photon HTTP ${res.status}`);
    }

    const body = (await res.json()) as PhotonResponse;
    const features = body.features ?? [];
    return features
      .filter(
        (f) =>
          Array.isArray(f.geometry?.coordinates) &&
          f.geometry!.coordinates!.length >= 2 &&
          (!f.properties?.countrycode || f.properties.countrycode.toUpperCase() === "BR"),
      )
      .map((f) => {
        const [lng, lat] = f.geometry!.coordinates!;
        const props = f.properties ?? {};
        const primary = props.name || props.street || props.city || query;
        const parts = [primary, props.city, props.state].filter(Boolean);
        const dedupParts = [...new Set(parts)];
        return {
          label: dedupParts.join(", "),
          zoneLabel: dedupParts.slice(0, 2).join(", ").slice(0, 120),
          lat,
          lng,
          city: props.city,
          state: normalizeBrazilStateToUf(props.state),
          source: "photon-osm" as const,
        };
      });
  }

  async search(query: string, limit = 5): Promise<GeocodedPlace[]> {
    const cleaned = query.trim();
    if (cleaned.length < 2) return [];

    const cacheKey = `${normalizeZone(cleaned)}:${limit}`;
    const cached = this.cache.get(cacheKey);
    if (cached && cached.expiresAtMs > Date.now()) {
      return cached.places;
    }

    if (this.offlineOnly) {
      return this.searchLocalFallback(cleaned, limit);
    }

    let results: GeocodedPlace[] = [];
    try {
      results = await this.queryNominatim(cleaned, limit);
    } catch {
      try {
        results = await this.queryPhoton(cleaned, limit);
      } catch {
        results = [];
      }
    }

    if (results.length === 0) {
      results = this.searchLocalFallback(cleaned, limit);
    }

    if (results.length > 0) {
      this.cache.set(cacheKey, {
        places: results,
        expiresAtMs: Date.now() + 10 * 60_000,
      });
    }

    return results;
  }
}
