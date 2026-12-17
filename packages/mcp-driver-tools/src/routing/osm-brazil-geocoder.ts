import { normalizeZone, type GeocodedPlace, type GeocodingPort } from "@openride/protocol";

export interface OsmBrazilGeocoderOptions {
  nominatimBaseUrl?: string;
  photonBaseUrl?: string;
  viaCepBaseUrl?: string;
  userAgent?: string;
  timeoutMs?: number;
  /** Minimum interval between live Nominatim requests to respect OSM 1 req/s policy (default 1100 ms) */
  minNominatimIntervalMs?: number;
  /** Maximum queued Nominatim calls before failing fast to Photon/local fallback (default 15) */
  maxNominatimQueueDepth?: number;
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

function isValidLatLng(lat: number, lng: number): boolean {
  return (
    Number.isFinite(lat) &&
    Number.isFinite(lng) &&
    lat >= -90 &&
    lat <= 90 &&
    lng >= -180 &&
    lng <= 180
  );
}

/**
 * Parses direct latitude/longitude input such as:
 * "-23.561414, -46.655881", "-23.561414 -46.655881", "geo:-23.561414,-46.655881"
 */
export function parseDirectCoordinates(raw: string): { lat: number; lng: number } | null {
  const cleaned = raw
    .trim()
    .replace(/^geo:/i, "")
    .replace(/^[(\[]\s*/, "")
    .replace(/\s*[)\]]$/, "");
  const m = /^(-?\d{1,2}\.\d{2,18})\s*[,;\s]\s*(-?\d{1,3}\.\d{2,18})$/.exec(cleaned);
  if (!m) return null;
  const lat = Number(m[1]);
  const lng = Number(m[2]);
  return isValidLatLng(lat, lng) ? { lat, lng } : null;
}

/**
 * Extracts exact coordinates from Google Maps, OpenStreetMap, Apple Maps or Waze URLs:
 * - Google Maps exact pin (!3dLAT!4dLNG — highest precision!)
 * - Google Maps viewport (@LAT,LNG)
 * - Query params (?q=LAT,LNG, ?query=LAT,LNG, ?ll=LAT,LNG, ?destination=LAT,LNG)
 * - OpenStreetMap (#map=ZOOM/LAT/LNG)
 */
export function extractCoordinatesFromMapsUrl(
  rawUrl: string,
): { lat: number; lng: number; placeName?: string } | null {
  const trimmed = rawUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) return null;

  let placeName: string | undefined;
  const placeMatch = /\/maps\/place\/([^/?#]+)/i.exec(trimmed);
  if (placeMatch?.[1]) {
    try {
      const decoded = decodeURIComponent(placeMatch[1].replace(/\+/g, " ")).trim();
      if (decoded.length >= 2 && !parseDirectCoordinates(decoded)) {
        placeName = decoded.slice(0, 120);
      }
    } catch {
      // ignore malformed URI component
    }
  }

  // Priority 1: Google Maps exact place pin (!3dLAT!4dLNG)
  const pinMatches = [...trimmed.matchAll(/!3d(-?\d{1,2}\.\d+)!4d(-?\d{1,3}\.\d+)/g)];
  if (pinMatches.length > 0) {
    const lastPin = pinMatches[pinMatches.length - 1]!;
    const lat = Number(lastPin[1]);
    const lng = Number(lastPin[2]);
    if (isValidLatLng(lat, lng)) return { lat, lng, placeName };
  }

  // Priority 2: Query parameters (?q=lat,lng | ?query=lat,lng | ?ll=lat,lng | ?destination=lat,lng)
  const qpMatch =
    /[?&](?:q|query|ll|center|destination|sll)=(-?\d{1,2}\.\d+)(?:,|%2C|\s+)(-?\d{1,3}\.\d+)/i.exec(
      trimmed,
    );
  if (qpMatch) {
    const lat = Number(qpMatch[1]);
    const lng = Number(qpMatch[2]);
    if (isValidLatLng(lat, lng)) return { lat, lng, placeName };
  }

  // Priority 3: Google Maps @lat,lng
  const atMatch = /@(-?\d{1,2}\.\d+),(-?\d{1,3}\.\d+)/.exec(trimmed);
  if (atMatch) {
    const lat = Number(atMatch[1]);
    const lng = Number(atMatch[2]);
    if (isValidLatLng(lat, lng)) return { lat, lng, placeName };
  }

  // Priority 4: OpenStreetMap #map=zoom/lat/lng
  const osmMatch = /#map=\d+\/(-?\d{1,2}\.\d+)\/(-?\d{1,3}\.\d+)/i.exec(trimmed);
  if (osmMatch) {
    const lat = Number(osmMatch[1]);
    const lng = Number(osmMatch[2]);
    if (isValidLatLng(lat, lng)) return { lat, lng, placeName };
  }

  return null;
}

/**
 * Strict SSRF-safe allowlist for short Google Maps share links before following a redirect.
 */
export function isAllowedShortMapsUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    return (host === "maps.app.goo.gl" || host === "goo.gl") && parsed.pathname.length > 1;
  } catch {
    return false;
  }
}

/**
 * Expands Brazilian street abbreviations and creates progressive relaxed queries
 * so Nominatim/Photon reliably find full Brazilian postal addresses like
 * "Av. Paulista, 1578 - Bela Vista, São Paulo - SP, 01310-200".
 */
export function expandBrazilianAddressVariants(rawQuery: string): {
  cepDigits?: string;
  streetNumber?: string;
  variants: string[];
} {
  const cepMatch = /\b(\d{5})-?(\d{3})\b/.exec(rawQuery);
  const cepDigits = cepMatch ? `${cepMatch[1]}${cepMatch[2]}` : undefined;

  const expanded = rawQuery
    .replace(/\bAv\.?\s+/gi, "Avenida ")
    .replace(/\bR\.?\s+/gi, "Rua ")
    .replace(/\bAl\.?\s+/gi, "Alameda ")
    .replace(/\bEst\.?\s+/gi, "Estrada ")
    .replace(/\bRod\.?\s+/gi, "Rodovia ")
    .replace(/\bP[cç]\.?\s+/gi, "Praça ")
    .replace(/\bTv\.?\s+/gi, "Travessa ")
    .replace(/\s+-\s+/g, ", ")
    .replace(/\b\d{5}-?\d{3}\b/g, " ")
    .replace(/\s*,\s*,+/g, ", ")
    .replace(/\s+/g, " ")
    .replace(/^[,\s]+|[,\s]+$/g, "")
    .trim();

  const numMatch = /(?:,|\s)(?:n[º°.]?\s*)?(\d{1,5})(?:\b|,)/i.exec(expanded);
  const streetNumber = numMatch?.[1];

  const variants: string[] = [];
  const pushUnique = (v: string) => {
    const clean = v.replace(/\s*,\s*,+/g, ", ").replace(/\s+/g, " ").replace(/^[,\s]+|[,\s]+$/g, "");
    if (clean.length >= 2 && !variants.includes(clean)) {
      variants.push(clean);
    }
  };

  pushUnique(expanded);

  // Relaxed variant without house number & neighborhood (common OSM gap in Brazil)
  const parts = expanded
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length >= 3) {
    const streetOnly = parts[0]!.replace(/\s+\d{1,5}$/, "").trim();
    const tail = parts.slice(-2); // usually [City, UF] or [Neighborhood, City]
    const lastIsUf = /^[A-Za-z]{2}$/.test(tail[tail.length - 1] ?? "");
    const cityUf = lastIsUf ? parts.slice(-2).join(", ") : parts[parts.length - 1]!;
    if (streetNumber) {
      pushUnique(`${streetOnly} ${streetNumber}, ${cityUf}`);
    }
    pushUnique(`${streetOnly}, ${cityUf}`);
  }

  return { cepDigits, streetNumber, variants };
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
    house_number?: string;
    state?: string;
  };
}

interface PhotonResponse {
  features?: Array<{
    geometry?: { coordinates?: [number, number] };
    properties?: {
      name?: string;
      street?: string;
      housenumber?: string;
      city?: string;
      state?: string;
      countrycode?: string;
    };
  }>;
}

interface ViaCepResponse {
  erro?: boolean;
  cep?: string;
  logradouro?: string;
  bairro?: string;
  localidade?: string;
  uf?: string;
}

/**
 * 100% free, keyless Brazil geocoder implementing GeocodingPort:
 * 1. Direct lat,lng coordinates (instant, optionally enriched via OSM reverse geocode)
 * 2. Google Maps / OpenStreetMap URLs (including safe allowlisted maps.app.goo.gl expansion)
 * 3. Brazilian street/CEP addresses (abbreviations expanded + ViaCEP official lookup + Nominatim/Photon progressive relaxation)
 * 4. Offline BR capital/airport fallback dictionary
 */
export class OsmBrazilGeocoder implements GeocodingPort {
  private readonly nominatimBaseUrl: string;
  private readonly photonBaseUrl: string;
  private readonly viaCepBaseUrl: string;
  private readonly userAgent: string;
  private readonly timeoutMs: number;
  private readonly minNominatimIntervalMs: number;
  private readonly maxNominatimQueueDepth: number;
  private readonly offlineOnly: boolean;
  private readonly fetchImpl: typeof fetch;

  private static readonly MAX_CACHE_ENTRIES = 500;
  private readonly cache = new Map<string, { places: GeocodedPlace[]; expiresAtMs: number }>();
  private readonly inFlightSearches = new Map<string, Promise<GeocodedPlace[]>>();
  private lastNominatimCallMs = 0;
  private pendingNominatimCount = 0;
  private nominatimQueue: Promise<void> = Promise.resolve();

  constructor(options: OsmBrazilGeocoderOptions = {}) {
    this.nominatimBaseUrl = (
      options.nominatimBaseUrl ?? "https://nominatim.openstreetmap.org"
    ).replace(/\/+$/, "");
    this.photonBaseUrl = (options.photonBaseUrl ?? "https://photon.komoot.io").replace(/\/+$/, "");
    this.viaCepBaseUrl = (options.viaCepBaseUrl ?? "https://viacep.com.br").replace(/\/+$/, "");
    this.userAgent =
      options.userAgent ?? "OpenRide-Protocol/0.4 (+https://github.com/augustoheiss/openride)";
    this.timeoutMs = options.timeoutMs ?? 3500;
    this.minNominatimIntervalMs = options.minNominatimIntervalMs ?? 1100;
    this.maxNominatimQueueDepth = Math.max(1, options.maxNominatimQueueDepth ?? 15);
    this.offlineOnly = options.offlineOnly ?? false;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private setCache(key: string, places: GeocodedPlace[], ttlMs = 10 * 60_000): void {
    const nowMs = Date.now();
    for (const [k, entry] of this.cache.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        this.cache.delete(k);
      }
    }
    if (this.cache.has(key)) {
      this.cache.delete(key);
    }
    while (this.cache.size >= OsmBrazilGeocoder.MAX_CACHE_ENTRIES) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey === undefined) break;
      this.cache.delete(oldestKey);
    }
    this.cache.set(key, { places, expiresAtMs: nowMs + ttlMs });
  }

  private async throttleNominatim(): Promise<void> {
    if (this.pendingNominatimCount >= this.maxNominatimQueueDepth) {
      throw new Error("Nominatim queue saturated — falling back to Photon/local");
    }
    this.pendingNominatimCount += 1;
    const run = async () => {
      try {
        const waitMs = this.minNominatimIntervalMs - (Date.now() - this.lastNominatimCallMs);
        if (waitMs > 0) {
          await new Promise((r) => setTimeout(r, waitMs));
        }
        this.lastNominatimCallMs = Date.now();
      } finally {
        this.pendingNominatimCount = Math.max(0, this.pendingNominatimCount - 1);
      }
    };
    const next = this.nominatimQueue.then(run, run);
    this.nominatimQueue = next;
    await next;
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

  private async reverseGeocodeCoords(
    lat: number,
    lng: number,
    source: "direct-coords" | "maps-url",
    hintName?: string,
  ): Promise<GeocodedPlace> {
    const coordsLabel = `${lat.toFixed(6)}, ${lng.toFixed(6)}`;
    const fallbackPlace: GeocodedPlace = {
      label: hintName ? `${hintName} (${coordsLabel})` : `Ponto GPS (${coordsLabel})`,
      zoneLabel: (hintName ?? `Ponto GPS (${lat.toFixed(4)}, ${lng.toFixed(4)})`).slice(0, 120),
      lat,
      lng,
      source,
    };

    if (this.offlineOnly) {
      return fallbackPlace;
    }

    try {
      await this.throttleNominatim();
      const params = new URLSearchParams({
        format: "jsonv2",
        lat: String(lat),
        lon: String(lng),
        addressdetails: "1",
      });
      const res = await this.fetchImpl(`${this.nominatimBaseUrl}/reverse?${params.toString()}`, {
        method: "GET",
        headers: {
          "User-Agent": this.userAgent,
          Accept: "application/json",
          "Accept-Language": "pt-BR,pt;q=0.9",
        },
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!res.ok) return fallbackPlace;

      const it = (await res.json()) as NominatimItem;
      const addr = it.address ?? {};
      const city = addr.city ?? addr.town ?? addr.municipality ?? addr.village;
      const state = normalizeBrazilStateToUf(addr.state);
      const streetPart = addr.road
        ? `${addr.road}${addr.house_number ? `, ${addr.house_number}` : ""}`
        : undefined;
      const primary = hintName || streetPart || it.name || addr.suburb || city;
      const zoneLabel = primary
        ? city && !primary.includes(city)
          ? `${primary}, ${city}`
          : primary
        : fallbackPlace.zoneLabel;

      return {
        label: it.display_name ?? fallbackPlace.label,
        zoneLabel: zoneLabel.slice(0, 120),
        // Preserve the EXACT user-supplied coordinates!
        lat,
        lng,
        city,
        state,
        source,
      };
    } catch {
      return fallbackPlace;
    }
  }

  private async expandShortMapsUrl(shortUrl: string): Promise<string | null> {
    if (this.offlineOnly || !isAllowedShortMapsUrl(shortUrl)) return null;
    try {
      let current = shortUrl.trim();
      for (let hop = 0; hop < 2; hop++) {
        const res = await this.fetchImpl(current, {
          method: "GET",
          redirect: "manual",
          headers: { "User-Agent": this.userAgent },
          signal: AbortSignal.timeout(this.timeoutMs),
        });
        const loc = res.headers.get("location");
        if (!loc) return current;
        const nextUrl = new URL(loc, current).toString();
        if (extractCoordinatesFromMapsUrl(nextUrl)) {
          return nextUrl;
        }
        if (!isAllowedShortMapsUrl(nextUrl)) {
          return nextUrl;
        }
        current = nextUrl;
      }
      return current;
    } catch {
      return null;
    }
  }

  private async lookupViaCep(cepDigits: string): Promise<ViaCepResponse | null> {
    if (this.offlineOnly || !/^\d{8}$/.test(cepDigits)) return null;
    try {
      const res = await this.fetchImpl(`${this.viaCepBaseUrl}/ws/${cepDigits}/json/`, {
        method: "GET",
        headers: { "User-Agent": this.userAgent, Accept: "application/json" },
        signal: AbortSignal.timeout(Math.min(this.timeoutMs, 2500)),
      });
      if (!res.ok) return null;
      const data = (await res.json()) as ViaCepResponse;
      if (data.erro || !data.localidade) return null;
      return data;
    } catch {
      return null;
    }
  }

  private async queryNominatim(query: string, limit: number): Promise<GeocodedPlace[]> {
    await this.throttleNominatim();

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

  private async searchTextOnline(query: string, limit: number): Promise<GeocodedPlace[]> {
    try {
      const nom = await this.queryNominatim(query, limit);
      if (nom.length > 0) return nom;
    } catch {
      // fall through to Photon
    }

    try {
      return await this.queryPhoton(query, limit);
    } catch {
      return [];
    }
  }

  async search(query: string, limit = 5): Promise<GeocodedPlace[]> {
    const cleaned = query.trim();
    if (cleaned.length < 2) return [];

    const cacheKey = `${cleaned.toLowerCase()}:${limit}`;
    const cached = this.cache.get(cacheKey);
    if (cached && cached.expiresAtMs > Date.now()) {
      return cached.places;
    }

    const existingInFlight = this.inFlightSearches.get(cacheKey);
    if (existingInFlight) {
      return existingInFlight;
    }

    const work = this.executeSearch(cleaned, limit, cacheKey);
    this.inFlightSearches.set(cacheKey, work);
    try {
      return await work;
    } finally {
      this.inFlightSearches.delete(cacheKey);
    }
  }

  private async executeSearch(
    cleaned: string,
    limit: number,
    cacheKey: string,
  ): Promise<GeocodedPlace[]> {

    // 1. Direct Latitude/Longitude input (e.g. "-23.561414, -46.655881")
    const directCoords = parseDirectCoordinates(cleaned);
    if (directCoords) {
      const place = await this.reverseGeocodeCoords(
        directCoords.lat,
        directCoords.lng,
        "direct-coords",
      );
      const places = [place];
      this.setCache(cacheKey, places);
      return places;
    }

    // 2. Google Maps / OpenStreetMap URL (including safe allowlisted maps.app.goo.gl expansion)
    if (/^https?:\/\//i.test(cleaned)) {
      let fromUrl = extractCoordinatesFromMapsUrl(cleaned);
      if (!fromUrl && isAllowedShortMapsUrl(cleaned)) {
        const expandedUrl = await this.expandShortMapsUrl(cleaned);
        if (expandedUrl) {
          fromUrl = extractCoordinatesFromMapsUrl(expandedUrl);
        }
      }
      if (fromUrl) {
        const place = await this.reverseGeocodeCoords(
          fromUrl.lat,
          fromUrl.lng,
          "maps-url",
          fromUrl.placeName,
        );
        const places = [place];
        this.setCache(cacheKey, places);
        return places;
      }
    }

    if (this.offlineOnly) {
      return this.searchLocalFallback(cleaned, limit);
    }

    // 3. Progressive Brazilian address resolution (abbreviations + ViaCEP + Nominatim/Photon relaxation)
    const { cepDigits, streetNumber, variants } = expandBrazilianAddressVariants(cleaned);
    let results: GeocodedPlace[] = [];

    for (const candidate of variants) {
      results = await this.searchTextOnline(candidate, limit);
      if (results.length > 0) break;
    }

    // 4. If text variants missed and a Brazilian CEP was supplied, resolve official Correios street via ViaCEP!
    if (results.length === 0 && cepDigits) {
      const via = await this.lookupViaCep(cepDigits);
      if (via && via.localidade) {
        const uf = via.uf ?? "";
        const viaQueries = [
          via.logradouro && streetNumber
            ? `${via.logradouro} ${streetNumber}, ${via.localidade}, ${uf}`
            : null,
          via.logradouro ? `${via.logradouro}, ${via.localidade}, ${uf}` : null,
          via.bairro ? `${via.bairro}, ${via.localidade}, ${uf}` : null,
          `${via.localidade}, ${uf}`,
        ].filter((q): q is string => Boolean(q));

        for (const vq of viaQueries) {
          const hits = await this.searchTextOnline(vq, limit);
          if (hits.length > 0) {
            results = hits.map((h) => ({
              ...h,
              city: h.city ?? via.localidade,
              state: h.state ?? normalizeBrazilStateToUf(via.uf),
              source: "viacep-osm" as const,
            }));
            break;
          }
        }
      }
    }

    if (results.length === 0) {
      results = this.searchLocalFallback(cleaned, limit);
    }

    if (results.length > 0) {
      this.setCache(cacheKey, results);
    }

    return results;
  }
}
