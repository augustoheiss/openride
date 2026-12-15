export interface GeocodedPlace {
  label: string;
  zoneLabel: string;
  lat: number;
  lng: number;
  city?: string;
  state?: string;
  source:
    | "here-free"
    | "geoapify-free"
    | "locationiq-free"
    | "nominatim-osm"
    | "photon-osm"
    | "local-fallback"
    | "direct-coords"
    | "maps-url"
    | "viacep-osm";
}

export interface GeocodingPort {
  search(query: string, limit?: number): Promise<GeocodedPlace[]>;
}
