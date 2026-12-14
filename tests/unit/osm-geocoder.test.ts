import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
  OsmBrazilGeocoder,
  expandBrazilianAddressVariants,
  extractCoordinatesFromMapsUrl,
  isAllowedShortMapsUrl,
  parseDirectCoordinates,
} from "@openride/mcp-driver-tools";

const servers: http.Server[] = [];

afterEach(async () => {
  while (servers.length > 0) {
    const srv = servers.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

async function startMockServer(handler: http.RequestListener): Promise<string> {
  const srv = http.createServer(handler);
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  servers.push(srv);
  const { port } = srv.address() as AddressInfo;
  return `http://127.0.0.1:${port}`;
}

describe("Onda 3.5 — OsmBrazilGeocoder (Keyless Nominatim + Photon + Local BR Fallback)", () => {
  it("resolves Avenida Paulista, São Paulo from Nominatim with custom User-Agent, normalizes UF and caches calls", async () => {
    let calls = 0;
    let receivedUa = "";
    const nominatimUrl = await startMockServer((req, res) => {
      calls += 1;
      receivedUa = String(req.headers["user-agent"] ?? "");
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify([
          {
            display_name: "Avenida Paulista, Bela Vista, São Paulo, São Paulo, Brasil",
            name: "Avenida Paulista",
            lat: "-23.5614",
            lon: "-46.6559",
            address: { city: "São Paulo", state: "São Paulo" },
          },
        ]),
      );
    });

    const geocoder = new OsmBrazilGeocoder({
      nominatimBaseUrl: nominatimUrl,
      minNominatimIntervalMs: 10,
    });

    const first = await geocoder.search("Avenida Paulista São Paulo");
    const second = await geocoder.search("Avenida Paulista São Paulo");

    expect(first).toHaveLength(1);
    expect(first[0]?.zoneLabel).toBe("Avenida Paulista, São Paulo");
    expect(first[0]?.state).toBe("SP");
    expect(first[0]?.lat).toBeCloseTo(-23.5614, 3);
    expect(first[0]?.source).toBe("nominatim-osm");
    expect(receivedUa).toContain("OpenRide-Protocol");
    // Second identical search must hit cache (0 extra network calls!)
    expect(calls).toBe(1);
    expect(second[0]?.label).toBe(first[0]?.label);
  });

  it("falls back to Photon when Nominatim fails and to local BR dictionary when both fail", async () => {
    const failingNominatim = await startMockServer((_req, res) => {
      res.statusCode = 429;
      res.end("rate limited");
    });

    const photonUrl = await startMockServer((_req, res) => {
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          type: "FeatureCollection",
          features: [
            {
              type: "Feature",
              geometry: { coordinates: [-46.6564, -23.6261] },
              properties: {
                name: "Aeroporto de Congonhas",
                city: "São Paulo",
                state: "São Paulo",
                countrycode: "BR",
              },
            },
          ],
        }),
      );
    });

    const geocoder = new OsmBrazilGeocoder({
      nominatimBaseUrl: failingNominatim,
      photonBaseUrl: photonUrl,
      minNominatimIntervalMs: 10,
    });

    const viaPhoton = await geocoder.search("Aeroporto de Congonhas");
    expect(viaPhoton[0]?.source).toBe("photon-osm");
    expect(viaPhoton[0]?.state).toBe("SP");
    expect(viaPhoton[0]?.lat).toBeCloseTo(-23.6261, 3);

    // Offline fallback still resolves São Paulo capital without internet!
    const offlineGeocoder = new OsmBrazilGeocoder({ offlineOnly: true });
    const offline = await offlineGeocoder.search("Avenida Paulista São Paulo");
    expect(offline[0]?.source).toBe("local-fallback");
    expect(offline[0]?.city).toBe("São Paulo");
    expect(offline[0]?.state).toBe("SP");
  });

  it("parses direct lat,lng coordinates and Google Maps / OSM URLs with strict anti-SSRF allowlist", async () => {
    expect(parseDirectCoordinates("-23.561414, -46.655881")).toEqual({
      lat: -23.561414,
      lng: -46.655881,
    });
    expect(parseDirectCoordinates("geo:-23.6261,-46.6564")).toEqual({
      lat: -23.6261,
      lng: -46.6564,
    });
    expect(parseDirectCoordinates("95.1234, -46.6558")).toBeNull();

    // Exact pin (!3d...!4d...) takes priority over viewport (@lat,lng)
    const gmapsPin = extractCoordinatesFromMapsUrl(
      "https://www.google.com/maps/place/MASP/@-23.5600,-46.6500,17z/data=!3m1!4b1!4m6!3m5!1s0x0:0x0!8m2!3d-23.561414!4d-46.655881",
    );
    expect(gmapsPin).toEqual({ lat: -23.561414, lng: -46.655881, placeName: "MASP" });

    const gmapsQuery = extractCoordinatesFromMapsUrl(
      "https://maps.google.com/?q=-23.550520,-46.633308",
    );
    expect(gmapsQuery?.lat).toBeCloseTo(-23.55052, 5);
    expect(gmapsQuery?.lng).toBeCloseTo(-46.633308, 5);

    const osmHash = extractCoordinatesFromMapsUrl(
      "https://www.openstreetmap.org/#map=16/-23.5614/-46.6559",
    );
    expect(osmHash).toEqual({ lat: -23.5614, lng: -46.6559, placeName: undefined });

    // Short URL allowlist blocks SSRF targets strictly
    expect(isAllowedShortMapsUrl("https://maps.app.goo.gl/AbCdEf123")).toBe(true);
    expect(isAllowedShortMapsUrl("http://169.254.169.254/latest/meta-data")).toBe(false);
    expect(isAllowedShortMapsUrl("https://evil.example.com/maps")).toBe(false);

    // Preserves exact pasted coordinates while enriching street/city via reverse geocode
    const reverseServer = await startMockServer((req, res) => {
      res.setHeader("Content-Type", "application/json");
      if (req.url?.startsWith("/reverse")) {
        res.end(
          JSON.stringify({
            display_name: "Avenida Paulista, 1578, Bela Vista, São Paulo, São Paulo, Brasil",
            address: {
              road: "Avenida Paulista",
              house_number: "1578",
              city: "São Paulo",
              state: "São Paulo",
            },
          }),
        );
        return;
      }
      res.end("[]");
    });

    const geocoder = new OsmBrazilGeocoder({
      nominatimBaseUrl: reverseServer,
      minNominatimIntervalMs: 10,
    });

    const byCoords = await geocoder.search("-23.561414, -46.655881");
    expect(byCoords[0]?.source).toBe("direct-coords");
    expect(byCoords[0]?.lat).toBe(-23.561414);
    expect(byCoords[0]?.lng).toBe(-46.655881);
    expect(byCoords[0]?.city).toBe("São Paulo");
    expect(byCoords[0]?.state).toBe("SP");

    const byUrl = await geocoder.search(
      "https://www.google.com/maps/place/MASP/@-23.561414,-46.655881,17z",
    );
    expect(byUrl[0]?.source).toBe("maps-url");
    expect(byUrl[0]?.lat).toBe(-23.561414);
    expect(byUrl[0]?.lng).toBe(-46.655881);
  });

  it("expands Brazilian postal address abbreviations and falls back to ViaCEP official street lookup", async () => {
    const parsed = expandBrazilianAddressVariants(
      "Av. Paulista, 1578 - Bela Vista, São Paulo - SP, 01310-200",
    );
    expect(parsed.cepDigits).toBe("01310200");
    expect(parsed.streetNumber).toBe("1578");
    expect(parsed.variants[0]).toContain("Avenida Paulista");
    expect(parsed.variants[0]).not.toContain("01310-200");

    const viaCepMock = await startMockServer((_req, res) => {
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          cep: "01310-200",
          logradouro: "Avenida Paulista",
          bairro: "Bela Vista",
          localidade: "São Paulo",
          uf: "SP",
        }),
      );
    });

    const nominatimMock = await startMockServer((req, res) => {
      res.setHeader("Content-Type", "application/json");
      const q = new URL(req.url!, "http://127.0.0.1").searchParams.get("q") ?? "";
      // Only return hit once ViaCEP resolves the canonical street + city!
      if (q === "Avenida Paulista, São Paulo, SP") {
        res.end(
          JSON.stringify([
            {
              display_name: "Avenida Paulista, Bela Vista, São Paulo, São Paulo, Brasil",
              name: "Avenida Paulista",
              lat: "-23.561414",
              lon: "-46.655881",
              address: { road: "Avenida Paulista", city: "São Paulo", state: "São Paulo" },
            },
          ]),
        );
        return;
      }
      res.end("[]");
    });

    const failingPhoton = await startMockServer((_req, res) => {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ features: [] }));
    });

    const geocoder = new OsmBrazilGeocoder({
      nominatimBaseUrl: nominatimMock,
      photonBaseUrl: failingPhoton,
      viaCepBaseUrl: viaCepMock,
      minNominatimIntervalMs: 5,
    });

    const hits = await geocoder.search(
      "Av. Paulysta, 1578 - Bairro Qualquer, São Paulo - SP, 01310-200",
    );
    expect(hits).toHaveLength(1);
    expect(hits[0]?.source).toBe("viacep-osm");
    expect(hits[0]?.city).toBe("São Paulo");
    expect(hits[0]?.state).toBe("SP");
  });
});
