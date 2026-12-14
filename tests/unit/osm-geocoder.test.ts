import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";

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
});
