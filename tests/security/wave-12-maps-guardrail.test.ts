import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import type {
  EmailAlertNotifierPort,
  EmailAlertSendInput,
} from "../../apps/pilot-gateway/src/email-alerts.js";

const tempDirs: string[] = [];
const activeGateways: RunningPilotGateway[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function jsonBody<T = Record<string, unknown>>(res: Response): Promise<T> {
  return (await res.json()) as T;
}

function extractCookies(res: Response): string {
  const setCookie = res.headers.getSetCookie?.() ?? [];
  return setCookie.map((c) => c.split(";")[0]).join("; ");
}

afterEach(async () => {
  while (activeGateways.length > 0) {
    const gw = activeGateways.pop()!;
    await gw.close();
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Onda 12 — Guardrail de Mapas Custo Zero (Sem Cartão: TomTom -> Geoapify -> LocationIQ -> OSM Free)", () => {
  it("prioritizes TomTom -> Geoapify -> LocationIQ -> OSM Free, uses SQLite cache, locks on quota/402/429 with email alerts, never errors in prod, and requires explicit admin unlock", async () => {
    const dataDir = makeTempDir("openride-wave12-maps-");
    const sentEmails: EmailAlertSendInput[] = [];
    const mockEmailNotifier: EmailAlertNotifierPort = {
      providerName: "resend",
      async sendEmailAlert(input) {
        sentEmails.push(input);
        return { ok: true, provider: "resend", externalId: `mail-${sentEmails.length}` };
      },
    };

    const callLog: Array<{ provider: string; url: string }> = [];
    let geoapifyBillingBroken = false;
    let locationIqRateLimited = false;
    let osrmUp = false;

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

      if (url.includes("api.tomtom.com/search/2/search")) {
        callLog.push({ provider: "tomtom-search", url });
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "Point Address",
                position: { lat: -25.4301, lon: -49.2712 },
                address: {
                  streetName: "Rua XV de Novembro",
                  streetNumber: "123",
                  municipalitySubdivision: "Centro",
                  municipality: "Curitiba",
                  countrySubdivisionCode: "PR",
                  freeformAddress: "Rua XV de Novembro, 123 - Centro, Curitiba - PR",
                },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.includes("api.tomtom.com/routing/1/calculateRoute")) {
        callLog.push({ provider: "tomtom-routing", url });
        return new Response(
          JSON.stringify({
            routes: [
              {
                summary: { lengthInMeters: 5800, travelTimeInSeconds: 660 },
                legs: [
                  {
                    points: [
                      { latitude: -25.4301, longitude: -49.2712 },
                      { latitude: -25.4362, longitude: -49.2804 },
                      { latitude: -25.4422, longitude: -49.2896 },
                    ],
                  },
                ],
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.includes("geoapify.com/v1/geocode")) {
        callLog.push({ provider: "geoapify-geocode", url });
        if (geoapifyBillingBroken) {
          return new Response(
            JSON.stringify({ error: "Payment Required — free plan discontinued, credit card required" }),
            { status: 402, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            features: [
              {
                geometry: { coordinates: [-49.2896, -25.4422] },
                properties: {
                  formatted: "Av. do Batel, 1868, Batel, Curitiba - PR",
                  street: "Av. do Batel",
                  housenumber: "1868",
                  suburb: "Batel",
                  city: "Curitiba",
                  state_code: "PR",
                  lat: -25.4422,
                  lon: -49.2896,
                },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.includes("geoapify.com/v1/routing")) {
        callLog.push({ provider: "geoapify-routing", url });
        return new Response(
          JSON.stringify({
            features: [
              {
                properties: { distance: 6400, time: 720 },
                geometry: {
                  type: "MultiLineString",
                  coordinates: [
                    [
                      [-49.2712, -25.4301],
                      [-49.2804, -25.4362],
                      [-49.2896, -25.4422],
                    ],
                  ],
                },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.includes("locationiq.com")) {
        callLog.push({ provider: "locationiq", url });
        if (locationIqRateLimited) {
          return new Response(JSON.stringify({ error: "Rate Limited / Quota exceeded" }), {
            status: 429,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify([
            {
              display_name: "Shopping Barigui, Mossunguê, Curitiba, Paraná, Brasil",
              lat: "-25.4359",
              lon: "-49.3168",
              address: {
                road: "Rua Prof. Pedro Viriato Parigot de Souza",
                suburb: "Mossunguê",
                city: "Curitiba",
                state: "Paraná",
              },
            },
          ]),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.includes("osrm-mock.local")) {
        callLog.push({ provider: "osrm", url });
        if (!osrmUp) {
          return new Response("OSRM overloaded", { status: 503 });
        }
        return new Response(
          JSON.stringify({
            code: "Ok",
            routes: [
              {
                distance: 5200,
                duration: 600,
                geometry: {
                  coordinates: [
                    [-49.2712, -25.4301],
                    [-49.2896, -25.4422],
                  ],
                },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      return new Response("Not Found", { status: 404 });
    };

    const gw = await startPilotGateway({
      mode: "demo",
      port: 0,
      dataDir,
      startFleetSimulator: false,
      reviewerPassword: "reviewer-strong-password-123",
      reviewerAlertEmail: "ops-guardrail@example.test",
      emailAlertNotifier: mockEmailNotifier,
      osrmBaseUrl: "https://osrm-mock.local",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      mapsGuardrail: {
        tomtom: { apiKey: "tomtom-eval-no-card-key-123", dailyCap: 2, monthlyCap: 50 },
        geoapify: { apiKey: "geoapify-free-no-card-key-123", dailyCap: 10, monthlyCap: 100 },
        locationiq: { apiKey: "locationiq-free-no-card-key-123", dailyCap: 10, monthlyCap: 100 },
        requireExplicitAdminUnlock: true,
        fetchImpl: mockFetch,
      },
    });
    activeGateways.push(gw);

    // 1. Unauthenticated access to admin guardrail endpoints must be blocked (401)
    const unauthAdmin = await fetch(`${gw.url}/api/admin/maps/status`);
    expect(unauthAdmin.status).toBe(401);

    // Login as reviewer admin
    const adminLoginRes = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "reviewer-strong-password-123" }),
    });
    expect(adminLoginRes.status).toBe(200);
    const adminCookie = extractCookies(adminLoginRes);

    // Verify policy explicitly disables Google Maps Platform and enforces zero-card cascade
    const initStatusRes = await fetch(`${gw.url}/api/admin/maps/status`, {
      headers: { Cookie: adminCookie },
    });
    const initStatus = await jsonBody<{
      policy: { googleMapsDisabledByPolicy: boolean; zeroCreditCardPolicy: boolean; requireExplicitAdminUnlock: boolean };
      providers: Array<{ provider: string; rank: number; status: string; dailyCap: number }>;
    }>(initStatusRes);
    expect(initStatus.policy.googleMapsDisabledByPolicy).toBe(true);
    expect(initStatus.policy.zeroCreditCardPolicy).toBe(true);
    expect(initStatus.policy.requireExplicitAdminUnlock).toBe(true);
    expect(initStatus.providers.map((p) => p.provider)).toEqual(["tomtom", "geoapify", "locationiq"]);

    // 2. First search uses Tier 1 (TomTom) — consumes 1/2 daily calls
    const geo1 = await jsonBody<{
      places: Array<{ source: string; city?: string }>;
      providerUsed: string;
      cached: boolean;
      attribution: { text: string } | null;
    }>(await fetch(`${gw.url}/api/public/geocode?q=${encodeURIComponent("Rua XV de Novembro 123 Curitiba")}`));
    expect(geo1.providerUsed).toBe("tomtom");
    expect(geo1.cached).toBe(false);
    expect(geo1.places[0]?.source).toBe("tomtom-free");
    expect(geo1.attribution?.text).toContain("TomTom");
    expect(callLog.filter((c) => c.provider === "tomtom-search").length).toBe(1);

    // 3. Repeat identical query -> served from persistent SQLite cache with ZERO external HTTP calls!
    const geo1Cached = await jsonBody<{ providerUsed: string; cached: boolean }>(
      await fetch(`${gw.url}/api/public/geocode?q=${encodeURIComponent("Rua XV de Novembro 123 Curitiba")}`),
    );
    expect(geo1Cached.cached).toBe(true);
    expect(geo1Cached.providerUsed).toBe("tomtom");
    expect(callLog.filter((c) => c.provider === "tomtom-search").length).toBe(1);

    // 4. Direct lat,lng query -> handled by free local parser, ZERO external provider quota consumed!
    const directRes = await jsonBody<{ places: Array<{ source: string }>; providerUsed: string }>(
      await fetch(`${gw.url}/api/public/geocode?q=${encodeURIComponent("-25.4422, -49.2896")}`),
    );
    expect(directRes.places.length).toBe(1);
    expect(callLog.filter((c) => c.provider === "tomtom-search").length).toBe(1);

    // 5. Route preview when OSRM fails (503) -> uses TomTom Routing (consumes 2/2 daily calls + triggers 80%+ warning!) and caches in SQLite
    const route1 = await jsonBody<{ ok: boolean; provider: string; cached: boolean; distanceKm: number }>(
      await fetch(`${gw.url}/api/public/route-preview?fromLat=-25.4301&fromLng=-49.2712&toLat=-25.4422&toLng=-49.2896`),
    );
    expect(route1.ok).toBe(true);
    expect(route1.provider).toBe("tomtom-routing");
    expect(route1.cached).toBe(false);
    expect(route1.distanceKm).toBe(5.8);
    expect(sentEmails.some((m) => m.subject.includes("80%"))).toBe(true);

    const route1Cached = await jsonBody<{ ok: boolean; provider: string; cached: boolean }>(
      await fetch(`${gw.url}/api/public/route-preview?fromLat=-25.4301&fromLng=-49.2712&toLat=-25.4422&toLng=-49.2896`),
    );
    expect(route1Cached.cached).toBe(true);
    expect(callLog.filter((c) => c.provider === "tomtom-routing").length).toBe(1);

    // 6. Next unique search -> TomTom hits 100% daily cap (2/2) -> BLOCKED pre-flight (0 HTTP calls to TomTom!),
    // sends clear block email, and seamlessly cascades to Tier 2 (Geoapify) with ZERO error!
    const geo3 = await jsonBody<{
      places: Array<{ source: string }>;
      providerUsed: string;
      attribution: { text: string } | null;
    }>(await fetch(`${gw.url}/api/public/geocode?q=${encodeURIComponent("Avenida do Batel 1868 Curitiba")}`));
    expect(geo3.providerUsed).toBe("geoapify");
    expect(geo3.places[0]?.source).toBe("geoapify-free");
    expect(geo3.attribution?.text).toContain("Geoapify");
    expect(callLog.filter((c) => c.provider.startsWith("tomtom")).length).toBe(2); // STILL 2 — never exceeded cap!
    expect(sentEmails.some((m) => m.subject.includes("BLOQUEIO AUTOMÁTICO") && m.text.includes("TomTom"))).toBe(true);

    // 7. Route preview for another pair while OSRM is down & TomTom locked -> falls back to Geoapify Routing!
    const route2 = await jsonBody<{ ok: boolean; provider: string; distanceKm: number }>(
      await fetch(`${gw.url}/api/public/route-preview?fromLat=-25.4301&fromLng=-49.2712&toLat=-25.5000&toLng=-49.2000`),
    );
    expect(route2.ok).toBe(true);
    expect(route2.provider).toBe("geoapify-routing");
    expect(route2.distanceKm).toBe(6.4);

    // 8. Simulate sudden API plan change on Geoapify (HTTP 402 Payment Required) ->
    // IMMEDIATELY locks Geoapify as LOCKED_BILLING_OR_API_CHANGE, emails admin, cascades to Tier 3 (LocationIQ) with ZERO prod error!
    geoapifyBillingBroken = true;
    const geo4 = await jsonBody<{
      places: Array<{ source: string }>;
      providerUsed: string;
      attribution: { text: string } | null;
    }>(await fetch(`${gw.url}/api/public/geocode?q=${encodeURIComponent("Shopping Barigui Curitiba")}`));
    expect(geo4.providerUsed).toBe("locationiq");
    expect(geo4.places[0]?.source).toBe("locationiq-free");
    expect(geo4.attribution?.text).toContain("LocationIQ");
    expect(
      sentEmails.some(
        (m) => m.subject.includes("BLOQUEIO AUTOMÁTICO") && m.text.includes("Geoapify") && m.text.includes("402"),
      ),
    ).toBe(true);

    // 9. Simulate LocationIQ hitting HTTP 429 -> locks LocationIQ, emails admin, and degrades cleanly to Tier 4 (OSM/Local Free) with HTTP 200!
    locationIqRateLimited = true;
    const geo5Res = await fetch(`${gw.url}/api/public/geocode?q=${encodeURIComponent("Avenida Paulista Sao Paulo")}`);
    expect(geo5Res.status).toBe(200);
    const geo5 = await jsonBody<{ places: Array<{ label: string; source: string }>; providerUsed: string }>(geo5Res);
    expect(geo5.places.length).toBeGreaterThan(0);
    expect(geo5.places[0]?.source).toBe("local-fallback");

    // 10. Confirm ALL 3 external providers are locked & subsequent calls make ZERO outbound requests to them!
    const callsBefore = callLog.length;
    const geo6Res = await fetch(`${gw.url}/api/public/geocode?q=${encodeURIComponent("Aeroporto Congonhas")}`);
    expect(geo6Res.status).toBe(200);
    expect(callLog.length).toBe(callsBefore); // ZERO external HTTP calls!

    const statusAfterLocks = await jsonBody<{
      providers: Array<{ provider: string; status: string; lockedReason: string | null }>;
    }>(await fetch(`${gw.url}/api/admin/maps/status`, { headers: { Cookie: adminCookie } }));
    const byId = Object.fromEntries(statusAfterLocks.providers.map((p) => [p.provider, p]));
    expect(byId.tomtom?.status).toBe("LOCKED_QUOTA");
    expect(byId.geoapify?.status).toBe("LOCKED_BILLING_OR_API_CHANGE");
    expect(byId.locationiq?.status).toBe("LOCKED_BILLING_OR_API_CHANGE");

    // 11. Admin unlock MUST require explicit permission (confirmExplicitPermission=true)
    const denyUnlockRes = await fetch(`${gw.url}/api/admin/maps/providers/tomtom/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({ confirmExplicitPermission: false, dailyCap: 10 }),
    });
    expect(denyUnlockRes.status).toBe(400);

    // Explicit approval unlocks TomTom with updated dailyCap=10 -> next unique search uses TomTom again!
    const okUnlockRes = await fetch(`${gw.url}/api/admin/maps/providers/tomtom/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({ confirmExplicitPermission: true, dailyCap: 10, adminNote: "Cota gratuita validada" }),
    });
    expect(okUnlockRes.status).toBe(200);

    const geo7 = await jsonBody<{ providerUsed: string }>(
      await fetch(`${gw.url}/api/public/geocode?q=${encodeURIComponent("Rua Mateus Leme 500 Curitiba")}`),
    );
    expect(geo7.providerUsed).toBe("tomtom");

    // 12. Global Free-Only Kill Switch immediately stops all external calls and keeps production 100% green!
    const killSwitchRes = await fetch(`${gw.url}/api/admin/maps/mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({ freeOnlyMode: true }),
    });
    expect(killSwitchRes.status).toBe(200);

    const clearCacheRes = await fetch(`${gw.url}/api/admin/maps/cache/clear`, {
      method: "POST",
      headers: { Cookie: adminCookie },
    });
    expect(clearCacheRes.status).toBe(200);

    const callsBeforeFreeOnly = callLog.length;
    const geoFreeOnly = await jsonBody<{ places: Array<{ source: string }> }>(
      await fetch(`${gw.url}/api/public/geocode?q=${encodeURIComponent("Pinheiros Sao Paulo")}`),
    );
    expect(geoFreeOnly.places.length).toBeGreaterThan(0);
    expect(geoFreeOnly.places[0]?.source).toBe("local-fallback");
    expect(callLog.filter((c) => c.provider.startsWith("tomtom")).length).toBe(3); // unchanged!
    expect(callLog.length).toBe(callsBeforeFreeOnly);

    // Route preview falls back to Haversine cleanly when OSRM is down & global free-only is on
    osrmUp = false;
    const routeFallback = await jsonBody<{ ok: boolean; provider: string; distanceKm: number }>(
      await fetch(`${gw.url}/api/public/route-preview?fromLat=-25.4301&fromLng=-49.2712&toLat=-25.5317&toLng=-49.1758`),
    );
    expect(routeFallback.ok).toBe(true);
    expect(routeFallback.provider).toBe("direct-fallback");
    expect(routeFallback.distanceKm).toBeGreaterThan(0);
  });
});
