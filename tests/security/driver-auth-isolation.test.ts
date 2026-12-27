import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyPixBrCodeCrc } from "@openride/protocol";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()?.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function createTmpDataDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-real-auth-"));
  tempDirs.push(dir);
  return dir;
}

function extractSessionCookiePair(setCookieHeader: string | null): string {
  if (!setCookieHeader) throw new Error("Missing Set-Cookie header");
  const firstPart = setCookieHeader.split(";")[0];
  if (!firstPart) throw new Error("Invalid Set-Cookie header");
  return firstPart.trim();
}

describe("Onda 3.5 — Modo Real, Auth Individual (Cookie HttpOnly), Isolamento 403 e Geocoding Brasil", () => {
  it("boots cleanly in OPENRIDE_MODE=real with 0 fake drivers, 0 simulated vehicles and blocks simulator toggle", async () => {
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir: createTmpDataDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    expect(gw.mode).toBe("real");
    expect(gw.drivers.size).toBe(0);

    const driversRes = await fetch(`${gw.url}/api/public/drivers`);
    expect(driversRes.status).toBe(200);
    const driversJson = (await driversRes.json()) as { mode: string; drivers: unknown[] };
    expect(driversJson.mode).toBe("real");
    expect(driversJson.drivers).toHaveLength(0);

    const snapRes = await fetch(`${gw.url}/api/telemetry/snapshot`);
    const snap = (await snapRes.json()) as {
      mode: string;
      simulatorRunning: boolean;
      corridors: unknown[];
      totals: { activeVehicles: number; totalPassesToday: number };
    };
    expect(snap.mode).toBe("real");
    expect(snap.simulatorRunning).toBe(false);
    expect(snap.corridors).toEqual([]);
    expect(snap.totals.activeVehicles).toBe(0);
    expect(snap.totals.totalPassesToday).toBe(0);

    // Dynamic H3 road X-Ray starts honestly as sem_dados and updates after live ping
    const beforeIntel = (await (
      await fetch(`${gw.url}/api/telemetry/point?lat=-23.5614&lng=-46.6559&radiusRings=3`)
    ).json()) as {
      nearbyVehiclesInH3Disk: number;
      passedTodayInH3Disk: number;
      avgSpeedKmhInH3Disk: number | null;
      trafficLevel: string;
      corridor: unknown;
    };
    expect(beforeIntel.trafficLevel).toBe("sem_dados");
    expect(beforeIntel.avgSpeedKmhInH3Disk).toBeNull();
    expect(beforeIntel.corridor).toBeNull();

    // Wave 14 (SCALE-A2): Anonymous /api/telemetry/ping is strictly blocked (401) in real mode
    const anonPingRes = await fetch(`${gw.url}/api/telemetry/ping`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ephemeralId: "eph-real-sp-check",
        lat: -23.5614,
        lng: -46.6559,
        speedKmh: 42,
        headingDeg: 90,
        status: "available",
      }),
    });
    expect(anonPingRes.status).toBe(401);

    // Direct telemetry engine ingestion still updates H3 traffic intelligence cleanly
    gw.telemetry.ingestPing({
      ephemeralId: "eph-real-sp-check",
      lat: -23.5614,
      lng: -46.6559,
      speedKmh: 42,
      headingDeg: 90,
      status: "available",
      vehicleClass: "sedan",
    });

    const afterIntel = (await (
      await fetch(`${gw.url}/api/telemetry/point?lat=-23.5614&lng=-46.6559&radiusRings=3`)
    ).json()) as {
      nearbyVehiclesInH3Disk: number;
      passedTodayInH3Disk: number;
      avgSpeedKmhInH3Disk: number | null;
      trafficLevel: string;
      corridor: unknown;
    };
    expect(afterIntel.nearbyVehiclesInH3Disk).toBe(1);
    expect(afterIntel.passedTodayInH3Disk).toBe(1);
    expect(afterIntel.avgSpeedKmhInH3Disk).toBe(42);
    expect(afterIntel.trafficLevel).toBe("fluido");
    expect(afterIntel.corridor).toBeNull();

    const toggleRes = await fetch(`${gw.url}/api/telemetry/sim/toggle`, { method: "POST" });
    expect(toggleRes.status).toBe(403);
  });

  it("enforces HttpOnly cookie sessions, strict 403 cross-driver tenant isolation, Pix privacy and São Paulo A2A booking", async () => {
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir: createTmpDataDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // 1. Register Synthetic Driver Alpha (São Paulo capital) with private Pix key
    const regA = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Driver Alpha SP",
        email: "driver-alpha@example.com",
        password: "SyntheticPassword#2026A",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pricePerKmCents: 350,
        minFareCents: 3000,
        operatingCostPerKmCents: 110,
        minNetPerKmCents: 190,
        pixKey: "pix-synthetic-alpha-001@example.com",
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        rememberMe: true,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regA.status).toBe(201);
    const setCookieA = regA.headers.get("set-cookie");
    expect(setCookieA).toContain("openride_session=");
    expect(setCookieA).toContain("HttpOnly");
    expect(setCookieA).toContain("SameSite=Lax");
    const cookieA = extractSessionCookiePair(setCookieA);
    const bodyA = (await regA.json()) as { driver: { driverId: string } };
    const driverAId = bodyA.driver.driverId;

    // 2. Register Synthetic Driver Beta (São Paulo capital) with another private Pix key
    const regB = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Driver Beta SP",
        email: "driver-beta@example.com",
        password: "SyntheticPassword#2026B",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "suv",
        baseLocation: { lat: -23.6261, lng: -46.6564 },
        pixKey: "pix-synthetic-beta-002@example.com",
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regB.status).toBe(201);
    const bodyB = (await regB.json()) as { driver: { driverId: string } };
    const driverBId = bodyB.driver.driverId;
    expect(driverAId).not.toBe(driverBId);

    // 3. Public discovery & Federated Directory must NEVER leak private Pix keys or emails
    const pubDriversText = await (await fetch(`${gw.url}/api/public/drivers`)).text();
    const dirText = await (await fetch(`${gw.url}/api/directory/discover`)).text();
    for (const raw of [pubDriversText, dirText]) {
      expect(raw).not.toContain("pix-synthetic-alpha-001");
      expect(raw).not.toContain("pix-synthetic-beta-002");
      expect(raw).not.toContain("driver-alpha@example.com");
      expect(raw).not.toContain("driver-beta@example.com");
    }

    // 4. Unauthenticated /api/me/dashboard is rejected with 401
    const unauthMe = await fetch(`${gw.url}/api/me/dashboard`);
    expect(unauthMe.status).toBe(401);

    // 5. Driver Alpha accesses own dashboard & updates own policy via /api/me/* (200 OK)
    const ownDash = await fetch(`${gw.url}/api/me/dashboard`, {
      headers: { Cookie: cookieA },
    });
    expect(ownDash.status).toBe(200);
    const ownDashJson = (await ownDash.json()) as {
      driverId: string;
      hasPixKeyConfigured: boolean;
      policy: { minFareCents: number };
    };
    expect(ownDashJson.driverId).toBe(driverAId);
    expect(ownDashJson.hasPixKeyConfigured).toBe(true);

    const ownPolicyUpdate = await fetch(`${gw.url}/api/me/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({ minFareCents: 3600 }),
    });
    expect(ownPolicyUpdate.status).toBe(200);

    // 6. STRICT TENANT ISOLATION: Driver Alpha attempting to view or edit Driver Beta MUST receive 403 Forbidden!
    const crossRead = await fetch(`${gw.url}/api/driver/${driverBId}/dashboard`, {
      headers: { Cookie: cookieA },
    });
    expect(crossRead.status).toBe(403);

    const crossWrite = await fetch(`${gw.url}/api/driver/${driverBId}/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({ minFareCents: 99900 }),
    });
    expect(crossWrite.status).toBe(403);

    // 7. Natural-language São Paulo capital intent (Avenida Paulista -> Aeroporto de Congonhas) + Real A2A Quote + AP2 Confirm + Pix BR Code
    const futureDateYmd = new Date(Date.now() + 7 * 86_400_000).toISOString().slice(0, 10);
    const parseRes = await fetch(`${gw.url}/api/public/parse-intent`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: `De Avenida Paulista para Aeroporto de Congonhas ${futureDateYmd} às 08h15`,
      }),
    });
    expect(parseRes.status).toBe(200);
    const parsed = (await parseRes.json()) as {
      ok: boolean;
      tokensUsed: number;
      pickup: { lat: number; lng: number; zoneLabel: string };
      dropoff: { lat: number; lng: number; zoneLabel: string };
      scheduledAtIso: string;
    };
    expect(parsed.ok).toBe(true);
    expect(parsed.tokensUsed).toBe(0);
    expect(parsed.pickup.zoneLabel).toContain("Paulista");
    expect(parsed.dropoff.zoneLabel).toContain("Congonhas");

    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: driverAId,
        passengerId: "pax-synthetic-sp-01",
        // Regression check: long OSM display_name (>120 chars) must be cleanly normalized without Zod failure
        pickup: {
          ...parsed.pickup,
          zoneLabel: `${parsed.pickup.zoneLabel}, Região Imediata de São Paulo, Região Metropolitana de São Paulo, Região Geográfica Intermediária de São Paulo, Estado de São Paulo, Região Sudeste, Brasil`,
        },
        dropoff: parsed.dropoff,
        scheduledAtIso: parsed.scheduledAtIso,
        allowHandoff: false,
      }),
    });
    expect(quoteRes.status).toBe(200);
    const quoteBody = (await quoteRes.json()) as {
      guestPassengerId?: string;
      response: { kind: string; quoteId: string; providerDriverId: string; fareCents: number };
    };
    expect(quoteBody.response.kind).toBe("openride.quote_offer");
    expect(quoteBody.response.providerDriverId).toBe(driverAId);
    expect(quoteBody.response.fareCents).toBeGreaterThanOrEqual(3600);

    const confirmRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: quoteBody.response.quoteId,
        passengerId: quoteBody.guestPassengerId,
        paymentMethod: "pix_direct",
      }),
    });
    expect(confirmRes.status).toBe(200);
    const confirmBody = (await confirmRes.json()) as {
      response: {
        kind: string;
        mandateVerification?: { verified: boolean };
        paymentSettlement: { platformFeeCents: number; pixPayload?: string };
      };
    };
    expect(confirmBody.response.kind).toBe("openride.booking_receipt");
    expect(confirmBody.response.mandateVerification?.verified).toBe(true);
    expect(confirmBody.response.paymentSettlement.platformFeeCents).toBe(0);
    expect(confirmBody.response.paymentSettlement.pixPayload).toContain(
      "pix-synthetic-alpha-001@example.com",
    );
    expect(verifyPixBrCodeCrc(confirmBody.response.paymentSettlement.pixPayload!)).toBe(true);

    // 7B. Route preview endpoint returns valid polyline coordinates & rejects invalid coords
    const badPreview = await fetch(`${gw.url}/api/public/route-preview?fromLat=999&fromLng=0&toLat=0&toLng=0`);
    expect(badPreview.status).toBe(400);

    const previewRes = await fetch(
      `${gw.url}/api/public/route-preview?fromLat=${parsed.pickup.lat}&fromLng=${parsed.pickup.lng}&toLat=${parsed.dropoff.lat}&toLng=${parsed.dropoff.lng}`,
    );
    expect(previewRes.status).toBe(200);
    const previewJson = (await previewRes.json()) as {
      ok: boolean;
      distanceKm: number;
      durationMin: number;
      coordinates: Array<[number, number]>;
    };
    expect(previewJson.ok).toBe(true);
    expect(previewJson.distanceKm).toBeGreaterThan(1);
    expect(previewJson.coordinates.length).toBeGreaterThanOrEqual(2);

    // 8. Logout revokes session in SQLite immediately + Re-login validates scrypt password
    const logoutRes = await fetch(`${gw.url}/api/auth/logout`, {
      method: "POST",
      headers: { Cookie: cookieA },
    });
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get("set-cookie")).toContain("Max-Age=0");

    const afterLogout = await fetch(`${gw.url}/api/me/dashboard`, {
      headers: { Cookie: cookieA },
    });
    expect(afterLogout.status).toBe(401);

    const badLogin = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "driver-alpha@example.com",
        password: "WrongPassword123",
      }),
    });
    expect(badLogin.status).toBe(401);

    const goodLogin = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "driver-alpha@example.com",
        password: "SyntheticPassword#2026A",
        rememberMe: true,
      }),
    });
    expect(goodLogin.status).toBe(200);
    const freshCookie = extractSessionCookiePair(goodLogin.headers.get("set-cookie"));
    const dashAgain = await fetch(`${gw.url}/api/me/dashboard`, {
      headers: { Cookie: freshCookie },
    });
    expect(dashAgain.status).toBe(200);
  });
});
