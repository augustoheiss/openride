import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-live-gps-"));
  tmpDirs.push(dir);
  return dir;
}

function extractCookie(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Onda 6 — GPS Ao Vivo Autenticado, Sincronização de Corrida Ativa & Anti-Spoofing", () => {
  it("enforces auth & KYC on /api/me/gps, strips spoofed bookableDriverId on public pings, syncs active rides and clears immediately on offline", async () => {
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      reviewerPassword: "strong-gps-reviewer-pass",
      port: 0,
      dataDir: createTempDir(),
      supportPix: null,
    });
    gateways.push(gw);

    // 1. Anonymous caller cannot push /api/me/gps
    const anonGps = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ lat: -23.5614, lng: -46.6559 }),
    });
    expect(anonGps.status).toBe(401);

    // 2. Register a real driver (starts PENDING_DOCUMENTS under requireKyc=true)
    const regRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "gps-driver-sp@example.com",
        password: "PasswordSegura123!",
        displayName: "Motorista GPS SP",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista" },
        pricePerKmCents: 360,
        minFareCents: 2500,
        operatingCostPerKmCents: 110,
        minNetPerKmCents: 180,
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regRes.status).toBe(201);
    const driverCookie = extractCookie(regRes.headers.get("set-cookie"));
    const regBody = (await regRes.json()) as { driver: { driverId: string } };
    const driverId = regBody.driver.driverId;

    // 3. Unverified driver is blocked from going online on /api/me/gps
    const blockedGps = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ lat: -23.5614, lng: -46.6559, speedKmh: 20 }),
    });
    expect(blockedGps.status).toBe(403);
    const blockedJson = (await blockedGps.json()) as { code: string };
    expect(blockedJson.code).toBe("DRIVER_NOT_VERIFIED");

    // 4. Anti-spoofing (Wave 14 SCALE-A2): public anonymous /api/telemetry/ping is strictly blocked (401) in real mode
    const spoofPing = await fetch(`${gw.url}/api/telemetry/ping`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ephemeralId: "spoof-attempt-01",
        lat: -23.5505,
        lng: -46.6333,
        speedKmh: 40,
        headingDeg: 90,
        status: "available",
        vehicleClass: "sedan",
        bookableDriverId: driverId,
      }),
    });
    expect(spoofPing.status).toBe(401);

    // 5. Upload mandatory CNH+EAR & CRLV-e docs and approve driver via reviewer console
    const syntheticPdfB64 = Buffer.from("%PDF-1.4\n1 0 obj\n(GPS_TEST_DOC)\nendobj\n%%EOF", "utf-8").toString("base64");
    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      const up = await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({ kind, dataBase64: syntheticPdfB64 }),
      });
      expect(up.status).toBe(201);
    }

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-gps-reviewer-pass" }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = extractCookie(revLogin.headers.get("set-cookie"));

    const approveRes = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: revCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        crlvConfirmed: true,
        appInsuranceConfirmed: true,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      }),
    });
    expect(approveRes.status).toBe(200);

    // 6. Approved driver goes online via /api/me/gps -> immediately appears in telemetry snapshot
    const onlineRes = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ lat: -23.5614, lng: -46.6559, speedKmh: 28, headingDeg: 180 }),
    });
    expect(onlineRes.status).toBe(200);
    const onlineJson = (await onlineRes.json()) as {
      ok: boolean;
      vehicle: { bookableDriverId: string; status: string };
      syncedActiveBookings: string[];
    };
    expect(onlineJson.ok).toBe(true);
    expect(onlineJson.vehicle.bookableDriverId).toBe(driverId);
    expect(onlineJson.vehicle.status).toBe("available");
    expect(onlineJson.syncedActiveBookings).toEqual([]);

    const snapOnline = (await (await fetch(`${gw.url}/api/telemetry/snapshot`)).json()) as {
      totals: { activeVehicles: number; availableVehicles: number };
      activeVehicles: Array<{ bookableDriverId?: string }>;
    };
    expect(snapOnline.totals.activeVehicles).toBe(1);
    expect(snapOnline.totals.availableVehicles).toBe(1);
    expect(snapOnline.activeVehicles[0]!.bookableDriverId).toBe(driverId);

    // 7. Create a confirmed ride, move it to EN_ROUTE_PICKUP, and verify /api/me/gps auto-syncs passenger tracking!
    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        passengerId: "pax_gps_sp",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto de Congonhas" },
        scheduledAtIso: new Date(Date.now() + 48 * 3600_000).toISOString(),
        allowHandoff: false,
      }),
    });
    expect(quoteRes.status).toBe(200);
    const quoteJson = (await quoteRes.json()) as {
      guestPassengerId?: string;
      response: { quoteId: string };
    };

    const confirmRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: quoteJson.response.quoteId,
        passengerId: quoteJson.guestPassengerId,
      }),
    });
    expect(confirmRes.status).toBe(200);
    const confirmJson = (await confirmRes.json()) as { response: { bookingId: string } };
    const bookingId = confirmJson.response.bookingId;

    const statusRes = await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ status: "EN_ROUTE_PICKUP" }),
    });
    expect(statusRes.status).toBe(200);

    const movedRes = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ lat: -23.588, lng: -46.656, speedKmh: 42 }),
    });
    expect(movedRes.status).toBe(200);
    const movedJson = (await movedRes.json()) as {
      vehicle: { status: string };
      syncedActiveBookings: string[];
    };
    expect(movedJson.vehicle.status).toBe("on_trip");
    expect(movedJson.syncedActiveBookings).toContain(bookingId);

    const dashRes = await fetch(`${gw.url}/api/me/dashboard`, {
      headers: { Cookie: driverCookie },
    });
    const dashJson = (await dashRes.json()) as {
      onlineState?: { online: boolean; onlineSinceIso?: string; lastLat?: number; lastLng?: number };
      trackings: Array<{ bookingId: string; driverLat: number; driverLng: number }>;
    };
    expect(dashJson.onlineState?.online).toBe(true);
    expect(dashJson.onlineState?.onlineSinceIso).toBeTruthy();
    expect(dashJson.onlineState?.lastLat).toBeCloseTo(-23.588, 3);
    expect(dashJson.onlineState?.lastLng).toBeCloseTo(-46.656, 3);

    const statusGpsRes = await fetch(`${gw.url}/api/me/gps/status`, {
      headers: { Cookie: driverCookie },
    });
    expect(statusGpsRes.status).toBe(200);
    const statusGpsJson = (await statusGpsRes.json()) as { online: boolean; lastLat?: number };
    expect(statusGpsJson.online).toBe(true);
    expect(statusGpsJson.lastLat).toBeCloseTo(-23.588, 3);

    const trk = dashJson.trackings.find((t) => t.bookingId === bookingId);
    expect(trk?.driverLat).toBeCloseTo(-23.588, 3);
    expect(trk?.driverLng).toBeCloseTo(-46.656, 3);

    // 8. Going offline removes the driver immediately from /map and clears persisted online state
    const offRes = await fetch(`${gw.url}/api/me/gps/offline`, {
      method: "POST",
      headers: { Cookie: driverCookie },
    });
    expect(offRes.status).toBe(200);
    const offJson = (await offRes.json()) as { online: boolean; removed: boolean };
    expect(offJson.online).toBe(false);
    expect(offJson.removed).toBe(true);

    const statusOfflineJson = (await (
      await fetch(`${gw.url}/api/me/gps/status`, { headers: { Cookie: driverCookie } })
    ).json()) as { online: boolean; lastLat?: number };
    expect(statusOfflineJson.online).toBe(false);
    expect(statusOfflineJson.lastLat).toBeUndefined();

    const snapOffline = (await (await fetch(`${gw.url}/api/telemetry/snapshot`)).json()) as {
      totals: { activeVehicles: number };
    };
    expect(snapOffline.totals.activeVehicles).toBe(0);
  });
});
