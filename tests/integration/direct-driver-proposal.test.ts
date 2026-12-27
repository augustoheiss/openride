import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w9-direct-"));
  tempDirs.push(dir);
  return dir;
}

function cookiePair(setCookie: string | null): string {
  if (!setCookie) throw new Error("Missing Set-Cookie");
  return setCookie.split(";")[0]!.trim();
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Onda 9.2 — Link Público Permanente (/book/:driverId) & Proposta Direta Exclusiva", () => {
  it("resolves canonical publicBookingUrl, exposes honest pending/active driver status, isolates direct_only proposals, and supports decline -> promote-open", async () => {
    const dataDir = createTmpDir();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      reviewerPassword: "strong-reviewer-pass-w9",
      publicBaseUrl: "https://openride.example.com",
      port: 0,
      dataDir,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // Register Driver A and Driver B
    const register = async (email: string, displayName: string) => {
      const r = await fetch(`${gw.url}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          password: "PasswordSegura123!",
          displayName,
          city: "São Paulo",
          state: "SP",
          baseLocation: { lat: -23.5614, lng: -46.6559 },
          termsAccepted: true,
          vehicleModel: "Toyota Corolla",
          vehicleColor: "Prata",
          vehiclePlate: "ABC1D23",
        }),
      });
      expect(r.status).toBe(201);
      const cookie = cookiePair(r.headers.get("set-cookie"));
      const body = (await r.json()) as {
        driver: { driverId: string; publicBookingUrl: string };
      };
      return { driverId: body.driver.driverId, publicBookingUrl: body.driver.publicBookingUrl, cookie };
    };

    const drvA = await register("direct-a@example.com", "Motorista A Exclusivo");
    const drvB = await register("direct-b@example.com", "Motorista B Rede");

    // Permanent publicBookingUrl uses server publicBaseUrl, NOT localhost:port!
    expect(drvA.publicBookingUrl).toBe(`https://openride.example.com/book/${drvA.driverId}`);

    // Before KYC approval, /api/public/drivers/:id/status returns pending_verification cleanly
    const pendingSt = (await (
      await fetch(`${gw.url}/api/public/drivers/${drvA.driverId}/status`)
    ).json()) as { status: string; displayName: string };
    expect(pendingSt.status).toBe("pending_verification");
    expect(pendingSt.displayName).toBe("Motorista A Exclusivo");

    // Dashboard also exposes canonical publicBookingUrl
    const dashA = (await (
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: drvA.cookie } })
    ).json()) as { publicBookingUrl: string; agentActive: boolean };
    expect(dashA.publicBookingUrl).toBe(`https://openride.example.com/book/${drvA.driverId}`);
    expect(dashA.agentActive).toBe(false);

    // Upload mandatory CNH+EAR & CRLV-e docs and approve both drivers via reviewer
    const syntheticPdfB64 = Buffer.from("%PDF-1.4\n1 0 obj\n(DIRECT_DOC)\nendobj\n%%EOF", "utf-8").toString("base64");
    for (const d of [drvA, drvB]) {
      for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
        const up = await fetch(`${gw.url}/api/me/verification/documents`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: d.cookie },
          body: JSON.stringify({ kind, dataBase64: syntheticPdfB64 }),
        });
        expect(up.status).toBe(201);
      }
    }
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-reviewer-pass-w9" }),
    });
    const revCookie = cookiePair(revLogin.headers.get("set-cookie"));
    for (const id of [drvA.driverId, drvB.driverId]) {
      const appRes = await fetch(`${gw.url}/api/admin/verifications/${id}/decision`, {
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
      expect(appRes.status).toBe(200);
    }

    // After approval, status is active with permanent link
    const activeSt = (await (
      await fetch(`${gw.url}/api/public/drivers/${drvA.driverId}/status`)
    ).json()) as { status: string; publicBookingUrl: string };
    expect(activeSt.status).toBe("active");
    expect(activeSt.publicBookingUrl).toBe(`https://openride.example.com/book/${drvA.driverId}`);

    // 1. Passenger sends EXCLUSIVE proposal ONLY to Driver A
    const propRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_direct_only_1",
        passengerName: "Cliente Fiel",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: new Date(Date.now() + 45 * 60_000).toISOString(),
        minPriceCents: 4000,
        maxPriceCents: 5500,
        visibility: "direct_only",
        targetDriverId: drvA.driverId,
      }),
    });
    expect(propRes.status).toBe(201);
    const propData = (await propRes.json()) as {
      request: { requestId: string; visibility: string; targetDriverId: string };
      passengerToken: string;
    };
    expect(propData.request.visibility).toBe("direct_only");
    expect(propData.request.targetDriverId).toBe(drvA.driverId);

    // Driver A sees it in /api/me/open-requests; Driver B MUST NOT see it!
    const boardA = (await (
      await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drvA.cookie } })
    ).json()) as { openRequests: Array<{ requestId: string; visibility: string }> };
    expect(boardA.openRequests.some((r) => r.requestId === propData.request.requestId)).toBe(true);

    const boardB = (await (
      await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drvB.cookie } })
    ).json()) as { openRequests: Array<{ requestId: string }> };
    expect(boardB.openRequests.some((r) => r.requestId === propData.request.requestId)).toBe(false);

    // Even if Driver B guesses requestId, accept MUST be blocked with 403 FORBIDDEN_DIRECT_TARGET!
    const hijackAttempt = await fetch(
      `${gw.url}/api/me/open-requests/${propData.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvB.cookie },
        body: JSON.stringify({ acceptedFareCents: 5000 }),
      },
    );
    expect(hijackAttempt.status).toBe(403);

    // Driver A declines the exclusive proposal -> status becomes DECLINED
    const decRes = await fetch(
      `${gw.url}/api/me/open-requests/${propData.request.requestId}/decline`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
        body: JSON.stringify({ reason: "Estou em manutenção agora." }),
      },
    );
    expect(decRes.status).toBe(200);
    const decJson = (await decRes.json()) as { request: { status: string; declinedReason: string } };
    expect(decJson.request.status).toBe("DECLINED");
    expect(decJson.request.declinedReason).toContain("manutenção");

    // Passenger promotes the declined proposal to the open verified-driver board
    const promRes = await fetch(
      `${gw.url}/api/public/open-requests/${propData.request.requestId}/promote-open`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: propData.passengerToken }),
      },
    );
    expect(promRes.status).toBe(200);
    const promJson = (await promRes.json()) as { request: { status: string; visibility: string } };
    expect(promJson.request.status).toBe("OPEN");
    expect(promJson.request.visibility).toBe("open");

    // Now Driver B sees it and accepts it cleanly!
    const boardBAfter = (await (
      await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drvB.cookie } })
    ).json()) as { openRequests: Array<{ requestId: string }> };
    expect(boardBAfter.openRequests.some((r) => r.requestId === propData.request.requestId)).toBe(
      true,
    );

    const acceptB = await fetch(
      `${gw.url}/api/me/open-requests/${propData.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvB.cookie },
        body: JSON.stringify({ acceptedFareCents: 4800 }),
      },
    );
    expect(acceptB.status).toBe(200);
  });

  it("infers real HTTPS public domain behind reverse proxy (Host + X-Forwarded-Proto) when OPENRIDE_PUBLIC_BASE_URL is unset", async () => {
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      trustProxy: 1,
      port: 0,
      dataDir: createTmpDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // Simulate Caddy / Nginx reverse proxy forwarding public domain openride.network
    const cfgRes = await fetch(`${gw.url}/api/public/config`, {
      headers: {
        "X-Forwarded-Host": "openride.network",
        "X-Forwarded-Proto": "https",
      },
    });
    expect(cfgRes.status).toBe(200);
    const cfg = (await cfgRes.json()) as { publicBaseUrl: string };
    expect(cfg.publicBaseUrl).toBe("https://openride.network");
  });

  it("allows drivers to customize their editable public slug (/book/:slug), blocks reserved/duplicate slugs, and keeps original /book/:driverId working", async () => {
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      publicBaseUrl: "https://openride.network",
      port: 0,
      dataDir: createTmpDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    const registerDriver = async (email: string, displayName: string) => {
      const r = await fetch(`${gw.url}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          password: "PasswordSegura123!",
          displayName,
          city: "São Paulo",
          state: "SP",
          baseLocation: { lat: -23.5614, lng: -46.6559 },
          termsAccepted: true,
          vehicleModel: "Toyota Corolla",
          vehicleColor: "Prata",
          vehiclePlate: "ABC1D23",
        }),
      });
      expect(r.status).toBe(201);
      const cookie = cookiePair(r.headers.get("set-cookie"));
      const body = (await r.json()) as { driver: { driverId: string } };
      return { cookie, driverId: body.driver.driverId };
    };

    const drvA = await registerDriver("slug-a@example.com", "Carlos Executivo");
    const drvB = await registerDriver("slug-b@example.com", "Bruno Executivo");

    // Reserved slug rejected (400)
    const reservedRes = await fetch(`${gw.url}/api/me/public-link`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ publicSlug: "admin" }),
    });
    expect(reservedRes.status).toBe(400);

    // Valid slug normalized cleanly ("Carlos SP!" -> "carlos-sp")
    const setRes = await fetch(`${gw.url}/api/me/public-link`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ publicSlug: "Carlos SP!" }),
    });
    expect(setRes.status).toBe(200);
    const setJson = (await setRes.json()) as { publicSlug: string; publicBookingUrl: string };
    expect(setJson.publicSlug).toBe("carlos-sp");
    expect(setJson.publicBookingUrl).toBe("https://openride.network/book/carlos-sp");

    // Duplicate slug by driver B rejected (409)
    const dupRes = await fetch(`${gw.url}/api/me/public-link`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvB.cookie },
      body: JSON.stringify({ publicSlug: "carlos-sp" }),
    });
    expect(dupRes.status).toBe(409);

    // Both /book/carlos-sp AND original /book/<driverId> resolve to driver A!
    const stBySlug = (await (
      await fetch(`${gw.url}/api/public/drivers/carlos-sp/status`)
    ).json()) as { status: string; driverId: string; publicSlug: string; publicBookingUrl: string };
    expect(stBySlug.status).toBe("active");
    expect(stBySlug.driverId).toBe(drvA.driverId);
    expect(stBySlug.publicSlug).toBe("carlos-sp");
    expect(stBySlug.publicBookingUrl).toBe("https://openride.network/book/carlos-sp");

    const stById = (await (
      await fetch(`${gw.url}/api/public/drivers/${drvA.driverId}/status`)
    ).json()) as { status: string; driverId: string };
    expect(stById.status).toBe("active");
    expect(stById.driverId).toBe(drvA.driverId);

    // Direct proposal using custom slug as targetDriverId works seamlessly
    const propRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_slug_1",
        passengerName: "Cliente Slug",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: new Date(Date.now() + 20 * 60_000).toISOString(),
        minPriceCents: 4500,
        maxPriceCents: 6000,
        visibility: "direct_only",
        targetDriverId: "carlos-sp",
      }),
    });
    expect(propRes.status).toBe(201);
    const propJson = (await propRes.json()) as { request: { targetDriverId: string } };
    expect(propJson.request.targetDriverId).toBe(drvA.driverId);

    // Clearing slug reverts cleanly to default /book/<driverId>
    const resetRes = await fetch(`${gw.url}/api/me/public-link`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ publicSlug: null }),
    });
    expect(resetRes.status).toBe(200);
    const resetJson = (await resetRes.json()) as { publicSlug: string | null; publicBookingUrl: string };
    expect(resetJson.publicSlug).toBeNull();
    expect(resetJson.publicBookingUrl).toBe(`https://openride.network/book/${drvA.driverId}`);
  });
});
