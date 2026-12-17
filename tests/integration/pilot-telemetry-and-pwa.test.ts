import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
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

describe("Onda 3 Fatia 3.3 — Live Map Telemetry, Federated Directory, PWA & AP2 Booking Flow", () => {
  it("serves PWA assets, local Leaflet bundle, telemetry snapshot/point APIs, directory discovery, and AP2-verified booking", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-o3-"));
    tempDirs.push(dir);

    const gw = await startPilotGateway({
      port: 0,
      dataDir: dir,
      adminToken: "o3-admin-secret",
      startFleetSimulator: false,
    });
    gateways.push(gw);

    // 1. PWA & local Leaflet assets (zero CDN required for Leaflet!)
    const [mapRes, manifestRes, swRes, leafletJsRes] = await Promise.all([
      fetch(`${gw.url}/map`),
      fetch(`${gw.url}/manifest.webmanifest`),
      fetch(`${gw.url}/sw.js`),
      fetch(`${gw.url}/vendor/leaflet/leaflet.js`),
    ]);
    expect(mapRes.status).toBe(200);
    expect(manifestRes.status).toBe(200);
    expect(swRes.status).toBe(200);
    expect(leafletJsRes.status).toBe(200);

    // 2. Directory auto-registered all 3 local A2A drivers and blocks SSRF registration
    const discRes = await fetch(`${gw.url}/api/directory/discover?city=Curitiba`);
    expect(discRes.status).toBe(200);
    const discJson = (await discRes.json()) as { agents: Array<{ driverId: string }> };
    expect(discJson.agents.map((a) => a.driverId).sort()).toEqual([
      "driver-alfa",
      "driver-beta",
      "driver-gamma",
    ]);

    const ssrfRes = await fetch(`${gw.url}/api/directory/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "http://169.254.169.254/latest/meta-data" }),
    });
    expect(ssrfRes.status).toBe(403);

    // 3. Telemetry ping -> road corridor X-Ray intelligence
    const pingRes = await fetch(`${gw.url}/api/telemetry/ping`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ephemeralId: "eph-o3-test-1",
        lat: -25.4798,
        lng: -49.2226,
        speedKmh: 52,
        headingDeg: 142,
        status: "available",
      }),
    });
    expect(pingRes.status).toBe(200);

    const pointRes = await fetch(
      `${gw.url}/api/telemetry/point?lat=-25.4798&lng=-49.2226&heading=142`,
    );
    expect(pointRes.status).toBe(200);
    const pointJson = (await pointRes.json()) as {
      corridor: { id: string; activeNow: number; passedToday: number } | null;
      nearbyVehiclesInH3Disk: number;
    };
    expect(pointJson.corridor?.id).toBe("av-das-torres-aeroporto");
    expect(pointJson.corridor?.activeNow).toBe(1);
    expect(pointJson.corridor?.passedToday).toBeGreaterThanOrEqual(1);
    expect(pointJson.nearbyVehiclesInH3Disk).toBeGreaterThanOrEqual(1);

    // 4. Public quote increments H3 demand and public confirm emits verified AP2 Ed25519 mandate in receipt
    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: "driver-beta",
        passengerId: "pax-o3",
        pickup: { lat: -25.4368, lng: -49.2596, zoneLabel: "Centro" },
        dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
        scheduledAtIso: "2026-12-19T14:00:00Z",
        allowHandoff: false,
      }),
    });
    expect(quoteRes.status).toBe(200);
    const quoteBody = (await quoteRes.json()) as {
      guestPassengerId?: string;
      response: { quoteId: string };
    };

    const snapAfterQuote = (await (
      await fetch(`${gw.url}/api/telemetry/snapshot`)
    ).json()) as { totals: { quoteDemandLastHour: number } };
    expect(snapAfterQuote.totals.quoteDemandLastHour).toBeGreaterThanOrEqual(1);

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
        mandateVerification?: { verified: boolean; protocol: string; mandateHash: string };
      };
    };
    expect(confirmBody.response.kind).toBe("openride.booking_receipt");
    expect(confirmBody.response.mandateVerification?.verified).toBe(true);
    expect(confirmBody.response.mandateVerification?.protocol).toBe("ap2-openride-v1");
    expect(confirmBody.response.mandateVerification?.mandateHash).toMatch(/^[a-f0-9]{64}$/);
  });
});
