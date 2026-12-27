import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import {
  buildRideNavigationLinks,
  resolveDriverDispatchAnchor,
} from "../../apps/pilot-gateway/src/dispatch-matcher.js";
import {
  normalizeBrazilWhatsAppE164,
  type WhatsAppAlertNotifierPort,
  type WhatsAppAlertSendInput,
  type WhatsAppAlertSendResult,
} from "../../apps/pilot-gateway/src/whatsapp-alerts.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-wa-dispatch-"));
  tmpDirs.push(dir);
  return dir;
}

function extractCookie(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

async function waitFor<T>(predicate: () => T | undefined, timeoutMs = 2000): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = predicate();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error("Timed out waiting for async WhatsApp dispatch");
}

class RecordingWhatsAppNotifier implements WhatsAppAlertNotifierPort {
  readonly providerName = "meta_cloud" as const;
  readonly sent: WhatsAppAlertSendInput[] = [];

  async sendTextAlert(input: WhatsAppAlertSendInput): Promise<WhatsAppAlertSendResult> {
    this.sent.push(input);
    return {
      ok: true,
      provider: "meta_cloud",
      externalId: `wamid.test.${this.sent.length}`,
    };
  }
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Onda 8 — Alerta Automático WhatsApp por Raio, Destino Encadeado & Links Google Maps", () => {
  it("normalizes Brazilian WhatsApp numbers and builds both Google Maps links accurately", () => {
    expect(normalizeBrazilWhatsAppE164("(11) 99999-8888")).toBe("5511999998888");
    expect(normalizeBrazilWhatsAppE164("+55 11 98888-7777")).toBe("5511988887777");
    expect(normalizeBrazilWhatsAppE164("123")).toBeNull();

    const links = buildRideNavigationLinks(
      { lat: -23.5614, lng: -46.6559 },
      { lat: -23.6261, lng: -46.6564 },
    );
    expect(links.pickupNavigationUrl).toBe(
      "https://www.google.com/maps/dir/?api=1&destination=-23.561400,-46.655900&travelmode=driving",
    );
    expect(links.fullRouteUrl).toBe(
      "https://www.google.com/maps/dir/?api=1&origin=-23.561400,-46.655900&destination=-23.626100,-46.656400&travelmode=driving",
    );

    // Anchor priority: active_ride_dropoff > live_gps > base_location
    const activeDropoffAnchor = resolveDriverDispatchAnchor({
      baseLocation: { lat: -23.5505, lng: -46.6333, zoneLabel: "Centro" },
      liveGps: { lat: -23.5614, lng: -46.6559, updatedAtMs: 1_000_000 },
      activeRide: {
        bookingId: "bk_active_1",
        liveStatus: "IN_PROGRESS",
        dropoffLat: -23.4356,
        dropoffLng: -46.4731,
        dropoffLabel: "Aeroporto de Guarulhos",
      },
      allowBaseFallback: true,
      nowMs: 1_000_500,
    });
    expect(activeDropoffAnchor?.source).toBe("active_ride_dropoff");
    expect(activeDropoffAnchor?.lat).toBeCloseTo(-23.4356, 4);
  });

  it("dispatches radius alerts only to verified nearby drivers, chains from active ride dropoff, protects LGPD contact before claim, and sends 2 Google Maps links on accept & Pix confirmation", async () => {
    const notifier = new RecordingWhatsAppNotifier();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      reviewerPassword: "strong-wa-reviewer-pass",
      pixWebhookSecret: "strong-wa-pix-webhook-secret-32chars!",
      publicBaseUrl: "https://openride.example.com",
      whatsappAlertNotifier: notifier,
      port: 0,
      dataDir: createTempDir(),
      supportPix: null,
    });
    gateways.push(gw);

    // Register 3 drivers:
    // 1. Driver Near SP (Avenida Paulista) -> 10 km radius, verified
    // 2. Driver Far SP (Aeroporto de Guarulhos, ~22 km away from Paulista) -> 10 km radius, verified
    // 3. Driver Unverified SP (Avenida Paulista) -> 10 km radius, NOT verified (must NEVER receive alert!)
    const registerDriver = async (input: {
      email: string;
      displayName: string;
      lat: number;
      lng: number;
    }) => {
      const res = await fetch(`${gw.url}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: input.email,
          password: "PasswordSegura123!",
          displayName: input.displayName,
          city: "São Paulo",
          state: "SP",
          vehicleClass: "sedan",
          baseLocation: { lat: input.lat, lng: input.lng },
          pricePerKmCents: 350,
          minFareCents: 2500,
          operatingCostPerKmCents: 110,
          minNetPerKmCents: 180,
          pixKey: "00000000-0000-4000-8000-000000000088",
          hasEarDeclaration: true,
          hasAppInsuranceDeclaration: true,
          termsAccepted: true,
          vehicleModel: "Toyota Corolla",
          vehicleColor: "Prata",
          vehiclePlate: "ABC1D23",
        }),
      });
      expect(res.status).toBe(201);
      const cookie = extractCookie(res.headers.get("set-cookie"));
      const body = (await res.json()) as { driver: { driverId: string } };
      return { driverId: body.driver.driverId, cookie };
    };

    const near = await registerDriver({
      email: "near-wa@example.com",
      displayName: "Driver Near SP",
      lat: -23.5614,
      lng: -46.6559,
    });
    const far = await registerDriver({
      email: "far-wa@example.com",
      displayName: "Driver Far SP",
      lat: -23.4356,
      lng: -46.4731,
    });
    const unverified = await registerDriver({
      email: "unverified-wa@example.com",
      displayName: "Driver Pending SP",
      lat: -23.5614,
      lng: -46.6559,
    });

    // Save WhatsApp alert prefs for all 3 (10 km radius)
    const setPrefs = async (cookie: string, whatsapp: string, radiusKm = 10) => {
      const res = await fetch(`${gw.url}/api/me/alerts`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          whatsapp,
          alertRadiusKm: radiusKm,
          whatsappAlertsEnabled: true,
          alertFromBaseWhenOffline: true,
        }),
      });
      expect(res.status).toBe(200);
    };
    await setPrefs(near.cookie, "(11) 99111-0001", 10);
    await setPrefs(far.cookie, "(11) 99222-0002", 10);
    await setPrefs(unverified.cookie, "(11) 99333-0003", 10);

    // Upload mandatory CNH+EAR & CRLV-e docs and approve near & far (leave unverified PENDING_DOCUMENTS!)
    const syntheticPdfB64 = Buffer.from("%PDF-1.4\n1 0 obj\n(WA_DOC)\nendobj\n%%EOF", "utf-8").toString("base64");
    for (const drv of [near, far]) {
      for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
        const up = await fetch(`${gw.url}/api/me/verification/documents`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drv.cookie },
          body: JSON.stringify({ kind, dataBase64: syntheticPdfB64 }),
        });
        expect(up.status).toBe(201);
      }
    }
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-wa-reviewer-pass" }),
    });
    const revCookie = extractCookie(revLogin.headers.get("set-cookie"));
    for (const id of [near.driverId, far.driverId]) {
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

    // LGPD check: driver WhatsApp numbers NEVER leak in public discovery or hub AgentCard
    const discText = await (await fetch(`${gw.url}/api/directory/discover`)).text();
    expect(discText).not.toContain("991110001");
    expect(discText).not.toContain("992220002");

    const hubCardRes = await fetch(`${gw.url}/.well-known/agent-card.json`);
    expect(hubCardRes.status).toBe(200);

    // 1. Passenger creates open ride at Avenida Paulista -> Aeroporto de Congonhas
    const scheduledSoon = new Date(Date.now() + 25 * 60_000).toISOString();
    const openReq1Res = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_wa_1",
        passengerName: "Cliente Paulista",
        passengerContact: "(11) 98765-4321",
        pickup: { lat: -23.562, lng: -46.655, zoneLabel: "Avenida Paulista" },
        dropoff: { lat: -23.4356, lng: -46.4731, zoneLabel: "Aeroporto de Guarulhos" },
        scheduledAtIso: scheduledSoon,
        minPriceCents: 6000,
        maxPriceCents: 9500,
      }),
    });
    expect(openReq1Res.status).toBe(201);
    const openReq1 = (await openReq1Res.json()) as { request: { requestId: string } };

    // Only Driver Near SP should receive the WhatsApp alert (Far is >20km away; Pending is unverified!)
    await waitFor(() => notifier.sent.find((m) => m.toE164 === "5511991110001"));
    await new Promise((r) => setTimeout(r, 80));
    expect(notifier.sent.length).toBe(1);
    const alertMsg = notifier.sent[0]!;
    expect(alertMsg.toE164).toBe("5511991110001");
    expect(alertMsg.text).toContain("Avenida Paulista");
    expect(alertMsg.text).toContain(`https://openride.example.com/meu-painel?request=${openReq1.request.requestId}`);
    // LGPD: Passenger phone MUST NOT appear in broadcast alert before claim!
    expect(alertMsg.text).not.toContain("98765");

    // 2. Driver Near accepts the open ride -> receives BOTH Google Maps links + passenger contact in response AND WhatsApp!
    const acceptRes = await fetch(
      `${gw.url}/api/me/open-requests/${openReq1.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: near.cookie },
        body: JSON.stringify({ acceptedFareCents: 8500 }),
      },
    );
    expect(acceptRes.status).toBe(200);
    const acceptJson = (await acceptRes.json()) as {
      bookingId: string;
      navigationLinks: { pickupNavigationUrl: string; fullRouteUrl: string };
    };
    expect(acceptJson.navigationLinks.pickupNavigationUrl).toContain("destination=-23.562000,-46.655000");
    expect(acceptJson.navigationLinks.fullRouteUrl).toContain("origin=-23.562000,-46.655000");
    expect(acceptJson.navigationLinks.fullRouteUrl).toContain("destination=-23.435600,-46.473100");

    const confirmWa = await waitFor(() =>
      notifier.sent.find((m, idx) => idx >= 1 && m.toE164 === "5511991110001"),
    );
    expect(confirmWa.text).toContain("Corrida Confirmada");
    expect(confirmWa.text).toContain("(11) 98765-4321");
    expect(confirmWa.text).toContain(acceptJson.navigationLinks.pickupNavigationUrl);
    expect(confirmWa.text).toContain(acceptJson.navigationLinks.fullRouteUrl);

    // 3. Simulate Pix payment confirmation webhook -> driver receives "✅ Pix Confirmado" + BOTH Google Maps links!
    const pixHookRes = await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-secret": "strong-wa-pix-webhook-secret-32chars!",
      },
      body: JSON.stringify({
        driverId: near.driverId,
        bookingId: acceptJson.bookingId,
        endToEndId: "E123456782026121512000000000001",
        paidAmountCents: 8500,
      }),
    });
    expect(pixHookRes.status).toBe(200);

    const pixWa = await waitFor(() =>
      notifier.sent.find((m) => m.text.includes("Pix Confirmado")),
    );
    expect(pixWa.toE164).toBe("5511991110001");
    expect(pixWa.text).toContain(acceptJson.navigationLinks.pickupNavigationUrl);
    expect(pixWa.text).toContain(acceptJson.navigationLinks.fullRouteUrl);

    // 4. CHAINED DISPATCH TEST:
    // Move Driver Near's ride to IN_PROGRESS (delivering passenger to Aeroporto de Guarulhos -23.4356, -46.4731).
    // Even though Driver Near's base is Avenida Paulista (>20 km away!), a new open ride near Guarulhos
    // MUST match Driver Near using anchorSource = "active_ride_dropoff"!
    const startRideRes = await fetch(
      `${gw.url}/api/me/bookings/${acceptJson.bookingId}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: near.cookie },
        body: JSON.stringify({ status: "IN_PROGRESS" }),
      },
    );
    expect(startRideRes.status).toBe(200);

    // Remove cooldown for immediate chained test check via direct prefs update (0s cooldown only in unit/integration)
    gw.auth.upsertDriverAlertPrefs(near.driverId, {
      whatsappAlertsEnabled: true,
      alertRadiusKm: 10,
      minAlertCooldownSec: 0,
    });

    const scheduledAfterCurrent = new Date(Date.now() + 95 * 60_000).toISOString();
    const openReq2Res = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_wa_2",
        passengerName: "Cliente Guarulhos",
        pickup: { lat: -23.442, lng: -46.48, zoneLabel: "Região Aeroporto Guarulhos" },
        dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Centro São Paulo" },
        scheduledAtIso: scheduledAfterCurrent,
        minPriceCents: 7000,
        maxPriceCents: 11000,
      }),
    });
    expect(openReq2Res.status).toBe(201);
    const openReq2 = (await openReq2Res.json()) as { request: { requestId: string } };

    // Driver Near MUST receive chained alert anchored at his active ride's dropoff (Aeroporto de Guarulhos)!
    const chainedWa = await waitFor(() =>
      notifier.sent.find(
        (m) =>
          m.toE164 === "5511991110001" &&
          m.text.includes(openReq2.request.requestId),
      ),
    );
    expect(chainedWa.text).toContain("ponto de entrega atual (Aeroporto de Guarulhos)");

    const logs = gw.openRideBoard.listAlertsForRequest(openReq2.request.requestId);
    const nearLog = logs.find((l) => l.driverId === near.driverId);
    expect(nearLog?.anchorSource).toBe("active_ride_dropoff");
    expect(nearLog?.distanceKm).toBeLessThan(2);
    expect(nearLog?.deliveryStatus).toBe("sent");

    // Also verify GET /api/me/open-requests reports active_ride_dropoff anchor in the driver's board!
    const boardRes = await fetch(`${gw.url}/api/me/open-requests`, {
      headers: { Cookie: near.cookie },
    });
    const boardJson = (await boardRes.json()) as {
      anchor: { source: string };
      openRequests: Array<{ requestId: string; anchorSource: string; withinAlertRadius: boolean }>;
    };
    expect(boardJson.anchor.source).toBe("active_ride_dropoff");
    const item2 = boardJson.openRequests.find((x) => x.requestId === openReq2.request.requestId);
    expect(item2?.anchorSource).toBe("active_ride_dropoff");
    expect(item2?.withinAlertRadius).toBe(true);
  });
});
