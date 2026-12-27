import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";
import type { EmailAlertNotifierPort } from "../../apps/pilot-gateway/src/email-alerts.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

const MINIMAL_PDF_B64 = Buffer.from(
  "%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n",
  "utf8",
).toString("base64");

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w33-vehicle-"));
  tempDirs.push(dir);
  return dir;
}

function cookiePair(setCookieHeader: string | null, name: string): string {
  if (!setCookieHeader) return "";
  const m = new RegExp(`${name}=([^;]+)`).exec(setCookieHeader);
  return m ? `${name}=${m[1]}` : "";
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 33 — Mandatory Vehicle Readiness Gate, Legacy Driver Warning & Zero-Leak Privacy", () => {
  it("blocks quoting/booking/mural for approved drivers without plate/model/color, exposes mandatory dashboard readiness, unlocks on PUT /api/me/vehicle, keeps vehicle private from AgentID/public cards, and reveals on direct booking & open-ride acceptance", async () => {
    const sentEmails: Array<{ to: string; subject: string; text: string }> = [];
    const mockEmailNotifier: EmailAlertNotifierPort = {
      providerName: "resend",
      async sendEmailAlert(input) {
        sentEmails.push({ to: input.toEmail, subject: input.subject, text: input.text });
        return { ok: true, provider: "resend", externalId: `msg_${sentEmails.length}` };
      },
    };

    const fakeNow = new Date("2026-12-26T15:00:00.000Z");
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: false,
      strictRideLifecycle: false,
      reviewerPassword: "StrongReviewerW33!2026",
      publicBaseUrl: "https://pilot.openride.dev",
      emailAlertNotifier: mockEmailNotifier,
      port: 0,
      dataDir: createTmpDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      now: () => fakeNow,
    });
    gateways.push(gw);

    // 1. Register driver WITHOUT vehicle details (simulates legacy/first driver who skipped vehicle info)
    const regRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Motorista Primeiro Piloto",
        email: "primeiro-w33@example.com",
        password: "DriverStrongPassword!2026",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "primeiro-w33@example.com",
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        termsAccepted: true,
      }),
    });
    expect(regRes.status).toBe(201);
    const driverCookie = cookiePair(regRes.headers.get("set-cookie"), "openride_session");
    const regJson = (await regRes.json()) as {
      agentActive: boolean;
      vehicleReadiness: { required: boolean; complete: boolean; missingFields: string[] };
      driver: { driverId: string };
    };
    const driverId = regJson.driver.driverId;
    expect(regJson.agentActive).toBe(false);
    expect(regJson.vehicleReadiness).toEqual({
      required: true,
      complete: false,
      missingFields: ["model", "color", "plate"],
    });

    // 2. Upload minimal KYC docs (no OCR vehicle extraction) and approve KYC via admin
    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      const up = await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({ kind, dataBase64: MINIMAL_PDF_B64 }),
      });
      expect(up.status).toBe(201);
    }

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "StrongReviewerW33!2026" }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = cookiePair(revLogin.headers.get("set-cookie"), "openride_reviewer_session");

    const queueRes = await fetch(`${gw.url}/api/admin/verifications`, {
      headers: { Cookie: revCookie },
    });
    expect(queueRes.status).toBe(200);
    const queueJson = (await queueRes.json()) as {
      queue: Array<{ driverId: string; vehicleReadiness?: { complete: boolean; missingFields: string[] } }>;
    };
    const qItem = queueJson.queue.find((q) => q.driverId === driverId);
    expect(qItem?.vehicleReadiness?.complete).toBe(false);
    expect(qItem?.vehicleReadiness?.missingFields).toEqual(["model", "color", "plate"]);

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
    const approveJson = (await approveRes.json()) as {
      agentActive: boolean;
      vehicleReadiness: { required: boolean; complete: boolean; missingFields: string[] };
      verification: { status: string };
    };
    expect(approveJson.verification.status).toBe("APPROVED");
    // KYC approved, yet agent MUST NOT be published without vehicle model/color/plate!
    expect(approveJson.agentActive).toBe(false);
    expect(approveJson.vehicleReadiness.complete).toBe(false);

    // Approval email warns driver to register vehicle info before receiving rides
    const approvalMail = sentEmails.find((e) => e.to === "primeiro-w33@example.com");
    expect(approvalMail?.text).toContain("placa do carro");

    // 3. Verify driver is NOT publicly available and CANNOT be quoted, directly proposed, or accept open rides
    const pubDriversBefore = (await (await fetch(`${gw.url}/api/public/drivers`)).json()) as {
      drivers: Array<{ driverId: string }>;
    };
    expect(pubDriversBefore.drivers.some((d) => d.driverId === driverId)).toBe(false);

    const dirBefore = (await (await fetch(`${gw.url}/api/directory/discover`)).json()) as {
      agents: Array<{ driverId: string }>;
    };
    expect(dirBefore.agents.some((a) => a.driverId === driverId)).toBe(false);

    const cardBefore = await fetch(`${gw.url}/a2a/${driverId}/.well-known/agent-card.json`);
    expect(cardBefore.status).toBe(404);

    const statusPendingVeh = (await (
      await fetch(`${gw.url}/api/public/drivers/${driverId}/status`)
    ).json()) as { status: string; message: string };
    expect(statusPendingVeh.status).toBe("pending_vehicle");
    expect(statusPendingVeh.message).toContain("placa");

    const quoteBlocked = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista, São Paulo" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto de Congonhas (CGH)" },
        scheduledAtIso: "2026-12-27T14:00:00.000Z",
      }),
    });
    expect(quoteBlocked.status).toBe(403);
    const quoteBlockedJson = (await quoteBlocked.json()) as { code: string; missingVehicleFields: string[] };
    expect(quoteBlockedJson.code).toBe("DRIVER_VEHICLE_INCOMPLETE");
    expect(quoteBlockedJson.missingVehicleFields).toEqual(["model", "color", "plate"]);

    const directPropBlocked = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Cliente Direto",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2026-12-27T15:00:00.000Z",
        minPriceCents: 4000,
        maxPriceCents: 6000,
        visibility: "direct_only",
        targetDriverId: driverId,
      }),
    });
    expect(directPropBlocked.status).toBe(403);
    expect(((await directPropBlocked.json()) as { code: string }).code).toBe("DRIVER_VEHICLE_INCOMPLETE");

    // Publish an open ride from passenger & verify vehicle-incomplete driver is blocked from mural/accept/GPS
    const openCreate = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Cliente Avulso",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Bela Vista, São Paulo" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Parque Ibirapuera, São Paulo" },
        scheduledAtIso: "2026-12-27T18:00:00.000Z",
        minPriceCents: 3500,
        maxPriceCents: 5500,
      }),
    });
    expect(openCreate.status).toBe(201);
    const openCreateJson = (await openCreate.json()) as {
      passengerToken: string;
      request: { requestId: string };
    };

    const muralBlocked = await fetch(`${gw.url}/api/me/open-requests`, {
      headers: { Cookie: driverCookie },
    });
    expect(muralBlocked.status).toBe(403);
    expect(((await muralBlocked.json()) as { code: string }).code).toBe("DRIVER_VEHICLE_INCOMPLETE");

    const acceptBlocked = await fetch(
      `${gw.url}/api/me/open-requests/${openCreateJson.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({ acceptedFareCents: 4500 }),
      },
    );
    expect(acceptBlocked.status).toBe(403);
    expect(((await acceptBlocked.json()) as { code: string }).code).toBe("DRIVER_VEHICLE_INCOMPLETE");

    const gpsBlocked = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ lat: -23.5614, lng: -46.6559 }),
    });
    expect(gpsBlocked.status).toBe(403);
    expect(((await gpsBlocked.json()) as { code: string }).code).toBe("DRIVER_VEHICLE_INCOMPLETE");

    // Dashboard reports mandatory vehicleReadiness so driver sees the banner
    const dashBefore = (await (
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: driverCookie } })
    ).json()) as {
      agentActive: boolean;
      verification: { status: string };
      vehicleReadiness: { required: boolean; complete: boolean; missingFields: string[] };
    };
    expect(dashBefore.agentActive).toBe(false);
    expect(dashBefore.verification.status).toBe("APPROVED");
    expect(dashBefore.vehicleReadiness).toEqual({
      required: true,
      complete: false,
      missingFields: ["model", "color", "plate"],
    });

    // Reject saving empty mandatory fields via PUT /api/me/vehicle
    const emptySave = await fetch(`${gw.url}/api/me/vehicle`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ model: "Fiat Cronos", color: "Cinza", plate: "" }),
    });
    expect(emptySave.status).toBe(422);
    expect(((await emptySave.json()) as { code: string }).code).toBe("VEHICLE_REQUIRED_FIELDS");

    // 4. Driver fills mandatory model, color & plate -> immediately becomes ACTIVE!
    const saveVehRes = await fetch(`${gw.url}/api/me/vehicle`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({
        model: "Fiat Cronos Drive",
        color: "Cinza",
        plate: "SYN9K42",
        year: 2024,
      }),
    });
    expect(saveVehRes.status).toBe(200);
    const saveVehJson = (await saveVehRes.json()) as {
      agentActive: boolean;
      vehicleReadiness: { required: boolean; complete: boolean; missingFields: string[] };
      vehicle: { model: string; color: string; plate: string; year: number };
    };
    expect(saveVehJson.agentActive).toBe(true);
    expect(saveVehJson.vehicleReadiness).toEqual({
      required: true,
      complete: true,
      missingFields: [],
    });
    expect(saveVehJson.vehicle.plate).toBe("SYN9K42");

    // Attempting to wipe plate later is rejected with 422
    const wipePlate = await fetch(`${gw.url}/api/me/vehicle`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ plate: null }),
    });
    expect(wipePlate.status).toBe(422);

    // 5. ZERO-LEAK LGPD CHECK: Public endpoints & Agent ID / AgentCard MUST NEVER expose plate/model/color,
    //    while completedRidesCount IS allowed on public card!
    const sensitiveTokens = ["SYN9K42", "Fiat Cronos", "Cinza"];

    const agentCardText = await (
      await fetch(`${gw.url}/a2a/${driverId}/.well-known/agent-card.json`)
    ).text();
    for (const token of sensitiveTokens) {
      expect(agentCardText).not.toContain(token);
    }
    expect(agentCardText).toContain('"completedRidesCount":0');

    const directoryText = await (await fetch(`${gw.url}/api/directory/discover`)).text();
    for (const token of sensitiveTokens) {
      expect(directoryText).not.toContain(token);
    }
    expect(directoryText).toContain('"completedRidesCount":0');

    const pubDriversText = await (await fetch(`${gw.url}/api/public/drivers`)).text();
    for (const token of sensitiveTokens) {
      expect(pubDriversText).not.toContain(token);
    }
    expect(pubDriversText).toContain('"completedRidesCount":0');

    const pubStatusText = await (
      await fetch(`${gw.url}/api/public/drivers/${driverId}/status`)
    ).text();
    for (const token of sensitiveTokens) {
      expect(pubStatusText).not.toContain(token);
    }
    expect(pubStatusText).toContain('"status":"active"');
    expect(pubStatusText).toContain('"completedRidesCount":0');

    // Quote response (BEFORE confirming!) MUST also NOT expose plate/model/color
    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista, São Paulo" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto de Congonhas (CGH)" },
        scheduledAtIso: "2026-12-27T14:00:00.000Z",
      }),
    });
    expect(quoteRes.status).toBe(200);
    const quoteRaw = await quoteRes.text();
    for (const token of sensitiveTokens) {
      expect(quoteRaw).not.toContain(token);
    }
    const quoteJson = JSON.parse(quoteRaw) as {
      guestPassengerId: string;
      response: { kind: string; quoteId: string };
    };
    expect(quoteJson.response.kind).toBe("openride.quote_offer");

    // 6. POST-CONFIRMATION (DIRECT BOOKING): vehicle model, color, plate & completedRidesCount ARE revealed!
    const confirmRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: quoteJson.response.quoteId,
        passengerId: quoteJson.guestPassengerId,
      }),
    });
    expect(confirmRes.status).toBe(200);
    const confirmJson = (await confirmRes.json()) as {
      passengerCancelToken: string;
      driverVehicle: { model: string; color: string; plate: string; year: number };
      driverCompletedRidesCount: number;
      response: { bookingId: string };
    };
    expect(confirmJson.driverVehicle).toMatchObject({
      model: "Fiat Cronos Drive",
      color: "Cinza",
      plate: "SYN9K42",
      year: 2024,
    });
    expect(confirmJson.driverCompletedRidesCount).toBe(0);

    // Complete first ride -> completedRidesCount increments to 1 publicly & on next ride
    const completeRes = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(confirmJson.response.bookingId)}/complete`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({}),
      },
    );
    expect(completeRes.status).toBe(200);

    const statusAfterComplete = (await (
      await fetch(`${gw.url}/api/public/drivers/${driverId}/status`)
    ).json()) as { completedRidesCount: number };
    expect(statusAfterComplete.completedRidesCount).toBe(1);

    const cardAfterComplete = await (
      await fetch(`${gw.url}/a2a/${driverId}/.well-known/agent-card.json`)
    ).text();
    expect(cardAfterComplete).toContain('"completedRidesCount":1');
    expect(cardAfterComplete).not.toContain("SYN9K42");

    // 7. POST-CONFIRMATION (OPEN RIDE ACCEPTED BY DRIVER): reveals vehicle model, color, plate & completedRidesCount === 1!
    const acceptOk = await fetch(
      `${gw.url}/api/me/open-requests/${openCreateJson.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({ acceptedFareCents: 4500 }),
      },
    );
    expect(acceptOk.status).toBe(200);

    const pollOpen = (await (
      await fetch(
        `${gw.url}/api/public/open-requests/${openCreateJson.request.requestId}?token=${encodeURIComponent(openCreateJson.passengerToken)}`,
      )
    ).json()) as {
      request: { status: string };
      confirmedBooking: {
        driverVehicle: { model: string; color: string; plate: string; year: number };
        driverCompletedRidesCount: number;
      };
    };
    expect(pollOpen.request.status).toBe("CLAIMED");
    expect(pollOpen.confirmedBooking.driverVehicle).toMatchObject({
      model: "Fiat Cronos Drive",
      color: "Cinza",
      plate: "SYN9K42",
      year: 2024,
    });
    expect(pollOpen.confirmedBooking.driverCompletedRidesCount).toBe(1);
  });

  it("does NOT require vehicle plate for bicycle delivery agents and serves mandatory vehicle UI contracts on /cadastro, /meu-painel & /book", async () => {
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir: createTmpDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // Bicycle role does not require CRLV / license plate -> active immediately
    const bikeReg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Ciclista Entregas SP",
        email: "bike-w33@example.com",
        password: "BikeStrongPassword!2026",
        city: "São Paulo",
        state: "SP",
        primaryRole: "logistics.delivery.bicycle",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        hasEarDeclaration: false,
        hasAppInsuranceDeclaration: false,
        termsAccepted: true,
      }),
    });
    expect(bikeReg.status).toBe(201);
    const bikeJson = (await bikeReg.json()) as {
      agentActive: boolean;
      vehicleReadiness: { required: boolean; complete: boolean; missingFields: string[] };
    };
    expect(bikeJson.agentActive).toBe(true);
    expect(bikeJson.vehicleReadiness).toEqual({
      required: false,
      complete: true,
      missingFields: [],
    });

    // HTML UI contracts:
    // 1. /cadastro has vehicleModel, vehicleColor & vehiclePlate visible OUTSIDE optionalSetupDetails and required
    const cadastroHtml = await (await fetch(`${gw.url}/cadastro`)).text();
    const optIdx = cadastroHtml.indexOf('id="optionalSetupDetails"');
    const plateIdx = cadastroHtml.indexOf('id="vehiclePlate"');
    const modelIdx = cadastroHtml.indexOf('id="vehicleModel"');
    const colorIdx = cadastroHtml.indexOf('id="vehicleColor"');
    expect(optIdx).toBeGreaterThan(0);
    expect(plateIdx).toBeGreaterThan(0);
    expect(modelIdx).toBeLessThan(optIdx);
    expect(colorIdx).toBeLessThan(optIdx);
    expect(plateIdx).toBeLessThan(optIdx);
    expect(cadastroHtml).toContain('id="vehicleSectionWrap"');

    // 2. /meu-painel includes mandatory vehicle banner for already-registered drivers
    const driverHtml = await (await fetch(`${gw.url}/meu-painel`)).text();
    expect(driverHtml).toContain('id="vehicleRequiredBanner"');
    expect(driverHtml).toContain('id="vehicleReadinessPill"');
    expect(driverHtml).toContain('data-action="focusVehicleSettings"');

    // 3. /book includes pre-Pix boarding confirmation gate for vehicle/driver verification
    const bookHtml = await (await fetch(`${gw.url}/book`)).text();
    expect(bookHtml).toContain('id="pixBoardingGateWrap"');
    expect(bookHtml).toContain('id="pixBoardingConfirmCheck"');
    expect(bookHtml).toContain('id="pixPayloadRevealWrap"');
  });
});
