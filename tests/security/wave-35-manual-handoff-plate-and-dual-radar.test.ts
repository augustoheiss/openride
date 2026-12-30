import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import {
  findOpenRidesWithinDriverRadius,
  matchDriversForOpenRide,
  resolveDriverDispatchAnchors,
} from "../../apps/pilot-gateway/src/dispatch-matcher.js";
import type { OpenRideRequestPublic } from "../../apps/pilot-gateway/src/open-ride-board.js";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function cookiePair(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

const FAKE_PDF_B64 = Buffer.from(
  "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n",
  "utf-8",
).toString("base64");

const SP_BASE = { lat: -23.5614, lng: -46.6559 };
const SP_NEAR = { lat: -23.575, lng: -46.648 };
const CURITIBA_CENTER = { lat: -25.4284, lng: -49.2733 };
const CURITIBA_NEAR = { lat: -25.442, lng: -49.265 };
const RIO_FAR = { lat: -22.9068, lng: -43.1729 };

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

async function registerAndApproveDriver(input: {
  gwUrl: string;
  revCookie: string;
  email: string;
  displayName: string;
  primaryRole?: string;
  serviceRoles?: string[];
  vehiclePlate?: string;
  vehicleModel?: string;
  vehicleColor?: string;
  baseLocation?: { lat: number; lng: number };
  city?: string;
  state?: string;
  towTruckCapabilities?: Record<string, unknown>;
  skipKyc?: boolean;
}): Promise<{ driverId: string; cookie: string }> {
  const reg = await fetch(`${input.gwUrl}/api/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      primaryRole: input.primaryRole ?? "mobility.passenger.private",
      serviceRoles: input.serviceRoles,
      towTruckCapabilities: input.towTruckCapabilities,
      displayName: input.displayName,
      email: input.email,
      password: "StrongPasswordW35!",
      city: input.city ?? "São Paulo",
      state: input.state ?? "SP",
      vehicleClass: input.primaryRole === "roadside.tow_truck" ? "van" : "sedan",
      baseLocation: input.baseLocation ?? SP_BASE,
      coverageZones: [input.city ?? "São Paulo"],
      pricePerKmCents: 350,
      minFareCents: 2500,
      operatingCostPerKmCents: 110,
      minNetPerKmCents: 120,
      pixKey: input.email,
      vehicleModel: input.vehicleModel,
      vehicleColor: input.vehicleColor,
      vehiclePlate: input.vehiclePlate,
      hasEarDeclaration: input.primaryRole !== "roadside.tow_truck" && input.primaryRole !== "mobility.carpool.cost_share",
      hasAppInsuranceDeclaration: input.primaryRole !== "roadside.tow_truck",
      termsAccepted: true,
    }),
  });
  expect(reg.status).toBe(201);
  const regJson = (await reg.json()) as { driver: { driverId: string } };
  const driverId = regJson.driver.driverId;
  const cookie = cookiePair(reg.headers.get("set-cookie"));

  if (!input.skipKyc) {
    const isEarRequired =
      input.primaryRole !== "roadside.tow_truck" &&
      input.primaryRole !== "mobility.carpool.cost_share";
    const u1 = await fetch(`${input.gwUrl}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ kind: "cnh_ear", dataBase64: FAKE_PDF_B64 }),
    });
    expect(u1.status).toBe(201);
    const u2 = await fetch(`${input.gwUrl}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ kind: "vehicle_crlv", dataBase64: FAKE_PDF_B64 }),
    });
    expect(u2.status).toBe(201);

    const approve = await fetch(
      `${input.gwUrl}/api/admin/verifications/${encodeURIComponent(driverId)}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: input.revCookie },
        body: JSON.stringify({
          decision: "APPROVED",
          earConfirmed: isEarRequired,
          crlvConfirmed: true,
          appInsuranceConfirmed: isEarRequired,
          cnhCategory: input.primaryRole === "roadside.tow_truck" ? "D" : "B",
          cnhExpiresAtIso: new Date(Date.now() + 365 * 86_400_000).toISOString(),
          crlvExerciseYear: 2026,
          crlvExpiresAtIso: new Date(Date.now() + 365 * 86_400_000).toISOString(),
          reviewerNote: "Aprovado teste W35",
        }),
      },
    );
    expect(approve.status).toBe(200);
  }

  return { driverId, cookie };
}

describe("Wave 35 — Manual Handoff, Encrypted Partner Contacts, Mandatory Plate & Dual Radar (Live GPS + Watch Center)", () => {
  it("W35-1 (Unit): Dual Radar evaluates Live GPS AND always-on Custom Central Point simultaneously, and keeps Watch Center active when offline", () => {
    const nowMs = Date.now();
    const anchorInputDual = {
      baseLocation: { ...SP_BASE, zoneLabel: "São Paulo" },
      liveGps: { ...SP_BASE, updatedAtMs: nowMs },
      watchCenter: {
        enabled: true,
        lat: CURITIBA_CENTER.lat,
        lng: CURITIBA_CENTER.lng,
        label: "Garagem Curitiba",
        radiusKm: 15,
      },
      allowBaseFallback: false,
      nowMs,
    };

    const anchors = resolveDriverDispatchAnchors(anchorInputDual, 10);
    expect(anchors.map((a) => a.source)).toEqual(["live_gps", "custom_center"]);
    expect(anchors[0]!.radiusKm).toBe(10);
    expect(anchors[1]!.radiusKm).toBe(15);

    const makeReq = (id: string, pickup: { lat: number; lng: number; zoneLabel: string }): OpenRideRequestPublic => ({
      requestId: id,
      passengerId: "guest_test",
      passengerName: "Passageiro Teste",
      hasContact: false,
      pickup,
      dropoff: { lat: pickup.lat + 0.02, lng: pickup.lng + 0.02, zoneLabel: "Destino" },
      estimatedDistanceKm: 4,
      estimatedDurationMin: 12,
      scheduledAtIso: new Date(nowMs + 3_600_000).toISOString(),
      estimatedEndAtIso: new Date(nowMs + 4_500_000).toISOString(),
      minPriceCents: 3000,
      maxPriceCents: 4500,
      status: "OPEN",
      createdAtIso: new Date(nowMs).toISOString(),
      expiresAtIso: new Date(nowMs + 7_200_000).toISOString(),
      updatedAtIso: new Date(nowMs).toISOString(),
    });

    const reqSp = makeReq("req-sp", { ...SP_NEAR, zoneLabel: "Paulista SP" });
    const reqCwb = makeReq("req-cwb", { ...CURITIBA_NEAR, zoneLabel: "Centro Curitiba" });
    const reqRio = makeReq("req-rio", { ...RIO_FAR, zoneLabel: "Centro Rio" });

    const found = findOpenRidesWithinDriverRadius(
      [reqSp, reqCwb, reqRio],
      { anchorInput: anchorInputDual, alertRadiusKm: 10, driverId: "drv-1" },
      nowMs,
    );
    expect(found.map((f) => f.request.requestId).sort()).toEqual(["req-cwb", "req-sp"]);
    expect(found.find((f) => f.request.requestId === "req-sp")?.anchor.source).toBe("live_gps");
    expect(found.find((f) => f.request.requestId === "req-cwb")?.anchor.source).toBe("custom_center");

    // Offline driver (no live GPS, allowBaseFallback=false) with Watch Center active STILL matches Curitiba
    const matchedOffline = matchDriversForOpenRide(
      reqCwb,
      [
        {
          driverId: "drv-1",
          displayName: "Motorista Radar",
          liveCentralOrPushEnabled: true,
          alertRadiusKm: 10,
          minAlertCooldownSec: 0,
          lastAlertSentMs: null,
          anchorInput: {
            baseLocation: { ...SP_BASE, zoneLabel: "São Paulo" },
            watchCenter: anchorInputDual.watchCenter,
            allowBaseFallback: false,
            nowMs,
          },
        },
      ],
      { nowMs },
    );
    expect(matchedOffline).toHaveLength(1);
    expect(matchedOffline[0]!.anchor.source).toBe("custom_center");
  });

  it("W35-2 (E2E): Encrypted driver_partner_contacts (enc:v2), strict tenant isolation, LGPD export & cascade purge on DELETE /api/me/account", async () => {
    const dataDir = makeTempDir("openride-w35-contacts-");
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: true,
      requirePassengerAuth: false,
      networkSecret: "w35-network-secret-minimum-32-chars-01234567",
      pixWebhookSecret: "w35-pix-webhook-secret-minimum-32-chars-0123",
      reviewerPassword: "StrongReviewerW35!2026",
      kycVaultKey: "w35-kyc-vault-secret-minimum-32-chars-987654",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "StrongReviewerW35!2026" }),
    });
    const revCookie = cookiePair(revLogin.headers.get("set-cookie"));

    const drvA = await registerAndApproveDriver({
      gwUrl: gw.url,
      revCookie,
      email: "drv-a-contacts@example.com",
      displayName: "Motorista A Contatos",
      vehicleModel: "Sedan Teste",
      vehicleColor: "Prata",
      vehiclePlate: "ABC1D23",
    });
    const drvB = await registerAndApproveDriver({
      gwUrl: gw.url,
      revCookie,
      email: "drv-b-contacts@example.com",
      displayName: "Motorista B Contatos",
      vehicleModel: "Hatch Teste",
      vehicleColor: "Preto",
      vehiclePlate: "BCD2E34",
    });

    // Driver A saves a private partner contact
    const createRes = await fetch(`${gw.url}/api/me/partner-contacts`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({
        displayName: "Carlos Guincho Sintetico",
        phone: "(11) 98765-4321",
        category: "Guincho 24h",
        notes: "Prancha 3t na zona sul",
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      ok: boolean;
      contact: { contactId: string; displayName: string; phoneE164: string; phoneMasked: string };
    };
    expect(created.ok).toBe(true);
    expect(created.contact.phoneE164).toBe("5511987654321");

    // Verify encrypted at rest in auth.sqlite (enc:v2:) with zero plaintext leakage
    const rawDb = new DatabaseSync(path.join(dataDir, "db", "auth.sqlite"));
    const rawRow = rawDb
      .prepare(
        `SELECT display_name_enc, phone_e164_enc, notes_enc FROM driver_partner_contacts WHERE contact_id = ?`,
      )
      .get(created.contact.contactId) as {
      display_name_enc: string;
      phone_e164_enc: string;
      notes_enc: string;
    };
    expect(rawRow.display_name_enc.startsWith("enc:v2:")).toBe(true);
    expect(rawRow.phone_e164_enc.startsWith("enc:v2:")).toBe(true);
    expect(rawRow.notes_enc.startsWith("enc:v2:")).toBe(true);
    expect(rawRow.phone_e164_enc).not.toContain("987654321");
    expect(rawRow.display_name_enc).not.toContain("Carlos");

    // Tenant isolation: Driver B sees 0 contacts and cannot delete Driver A's contact
    const listB = await fetch(`${gw.url}/api/me/partner-contacts`, {
      headers: { Cookie: drvB.cookie },
    });
    expect(listB.status).toBe(200);
    const listBJson = (await listB.json()) as { contacts: unknown[] };
    expect(listBJson.contacts).toHaveLength(0);

    const delB = await fetch(
      `${gw.url}/api/me/partner-contacts/${encodeURIComponent(created.contact.contactId)}`,
      { method: "DELETE", headers: { Cookie: drvB.cookie } },
    );
    expect(delB.status).toBe(404);

    // LGPD export includes partnerContacts
    const expA = await fetch(`${gw.url}/api/me/privacy/export`, {
      headers: { Cookie: drvA.cookie },
    });
    expect(expA.status).toBe(200);
    const expJson = (await expA.json()) as { partnerContacts: Array<{ contactId: string }> };
    expect(expJson.partnerContacts.some((c) => c.contactId === created.contact.contactId)).toBe(true);

    // DELETE /api/me/account cascades and purges all partner contacts
    const delAcc = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ password: "StrongPasswordW35!" }),
    });
    expect(delAcc.status).toBe(200);

    const afterCount = rawDb
      .prepare(`SELECT COUNT(*) AS cnt FROM driver_partner_contacts WHERE driver_id = ?`)
      .get(drvA.driverId) as { cnt: number };
    expect(afterCount.cnt).toBe(0);
    rawDb.close();
  });

  it("W35-3 (E2E): Manual Handoff (OpenRide network + Private Contact LGPD-safe) enforces tow capabilities, notifies target, and reveals target plate on accept", async () => {
    const dataDir = makeTempDir("openride-w35-handoff-");
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: true,
      requirePassengerAuth: false,
      networkSecret: "w35-network-secret-minimum-32-chars-01234567",
      pixWebhookSecret: "w35-pix-webhook-secret-minimum-32-chars-0123",
      reviewerPassword: "StrongReviewerW35!2026",
      kycVaultKey: "w35-kyc-vault-secret-minimum-32-chars-987654",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "StrongReviewerW35!2026" }),
    });
    const revCookie = cookiePair(revLogin.headers.get("set-cookie"));

    const towA = await registerAndApproveDriver({
      gwUrl: gw.url,
      revCookie,
      email: "tow-a-handoff@example.com",
      displayName: "Guincho Origem A",
      primaryRole: "roadside.tow_truck",
      vehicleModel: "Prancha Pesada A",
      vehicleColor: "Branco",
      vehiclePlate: "AAA1B23",
      towTruckCapabilities: { maxVehicleWeightKg: 6000, hasWheelSkates: true, hasWinch: true },
    });
    const towB = await registerAndApproveDriver({
      gwUrl: gw.url,
      revCookie,
      email: "tow-b-handoff@example.com",
      displayName: "Guincho Parceiro B",
      primaryRole: "roadside.tow_truck",
      vehicleModel: "Prancha Pesada B",
      vehicleColor: "Azul",
      vehiclePlate: "XYZ9K88",
      towTruckCapabilities: { maxVehicleWeightKg: 6000, hasWheelSkates: true, hasWinch: true },
    });
    const towSmall = await registerAndApproveDriver({
      gwUrl: gw.url,
      revCookie,
      email: "tow-small-handoff@example.com",
      displayName: "Guincho Leve C",
      primaryRole: "roadside.tow_truck",
      vehicleModel: "Prancha Leve C",
      vehicleColor: "Cinza",
      vehiclePlate: "CCC3D45",
      towTruckCapabilities: { maxVehicleWeightKg: 2000, hasWheelSkates: false, hasWinch: false },
    });

    // Save private partner contact for Tow A
    const contactRes = await fetch(`${gw.url}/api/me/partner-contacts`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: towA.cookie },
      body: JSON.stringify({
        displayName: "Parceiro Externo WhatsApp",
        phone: "(11) 91234-5678",
        category: "Guincho 24h",
      }),
    });
    expect(contactRes.status).toBe(201);
    const { contact } = (await contactRes.json()) as { contact: { contactId: string } };

    // Passenger sends a heavy direct tow request (5000 kg) with a private phone number to Tow A
    const secretCustomerPhone = "+5511999887766";
    const createReq = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Cliente Reboque",
        passengerContact: secretCustomerPhone,
        pickup: { ...SP_NEAR, zoneLabel: "Av Paulista, São Paulo" },
        dropoff: { lat: -23.62, lng: -46.65, zoneLabel: "Oficina Sul, São Paulo" },
        scheduledAtIso: new Date(Date.now() + 2 * 3_600_000).toISOString(),
        minPriceCents: 20_000,
        maxPriceCents: 35_000,
        visibility: "direct_only",
        targetDriverId: towA.driverId,
        serviceRole: "roadside.tow_truck",
        rolePayload: { targetVehicleType: "pesado", targetVehicleWeightKg: 5000, wheelsLocked: true },
      }),
    });
    expect(createReq.status).toBe(201);
    const { request: openReq, passengerToken } = (await createReq.json()) as {
      request: { requestId: string };
      passengerToken: string;
    };

    // 1. Private contact handoff generates LGPD-safe WhatsApp URL WITHOUT customer phone!
    const privHandoff = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(openReq.requestId)}/handoff`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: towA.cookie },
        body: JSON.stringify({ contactId: contact.contactId }),
      },
    );
    expect(privHandoff.status).toBe(200);
    const privJson = (await privHandoff.json()) as {
      ok: boolean;
      mode: string;
      shareText: string;
      whatsappUrl: string;
    };
    expect(privJson.ok).toBe(true);
    expect(privJson.mode).toBe("private_contact");
    expect(privJson.whatsappUrl.startsWith("https://wa.me/5511912345678?text=")).toBe(true);
    expect(privJson.shareText).not.toContain("999887766");
    expect(privJson.shareText).toContain("Guincho 24h");

    // 2. Network handoff to incompatible small tow truck is rejected (409 CAPABILITY_MISMATCH)
    const badHandoff = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(openReq.requestId)}/handoff`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: towA.cookie },
        body: JSON.stringify({ targetDriverId: towSmall.driverId }),
      },
    );
    expect(badHandoff.status).toBe(409);
    const badJson = (await badHandoff.json()) as { code: string };
    expect(badJson.code).toBe("CAPABILITY_MISMATCH");

    // 3. Network handoff to compatible Tow B succeeds!
    const goodHandoff = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(openReq.requestId)}/handoff`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: towA.cookie },
        body: JSON.stringify({ targetDriverId: towB.driverId }),
      },
    );
    expect(goodHandoff.status).toBe(200);
    const goodJson = (await goodHandoff.json()) as { ok: boolean; mode: string; targetDriverId: string };
    expect(goodJson.ok).toBe(true);
    expect(goodJson.mode).toBe("openride_network");
    expect(goodJson.targetDriverId).toBe(towB.driverId);

    // Tow A no longer sees the request; Tow B sees it immediately!
    const boardA = (await (
      await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: towA.cookie } })
    ).json()) as { openRequests: Array<{ requestId: string }> };
    expect(boardA.openRequests.some((r) => r.requestId === openReq.requestId)).toBe(false);

    const boardB = (await (
      await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: towB.cookie } })
    ).json()) as { openRequests: Array<{ requestId: string }> };
    expect(boardB.openRequests.some((r) => r.requestId === openReq.requestId)).toBe(true);

    // Tow B accepts -> passenger sees Tow B's mandatory vehicle plate XYZ9K88!
    const acceptB = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(openReq.requestId)}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: towB.cookie },
        body: JSON.stringify({ acceptedFareCents: 30_000 }),
      },
    );
    expect(acceptB.status).toBe(200);
    const acceptJson = (await acceptB.json()) as { driverVehicle?: { plate?: string } };
    expect(acceptJson.driverVehicle?.plate).toBe("XYZ9K88");

    const paxView = (await (
      await fetch(
        `${gw.url}/api/public/open-requests/${encodeURIComponent(openReq.requestId)}?token=${encodeURIComponent(passengerToken)}`,
      )
    ).json()) as { confirmedBooking?: { driverVehicle?: { plate?: string } } };
    expect(paxView.confirmedBooking?.driverVehicle?.plate).toBe("XYZ9K88");
  });

  it("W35-4 (E2E): Dual Radar (Live GPS in SP + Always-On Watch Center in Curitiba) dispatches Live Central alerts even without Email/WhatsApp, including upon GPS activation & offline Watch Center", async () => {
    const dataDir = makeTempDir("openride-w35-radar-");
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: true,
      requirePassengerAuth: false,
      networkSecret: "w35-network-secret-minimum-32-chars-01234567",
      pixWebhookSecret: "w35-pix-webhook-secret-minimum-32-chars-0123",
      reviewerPassword: "StrongReviewerW35!2026",
      kycVaultKey: "w35-kyc-vault-secret-minimum-32-chars-987654",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "StrongReviewerW35!2026" }),
    });
    const revCookie = cookiePair(revLogin.headers.get("set-cookie"));

    const drvA = await registerAndApproveDriver({
      gwUrl: gw.url,
      revCookie,
      email: "radar-a@example.com",
      displayName: "Motorista Radar Duplo",
      vehicleModel: "Sedan Radar",
      vehicleColor: "Branco",
      vehiclePlate: "RAD1A23",
      baseLocation: SP_BASE,
    });

    // Enable Watch Center in Curitiba (15 km), live GPS radius 10 km, Email/WhatsApp OFF!
    const prefRes = await fetch(`${gw.url}/api/me/alerts`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({
        emailAlertsEnabled: false,
        whatsappAlertsEnabled: false,
        alertRadiusKm: 10,
        alertFromBaseWhenOffline: false,
        watchCenterEnabled: true,
        watchCenterLat: CURITIBA_CENTER.lat,
        watchCenterLng: CURITIBA_CENTER.lng,
        watchCenterLabel: "Centro Curitiba",
        watchCenterRadiusKm: 15,
      }),
    });
    expect(prefRes.status).toBe(200);

    // Activate Live GPS in São Paulo (center = driver themselves!)
    const gpsOn = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ lat: SP_BASE.lat, lng: SP_BASE.lng, speedKmh: 0 }),
    });
    expect(gpsOn.status).toBe(200);

    const postRide = async (pickup: { lat: number; lng: number; zoneLabel: string }) => {
      const r = await fetch(`${gw.url}/api/public/open-requests`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerName: "Passageiro Radar",
          pickup,
          dropoff: { lat: pickup.lat + 0.02, lng: pickup.lng + 0.02, zoneLabel: "Destino Local" },
          scheduledAtIso: new Date(Date.now() + 2 * 3_600_000).toISOString(),
          minPriceCents: 3000,
          maxPriceCents: 5000,
        }),
      });
      expect(r.status).toBe(201);
      return ((await r.json()) as { request: { requestId: string } }).request.requestId;
    };

    const reqSp = await postRide({ ...SP_NEAR, zoneLabel: "Paulista SP" });
    const reqCwb = await postRide({ ...CURITIBA_NEAR, zoneLabel: "Centro Curitiba" });
    const reqRio = await postRide({ ...RIO_FAR, zoneLabel: "Centro Rio" });

    // Give async dispatch microtasks a brief tick
    await new Promise((r) => setTimeout(r, 150));

    // Mural returns BOTH SP (live_gps) and Curitiba (custom_center), and excludes Rio!
    const boardRes = await fetch(`${gw.url}/api/me/open-requests`, {
      headers: { Cookie: drvA.cookie },
    });
    expect(boardRes.status).toBe(200);
    const board = (await boardRes.json()) as {
      openRequests: Array<{ requestId: string; anchorSource: string; withinAlertRadius: boolean }>;
      activeAnchors: Array<{ source: string }>;
    };
    expect(board.activeAnchors.map((a) => a.source)).toEqual(["live_gps", "custom_center"]);
    const itemSp = board.openRequests.find((r) => r.requestId === reqSp);
    const itemCwb = board.openRequests.find((r) => r.requestId === reqCwb);
    const itemRio = board.openRequests.find((r) => r.requestId === reqRio);
    expect(itemSp?.anchorSource).toBe("live_gps");
    expect(itemSp?.withinAlertRadius).toBe(true);
    expect(itemCwb?.anchorSource).toBe("custom_center");
    expect(itemCwb?.withinAlertRadius).toBe(true);
    expect(itemRio).toBeUndefined();

    // Live Central feed received notifications for BOTH SP and Curitiba!
    const feed1 = (await (
      await fetch(`${gw.url}/api/me/live-feed`, { headers: { Cookie: drvA.cookie } })
    ).json()) as { logs: Array<{ metadata?: { requestId?: string; anchorSource?: string } }> };
    expect(feed1.logs.some((l) => l.metadata?.requestId === reqSp)).toBe(true);
    expect(feed1.logs.some((l) => l.metadata?.requestId === reqCwb && l.metadata?.anchorSource === "custom_center")).toBe(true);

    // Go OFFLINE -> new ride in Curitiba STILL triggers Live Central alert because Watch Center is always-on!
    const gpsOff = await fetch(`${gw.url}/api/me/gps/offline`, {
      method: "POST",
      headers: { Cookie: drvA.cookie },
    });
    expect(gpsOff.status).toBe(200);

    const reqCwbOffline = await postRide({ ...CURITIBA_NEAR, zoneLabel: "Batel Curitiba" });
    await new Promise((r) => setTimeout(r, 150));

    const feed2 = (await (
      await fetch(`${gw.url}/api/me/live-feed`, { headers: { Cookie: drvA.cookie } })
    ).json()) as { logs: Array<{ metadata?: { requestId?: string; anchorSource?: string } }> };
    expect(
      feed2.logs.some(
        (l) => l.metadata?.requestId === reqCwbOffline && l.metadata?.anchorSource === "custom_center",
      ),
    ).toBe(true);

    // Driver B (Email/WhatsApp OFF) turns GPS Online near already-existing SP ride -> gets Live Central alert!
    const drvB = await registerAndApproveDriver({
      gwUrl: gw.url,
      revCookie,
      email: "radar-b@example.com",
      displayName: "Motorista GPS On",
      vehicleModel: "Hatch GPS",
      vehicleColor: "Preto",
      vehiclePlate: "GPS2B34",
      baseLocation: RIO_FAR,
      city: "Rio de Janeiro",
      state: "RJ",
    });
    const gpsOnB = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvB.cookie },
      body: JSON.stringify({ lat: SP_BASE.lat, lng: SP_BASE.lng, speedKmh: 0 }),
    });
    expect(gpsOnB.status).toBe(200);
    await new Promise((r) => setTimeout(r, 150));

    const feedB = (await (
      await fetch(`${gw.url}/api/me/live-feed`, { headers: { Cookie: drvB.cookie } })
    ).json()) as { logs: Array<{ metadata?: { requestId?: string; anchorSource?: string } }> };
    expect(feedB.logs.some((l) => l.metadata?.requestId === reqSp && l.metadata?.anchorSource === "live_gps")).toBe(true);
  });

  it("W35-5 (E2E): Mandatory vehicle plate enforcement in 100% of motorized cases including activation, GPS, Vehicle update & Carpool reserve", async () => {
    const dataDir = makeTempDir("openride-w35-plate-");
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: true,
      requirePassengerAuth: false,
      networkSecret: "w35-network-secret-minimum-32-chars-01234567",
      pixWebhookSecret: "w35-pix-webhook-secret-minimum-32-chars-0123",
      reviewerPassword: "StrongReviewerW35!2026",
      kycVaultKey: "w35-kyc-vault-secret-minimum-32-chars-987654",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "StrongReviewerW35!2026" }),
    });
    const revCookie = cookiePair(revLogin.headers.get("set-cookie"));

    // 1. Register & KYC-approve carpool driver WITHOUT plate -> must NOT be active and blocked everywhere
    const drvNoPlate = await registerAndApproveDriver({
      gwUrl: gw.url,
      revCookie,
      email: "carpool-noplate@example.com",
      displayName: "Condutor Sem Placa",
      primaryRole: "mobility.carpool.cost_share",
      serviceRoles: ["mobility.carpool.cost_share"],
      vehicleModel: "Hatch Carona",
      vehicleColor: "Azul",
      vehiclePlate: undefined,
    });

    const dashBefore = (await (
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: drvNoPlate.cookie } })
    ).json()) as { agentActive: boolean; vehicleReadiness: { complete: boolean; missingFields: string[] } };
    expect(dashBefore.agentActive).toBe(false);
    expect(dashBefore.vehicleReadiness.complete).toBe(false);
    expect(dashBefore.vehicleReadiness.missingFields).toContain("plate");

    const gpsBlocked = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvNoPlate.cookie },
      body: JSON.stringify({ lat: SP_BASE.lat, lng: SP_BASE.lng }),
    });
    expect(gpsBlocked.status).toBe(403);
    expect(((await gpsBlocked.json()) as { code: string }).code).toBe("DRIVER_VEHICLE_INCOMPLETE");

    // 2. Add valid plate -> driver activates immediately; trying to clear plate afterwards is blocked (422)
    const addPlate = await fetch(`${gw.url}/api/me/vehicle`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvNoPlate.cookie },
      body: JSON.stringify({ model: "Hatch Carona", color: "Azul", plate: "DEF2G34", year: 2024 }),
    });
    expect(addPlate.status).toBe(200);
    expect(((await addPlate.json()) as { agentActive: boolean }).agentActive).toBe(true);

    const clearPlate = await fetch(`${gw.url}/api/me/vehicle`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvNoPlate.cookie },
      body: JSON.stringify({ model: "Hatch Carona", color: "Azul", plate: "" }),
    });
    expect(clearPlate.status).toBe(422);

    // 3. Publish Carpool route & reserve seat -> passenger receives driverVehicle.plate === "DEF2G34"!
    const pubRoute = await fetch(`${gw.url}/api/me/carpool/routes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvNoPlate.cookie },
      body: JSON.stringify({
        originCity: "São Paulo",
        originState: "SP",
        destinationCity: "Campinas",
        destinationState: "SP",
        departureAtIso: new Date(Date.now() + 24 * 3_600_000).toISOString(),
        estimatedDistanceKm: 95,
        estimatedDurationMin: 80,
        seatsTotal: 3,
        costSharePerSeatCents: 2000,
        waypoints: [
          { pointId: "wp_tiete", label: "Terminal Tietê", kind: "pickup", lat: -23.5162, lng: -46.6251 },
          { pointId: "wp_campinas", label: "Rodoviária Campinas", kind: "dropoff", lat: -22.9056, lng: -47.0717 },
        ],
      }),
    });
    expect(pubRoute.status).toBe(201);
    const { route } = (await pubRoute.json()) as {
      route: { routeId: string; waypoints: Array<{ pointId: string }> };
    };

    const reserveRes = await fetch(
      `${gw.url}/api/public/carpool/routes/${encodeURIComponent(route.routeId)}/reserve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerName: "Passageiro Carona",
          seatsRequested: 1,
          pickupPointId: route.waypoints[0]!.pointId,
          dropoffPointId: route.waypoints[1]!.pointId,
        }),
      },
    );
    expect(reserveRes.status).toBe(201);
    const reserveJson = (await reserveRes.json()) as {
      ok: boolean;
      driverVehicle?: { model?: string; color?: string; plate?: string; year?: number };
    };
    expect(reserveJson.ok).toBe(true);
    expect(reserveJson.driverVehicle?.plate).toBe("DEF2G34");
    expect(reserveJson.driverVehicle?.model).toBe("Hatch Carona");
  });
});
