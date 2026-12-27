import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import express from "express";
import { afterEach, describe, expect, it } from "vitest";
import { HmacJwtPeerAuth, type ScheduleLedgerPort } from "@openride/protocol";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import { SqliteDriverFinanceStore } from "@openride/finance-engine";
import {
  extractDataPayloadFromTaskOrMessage,
  PassengerAgentClient,
} from "@openride/agents";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import { generateTotpCode } from "../../apps/pilot-gateway/src/totp.js";
import { createWalletAndMoedaRouter } from "../../apps/pilot-gateway/src/routes/wallet-routes.js";
import type { EmailAlertSendInput } from "../../apps/pilot-gateway/src/email-alerts.js";

const activeGateways: RunningPilotGateway[] = [];
const tmpDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function extractCookies(res: Response): string {
  const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const raw = typeof getSetCookie === "function" ? getSetCookie.call(res.headers) : [];
  if (raw.length > 0) {
    return raw.map((c) => c.split(";")[0]!.trim()).filter(Boolean).join("; ");
  }
  const single = res.headers.get("set-cookie");
  return single ? single.split(";")[0]!.trim() : "";
}

function makeMinimalWebm(fillByte = 0x41, extraBytes = 64): Buffer {
  // Valid EBML header magic bytes (\x1A\x45\xDF\xA3) + minimal body
  return Buffer.concat([
    Buffer.from([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81, 0x01, 0x42, 0x82, 0x84]),
    Buffer.from("webm", "ascii"),
    Buffer.alloc(extraBytes, fillByte),
  ]);
}

async function registerDriver(
  gw: RunningPilotGateway,
  input: {
    email: string;
    displayName: string;
    password?: string;
    serviceRoles?: string[];
  },
): Promise<{ driverId: string; cookie: string; password: string }> {
  const password = input.password ?? "DriverPass#2029!";
  const res = await fetch(`${gw.url}/api/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: input.email,
      password,
      displayName: input.displayName,
      city: "São Paulo",
      state: "SP",
      baseLocation: { lat: -23.5614, lng: -46.6559 },
      termsAccepted: true,
      serviceRoles: input.serviceRoles ?? [
        "mobility.passenger.private",
        "mobility.carpool.cost_share",
      ],
      vehicleModel: "Toyota Corolla",
      vehicleColor: "Prata",
      vehiclePlate: "ABC1D23",
    }),
  });
  expect(res.status).toBe(201);
  const body = (await res.json()) as { driver: { driverId: string } };
  return {
    driverId: body.driver.driverId,
    cookie: extractCookies(res),
    password,
  };
}

async function registerVerifiedPassenger(
  gw: RunningPilotGateway,
  sentEmails: EmailAlertSendInput[],
  input: { email: string; displayName: string; password?: string },
): Promise<{ passengerId: string; cookie: string; password: string }> {
  const password = input.password ?? "PaxPass#2029!";
  const before = sentEmails.length;
  const reg = await fetch(`${gw.url}/api/passenger/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: input.email,
      displayName: input.displayName,
      password,
      termsAccepted: true,
    }),
  });
  expect(reg.status).toBe(201);
  const mail = sentEmails.slice(before).find((m) => m.toEmail === input.email);
  const match = mail?.text.match(/verify-email\?token=([A-Za-z0-9._%-]+)/);
  expect(match?.[1]).toBeTruthy();
  const token = decodeURIComponent(match![1]!);
  const ver = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  expect(ver.status).toBe(200);
  const json = (await ver.json()) as { passenger: { passengerId: string } };
  return {
    passengerId: json.passenger.passengerId,
    cookie: extractCookies(ver),
    password,
  };
}

async function bookDirectRide(
  gw: RunningPilotGateway,
  driverId: string,
  paxCookie: string,
  scheduledAtIso: string,
): Promise<{ bookingId: string; boardingPin: string; cancelToken: string }> {
  const qRes = await fetch(`${gw.url}/api/public/quote`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: paxCookie },
    body: JSON.stringify({
      driverId,
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
      dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Sé" },
      scheduledAtIso,
      passengersCount: 1,
    }),
  });
  expect(qRes.status).toBe(200);
  const qJson = (await qRes.json()) as { response: { kind: string; quoteId: string } };
  expect(qJson.response.kind).toBe("openride.quote_offer");

  const cRes = await fetch(`${gw.url}/api/public/confirm`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: paxCookie },
    body: JSON.stringify({
      quoteId: qJson.response.quoteId,
      paymentMethod: "pix_on_pickup",
    }),
  });
  expect(cRes.status).toBe(200);
  const cJson = (await cRes.json()) as {
    response: { bookingId: string };
    boardingPin: string;
    passengerCancelToken: string;
  };
  return {
    bookingId: cJson.response.bookingId,
    boardingPin: cJson.boardingPin,
    cancelToken: cJson.passengerCancelToken,
  };
}

function makeCarpoolPayload(departureAtIso: string) {
  return {
    originCity: "Curitiba",
    originState: "PR",
    destinationCity: "São Paulo",
    destinationState: "SP",
    departureAtIso,
    estimatedDistanceKm: 400,
    estimatedDurationMin: 330,
    estimatedTollsCents: 3500,
    fuelCentsPerKm: 65,
    seatsTotal: 3,
    costSharePerSeatCents: 6000,
    waypoints: [
      {
        pointId: "pt-cwb",
        label: "Rodoviária Curitiba",
        lat: -25.4372,
        lng: -49.2564,
        kind: "pickup" as const,
        offsetMinutesFromDeparture: 0,
      },
      {
        pointId: "pt-sp",
        label: "Barra Funda SP",
        lat: -23.5255,
        lng: -46.6675,
        kind: "dropoff" as const,
        offsetMinutesFromDeparture: 330,
      },
    ],
  };
}

afterEach(async () => {
  while (activeGateways.length > 0) {
    await activeGateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 29 — Journey Verification & Abuse/Security Hardening", () => {
  it("W29-1/2/3/10/11: hardens pre-parse media & finance guards, early EN_ROUTE/SOS gate, recording window, confirm-boarding idempotency, pre-start location & GPS teleport", async () => {
    const dir = makeTempDir("openride-w29-core-");
    const sentEmails: EmailAlertSendInput[] = [];
    let nowMs = Date.parse("2026-12-21T15:00:00.000Z");

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      port: 0,
      dataDir: dir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      now: () => new Date(nowMs),
      emailAlertNotifier: {
        providerName: "brevo",
        sendEmailAlert: async (msg) => {
          sentEmails.push(msg);
          return { ok: true, provider: "brevo", externalId: `m_${sentEmails.length}` };
        },
      },
    });
    activeGateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-w29-core@example.com",
      displayName: "Motorista Core W29",
    });
    const pax = await registerVerifiedPassenger(gw, sentEmails, {
      email: "pax-w29-core@example.com",
      displayName: "Passageiro Core W29",
    });

    // --- W29-1: Pre-parse cryptographic validation on safety_media and wallet_apikey ---
    // Forged 16+ char X-OpenRide-Booking-Token MUST be rejected with 401 BEFORE 22MB parser & concurrency slot
    const forgedMedia = await Promise.all(
      Array.from({ length: 4 }, () =>
        fetch(`${gw.url}/api/bookings/${drv.driverId}/bk-nonexistent/recordings/rec-1/upload-vault`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-OpenRide-Booking-Token": "forged_token_1234567890",
          },
          body: JSON.stringify({ dataBase64: makeMinimalWebm().toString("base64") }),
        }),
      ),
    );
    for (const r of forgedMedia) {
      expect(r.status).toBe(401);
    }

    // Forged finance API key on batch-sync MUST be rejected with 401 pre-parse
    const forgedFin = await fetch(`${gw.url}/api/v1/finance/transactions/batch-sync`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-OpenRide-Finance-Key": "orf_forged_invalid_key_000000",
      },
      body: JSON.stringify({ entries: [] }),
    });
    expect(forgedFin.status).toBe(401);

    // --- W29-2: Far-future booking (5 days ahead) blocks early EN_ROUTE_PICKUP, ARRIVED_PICKUP, SOS and safety recording ---
    const farFutureIso = new Date(nowMs + 5 * 86_400_000).toISOString();
    const farBk = await bookDirectRide(gw, drv.driverId, pax.cookie, farFutureIso);

    const earlyEnRoute = await fetch(`${gw.url}/api/me/bookings/${farBk.bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ status: "EN_ROUTE_PICKUP", lat: -23.56, lng: -46.65 }),
    });
    expect(earlyEnRoute.status).toBe(409);
    expect(((await earlyEnRoute.json()) as { code: string }).code).toBe("TOO_EARLY_TO_START");

    const earlyArrived = await fetch(`${gw.url}/api/me/bookings/${farBk.bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ status: "ARRIVED_PICKUP", lat: -23.56, lng: -46.65 }),
    });
    expect(earlyArrived.status).toBe(409);
    expect(((await earlyArrived.json()) as { code: string }).code).toBe("TOO_EARLY_TO_START");

    const farSos = await fetch(`${gw.url}/api/me/bookings/${farBk.bookingId}/sos`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ lat: -23.56, lng: -46.65 }),
    });
    expect(farSos.status).toBe(409);
    expect(((await farSos.json()) as { code: string }).code).toBe("SOS_RIDE_NOT_ACTIVE");

    // --- W29-3a: Far-future CONFIRMED booking blocks starting safety recording (>3h ahead) ---
    const farRec = await fetch(
      `${gw.url}/api/bookings/${drv.driverId}/${farBk.bookingId}/recordings/start`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({ mediaKind: "audio", storageMode: "emergency_vault" }),
      },
    );
    expect(farRec.status).toBe(409);
    expect(((await farRec.json()) as { code: string }).code).toBe("RECORDING_RIDE_NOT_ACTIVE");

    // --- W29-11a: Pre-start /location breadcrumb injection blocked while CONFIRMED ---
    const preStartLoc = await fetch(`${gw.url}/api/me/bookings/${farBk.bookingId}/location`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ lat: -23.56, lng: -46.65, speedKmh: 25 }),
    });
    expect(preStartLoc.status).toBe(409);
    expect(((await preStartLoc.json()) as { code: string }).code).toBe("RIDE_NOT_ACTIVE_FOR_LOCATION");

    // --- W29-11b: GPS Teleportation SP -> Curitiba in <1s rejected (422), allowed after offline ---
    const gpsSp = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ lat: -23.5614, lng: -46.6559, speedKmh: 20 }),
    });
    expect(gpsSp.status).toBe(200);

    const gpsTeleport = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ lat: -25.4284, lng: -49.2733, speedKmh: 30 }),
    });
    expect(gpsTeleport.status).toBe(422);
    expect(((await gpsTeleport.json()) as { code: string }).code).toBe("GPS_TELEPORT_REJECTED");

    const goOff = await fetch(`${gw.url}/api/me/gps/offline`, {
      method: "POST",
      headers: { Cookie: drv.cookie },
    });
    expect(goOff.status).toBe(200);

    const gpsCwbAfterOff = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ lat: -25.4284, lng: -49.2733, speedKmh: 0 }),
    });
    expect(gpsCwbAfterOff.status).toBe(200);

    // --- W29-10 & W29-3b: Imminent ride -> idempotent confirm-boarding -> complete -> expired recording window ---
    const nearIso = new Date(nowMs + 20 * 60_000).toISOString();
    const nearBk = await bookDirectRide(gw, drv.driverId, pax.cookie, nearIso);

    // Confirm boarding twice -> second is idempotent & does NOT send duplicate boarding_confirmed notification
    const cb1 = await fetch(
      `${gw.url}/api/public/bookings/${drv.driverId}/${nearBk.bookingId}/confirm-boarding`,
      { method: "POST", headers: { "Content-Type": "application/json", Cookie: pax.cookie }, body: "{}" },
    );
    expect(cb1.status).toBe(200);
    expect(((await cb1.json()) as { alreadyConfirmed: boolean }).alreadyConfirmed).toBe(false);

    const cb2 = await fetch(
      `${gw.url}/api/public/bookings/${drv.driverId}/${nearBk.bookingId}/confirm-boarding`,
      { method: "POST", headers: { "Content-Type": "application/json", Cookie: pax.cookie }, body: "{}" },
    );
    expect(cb2.status).toBe(200);
    expect(((await cb2.json()) as { alreadyConfirmed: boolean }).alreadyConfirmed).toBe(true);

    const drvNotifs = gw.liveNotifications.listLogs("driver", drv.driverId, 50);
    const boardingNotifs = drvNotifs.filter(
      (n) => n.category === "boarding_confirmed" && n.metadata?.bookingId === nearBk.bookingId,
    );
    expect(boardingNotifs).toHaveLength(1);

    // Start ride with valid PIN, test valid token upload-vault still works after earlier forged attempts, then complete
    const stStart = await fetch(`${gw.url}/api/me/bookings/${nearBk.bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: nearBk.boardingPin }),
    });
    expect(stStart.status).toBe(200);

    const recStartOk = await fetch(
      `${gw.url}/api/bookings/${drv.driverId}/${nearBk.bookingId}/recordings/start`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-OpenRide-Booking-Token": nearBk.cancelToken,
        },
        body: JSON.stringify({ mediaKind: "audio", storageMode: "emergency_vault" }),
      },
    );
    expect(recStartOk.status).toBe(201);
    const recIdOk = ((await recStartOk.json()) as { recording: { recordingId: string } }).recording
      .recordingId;
    const recUploadOk = await fetch(
      `${gw.url}/api/bookings/${drv.driverId}/${nearBk.bookingId}/recordings/${recIdOk}/upload-vault`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-OpenRide-Booking-Token": nearBk.cancelToken,
        },
        body: JSON.stringify({ dataBase64: makeMinimalWebm().toString("base64"), durationSec: 5 }),
      },
    );
    expect(recUploadOk.status).toBe(201);

    const completeRes = await fetch(`${gw.url}/api/me/bookings/${nearBk.bookingId}/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: "{}",
    });
    expect(completeRes.status).toBe(200);

    // W29-10: confirm-boarding on COMPLETED ride MUST return 409 RIDE_ALREADY_ENDED
    const cbAfterDone = await fetch(
      `${gw.url}/api/public/bookings/${drv.driverId}/${nearBk.bookingId}/confirm-boarding`,
      { method: "POST", headers: { "Content-Type": "application/json", Cookie: pax.cookie }, body: "{}" },
    );
    expect(cbAfterDone.status).toBe(409);
    expect(((await cbAfterDone.json()) as { code: string }).code).toBe("RIDE_ALREADY_ENDED");

    // W29-3b: Advance clock 2 hours after COMPLETED -> vault start rejected (409), external_seal allowed within 24h
    nowMs += 2 * 3_600_000;
    const lateVaultStart = await fetch(
      `${gw.url}/api/bookings/${drv.driverId}/${nearBk.bookingId}/recordings/start`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({ mediaKind: "audio", storageMode: "emergency_vault" }),
      },
    );
    expect(lateVaultStart.status).toBe(409);
    expect(((await lateVaultStart.json()) as { code: string }).code).toBe("RECORDING_WINDOW_EXPIRED");

    const externalSealWithin24h = await fetch(
      `${gw.url}/api/bookings/${drv.driverId}/${nearBk.bookingId}/recordings/start`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({ mediaKind: "external", storageMode: "external_seal" }),
      },
    );
    expect(externalSealWithin24h.status).toBe(201);

    // Advance 25 hours more -> even external_seal expires
    nowMs += 25 * 3_600_000;
    const expiredSeal = await fetch(
      `${gw.url}/api/bookings/${drv.driverId}/${nearBk.bookingId}/recordings/start`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({ mediaKind: "external", storageMode: "external_seal" }),
      },
    );
    expect(expiredSeal.status).toBe(409);
    expect(((await expiredSeal.json()) as { code: string }).code).toBe("RECORDING_WINDOW_EXPIRED");
  });

  it("W29-4/5/6: blocks promote-open cap bypass, self-booking counter farming across all entrypoints, and carpool horizon/active flood + notifies passengers on route cancel", async () => {
    const dir = makeTempDir("openride-w29-abuse-");
    const sentEmails: EmailAlertSendInput[] = [];
    const nowMs = Date.parse("2026-12-21T15:00:00.000Z");

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      port: 0,
      dataDir: dir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      now: () => new Date(nowMs),
      emailAlertNotifier: {
        providerName: "brevo",
        sendEmailAlert: async (msg) => {
          sentEmails.push(msg);
          return { ok: true, provider: "brevo", externalId: `m_${sentEmails.length}` };
        },
      },
    });
    activeGateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "same-identity-w29@example.com",
      displayName: "Motorista W29",
    });
    // Same email as driver!
    const selfPax = await registerVerifiedPassenger(gw, sentEmails, {
      email: "same-identity-w29@example.com",
      displayName: "Self Pax",
    });
    const otherPax = await registerVerifiedPassenger(gw, sentEmails, {
      email: "other-pax-w29@example.com",
      displayName: "Passageiro Legítimo",
    });

    const schedIso = new Date(nowMs + 45 * 60_000).toISOString();

    // --- W29-5: Self-booking blocked across quote, direct open-request, open-board accept, and carpool reserve ---
    const selfQuote = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: selfPax.cookie },
      body: JSON.stringify({
        driverId: drv.driverId,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Sé" },
        scheduledAtIso: schedIso,
      }),
    });
    expect(selfQuote.status).toBe(403);
    expect(((await selfQuote.json()) as { code: string }).code).toBe("SELF_BOOKING_FORBIDDEN");

    const selfDirectReq = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: selfPax.cookie },
      body: JSON.stringify({
        passengerName: "Self Pax",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Sé" },
        scheduledAtIso: schedIso,
        minPriceCents: 2000,
        maxPriceCents: 4000,
        visibility: "direct_only",
        targetDriverId: drv.driverId,
      }),
    });
    expect(selfDirectReq.status).toBe(403);
    expect(((await selfDirectReq.json()) as { code: string }).code).toBe("SELF_BOOKING_FORBIDDEN");

    // Open board request posted by selfPax, then driver tries to accept it -> 403 SELF_BOOKING_FORBIDDEN
    const openBySelf = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: selfPax.cookie },
      body: JSON.stringify({
        passengerName: "Self Pax",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Sé" },
        scheduledAtIso: schedIso,
        minPriceCents: 2000,
        maxPriceCents: 4000,
        visibility: "open",
      }),
    });
    expect(openBySelf.status).toBe(201);
    const selfReqId = ((await openBySelf.json()) as { request: { requestId: string } }).request
      .requestId;

    const selfAccept = await fetch(`${gw.url}/api/me/open-requests/${selfReqId}/accept`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ acceptedFareCents: 3000 }),
    });
    expect(selfAccept.status).toBe(403);
    expect(((await selfAccept.json()) as { code: string }).code).toBe("SELF_BOOKING_FORBIDDEN");

    // --- W29-4: Bypass of MAX_OPEN_REQUESTS_PER_PASSENGER (3) via decline -> promote-open blocked ---
    const declinedIds: string[] = [];
    for (let i = 0; i < 2; i++) {
      const r = await fetch(`${gw.url}/api/public/open-requests`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: otherPax.cookie },
        body: JSON.stringify({
          passengerName: "Passageiro Legítimo",
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
          dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Sé" },
          scheduledAtIso: new Date(nowMs + (60 + i * 30) * 60_000).toISOString(),
          minPriceCents: 2000,
          maxPriceCents: 4000,
          visibility: "direct_only",
          targetDriverId: drv.driverId,
        }),
      });
      expect(r.status).toBe(201);
      const id = ((await r.json()) as { request: { requestId: string } }).request.requestId;
      const dec = await fetch(`${gw.url}/api/me/open-requests/${id}/decline`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.cookie },
        body: JSON.stringify({ reason: "Indisponível" }),
      });
      expect(dec.status).toBe(200);
      declinedIds.push(id);
    }

    // Create 3 active OPEN requests (fills passenger cap = 3)
    for (let i = 0; i < 3; i++) {
      const r = await fetch(`${gw.url}/api/public/open-requests`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: otherPax.cookie },
        body: JSON.stringify({
          passengerName: "Passageiro Legítimo",
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
          dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Sé" },
          scheduledAtIso: new Date(nowMs + (180 + i * 30) * 60_000).toISOString(),
          minPriceCents: 2000,
          maxPriceCents: 4000,
          visibility: "open",
        }),
      });
      expect(r.status).toBe(201);
    }

    // Promoting declined direct proposal while already holding 3 OPEN requests MUST return 429 TOO_MANY_OPEN_REQUESTS!
    const promoteBlocked = await fetch(
      `${gw.url}/api/public/open-requests/${declinedIds[0]}/promote-open`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: otherPax.cookie },
        body: JSON.stringify({}),
      },
    );
    expect(promoteBlocked.status).toBe(429);
    expect(((await promoteBlocked.json()) as { code: string }).code).toBe("TOO_MANY_OPEN_REQUESTS");

    // --- W29-6: Carpool horizon cap (>60 days), self-reserve block, active limit, and passenger cancel notification ---
    const year2031 = await fetch(`${gw.url}/api/me/carpool/routes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify(makeCarpoolPayload("2031-05-10T10:00:00.000Z")),
    });
    expect(year2031.status).toBe(400);
    expect(((await year2031.json()) as { code: string }).code).toBe("CARPOOL_HORIZON_EXCEEDED");

    const validCp = await fetch(`${gw.url}/api/me/carpool/routes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify(makeCarpoolPayload(new Date(nowMs + 2 * 86_400_000).toISOString())),
    });
    expect(validCp.status).toBe(201);
    const routeId = ((await validCp.json()) as { route: { routeId: string } }).route.routeId;

    // Self-booking on own carpool route -> 403 SELF_BOOKING_FORBIDDEN
    const selfCarpool = await fetch(`${gw.url}/api/public/carpool/routes/${routeId}/reserve`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: selfPax.cookie },
      body: JSON.stringify({
        passengerName: "Self Pax",
        seatsRequested: 1,
        pickupPointId: "pt-cwb",
        dropoffPointId: "pt-sp",
      }),
    });
    expect(selfCarpool.status).toBe(403);
    expect(((await selfCarpool.json()) as { code: string }).code).toBe("SELF_BOOKING_FORBIDDEN");

    // Legitimate passenger reserves a seat, then driver cancels route -> passenger receives email + live notification!
    const legitCp = await fetch(`${gw.url}/api/public/carpool/routes/${routeId}/reserve`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: otherPax.cookie },
      body: JSON.stringify({
        passengerName: "Passageiro Legítimo",
        seatsRequested: 1,
        pickupPointId: "pt-cwb",
        dropoffPointId: "pt-sp",
      }),
    });
    expect(legitCp.status).toBe(201);

    const emailsBeforeCancel = sentEmails.length;
    const delCp = await fetch(`${gw.url}/api/me/carpool/routes/${routeId}`, {
      method: "DELETE",
      headers: { Cookie: drv.cookie },
    });
    expect(delCp.status).toBe(200);
    expect(((await delCp.json()) as { notifiedPassengersCount: number }).notifiedPassengersCount).toBe(1);

    // Wait a tick for async email dispatch
    await new Promise((r) => setTimeout(r, 40));
    const cancelEmail = sentEmails
      .slice(emailsBeforeCancel)
      .find((m) => m.toEmail === "other-pax-w29@example.com");
    expect(cancelEmail?.subject).toContain("cancelada");

    // Store-level active future routes cap (10 routes max across multiple future days)
    for (let day = 3; day <= 7; day++) {
      for (const hour of ["08:00:00.000Z", "18:00:00.000Z"]) {
        const dep = new Date(nowMs + day * 86_400_000).toISOString().slice(0, 11) + hour;
        const pub = gw.carpoolStore.publishRoute(
          drv.driverId,
          "Motorista W29",
          makeCarpoolPayload(dep),
          new Date(nowMs).toISOString(),
        );
        expect(pub.ok).toBe(true);
      }
    }
    const eleventh = gw.carpoolStore.publishRoute(
      drv.driverId,
      "Motorista W29",
      makeCarpoolPayload(new Date(nowMs + 10 * 86_400_000).toISOString()),
      new Date(nowMs).toISOString(),
    );
    expect(eleventh.ok).toBe(false);
    if (!eleventh.ok) {
      expect(eleventh.code).toBe("CARPOOL_ACTIVE_LIMIT_EXCEEDED");
    }
  });

  it("W29-7/8/9: blocks passenger delete during EN_ROUTE_PICKUP & cleans future bookings, fixes authenticated A2A passenger cancel, and enforces TOTP step-up + alert email on 2FA disable", async () => {
    const dir = makeTempDir("openride-w29-auth-a2a-");
    const sentEmails: EmailAlertSendInput[] = [];
    let nowMs = Date.parse("2026-12-21T15:00:00.000Z");

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      port: 0,
      dataDir: dir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      now: () => new Date(nowMs),
      emailAlertNotifier: {
        providerName: "brevo",
        sendEmailAlert: async (msg) => {
          sentEmails.push(msg);
          return { ok: true, provider: "brevo", externalId: `m_${sentEmails.length}` };
        },
      },
    });
    activeGateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-w29-auth@example.com",
      displayName: "Motorista Auth W29",
    });
    const pax1 = await registerVerifiedPassenger(gw, sentEmails, {
      email: "pax1-w29-auth@example.com",
      displayName: "Passageiro Um",
    });
    const pax2 = await registerVerifiedPassenger(gw, sentEmails, {
      email: "pax2-w29-auth@example.com",
      displayName: "Passageiro Dois",
    });

    // --- W29-7: Passenger account deletion blocked during EN_ROUTE_PICKUP; future CONFIRMED auto-cancelled on delete ---
    const bk1 = await bookDirectRide(
      gw,
      drv.driverId,
      pax1.cookie,
      new Date(nowMs + 30 * 60_000).toISOString(),
    );
    const enRoute = await fetch(`${gw.url}/api/me/bookings/${bk1.bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ status: "EN_ROUTE_PICKUP", lat: -23.56, lng: -46.65 }),
    });
    expect(enRoute.status).toBe(200);

    const delDuringEnRoute = await fetch(`${gw.url}/api/passenger/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: pax1.cookie },
      body: JSON.stringify({ password: pax1.password }),
    });
    expect(delDuringEnRoute.status).toBe(409);
    expect(((await delDuringEnRoute.json()) as { code: string }).code).toBe(
      "ACTIVE_RIDE_IN_PROGRESS",
    );

    // Future CONFIRMED booking for pax2 -> deleting account auto-cancels it and frees driver slot!
    const bk2 = await bookDirectRide(
      gw,
      drv.driverId,
      pax2.cookie,
      new Date(nowMs + 24 * 3_600_000).toISOString(),
    );
    const delWithFuture = await fetch(`${gw.url}/api/passenger/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: pax2.cookie },
      body: JSON.stringify({ password: pax2.password }),
    });
    expect(delWithFuture.status).toBe(200);
    const delJson = (await delWithFuture.json()) as {
      erasureReceipt: { cancelledFutureBookings: number };
    };
    expect(delJson.erasureReceipt.cancelledFutureBookings).toBe(1);
    const slotAfterDel = gw.drivers.get(drv.driverId)!.ledger.getBookingById(drv.driverId, bk2.bookingId);
    expect(slotAfterDel?.status).toBe("CANCELLED");

    // --- W29-8: External A2A passenger agent (`Bearer orp_...`) can cancel own booking without cancelToken ---
    const paxA2a = await registerVerifiedPassenger(gw, sentEmails, {
      email: "pax-a2a-w29@example.com",
      displayName: "Agente IA Passageiro",
    });
    const paxOtherA2a = await registerVerifiedPassenger(gw, sentEmails, {
      email: "pax-other-a2a-w29@example.com",
      displayName: "Outro Agente IA",
    });

    const tok1Res = await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxA2a.cookie },
      body: JSON.stringify({ label: "Agente Teste", scopes: ["openride:quote", "openride:book"] }),
    });
    expect(tok1Res.status).toBe(201);
    const rawTok1 = ((await tok1Res.json()) as { rawToken: string }).rawToken;

    const tok2Res = await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxOtherA2a.cookie },
      body: JSON.stringify({ label: "Outro Agente", scopes: ["openride:quote", "openride:book"] }),
    });
    expect(tok2Res.status).toBe(201);
    const rawTok2 = ((await tok2Res.json()) as { rawToken: string }).rawToken;

    const a2aUrl = `${gw.url}/a2a/${encodeURIComponent(drv.driverId)}`;
    const client1 = new PassengerAgentClient({ bearerToken: rawTok1 });
    const client2 = new PassengerAgentClient({ bearerToken: rawTok2 });

    const a2aQuote = await client1.requestQuote(a2aUrl, {
      kind: "openride.quote_request",
      requestId: `req_a2a_${crypto.randomBytes(4).toString("hex")}`,
      passengerId: paxA2a.passengerId,
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
      dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Sé" },
      scheduledAtIso: new Date(nowMs + 48 * 3_600_000).toISOString(),
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(a2aQuote.response.kind).toBe("openride.quote_offer");
    if (a2aQuote.response.kind !== "openride.quote_offer") throw new Error("expected quote_offer");

    // Confirm directly via A2A WITHOUT optional cancelTokenHash
    const a2aConfirm = await client1.confirmBooking(
      a2aQuote.response,
      {
        kind: "openride.confirm_booking",
        idempotencyKey: `idem_a2a_${crypto.randomBytes(6).toString("hex")}`,
        quoteId: a2aQuote.response.quoteId,
        passengerId: paxA2a.passengerId,
        acceptedFareCents: a2aQuote.response.fareCents,
        paymentMethod: "pix_on_pickup",
      },
      { taskId: a2aQuote.taskId, contextId: a2aQuote.contextId },
    );
    expect(a2aConfirm.response.kind).toBe("openride.booking_receipt");
    if (a2aConfirm.response.kind !== "openride.booking_receipt") throw new Error("expected receipt");
    const a2aBookingId = a2aConfirm.response.bookingId;

    // Foreign passenger A2A agent CANNOT cancel paxA2a's booking
    const foreignCancel = await client2.cancelBooking(a2aUrl, {
      kind: "openride.cancel_booking",
      bookingId: a2aBookingId,
      passengerId: paxA2a.passengerId,
      actor: "passenger",
      reason: "unauthorized_attempt",
    });
    const foreignPayload = extractDataPayloadFromTaskOrMessage(foreignCancel.raw) as {
      kind?: string;
    };
    expect(foreignPayload.kind).toBe("openride.rejection");

    // Owning passenger A2A agent CAN cancel its own booking cleanly using verified Bearer orp_...
    const ownCancel = await client1.cancelBooking(a2aUrl, {
      kind: "openride.cancel_booking",
      bookingId: a2aBookingId,
      passengerId: paxA2a.passengerId,
      actor: "passenger",
      reason: "change_of_plans",
    });
    const ownPayload = extractDataPayloadFromTaskOrMessage(ownCancel.raw) as {
      kind?: string;
    };
    expect(ownPayload.kind).toBe("openride.cancellation_receipt");

    // --- W29-9: Driver TOTP 2FA disable requires TOTP/recovery step-up + sends critical alert email ---
    const setup2fa = await fetch(`${gw.url}/api/me/2fa/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ method: "totp", currentPassword: drv.password }),
    });
    expect(setup2fa.status).toBe(200);
    const { secretBase32 } = (await setup2fa.json()) as { secretBase32: string };

    const confirm2fa = await fetch(`${gw.url}/api/me/2fa/confirm-totp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({
        currentPassword: drv.password,
        code: generateTotpCode(secretBase32, nowMs),
      }),
    });
    expect(confirm2fa.status).toBe(200);
    const { recoveryCodes } = (await confirm2fa.json()) as { recoveryCodes: string[] };
    expect(recoveryCodes.length).toBeGreaterThan(0);

    // Password-only disable MUST fail with 403 TWO_FACTOR_STEP_UP_REQUIRED
    const disableNoTotp = await fetch(`${gw.url}/api/me/2fa/disable`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ currentPassword: drv.password }),
    });
    expect(disableNoTotp.status).toBe(403);
    expect(((await disableNoTotp.json()) as { code: string }).code).toBe(
      "TWO_FACTOR_STEP_UP_REQUIRED",
    );
    expect(gw.auth.getTwoFactorStatus(drv.driverId, nowMs).enabled).toBe(true);

    // Advance 35s -> valid fresh TOTP code (or recovery code) disables 2FA AND triggers critical alert email!
    nowMs += 35_000;
    const emailsBeforeDisable = sentEmails.length;
    const disableWithTotp = await fetch(`${gw.url}/api/me/2fa/disable`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({
        currentPassword: drv.password,
        totpCode: generateTotpCode(secretBase32, nowMs),
      }),
    });
    expect(disableWithTotp.status).toBe(200);
    expect(gw.auth.getTwoFactorStatus(drv.driverId, nowMs).enabled).toBe(false);

    await new Promise((r) => setTimeout(r, 40));
    const secEmail = sentEmails
      .slice(emailsBeforeDisable)
      .find((m) => m.toEmail === "drv-w29-auth@example.com" && m.priority === "critical");
    expect(secEmail?.subject).toContain("2FA");
  });

  it("W29-12: enforces rate limit on /api/me/block, returns 429 WALLET_QUOTA_EXCEEDED on single-entry wallet endpoints, and caps demo guest carpool reservations at 5", async () => {
    const dir = makeTempDir("openride-w29-limits-");
    const nowMs = Date.parse("2026-12-21T15:00:00.000Z");

    // 1. Demo-mode gateway (requirePassengerAuth: false) -> guest carpool reservations from one IP capped at 5
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: true,
      port: 0,
      dataDir: dir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      now: () => new Date(nowMs),
    });
    activeGateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-w29-lim@example.com",
      displayName: "Motorista Limites W29",
    });

    // Publish 3 carpool routes (total 9 seats) directly via store
    const routeIds: string[] = [];
    for (let d = 1; d <= 3; d++) {
      const pub = gw.carpoolStore.publishRoute(
        drv.driverId,
        "Motorista Limites W29",
        makeCarpoolPayload(new Date(nowMs + d * 86_400_000).toISOString()),
        new Date(nowMs).toISOString(),
      );
      expect(pub.ok).toBe(true);
      if (pub.ok) routeIds.push(pub.route.routeId);
    }

    let guestReserved = 0;
    let guestCapped = false;
    for (let i = 0; i < 6; i++) {
      const targetRouteId = routeIds[Math.floor(i / 2)]!;
      const r = await fetch(`${gw.url}/api/public/carpool/routes/${targetRouteId}/reserve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerName: `Guest ${i + 1}`,
          seatsRequested: 1,
          pickupPointId: "pt-cwb",
          dropoffPointId: "pt-sp",
        }),
      });
      if (r.status === 201) {
        guestReserved += 1;
      } else if (r.status === 409) {
        const j = (await r.json()) as { code: string };
        expect(j.code).toBe("SEATS_EXHAUSTED");
        guestCapped = true;
      }
    }
    expect(guestReserved).toBe(5);
    expect(guestCapped).toBe(true);

    // 2. /api/me/block rate limit triggers 429 on rapid burst
    let block429 = false;
    for (let i = 0; i < 12; i++) {
      const start = new Date(nowMs + (24 + i * 2) * 3_600_000).toISOString();
      const end = new Date(nowMs + (25 + i * 2) * 3_600_000).toISOString();
      const r = await fetch(`${gw.url}/api/me/block`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.cookie },
        body: JSON.stringify({ startAtIso: start, endAtIso: end, reason: `blk_${i}` }),
      });
      if (r.status === 429) {
        block429 = true;
        break;
      }
    }
    expect(block429).toBe(true);

    // 3. Wallet single-entry endpoints map WALLET_QUOTA_EXCEEDED -> 429 (not 500!)
    const finDbPath = path.join(dir, "wallet-quota-test.sqlite");
    const financeStore = new SqliteDriverFinanceStore(finDbPath);
    let server: import("node:http").Server | null = null;
    try {
      const origRecordEntry = financeStore.recordEntry.bind(financeStore);
      let recordedCount = 0;
      financeStore.recordEntry = ((driverId, input, ts) => {
        if (recordedCount >= 1) {
          throw new Error("WALLET_QUOTA_EXCEEDED: limite máximo de lançamentos atingido.");
        }
        recordedCount += 1;
        return origRecordEntry(driverId, input, ts);
      }) as typeof financeStore.recordEntry;
      const policy = gw.drivers.get(drv.driverId)!.policy;
      const issued = financeStore.createFinanceApiKey(drv.driverId, "Key Test", [
        "openride:finance:read",
        "openride:finance:write",
      ]);
      const stubLedger = {
        listBookingSettlements: () => [],
        listAllBookingSettlements: () => [],
      } as unknown as ScheduleLedgerPort;
      const finCtx = {
        driverId: drv.driverId,
        policy,
        ledger: stubLedger,
        financeStore,
        savePolicyOperatingCostPerKmCents: () => policy,
      };
      const app = express();
      app.use(express.json());
      app.use(
        createWalletAndMoedaRouter({
          requireDriverSession: () => ({
            driverId: drv.driverId,
            email: "drv-w29-lim@example.com",
            displayName: "Motorista Limites W29",
            city: "São Paulo",
          }),
          getDriverFinanceContext: (id) => (id === drv.driverId ? finCtx : undefined),
          listAllDriverFinanceContexts: () => [finCtx],
          isCloudSyncEnabled: () => true,
          setCloudSyncEnabled: () => {},
          verifySharedFinanceApiKey: (rawKey, nowIso) =>
            financeStore.verifyFinanceApiKey(rawKey, nowIso),
          peerAuth: new HmacJwtPeerAuth("test-secret-key-w29-minimum-32-chars"),
          nowMs: () => nowMs,
        }),
      );
      server = await new Promise<import("node:http").Server>((resolve) => {
        const s = app.listen(0, "127.0.0.1", () => resolve(s));
      });
      const port = (server.address() as { port: number }).port;
      const base = `http://127.0.0.1:${port}`;
      const sampleEntry = {
        entryType: "expense",
        category: "Combustível",
        amountCents: 5000,
        date: "2026-12-21",
        description: "Abastecimento 1",
      };

      const first = await fetch(`${base}/api/me/wallet/entries`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(sampleEntry),
      });
      expect(first.status).toBe(201);

      const secondSession = await fetch(`${base}/api/me/wallet/entries`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...sampleEntry, description: "Abastecimento 2" }),
      });
      expect(secondSession.status).toBe(429);
      expect(((await secondSession.json()) as { code: string }).code).toBe("WALLET_QUOTA_EXCEEDED");

      const secondApiKey = await fetch(`${base}/api/v1/finance/transactions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-OpenRide-Finance-Key": issued.rawKey,
        },
        body: JSON.stringify({ ...sampleEntry, description: "Abastecimento 3" }),
      });
      expect(secondApiKey.status).toBe(429);
      expect(((await secondApiKey.json()) as { code: string }).code).toBe("WALLET_QUOTA_EXCEEDED");
    } finally {
      if (server) {
        await new Promise<void>((resolve) => server!.close(() => resolve()));
      }
      financeStore.close();
    }
  });
});
