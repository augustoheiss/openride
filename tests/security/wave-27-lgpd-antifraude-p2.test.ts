import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import express from "express";
import { afterEach, describe, expect, it } from "vitest";
import {
  computeCarpoolSegmentSeatCents,
  DriverPolicySchema,
  evaluateCarpoolCostCap,
  HmacJwtPeerAuth,
  type ScheduleLedgerPort,
} from "@openride/protocol";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import { SqliteDriverFinanceStore } from "@openride/finance-engine";
import { snapToH3Center } from "@openride/telemetry";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import {
  AvatarValidationError,
  stripJpegMetadata,
  stripWebpMetadata,
} from "../../apps/pilot-gateway/src/avatar-store.js";
import { formatOpenRideAlertMessage } from "../../apps/pilot-gateway/src/dispatch-matcher.js";
import { formatOpenRideAlertEmail } from "../../apps/pilot-gateway/src/email-alerts.js";
import {
  GOOGLE_SIGNUP_COOKIE_NAME,
  signGoogleSignupToken,
} from "../../apps/pilot-gateway/src/driver-auth.js";
import {
  buildAvatarScopedToken,
  verifyAvatarScopedToken,
} from "../../apps/pilot-gateway/src/gateway-helpers.js";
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

function buildMinimalValidJpeg(trailingAfterEoi?: Buffer): Buffer {
  const soi = Buffer.from([0xff, 0xd8]);
  const sos = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x11, 0x22]);
  const eoi = Buffer.from([0xff, 0xd9]);
  return trailingAfterEoi
    ? Buffer.concat([soi, sos, eoi, trailingAfterEoi])
    : Buffer.concat([soi, sos, eoi]);
}

function buildWebpChunk(fourcc: string, payload: Buffer): Buffer {
  const header = Buffer.alloc(8);
  header.write(fourcc, 0, 4, "ascii");
  header.writeUInt32LE(payload.length, 4);
  const pad = payload.length % 2 === 1 ? Buffer.from([0x00]) : Buffer.alloc(0);
  return Buffer.concat([header, payload, pad]);
}

function buildSyntheticWebp(chunks: Buffer[], trailingBytes?: Buffer): Buffer {
  const body = Buffer.concat(chunks);
  const riff = Buffer.alloc(12);
  riff.write("RIFF", 0, "ascii");
  riff.writeUInt32LE(4 + body.length, 4);
  riff.write("WEBP", 8, "ascii");
  return trailingBytes ? Buffer.concat([riff, body, trailingBytes]) : Buffer.concat([riff, body]);
}

async function registerAndVerifyPassenger(
  gw: RunningPilotGateway,
  sentEmails: EmailAlertSendInput[],
  input: { email: string; displayName: string; password: string },
): Promise<{ passengerId: string; cookie: string; verifyToken: string }> {
  const before = sentEmails.length;
  const reg = await fetch(`${gw.url}/api/passenger/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...input, termsAccepted: true }),
  });
  expect(reg.status).toBe(201);
  const mail = sentEmails.slice(before).find((m) => m.toEmail === input.email);
  const match = mail?.text.match(/verify-email\?token=([A-Za-z0-9._%-]+)/);
  expect(match?.[1]).toBeTruthy();
  const verifyToken = decodeURIComponent(match![1]!);
  const ver = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: verifyToken }),
  });
  expect(ver.status).toBe(200);
  const json = (await ver.json()) as { passenger: { passengerId: string } };
  return {
    passengerId: json.passenger.passengerId,
    cookie: extractCookies(ver),
    verifyToken,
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

describe("Wave 27 — LGPD Location/Client Hygiene, Antifraud (PIN/Carpool/Refund/Wait) & Auth Hardening", () => {
  it("RT-P1-8: snaps available driver GPS to H3 Res-8 on /map, supports showLiveOnPublicMap opt-out, and filters/approximates /api/me/open-requests pre-accept", async () => {
    const dir = makeTempDir("openride-w27-p1-8-");
    const sentEmails: EmailAlertSendInput[] = [];
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      requirePassengerAuth: true,
      port: 0,
      dataDir: dir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      emailAlertNotifier: {
        providerName: "resend",
        sendEmailAlert: async (e) => {
          sentEmails.push(e);
          return { ok: true, provider: "resend" };
        },
      },
    });
    activeGateways.push(gw);

    // Register São Paulo driver
    const regDrv = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-w27-geo@example.com",
        password: "StrongPassword#2026",
        displayName: "Motorista Geo W27",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "drv-w27-geo@example.com",
        termsAccepted: true,
        hasEarDeclaration: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regDrv.status).toBe(201);
    const drvCookie = extractCookies(regDrv);
    const drvId = ((await regDrv.json()) as { driver: { driverId: string } }).driver.driverId;

    // 1. Exact home/garage coordinates sent to /api/me/gps MUST be snapped to H3 Res-8 on public /api/telemetry/snapshot
    const exactLat = -23.5614123;
    const exactLng = -46.6559876;
    const expectedH3 = snapToH3Center(exactLat, exactLng, 8);
    const gpsRes = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ lat: exactLat, lng: exactLng, speedKmh: 38, headingDeg: 145 }),
    });
    expect(gpsRes.status).toBe(200);

    const snapRes = await fetch(`${gw.url}/api/telemetry/snapshot`);
    const snap = (await snapRes.json()) as {
      activeVehicles: Array<{
        bookableDriverId?: string;
        lat: number;
        lng: number;
        speedKmh: number;
        status: string;
      }>;
    };
    const pin = snap.activeVehicles.find((v) => v.bookableDriverId === drvId);
    expect(pin).toBeDefined();
    expect(pin!.status).toBe("available");
    expect(pin!.lat).toBeCloseTo(expectedH3.lat, 5);
    expect(pin!.lng).toBeCloseTo(expectedH3.lng, 5);
    expect(Math.abs(pin!.lat - exactLat) + Math.abs(pin!.lng - exactLng)).toBeGreaterThan(0.0001);
    expect(pin!.speedKmh).toBe(0);

    // 2. Opting out via showLiveOnPublicMap: false hides driver from public /map while staying online
    const privRes = await fetch(`${gw.url}/api/me/profile-privacy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ showLiveOnPublicMap: false }),
    });
    expect(privRes.status).toBe(200);

    const snapHidden = (await (await fetch(`${gw.url}/api/telemetry/snapshot`)).json()) as {
      activeVehicles: Array<{ bookableDriverId?: string }>;
    };
    expect(snapHidden.activeVehicles.find((v) => v.bookableDriverId === drvId)).toBeUndefined();

    const gpsWhileDiscreet = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ lat: exactLat, lng: exactLng }),
    });
    expect(gpsWhileDiscreet.status).toBe(200);
    const snapStillHidden = (await (await fetch(`${gw.url}/api/telemetry/snapshot`)).json()) as {
      activeVehicles: Array<{ bookableDriverId?: string }>;
    };
    expect(snapStillHidden.activeVehicles.find((v) => v.bookableDriverId === drvId)).toBeUndefined();

    // 3. Open requests: nearby SP request + distant Curitiba request (~340 km away)
    const pax = await registerAndVerifyPassenger(gw, sentEmails, {
      email: "pax-w27-geo@example.com",
      displayName: "Passageiro Geo",
      password: "PaxPassword#2026",
    });
    const futureIso = new Date(Date.now() + 2 * 3_600_000).toISOString();
    const spPickupExact = { lat: -23.55052, lng: -46.63331, zoneLabel: "Centro SP" };
    const spDropoffExact = { lat: -23.62611, lng: -46.65639, zoneLabel: "Congonhas" };
    const reqSp = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({
        passengerName: "Passageiro Geo",
        pickup: spPickupExact,
        dropoff: spDropoffExact,
        scheduledAtIso: futureIso,
        minPriceCents: 3500,
        maxPriceCents: 5500,
        notes: "Portao azul numero 42 apto 10 interfone 402",
      }),
    });
    expect(reqSp.status).toBe(201);
    const spId = ((await reqSp.json()) as { request: { requestId: string } }).request.requestId;

    const reqCwb = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({
        passengerName: "Passageiro Geo",
        pickup: { lat: -25.4284, lng: -49.2733, zoneLabel: "Centro Curitiba" },
        dropoff: { lat: -25.5317, lng: -49.1761, zoneLabel: "Aeroporto Afonso Pena" },
        scheduledAtIso: futureIso,
        minPriceCents: 4500,
        maxPriceCents: 7000,
      }),
    });
    expect(reqCwb.status).toBe(201);
    const cwbId = ((await reqCwb.json()) as { request: { requestId: string } }).request.requestId;

    const boardRes = await fetch(`${gw.url}/api/me/open-requests`, {
      headers: { Cookie: drvCookie },
    });
    expect(boardRes.status).toBe(200);
    const board = (await boardRes.json()) as {
      openRequests: Array<{
        requestId: string;
        pickup: { lat: number; lng: number };
        dropoff: { lat: number; lng: number };
        coordinatesApproximate?: boolean;
        notes?: string;
        hasNotes?: boolean;
      }>;
    };
    // Cross-region Curitiba ride MUST be filtered out for São Paulo driver
    expect(board.openRequests.some((r) => r.requestId === cwbId)).toBe(false);
    const spItem = board.openRequests.find((r) => r.requestId === spId);
    expect(spItem).toBeDefined();
    expect(spItem!.coordinatesApproximate).toBe(true);
    expect(spItem!.notes).toBeUndefined();
    expect(spItem!.hasNotes).toBe(true);
    const approxSp = snapToH3Center(spPickupExact.lat, spPickupExact.lng, 8);
    expect(spItem!.pickup.lat).toBeCloseTo(approxSp.lat, 5);
    expect(spItem!.pickup.lng).toBeCloseTo(approxSp.lng, 5);
  });

  it("RT-P2-1 & RT-P2-3: enforces monotonic 15-attempt PIN lifetime lock + >3h early-start block + active SSE close & ?at= avatar expiry post-ride", async () => {
    const dir = makeTempDir("openride-w27-pin-track-");
    let fakeNowMs = Date.parse("2026-12-21T10:00:00.000Z");
    const sentEmails: EmailAlertSendInput[] = [];
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      port: 0,
      dataDir: dir,
      startFleetSimulator: false,
      now: () => new Date(fakeNowMs),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      emailAlertNotifier: {
        providerName: "resend",
        sendEmailAlert: async (e) => {
          sentEmails.push(e);
          return { ok: true, provider: "resend" };
        },
      },
    });
    activeGateways.push(gw);

    // Register discreet driver + upload avatar
    const regDrv = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-w27-pin@example.com",
        password: "StrongPassword#2026",
        displayName: "Motorista PIN W27",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "drv-w27-pin@example.com",
        termsAccepted: true,
        hasEarDeclaration: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regDrv.status).toBe(201);
    const drvCookie = extractCookies(regDrv);
    const drvId = ((await regDrv.json()) as { driver: { driverId: string } }).driver.driverId;

    const avRes = await fetch(`${gw.url}/api/me/avatar`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ dataBase64: buildMinimalValidJpeg().toString("base64") }),
    });
    expect(avRes.status).toBe(201);

    const pax = await registerAndVerifyPassenger(gw, sentEmails, {
      email: "pax-w27-pin@example.com",
      displayName: "Passageiro PIN",
      password: "PaxPassword#2026",
    });

    // Book a ride scheduled +5 hours from fakeNowMs
    const scheduledIso = new Date(fakeNowMs + 5 * 3_600_000).toISOString();
    const openReq = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({
        passengerName: "Passageiro PIN",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: scheduledIso,
        minPriceCents: 4000,
        maxPriceCents: 6000,
      }),
    });
    expect(openReq.status).toBe(201);
    const reqId = ((await openReq.json()) as { request: { requestId: string } }).request.requestId;

    const acc = await fetch(`${gw.url}/api/me/open-requests/${encodeURIComponent(reqId)}/accept`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ acceptedFareCents: 5000 }),
    });
    expect(acc.status).toBe(200);
    const bookingId = ((await acc.json()) as { booking: { bookingId: string } }).booking.bookingId;

    // Fetch passenger tracking snapshot to obtain real boardingPin, shareTrackingUrl, and scoped ?at= avatarUrl
    const statusRes = await fetch(
      `${gw.url}/api/public/booking-status/${encodeURIComponent(drvId)}/${encodeURIComponent(bookingId)}`,
      { headers: { Cookie: pax.cookie } },
    );
    expect(statusRes.status).toBe(200);
    const snap = (await statusRes.json()) as {
      boardingPin: string;
      shareTrackingUrl: string;
      driverAvatarUrl: string;
    };
    expect(snap.boardingPin).toMatch(/^\d{4}$/);
    expect(snap.driverAvatarUrl).toContain("at=");
    const wrongPin = snap.boardingPin === "0000" ? "1111" : "0000";

    // While ride is active, scoped ?at= avatar URL works (200)
    const activeAvatarRes = await fetch(`${gw.url}${snap.driverAvatarUrl}`);
    expect(activeAvatarRes.status).toBe(200);

    // 1. Hard >3h early-start block: even with the VALID PIN, starting 5h early without passenger confirmation returns 409 TOO_EARLY_TO_START
    const earlyStart = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: snap.boardingPin }),
      },
    );
    expect(earlyStart.status).toBe(409);
    expect(((await earlyStart.json()) as { code: string }).code).toBe("TOO_EARLY_TO_START");

    // 2. Monotonic lifetime PIN lockout (5 -> 15m, 10 -> 60m, 15 -> 423 BOARDING_PIN_EXHAUSTED forever)
    for (let i = 1; i <= 5; i += 1) {
      const r = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/status`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: wrongPin }),
      });
      expect(r.status).toBe(i < 5 ? 422 : 429);
    }

    // Advance 16 min -> 2nd window (6..10) triggers 60-min exponential backoff
    fakeNowMs += 16 * 60_000;
    let tenthRetryAfter = 0;
    for (let i = 6; i <= 10; i += 1) {
      const r = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/status`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: wrongPin }),
      });
      expect(r.status).toBe(i < 10 ? 422 : 429);
      if (i === 10) tenthRetryAfter = Number(r.headers.get("retry-after") ?? "0");
    }
    expect(tenthRetryAfter).toBeGreaterThanOrEqual(3500);

    // Advance 61 min -> 3rd window (11..15) hits permanent 423 BOARDING_PIN_EXHAUSTED
    fakeNowMs += 61 * 60_000;
    for (let i = 11; i <= 15; i += 1) {
      const r = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/status`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: wrongPin }),
      });
      expect(r.status).toBe(i < 15 ? 422 : 423);
    }

    // Advance into normal ride window (+4h) -> even the VALID PIN is now permanently blocked (423)!
    fakeNowMs += 4 * 3_600_000;
    const validPinAfterExhaust = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: snap.boardingPin }),
      },
    );
    expect(validPinAfterExhaust.status).toBe(423);
    expect(((await validPinAfterExhaust.json()) as { code: string }).code).toBe(
      "BOARDING_PIN_EXHAUSTED",
    );

    // Explicit passenger boarding confirmation unlocks IN_PROGRESS cleanly
    const paxConfirm = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drvId)}/${encodeURIComponent(bookingId)}/confirm-boarding`,
      { method: "POST", headers: { Cookie: pax.cookie } },
    );
    expect(paxConfirm.status).toBe(200);

    const startNow = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ status: "IN_PROGRESS" }),
      },
    );
    expect(startNow.status).toBe(200);

    // 3. RT-P2-3: Open SSE stream on /api/public/track/:shareToken/stream, complete ride, advance +35m, sweep closes SSE & denies ?at= avatar!
    const shareToken = snap.shareTrackingUrl.split("/track/")[1]!;
    const sseAbort = new AbortController();
    const sseRes = await fetch(
      `${gw.url}/api/public/track/${encodeURIComponent(shareToken)}/stream`,
      { signal: sseAbort.signal },
    );
    expect(sseRes.status).toBe(200);
    const reader = sseRes.body!.getReader();
    const firstChunk = await reader.read();
    expect(new TextDecoder().decode(firstChunk.value)).toContain(bookingId);

    const comp = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/complete`, {
      method: "POST",
      headers: { Cookie: drvCookie },
    });
    expect(comp.status).toBe(200);

    // Advance 35 min after COMPLETED (no SOS)
    fakeNowMs += 35 * 60_000;
    await gw.rideMonitor.runTick(fakeNowMs);

    // Drain SSE until EOF -> must receive tracking_expired event and end cleanly!
    let sseTail = "";
    for (let k = 0; k < 5; k += 1) {
      const next = await reader.read();
      if (next.value) sseTail += new TextDecoder().decode(next.value);
      if (next.done) break;
    }
    expect(sseTail).toContain("tracking_expired");

    // Scoped ?at= avatar URL is now denied (404) for discreet driver after terminal+30m!
    const expiredAvatarRes = await fetch(`${gw.url}${snap.driverAvatarUrl}`);
    expect(expiredAvatarRes.status).toBe(404);

    // Also unit-verify signed TTL expiration in verifyAvatarScopedToken
    const shortAt = buildAvatarScopedToken("secret-key", "drv1", "bk1", "hash1", 1000);
    expect(verifyAvatarScopedToken(shortAt, "secret-key", "drv1", "bk1", "hash1", 999_000)).toBe(true);
    expect(verifyAvatarScopedToken(shortAt, "secret-key", "drv1", "bk1", "hash1", 1_001_000)).toBe(false);
  });

  it("RT-P2-4, RT-P2-5, RT-P2-8 & RT-P2-11: kills Login CSRF on verify-email, requires step-up/unlink for driver_link + revokes orfk_ on password change, enforces IP-independent rate limits, O(1) finance lookup, pending-signup cookie & /status privacy", async () => {
    const dir = makeTempDir("openride-w27-auth-");
    const sentEmails: EmailAlertSendInput[] = [];
    const networkSecret = "test-wave27-network-secret-0123456789abcdef";
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      trustProxy: true,
      networkSecret,
      reviewerPassword: "ReviewerStrong#2026",
      googleOAuth: {
        clientId: "test-client-id.apps.googleusercontent.com",
        clientSecret: "test-client-secret",
      },
      port: 0,
      dataDir: dir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      emailAlertNotifier: {
        providerName: "resend",
        sendEmailAlert: async (e) => {
          sentEmails.push(e);
          return { ok: true, provider: "resend" };
        },
      },
    });
    activeGateways.push(gw);

    // --- RT-P2-4: GET verify-email never mutates or sets cookie; POST preserves different active passenger session ---
    const paxA = await registerAndVerifyPassenger(gw, sentEmails, {
      email: "pax-a-w27@example.com",
      displayName: "Passageiro A",
      password: "PasswordA#2026",
    });

    const beforeB = sentEmails.length;
    const regB = await fetch(`${gw.url}/api/passenger/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "pax-b-w27@example.com",
        displayName: "Passageiro B",
        password: "PasswordB#2026",
        termsAccepted: true,
      }),
    });
    expect(regB.status).toBe(201);
    const tokenB = decodeURIComponent(
      sentEmails
        .slice(beforeB)
        .find((m) => m.toEmail === "pax-b-w27@example.com")!
        .text.match(/verify-email\?token=([A-Za-z0-9._%-]+)/)![1]!,
    );

    const getVer = await fetch(
      `${gw.url}/api/passenger/auth/verify-email?token=${encodeURIComponent(tokenB)}`,
      { redirect: "manual", headers: { Cookie: paxA.cookie } },
    );
    expect(getVer.status).toBe(302);
    expect(getVer.headers.get("set-cookie")).toBeNull();
    expect(getVer.headers.get("location")).toContain("/book?verifyEmailToken=");

    // Still unverified because GET did not mutate DB!
    const loginBStillUnverified = await fetch(`${gw.url}/api/passenger/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "pax-b-w27@example.com", password: "PasswordB#2026" }),
    });
    expect(loginBStillUnverified.status).toBe(403);

    // POST verify-email while victim A is logged in -> verifies B, preserves A's session (no Set-Cookie overwrite!)
    const postVer = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxA.cookie },
      body: JSON.stringify({ token: tokenB }),
    });
    expect(postVer.status).toBe(200);
    expect(postVer.headers.get("set-cookie")).toBeNull();
    const postVerJson = (await postVer.json()) as { emailVerified: boolean; sessionPreserved: boolean };
    expect(postVerJson.emailVerified).toBe(true);
    expect(postVerJson.sessionPreserved).toBe(true);

    // --- RT-P2-5 & RT-P2-11: Step-up driver_link, unlink, revoke orfk_ on password change, pending-signup cookie, /status privacy ---
    const regDrv = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-w27-auth@example.com",
        password: "OldDrvPassword#2026",
        displayName: "Motorista Auth W27",
        city: "Curitiba",
        state: "PR",
        baseLocation: { lat: -25.4284, lng: -49.2733 },
        pixKey: "drv-w27-auth@example.com",
        termsAccepted: true,
        hasEarDeclaration: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regDrv.status).toBe(201);
    let drvCookie = extractCookies(regDrv);
    const drvId = ((await regDrv.json()) as { driver: { driverId: string } }).driver.driverId;

    // /api/public/drivers/:id/status omits city for pending/suspended accounts
    const statusPending = (await (
      await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(drvId)}/status`)
    ).json()) as { status: string; city?: string; message: string };
    expect(statusPending.status).toBe("pending_verification");
    expect(statusPending.city).toBeUndefined();
    expect(statusPending.message).not.toContain("CNH em renovação");

    // /api/auth/google/pending-signup returns pending:false without cookie, and pending:true with signed HttpOnly cookie
    const noPending = (await (
      await fetch(`${gw.url}/api/auth/google/pending-signup`)
    ).json()) as { pending: boolean };
    expect(noPending.pending).toBe(false);
    const signedSignup = signGoogleSignupToken(
      { sub: "g-sub-123", email: "new-drv@example.com", name: "Novo Motorista" },
      networkSecret,
    );
    const yesPending = (await (
      await fetch(`${gw.url}/api/auth/google/pending-signup`, {
        headers: { Cookie: `${GOOGLE_SIGNUP_COOKIE_NAME}=${encodeURIComponent(signedSignup)}` },
      })
    ).json()) as { pending: boolean; email?: string; name?: string };
    expect(yesPending).toEqual({
      pending: true,
      email: "new-drv@example.com",
      name: "Novo Motorista",
    });

    // driver_link without step-up intent -> 403 STEP_UP_REQUIRED
    const linkNoStepUp = await fetch(`${gw.url}/api/auth/google/start?role=driver_link`, {
      redirect: "manual",
      headers: { Cookie: drvCookie },
    });
    expect(linkNoStepUp.status).toBe(403);
    expect(((await linkNoStepUp.json()) as { code: string }).code).toBe("STEP_UP_REQUIRED");

    // Wrong password on step-up intent -> 403
    const badIntent = await fetch(`${gw.url}/api/me/google-link/intent`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ currentPassword: "WrongPassword" }),
    });
    expect(badIntent.status).toBe(403);

    // Valid password on step-up intent -> 200 + intent cookie unlocks /api/auth/google/start?role=driver_link
    const okIntent = await fetch(`${gw.url}/api/me/google-link/intent`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ currentPassword: "OldDrvPassword#2026" }),
    });
    expect(okIntent.status).toBe(200);
    const intentCookie = extractCookies(okIntent);
    const linkWithStepUp = await fetch(`${gw.url}/api/auth/google/start?role=driver_link`, {
      redirect: "manual",
      headers: { Cookie: `${drvCookie}; ${intentCookie}` },
    });
    expect(linkWithStepUp.status).toBe(302);

    // Silent overwrite blocked & explicit DELETE /api/me/google-link works
    expect(gw.auth.linkDriverGoogleSub(drvId, "google-sub-owner-1").ok).toBe(true);
    expect(gw.auth.linkDriverGoogleSub(drvId, "google-sub-attacker-2").ok).toBe(false);
    const unlinkRes = await fetch(`${gw.url}/api/me/google-link`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ currentPassword: "OldDrvPassword#2026" }),
    });
    expect(unlinkRes.status).toBe(200);
    expect(((await unlinkRes.json()) as { unlinked: boolean }).unlinked).toBe(true);
    expect(gw.auth.linkDriverGoogleSub(drvId, "google-sub-owner-new").ok).toBe(true);

    // Enable cloud wallet, mint orfk_ key, verify 200, then change password -> orfk_ MUST be revoked (401)!
    const optIn = await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ mode: "cloud_opt_in" }),
    });
    expect(optIn.status).toBe(200);

    const keyRes = await fetch(`${gw.url}/api/me/wallet/api-keys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ label: "Planilha W27", scopes: ["openride:finance:read"] }),
    });
    expect(keyRes.status).toBe(201);
    const rawFinKey = ((await keyRes.json()) as { rawKey: string }).rawKey;

    const finOk = await fetch(`${gw.url}/api/v1/finance/summary`, {
      headers: { "X-OpenRide-Finance-Key": rawFinKey },
    });
    expect(finOk.status).toBe(200);

    const chPw = await fetch(`${gw.url}/api/me/password`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({
        currentPassword: "OldDrvPassword#2026",
        newPassword: "NewDrvPassword#2026",
      }),
    });
    expect(chPw.status).toBe(200);
    drvCookie = extractCookies(chPw);

    const finRevoked = await fetch(`${gw.url}/api/v1/finance/summary`, {
      headers: { "X-OpenRide-Finance-Key": rawFinKey },
    });
    expect(finRevoked.status).toBe(401);

    // --- RT-P2-8: IP-independent global admin rate limit (15 failures across 15 distinct IPs -> 16th returns 429) ---
    for (let i = 1; i <= 15; i += 1) {
      const r = await fetch(`${gw.url}/api/admin/auth/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": `198.51.100.${i}`,
        },
        body: JSON.stringify({ password: "wrong-admin-password" }),
      });
      expect(r.status).toBe(401);
    }
    const admin16 = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "198.51.100.250",
      },
      body: JSON.stringify({ password: "wrong-admin-password" }),
    });
    expect(admin16.status).toBe(429);

    // Per-email forgot-password rate limit across distinct IPs (3 allowed, 4th -> 429)
    for (let i = 1; i <= 3; i += 1) {
      const r = await fetch(`${gw.url}/api/auth/forgot-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": `203.0.113.${i}`,
        },
        body: JSON.stringify({ email: "drv-w27-auth@example.com" }),
      });
      expect(r.status).toBe(200);
    }
    const forgot4 = await fetch(`${gw.url}/api/auth/forgot-password`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "203.0.113.99",
      },
      body: JSON.stringify({ email: "drv-w27-auth@example.com" }),
    });
    expect(forgot4.status).toBe(429);
  });

  it("RT-P2-6: prevents concurrent TOCTOU double-refund calls via atomic BEGIN IMMEDIATE claim", async () => {
    const dir = makeTempDir("openride-w27-refund-");
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      requirePassengerAuth: false,
      allowPixSimulatorFallback: true,
      pixWebhookSecret: "test-w27-pix-webhook-secret-32-chars-min",
      port: 0,
      dataDir: dir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    activeGateways.push(gw);

    let pspCallCount = 0;
    const origRefund = gw.paymentAdapter.refundPixPayment.bind(gw.paymentAdapter);
    gw.paymentAdapter.refundPixPayment = async (input) => {
      pspCallCount += 1;
      await new Promise((r) => setTimeout(r, 80));
      return origRefund(input);
    };

    const regDrv = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-w27-ref@example.com",
        password: "StrongPassword#2026",
        displayName: "Motorista Refund",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "drv-w27-ref@example.com",
        defaultPaymentMode: "pix_api_prepaid",
        termsAccepted: true,
        hasEarDeclaration: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regDrv.status).toBe(201);
    const drvCookie = extractCookies(regDrv);
    const drvId = ((await regDrv.json()) as { driver: { driverId: string } }).driver.driverId;

    // Quote & confirm prepaid Pix ride
    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvId,
        passengerId: "pax_ref_w27",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: new Date(Date.now() + 4 * 3_600_000).toISOString(),
        allowHandoff: false,
      }),
    });
    expect(quoteRes.status).toBe(200);
    const quoteJson = (await quoteRes.json()) as {
      guestPassengerId?: string;
      response: { kind: string; quoteId: string; fareCents: number };
    };
    expect(quoteJson.response.kind).toBe("openride.quote_offer");

    const confRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: quoteJson.response.quoteId,
        passengerId: quoteJson.guestPassengerId,
        paymentMethod: "pix_api_prepaid",
      }),
    });
    expect(confRes.status).toBe(200);
    const conf = (await confRes.json()) as {
      response: { kind: string; bookingId: string; fareCents: number };
      passengerCancelToken: string;
    };
    expect(conf.response.kind).toBe("openride.booking_receipt");
    const bookingId = conf.response.bookingId;

    // Mark Pix paid via webhook
    const wh = await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-secret": "test-w27-pix-webhook-secret-32-chars-min",
      },
      body: JSON.stringify({
        driverId: drvId,
        bookingId,
        endToEndId: "E123456782026122112000000000001",
        paidAmountCents: conf.response.fareCents,
      }),
    });
    expect(wh.status).toBe(200);

    // Force initial refund failure via simulator insufficient funds -> paymentStatus becomes refund_pending
    gw.paymentAdapter.simulator.setDriverInsufficientFunds(drvId, true);
    const cancelRes = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        driverId: drvId,
        bookingId,
        cancelToken: conf.passengerCancelToken,
        reason: "Desistencia",
      }),
    });
    expect(cancelRes.status).toBe(200);
    gw.paymentAdapter.simulator.setDriverInsufficientFunds(drvId, false);
    pspCallCount = 0;

    // Fire 5 concurrent retry-refund requests -> atomic claim MUST allow ONLY 1 PSP execution!
    const concurrent = await Promise.all(
      Array.from({ length: 5 }, () =>
        fetch(
          `${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/retry-refund`,
          { method: "POST", headers: { Cookie: drvCookie } },
        ),
      ),
    );
    const statuses = concurrent.map((r) => r.status);
    expect(pspCallCount).toBe(1);
    expect(statuses.filter((s) => s === 200)).toHaveLength(1);
    expect(statuses.filter((s) => s === 409 || s === 429)).toHaveLength(4);
  });

  it("RT-P2-2, RT-P2-7, RT-P2-8 O(1), RT-P2-9, RT-P2-10 & RT-P1-9/P2-11 static hygiene", async () => {
    // 1. RT-P2-2: Anti-zig-zag detour cap + proportional segment seat cap
    const zigZag = evaluateCarpoolCostCap({
      originCity: "São Paulo",
      originState: "SP",
      destinationCity: "São Paulo",
      destinationState: "SP",
      departureAtIso: "2026-12-22T12:00:00.000Z",
      estimatedDistanceKm: 80,
      estimatedDurationMin: 120,
      estimatedTollsCents: 0,
      seatsTotal: 3,
      costSharePerSeatCents: 1800,
      fuelCentsPerKm: 95,
      waypoints: [
        { pointId: "p1", label: "Paulista", lat: -23.5614, lng: -46.6559, kind: "pickup", offsetMinutesFromDeparture: 0 },
        { pointId: "p2", label: "Guarulhos", lat: -23.4543, lng: -46.5337, kind: "both", offsetMinutesFromDeparture: 20 },
        { pointId: "p3", label: "Osasco", lat: -23.5325, lng: -46.7917, kind: "both", offsetMinutesFromDeparture: 40 },
        { pointId: "p4", label: "Santo Andre", lat: -23.6639, lng: -46.5383, kind: "both", offsetMinutesFromDeparture: 60 },
        { pointId: "p5", label: "Pinheiros", lat: -23.5667, lng: -46.6908, kind: "dropoff", offsetMinutesFromDeparture: 80 },
      ],
    });
    expect(zigZag.approved).toBe(false);
    expect(zigZag.detourCapped).toBe(true);
    expect(zigZag.violations.some((v) => v.code === "CARPOOL_COST_CAP_EXCEEDED")).toBe(true);

    const routeWaypoints = [
      { pointId: "sp", label: "São Paulo", lat: -23.5505, lng: -46.6333, kind: "pickup" as const, offsetMinutesFromDeparture: 0 },
      { pointId: "cps", label: "Campinas", lat: -22.9099, lng: -47.0626, kind: "both" as const, offsetMinutesFromDeparture: 80 },
      { pointId: "rp", label: "Ribeirão Preto", lat: -21.1704, lng: -47.8103, kind: "dropoff" as const, offsetMinutesFromDeparture: 240 },
    ];
    const fullSeat = computeCarpoolSegmentSeatCents({
      waypoints: routeWaypoints,
      pickupIdx: 0,
      dropoffIdx: 2,
      fullRouteSeatCents: 6000,
    });
    const partialSeat = computeCarpoolSegmentSeatCents({
      waypoints: routeWaypoints,
      pickupIdx: 0,
      dropoffIdx: 1,
      fullRouteSeatCents: 6000,
    });
    expect(fullSeat).toBe(6000);
    expect(partialSeat).toBeLessThan(3000);

    // 2. RT-P2-7: Multi-service counter-offer extraWaitMinutes surcharge via DeterministicNegotiationAdapter
    const { DeterministicNegotiationAdapter } = await import(
      "../../packages/agents/src/llm/deterministic-fallback-adapter.js"
    );
    const detAdapter = new DeterministicNegotiationAdapter();
    const towPolicy = DriverPolicySchema.parse({
      driverId: "tow-w27",
      displayName: "Guincho W27",
      primaryRole: "roadside.tow_truck",
      serviceRoles: ["roadside.tow_truck"],
      vehicleClass: "van",
      serviceArea: { city: "São Paulo", state: "SP", coverageZones: ["Paulista"] },
      baseLocation: { lat: -23.56, lng: -46.65, zoneLabel: "Paulista" },
      baseFareCents: 1500,
      pricePerKmCents: 300,
      pricePerMinCents: 80,
      minFareCents: 2000,
      operatingCostPerKmCents: 120,
      minNetPerKmCents: 150,
      extraWaitPerMinCents: 250,
      maxDeadheadKm: 40,
      quoteTtlSeconds: 300,
      holdTtlSeconds: 600,
      avoidZones: [],
      workingHours: [{ dayOfWeek: 2, startHour: 0, endHour: 24 }],
      handoff: { enabled: false, maxHops: 1, timeoutMs: 2000, maxFanOut: 1 },
      trustedPeers: [],
      compliance: {
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        verificationLevel: "kyc_verified",
      },
      defaultPaymentMode: "pix_on_pickup",
      cancellationPolicy: {
        freeGraceMinutesAfterBooking: 10,
        freeCancelMinHoursBeforePickup: 2,
        latePassengerRefundPercent: 50,
        driverCancelRefundPercent: 100,
      },
      timezone: "America/Sao_Paulo",
    });
    const prop = await detAdapter.evaluateException({
      policy: towPolicy,
      originalRequest: {
        kind: "openride.quote_request",
        requestId: "req-tow-1",
        passengerId: "pax-1",
        serviceRole: "roadside.tow_truck",
        pickup: { lat: -23.56, lng: -46.65, zoneLabel: "Paulista" },
        dropoff: { lat: -23.62, lng: -46.65, zoneLabel: "Oficina" },
        scheduledAtIso: "2026-12-22T12:00:00.000Z",
        passengersCount: 1,
        allowHandoff: false,
      },
      currentOffer: {
        kind: "openride.quote_offer",
        requestId: "req-tow-1",
        quoteId: "q-tow-1",
        providerDriverId: "tow-w27",
        providerDisplayName: "Guincho W27",
        providerUrl: "http://127.0.0.1:4999",
        handoffChain: ["tow-w27"],
        fareCents: 40_000,
        fareBrl: 400,
        scheduledAtIso: "2026-12-22T12:00:00.000Z",
        estimatedEndAtIso: "2026-12-22T12:30:00.000Z",
        expiresAtIso: "2026-12-22T11:55:00.000Z",
        estimatedDistanceKm: 8,
        estimatedDurationMin: 20,
        deadheadKm: 2,
        referralCreditCents: 0,
        policyAudit: { deterministic: true, llmInvoked: false, llmTokensUsed: 0, guardPassed: true, note: "ok" },
      },
      counterOffer: {
        kind: "openride.counter_offer",
        quoteId: "q-tow-1",
        passengerId: "pax-1",
        proposedFareCents: 40_000, // Same base fare, asking 120 min FREE wait!
        extraWaitMinutes: 120,
        notes: "Aguarde 2 horas no local",
      },
      route: { tripKm: 8, tripMinutes: 20, deadheadKm: 2, deadheadMinutes: 5, provider: "osrm" },
    });
    expect(prop.decision).toBe("reject");
    expect(prop.proposedFareCents).toBeGreaterThanOrEqual(40_000 + 120 * 250);

    // 3. RT-P2-8 O(1): verifySharedFinanceApiKey bypasses O(N) listAllDriverFinanceContexts completely
    const finDir = makeTempDir("openride-w27-fin-o1-");
    const finStore = new SqliteDriverFinanceStore(path.join(finDir, "finance.sqlite"));
    const minted = finStore.createFinanceApiKey("tow-w27", "O1 Test", ["openride:finance:read"]);
    const miniApp = express();
    miniApp.use(express.json());
    miniApp.use(
      createWalletAndMoedaRouter({
        requireDriverSession: () => null,
        getDriverFinanceContext: (id) =>
          id === "tow-w27"
            ? {
                driverId: "tow-w27",
                policy: towPolicy,
                ledger: {
                  listAllBookingSettlements: () => [],
                } as unknown as ScheduleLedgerPort,
                financeStore: finStore,
                savePolicyOperatingCostPerKmCents: () => towPolicy,
              }
            : undefined,
        listAllDriverFinanceContexts: () => {
          throw new Error("RT-P2-8 REGRESSION: O(N) listAllDriverFinanceContexts MUST NOT be called!");
        },
        verifySharedFinanceApiKey: (raw, nowIso) => finStore.verifyFinanceApiKey(raw, nowIso),
        isCloudSyncEnabled: () => true,
        setCloudSyncEnabled: () => {},
        peerAuth: new HmacJwtPeerAuth("test-secret-0123456789abcdef0123456789"),
      }),
    );
    const srv = miniApp.listen(0);
    try {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      const o1Res = await fetch(`http://127.0.0.1:${port}/api/v1/finance/summary`, {
        headers: { "X-OpenRide-Finance-Key": minted.rawKey },
      });
      expect(o1Res.status).toBe(200);
    } finally {
      srv.close();
      finStore.close();
    }

    // 4. RT-P2-9: Anti-phishing sanitization in WhatsApp and Email alerts
    const evilReq = {
      requestId: "req-phish-1",
      passengerId: "pax-1",
      passengerName: "Teste",
      pickup: {
        lat: -23.56,
        lng: -46.65,
        zoneLabel: "Paulista\r\n*URGENTE* \u202E acesse https://golpe-pix.com.br/pay e evil.xyz",
      },
      dropoff: {
        lat: -23.62,
        lng: -46.65,
        zoneLabel: "Congonhas _falso_ www.phish.net/login",
      },
      scheduledAtIso: "2026-12-22T12:00:00.000Z",
      estimatedEndAtIso: "2026-12-22T12:30:00.000Z",
      estimatedDistanceKm: 10,
      estimatedDurationMin: 25,
      minPriceCents: 3000,
      maxPriceCents: 5000,
      preferredVehicleModel: "Corolla *PIX* bit.ly/roubo",
      status: "OPEN" as const,
      visibility: "open" as const,
      hasContact: false,
      createdAtIso: "2026-12-21T12:00:00.000Z",
      updatedAtIso: "2026-12-21T12:00:00.000Z",
      expiresAtIso: "2026-12-22T12:00:00.000Z",
    };
    const matchInfo = {
      driverId: "d1",
      displayName: "D1",
      whatsappAlertsEnabled: true,
      emailAlertsEnabled: true,
      anchor: { lat: -23.56, lng: -46.65, source: "base_location" as const, label: "SP" },
      distanceKm: 1.2,
    };
    const waMsg = formatOpenRideAlertMessage(evilReq, matchInfo, "https://openride.network");
    const mailMsg = formatOpenRideAlertEmail(evilReq, matchInfo, "https://openride.network");
    for (const out of [waMsg, mailMsg.subject, mailMsg.text, mailMsg.html]) {
      expect(out).not.toContain("\u202E");
      expect(out).not.toContain("golpe-pix.com.br");
      expect(out).not.toContain("evil.xyz");
      expect(out).not.toContain("phish.net");
      expect(out).not.toContain("bit.ly/roubo");
      expect(out).not.toContain("*URGENTE*");
      expect(out).not.toContain("_falso_");
    }

    // 5. RT-P2-10: Strict JPEG post-EOI truncation & WebP unknown-chunk stripping + trailing-bytes rejection
    const jpegTrailer = Buffer.from("Exif\0\0ANDROID_MOTION_PHOTO_GPS_SECRET_999", "utf-8");
    const strippedJpeg = stripJpegMetadata(buildMinimalValidJpeg(jpegTrailer));
    expect(strippedJpeg.subarray(strippedJpeg.length - 2).equals(Buffer.from([0xff, 0xd9]))).toBe(true);
    expect(strippedJpeg.toString("utf-8")).not.toContain("ANDROID_MOTION_PHOTO_GPS_SECRET_999");

    const vp8Chunk = buildWebpChunk("VP8 ", Buffer.from([0x10, 0x20, 0x30, 0x40]));
    const unknownChunk = buildWebpChunk("CUST", Buffer.from("PRIVATE_CUSTOM_META_SECRET", "utf-8"));
    const cleanWebp = stripWebpMetadata(buildSyntheticWebp([vp8Chunk, unknownChunk]));
    expect(cleanWebp.toString("utf-8")).not.toContain("PRIVATE_CUSTOM_META_SECRET");
    expect(cleanWebp.indexOf(Buffer.from("VP8 ", "ascii"))).toBeGreaterThan(0);

    const webpWithTrailing = buildSyntheticWebp([vp8Chunk], Buffer.from("TRAILING_EXIF_LEAK"));
    expect(() => stripWebpMetadata(webpWithTrailing)).toThrow(AvatarValidationError);

    // 6. RT-P1-9 & RT-P2-11 frontend static contract assertions
    const recorderJs = fs.readFileSync(
      path.resolve("apps/pilot-gateway/public/openride-safety-recorder.js"),
      "utf-8",
    );
    expect(recorderJs).toContain("window.openrideWipeSafetyLocalCache");
    expect(recorderJs).toContain("indexedDB.deleteDatabase(DB_NAME)");
    expect(recorderJs).not.toContain("&token=${encodeURIComponent(config.cancelToken)}");

    const bookJs = fs.readFileSync(
      path.resolve("apps/pilot-gateway/public/pages/book.js"),
      "utf-8",
    );
    expect(bookJs).toContain("clearAllPassengerLocalState");
    expect(bookJs).toContain("openrideWipeSafetyLocalCache");

    const drvMainJs = fs.readFileSync(
      path.resolve("apps/pilot-gateway/public/pages/driver/main.js"),
      "utf-8",
    );
    expect(drvMainJs).toContain('cleanUrl.searchParams.delete("resetToken")');

    const drvAccountJs = fs.readFileSync(
      path.resolve("apps/pilot-gateway/public/pages/driver/account.js"),
      "utf-8",
    );
    expect(drvAccountJs).toContain("openrideWipeSafetyLocalCache");
  });
});
