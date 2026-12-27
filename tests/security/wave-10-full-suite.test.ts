import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import type { EmailAlertNotifierPort, EmailAlertSendInput } from "../../apps/pilot-gateway/src/email-alerts.js";
import { generateTotpCode } from "../../apps/pilot-gateway/src/totp.js";

const tmpDirs: string[] = [];
const activeGateways: RunningPilotGateway[] = [];

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w10-"));
  tmpDirs.push(dir);
  return dir;
}

function getSetCookies(res: Response): string[] {
  const anyHeaders = res.headers as unknown as { getSetCookie?: () => string[] };
  if (typeof anyHeaders.getSetCookie === "function") {
    return anyHeaders.getSetCookie();
  }
  const single = res.headers.get("set-cookie");
  return single ? [single] : [];
}

function cookieHeaderFromRes(res: Response): string {
  return getSetCookies(res)
    .map((c) => c.split(";")[0]!.trim())
    .filter(Boolean)
    .join("; ");
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function jsonBody<T = any>(res: Response): Promise<T> {
  return (await res.json()) as T;
}

function createMemoryEmailNotifier(): EmailAlertNotifierPort & { sent: EmailAlertSendInput[] } {
  const sent: EmailAlertSendInput[] = [];
  return {
    providerName: "resend",
    sent,
    async sendEmailAlert(input) {
      sent.push(input);
      return { ok: true, provider: "resend", externalId: `msg_${sent.length}` };
    },
  };
}

async function waitFor<T>(fn: () => T | undefined, timeoutMs = 2500): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = fn();
    if (val !== undefined) return val;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error("Timed out waiting for async condition");
}

/**
 * Builds a minimal valid JPEG containing an APP1 EXIF segment with a secret GPS marker
 * so we can prove our avatar store strips EXIF metadata cleanly before persisting.
 */
function buildSyntheticJpegWithExif(secretPayload: string): Buffer {
  const soi = Buffer.from([0xff, 0xd8]);
  const exifData = Buffer.from(`Exif\0\0${secretPayload}`, "utf-8");
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(exifData.length + 2, 0);
  const app1 = Buffer.concat([Buffer.from([0xff, 0xe1]), app1Len, exifData]);
  // Minimal SOS + image byte + EOI
  const sos = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x00]);
  const eoi = Buffer.from([0xff, 0xd9]);
  return Buffer.concat([soi, app1, sos, eoi]);
}

afterEach(async () => {
  while (activeGateways.length > 0) {
    await activeGateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 10 — Discreet Profiles, Avatar EXIF Strip, Referenced/Trusted Network, Vehicle Matching, Chat, Boarding, Passenger Auth, Moderated Recommendations & 2FA", () => {
  it("strips EXIF from driver avatars, enforces discreet public profile, reveals vehicle & photo upon acceptance before payment, supports boarding check-in, private chat, and audited mid-ride interruption", async () => {
    const dataDir = createTmpDir();
    const fakeNowMs = Date.parse("2026-12-15T14:00:00.000Z");

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      networkSecret: "w10-network-secret-strong-minimum-32-chars",
      pixWebhookSecret: "w10-pix-webhook-secret-strong-min-32-chars",
      kycVaultKey: "w10-kyc-vault-key-strong-minimum-32-chars!",
      now: () => new Date(fakeNowMs),
      startFleetSimulator: false,
    });
    activeGateways.push(gw);

    // 1. Register driver with vehicle model, year, color, plate & features
    const reg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-w10-a@example.com",
        password: "StrongPassword#10",
        displayName: "Executivo Paulista",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "executive",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        vehicleModel: "Toyota Corolla Hybrid",
        vehicleYear: 2024,
        vehicleColor: "Preto",
        vehiclePlate: "ABC1D23",
        vehicleFeatures: ["big_trunk", "electric_hybrid", "executive_leather"],
        termsAccepted: true,
        hasEarDeclaration: true,
      }),
    });
    expect(reg.status).toBe(201);
    const regJson = (await reg.json()) as { driver: { driverId: string } };
    const driverId = regJson.driver.driverId;
    const drvCookie = cookieHeaderFromRes(reg);

    // 2. Reject SVG upload on /api/me/avatar
    const svgUpload = await fetch(`${gw.url}/api/me/avatar`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({
        dataBase64: Buffer.from("<svg><script>alert(1)</script></svg>").toString("base64"),
      }),
    });
    expect(svgUpload.status).toBe(415);

    // 3. Upload valid JPEG with EXIF GPS secret -> strips EXIF & hides publicly by default!
    const jpegWithExif = buildSyntheticJpegWithExif("GPS_SECRET_HOME_ADDRESS_12345");
    const avUpload = await fetch(`${gw.url}/api/me/avatar`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ dataBase64: jpegWithExif.toString("base64") }),
    });
    expect(avUpload.status).toBe(201);

    // Anonymous snooping on avatar -> 404 (discreet profile!)
    const anonAv = await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(driverId)}/avatar`);
    expect(anonAv.status).toBe(404);

    // Owner viewing own avatar -> 200, and EXIF secret MUST be stripped!
    const ownAv = await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(driverId)}/avatar`, {
      headers: { Cookie: drvCookie },
    });
    expect(ownAv.status).toBe(200);
    const avBytes = Buffer.from(await ownAv.arrayBuffer());
    expect(avBytes.toString("utf-8")).not.toContain("GPS_SECRET_HOME_ADDRESS_12345");

    // Public driver status MUST NOT leak vehicle plate/model/color before booking!
    const pubStatus = await jsonBody(await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(driverId)}/status`));
    expect(JSON.stringify(pubStatus)).not.toContain("ABC1D23");
    expect(JSON.stringify(pubStatus)).not.toContain("Corolla");
    expect(pubStatus.completedRidesCount).toBe(0);
    expect(pubStatus.publicProfileDiscreet).toBe(true);

    // 4. Passenger publishes open request & driver accepts -> vehicle + photo revealed IMMEDIATELY before payment!
    const reqRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_alice_w10",
        passengerName: "Alice Passageira",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista, 1578" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto de Congonhas" },
        scheduledAtIso: "2026-12-15T15:00:00.000Z",
        minPriceCents: 3500,
        maxPriceCents: 5000,
      }),
    });
    expect(reqRes.status).toBe(201);
    const reqData = (await reqRes.json()) as { request: { requestId: string }; passengerToken: string };

    const acceptRes = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(reqData.request.requestId)}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ acceptedFareCents: 4500 }),
      },
    );
    expect(acceptRes.status).toBe(200);
    const accepted = (await acceptRes.json()) as { bookingId: string };

    // Passenger fetches open-request payload -> receives vehicle plate/model/year + tokenized driverAvatarUrl BEFORE payment!
    const pollRes = await fetch(
      `${gw.url}/api/public/open-requests/${encodeURIComponent(reqData.request.requestId)}?token=${encodeURIComponent(reqData.passengerToken)}`,
    );
    const pollData = (await pollRes.json()) as {
      confirmedBooking: {
        passengerCancelToken: string;
        driverVehicle: { model: string; year: number; color: string; plate: string };
        driverAvatarUrl: string;
      };
    };
    expect(pollData.confirmedBooking.driverVehicle.plate).toBe("ABC1D23");
    expect(pollData.confirmedBooking.driverVehicle.year).toBe(2024);
    expect(pollData.confirmedBooking.driverAvatarUrl).toContain("bookingId=");

    const bookedAvatarRes = await fetch(`${gw.url}${pollData.confirmedBooking.driverAvatarUrl}`);
    expect(bookedAvatarRes.status).toBe(200);

    const paxToken = pollData.confirmedBooking.passengerCancelToken;

    // 5. Bilateral Boarding Check-In
    const boardRes = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(driverId)}/${encodeURIComponent(accepted.bookingId)}/confirm-boarding`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cancelToken: paxToken }),
      },
    );
    expect(boardRes.status).toBe(200);
    const boardJson = (await boardRes.json()) as { passengerBoardingConfirmedAtIso: string };
    expect(boardJson.passengerBoardingConfirmedAtIso).toBeTruthy();

    // 6. Private In-Ride Chat (Driver <-> Passenger) with strict auth isolation
    const badChat = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(driverId)}/${encodeURIComponent(accepted.bookingId)}/chat?token=wrong-token`,
    );
    expect(badChat.status).toBe(403);

    const paxMsg = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(driverId)}/${encodeURIComponent(accepted.bookingId)}/chat`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cancelToken: paxToken, text: "Estou em frente ao portão azul." }),
      },
    );
    expect(paxMsg.status).toBe(201);

    const drvMsg = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(accepted.bookingId)}/chat`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ text: "Chegando em 2 minutos, Corolla Preto!" }),
      },
    );
    expect(drvMsg.status).toBe(201);

    const chatHist = await jsonBody(
      await fetch(
        `${gw.url}/api/public/bookings/${encodeURIComponent(driverId)}/${encodeURIComponent(accepted.bookingId)}/chat?token=${encodeURIComponent(paxToken)}`,
      ),
    );
    expect(chatHist.messages).toHaveLength(2);
    expect(chatHist.messages[0].senderRole).toBe("passenger");
    expect(chatHist.messages[1].senderRole).toBe("driver");

    // 7. Start ride (IN_PROGRESS) -> Driver cancel WITHOUT reason MUST fail (422), WITH real reason succeeds and persists audit!
    await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(accepted.bookingId)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ status: "IN_PROGRESS", lat: -23.58, lng: -46.65 }),
    });

    const cancelNoReason = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(accepted.bookingId)}/cancel`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ reason: "driver_requested" }),
      },
    );
    expect(cancelNoReason.status).toBe(422);

    const cancelWithReason = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(accepted.bookingId)}/cancel`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({
          reason: "Pneu furado próximo ao posto seguro, passageira desembarcou bem",
          lat: -23.591,
          lng: -46.652,
        }),
      },
    );
    expect(cancelWithReason.status).toBe(200);

    const finalSnap = await jsonBody(
      await fetch(
        `${gw.url}/api/public/booking-status/${encodeURIComponent(driverId)}/${encodeURIComponent(accepted.bookingId)}?token=${encodeURIComponent(paxToken)}`,
      ),
    );
    expect(finalSnap.liveStatus).toBe("CANCELLED");
    expect(finalSnap.cancelledBy).toBe("driver");
    expect(finalSnap.terminatedEarlyReason).toContain("Pneu furado");
    expect(finalSnap.terminatedAtPosition).toEqual({ lat: -23.591, lng: -46.652 });
    expect(finalSnap.driverVehicle.plate).toBe("ABC1D23");
  });

  it("enforces trusted_network dispatch isolation, priorityWindowSeconds, strict vehicle preferences, and global vehicle-model alerts outside radius", async () => {
    const dataDir = createTmpDir();
    const emailNotifier = createMemoryEmailNotifier();
    let fakeNowMs = Date.parse("2026-12-15T14:00:00.000Z");

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      networkSecret: "w10-network-secret-strong-minimum-32-chars",
      pixWebhookSecret: "w10-pix-webhook-secret-strong-min-32-chars",
      kycVaultKey: "w10-kyc-vault-key-strong-minimum-32-chars!",
      emailAlertNotifier: emailNotifier,
      now: () => new Date(fakeNowMs),
      startFleetSimulator: false,
    });
    activeGateways.push(gw);

    const registerDriver = async (opts: {
      email: string;
      name: string;
      lat: number;
      lng: number;
      city: string;
      state: string;
      vehicleClass: string;
      vehicleModel: string;
      vehicleFeatures?: string[];
    }) => {
      const r = await fetch(`${gw.url}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: opts.email,
          password: "StrongPassword#10",
          displayName: opts.name,
          city: opts.city,
          state: opts.state,
          vehicleClass: opts.vehicleClass,
          baseLocation: { lat: opts.lat, lng: opts.lng },
          vehicleModel: opts.vehicleModel,
          vehicleFeatures: opts.vehicleFeatures,
          emailAlertsEnabled: true,
          termsAccepted: true,
          hasEarDeclaration: true,
          vehicleColor: "Prata",
          vehiclePlate: "ABC1D23",
        }),
      });
      const j = (await r.json()) as { driver: { driverId: string } };
      return { driverId: j.driver.driverId, cookie: cookieHeaderFromRes(r) };
    };

    const drvA = await registerDriver({
      email: "drv-a@example.com",
      name: "Motorista Titular",
      lat: -23.5614,
      lng: -46.6559,
      city: "São Paulo",
      state: "SP",
      vehicleClass: "executive",
      vehicleModel: "Toyota Corolla",
      vehicleFeatures: ["big_trunk"],
    });
    const drvB = await registerDriver({
      email: "drv-b@example.com",
      name: "Colega Indicação",
      lat: -23.562,
      lng: -46.656,
      city: "São Paulo",
      state: "SP",
      vehicleClass: "sedan",
      vehicleModel: "Honda City Sedan",
    });
    const drvC = await registerDriver({
      email: "drv-c@example.com",
      name: "Motorista Externo",
      lat: -23.5615,
      lng: -46.6555,
      city: "São Paulo",
      state: "SP",
      vehicleClass: "sedan",
      vehicleModel: "Chevrolet Onix",
    });
    // Driver D is in Curitiba (~340 km away from SP) with Armored BYD Seal + global model alert ON!
    const drvD = await registerDriver({
      email: "drv-d-global@example.com",
      name: "Blindado Global",
      lat: -25.4284,
      lng: -49.2733,
      city: "Curitiba",
      state: "PR",
      vehicleClass: "executive",
      vehicleModel: "BYD Seal",
      vehicleFeatures: ["armored", "electric_hybrid"],
    });

    // Add Driver B to Driver A's trustedPeers
    const addPeer = await fetch(`${gw.url}/api/me/peers`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ driverId: drvB.driverId, referralCreditCents: 300 }),
    });
    expect(addPeer.status).toBe(201);

    // Enable global model-match alert on Driver D
    const prefD = await fetch(`${gw.url}/api/me/alerts`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvD.cookie },
      body: JSON.stringify({
        emailAlertsEnabled: true,
        alertRadiusKm: 10,
        alertOnModelMatchScope: "anywhere",
      }),
    });
    expect(prefD.status).toBe(200);

    // 1. Trusted-network request with 60s priority for Driver A
    const tnRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_ref_1",
        passengerName: "Carlos Cliente",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2026-12-15T16:00:00.000Z",
        minPriceCents: 4000,
        maxPriceCents: 4000,
        visibility: "trusted_network",
        targetDriverId: drvA.driverId,
        referenceDriverId: drvA.driverId,
        priorityWindowSeconds: 60,
      }),
    });
    expect(tnRes.status).toBe(201);
    const tnData = (await tnRes.json()) as { request: { requestId: string } };

    // During priority window: A sees it, B cannot see/claim yet, C never sees it!
    const listA1 = await jsonBody(await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drvA.cookie } }));
    const listB1 = await jsonBody(await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drvB.cookie } }));
    const listC1 = await jsonBody(await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drvC.cookie } }));
    expect(listA1.openRequests.some((r: { requestId: string }) => r.requestId === tnData.request.requestId)).toBe(true);
    expect(listB1.openRequests.some((r: { requestId: string }) => r.requestId === tnData.request.requestId)).toBe(false);
    expect(listC1.openRequests.some((r: { requestId: string }) => r.requestId === tnData.request.requestId)).toBe(false);

    const earlyClaimB = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(tnData.request.requestId)}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvB.cookie },
        body: JSON.stringify({ acceptedFareCents: 4000 }),
      },
    );
    expect(earlyClaimB.status).toBe(403);

    // Advance clock +65s -> now Driver B sees it, Driver C STILL gets 403!
    fakeNowMs += 65_000;
    const listB2 = await jsonBody(await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drvB.cookie } }));
    const listC2 = await jsonBody(await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drvC.cookie } }));
    expect(listB2.openRequests.some((r: { requestId: string }) => r.requestId === tnData.request.requestId)).toBe(true);
    expect(listC2.openRequests.some((r: { requestId: string }) => r.requestId === tnData.request.requestId)).toBe(false);

    const claimC = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(tnData.request.requestId)}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvC.cookie },
        body: JSON.stringify({ acceptedFareCents: 4000 }),
      },
    );
    expect(claimC.status).toBe(403);

    // 2. Strict vehicle preference + global model alert outside radius!
    emailNotifier.sent.length = 0;
    const vehReq = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_vip_byd",
        passengerName: "Executivo VIP",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Faria Lima, SP" },
        dropoff: { lat: -23.4356, lng: -46.4731, zoneLabel: "Aeroporto de Guarulhos" },
        scheduledAtIso: "2026-12-15T18:00:00.000Z",
        minPriceCents: 25000,
        maxPriceCents: 35000,
        preferredVehicleModel: "BYD Seal",
        preferredFeatures: ["armored"],
        allowOtherVehiclesInRadius: false,
      }),
    });
    expect(vehReq.status).toBe(201);

    // Driver D (340km away in Curitiba, alertOnModelMatchScope='anywhere') MUST receive the alert,
    // while Driver C (50m away with Chevrolet Onix) MUST NOT!
    await waitFor(() => emailNotifier.sent.find((m) => m.toEmail === "drv-d-global@example.com"));
    expect(emailNotifier.sent.some((m) => m.toEmail === "drv-c@example.com")).toBe(false);
  });

  it("enforces passenger email verification & requestedRidesCount, anonymous admin-moderated recommendations, and optional driver 2FA + trusted device + recovery codes", async () => {
    const dataDir = createTmpDir();
    const emailNotifier = createMemoryEmailNotifier();
    let fakeNowMs = Date.parse("2026-12-15T14:00:00.000Z");

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      requirePassengerAuth: true,
      port: 0,
      dataDir,
      reviewerPassword: "StrongReviewerW10#2026",
      networkSecret: "w10-network-secret-strong-minimum-32-chars",
      pixWebhookSecret: "w10-pix-webhook-secret-strong-min-32-chars",
      kycVaultKey: "w10-kyc-vault-key-strong-minimum-32-chars!",
      reviewerAlertEmail: "revisor-w10@example.com",
      emailAlertNotifier: emailNotifier,
      publicBaseUrl: "https://pilot.example.com",
      now: () => new Date(fakeNowMs),
      startFleetSimulator: false,
    });
    activeGateways.push(gw);

    // 1. Register driver
    const regDrv = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-2fa@example.com",
        password: "StrongPassword#10",
        displayName: "Motorista Seguro 2FA",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
        hasEarDeclaration: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    const drvId = ((await regDrv.json()) as { driver: { driverId: string } }).driver.driverId;
    const drvCookie = cookieHeaderFromRes(regDrv);

    // 2. Unauthenticated passenger blocked when requirePassengerAuth=true
    const unauthReq = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "anon_1",
        passengerName: "Anônimo",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2026-12-15T16:00:00.000Z",
        minPriceCents: 3000,
        maxPriceCents: 4500,
      }),
    });
    expect(unauthReq.status).toBe(401);

    // 3. Passenger registers -> gets email verification link -> login blocked until verified
    const paxReg = await fetch(`${gw.url}/api/passenger/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Beatriz Passageira",
        email: "beatriz-pax@example.com",
        password: "PaxPassword#10",
        termsAccepted: true,
      }),
    });
    expect(paxReg.status).toBe(201);

    const preVerifyLogin = await fetch(`${gw.url}/api/passenger/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "beatriz-pax@example.com", password: "PaxPassword#10" }),
    });
    expect(preVerifyLogin.status).toBe(403);

    const verifyEmail = await waitFor(() =>
      emailNotifier.sent.find((m) => m.toEmail === "beatriz-pax@example.com"),
    );
    const tokenMatch = verifyEmail.text.match(/token=([a-f0-9]+)/i);
    expect(tokenMatch?.[1]).toBeTruthy();

    const verifyRes = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: tokenMatch![1] }),
    });
    expect(verifyRes.status).toBe(200);
    const paxCookie = cookieHeaderFromRes(verifyRes);

    // 4. Verified passenger creates open request -> shows requestedRidesCount = 1
    const okReq = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        passengerId: "spoofed_id_ignored",
        passengerName: "Spoofed Name Ignored",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2026-12-15T16:00:00.000Z",
        minPriceCents: 3000,
        maxPriceCents: 4500,
      }),
    });
    expect(okReq.status).toBe(201);
    const okReqData = (await okReq.json()) as {
      request: { requestId: string; passengerName: string; passengerRequestedRidesCount: number };
      passengerToken: string;
    };
    expect(okReqData.request.passengerName).toBe("Beatriz Passageira");
    expect(okReqData.request.passengerRequestedRidesCount).toBe(1);

    // 5. Driver accepts & completes ride -> both submit anonymous recommendations -> hidden until admin approves!
    const accRes = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(okReqData.request.requestId)}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ acceptedFareCents: 4000 }),
      },
    );
    const accData = (await accRes.json()) as { bookingId: string };
    const polled = await jsonBody(
      await fetch(
        `${gw.url}/api/public/open-requests/${encodeURIComponent(okReqData.request.requestId)}?token=${encodeURIComponent(okReqData.passengerToken)}`,
      ),
    );
    const cancelToken = polled.confirmedBooking.passengerCancelToken as string;

    const compRes = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(accData.bookingId)}/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({}),
    });
    expect(compRes.status).toBe(200);

    const paxRecRes = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drvId)}/${encodeURIComponent(accData.bookingId)}/recommendation`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          cancelToken,
          rating: 5,
          comment: "Motorista muito educado e trajeto super tranquilo!",
        }),
      },
    );
    expect(paxRecRes.status).toBe(201);
    const paxRecJson = (await paxRecRes.json()) as { recommendationId: string; status: string };
    expect(paxRecJson.status).toBe("PENDING");

    // Must NOT be visible publicly before admin approval!
    const pubRecsBefore = await jsonBody(
      await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(drvId)}/recommendations`),
    );
    expect(pubRecsBefore.count).toBe(0);

    // Admin logs in & approves recommendation
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "StrongReviewerW10#2026" }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = cookieHeaderFromRes(revLogin);

    const modRes = await fetch(
      `${gw.url}/api/admin/recommendations/${encodeURIComponent(paxRecJson.recommendationId)}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({ decision: "APPROVED" }),
      },
    );
    expect(modRes.status).toBe(200);

    // Now visible publicly, strictly ANONYMOUS (zero passenger PII!)
    const pubRecsAfter = await jsonBody(
      await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(drvId)}/recommendations`),
    );
    expect(pubRecsAfter.count).toBe(1);
    expect(pubRecsAfter.averageRating).toBe(5);
    expect(JSON.stringify(pubRecsAfter)).not.toContain("Beatriz");
    expect(JSON.stringify(pubRecsAfter)).not.toContain("beatriz-pax@example.com");

    // Public driver status now shows completedRidesCount === 1
    const statusAfter = await jsonBody(await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(drvId)}/status`));
    expect(statusAfter.completedRidesCount).toBe(1);

    // 6. Optional Driver 2FA (TOTP) + Trusted Device (30d) + Single-Use Recovery Code
    const setupRes = await fetch(`${gw.url}/api/me/2fa/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ method: "totp", currentPassword: "StrongPassword#10" }),
    });
    expect(setupRes.status).toBe(200);
    const setupData = (await setupRes.json()) as { secretBase32: string; qrSvgDataUri: string };
    expect(setupData.qrSvgDataUri).toContain("data:image/svg+xml;base64,");

    const validTotp = generateTotpCode(setupData.secretBase32, fakeNowMs);
    const confirm2fa = await fetch(`${gw.url}/api/me/2fa/confirm-totp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ code: validTotp, currentPassword: "StrongPassword#10" }),
    });
    expect(confirm2fa.status).toBe(200);
    const confirm2faData = (await confirm2fa.json()) as { recoveryCodes: string[] };
    expect(confirm2faData.recoveryCodes).toHaveLength(8);

    // Fresh login MUST challenge for 2FA and NOT issue session cookie yet
    const loginChallengeRes = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "drv-2fa@example.com", password: "StrongPassword#10" }),
    });
    const loginChallenge = (await loginChallengeRes.json()) as {
      ok: boolean;
      twoFactorRequired: boolean;
      challengeId: string;
    };
    expect(loginChallenge.ok).toBe(false);
    expect(loginChallenge.twoFactorRequired).toBe(true);
    expect(getSetCookies(loginChallengeRes)).toHaveLength(0);

    // Advance one 30s TOTP window (RFC 6238 anti-replay rejects reusing the setup code!)
    fakeNowMs += 35_000;
    const loginTotp = generateTotpCode(setupData.secretBase32, fakeNowMs);

    // Complete 2FA with trustDevice=true -> sets openride_session AND openride_trusted_device!
    const complete2faRes = await fetch(`${gw.url}/api/auth/login/2fa`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: loginChallenge.challengeId,
        code: loginTotp,
        trustDevice: true,
        deviceLabel: "Celular Principal",
      }),
    });
    expect(complete2faRes.status).toBe(200);
    const trustedCookies = cookieHeaderFromRes(complete2faRes);
    expect(trustedCookies).toContain("openride_session=");
    expect(trustedCookies).toContain("openride_trusted_device=");

    // Next login from trusted device skips 2FA!
    const trustedLoginRes = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: trustedCookies },
      body: JSON.stringify({ email: "drv-2fa@example.com", password: "StrongPassword#10" }),
    });
    const trustedLoginData = (await trustedLoginRes.json()) as { ok: boolean; trustedDeviceUsed: boolean };
    expect(trustedLoginData.ok).toBe(true);
    expect(trustedLoginData.trustedDeviceUsed).toBe(true);

    // Revoke trusted devices -> next login requires 2FA again, and single-use recovery code works ONCE!
    const revDev = await fetch(`${gw.url}/api/me/2fa/devices`, {
      method: "DELETE",
      headers: { Cookie: drvCookie },
    });
    expect(revDev.status).toBe(200);

    const postRevokeLogin = await jsonBody(
      await fetch(`${gw.url}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: trustedCookies },
        body: JSON.stringify({ email: "drv-2fa@example.com", password: "StrongPassword#10" }),
      }),
    );
    expect(postRevokeLogin.twoFactorRequired).toBe(true);

    const recoveryCode = confirm2faData.recoveryCodes[0]!;
    const useRecovery = await fetch(`${gw.url}/api/auth/login/2fa`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeId: postRevokeLogin.challengeId, code: recoveryCode }),
    });
    expect(useRecovery.status).toBe(200);
    expect(((await useRecovery.json()) as { usedRecoveryCode: boolean }).usedRecoveryCode).toBe(true);

    // Reusing the SAME recovery code MUST fail (401)!
    const secondChallenge = await jsonBody(
      await fetch(`${gw.url}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "drv-2fa@example.com", password: "StrongPassword#10" }),
      }),
    );
    const reuseRecovery = await fetch(`${gw.url}/api/auth/login/2fa`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeId: secondChallenge.challengeId, code: recoveryCode }),
    });
    expect(reuseRecovery.status).toBe(401);
  });
});
