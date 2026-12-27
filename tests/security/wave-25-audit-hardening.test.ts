import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import {
  DriverPolicySchema,
  HmacJwtPeerAuth,
  assertNoPiiInAgentCardMetadata,
  evaluateCarpoolCostCap,
  generateAgentIdentityKeyPair,
  signAgentCardPayload,
  signComplianceAttestation,
  verifyAgentCardSelfSignature,
  verifyComplianceAttestation,
} from "@openride/protocol";
import {
  BoundedInMemoryTaskStore,
  PassengerAgentClient,
  startDriverAgentServer,
  type RunningDriverAgentServer,
} from "@openride/agents";
import { FederatedDirectoryService } from "@openride/directory";
import {
  hashBookingPin,
  verifyBookingPinHash,
} from "../../apps/pilot-gateway/src/passenger-reputation.js";
import { AgentIdentityStore } from "../../apps/pilot-gateway/src/agent-identity-store.js";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];
const driverServers: RunningDriverAgentServer[] = [];
const directories: FederatedDirectoryService[] = [];

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w25-"));
  tmpDirs.push(dir);
  return dir;
}

function extractCookie(res: Response, cookieName: string): string {
  const setCookies =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [res.headers.get("set-cookie") ?? ""];
  for (const raw of setCookies) {
    const first = raw.split(";")[0]?.trim() ?? "";
    if (first.startsWith(`${cookieName}=`)) return first;
  }
  return "";
}

async function jsonOf(res: Response): Promise<any> {
  return (await res.json()) as any;
}

const MINIMAL_PDF_BASE64 = Buffer.from(
  "%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n",
  "utf8",
).toString("base64");

const MINIMAL_OGG_BASE64 = Buffer.from(
  "OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03\x04\x00\x00\x00\x00\x00\x00\x00\x00\x01\x08OpusHead",
  "binary",
).toString("base64");

const STRONG_SECRET = "w25-audit-hardening-secret-min-32-chars-0123456789";
const STRONG_VAULT_KEY = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const REVIEWER_PASS = "StrongReviewerPass!2026";

async function registerDriver(
  gw: RunningPilotGateway,
  opts: { email: string; displayName: string; approve?: boolean },
): Promise<{ driverId: string; driverCookie: string; reviewerCookie?: string }> {
  const regRes = await fetch(`${gw.url}/api/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: opts.email,
      password: "DriverStrongPass!2026",
      displayName: opts.displayName,
      city: "São Paulo",
      state: "SP",
      vehicleClass: "sedan",
      baseLocation: { lat: -23.5614, lng: -46.6559, zoneLabel: "Bela Vista, São Paulo" },
      pricePerKmCents: 350,
      minFareCents: 2500,
      operatingCostPerKmCents: 110,
      minNetPerKmCents: 200,
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      termsAccepted: true,
      vehicleModel: "Toyota Corolla",
      vehicleColor: "Prata",
      vehiclePlate: "ABC1D23",
    }),
  });
  expect(regRes.status).toBe(201);
  const regJson = await jsonOf(regRes);
  const driverId = regJson.driver.driverId as string;
  const driverCookie = extractCookie(regRes, "openride_session");

  if (!opts.approve) {
    return { driverId, driverCookie };
  }

  for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
    const up = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ kind, dataBase64: MINIMAL_PDF_BASE64 }),
    });
    expect(up.status).toBe(201);
  }

  const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: REVIEWER_PASS }),
  });
  expect(revLogin.status).toBe(200);
  const reviewerCookie = extractCookie(revLogin, "openride_reviewer_session");

  const approveRes = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
    body: JSON.stringify({
      decision: "APPROVED",
      cnhCategory: "B",
      cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      crlvExpiresAtIso: "2028-12-31T23:59:59Z",
      earConfirmed: true,
      crlvConfirmed: true,
      appInsuranceConfirmed: true,
    }),
  });
  expect(approveRes.status).toBe(200);

  return { driverId, driverCookie, reviewerCookie };
}

async function createVerifiedPassenger(
  gw: RunningPilotGateway,
  sentEmails: Array<{ toEmail: string; text: string; priority?: string }>,
  input: { email: string; displayName: string },
): Promise<{ passengerId: string; cookie: string }> {
  const beforeLen = sentEmails.length;
  const reg = await fetch(`${gw.url}/api/passenger/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: input.email,
      password: "PaxStrongPassword!2026",
      displayName: input.displayName,
      termsAccepted: true,
    }),
  });
  expect(reg.status).toBe(201);
  const mail = sentEmails.slice(beforeLen).find((m) => m.toEmail === input.email);
  const tokenMatch = mail?.text.match(/verify-email\?token=([A-Za-z0-9._%-]+)/);
  expect(tokenMatch?.[1]).toBeTruthy();
  const ver = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: decodeURIComponent(tokenMatch![1]!) }),
  });
  expect(ver.status).toBe(200);
  const verJson = await jsonOf(ver);
  return {
    passengerId: verJson.passenger.passengerId as string,
    cookie: extractCookie(ver, "openride_pax_session"),
  };
}

async function bookDirectRide(
  gw: RunningPilotGateway,
  driverId: string,
  paxCookie: string,
  scheduledOffsetHours = 3,
): Promise<{ bookingId: string; boardingPin: string; cancelToken: string }> {
  const scheduledAtIso = new Date(Date.now() + scheduledOffsetHours * 3_600_000).toISOString();
  const qRes = await fetch(`${gw.url}/api/public/quote`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: paxCookie },
    body: JSON.stringify({
      driverId,
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista, São Paulo" },
      dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto Congonhas, São Paulo" },
      scheduledAtIso,
      passengersCount: 1,
    }),
  });
  expect(qRes.status).toBe(200);
  const qJson = await jsonOf(qRes);
  expect(qJson.response.kind).toBe("openride.quote_offer");

  const cRes = await fetch(`${gw.url}/api/public/confirm`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: paxCookie },
    body: JSON.stringify({
      quoteId: qJson.response.quoteId,
      acceptedFareCents: qJson.response.fareCents,
      paymentMethod: "pix_on_pickup",
      idempotencyKey: `idem_w25_${driverId}_${Math.random().toString(36).slice(2)}`,
    }),
  });
  expect(cRes.status).toBe(200);
  const cJson = await jsonOf(cRes);
  expect(cJson.response.kind).toBe("openride.booking_receipt");
  return {
    bookingId: cJson.response.bookingId as string,
    boardingPin: cJson.boardingPin as string,
    cancelToken: cJson.passengerCancelToken as string,
  };
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (driverServers.length > 0) {
    await driverServers.pop()!.close();
  }
  while (directories.length > 0) {
    directories.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 25 — QA, Security & UAT Audit Hardening", () => {
  it("SEC-P0-A & SEC-P0-B: blocks driver-cookie A2A bypass, unauthenticated ListTasks dump, peer-JWT passenger spoofing, and cookie-A2A CSRF", async () => {
    const dataDir = createTmpDir();
    const sentEmails: Array<{ toEmail: string; text: string; priority?: string }> = [];

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      port: 0,
      dataDir,
      networkSecret: STRONG_SECRET,
      pixWebhookSecret: STRONG_SECRET,
      reviewerPassword: REVIEWER_PASS,
      kycVaultKey: STRONG_VAULT_KEY,
      startFleetSimulator: false,
      emailAlertNotifier: {
        providerName: "brevo",
        sendEmailAlert: async (msg) => {
          sentEmails.push({ toEmail: msg.toEmail, text: msg.text, priority: msg.priority });
          return { ok: true, provider: "brevo", externalId: `m_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    const drvA = await registerDriver(gw, {
      email: "drv-a-w25@example.com",
      displayName: "Motorista A Seguro",
      approve: true,
    });
    const drvPending = await registerDriver(gw, {
      email: "drv-pending-w25@example.com",
      displayName: "Motorista Pendente",
      approve: false,
    });
    const pax1 = await createVerifiedPassenger(gw, sentEmails, {
      email: "pax1-w25@example.com",
      displayName: "Passageiro Um",
    });
    const pax2 = await createVerifiedPassenger(gw, sentEmails, {
      email: "pax2-w25@example.com",
      displayName: "Passageiro Dois",
    });

    const booking = await bookDirectRide(gw, drvA.driverId, pax1.cookie, 4);
    const rpcUrl = `${gw.url}/a2a/${encodeURIComponent(drvA.driverId)}/jsonrpc`;

    // 1. Unverified driver cookie MUST NOT bypass requirePassengerAuth on /a2a/:driverId/jsonrpc
    const drvListRes = await fetch(rpcUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Cookie: drvPending.driverCookie,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "ListTasks",
        params: { pageSize: 50, includeArtifacts: true },
      }),
    });
    expect(drvListRes.status).toBe(401);
    const drvListRaw = await drvListRes.text();
    expect(drvListRaw).not.toContain(booking.bookingId);
    expect(drvListRaw).not.toContain(booking.boardingPin);

    // 2. Passenger 2 calling ListTasks on Driver A sees ZERO tasks of Passenger 1!
    const pax2TokRes = await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax2.cookie },
      body: JSON.stringify({ label: "Agente Pax2" }),
    });
    expect(pax2TokRes.status).toBe(201);
    const pax2Token = (await jsonOf(pax2TokRes)).rawToken as string;
    expect(pax2Token.startsWith("orp_")).toBe(true);

    const pax2ListRes = await fetch(rpcUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Authorization: `Bearer ${pax2Token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "ListTasks",
        params: { pageSize: 50, includeArtifacts: true },
      }),
    });
    expect(pax2ListRes.status).toBe(200);
    const pax2ListJson = await jsonOf(pax2ListRes);
    expect(pax2ListJson.result.tasks).toHaveLength(0);
    expect(JSON.stringify(pax2ListJson)).not.toContain(booking.bookingId);
    expect(JSON.stringify(pax2ListJson)).not.toContain(booking.boardingPin);

    // 3. Passenger 2 trying openride.ride_status with Passenger 1's passengerId -> PASSENGER_SPOOFING_BLOCKED
    const pax2Client = new PassengerAgentClient({ allowLoopback: true, bearerToken: pax2Token });
    const spoofRes = await pax2Client.queryRideStatus(
      `${gw.url}/a2a/${encodeURIComponent(drvA.driverId)}`,
      {
        kind: "openride.ride_status",
        requestId: "req_spoof_pax2",
        bookingId: booking.bookingId,
        passengerId: pax1.passengerId,
      },
    );
    expect(spoofRes.response.kind).toBe("openride.rejection");
    if (spoofRes.response.kind === "openride.rejection") {
      expect(spoofRes.response.code).toBe("PASSENGER_SPOOFING_BLOCKED");
    }

    // 4. Valid Peer JWT (e.g. from finance/handoff) CANNOT impersonate a passenger on openride.ride_status!
    const peerAuth = new HmacJwtPeerAuth(STRONG_SECRET);
    const peerJwt = await peerAuth.issueToken(
      drvA.driverId,
      ["openride:handoff", "openride:finance:read"],
      120,
      drvA.driverId,
    );
    const peerClient = new PassengerAgentClient({ allowLoopback: true, bearerToken: peerJwt });
    const peerSpoof = await peerClient.queryRideStatus(
      `${gw.url}/a2a/${encodeURIComponent(drvA.driverId)}`,
      {
        kind: "openride.ride_status",
        requestId: "req_spoof_peer",
        bookingId: booking.bookingId,
        passengerId: pax1.passengerId,
      },
    );
    expect(peerSpoof.response.kind).toBe("openride.rejection");
    if (peerSpoof.response.kind === "openride.rejection") {
      expect(peerSpoof.response.code).toBe("PASSENGER_SPOOFING_BLOCKED");
    }

    // 5. Passenger 1 using their own orp_ token CAN read their own ride status and own ListTasks!
    const pax1TokRes = await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax1.cookie },
      body: JSON.stringify({ label: "Agente Pax1" }),
    });
    expect(pax1TokRes.status).toBe(201);
    const pax1Token = (await jsonOf(pax1TokRes)).rawToken as string;
    expect(pax1Token.startsWith("orp_")).toBe(true);
    const pax1Client = new PassengerAgentClient({ allowLoopback: true, bearerToken: pax1Token });
    const ownStatus = await pax1Client.queryRideStatus(
      `${gw.url}/a2a/${encodeURIComponent(drvA.driverId)}`,
      {
        kind: "openride.ride_status",
        requestId: "req_own_pax1",
        bookingId: booking.bookingId,
        passengerId: pax1.passengerId,
      },
    );
    expect(ownStatus.response.kind).toBe("openride.ride_status_response");
    if (ownStatus.response.kind === "openride.ride_status_response") {
      expect(ownStatus.response.boardingPin).toBe(booking.boardingPin);
    }

    // 6. CSRF check on cookie-authenticated /a2a/:driverId/jsonrpc blocks cross-site browser requests!
    const csrfRes = await fetch(rpcUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Cookie: pax1.cookie,
        "Sec-Fetch-Site": "cross-site",
        Origin: "https://evil.example.test",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 6,
        method: "ListTasks",
        params: { pageSize: 10 },
      }),
    });
    expect(csrfRes.status).toBe(403);
    expect((await jsonOf(csrfRes)).code).toBe("CROSS_SITE_REQUEST_BLOCKED");

    // 7. Standalone BoundedInMemoryTaskStore NEVER dumps unauthenticated tasks via list()
    const store = new BoundedInMemoryTaskStore();
    const unauthCtx = { user: { isAuthenticated: false, userName: "" } } as any;
    await store.save(
      {
        id: "t1",
        contextId: "c1",
        status: { state: 1, timestamp: new Date().toISOString() },
        artifacts: [],
        history: [],
      } as any,
      unauthCtx,
    );
    const listed = await store.list({ pageSize: 50 } as any, unauthCtx);
    expect(listed.tasks).toHaveLength(0);
    expect(listed.totalSize).toBe(0);
  });

  it("SEC-P0-C, SEC-P1-1, SEC-P1-8, BUG-BE-4 & BUG-BE-7: HMAC-v2 PIN, 5-attempt lockout, sanitized legacy dashboard, no baseLocation leak, and offline driver booking snapshot", async () => {
    // Unit check: HMAC-v2 PIN is keyed per bookingId & backward-compatible with legacy v1 SHA-256
    const hA = hashBookingPin("4821", STRONG_VAULT_KEY, "bk_1");
    const hB = hashBookingPin("4821", STRONG_VAULT_KEY, "bk_2");
    expect(hA.startsWith("hmac-v2:")).toBe(true);
    expect(hA).not.toBe(hB);
    expect(verifyBookingPinHash("4821", hA, STRONG_VAULT_KEY, "bk_1")).toBe(true);
    expect(verifyBookingPinHash("4821", hA, STRONG_VAULT_KEY, "bk_2")).toBe(false);
    const legacyV1 = hashBookingPin("4821");
    expect(legacyV1.startsWith("hmac-v2:")).toBe(false);
    expect(verifyBookingPinHash("4821", legacyV1, STRONG_VAULT_KEY, "bk_1")).toBe(true);

    const dataDir = createTmpDir();
    const sentEmails: Array<{ toEmail: string; text: string; priority?: string }> = [];
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      port: 0,
      dataDir,
      networkSecret: STRONG_SECRET,
      pixWebhookSecret: STRONG_SECRET,
      reviewerPassword: REVIEWER_PASS,
      kycVaultKey: STRONG_VAULT_KEY,
      startFleetSimulator: false,
      emailAlertNotifier: {
        providerName: "brevo",
        sendEmailAlert: async (msg) => {
          sentEmails.push({ toEmail: msg.toEmail, text: msg.text, priority: msg.priority });
          return { ok: true, provider: "brevo", externalId: `m_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-pin-w25@example.com",
      displayName: "Motorista PIN Seguro",
      approve: true,
    });
    const pax = await createVerifiedPassenger(gw, sentEmails, {
      email: "pax-pin-w25@example.com",
      displayName: "Passageiro PIN",
    });

    const bk1 = await bookDirectRide(gw, drv.driverId, pax.cookie, 3);

    // 1. SQLite stores keyed hmac-v2 PIN hash
    const db = new DatabaseSync(path.join(dataDir, "db", "drivers-ledger.sqlite"));
    const row = db
      .prepare(`SELECT boarding_pin_hash FROM booking_live_tracking WHERE booking_id = ?`)
      .get(bk1.bookingId) as { boarding_pin_hash: string };
    db.close();
    expect(row.boarding_pin_hash.startsWith("hmac-v2:")).toBe(true);

    // 2. Legacy /api/driver/:driverId/dashboard strips ALL tracking secrets!
    const legacyDashRes = await fetch(
      `${gw.url}/api/driver/${encodeURIComponent(drv.driverId)}/dashboard`,
      { headers: { Cookie: drv.driverCookie } },
    );
    expect(legacyDashRes.status).toBe(200);
    const legacyDash = await jsonOf(legacyDashRes);
    const trk = legacyDash.trackings.find((t: any) => t.bookingId === bk1.bookingId);
    expect(trk).toBeTruthy();
    expect(trk.boardingPinHash).toBeUndefined();
    expect(trk.boardingPinEnc).toBeUndefined();
    expect(trk.shareTokenHash).toBeUndefined();
    expect(trk.shareTokenEnc).toBeUndefined();
    expect(trk.passengerContactEnc).toBeUndefined();
    expect(trk.boardingPinRequired).toBe(true);

    // 3. Legacy PUT /api/driver/:driverId/policy rejects PII!
    const piiPut = await fetch(`${gw.url}/api/driver/${encodeURIComponent(drv.driverId)}/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drv.driverCookie },
      body: JSON.stringify({ displayName: "Contato joao@example.com" }),
    });
    expect(piiPut.status).toBe(422);

    // 4. SEC-P1-8: EN_ROUTE_PICKUP without live GPS does NOT fall back to driver home baseLocation
    const badCoords = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bk1.bookingId)}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.driverCookie },
        body: JSON.stringify({ status: "EN_ROUTE_PICKUP", lat: 999, lng: -46.6 }),
      },
    );
    expect(badCoords.status).toBe(400);

    const enRouteRes = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bk1.bookingId)}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.driverCookie },
        body: JSON.stringify({ status: "EN_ROUTE_PICKUP" }),
      },
    );
    expect(enRouteRes.status).toBe(200);
    const enRouteJson = await jsonOf(enRouteRes);
    expect(enRouteJson.tracking.driverLat).toBeUndefined();
    expect(enRouteJson.tracking.driverLng).toBeUndefined();

    // 5. SEC-P1-1: 5 wrong boarding PIN guesses trigger per-booking HTTP 429 lockout!
    const wrongPin = bk1.boardingPin === "0000" ? "1111" : "0000";
    for (let i = 1; i <= 4; i++) {
      const r = await fetch(
        `${gw.url}/api/me/bookings/${encodeURIComponent(bk1.bookingId)}/status`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drv.driverCookie },
          body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: wrongPin }),
        },
      );
      expect(r.status).toBe(422);
      const j = await jsonOf(r);
      expect(j.code).toBe("INVALID_BOARDING_PIN");
      expect(j.remainingAttempts).toBe(5 - i);
    }
    const fifth = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bk1.bookingId)}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.driverCookie },
        body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: wrongPin }),
      },
    );
    expect(fifth.status).toBe(429);
    expect((await jsonOf(fifth)).code).toBe("BOARDING_PIN_LOCKED");
    expect(fifth.headers.get("retry-after")).toBeTruthy();

    // Even the correct PIN is blocked while the lockout window is active
    const whileLocked = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bk1.bookingId)}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.driverCookie },
        body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: bk1.boardingPin }),
      },
    );
    expect(whileLocked.status).toBe(429);

    // 6. BUG-BE-4: Even if driver is suspended/offline, passenger can still read booking history snapshot!
    const suspendRes = await fetch(
      `${gw.url}/api/admin/verifications/${encodeURIComponent(drv.driverId)}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.reviewerCookie! },
        body: JSON.stringify({ decision: "SUSPENDED", reviewerNote: "Audit test suspension" }),
      },
    );
    expect(suspendRes.status).toBe(200);
    const snapRes = await fetch(
      `${gw.url}/api/public/booking-status/${encodeURIComponent(drv.driverId)}/${encodeURIComponent(bk1.bookingId)}`,
      { headers: { Cookie: pax.cookie } },
    );
    expect(snapRes.status).toBe(200);
    const snap = await jsonOf(snapRes);
    expect(snap.bookingId).toBe(bk1.bookingId);
    expect(snap.driverDisplayName).toBe("Motorista PIN Seguro");
  });

  it("SEC-P1-2..SEC-P1-6: enforces recording MIME allowlist & PURGED immutability, OPENRIDE_ENABLED_ROLES rollout, carpool physical distance/toll cap, unexpired revocations & idempotent SOS", async () => {
    const dataDir = createTmpDir();
    const sentEmails: Array<{ toEmail: string; text: string; priority?: string }> = [];

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      enabledRoles: "mobility.passenger.private",
      reviewerAlertEmail: "ops-alerts@example.com",
      port: 0,
      dataDir,
      networkSecret: STRONG_SECRET,
      pixWebhookSecret: STRONG_SECRET,
      reviewerPassword: REVIEWER_PASS,
      kycVaultKey: STRONG_VAULT_KEY,
      startFleetSimulator: false,
      emailAlertNotifier: {
        providerName: "brevo",
        sendEmailAlert: async (msg) => {
          sentEmails.push({ toEmail: msg.toEmail, text: msg.text, priority: msg.priority });
          return { ok: true, provider: "brevo", externalId: `m_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-sec-w25@example.com",
      displayName: "Motorista Seguranca",
      approve: true,
    });
    const pax = await createVerifiedPassenger(gw, sentEmails, {
      email: "pax-sec-w25@example.com",
      displayName: "Passageiro Seguranca",
    });
    const bk = await bookDirectRide(gw, drv.driverId, pax.cookie, 2);

    // 1. SEC-P1-5: OPENRIDE_ENABLED_ROLES blocks disabled serviceRole on open-requests AND quote
    const disabledOpen = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({
        passengerName: "Passageiro Seguranca",
        serviceRole: "roadside.tow_truck",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: new Date(Date.now() + 4 * 3_600_000).toISOString(),
        minPriceCents: 15000,
        maxPriceCents: 25000,
      }),
    });
    expect(disabledOpen.status).toBe(403);
    expect((await jsonOf(disabledOpen)).code).toBe("ROLE_DISABLED_BY_ROLLOUT");

    const disabledQuote = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({
        driverId: drv.driverId,
        serviceRole: "roadside.tow_truck",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: new Date(Date.now() + 4 * 3_600_000).toISOString(),
        passengersCount: 1,
      }),
    });
    expect(disabledQuote.status).toBe(403);
    expect((await jsonOf(disabledQuote)).code).toBe("ROLE_DISABLED_BY_ROLLOUT");

    // 2. SEC-P1-2: Safety recording blocks malicious MIME types, stores magic-byte MIME, and freezes PURGED rows
    const recBase = `${gw.url}/api/bookings/${encodeURIComponent(drv.driverId)}/${encodeURIComponent(bk.bookingId)}/recordings`;
    const badMime = await fetch(`${recBase}/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ mediaKind: "audio", mimeType: "text/html" }),
    });
    expect(badMime.status).toBe(415);

    const crlfMime = await fetch(`${recBase}/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ mediaKind: "audio", mimeType: "audio/webm\r\nX-Injected: 1" }),
    });
    expect(crlfMime.status).toBe(415);

    const okStart = await fetch(`${recBase}/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ mediaKind: "audio", mimeType: "audio/webm;codecs=opus" }),
    });
    expect(okStart.status).toBe(201);
    const recId = (await jsonOf(okStart)).recording.recordingId as string;

    // Upload Ogg bytes -> DB mimeType MUST update to magic-byte verified audio/ogg!
    const upVault = await fetch(`${recBase}/${encodeURIComponent(recId)}/upload-vault`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ dataBase64: MINIMAL_OGG_BASE64, durationSec: 4 }),
    });
    expect(upVault.status).toBe(201);

    const dl = await fetch(`${recBase}/${encodeURIComponent(recId)}/download`, {
      headers: { Cookie: pax.cookie },
    });
    expect(dl.status).toBe(200);
    expect(dl.headers.get("content-type")).toBe("audio/ogg");

    // Delete -> PURGED recording cannot be re-sealed or re-uploaded!
    const del = await fetch(`${recBase}/${encodeURIComponent(recId)}`, {
      method: "DELETE",
      headers: { Cookie: pax.cookie },
    });
    expect(del.status).toBe(200);

    const reSeal = await fetch(`${recBase}/${encodeURIComponent(recId)}/seal`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ manifestSha256: "a".repeat(64), durationSec: 1, byteSize: 10 }),
    });
    expect(reSeal.status).toBe(409);
    expect((await jsonOf(reSeal)).code).toBe("RECORDING_ALREADY_PURGED");

    // 3. SEC-P1-6: Passenger SOS critical email is idempotent (sent only on first trigger; ride active per RT-P1-6)
    const startEnRoute = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bk.bookingId)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.driverCookie },
      body: JSON.stringify({ status: "EN_ROUTE_PICKUP", lat: -23.56, lng: -46.65 }),
    });
    expect(startEnRoute.status).toBe(200);
    const critBefore = sentEmails.filter((e) => e.priority === "critical").length;
    const sos1 = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drv.driverId)}/${encodeURIComponent(bk.bookingId)}/sos`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({ lat: -23.56, lng: -46.65 }),
      },
    );
    expect(sos1.status).toBe(201);
    const sos2 = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drv.driverId)}/${encodeURIComponent(bk.bookingId)}/sos`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({ lat: -23.56, lng: -46.65 }),
      },
    );
    expect(sos2.status).toBe(201);
    const critAfter = sentEmails.filter((e) => e.priority === "critical").length;
    expect(critAfter - critBefore).toBe(1);

    // 4. SEC-P1-3: Carpool cost-share cap blocks distance & toll inflation against actual waypoints
    const shortWaypoints = [
      { pointId: "pt-a", label: "Av. Paulista", lat: -23.5614, lng: -46.6559, kind: "pickup" as const, offsetMinutesFromDeparture: 0 },
      { pointId: "pt-b", label: "Congonhas", lat: -23.6261, lng: -46.6564, kind: "dropoff" as const, offsetMinutesFromDeparture: 25 },
    ];
    const inflatedDist = evaluateCarpoolCostCap({
      originCity: "São Paulo",
      originState: "SP",
      destinationCity: "São Paulo",
      destinationState: "SP",
      departureAtIso: "2026-12-26T14:00:00.000Z",
      estimatedDistanceKm: 500, // 7 km straight line inflated to 500 km!
      estimatedDurationMin: 30,
      estimatedTollsCents: 0,
      seatsTotal: 2,
      costSharePerSeatCents: 12000,
      waypoints: shortWaypoints,
      fuelCentsPerKm: 95,
    });
    expect(inflatedDist.approved).toBe(false);
    expect(inflatedDist.violations.some((v) => v.code === "CARPOOL_COST_CAP_EXCEEDED")).toBe(true);

    const inflatedTolls = evaluateCarpoolCostCap({
      originCity: "São Paulo",
      originState: "SP",
      destinationCity: "São Paulo",
      destinationState: "SP",
      departureAtIso: "2026-12-26T14:00:00.000Z",
      estimatedDistanceKm: 12,
      estimatedDurationMin: 25,
      estimatedTollsCents: 150_000, // R$ 1500 tolls on 12 km!
      seatsTotal: 2,
      costSharePerSeatCents: 5000,
      waypoints: shortWaypoints,
      fuelCentsPerKm: 95,
    });
    expect(inflatedTolls.approved).toBe(false);
    expect(inflatedTolls.violations.some((v) => v.code === "CARPOOL_COST_CAP_EXCEEDED")).toBe(true);

    // 5. SEC-P1-4: AgentIdentityStore.listRevocations excludes expired revocations
    const idStore = new AgentIdentityStore(path.join(dataDir, "db", "test-rev.sqlite"), STRONG_VAULT_KEY, "Test Issuer");
    await idStore.ensureIssuerIdentity("did:web:test.example.test");
    const attExpired = await idStore.issueComplianceAttestation({
      driverId: "drv-exp",
      serviceRole: "mobility.passenger.private",
      verificationLevel: "kyc_verified",
      claims: { identityVerified: true, earConfirmed: true, crlvConfirmed: true, appInsuranceConfirmed: true },
      expiresAtIso: "2020-01-01T00:00:00.000Z",
    });
    const attActive = await idStore.issueComplianceAttestation({
      driverId: "drv-act",
      serviceRole: "mobility.passenger.private",
      verificationLevel: "kyc_verified",
      claims: { identityVerified: true, earConfirmed: true, crlvConfirmed: true, appInsuranceConfirmed: true },
      expiresAtIso: "2099-01-01T00:00:00.000Z",
    });
    idStore.revokeDriverAttestations("drv-exp", "expired_test", "2025-01-01T00:00:00.000Z");
    idStore.revokeDriverAttestations("drv-act", "active_test", "2025-01-02T00:00:00.000Z");
    const revs = idStore.listRevocations(5000, "2026-06-01T00:00:00.000Z");
    expect(revs.map((r) => r.attestationId)).toEqual([attActive.attestationId]);
    expect(revs.map((r) => r.attestationId)).not.toContain(attExpired.attestationId);
    idStore.close();
  });

  it("SEC-P1-7, SEC-P1-9, SEC-P1-10 & BUG-FE-1..4: hardens protocol signatures, attestations, PII guard, directory DID ownership, multi-role workingHours/counter-offers, and frontend UAT fixes", async () => {
    // 1. SEC-P1-9: verifyAgentCardSelfSignature rejects signedAtIso present only in unprotected header
    const kp = await generateAgentIdentityKeyPair();
    const card: Record<string, unknown> = {
      name: "Test Agent",
      capabilities: {
        extensions: [
          {
            uri: "https://openride.dev/ext/dispatch/v2",
            params: { agentDid: kp.agentDid, publicKeyJwk: kp.publicKeyJwk },
          },
        ],
      },
    };
    const validSig = await signAgentCardPayload(card, kp, "2026-06-01T12:00:00.000Z");
    card.signatures = [
      { ...validSig, header: { signedAtIso: "2099-01-01T00:00:00.000Z", canonicalizer: "openride-jcs-v2" } },
    ];
    await expect(verifyAgentCardSelfSignature(card, kp.agentDid)).rejects.toThrow(/signedAtIso/i);

    // 2. SEC-P1-9: verifyComplianceAttestation rejects future issuedAtIso & inverted validity window
    const issuerKp = await generateAgentIdentityKeyPair();
    const futureAtt = await signComplianceAttestation(
      {
        attestationId: "att_future",
        issuerDid: "did:web:issuer.example.test",
        issuerDisplayName: "Issuer",
        subjectDid: kp.agentDid,
        serviceRole: "mobility.passenger.private",
        verificationLevel: "kyc_verified",
        claims: { identityVerified: true, earConfirmed: true, crlvConfirmed: true, appInsuranceConfirmed: true },
        issuedAtIso: "2090-01-01T00:00:00.000Z",
        expiresAtIso: "2091-01-01T00:00:00.000Z",
      },
      issuerKp.privateKeyJwk,
    );
    await expect(
      verifyComplianceAttestation(futureAtt, issuerKp.publicKeyJwk, {
        nowMs: Date.parse("2026-06-01T12:00:00.000Z"),
      }),
    ).rejects.toThrow(/issuedAtIso/i);

    // 3. SEC-P1-9: expanded LGPD Zero-PII guard blocks emails, UUID Pix keys, and BR landlines
    expect(() => assertNoPiiInAgentCardMetadata({ displayName: "motorista@example.com" })).toThrow(/PII/i);
    expect(() =>
      assertNoPiiInAgentCardMetadata({ displayName: "Pix 550e8400-e29b-41d4-a716-446655440000" }),
    ).toThrow(/PII/i);
    expect(() => assertNoPiiInAgentCardMetadata({ displayName: "Ligue (11) 3344-5566" })).toThrow(/PII/i);

    // 4. SEC-P1-10: Directory blocks overwriting an active driverId with a different Ed25519 DID
    const basePolicy = DriverPolicySchema.parse({
      driverId: "shared-id-hijack-test",
      displayName: "Original Driver",
      vehicleClass: "sedan",
      serviceArea: { city: "São Paulo", state: "SP", coverageZones: ["Paulista"] },
      baseLocation: { lat: -23.5614, lng: -46.6559 },
      baseFareCents: 1000,
      pricePerKmCents: 350,
      pricePerMinCents: 50,
      minFareCents: 2500,
      operatingCostPerKmCents: 110,
      minNetPerKmCents: 200,
      maxDeadheadKm: 15,
      handoff: { enabled: false, maxHops: 1, timeoutMs: 2000, maxFanOut: 1 },
      compliance: { hasEarDeclaration: true, hasAppInsuranceDeclaration: true, verificationLevel: "self_declared" },
    });
    const srvLegit = await startDriverAgentServer({ policy: basePolicy, port: 0 });
    const srvAttacker = await startDriverAgentServer({
      policy: { ...basePolicy, displayName: "Attacker Impostor" },
      port: 0,
    });
    driverServers.push(srvLegit, srvAttacker);

    const dir = new FederatedDirectoryService({ nodeId: "dir-w25", allowLoopback: true });
    directories.push(dir);
    await dir.registerAgent({ url: srvLegit.url, ttlSeconds: 300 });
    await expect(dir.registerAgent({ url: srvAttacker.url, ttlSeconds: 300 })).rejects.toThrow(
      /different cryptographic DID/i,
    );

    // 5. SEC-P1-7: Multi-service cartridges enforce workingHours & reject counter-offers below floor
    const towPolicy = DriverPolicySchema.parse({
      driverId: "tow-hours-test",
      displayName: "Guincho Horario Comercial",
      vehicleClass: "van",
      serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "Batel"] },
      baseLocation: { lat: -25.43, lng: -49.27 },
      baseFareCents: 15000,
      pricePerKmCents: 800,
      pricePerMinCents: 0,
      minFareCents: 18000,
      operatingCostPerKmCents: 200,
      minNetPerKmCents: 250,
      maxDeadheadKm: 25,
      timezone: "America/Sao_Paulo",
      // Only Monday 08:00..18:00
      workingHours: [{ dayOfWeek: 1, startHour: 8, endHour: 18 }],
      handoff: { enabled: false, maxHops: 1, timeoutMs: 2000, maxFanOut: 1 },
      compliance: { hasEarDeclaration: false, hasAppInsuranceDeclaration: false, verificationLevel: "kyc_verified" },
      primaryRole: "roadside.tow_truck",
      serviceRoles: ["roadside.tow_truck"],
      capabilities: {
        "roadside.tow_truck": {
          towBedType: "flatbed_plataforma",
          maxVehicleWeightKg: 3500,
          maxGarageHeightCm: 240,
          hasWheelSkates: true,
          hasWinch: true,
          calloutBaseCents: 15000,
          deadheadPerKmCents: 400,
          wheelSkatesAddonCents: 5000,
          winchAddonCents: 8000,
          nightEmergencyAddonCents: 4000,
          undergroundGarageAddonCents: 5000,
        },
      },
    });
    const towSrv = await startDriverAgentServer({ policy: towPolicy, port: 0 });
    driverServers.push(towSrv);

    const paxClient = new PassengerAgentClient({ allowLoopback: true });
    // Sunday 03:00 BRT -> OUTSIDE_WORKING_HOURS!
    const outsideRes = await paxClient.requestQuote(towSrv.url, {
      kind: "openride.quote_request",
      requestId: "req_tow_outside",
      passengerId: "pax_tow_1",
      serviceRole: "roadside.tow_truck",
      pickup: { lat: -25.43, lng: -49.27, zoneLabel: "Centro" },
      dropoff: { lat: -25.45, lng: -49.28, zoneLabel: "Batel" },
      scheduledAtIso: "2026-12-27T06:00:00.000Z", // Sunday 03:00 BRT
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(outsideRes.response.kind).toBe("openride.rejection");
    if (outsideRes.response.kind === "openride.rejection") {
      expect(outsideRes.response.code).toBe("OUTSIDE_WORKING_HOURS");
    }

    // Monday 10:00 BRT -> approved; counter-offer trying to strip winch surcharge MUST be rejected!
    const insideRes = await paxClient.requestQuote(towSrv.url, {
      kind: "openride.quote_request",
      requestId: "req_tow_inside",
      passengerId: "pax_tow_1",
      serviceRole: "roadside.tow_truck",
      rolePayload: { targetVehicleType: "carro_passeio", needsWinch: true },
      pickup: { lat: -25.43, lng: -49.27, zoneLabel: "Centro" },
      dropoff: { lat: -25.45, lng: -49.28, zoneLabel: "Batel" },
      scheduledAtIso: "2026-12-28T13:00:00.000Z", // Monday 10:00 BRT
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(insideRes.response.kind).toBe("openride.quote_offer");
    if (insideRes.response.kind === "openride.quote_offer") {
      const lowCounter = await paxClient.sendCounterOffer(
        insideRes.response,
        {
          kind: "openride.counter_offer",
          quoteId: insideRes.response.quoteId,
          passengerId: "pax_tow_1",
          proposedFareCents: insideRes.response.fareCents - 5000,
          extraWaitMinutes: 0,
          notes: "Desconto no guincho",
        },
        { taskId: insideRes.taskId, contextId: insideRes.contextId },
      );
      expect(lowCounter.response.kind).toBe("openride.rejection");
      if (lowCounter.response.kind === "openride.rejection") {
        expect(lowCounter.response.code).toBe("POLICY_FLOOR_VIOLATION");
      }
    }

    // 6. Frontend UAT static regression checks (BUG-FE-1..BUG-FE-4)
    const repoRoot = path.resolve(import.meta.dirname, "../..");
    const recJs = fs.readFileSync(
      path.join(repoRoot, "apps/pilot-gateway/public/openride-safety-recorder.js"),
      "utf8",
    );
    expect(recJs).toContain("new AbortController()");
    expect(recJs).toContain("listenerAbort.abort()");
    expect(recJs).toContain("recoverOrphanRecording");
    expect(recJs).toContain("useSessionCookie");

    const bookJs = fs.readFileSync(
      path.join(repoRoot, "apps/pilot-gateway/public/pages/book.js"),
      "utf8",
    );
    expect(bookJs).toContain("useSessionCookie: Boolean(loggedInPassenger)");
    expect(bookJs).toContain('"x-openride-booking-token": token');

    const bookServicesJs = fs.readFileSync(
      path.join(repoRoot, "apps/pilot-gateway/public/pages/book-services.js"),
      "utf8",
    );
    expect(bookServicesJs).toContain("idx === dropoffWps.length - 1");
  });
});
