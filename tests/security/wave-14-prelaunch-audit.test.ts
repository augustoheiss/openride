import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import {
  createPinnedSafeFetch,
  HmacJwtPeerAuth,
  type DriverPolicy,
} from "@openride/protocol";
import {
  BoundedInMemoryTaskStore,
  extractDataPayloadFromTaskOrMessage,
  PassengerAgentClient,
  startDriverAgentServer,
  type RunningDriverAgentServer,
} from "@openride/agents";
import { FederatedDirectoryService } from "@openride/directory";
import { OsmBrazilGeocoder, SqliteScheduleLedger } from "@openride/mcp-driver-tools";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";
import { matchesBrazilianStateInLabel } from "../../apps/pilot-gateway/src/dispatch-matcher.js";
import { extractCdtPdfMetadata } from "../../apps/pilot-gateway/src/cdt-pdf-parser.js";
import {
  MapsBudgetGovernor,
  isBillingOrPlanChangeSignal,
  isTransientRateLimitSignal,
} from "../../apps/pilot-gateway/src/maps-guardrail.js";
import { ServerCallContext } from "@a2a-js/sdk/server";
import { TaskState } from "@a2a-js/sdk";
import type { EmailAlertNotifierPort } from "../../apps/pilot-gateway/src/email-alerts.js";
import { backupSqliteDatabases } from "../../scripts/backup-sqlite.js";

const tmpDirs: string[] = [];
const activeGateways: RunningPilotGateway[] = [];
const activeDrivers: RunningDriverAgentServer[] = [];
const activeServers: http.Server[] = [];
const activeGovernors: MapsBudgetGovernor[] = [];

function createTmpDir(prefix = "openride-w14-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function extractCookie(setCookie: string | null, name: string): string {
  if (!setCookie) return "";
  const match = setCookie.match(new RegExp(`${name}=[^;]+`));
  return match ? match[0] : "";
}

function buildSyntheticFlatePdf(textBody: string, includeSignature = true): Buffer {
  const escaped = textBody
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
  const contentStream = Buffer.from(`BT /F1 12 Tf (${escaped}) Tj ET\n`, "latin1");
  const compressed = zlib.deflateSync(contentStream);
  const sigChunk = includeSignature
    ? "3 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /Name (SERPRO ICP-BRASIL) /ByteRange [0 10 20 30] >>\nendobj\n"
    : "";
  return Buffer.concat([
    Buffer.from("%PDF-1.7\n1 0 obj\n<< /Length ", "latin1"),
    Buffer.from(String(compressed.length), "latin1"),
    Buffer.from(" /Filter /FlateDecode >>\nstream\n", "latin1"),
    compressed,
    Buffer.from("\nendstream\nendobj\n", "latin1"),
    Buffer.from(sigChunk, "latin1"),
    Buffer.from("%%EOF\n", "latin1"),
  ]);
}

function createSampleDriverPolicy(driverId: string, overrides?: Partial<DriverPolicy>): DriverPolicy {
  return {
    driverId,
    displayName: "Motorista Teste W14",
    vehicleClass: "sedan",
    serviceArea: { city: "São Paulo", state: "SP", coverageZones: ["São Paulo", "Paulista", "Congonhas"] },
    baseLocation: { lat: -23.5614, lng: -46.6559 },
    baseFareCents: 600,
    pricePerKmCents: 350,
    pricePerMinCents: 50,
    minFareCents: 3000,
    operatingCostPerKmCents: 110,
    minNetPerKmCents: 190,
    extraWaitPerMinCents: 100,
    maxDeadheadKm: 40,
    quoteTtlSeconds: 180,
    holdTtlSeconds: 180,
    maxActiveHoldsPerPassenger: 2,
    avoidZones: [],
    timezone: "America/Sao_Paulo",
    workingHours: [],
    trustedPeers: [],
    handoff: { enabled: false, maxHops: 2, timeoutMs: 3000, maxFanOut: 3 },
    compliance: {
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      verificationLevel: "kyc_verified",
    },
    defaultPaymentMode: "pix_on_pickup",
    cancellationPolicy: {
      freeGraceMinutesAfterBooking: 5,
      freeCancelMinHoursBeforePickup: 1,
      latePassengerRefundPercent: 80,
      driverCancelRefundPercent: 100,
    },
    ...overrides,
  };
}

afterEach(async () => {
  while (activeGateways.length > 0) {
    const gw = activeGateways.pop()!;
    await gw.close().catch(() => undefined);
  }
  while (activeDrivers.length > 0) {
    const srv = activeDrivers.pop()!;
    await srv.close().catch(() => undefined);
  }
  while (activeServers.length > 0) {
    const srv = activeServers.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
  while (activeGovernors.length > 0) {
    const gov = activeGovernors.pop()!;
    gov.close();
  }
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Wave 14 — Auditoria Pré-Lançamento Completa (Segurança, Escala, Bugs, Onboarding CDT)", () => {
  it("enforces IP-pinned SSRF guard, per-peer JWT audience, BoundedInMemoryTaskStore, 128-bit IDs, A2A cancelToken, prepaid enforcement, past schedule block, counter-offer cap and BCB e2eid uniqueness", async () => {
    // 1. IP-pinned SSRF guard blocks metadata, loopback when disallowed, redirects and cross-origin
    const strictFetch = createPinnedSafeFetch({ allowLoopback: false });
    await expect(strictFetch("http://169.254.169.254/latest/meta-data/")).rejects.toThrow(/blocked|metadata/i);
    await expect(strictFetch("http://[fd00:ec2::254]/latest/meta-data/")).rejects.toThrow(/blocked|private|metadata/i);
    await expect(strictFetch("http://127.0.0.1:8080/health")).rejects.toThrow(/blocked|loopback/i);

    // Local redirect server -> createPinnedSafeFetch must block 302 redirects (maxRedirects = 0)
    const redirectSrv = http.createServer((_req, res) => {
      res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
      res.end();
    });
    await new Promise<void>((resolve) => redirectSrv.listen(0, "127.0.0.1", resolve));
    activeServers.push(redirectSrv);
    const rPort = (redirectSrv.address() as { port: number }).port;
    const loopFetch = createPinnedSafeFetch({
      allowLoopback: true,
      requiredOrigin: `http://127.0.0.1:${rPort}`,
    });
    await expect(loopFetch(`http://127.0.0.1:${rPort}/start`)).rejects.toThrow(/redirect/i);
    await expect(loopFetch("http://127.0.0.1:1/other-origin")).rejects.toThrow(/origin/i);

    // 2. Per-peer JWT audience isolation (SEC-A5)
    const peerAuth = new HmacJwtPeerAuth("wave14-test-secret-strong-32-chars-minimum!");
    const tokForPeerX = await peerAuth.issueToken("driver-caller", ["handoff:quote"], 300, "driver-peer-x");
    const verifiedX = await peerAuth.verifyToken(tokForPeerX, "driver-peer-x");
    expect(verifiedX.agentId).toBe("driver-caller");
    expect(verifiedX.scopes).toEqual(["handoff:quote"]);
    await expect(peerAuth.verifyToken(tokForPeerX, "driver-peer-y")).rejects.toThrow(/audience|unauthorized|invalid/i);
    // Legacy network-wide token remains backward compatible
    const legacyTok = await peerAuth.issueToken("driver-caller", ["handoff:quote"], 300);
    expect((await peerAuth.verifyToken(legacyTok, "driver-peer-y")).agentId).toBe("driver-caller");

    // 3. FederatedDirectoryService blocks loopback registration in real mode (SEC-C2)
    const dir = new FederatedDirectoryService({ nodeId: "dir-w14", allowLoopback: false });
    await expect(dir.registerAgent({ url: "http://127.0.0.1:9999" })).rejects.toThrow(/blocked|loopback/i);

    // 4. BoundedInMemoryTaskStore evicts oldest entries cleanly (SCALE-A3)
    const store = new BoundedInMemoryTaskStore(3, 60_000);
    const ctxUser = new ServerCallContext({ user: { userName: "driver-a", isAuthenticated: true } });
    const ctxOther = new ServerCallContext({ user: { userName: "driver-b", isAuthenticated: true } });
    for (let i = 1; i <= 5; i++) {
      await store.save(
        {
          id: `t-${i}`,
          contextId: `c-${i}`,
          artifacts: [],
          history: [],
          metadata: undefined,
          status: {
            state: TaskState.TASK_STATE_SUBMITTED,
            message: undefined,
            timestamp: new Date().toISOString(),
          },
        },
        ctxUser,
      );
    }
    expect(await store.load("t-1", ctxUser)).toBeUndefined();
    expect(await store.load("t-2", ctxUser)).toBeUndefined();
    expect(await store.load("t-3", ctxUser)).toBeDefined();
    expect(await store.load("t-5", ctxUser)).toBeDefined();
    // Tenant isolation: another user cannot read driver-a's task
    expect(await store.load("t-5", ctxOther)).toBeUndefined();

    // 5. DriverAgentExecutor hardening (SEC-C1, 128-bit IDs, SCHEDULE_IN_PAST, PAYMENT_MODE_REQUIRED, cancelToken, counter-offer cap)
    const dataDir = createTmpDir();
    const fakeNow = new Date("2026-12-20T12:00:00.000Z");
    const srv = await startDriverAgentServer({
      port: 0,
      policy: createSampleDriverPolicy("driver-w14-prepaid", {
        defaultPaymentMode: "pix_api_prepaid",
      }),
      dbPath: path.join(dataDir, "ledger.sqlite"),
      peerAuth: new HmacJwtPeerAuth("wave14-driver-secret-strong-32-chars-min!"),
      now: () => fakeNow,
      enforceFutureSchedule: true,
      requirePassengerCancelToken: true,
      peerNetworkSecurity: { allowLoopback: true },
    });
    activeDrivers.push(srv);

    const paxClient = new PassengerAgentClient({ allowLoopback: true });
    // 5a. Past schedule rejected with SCHEDULE_IN_PAST
    const pastAction = await paxClient.requestQuote(srv.url, {
      kind: "openride.quote_request",
      requestId: "req-past-1",
      passengerId: "guest_test_1",
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
      dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
      scheduledAtIso: "2026-12-20T10:00:00.000Z",
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(pastAction.response.kind).toBe("openride.rejection");
    if (pastAction.response.kind === "openride.rejection") {
      expect(pastAction.response.code).toBe("SCHEDULE_IN_PAST");
    }

    // 5b. Valid future quote -> 128-bit quoteId
    const q1Action = await paxClient.requestQuote(srv.url, {
      kind: "openride.quote_request",
      requestId: "req-future-1",
      passengerId: "guest_test_1",
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
      dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
      scheduledAtIso: "2026-12-20T16:00:00.000Z",
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(q1Action.response.kind).toBe("openride.quote_offer");
    if (q1Action.response.kind !== "openride.quote_offer") throw new Error("expected quote_offer");
    const q1Offer = q1Action.response;
    expect(q1Offer.quoteId).toMatch(/^q_.+_[a-f0-9]{32}$/);

    // 5c. Repeated counter-offer extraWaitMinutes must NOT accumulate beyond baseEstimatedEndAtIso!
    const baseEndMs = Date.parse(q1Offer.estimatedEndAtIso);
    const co1Action = await paxClient.sendCounterOffer(q1Offer, {
      kind: "openride.counter_offer",
      quoteId: q1Offer.quoteId,
      passengerId: "guest_test_1",
      proposedFareCents: q1Offer.fareCents + 2500,
      extraWaitMinutes: 20,
      notes: "",
    });
    expect(co1Action.response.kind).toBe("openride.quote_offer");
    if (co1Action.response.kind !== "openride.quote_offer") throw new Error("expected quote_offer");
    const co2Action = await paxClient.sendCounterOffer(co1Action.response, {
      kind: "openride.counter_offer",
      quoteId: q1Offer.quoteId,
      passengerId: "guest_test_1",
      proposedFareCents: q1Offer.fareCents + 2500,
      extraWaitMinutes: 20,
      notes: "",
    });
    expect(co2Action.response.kind).toBe("openride.quote_offer");
    if (co2Action.response.kind === "openride.quote_offer") {
      // Must be baseEndMs + 20 min, NEVER baseEndMs + 40 min!
      expect(Date.parse(co2Action.response.estimatedEndAtIso) - baseEndMs).toBe(20 * 60_000);
    }
    const finalOffer = co2Action.response.kind === "openride.quote_offer" ? co2Action.response : q1Offer;

    // 5d. Prepaid driver rejects non-prepaid confirm via A2A with PAYMENT_MODE_REQUIRED
    const badPayAction = await paxClient.confirmBooking(finalOffer, {
      kind: "openride.confirm_booking",
      quoteId: finalOffer.quoteId,
      passengerId: "guest_test_1",
      acceptedFareCents: finalOffer.fareCents,
      paymentMethod: "pix_on_pickup",
      idempotencyKey: "idem-bad-pay",
    });
    expect(badPayAction.response.kind).toBe("openride.rejection");
    if (badPayAction.response.kind === "openride.rejection") {
      expect(badPayAction.response.code).toBe("PAYMENT_MODE_REQUIRED");
    }

    // 5e. Valid prepaid confirm -> 128-bit bookingId
    const receiptAction = await paxClient.confirmBooking(finalOffer, {
      kind: "openride.confirm_booking",
      quoteId: finalOffer.quoteId,
      passengerId: "guest_test_1",
      acceptedFareCents: finalOffer.fareCents,
      paymentMethod: "pix_api_prepaid",
      idempotencyKey: "idem-good-pay",
    });
    expect(receiptAction.response.kind).toBe("openride.booking_receipt");
    if (receiptAction.response.kind !== "openride.booking_receipt") throw new Error("expected booking_receipt");
    const receipt = receiptAction.response;
    expect(receipt.bookingId).toMatch(/^bk?_.+_[a-f0-9]{32}$/);

    // 5f. Passenger A2A cancel WITHOUT cancelToken -> INVALID_CANCEL_TOKEN
    const rawCancelToken = crypto.randomBytes(24).toString("hex");
    srv.ledger.upsertBookingSettlement({
      bookingId: receipt.bookingId,
      driverId: "driver-w14-prepaid",
      passengerId: "guest_test_1",
      paymentMethod: "pix_api_prepaid",
      paymentStatus: "pending_direct_pix",
      referenceCode: "REFW14001",
      grossFareCents: receipt.fareCents,
      cancelTokenHash: crypto.createHash("sha256").update(rawCancelToken).digest("hex"),
      bookedAtIso: fakeNow.toISOString(),
    });
    const badCancelRaw = await paxClient.cancelBooking(srv.url, {
      kind: "openride.cancel_booking",
      bookingId: receipt.bookingId,
      passengerId: "guest_test_1",
      actor: "passenger",
      reason: "forged_without_token",
    });
    const badCancelPayload = extractDataPayloadFromTaskOrMessage(badCancelRaw.raw) as {
      kind: string;
      code?: string;
    };
    expect(badCancelPayload.kind).toBe("openride.rejection");
    expect(badCancelPayload.code).toBe("INVALID_CANCEL_TOKEN");

    // 5g. BCB v2 refundId format + duplicate e2eid anti-replay across distinct bookings
    const sharedE2eid = "E0000000020261220120000000000999";
    srv.ledger.recordPixPaymentPaid({
      bookingId: receipt.bookingId,
      driverId: "driver-w14-prepaid",
      endToEndId: sharedE2eid,
      paidAmountCents: receipt.fareCents,
      paidAtIso: fakeNow.toISOString(),
    });
    srv.ledger.upsertBookingSettlement({
      bookingId: "b_second_distinct_booking",
      driverId: "driver-w14-prepaid",
      passengerId: "guest_test_2",
      paymentMethod: "pix_api_prepaid",
      paymentStatus: "pending_direct_pix",
      referenceCode: "REFW14002",
      grossFareCents: receipt.fareCents,
      bookedAtIso: fakeNow.toISOString(),
    });
    const duplicateE2eResult = srv.ledger.recordPixPaymentPaid({
      bookingId: "b_second_distinct_booking",
      driverId: "driver-w14-prepaid",
      endToEndId: sharedE2eid,
      paidAmountCents: receipt.fareCents,
      paidAtIso: fakeNow.toISOString(),
    });
    expect(duplicateE2eResult).toBeNull();
    expect(
      srv.ledger.getBookingSettlement("driver-w14-prepaid", "b_second_distinct_booking")?.paymentStatus,
    ).toBe("pending_direct_pix");

    // With valid cancelToken -> succeeds and generates BCB v2 alphanumeric refundId (no underscores)!
    const okCancelRaw = await paxClient.cancelBooking(srv.url, {
      kind: "openride.cancel_booking",
      bookingId: receipt.bookingId,
      passengerId: "guest_test_1",
      actor: "passenger",
      cancelToken: rawCancelToken,
      reason: "valid_passenger_cancel",
    });
    const okCancelPayload = extractDataPayloadFromTaskOrMessage(okCancelRaw.raw) as {
      kind: string;
      refundId?: string;
    };
    expect(okCancelPayload.kind).toBe("openride.cancellation_receipt");
    expect(okCancelPayload.refundId).toMatch(/^RF[A-F0-9]{20}$/);
    expect(okCancelPayload.refundId).toMatch(/^[A-Za-z0-9]{1,35}$/);
  });

  it("enforces 256kb JSON limit, register rate limit, password cap, CSRF origin guard, SEC-A3 guest spoofing, Mural masking, Push persistence across status/location, nudge chat cap & parse-intent rate limit", async () => {
    const dataDir = createTmpDir();
    const fakeNow = new Date("2026-12-20T12:00:00.000Z");
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      now: () => fakeNow,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      pixWebhookSecret: "wave14-pix-webhook-secret-32-chars!",
    });
    activeGateways.push(gw);

    // 1. Global JSON body limit reduced to 256kb (returns 413 JSON, not 8mb DoS!)
    const hugeBody = JSON.stringify({ email: "a@example.com", password: "x".repeat(300_000) });
    const overLimit = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: hugeBody,
    });
    expect(overLimit.status).toBe(413);

    // 2. Password >128 chars rejected cleanly before scrypt
    const longPw = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Long Pw Driver",
        email: "longpw@example.com",
        password: "A".repeat(140),
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(longPw.status).toBe(400);

    // 3. Browser CSRF guard: cross-origin Origin or Sec-Fetch-Site: cross-site blocked (403)
    const csrfBadOrigin = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://evil-attacker.example.com",
      },
      body: JSON.stringify({ email: "a@example.com", password: "Password123!" }),
    });
    expect(csrfBadOrigin.status).toBe(403);

    const csrfCrossSite = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Sec-Fetch-Site": "cross-site",
      },
      body: JSON.stringify({ email: "a@example.com", password: "Password123!" }),
    });
    expect(csrfCrossSite.status).toBe(403);

    // 4. Register a real driver cleanly
    const regRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Motorista Seguro W14",
        email: "driver-w14-main@example.com",
        password: "StrongPassword#2026",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regRes.status).toBe(201);
    const driverCookie = extractCookie(regRes.headers.get("set-cookie"), "openride_session");
    const regJson = (await regRes.json()) as { driver: { driverId: string } };
    const driverId = regJson.driver.driverId;

    // 5. SEC-A3: Unauthenticated quote rewrites spoofed pax_* to guest_* and /confirm rejects spoofed pax_* (403)!
    const qRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        passengerId: "pax_victim_account_999",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2026-12-21T14:00:00.000Z",
      }),
    });
    expect(qRes.status).toBe(200);
    const qJson = (await qRes.json()) as {
      guestPassengerId?: string;
      response: { quoteId: string };
    };
    expect(qJson.guestPassengerId).toMatch(/^guest_[a-f0-9]{16}$/);

    const spoofConfirm = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: qJson.response.quoteId,
        passengerId: "pax_victim_account_999",
      }),
    });
    expect(spoofConfirm.status).toBe(403);

    const validConfirm = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: qJson.response.quoteId,
        passengerId: qJson.guestPassengerId,
      }),
    });
    expect(validConfirm.status).toBe(200);
    const cJson = (await validConfirm.json()) as {
      response: { bookingId: string };
      passengerCancelToken: string;
    };
    const bookingId = cJson.response.bookingId;
    const cancelToken = cJson.passengerCancelToken;

    // 6. Bug Fix: /status and /location must NOT purge Web Push subscriptions for active bookings!
    const p256Key = crypto.createECDH("prime256v1");
    p256Key.generateKeys();
    const pushSubRes = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(driverId)}/${encodeURIComponent(bookingId)}/push/subscribe`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          cancelToken,
          subscription: {
            endpoint: "https://fcm.googleapis.com/fcm/send/w14-persist-sub-token",
            keys: {
              p256dh: p256Key.getPublicKey().toString("base64url"),
              auth: crypto.randomBytes(16).toString("base64url"),
            },
          },
        }),
      },
    );
    expect([200, 201]).toContain(pushSubRes.status);
    const paxSubOwner = `${driverId}:${bookingId}`;
    expect(gw.liveNotifications.listPushSubscriptions("passenger_booking", paxSubOwner).length).toBe(1);

    const stRes = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ status: "EN_ROUTE_PICKUP" }),
    });
    expect(stRes.status).toBe(200);
    expect(gw.liveNotifications.listPushSubscriptions("passenger_booking", paxSubOwner).length).toBe(1);

    const locRes = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/location`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ lat: -23.562, lng: -46.655, speedKmh: 30 }),
    });
    expect(locRes.status).toBe(200);
    expect(gw.liveNotifications.listPushSubscriptions("passenger_booking", paxSubOwner).length).toBe(1);

    // 7. Bug Fix: /nudge must NOT throw 500 when chat has already reached 200-message cap!
    for (let i = 0; i < 200; i++) {
      gw.rideChat.postMessage({
        bookingId,
        driverId,
        senderRole: "driver",
        senderName: "Motorista",
        body: `msg ${i}`,
      });
    }
    const nudgeAtCap = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/nudge`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({ message: "Cheguei!" }),
      },
    );
    expect(nudgeAtCap.status).toBe(200);

    // 8. SEC-A3 Open Request spoofing + Mural passengerId masking
    const openReqRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_spoofed_mural_007",
        passengerName: "Visitante Teste",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista, São Paulo, SP" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas, São Paulo, SP" },
        scheduledAtIso: "2026-12-22T15:00:00.000Z",
        minPriceCents: 3500,
        maxPriceCents: 5500,
      }),
    });
    expect(openReqRes.status).toBe(201);
    const openReqJson = (await openReqRes.json()) as {
      request: { passengerId: string };
    };
    expect(openReqJson.request.passengerId).toMatch(/^guest_/);

    const muralRes = await fetch(`${gw.url}/api/me/open-requests`, {
      headers: { Cookie: driverCookie },
    });
    expect(muralRes.status).toBe(200);
    const muralText = await muralRes.text();
    expect(muralText).not.toContain("pax_spoofed_mural_007");
    expect(muralText).not.toContain(openReqJson.request.passengerId);

    // 9. Anonymous /api/telemetry/ping blocked 401 in real mode
    const anonPing = await fetch(`${gw.url}/api/telemetry/ping`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ephemeralId: "anon-flood",
        lat: -23.55,
        lng: -46.63,
        speedKmh: 30,
        headingDeg: 0,
        status: "available",
      }),
    });
    expect(anonPing.status).toBe(401);

    // 10. SEC-A1: /api/auth/register counts successful attempts and throttles after 10 registrations!
    let hit429OnRegister = false;
    for (let i = 0; i < 12; i++) {
      const r = await fetch(`${gw.url}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          displayName: `Flood Driver ${i}`,
          email: `flood-${i}@example.com`,
          password: "StrongPassword#2026",
          city: "São Paulo",
          state: "SP",
          vehicleClass: "sedan",
          baseLocation: { lat: -23.5614, lng: -46.6559 },
          termsAccepted: true,
          vehicleModel: "Toyota Corolla",
          vehicleColor: "Prata",
          vehiclePlate: "ABC1D23",
        }),
      });
      if (r.status === 429) {
        hit429OnRegister = true;
        break;
      }
    }
    expect(hit429OnRegister).toBe(true);

    // 11. /api/public/parse-intent is rate-limited
    let hit429OnParse = false;
    for (let i = 0; i < 45; i++) {
      const r = await fetch(`${gw.url}/api/public/parse-intent`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "De Paulista para Congonhas amanhã às 08h" }),
      });
      if (r.status === 429) {
        hit429OnParse = true;
        break;
      }
    }
    expect(hit429OnParse).toBe(true);
  }, 30_000);

  it("handles transient burst 429 cooldown vs quota lock, fixes UF regex false positives, skips ephemeral DBs in backup, and serves SEO/OG/PWA PNG assets and humanized copy", async () => {
    const dataDir = createTmpDir();
    // 1. MapsBudgetGovernor: transient 429 burst enters cooldown (stays ACTIVE), quota 429 locks permanently!
    expect(isTransientRateLimitSignal(429, "Too many requests per second")).toBe(true);
    expect(isBillingOrPlanChangeSignal(429, "Too many requests per second")).toBe(false);
    expect(isBillingOrPlanChangeSignal(429, "Daily quota exceeded for free plan")).toBe(true);

    let fakeClock = Date.parse("2026-12-20T12:00:00.000Z");
    const gov = new MapsBudgetGovernor(path.join(dataDir, "maps-cache.sqlite"), {
      now: () => new Date(fakeClock),
      tomtom: { apiKey: "tomtom-key-synthetic", dailyCap: 100, monthlyCap: 1000 },
      geoapify: { apiKey: "geoapify-key-synthetic", dailyCap: 100, monthlyCap: 1000 },
      requireExplicitAdminUnlock: true,
    });
    activeGovernors.push(gov);

    gov.recordProviderFailure("tomtom", {
      httpStatus: 429,
      errorText: "Rate limit exceeded: max 5 QPS",
    });
    expect(gov.isProviderInCooldown("tomtom", fakeClock)).toBe(true);
    expect(gov.tryConsumeCall("tomtom").allowed).toBe(false);
    // Provider status remains ACTIVE (NOT permanently locked!)
    const snapDuringCooldown = gov.getDashboardSnapshot();
    expect(snapDuringCooldown.providers.find((p) => p.provider === "tomtom")?.status).toBe("ACTIVE");
    // After 20s cooldown expires, TomTom recovers automatically!
    fakeClock += 20_000;
    expect(gov.isProviderInCooldown("tomtom", fakeClock)).toBe(false);
    expect(gov.tryConsumeCall("tomtom").allowed).toBe(true);

    // Quota exhaustion 429 DOES lock permanently!
    gov.recordProviderFailure("geoapify", {
      httpStatus: 429,
      errorText: "Daily quota exceeded — upgrade plan",
    });
    const snapAfterQuota = gov.getDashboardSnapshot();
    expect(snapAfterQuota.providers.find((p) => p.provider === "geoapify")?.status).toBe(
      "LOCKED_BILLING_OR_API_CHANGE",
    );

    // 2. Dispatch matcher UF boundary regex (eliminates false positives like "AEROPORTO" matching "RO"!)
    expect(matchesBrazilianStateInLabel("Aeroporto Internacional de Guarulhos", "RO")).toBe(false);
    expect(matchesBrazilianStateInLabel("Hospital Central da Cidade", "SP")).toBe(false);
    expect(matchesBrazilianStateInLabel("Avenida Paulista, Centro", "PA")).toBe(false);
    expect(matchesBrazilianStateInLabel("Centro Histórico", "RO")).toBe(false);
    expect(matchesBrazilianStateInLabel("Av. Paulista, São Paulo, SP", "SP")).toBe(true);
    expect(matchesBrazilianStateInLabel("Porto Velho - RO", "RO")).toBe(true);
    expect(matchesBrazilianStateInLabel("Batel, Curitiba, Paraná", "PR")).toBe(true);

    // 3. Backup skips ephemeral maps-cache.sqlite & telemetry.sqlite and copies avatars/
    const backupSrcDir = createTmpDir("openride-bkp-src-");
    const backupOutDir = createTmpDir("openride-bkp-out-");
    const backupDbDir = path.join(backupSrcDir, "db");
    fs.mkdirSync(backupDbDir, { recursive: true });
    const coreLedger = new SqliteScheduleLedger(path.join(backupDbDir, "core.sqlite"));
    coreLedger.close();
    const ephemeralMaps = new SqliteScheduleLedger(path.join(backupDbDir, "maps-cache.sqlite"));
    ephemeralMaps.close();
    const ephemeralTel = new SqliteScheduleLedger(path.join(backupDbDir, "telemetry.sqlite"));
    ephemeralTel.close();
    fs.mkdirSync(path.join(backupSrcDir, "avatars"), { recursive: true });
    fs.writeFileSync(path.join(backupSrcDir, "avatars", "drv_test.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47]));

    const bkpResult = backupSqliteDatabases({
      dataDir: backupSrcDir,
      backupRootDir: backupOutDir,
      retentionDays: 3,
      now: new Date("2026-12-20T15:00:00.000Z"),
    });
    const backedUpNames = bkpResult.backedUpFiles.map((f) => path.basename(f.source));
    expect(backedUpNames).toContain("core.sqlite");
    expect(backedUpNames).not.toContain("maps-cache.sqlite");
    expect(backedUpNames).not.toContain("telemetry.sqlite");
    expect(bkpResult.skippedFiles).toContain("maps-cache.sqlite");
    expect(bkpResult.skippedFiles).toContain("telemetry.sqlite");
    expect(bkpResult.backedUpAvatars.map((p) => path.basename(p))).toContain("drv_test.png");
    expect(fs.existsSync(path.join(bkpResult.snapshotDir, "avatars", "drv_test.png"))).toBe(true);

    // 4. Static SEO / OG / PWA PNG assets & humanized copy
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir: createTmpDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    activeGateways.push(gw);

    const healthz = await fetch(`${gw.url}/healthz`);
    expect(healthz.status).toBe(200);
    expect(((await healthz.json()) as { ok: boolean }).ok).toBe(true);

    const robots = await fetch(`${gw.url}/robots.txt`);
    expect(robots.status).toBe(200);
    const robotsTxt = await robots.text();
    expect(robotsTxt).toContain("Disallow: /admin/");
    expect(robotsTxt).toContain("Sitemap:");

    const sitemap = await fetch(`${gw.url}/sitemap.xml`);
    expect(sitemap.status).toBe(200);
    const sitemapXml = await sitemap.text();
    expect(sitemapXml).toContain("/motoristas");
    expect(sitemapXml).toContain("/protocolo");
    expect(sitemapXml).toContain("/cadastro");

    const motoristasRes = await fetch(`${gw.url}/motoristas`);
    expect(motoristasRes.status).toBe(200);
    const motoristasHtml = await motoristasRes.text();
    expect(motoristasHtml).toContain("og:image");
    expect(motoristasHtml).toContain("/assets/og-image.png");
    expect(motoristasHtml).not.toContain("Cookie HttpOnly");

    const protocoloRes = await fetch(`${gw.url}/protocolo`);
    expect(protocoloRes.status).toBe(200);
    const protocoloHtml = await protocoloRes.text();
    expect(protocoloHtml).toContain("A2A");
    expect(protocoloHtml).toContain("Ed25519");

    const cadastroHtml = await (await fetch(`${gw.url}/cadastro`)).text();
    expect(cadastroHtml).toContain("optionalSetupDetails");
    expect(cadastroHtml).toContain("cadastroGoogleBtn");
    expect(cadastroHtml).not.toContain("Agente A2A Particular");

    const driverHtml = await (await fetch(`${gw.url}/meu-painel`)).text();
    expect(driverHtml).toContain("or-cdt-steps");
    expect(driverHtml).toContain("previewBookLinkBtn");
    expect(driverHtml).not.toContain("Motor Assistente Moeda");
    expect(driverHtml).not.toContain("Hostinger");

    const manifestRes = await fetch(`${gw.url}/manifest.webmanifest`);
    expect(manifestRes.status).toBe(200);
    const manifestJson = (await manifestRes.json()) as {
      icons: Array<{ src: string; type: string; sizes: string; purpose?: string }>;
    };
    expect(manifestJson.icons.some((i) => i.src === "/assets/icons/icon-192.png" && i.type === "image/png")).toBe(true);
    expect(manifestJson.icons.some((i) => i.src === "/assets/icons/icon-512.png" && i.purpose === "maskable")).toBe(true);

    for (const pngPath of [
      "/assets/og-image.png",
      "/assets/icons/icon-192.png",
      "/assets/icons/icon-512.png",
      "/assets/icons/icon-180.png",
      "/assets/icons/badge-96.png",
      "/assets/icons/favicon-32.png",
    ]) {
      const pngRes = await fetch(`${gw.url}${pngPath}`);
      expect(pngRes.status).toBe(200);
      expect(pngRes.headers.get("content-type")).toContain("image/png");
      const bytes = new Uint8Array(await pngRes.arrayBuffer());
      expect(bytes[0]).toBe(0x89);
      expect(bytes[1]).toBe(0x50);
      expect(bytes[2]).toBe(0x4e);
      expect(bytes[3]).toBe(0x47);
    }
  });

  it("extracts CDT PDF metadata & auto-fills blank vehicle fields, supports partial KYC rejection, and completes passenger resend-verification + forgot/reset password", async () => {
    // 1. Unit check on zero-dep CDT PDF parser (CNH Digital + CRLV-e)
    const cnhPdf = buildSyntheticFlatePdf(
      "CARTEIRA NACIONAL DE HABILITACAO CATEGORIA AB VALIDADE 15/08/2030 OBSERVACOES EAR EXERCE ATIVIDADE REMUNERADA",
    );
    const cnhMeta = extractCdtPdfMetadata(cnhPdf, "cnh_ear");
    expect(cnhMeta.detectedAny).toBe(true);
    expect(cnhMeta.cnhCategory).toBe("AB");
    expect(cnhMeta.cnhExpiresAtIso).toBe("2030-08-15T23:59:59.000Z");
    expect(cnhMeta.hasEar).toBe(true);
    expect(cnhMeta.hasIcpSignature).toBe(true);

    const crlvPdf = buildSyntheticFlatePdf(
      "CERTIFICADO DE REGISTRO E LICENCIAMENTO DE VEICULO PLACA: ABC1D23 EXERCICIO: 2026 MARCA / MODELO: TOYOTA COROLLA XEI ANO MODELO: 2024 COR PREDOMINANTE: PRATA",
    );
    const crlvMeta = extractCdtPdfMetadata(crlvPdf, "vehicle_crlv");
    expect(crlvMeta.detectedAny).toBe(true);
    expect(crlvMeta.vehiclePlate).toBe("ABC1D23");
    expect(crlvMeta.vehicleYear).toBe(2024);
    expect(crlvMeta.vehicleColor).toBe("Prata");
    expect(crlvMeta.crlvExerciseYear).toBe(2026);
    expect(crlvMeta.hasIcpSignature).toBe(true);

    // 2. End-to-end Gateway: CDT PDF auto-fill + partial KYC rejection + passenger resend/forgot/reset
    const sentEmails: Array<{ to: string; subject: string; text: string }> = [];
    const mockEmailNotifier: EmailAlertNotifierPort = {
      providerName: "resend",
      async sendEmailAlert(input) {
        sentEmails.push({ to: input.toEmail, subject: input.subject, text: input.text });
        return { ok: true, provider: "resend", messageId: `msg_${sentEmails.length}` };
      },
    };

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir: createTmpDir(),
      reviewerPassword: "reviewer-w14-strong-pass!",
      emailAlertNotifier: mockEmailNotifier,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    activeGateways.push(gw);

    // Register driver with BLANK vehicle details (30s express signup!)
    const regDrv = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Express Driver W14",
        email: "express-w14@example.com",
        password: "StrongPassword#2026",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
      }),
    });
    expect(regDrv.status).toBe(201);
    const drvCookie = extractCookie(regDrv.headers.get("set-cookie"), "openride_session");
    const driverId = ((await regDrv.json()) as { driver: { driverId: string } }).driver.driverId;

    // Upload CNH PDF
    const upCnh = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({
        kind: "cnh_ear",
        dataBase64: `data:application/pdf;base64,${cnhPdf.toString("base64")}`,
      }),
    });
    expect(upCnh.status).toBe(201);
    const upCnhJson = (await upCnh.json()) as {
      extractedMetadata?: { cnhCategory?: string; hasEar?: boolean };
    };
    expect(upCnhJson.extractedMetadata?.cnhCategory).toBe("AB");
    expect(upCnhJson.extractedMetadata?.hasEar).toBe(true);

    // Upload CRLV-e PDF -> auto-fills blank vehicle plate/model/color/year automatically!
    const upCrlv = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({
        kind: "vehicle_crlv",
        dataBase64: `data:application/pdf;base64,${crlvPdf.toString("base64")}`,
      }),
    });
    expect(upCrlv.status).toBe(201);
    const upCrlvJson = (await upCrlv.json()) as { autoFilledVehicleFields: string[] };
    expect(upCrlvJson.autoFilledVehicleFields).toContain("plate");
    expect(upCrlvJson.autoFilledVehicleFields).toContain("year");
    expect(upCrlvJson.autoFilledVehicleFields).toContain("color");

    const dashAfterUpload = (await (
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: drvCookie } })
    ).json()) as { vehicle: { plate?: string; year?: number; color?: string } };
    expect(dashAfterUpload.vehicle.plate).toBe("ABC1D23");
    expect(dashAfterUpload.vehicle.year).toBe(2024);
    expect(dashAfterUpload.vehicle.color).toBe("Prata");

    // Reviewer performs PARTIAL rejection of ONLY vehicle_crlv -> cnh_ear stays saved!
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "reviewer-w14-strong-pass!" }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = extractCookie(revLogin.headers.get("set-cookie"), "openride_reviewer_session");

    const partialRej = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: revCookie },
      body: JSON.stringify({
        decision: "REJECTED",
        reviewerNote: "CRLV-e ilegível, CNH está ótima.",
        rejectedKinds: ["vehicle_crlv"],
      }),
    });
    expect(partialRej.status).toBe(200);
    const partialJson = (await partialRej.json()) as {
      purgedDocumentsCount: number;
      partialRejectedKinds: string[];
      remainingActiveDocuments: Array<{ kind: string }>;
    };
    expect(partialJson.purgedDocumentsCount).toBe(1);
    expect(partialJson.partialRejectedKinds).toEqual(["vehicle_crlv"]);
    expect(partialJson.remainingActiveDocuments.map((d) => d.kind)).toEqual(["cnh_ear"]);

    // 3. Passenger Resend Verification + Forgot Password + Reset Password end-to-end
    const paxReg = await fetch(`${gw.url}/api/passenger/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Passageira W14",
        email: "pax-w14@example.com",
        password: "OldPassword#2026",
        termsAccepted: true,
      }),
    });
    expect(paxReg.status).toBe(201);

    const resendRes = await fetch(`${gw.url}/api/passenger/auth/resend-verification`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "pax-w14@example.com" }),
    });
    expect(resendRes.status).toBe(200);
    const verifyMails = sentEmails.filter(
      (m) => m.to === "pax-w14@example.com" && m.text.includes("/api/passenger/auth/verify-email?token="),
    );
    expect(verifyMails.length).toBe(2);
    const latestVerifyToken = verifyMails[verifyMails.length - 1]!.text.match(
      /verify-email\?token=([A-Za-z0-9_-]+)/,
    )?.[1];
    expect(latestVerifyToken).toBeTruthy();

    const verifyClick = await fetch(
      `${gw.url}/api/passenger/auth/verify-email?token=${encodeURIComponent(latestVerifyToken!)}`,
      { redirect: "manual" },
    );
    expect(verifyClick.status).toBe(302);
    // Wave 27 (RT-P2-4): GET verify-email never mutates or sets session cookie; confirms via CSRF-protected POST
    expect(verifyClick.headers.get("set-cookie")).toBeNull();
    expect(verifyClick.headers.get("location")).toContain("/book?verifyEmailToken=");

    const verifyPost = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: latestVerifyToken }),
    });
    expect(verifyPost.status).toBe(200);

    // Forgot password -> sends ?paxResetToken= email
    const forgotRes = await fetch(`${gw.url}/api/passenger/auth/forgot-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "pax-w14@example.com" }),
    });
    expect(forgotRes.status).toBe(200);
    const resetMail = sentEmails.find(
      (m) => m.to === "pax-w14@example.com" && m.text.includes("paxResetToken="),
    );
    expect(resetMail).toBeDefined();
    const paxResetToken = resetMail!.text.match(/paxResetToken=([A-Za-z0-9_-]+)/)?.[1];
    expect(paxResetToken).toBeTruthy();

    // Reset password
    const resetRes = await fetch(`${gw.url}/api/passenger/auth/reset-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: paxResetToken, newPassword: "NewStrongPassword#2026" }),
    });
    expect(resetRes.status).toBe(200);

    // Old password fails (401), new password succeeds (200)!
    const oldLogin = await fetch(`${gw.url}/api/passenger/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "pax-w14@example.com", password: "OldPassword#2026" }),
    });
    expect(oldLogin.status).toBe(401);

    const newLogin = await fetch(`${gw.url}/api/passenger/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "pax-w14@example.com", password: "NewStrongPassword#2026" }),
    });
    expect(newLogin.status).toBe(200);
  });
});
