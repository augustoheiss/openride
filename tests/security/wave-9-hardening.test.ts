import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import {
  BcbPixApiPaymentAdapter,
  OsmBrazilGeocoder,
  SqliteScheduleLedger,
} from "@openride/mcp-driver-tools";
import { PassengerAgentClient } from "@openride/agents";
import { SlidingWindowRateLimiter } from "../../apps/pilot-gateway/src/rate-limiter.js";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w9-sec-"));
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

describe("Onda 9.1 — Blindagem P0/P1 (XSS, SSRF, Rate-Limit, Termos, Schedule COMPLETED, Pix Enc, Handoff Restart)", () => {
  it("SEC-01 & SEC-02: blocks unconfigured WhatsApp webhook (503), prevents Reflected XSS on hub.challenge, and sets CSP header", async () => {
    const dir1 = createTmpDir();
    const gwUnconfigured = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir: dir1,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gwUnconfigured);

    // CSP header present
    const homeRes = await fetch(`${gwUnconfigured.url}/`);
    expect(homeRes.headers.get("content-security-policy")).toContain("default-src 'self'");
    expect(homeRes.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");

    // Unconfigured webhook in real mode MUST return 503 for both GET and POST
    const get503 = await fetch(
      `${gwUnconfigured.url}/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=openride-verify-token&hub.challenge=12345`,
    );
    expect(get503.status).toBe(503);

    const post503 = await fetch(`${gwUnconfigured.url}/webhooks/whatsapp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ entry: [] }),
    });
    expect(post503.status).toBe(503);

    // Configured webhook rejects XSS challenge (400) and replies text/plain for valid numeric/alnum challenge
    const dir2 = createTmpDir();
    const gwConfigured = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir: dir2,
      whatsappVerifyToken: "strong-wa-verify-token-w9",
      whatsappAppSecret: "strong-wa-app-secret-w9",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gwConfigured);

    const xssRes = await fetch(
      `${gwConfigured.url}/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=strong-wa-verify-token-w9&hub.challenge=${encodeURIComponent("<svg/onload=alert(1)>")}`,
    );
    expect(xssRes.status).toBe(400);

    const okChallenge = await fetch(
      `${gwConfigured.url}/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=strong-wa-verify-token-w9&hub.challenge=987654321`,
    );
    expect(okChallenge.status).toBe(200);
    expect(okChallenge.headers.get("content-type")).toContain("text/plain");
    expect(await okChallenge.text()).toBe("987654321");
  });

  it("SEC-03, SEC-04, COMP-01, BUG-03, BUG-04 & FUNC-01: enforces rate-limit, blocks Pix SSRF, encrypts Pix key, enforces termsAccepted, syncs profile, rejects past schedules", async () => {
    // Bounded SlidingWindowRateLimiter maxKeys cap
    const limiter = new SlidingWindowRateLimiter(5, 60_000, 3);
    limiter.recordFailure("k1");
    limiter.recordFailure("k2");
    limiter.recordFailure("k3");
    limiter.recordFailure("k4");
    expect(limiter.trackedKeysCount).toBeLessThanOrEqual(3);

    const dataDir = createTmpDir();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // COMP-01: termsAccepted: false and omitted termsAccepted MUST be rejected 400
    for (const payload of [
      {
        email: "noterms1@example.com",
        password: "PasswordSegura123!",
        displayName: "No Terms 1",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: false,
      },
      {
        email: "noterms2@example.com",
        password: "PasswordSegura123!",
        displayName: "No Terms 2",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
      },
    ]) {
      const r = await fetch(`${gw.url}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      expect(r.status).toBe(400);
    }

    // Valid registration
    const reg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "sec-driver@example.com",
        password: "PasswordSegura123!",
        displayName: "Driver Inicial",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "sec-pix@openride.dev",
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(reg.status).toBe(201);
    const cookie = cookiePair(reg.headers.get("set-cookie"));
    const driverId = ((await reg.json()) as { driver: { driverId: string } }).driver.driverId;

    // BUG-04: pix_key is encrypted at rest in auth.sqlite!
    const rawAuth = new DatabaseSync(path.join(dataDir, "db", "auth.sqlite"), { readOnly: true });
    try {
      const row = rawAuth
        .prepare(`SELECT pix_key FROM driver_accounts WHERE driver_id = ?`)
        .get(driverId) as { pix_key: string };
      expect(row.pix_key).toMatch(/^enc:v2:/);
      expect(row.pix_key).not.toContain("sec-pix@openride.dev");
    } finally {
      rawAuth.close();
    }
    expect(gw.auth.getPixConfig(driverId)?.pixKey).toBe("sec-pix@openride.dev");

    // BUG-04: pixKey > 77 chars rejected 422
    const longPix = await fetch(`${gw.url}/api/me/pix`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ pixKey: "x".repeat(80) }),
    });
    expect(longPix.status).toBe(422);

    // SEC-04: SSRF cloud metadata & http:// blocked 403
    for (const badUrl of [
      "http://169.254.169.254/latest/meta-data",
      "http://127.0.0.1:4100/api/me/dashboard",
      "http://10.0.0.1/internal",
      "http://pix.api.example.com",
    ]) {
      const ssrf = await fetch(`${gw.url}/api/me/pix`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          pixKey: "sec-pix@openride.dev",
          pixApiProvider: "efi",
          apiBaseUrl: badUrl,
          apiToken: "token-123",
        }),
      });
      expect(ssrf.status).toBe(403);
    }

    // SEC-04 adapter-level defense: BcbPixApiPaymentAdapter blocks SSRF and never echoes raw upstream HTML
    const fakeFetch = (async () =>
      new Response("<html>SECRET_INTERNAL_STACK_TRACE</html>", { status: 500 })) as unknown as typeof fetch;
    const adapter = new BcbPixApiPaymentAdapter(
      () => ({ pixKey: "k@openride.dev", merchantName: "Drv", merchantCity: "SP" }),
      () => ({
        pixKey: "k@openride.dev",
        merchantName: "Drv",
        merchantCity: "SP",
        provider: "efi",
        apiBaseUrl: "http://169.254.169.254/latest",
        apiToken: "tok",
      }),
      { allowSimulatorFallback: false, fetchImpl: fakeFetch },
    );
    const refundBlocked = await adapter.refundPixPayment({
      providerDriverId: driverId,
      bookingId: "bk_1",
      endToEndId: "E0000000020261215120000000000001",
      refundId: "rf_1",
      amountCents: 1000,
      reason: "test",
    });
    expect(refundBlocked.ok).toBe(false);
    if (!refundBlocked.ok) {
      expect(refundBlocked.reason).not.toContain("SECRET_INTERNAL_STACK_TRACE");
    }

    // BUG-03: PUT /api/me/policy syncs displayName & city into auth.sqlite
    const updPol = await fetch(`${gw.url}/api/me/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        displayName: "Driver Renomeado",
        serviceArea: { city: "Campinas", state: "SP", coverageZones: ["Campinas"] },
      }),
    });
    expect(updPol.status).toBe(200);
    expect(gw.auth.getAccountPrivacyRecord(driverId)?.displayName).toBe("Driver Renomeado");
    expect(gw.auth.getAccountPrivacyRecord(driverId)?.city).toBe("Campinas");

    // FUNC-01: Past date rejected on both /api/public/quote and /api/public/open-requests
    const pastQuote = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        passengerId: "pax_past",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2020-01-01T10:00:00Z",
      }),
    });
    expect(pastQuote.status).toBe(400);

    const pastOpen = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_past_open",
        passengerName: "Passado",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2020-01-01T10:00:00Z",
        minPriceCents: 2000,
        maxPriceCents: 3000,
      }),
    });
    expect(pastOpen.status).toBe(400);

    // SEC-03: /api/public/open-requests enforces 429 rate-limit after 10 requests
    let saw429 = false;
    for (let i = 0; i < 12; i++) {
      const r = await fetch(`${gw.url}/api/public/open-requests`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerId: `pax_rl_${i}`,
          passengerName: "Spam Test",
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
          dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
          scheduledAtIso: new Date(Date.now() + 60 * 60_000).toISOString(),
          minPriceCents: 2000,
          maxPriceCents: 3000,
        }),
      });
      if (r.status === 429) {
        saw429 = true;
        expect(Number(r.headers.get("retry-after"))).toBeGreaterThan(0);
        break;
      }
    }
    expect(saw429).toBe(true);
  });

  it("BUG-01, BUG-02 & BUG-05: migrates legacy schedule_slots, clears completed slots & passenger phone PII, persists A2A settlements, and reconciles local peers across gateway restart", async () => {
    // 1. Legacy schedule_slots migration test (pre-Wave-9 CHECK constraint without 'COMPLETED')
    const migDir = createTmpDir();
    const legDbPath = path.join(migDir, "legacy-ledger.sqlite");
    const raw = new DatabaseSync(legDbPath);
    raw.exec(`
      CREATE TABLE schedule_slots (
        slot_id TEXT PRIMARY KEY, driver_id TEXT NOT NULL, passenger_id TEXT NOT NULL,
        quote_id TEXT NOT NULL UNIQUE, request_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('HELD', 'CONFIRMED', 'CANCELLED', 'EXPIRED')),
        start_at_iso TEXT NOT NULL, end_at_iso TEXT NOT NULL,
        fare_cents INTEGER NOT NULL CHECK (fare_cents > 0),
        hold_expires_at_iso TEXT, idempotency_key TEXT UNIQUE, booking_id TEXT UNIQUE,
        created_at_iso TEXT NOT NULL, updated_at_iso TEXT NOT NULL
      );
      INSERT INTO schedule_slots VALUES (
        'slot_1', 'drv_1', 'pax_1', 'q_1', 'req_1', 'CONFIRMED',
        '2026-12-20T10:00:00.000Z', '2026-12-20T11:00:00.000Z', 4000,
        NULL, 'idem_1', 'bk_1', '2026-12-15T10:00:00.000Z', '2026-12-15T10:00:00.000Z'
      );
    `);
    raw.close();

    const ledger = new SqliteScheduleLedger(legDbPath);
    try {
      const done = ledger.markBookingCompleted("drv_1", "bk_1", "2026-12-20T10:25:00.000Z");
      expect(done.ok).toBe(true);
      expect(ledger.listActiveSlots("drv_1")).toHaveLength(0);
      expect(ledger.getBookingById("drv_1", "bk_1")?.status).toBe("COMPLETED");
      // Freed overlapping slot immediately available!
      expect(
        ledger.isAvailable("drv_1", "2026-12-20T10:30:00.000Z", "2026-12-20T11:00:00.000Z"),
      ).toBe(true);
    } finally {
      ledger.close();
    }

    // 2. Live gateway: BUG-01 contact PII cleared on complete + BUG-02 A2A settlement + BUG-05 restart handoff survival
    const dataDir = createTmpDir();
    const gw1 = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw1);

    const regA = await fetch(`${gw1.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "restart-a@example.com",
        password: "PasswordSegura123!",
        displayName: "Driver Restart A",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    const cookieA = cookiePair(regA.headers.get("set-cookie"));
    const idA = ((await regA.json()) as { driver: { driverId: string } }).driver.driverId;

    const regB = await fetch(`${gw1.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "restart-b@example.com",
        password: "PasswordSegura123!",
        displayName: "Driver Restart B",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.566, lng: -46.662 },
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    const idB = ((await regB.json()) as { driver: { driverId: string } }).driver.driverId;

    // Add B as trusted peer of A
    const addPeer = await fetch(`${gw1.url}/api/me/peers`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({ driverId: idB, referralCreditCents: 400 }),
    });
    expect(addPeer.status).toBe(201);

    // Create open request with passenger phone -> A accepts -> phone visible -> A completes -> phone GONE!
    const openRes = await fetch(`${gw1.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_pii_test",
        passengerName: "Passageiro PII",
        passengerContact: "(11) 98888-7777",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: new Date(Date.now() + 30 * 60_000).toISOString(),
        minPriceCents: 3500,
        maxPriceCents: 6000,
      }),
    });
    const reqId = ((await openRes.json()) as { request: { requestId: string } }).request.requestId;
    const accRes = await fetch(`${gw1.url}/api/me/open-requests/${reqId}/accept`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({ acceptedFareCents: 5000 }),
    });
    const bookingId = ((await accRes.json()) as { bookingId: string }).bookingId;

    const dashBefore = (await (
      await fetch(`${gw1.url}/api/me/dashboard`, { headers: { Cookie: cookieA } })
    ).json()) as { activeSlots: unknown[]; passengerContactsByBooking: Record<string, string> };
    expect(dashBefore.passengerContactsByBooking[bookingId]).toBe("(11) 98888-7777");

    const doneRes = await fetch(`${gw1.url}/api/me/bookings/${bookingId}/complete`, {
      method: "POST",
      headers: { Cookie: cookieA },
    });
    expect(doneRes.status).toBe(200);

    const dashAfter = (await (
      await fetch(`${gw1.url}/api/me/dashboard`, { headers: { Cookie: cookieA } })
    ).json()) as { activeSlots: unknown[]; passengerContactsByBooking: Record<string, string> };
    expect(dashAfter.activeSlots).toHaveLength(0);
    expect(dashAfter.passengerContactsByBooking[bookingId]).toBeUndefined();

    // Direct A2A booking via PassengerAgentClient (BUG-02): settlement MUST be persisted in ledger!
    const drvBSrv = gw1.drivers.get(idB)!;
    const pax = new PassengerAgentClient();
    const qDirect = await pax.requestQuote(drvBSrv.url, {
      kind: "openride.quote_request",
      requestId: "req_a2a_direct_1",
      passengerId: "pax_a2a_direct",
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
      dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
      scheduledAtIso: new Date(Date.now() + 90 * 60_000).toISOString(),
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(qDirect.response.kind).toBe("openride.quote_offer");
    if (qDirect.response.kind === "openride.quote_offer") {
      const cDirect = await pax.confirmBooking(qDirect.response, {
        kind: "openride.confirm_booking",
        idempotencyKey: "idem_a2a_direct_1",
        quoteId: qDirect.response.quoteId,
        passengerId: "pax_a2a_direct",
        acceptedFareCents: qDirect.response.fareCents,
        paymentMethod: "pix_on_pickup",
      });
      expect(cDirect.response.kind).toBe("openride.booking_receipt");
      if (cDirect.response.kind === "openride.booking_receipt") {
        const persisted = drvBSrv.ledger.getBookingSettlement(idB, cDirect.response.bookingId);
        expect(persisted).toBeDefined();
        expect(persisted?.grossFareCents).toBe(qDirect.response.fareCents);
        expect(persisted?.tripKm).toBeGreaterThan(0);
      }
    }

    // Close gw1 and restart gw2 on the SAME dataDir -> local peer B URL MUST reconcile & handoff MUST succeed!
    await gateways.pop()!.close();

    const gw2 = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw2);

    // Permanent A2A proxy card works on gw2
    const cardRes = await fetch(`${gw2.url}/a2a/${idA}/.well-known/agent-card.json`);
    expect(cardRes.status).toBe(200);
    const cardJson = (await cardRes.json()) as { supportedInterfaces: Array<{ url: string }> };
    expect(cardJson.supportedInterfaces[0]?.url).toContain(`/a2a/${idA}/jsonrpc`);

    // Block A at future slot and quote A -> MUST hand off cleanly to B across restart!
    const futureStart = new Date(Date.now() + 24 * 3600_000).toISOString();
    const futureEnd = new Date(Date.now() + 25 * 3600_000).toISOString();
    gw2.drivers.get(idA)!.ledger.blockSlot({
      driverId: idA,
      startAtIso: futureStart,
      endAtIso: futureEnd,
      reason: "busy_after_restart",
    });

    const handoffQuote = await fetch(`${gw2.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: idA,
        passengerId: "pax_restart_handoff",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: new Date(Date.parse(futureStart) + 10 * 60_000).toISOString(),
        allowHandoff: true,
      }),
    });
    expect(handoffQuote.status).toBe(200);
    const hqJson = (await handoffQuote.json()) as {
      response: { kind: string; providerDriverId?: string; viaHandoffFromDriverId?: string };
    };
    expect(hqJson.response.kind).toBe("openride.quote_offer");
    expect(hqJson.response.providerDriverId).toBe(idB);
    expect(hqJson.response.viaHandoffFromDriverId).toBe(idA);
  });
});
