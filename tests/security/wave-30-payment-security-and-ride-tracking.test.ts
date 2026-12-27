import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  HmacJwtPeerAuth,
  generateMandateKeyPair,
  generatePixBrCode,
  signPaymentMandate,
  validateSafeDriverPaymentLink,
  verifyPaymentMandate,
  verifyPixBrCodeCrc,
} from "@openride/protocol";
import {
  ByokCardGatewayAdapter,
  OsmBrazilGeocoder,
  SqliteScheduleLedger,
} from "@openride/mcp-driver-tools";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];
const ledgers: SqliteScheduleLedger[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function cookiePair(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

function signStripeWebhook(rawBody: string, secret: string, tsSec: number): string {
  const v1 = crypto.createHmac("sha256", secret).update(`${tsSec}.${rawBody}`, "utf-8").digest("hex");
  return `t=${tsSec},v1=${v1}`;
}

function signMercadoPagoWebhook(
  dataId: string,
  requestId: string,
  tsSec: number,
  secret: string,
): string {
  const manifest = `id:${dataId.toLowerCase()};request-id:${requestId};ts:${tsSec};`;
  const v1 = crypto.createHmac("sha256", secret).update(manifest, "utf-8").digest("hex");
  return `ts=${tsSec},v1=${v1}`;
}

function signPixWebhookHmac(body: Record<string, unknown>, secret: string, tsSec: number): string {
  const canonical = `${tsSec}.${JSON.stringify(body)}`;
  const v1 = crypto.createHmac("sha256", secret).update(canonical, "utf-8").digest("hex");
  return `t=${tsSec},v1=${v1}`;
}

async function readSseEventsUntil(
  url: string,
  headers: Record<string, string>,
  predicate: (events: Array<Record<string, unknown>>) => boolean,
  timeoutMs = 5000,
): Promise<Array<Record<string, unknown>>> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const collected: Array<Record<string, unknown>> = [];
  try {
    const res = await fetch(url, { headers, signal: ctrl.signal });
    if (!res.ok || !res.body) {
      throw new Error(`SSE HTTP ${res.status}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const chunks = buf.split("\n\n");
      buf = chunks.pop() ?? "";
      for (const chunk of chunks) {
        for (const line of chunk.split("\n")) {
          if (line.startsWith("data:")) {
            const raw = line.slice(5).trim();
            if (!raw) continue;
            try {
              const parsed = JSON.parse(raw) as Record<string, unknown>;
              collected.push(parsed);
              if (predicate(collected)) {
                ctrl.abort();
                return collected;
              }
            } catch {
              // ignore non-json SSE comment
            }
          }
        }
      }
    }
  } catch (err) {
    if (!(err instanceof Error && err.name === "AbortError")) {
      throw err;
    }
  } finally {
    clearTimeout(timer);
  }
  return collected;
}

async function registerDriver(
  gw: RunningPilotGateway,
  input: {
    email: string;
    displayName: string;
    lat: number;
    lng: number;
    pixKey?: string;
  },
): Promise<{ driverId: string; cookie: string }> {
  const res = await fetch(`${gw.url}/api/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: input.email,
      password: "DriverStrongPassword!2026",
      displayName: input.displayName,
      city: "São Paulo",
      state: "SP",
      baseLocation: { lat: input.lat, lng: input.lng },
      pixKey: input.pixKey ?? input.email,
      termsAccepted: true,
      vehicleModel: "Toyota Corolla",
      vehicleColor: "Prata",
      vehiclePlate: "ABC1D23",
    }),
  });
  expect(res.status).toBe(201);
  const cookie = cookiePair(res.headers.get("set-cookie"));
  const data = (await res.json()) as { driver: { driverId: string } };
  return { driverId: data.driver.driverId, cookie };
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (ledgers.length > 0) {
    ledgers.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 30A — Ride Request Waiting-for-N-Drivers Indicator, Loading UX & Tracking QA", () => {
  it("tracks awaiting/notified/declined driver counts in real time via SSE without leaking driver PII, supports open-request decline & promote-open, and handles 0-driver regions", async () => {
    const dataDir = makeTempDir("openride-w30-waiting-");
    const fakeNow = new Date("2026-12-22T14:00:00.000Z");
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: false,
      networkSecret: `w30-waiting-net-${"a".repeat(24)}`,
      pixWebhookSecret: `w30-waiting-pix-${"b".repeat(24)}`,
      reviewerPassword: "StrongReviewerW30!2026",
      kycVaultKey: `w30-waiting-kyc-${"c".repeat(24)}`,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      now: () => fakeNow,
    });
    gateways.push(gw);

    // Register 3 nearby verified drivers in São Paulo + 1 far driver in Curitiba
    const drv1 = await registerDriver(gw, {
      email: "drv1-wait-w30@example.com",
      displayName: "Motorista Um SP",
      lat: -23.5614,
      lng: -46.6559,
    });
    const drv2 = await registerDriver(gw, {
      email: "drv2-wait-w30@example.com",
      displayName: "Motorista Dois SP",
      lat: -23.564,
      lng: -46.653,
    });
    const drv3 = await registerDriver(gw, {
      email: "drv3-wait-w30@example.com",
      displayName: "Motorista Tres SP",
      lat: -23.568,
      lng: -46.659,
    });
    await registerDriver(gw, {
      email: "drv4-far-w30@example.com",
      displayName: "Motorista Curitiba Longe",
      lat: -25.4284,
      lng: -49.2733,
    });

    // Put the 3 nearby São Paulo drivers online via authenticated GPS so outbound live dispatch notifies all 3
    for (const [drv, lat, lng] of [
      [drv1, -23.5614, -46.6559],
      [drv2, -23.564, -46.653],
      [drv3, -23.568, -46.659],
    ] as const) {
      const gpsRes = await fetch(`${gw.url}/api/me/gps`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.cookie },
        body: JSON.stringify({ lat, lng, status: "available" }),
      });
      expect(gpsRes.status).toBe(200);
    }

    // 1. Passenger creates open ride request in SP -> expects 3 eligible / 3 awaiting & ZERO driver PII leaked!
    const createRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_w30_wait_01",
        passengerName: "Passageiro Teste",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2026-12-22T15:00:00.000Z",
        minPriceCents: 3000,
        maxPriceCents: 5500,
      }),
    });
    expect(createRes.status).toBe(201);
    const createRaw = await createRes.text();
    // Privacy invariant: NEVER expose waiting driver IDs or display names before acceptance!
    expect(createRaw).not.toContain(drv1.driverId);
    expect(createRaw).not.toContain("Motorista Um SP");
    expect(createRaw).not.toContain("Motorista Dois SP");
    const created = JSON.parse(createRaw) as {
      ok: boolean;
      passengerToken: string;
      request: {
        requestId: string;
        dispatchSummary?: {
          eligibleDriversCount: number;
          notifiedDriversCount: number;
          declinedDriversCount: number;
          awaitingDriversCount: number;
          phase: string;
        };
      };
    };
    expect(created.ok).toBe(true);
    expect(created.request.dispatchSummary?.eligibleDriversCount).toBe(3);
    expect(created.request.dispatchSummary?.awaitingDriversCount).toBe(3);
    expect(created.request.dispatchSummary?.declinedDriversCount).toBe(0);

    // Wait briefly for async dispatchOpenRideAlerts to finish and confirm notifiedDriversCount === 3
    await new Promise((r) => setTimeout(r, 80));
    const poll1 = (await (
      await fetch(
        `${gw.url}/api/public/open-requests/${encodeURIComponent(created.request.requestId)}?token=${encodeURIComponent(created.passengerToken)}`,
      )
    ).json()) as {
      request: {
        dispatchSummary: {
          eligibleDriversCount: number;
          notifiedDriversCount: number;
          declinedDriversCount: number;
          awaitingDriversCount: number;
          phase: string;
          dispatchedAtIso?: string;
        };
      };
    };
    expect(poll1.request.dispatchSummary.notifiedDriversCount).toBe(3);
    expect(poll1.request.dispatchSummary.awaitingDriversCount).toBe(3);
    expect(poll1.request.dispatchSummary.phase).toBe("awaiting_drivers");
    expect(poll1.request.dispatchSummary.dispatchedAtIso).toBeTruthy();

    // 2. Attach passenger SSE stream, have Driver 1 decline/pass, then Driver 2 accept -> verify live dispatch_update & claimed events!
    const ssePromise = readSseEventsUntil(
      `${gw.url}/api/public/open-requests/${encodeURIComponent(created.request.requestId)}/stream?token=${encodeURIComponent(created.passengerToken)}`,
      {},
      (events) => events.some((ev) => ev.type === "claimed"),
      5000,
    );
    await new Promise((r) => setTimeout(r, 60));

    // Driver 1 marks unavailable / passes
    const declineRes = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(created.request.requestId)}/decline`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv1.cookie },
        body: JSON.stringify({ reason: "Indisponivel no momento" }),
      },
    );
    expect(declineRes.status).toBe(200);

    // Open request is now hidden from Driver 1's board, but still visible to Driver 2 & Driver 3!
    const list1 = (await (
      await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drv1.cookie } })
    ).json()) as { openRequests: Array<{ requestId: string }> };
    expect(list1.openRequests.some((r) => r.requestId === created.request.requestId)).toBe(false);

    const list2 = (await (
      await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drv2.cookie } })
    ).json()) as { openRequests: Array<{ requestId: string }> };
    expect(list2.openRequests.some((r) => r.requestId === created.request.requestId)).toBe(true);

    // Driver 2 accepts -> closes ride
    const accept2 = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(created.request.requestId)}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv2.cookie },
        body: JSON.stringify({ acceptedFareCents: 4500 }),
      },
    );
    expect(accept2.status).toBe(200);

    const sseEvents = await ssePromise;
    const dispatchUpdateEv = sseEvents.find((ev) => ev.type === "dispatch_update") as
      | { request?: { dispatchSummary?: { declinedDriversCount: number; awaitingDriversCount: number } } }
      | undefined;
    expect(dispatchUpdateEv).toBeTruthy();
    expect(dispatchUpdateEv?.request?.dispatchSummary?.declinedDriversCount).toBe(1);
    expect(dispatchUpdateEv?.request?.dispatchSummary?.awaitingDriversCount).toBe(2);

    const claimedEv = sseEvents.find((ev) => ev.type === "claimed") as
      | { request?: { dispatchSummary?: { phase: string } }; confirmedBooking?: { response?: { bookingId: string } } }
      | undefined;
    expect(claimedEv?.request?.dispatchSummary?.phase).toBe("matched");
    expect(claimedEv?.confirmedBooking?.response?.bookingId).toBeTruthy();

    // 3. Direct proposal -> awaiting === 1 -> decline -> DECLINED (awaiting === 0) -> promote-open -> resets to 3 awaiting!
    const directRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_w30_wait_02",
        passengerName: "Passageiro Direto",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
        scheduledAtIso: "2026-12-22T16:00:00.000Z",
        minPriceCents: 2500,
        maxPriceCents: 4000,
        visibility: "direct_only",
        targetDriverId: drv1.driverId,
      }),
    });
    expect(directRes.status).toBe(201);
    const directData = (await directRes.json()) as {
      passengerToken: string;
      request: { requestId: string; dispatchSummary: { awaitingDriversCount: number } };
    };
    expect(directData.request.dispatchSummary.awaitingDriversCount).toBe(1);

    const declDirect = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(directData.request.requestId)}/decline`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv1.cookie },
        body: JSON.stringify({ reason: "Em pausa" }),
      },
    );
    expect(declDirect.status).toBe(200);
    const declDirectJson = (await declDirect.json()) as {
      request: { status: string; dispatchSummary: { awaitingDriversCount: number; phase: string } };
    };
    expect(declDirectJson.request.status).toBe("DECLINED");
    expect(declDirectJson.request.dispatchSummary.awaitingDriversCount).toBe(0);
    expect(declDirectJson.request.dispatchSummary.phase).toBe("declined");

    const promoteRes = await fetch(
      `${gw.url}/api/public/open-requests/${encodeURIComponent(directData.request.requestId)}/promote-open`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: directData.passengerToken }),
      },
    );
    expect(promoteRes.status).toBe(200);
    const promoted = (await promoteRes.json()) as {
      request: { visibility: string; dispatchSummary: { eligibleDriversCount: number; awaitingDriversCount: number } };
    };
    expect(promoted.request.visibility).toBe("open");
    expect(promoted.request.dispatchSummary.eligibleDriversCount).toBe(3);
    expect(promoted.request.dispatchSummary.awaitingDriversCount).toBe(3);

    // 4. 0-driver region (Belo Horizonte synthetic coords) -> phase === "no_drivers_nearby"
    const emptyRegionRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_w30_wait_03",
        passengerName: "Passageiro BH",
        pickup: { lat: -19.9167, lng: -43.9345, zoneLabel: "Savassi" },
        dropoff: { lat: -19.8516, lng: -43.9506, zoneLabel: "Pampulha" },
        scheduledAtIso: "2026-12-22T17:00:00.000Z",
        minPriceCents: 2500,
        maxPriceCents: 4000,
      }),
    });
    expect(emptyRegionRes.status).toBe(201);
    const emptyData = (await emptyRegionRes.json()) as {
      request: { dispatchSummary: { eligibleDriversCount: number; awaitingDriversCount: number; phase: string } };
    };
    expect(emptyData.request.dispatchSummary.eligibleDriversCount).toBe(0);
    expect(emptyData.request.dispatchSummary.awaitingDriversCount).toBe(0);
    expect(emptyData.request.dispatchSummary.phase).toBe("no_drivers_nearby");
  });

  it("exposes loading/waiting radar UI elements jargon-free on /book & /track and supports cookie-authenticated passenger open-request listing & cancellation", async () => {
    const dataDir = makeTempDir("openride-w30-ui-");
    const sentEmails: Array<{ toEmail: string; subject: string; text: string }> = [];
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: false,
      networkSecret: `w30-ui-net-${"a".repeat(24)}`,
      pixWebhookSecret: `w30-ui-pix-${"b".repeat(24)}`,
      reviewerPassword: "StrongReviewerW30!2026",
      kycVaultKey: `w30-ui-kyc-${"c".repeat(24)}`,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      emailAlertNotifier: {
        providerName: "resend",
        sendEmailAlert: async (msg) => {
          sentEmails.push({ toEmail: msg.toEmail, subject: msg.subject, text: msg.text });
          return { ok: true, provider: "resend", externalId: `mail_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    // 1. UI contract verification on /book, book.js, track.js
    const bookHtml = await (await fetch(`${gw.url}/book`)).text();
    expect(bookHtml).toContain('id="bookingLoadingBanner"');
    expect(bookHtml).toContain('id="quoteLoadingBanner"');
    expect(bookHtml).toContain('id="openRequestWaitingRadar"');
    expect(bookHtml).toContain('id="openRequestWaitHeadline"');
    expect(bookHtml).toContain('id="openRequestWaitMetrics"');
    expect(bookHtml).toContain('id="openRequestDispatchSteps"');
    expect(bookHtml).toContain('id="liveConnPill"');
    expect(bookHtml).not.toMatch(/RFC-0001|RFC-0002|PolicyGuard/);

    const bookJs = await (await fetch(`${gw.url}/assets/pages/book.js`)).text();
    expect(bookJs).toContain("dispatch_update");
    expect(bookJs).toContain("openPassengerOpenRequestFromList");
    expect(bookJs).toContain("visibilitychange");
    expect(bookJs).toContain("setBookingLoading");

    const trackJs = await (await fetch(`${gw.url}/assets/pages/track.js`)).text();
    expect(trackJs).toContain("tracking_expired");
    expect(trackJs).toContain("visibilitychange");

    // 2. Register + verify passenger via captured verification email (realistic mode=real), create open request, list in /api/passenger/rides, cancel with Cookie ONLY (no token!)
    const paxReg = await fetch(`${gw.url}/api/passenger/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "pax-cookie-w30@example.com",
        password: "PassengerStrong!2026",
        displayName: "Passageiro Cookie",
        termsAccepted: true,
      }),
    });
    expect(paxReg.status).toBe(201);
    const verifyMail = sentEmails.find((m) => m.toEmail === "pax-cookie-w30@example.com");
    const tokenMatch = verifyMail?.text.match(/verify-email\?token=([A-Za-z0-9_-]+)/);
    expect(tokenMatch?.[1]).toBeTruthy();

    const verRes = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: tokenMatch![1] }),
    });
    expect(verRes.status).toBe(200);
    const paxCookie = cookiePair(verRes.headers.get("set-cookie"));
    expect(paxCookie).toContain("openride_pax_session=");

    const drv = await registerDriver(gw, {
      email: "drv-paxcookie-w30@example.com",
      displayName: "Motorista SP",
      lat: -23.5614,
      lng: -46.6559,
    });

    const createReq = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        passengerName: "Passageiro Cookie",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
        scheduledAtIso: new Date(Date.now() + 3_600_000).toISOString(),
        minPriceCents: 2000,
        maxPriceCents: 4000,
      }),
    });
    expect(createReq.status).toBe(201);
    const reqId = ((await createReq.json()) as { request: { requestId: string } }).request.requestId;

    const ridesRes = await fetch(`${gw.url}/api/passenger/rides`, {
      headers: { Cookie: paxCookie },
    });
    expect(ridesRes.status).toBe(200);
    const ridesJson = (await ridesRes.json()) as {
      openRequests: Array<{ requestId: string; dispatchSummary?: { awaitingDriversCount: number } }>;
    };
    const foundOpen = ridesJson.openRequests.find((r) => r.requestId === reqId);
    expect(foundOpen?.dispatchSummary?.awaitingDriversCount).toBe(1);

    // Cancel open request using Cookie ONLY (no passengerToken in body!)
    const cancelOpen = await fetch(
      `${gw.url}/api/public/open-requests/${encodeURIComponent(reqId)}/cancel`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: paxCookie },
        body: JSON.stringify({}),
      },
    );
    expect(cancelOpen.status).toBe(200);

    // Confirm a direct booking with Cookie and cancel it with Cookie ONLY (no cancelToken!)
    const qRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        driverId: drv.driverId,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
        scheduledAtIso: new Date(Date.now() + 2 * 3_600_000).toISOString(),
      }),
    });
    const quoteId = ((await qRes.json()) as { response: { quoteId: string } }).response.quoteId;
    const cRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        quoteId,
        idempotencyKey: "idem_w30_pax_cookie_cancel",
      }),
    });
    expect(cRes.status).toBe(200);
    const bookingId = ((await cRes.json()) as { response: { bookingId: string } }).response.bookingId;

    const cancelBook = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        driverId: drv.driverId,
        bookingId,
        reason: "passenger_cookie_cancel",
      }),
    });
    expect(cancelBook.status).toBe(200);
  });
});

describe("Wave 30B — Payment Component QA (Link Guard, EMVCo Pix BR Code, AP2 Mandate, BYOK Adapter & Ledger State Machine)", () => {
  it("QA-COMP-1: hardens payment link guard, EMVCo Pix BR Code CRC16, and AP2 Ed25519 payment method binding", async () => {
    // 1. Payment Link Guard edge cases (backslash, @, path traversal, double slash, JS/data URI in query/hash)
    const hostileUrls = [
      "https://checkout.infinitepay.io/user\\@evil.test",
      "https://checkout.infinitepay.io/ok?next=javascript:alert(1)",
      "https://checkout.infinitepay.io/ok#data:text/html,evil",
      "https://checkout.infinitepay.io/a/../admin",
      "https://checkout.infinitepay.io/a/%2e%2e/admin",
      "https://checkout.infinitepay.io/a//b",
      "https://checkout.infinitepay.io/ok?email=user@evil.test",
      "https://buy.stripe.com/pay?x=vbscript:msgbox(1)",
    ];
    for (const bad of hostileUrls) {
      expect(validateSafeDriverPaymentLink(bad).ok).toBe(false);
    }
    expect(validateSafeDriverPaymentLink("https://checkout.infinitepay.io/motorista-valido").ok).toBe(true);

    // 2. Pix BR Code integrity & input validation
    const pix = generatePixBrCode({
      pixKey: "motorista-qa@example.com",
      merchantName: "Motorista QA",
      merchantCity: "Sao Paulo",
      amountCents: 4550,
      txid: "OPENRIDEQA01",
    });
    expect(verifyPixBrCodeCrc(pix)).toBe(true);
    // Tampering a single digit breaks CRC16 immediately
    const tampered = `${pix.slice(0, -5)}${pix.at(-5) === "0" ? "1" : "0"}${pix.slice(-4)}`;
    expect(verifyPixBrCodeCrc(tampered)).toBe(false);

    expect(() =>
      generatePixBrCode({
        pixKey: "motorista-qa@example.com",
        merchantName: "Motorista QA",
        merchantCity: "Sao Paulo",
        amountCents: 0,
        txid: "QA01",
      }),
    ).toThrow();
    expect(() =>
      generatePixBrCode({
        pixKey: "motorista-qa@example.com",
        merchantName: "Motorista QA",
        merchantCity: "Sao Paulo",
        amountCents: 12.5,
        txid: "QA01",
      }),
    ).toThrow();
    expect(() =>
      generatePixBrCode({
        pixKey: "bad\r\nkey@example.com",
        merchantName: "Motorista QA",
        merchantCity: "Sao Paulo",
        amountCents: 1000,
        txid: "QA01",
      }),
    ).toThrow();

    // 3. AP2 Mandate strict verification (tampered signature, wrong amount/quote/driver/passenger/time/method)
    const kp = await generateMandateKeyPair();
    const kpOther = await generateMandateKeyPair();
    const now = Date.parse("2026-12-22T15:00:00.000Z");
    const jws = await signPaymentMandate(
      {
        mandateId: "mnd_qa_comp",
        passengerId: "pax_qa",
        quoteId: "qt_qa",
        providerDriverId: "drv_qa",
        maxAmountCents: 5000,
        allowedPaymentMethods: ["card_preauth_byok"],
        issuedAtIso: new Date(now).toISOString(),
        expiresAtIso: new Date(now + 300_000).toISOString(),
      },
      kp.privateKeyJwk,
    );

    // Wrong key -> rejected
    await expect(
      verifyPaymentMandate(jws, kpOther.publicKeyJwk as Record<string, unknown>, {
        quoteId: "qt_qa",
        providerDriverId: "drv_qa",
        passengerId: "pax_qa",
        acceptedFareCents: 5000,
        paymentMethod: "card_preauth_byok",
        nowMs: now + 1000,
      }),
    ).rejects.toThrow();

    // Fare exceeds maxAmountCents -> rejected
    await expect(
      verifyPaymentMandate(jws, kp.publicKeyJwk as Record<string, unknown>, {
        quoteId: "qt_qa",
        providerDriverId: "drv_qa",
        passengerId: "pax_qa",
        acceptedFareCents: 5001,
        paymentMethod: "card_preauth_byok",
        nowMs: now + 1000,
      }),
    ).rejects.toThrow(/exceeds signed AP2 mandate/i);

    // Expired -> rejected
    await expect(
      verifyPaymentMandate(jws, kp.publicKeyJwk as Record<string, unknown>, {
        quoteId: "qt_qa",
        providerDriverId: "drv_qa",
        passengerId: "pax_qa",
        acceptedFareCents: 5000,
        paymentMethod: "card_preauth_byok",
        nowMs: now + 400_000,
      }),
    ).rejects.toThrow(/expired/i);

    // Wrong payment method -> rejected
    await expect(
      verifyPaymentMandate(jws, kp.publicKeyJwk as Record<string, unknown>, {
        quoteId: "qt_qa",
        providerDriverId: "drv_qa",
        passengerId: "pax_qa",
        acceptedFareCents: 5000,
        paymentMethod: "pix_on_pickup",
        nowMs: now + 1000,
      }),
    ).rejects.toThrow(/not authorized/i);
  });

  it("QA-COMP-2: enforces SQLite payment state machine invariants (atomic capturing lock, cross-method Pix isolation, BYOK externalPaymentId binding, cs_* expire)", async () => {
    const dir = makeTempDir("openride-w30-ledger-");
    const ledger = new SqliteScheduleLedger(path.join(dir, "ledger.sqlite"));
    ledgers.push(ledger);

    // Seed a card_preauth_byok booking
    const bookingId = "bk_comp_1";
    const booked = ledger.confirmSlot(
      {
        driverId: "drv_comp_1",
        quoteId: "qt_comp_1",
        requestId: "req_comp_1",
        passengerId: "pax_comp_1",
        startAtIso: "2026-12-22T18:00:00.000Z",
        endAtIso: "2026-12-22T18:30:00.000Z",
        fareCents: 4500,
        idempotencyKey: "idem_comp_1",
        bookingId,
      },
      "2026-12-22T15:00:00.000Z",
    );
    expect(booked.ok).toBe(true);
    ledger.upsertBookingSettlement({
      bookingId,
      driverId: "drv_comp_1",
      passengerId: "pax_comp_1",
      referenceCode: "ORCOMP0001",
      paymentMethod: "card_preauth_byok",
      paymentStatus: "preauth_pending",
      grossFareCents: 4500,
      bookedAtIso: "2026-12-22T15:00:00.000Z",
    });

    ledger.recordByokPreAuthCreated({
      driverId: "drv_comp_1",
      bookingId,
      externalPaymentId: "pi_legit_001",
      provider: "stripe",
      nowIso: "2026-12-22T15:00:05.000Z",
    });

    // 1. Pix webhook CANNOT corrupt a card_preauth_byok booking!
    const corruptPix = ledger.recordPixPaymentPaid({
      driverId: "drv_comp_1",
      bookingId,
      endToEndId: "E2EATTACK12345678",
      paidAmountCents: 4500,
      paidAtIso: "2026-12-22T15:01:00.000Z",
    });
    expect(corruptPix).toBeNull();

    // 2. Driver CANNOT manually mark preauth_pending as paid!
    const manualPending = ledger.markPaymentReceivedByDriver(
      "drv_comp_1",
      bookingId,
      undefined,
      "2026-12-22T15:01:30.000Z",
    );
    expect(manualPending.ok).toBe(false);
    if (!manualPending.ok) expect(manualPending.code).toBe("INVALID_PAYMENT_STATE");

    // 3. Substituting another externalPaymentId (pi_attacker_999) when bound to pi_legit_001 MUST fail!
    const wrongPi = ledger.recordByokPreAuthHeld({
      driverId: "drv_comp_1",
      bookingId,
      externalPaymentId: "pi_attacker_999",
      provider: "stripe",
      nowIso: "2026-12-22T15:02:00.000Z",
    });
    expect(wrongPi).toBeNull();

    // 4. Legit pi_legit_001 transitions cleanly to preauth_held
    const held = ledger.recordByokPreAuthHeld({
      driverId: "drv_comp_1",
      bookingId,
      externalPaymentId: "pi_legit_001",
      provider: "stripe",
      nowIso: "2026-12-22T15:02:00.000Z",
    });
    expect(held?.paymentStatus).toBe("preauth_held");

    // 5. Atomic capturing lock: 1st claim succeeds (status -> capturing), 2nd claim fails, cancel blocked while capturing!
    const claim1 = ledger.claimByokPreAuthForCapture("drv_comp_1", bookingId);
    expect(claim1.ok).toBe(true);
    expect(ledger.getBookingSettlement("drv_comp_1", bookingId)?.paymentStatus).toBe("capturing");

    const claim2 = ledger.claimByokPreAuthForCapture("drv_comp_1", bookingId);
    expect(claim2.ok).toBe(false);

    const raceCancel = ledger.beginBookingCancellation({
      driverId: "drv_comp_1",
      bookingId,
      actor: "passenger",
      reason: "race_cancel_attempt",
      cancelledAtIso: "2026-12-22T15:03:00.000Z",
      policy: {
        freeGraceMinutesAfterBooking: 5,
        freeCancelMinHoursBeforePickup: 1,
        latePassengerRefundPercent: 80,
        driverCancelRefundPercent: 100,
      },
    });
    expect(raceCancel.ok).toBe(false);
    if (!raceCancel.ok) expect(raceCancel.code).toBe("RIDE_ALREADY_STARTED");

    // 6. Release capture lock back to preauth_held on transient PSP failure, then re-claim and finalize to captured
    const released = ledger.releaseByokCaptureToHeld("drv_comp_1", bookingId);
    expect(released).toBe(true);
    expect(ledger.getBookingSettlement("drv_comp_1", bookingId)?.paymentStatus).toBe("preauth_held");

    const claimRetry = ledger.claimByokPreAuthForCapture("drv_comp_1", bookingId);
    expect(claimRetry.ok).toBe(true);

    const captured = ledger.completeByokPreAuthTransition({
      driverId: "drv_comp_1",
      bookingId,
      status: "captured",
      retainedCents: 4500,
      nowIso: "2026-12-22T15:04:00.000Z",
    });
    expect(captured?.paymentStatus).toBe("captured");

    // 7. Terminal invariant: cannot flip captured -> voided!
    const flipVoid = ledger.completeByokPreAuthTransition({
      driverId: "drv_comp_1",
      bookingId,
      status: "voided",
      nowIso: "2026-12-22T15:05:00.000Z",
    });
    expect(flipVoid).toBeNull();

    // 8. ByokCardGatewayAdapter uses /checkout/sessions/{id}/expire for cs_* sessions
    const seenUrls: string[] = [];
    const adapter = new ByokCardGatewayAdapter(
      () => ({
        provider: "stripe",
        enabled: true,
        secretKey: `sk_test_${"Q".repeat(24)}`,
        webhookSecret: ["whsec", "qa", "test"].join("_"),
      }),
      {
        fetchImpl: (async (input: string | URL) => {
          seenUrls.push(String(input));
          return new Response(JSON.stringify({ id: "cs_test_exp_1", status: "expired" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }) as typeof fetch,
      },
    );
    const expRes = await adapter.voidPreAuth({
      driverId: "drv_comp_1",
      bookingId,
      externalPaymentId: "cs_test_exp_1",
      idempotencyKey: "idem_void_cs_exp_1",
    });
    expect(expRes.ok).toBe(true);
    expect(seenUrls[0]).toBe("https://api.stripe.com/v1/checkout/sessions/cs_test_exp_1/expire");
  });
});

describe("Wave 30C — Payment Routes Integration & Defensive Attack Simulations", () => {
  it("ATTACK-1: blocks Pix webhook forgery, expired HMAC replay, float/malformed payloads, cross-method corruption & E2EID replay", async () => {
    const dataDir = makeTempDir("openride-w30-atk1-");
    const fakeNowMs = Date.parse("2026-12-22T15:00:00.000Z");
    const pixSecret = "w30-pix-hmac-secret-minimum-32-chars-012345";
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: false,
      networkSecret: "w30-atk1-net-secret-minimum-32-chars-012345",
      pixWebhookSecret: pixSecret,
      reviewerPassword: "StrongReviewerW30!2026",
      kycVaultKey: "w30-atk1-kyc-vault-minimum-32-chars-9876543",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      now: () => new Date(fakeNowMs),
    });
    gateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-atk1-w30@example.com",
      displayName: "Motorista Pix Shield",
      lat: -23.5614,
      lng: -46.6559,
    });
    // Enable cash_on_pickup too so we can test cross-method Pix corruption defense
    await fetch(`${gw.url}/api/me/payment-methods`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ cashEnabled: true }),
    });

    // Create 1 cash booking + 2 pix_on_pickup bookings
    const makeBooking = async (offsetHours: number, method: string, idem: string) => {
      const q = (await (
        await fetch(`${gw.url}/api/public/quote`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            driverId: drv.driverId,
            passengerId: `pax_${idem}`,
            pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
            dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
            scheduledAtIso: new Date(fakeNowMs + offsetHours * 3_600_000).toISOString(),
          }),
        })
      ).json()) as { guestPassengerId: string; response: { quoteId: string } };
      const c = (await (
        await fetch(`${gw.url}/api/public/confirm`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            quoteId: q.response.quoteId,
            passengerId: q.guestPassengerId,
            paymentMethod: method,
            idempotencyKey: idem,
          }),
        })
      ).json()) as { response: { bookingId: string; fareCents: number } };
      return c.response;
    };

    const cashBook = await makeBooking(2, "cash_on_pickup", "idem_atk1_cash");
    const pixBook1 = await makeBooking(4, "pix_on_pickup", "idem_atk1_pix1");
    const pixBook2 = await makeBooking(6, "pix_on_pickup", "idem_atk1_pix2");
    const tsNow = Math.floor(fakeNowMs / 1000);

    // 1a. Missing/wrong secret -> 401
    expect(
      (
        await fetch(`${gw.url}/webhooks/pix`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-openride-pix-secret": "wrong-secret" },
          body: JSON.stringify({
            driverId: drv.driverId,
            bookingId: pixBook1.bookingId,
            endToEndId: "E2EFORGED00001",
            paidAmountCents: pixBook1.fareCents,
          }),
        })
      ).status,
    ).toBe(401);

    // 1b. Expired HMAC signature (10 min old) -> 401
    const expiredBody = {
      driverId: drv.driverId,
      bookingId: pixBook1.bookingId,
      endToEndId: "E2EEXPIRED0001",
      paidAmountCents: pixBook1.fareCents,
    };
    expect(
      (
        await fetch(`${gw.url}/webhooks/pix`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-openride-pix-signature": signPixWebhookHmac(expiredBody, pixSecret, tsNow - 600),
          },
          body: JSON.stringify(expiredBody),
        })
      ).status,
    ).toBe(401);

    // 1c. Float paidAmountCents & path-traversal endToEndId -> 400
    const floatBody = {
      driverId: drv.driverId,
      bookingId: pixBook1.bookingId,
      endToEndId: "E2EFLOAT000001",
      paidAmountCents: pixBook1.fareCents + 0.5,
    };
    expect(
      (
        await fetch(`${gw.url}/webhooks/pix`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-openride-pix-signature": signPixWebhookHmac(floatBody, pixSecret, tsNow),
          },
          body: JSON.stringify(floatBody),
        })
      ).status,
    ).toBe(400);

    const badE2eBody = {
      driverId: drv.driverId,
      bookingId: pixBook1.bookingId,
      endToEndId: "../../etc/passwd",
      paidAmountCents: pixBook1.fareCents,
    };
    expect(
      (
        await fetch(`${gw.url}/webhooks/pix`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-openride-pix-signature": signPixWebhookHmac(badE2eBody, pixSecret, tsNow),
          },
          body: JSON.stringify(badE2eBody),
        })
      ).status,
    ).toBe(400);

    // 1d. Cross-method corruption: Pix webhook CANNOT mark a cash_on_pickup booking paid -> 422!
    const crossMethodBody = {
      driverId: drv.driverId,
      bookingId: cashBook.bookingId,
      endToEndId: "E2ECROSSMETH01",
      paidAmountCents: cashBook.fareCents,
    };
    expect(
      (
        await fetch(`${gw.url}/webhooks/pix`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-openride-pix-signature": signPixWebhookHmac(crossMethodBody, pixSecret, tsNow),
          },
          body: JSON.stringify(crossMethodBody),
        })
      ).status,
    ).toBe(422);

    // 1e. Legit timestamped HMAC settles pixBook1 -> 200; replaying same E2EID on pixBook2 -> 422!
    const validBody = {
      driverId: drv.driverId,
      bookingId: pixBook1.bookingId,
      endToEndId: "E2EVALIDHMAC01",
      paidAmountCents: pixBook1.fareCents,
    };
    const okPix = await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-signature": signPixWebhookHmac(validBody, pixSecret, tsNow),
      },
      body: JSON.stringify(validBody),
    });
    expect(okPix.status).toBe(200);

    const replayBody = {
      driverId: drv.driverId,
      bookingId: pixBook2.bookingId,
      endToEndId: "E2EVALIDHMAC01",
      paidAmountCents: pixBook2.fareCents,
    };
    const replayPix = await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-signature": signPixWebhookHmac(replayBody, pixSecret, tsNow),
      },
      body: JSON.stringify(replayBody),
    });
    expect(replayPix.status).toBe(422);
  });

  it("ATTACK-2, 4, 5 & 6: defends Stripe BYOK webhooks (currency/underpayment/unpaid/PI-swap), concurrent capture-vs-cancel race, driver mid-ride refund + retry-refund, and checkout rollback", async () => {
    const dataDir = makeTempDir("openride-w30-stripe-");
    const fakeNowMs = Date.parse("2026-12-22T15:00:00.000Z");
    const tsNow = Math.floor(fakeNowMs / 1000);
    let seq = 0;
    let captureDelayMs = 0;
    let failNextCheckout = false;
    let failNextCapture = false;
    let failNextRefund = false;
    const stripeLog: Array<{ url: string; method: string; body: string }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? "GET").toUpperCase();
      const body = typeof init?.body === "string" ? init.body : "";
      stripeLog.push({ url, method, body });

      if (url === "https://api.stripe.com/v1/checkout/sessions") {
        if (failNextCheckout) {
          failNextCheckout = false;
          return new Response(JSON.stringify({ error: { message: "Stripe temporary 500" } }), { status: 500 });
        }
        seq += 1;
        return new Response(
          JSON.stringify({
            id: `cs_test_w30_${seq}`,
            url: `https://checkout.stripe.com/c/pay/cs_test_w30_${seq}`,
            payment_intent: `pi_w30_${seq}`,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/capture")) {
        if (captureDelayMs > 0) {
          await new Promise((r) => setTimeout(r, captureDelayMs));
        }
        if (failNextCapture) {
          failNextCapture = false;
          return new Response(JSON.stringify({ error: { message: "PSP busy 503" } }), { status: 503 });
        }
        return new Response(JSON.stringify({ id: "pi_captured", status: "succeeded" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/cancel")) {
        return new Response(JSON.stringify({ id: "pi_voided", status: "canceled" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === "https://api.stripe.com/v1/refunds") {
        if (failNextRefund) {
          failNextRefund = false;
          return new Response(JSON.stringify({ error: { message: "Refund transient error" } }), { status: 503 });
        }
        return new Response(JSON.stringify({ id: `re_w30_${++seq}`, status: "succeeded" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ error: "unexpected" }), { status: 500 });
    };

    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: false,
      networkSecret: "w30-stripe-net-secret-min-32-chars-0123456",
      pixWebhookSecret: "w30-stripe-pix-secret-min-32-chars-0123456",
      reviewerPassword: "StrongReviewerW30!2026",
      kycVaultKey: "w30-stripe-kyc-vault-min-32-chars-98765432",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      byokCardFetchImpl: mockFetch,
      now: () => new Date(fakeNowMs),
    });
    gateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-stripe-w30@example.com",
      displayName: "Motorista Stripe Shield",
      lat: -23.5614,
      lng: -46.6559,
    });
    const stripeKey = `sk_test_${"S".repeat(24)}`;
    const whSecret = ["whsec", "w30", "stripe", "shield"].join("_");
    expect(
      (
        await fetch(`${gw.url}/api/me/payment-gateway`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: drv.cookie },
          body: JSON.stringify({
            provider: "stripe",
            enabled: true,
            secretKey: stripeKey,
            webhookSecret: whSecret,
          }),
        })
      ).status,
    ).toBe(200);

    const createByokBooking = async (offsetHours: number, idem: string) => {
      const q = (await (
        await fetch(`${gw.url}/api/public/quote`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            driverId: drv.driverId,
            passengerId: `pax_${idem}`,
            pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
            dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
            scheduledAtIso: new Date(fakeNowMs + offsetHours * 3_600_000).toISOString(),
          }),
        })
      ).json()) as { guestPassengerId: string; response: { quoteId: string } };
      const res = await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          quoteId: q.response.quoteId,
          passengerId: q.guestPassengerId,
          paymentMethod: "card_preauth_byok",
          idempotencyKey: idem,
        }),
      });
      return { res, quoteId: q.response.quoteId, passengerId: q.guestPassengerId };
    };

    // ATTACK-6: Checkout creation failure rolls back schedule slot (returns 502, ZERO zombie booking!)
    failNextCheckout = true;
    const failedBooking = await createByokBooking(1, "idem_w30_fail_checkout");
    expect(failedBooking.res.status).toBe(502);
    expect(((await failedBooking.res.json()) as { code?: string }).code).toBe("BYOK_PREAUTH_CREATION_FAILED");

    // Slot at +1h MUST be free again (no zombie lock!)
    const retrySlotConfirm = await createByokBooking(1, "idem_w30_slot_free_after_rollback");
    expect(retrySlotConfirm.res.status).toBe(200);
    const book1 = (await retrySlotConfirm.res.json()) as {
      boardingPin: string;
      passengerCancelToken: string;
      response: { bookingId: string; fareCents: number; paymentSettlement: { externalPaymentId: string } };
    };
    const b1Id = book1.response.bookingId;
    const b1Pi = book1.response.paymentSettlement.externalPaymentId;
    const b1Fare = book1.response.fareCents;

    // ATTACK-2a: Wrong currency (USD) -> 422 WEBHOOK_CURRENCY_MISMATCH
    const usdBody = JSON.stringify({
      id: "evt_w30_usd",
      type: "payment_intent.amount_capturable_updated",
      data: {
        object: {
          id: b1Pi,
          currency: "usd",
          amount_capturable: b1Fare,
          status: "requires_capture",
          metadata: { openride_booking_id: b1Id, openride_driver_id: drv.driverId },
        },
      },
    });
    const usdRes = await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drv.driverId)}/stripe`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Stripe-Signature": signStripeWebhook(usdBody, whSecret, tsNow) },
      body: usdBody,
    });
    expect(usdRes.status).toBe(422);
    expect(((await usdRes.json()) as { code?: string }).code).toBe("WEBHOOK_CURRENCY_MISMATCH");

    // ATTACK-2b: Underpayment (100 cents on full fare) -> 422 WEBHOOK_AMOUNT_MISMATCH
    const underBody = JSON.stringify({
      id: "evt_w30_underpaid",
      type: "payment_intent.amount_capturable_updated",
      data: {
        object: {
          id: b1Pi,
          currency: "brl",
          amount_capturable: 100,
          status: "requires_capture",
          metadata: { openride_booking_id: b1Id, openride_driver_id: drv.driverId },
        },
      },
    });
    const underRes = await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drv.driverId)}/stripe`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Stripe-Signature": signStripeWebhook(underBody, whSecret, tsNow) },
      body: underBody,
    });
    expect(underRes.status).toBe(422);
    expect(((await underRes.json()) as { code?: string }).code).toBe("WEBHOOK_AMOUNT_MISMATCH");

    // ATTACK-2c: Unpaid checkout session -> ignored (remains preauth_pending!)
    const unpaidBody = JSON.stringify({
      id: "evt_w30_unpaid",
      type: "checkout.session.completed",
      data: {
        object: {
          id: "cs_unpaid",
          payment_intent: b1Pi,
          currency: "brl",
          amount_total: b1Fare,
          payment_status: "unpaid",
          metadata: { openride_booking_id: b1Id, openride_driver_id: drv.driverId },
        },
      },
    });
    expect(
      (
        await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drv.driverId)}/stripe`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Stripe-Signature": signStripeWebhook(unpaidBody, whSecret, tsNow) },
          body: unpaidBody,
        })
      ).status,
    ).toBe(200);
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, b1Id)?.paymentStatus).toBe(
      "preauth_pending",
    );

    // ATTACK-2d: PaymentIntent substitution (pi_attacker_swap) -> ignored (remains preauth_pending!)
    const swapBody = JSON.stringify({
      id: "evt_w30_swap",
      type: "payment_intent.amount_capturable_updated",
      data: {
        object: {
          id: "pi_attacker_swap",
          currency: "brl",
          amount_capturable: b1Fare,
          status: "requires_capture",
          metadata: { openride_booking_id: b1Id, openride_driver_id: drv.driverId },
        },
      },
    });
    expect(
      (
        await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drv.driverId)}/stripe`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Stripe-Signature": signStripeWebhook(swapBody, whSecret, tsNow) },
          body: swapBody,
        })
      ).status,
    ).toBe(200);
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, b1Id)?.paymentStatus).toBe(
      "preauth_pending",
    );

    // Now send valid webhook -> transitions to preauth_held!
    const validHold1 = JSON.stringify({
      id: "evt_w30_hold_ok_1",
      type: "payment_intent.amount_capturable_updated",
      data: {
        object: {
          id: b1Pi,
          currency: "brl",
          amount_capturable: b1Fare,
          status: "requires_capture",
          metadata: { openride_booking_id: b1Id, openride_driver_id: drv.driverId },
        },
      },
    });
    expect(
      (
        await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drv.driverId)}/stripe`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Stripe-Signature": signStripeWebhook(validHold1, whSecret, tsNow) },
          body: validHold1,
        })
      ).status,
    ).toBe(200);
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, b1Id)?.paymentStatus).toBe(
      "preauth_held",
    );

    // Driver CANNOT confirm-payment-received manually on preauth_held -> 409 INVALID_PAYMENT_STATE!
    const badManual = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(b1Id)}/confirm-payment-received`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.cookie },
        body: JSON.stringify({}),
      },
    );
    expect(badManual.status).toBe(409);

    // ATTACK-4a: Concurrent Capture (slow 120ms) vs. Passenger Cancel Race Condition!
    captureDelayMs = 120;
    const captureReqPromise = fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(b1Id)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: book1.boardingPin }),
    });
    await new Promise((r) => setTimeout(r, 25));
    const raceCancelRes = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drv.driverId,
        bookingId: b1Id,
        cancelToken: book1.passengerCancelToken,
        reason: "race_during_capture",
      }),
    });
    const captureRes = await captureReqPromise;
    captureDelayMs = 0;

    expect(raceCancelRes.status).toBe(409);
    expect(captureRes.status).toBe(200);
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, b1Id)?.paymentStatus).toBe(
      "captured",
    );
    expect(stripeLog.filter((c) => c.url === `https://api.stripe.com/v1/payment_intents/${b1Pi}/cancel`)).toHaveLength(
      0,
    );

    // ATTACK-5: Driver cancels mid-ride AFTER capture -> automatic Stripe refund; first PSP failure sets refund_pending -> retry-refund succeeds!
    failNextRefund = true;
    const driverInterrupt = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(b1Id)}/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ reason: "Problema mecanico inesperado durante a viagem" }),
    });
    expect(driverInterrupt.status).toBe(200);
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, b1Id)?.paymentStatus).toBe(
      "refund_pending",
    );

    const retryRefundRes = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(b1Id)}/retry-refund`, {
      method: "POST",
      headers: { Cookie: drv.cookie },
    });
    expect(retryRefundRes.status).toBe(200);
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, b1Id)?.paymentStatus).toBe(
      "refunded",
    );
    expect(stripeLog.filter((c) => c.url === "https://api.stripe.com/v1/refunds")).toHaveLength(2);

    // ATTACK-4b: Transient capture failure releases lock back to preauth_held, then /complete succeeds!
    const b2Confirm = await createByokBooking(4, "idem_w30_transient_capture");
    expect(b2Confirm.res.status).toBe(200);
    const book2 = (await b2Confirm.res.json()) as {
      boardingPin: string;
      response: { bookingId: string; fareCents: number; paymentSettlement: { externalPaymentId: string } };
    };
    const b2Id = book2.response.bookingId;
    const b2Pi = book2.response.paymentSettlement.externalPaymentId;
    const hold2Body = JSON.stringify({
      id: "evt_w30_hold_ok_2",
      type: "payment_intent.amount_capturable_updated",
      data: {
        object: {
          id: b2Pi,
          currency: "brl",
          amount_capturable: book2.response.fareCents,
          status: "requires_capture",
          metadata: { openride_booking_id: b2Id, openride_driver_id: drv.driverId },
        },
      },
    });
    expect(
      (
        await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drv.driverId)}/stripe`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Stripe-Signature": signStripeWebhook(hold2Body, whSecret, tsNow) },
          body: hold2Body,
        })
      ).status,
    ).toBe(200);

    failNextCapture = true;
    const startWithTransientFail = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(b2Id)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: book2.boardingPin }),
    });
    expect(startWithTransientFail.status).toBe(200);
    // Must cleanly roll back capturing -> preauth_held (NOT stuck in capturing!)
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, b2Id)?.paymentStatus).toBe(
      "preauth_held",
    );

    const completeRetryCapture = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(b2Id)}/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({}),
    });
    expect(completeRetryCapture.status).toBe(200);
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, b2Id)?.paymentStatus).toBe(
      "captured",
    );
  });

  it("ATTACK-3: defeats Mercado Pago webhook body-tampering via authoritative GET /v1/payments/{id} verification & transient retry resilience", async () => {
    const dataDir = makeTempDir("openride-w30-mp-");
    const fakeNowMs = Date.parse("2026-12-22T15:00:00.000Z");
    const tsNow = Math.floor(fakeNowMs / 1000);
    let mpPaymentMock: Record<string, { status: number; body: Record<string, unknown> }> = {};

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://api.mercadopago.com/checkout/preferences") {
        return new Response(
          JSON.stringify({
            id: "pref_mp_w30_1",
            init_point: "https://www.mercadopago.com.br/checkout/v1/redirect?pref_id=pref_mp_w30_1",
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      const m = url.match(/^https:\/\/api\.mercadopago\.com\/v1\/payments\/([^/?]+)$/);
      if (m) {
        const payId = decodeURIComponent(m[1]!);
        const resp = mpPaymentMock[payId];
        if (resp) {
          return new Response(JSON.stringify(resp.body), {
            status: resp.status,
            headers: { "Content-Type": "application/json" },
          });
        }
      }
      return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
    };

    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: false,
      networkSecret: "w30-mp-net-secret-minimum-32-chars-0123456",
      pixWebhookSecret: "w30-mp-pix-secret-minimum-32-chars-0123456",
      reviewerPassword: "StrongReviewerW30!2026",
      kycVaultKey: "w30-mp-kyc-vault-minimum-32-chars-98765432",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      byokCardFetchImpl: mockFetch,
      now: () => new Date(fakeNowMs),
    });
    gateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-mp-w30@example.com",
      displayName: "Motorista MP Shield",
      lat: -23.5614,
      lng: -46.6559,
    });
    const mpSecret = `TEST-${"1".repeat(12)}-${"a".repeat(16)}`;
    const mpWhSecret = ["mp", "wh", "secret", "w30", "unit"].join("_");
    expect(
      (
        await fetch(`${gw.url}/api/me/payment-gateway`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: drv.cookie },
          body: JSON.stringify({
            provider: "mercadopago",
            enabled: true,
            secretKey: mpSecret,
            webhookSecret: mpWhSecret,
          }),
        })
      ).status,
    ).toBe(200);

    const q = (await (
      await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          driverId: drv.driverId,
          passengerId: "pax_mp_w30",
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
          dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
          scheduledAtIso: new Date(fakeNowMs + 2 * 3_600_000).toISOString(),
        }),
      })
    ).json()) as { guestPassengerId: string; response: { quoteId: string } };
    const c = (await (
      await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          quoteId: q.response.quoteId,
          passengerId: q.guestPassengerId,
          paymentMethod: "card_preauth_byok",
          idempotencyKey: "idem_mp_w30_1",
        }),
      })
    ).json()) as { response: { bookingId: string; fareCents: number } };
    const bookingId = c.response.bookingId;
    const fareBrl = c.response.fareCents / 100;

    const sendMpWh = (dataId: string, reqId: string, forgedBody: Record<string, unknown>) =>
      fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drv.driverId)}/mercadopago?data.id=${dataId}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-request-id": reqId,
          "x-signature": signMercadoPagoWebhook(dataId, reqId, tsNow, mpWhSecret),
        },
        body: JSON.stringify(forgedBody),
      });

    // Attack 3a: Valid x-signature, forged body claims authorized for victim booking, but authoritative MP API says status=pending -> IGNORED!
    mpPaymentMock["900001"] = {
      status: 200,
      body: {
        id: 900001,
        status: "pending",
        currency_id: "BRL",
        transaction_amount: fareBrl,
        external_reference: bookingId,
        metadata: { openride_booking_id: bookingId, openride_driver_id: drv.driverId },
      },
    };
    expect(
      (
        await sendMpWh("900001", "req_mp_1", {
          id: "evt_mp_1",
          action: "payment.authorized",
          data: { id: "900001" },
          external_reference: bookingId,
        })
      ).status,
    ).toBe(200);
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, bookingId)?.paymentStatus).toBe(
      "preauth_pending",
    );

    // Attack 3b: Authoritative MP API returns USD currency -> 422 WEBHOOK_CURRENCY_MISMATCH
    mpPaymentMock["900002"] = {
      status: 200,
      body: {
        id: 900002,
        status: "authorized",
        currency_id: "USD",
        transaction_amount: fareBrl,
        external_reference: bookingId,
        metadata: { openride_booking_id: bookingId, openride_driver_id: drv.driverId },
      },
    };
    const mpUsd = await sendMpWh("900002", "req_mp_2", { id: "evt_mp_2", action: "payment.updated", data: { id: "900002" } });
    expect(mpUsd.status).toBe(422);

    // Attack 3c: Authoritative MP API returns underpaid amount (R$ 1,00) -> 422 WEBHOOK_AMOUNT_MISMATCH
    mpPaymentMock["900003"] = {
      status: 200,
      body: {
        id: 900003,
        status: "authorized",
        currency_id: "BRL",
        transaction_amount: 1.0,
        external_reference: bookingId,
        metadata: { openride_booking_id: bookingId, openride_driver_id: drv.driverId },
      },
    };
    const mpUnder = await sendMpWh("900003", "req_mp_3", { id: "evt_mp_3", action: "payment.updated", data: { id: "900003" } });
    expect(mpUnder.status).toBe(422);

    // Attack 3d: Cross-driver metadata -> 403 CROSS_DRIVER_WEBHOOK_BLOCKED
    mpPaymentMock["900004"] = {
      status: 200,
      body: {
        id: 900004,
        status: "authorized",
        currency_id: "BRL",
        transaction_amount: fareBrl,
        external_reference: bookingId,
        metadata: { openride_booking_id: bookingId, openride_driver_id: "drv_other_attacker" },
      },
    };
    const mpCross = await sendMpWh("900004", "req_mp_4", { id: "evt_mp_4", action: "payment.updated", data: { id: "900004" } });
    expect(mpCross.status).toBe(403);

    // Attack 3e: Transient MP API 503 returns 502 (allows automatic webhook retry) and does NOT poison dedup -> retry with SAME eventId succeeds once MP recovers!
    mpPaymentMock["900005"] = { status: 503, body: { message: "upstream unavailable" } };
    const mpTransient = await sendMpWh("900005", "req_mp_5", { id: "evt_mp_5", action: "payment.updated", data: { id: "900005" } });
    expect(mpTransient.status).toBe(502);

    mpPaymentMock["900005"] = {
      status: 200,
      body: {
        id: 900005,
        status: "authorized",
        currency_id: "BRL",
        transaction_amount: fareBrl,
        external_reference: bookingId,
        metadata: { openride_booking_id: bookingId, openride_driver_id: drv.driverId },
      },
    };
    const mpRetryOk = await sendMpWh("900005", "req_mp_5", { id: "evt_mp_5", action: "payment.updated", data: { id: "900005" } });
    expect(mpRetryOk.status).toBe(200);
    expect(gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, bookingId)?.paymentStatus).toBe(
      "preauth_held",
    );
  });

  it("ATTACK-7: blocks unconfigured policy self-enabling, preserves BYOK on payment-method toggle, emits security alerts on payment config changes, enforces A2A BYOK void & 5-day ceiling, validates Support Pix & cross-user IDOR", async () => {
    const dataDir = makeTempDir("openride-w30-atk7-");
    const fakeNowMs = Date.parse("2026-12-22T15:00:00.000Z");
    const tsNow = Math.floor(fakeNowMs / 1000);
    let seq = 0;
    const stripeCalls: string[] = [];
    const securityEmails: Array<{ toEmail: string; subject: string; priority?: string }> = [];

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      stripeCalls.push(url);
      if (url === "https://api.stripe.com/v1/checkout/sessions") {
        seq += 1;
        return new Response(
          JSON.stringify({
            id: `cs_a2a_${seq}`,
            url: `https://checkout.stripe.com/c/pay/cs_a2a_${seq}`,
            payment_intent: `pi_a2a_${seq}`,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/cancel")) {
        return new Response(JSON.stringify({ id: "pi_a2a_voided", status: "canceled" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: false,
      networkSecret: "w30-atk7-net-secret-minimum-32-chars-012345",
      pixWebhookSecret: "w30-atk7-pix-secret-minimum-32-chars-012345",
      reviewerPassword: "StrongReviewerW30!2026",
      kycVaultKey: "w30-atk7-kyc-vault-minimum-32-chars-9876543",
      supportPix: {
        pixKey: "apoio-openride@example.com",
        recipientName: "OpenRide Comunidade",
        city: "Sao Paulo",
      },
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      byokCardFetchImpl: mockFetch,
      emailAlertNotifier: {
        providerName: "resend",
        sendEmailAlert: async (msg) => {
          securityEmails.push({ toEmail: msg.toEmail, subject: msg.subject, priority: msg.priority });
          return { ok: true, provider: "resend", externalId: `sec_mail_${securityEmails.length}` };
        },
      },
      now: () => new Date(fakeNowMs),
    });
    gateways.push(gw);

    const drvA = await registerDriver(gw, {
      email: "drv-a-atk7@example.com",
      displayName: "Motorista A Atk7",
      lat: -23.5614,
      lng: -46.6559,
    });
    const drvB = await registerDriver(gw, {
      email: "drv-b-atk7@example.com",
      displayName: "Motorista B Atk7",
      lat: -23.5614,
      lng: -46.6559,
    });

    // 7a. PUT /api/me/policy cannot self-enable card_preauth_byok or driver_payment_link without setup -> 422!
    const badByokPolicy = await fetch(`${gw.url}/api/me/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ acceptedPaymentMethods: ["pix_on_pickup", "card_preauth_byok"] }),
    });
    expect(badByokPolicy.status).toBe(422);
    expect(((await badByokPolicy.json()) as { code?: string }).code).toBe("BYOK_GATEWAY_NOT_READY");

    const badLinkPolicy = await fetch(`${gw.url}/api/me/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ acceptedPaymentMethods: ["pix_on_pickup", "driver_payment_link"] }),
    });
    expect(badLinkPolicy.status).toBe(422);
    expect(((await badLinkPolicy.json()) as { code?: string }).code).toBe("PAYMENT_LINK_NOT_CONFIGURED");

    // 7b. Configure BYOK Stripe, then toggle cashEnabled -> card_preauth_byok MUST be preserved!
    const whSecretA = ["whsec", "atk7", "a2a", "unit"].join("_");
    expect(
      (
        await fetch(`${gw.url}/api/me/payment-gateway`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
          body: JSON.stringify({
            provider: "stripe",
            enabled: true,
            secretKey: `sk_test_${"M".repeat(24)}`,
            webhookSecret: whSecretA,
          }),
        })
      ).status,
    ).toBe(200);

    const toggleCash = await fetch(`${gw.url}/api/me/payment-methods`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ cashEnabled: true, tapToPayEnabled: true }),
    });
    expect(toggleCash.status).toBe(200);
    const toggleJson = (await toggleCash.json()) as {
      directPaymentOptions: { acceptedPaymentMethods: string[] };
    };
    expect(toggleJson.directPaymentOptions.acceptedPaymentMethods).toContain("card_preauth_byok");
    expect(toggleJson.directPaymentOptions.acceptedPaymentMethods).toContain("cash_on_pickup");

    // 7c. Changing Pix key emits security_alert in driver live activity logs AND sends critical security email!
    expect(
      (
        await fetch(`${gw.url}/api/me/pix`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
          body: JSON.stringify({ pixKey: "novo-pix-atk7@example.com" }),
        })
      ).status,
    ).toBe(200);
    await new Promise((r) => setTimeout(r, 40));
    const exportRes = await fetch(`${gw.url}/api/me/privacy/export`, {
      headers: { Cookie: drvA.cookie },
    });
    expect(exportRes.status).toBe(200);
    const exportJson = (await exportRes.json()) as {
      centralActivityLogs: Array<{ category: string; title: string }>;
    };
    expect(exportJson.centralActivityLogs.some((n) => n.category === "security_alert")).toBe(true);
    expect(
      securityEmails.some(
        (m) =>
          m.toEmail === "drv-a-atk7@example.com" &&
          m.priority === "critical" &&
          m.subject.includes("Segurança"),
      ),
    ).toBe(true);

    // 7d. Direct A2A cancel on a BYOK preauth_held booking invokes onReleaseByokPreAuth -> voids Stripe hold!
    const q = (await (
      await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          driverId: drvA.driverId,
          passengerId: "pax_a2a_void",
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
          dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
          scheduledAtIso: new Date(fakeNowMs + 3 * 3_600_000).toISOString(),
        }),
      })
    ).json()) as { guestPassengerId: string; response: { quoteId: string } };
    const c = (await (
      await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          quoteId: q.response.quoteId,
          passengerId: q.guestPassengerId,
          paymentMethod: "card_preauth_byok",
          idempotencyKey: "idem_a2a_void_1",
        }),
      })
    ).json()) as {
      passengerCancelToken: string;
      response: { bookingId: string; fareCents: number; paymentSettlement: { externalPaymentId: string } };
    };
    const bId = c.response.bookingId;
    const piId = c.response.paymentSettlement.externalPaymentId;
    const whHold = JSON.stringify({
      id: "evt_a2a_hold_1",
      type: "payment_intent.amount_capturable_updated",
      data: {
        object: {
          id: piId,
          currency: "brl",
          amount_capturable: c.response.fareCents,
          status: "requires_capture",
          metadata: { openride_booking_id: bId, openride_driver_id: drvA.driverId },
        },
      },
    });
    expect(
      (
        await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drvA.driverId)}/stripe`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Stripe-Signature": signStripeWebhook(whHold, whSecretA, tsNow) },
          body: whHold,
        })
      ).status,
    ).toBe(200);

    // Cross-driver IDOR: Driver B CANNOT cancel or retry-refund Driver A's booking!
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bId)}/cancel`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drvB.cookie },
          body: JSON.stringify({ reason: "idor_attack" }),
        })
      ).status,
    ).toBe(404);
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bId)}/retry-refund`, {
          method: "POST",
          headers: { Cookie: drvB.cookie },
        })
      ).status,
    ).toBe(404);

    // Cross-passenger IDOR: invalid cancelToken -> 403!
    expect(
      (
        await fetch(`${gw.url}/api/public/cancel`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            driverId: drvA.driverId,
            bookingId: bId,
            cancelToken: "forged_token_attacker",
            reason: "idor_pax_attack",
          }),
        })
      ).status,
    ).toBe(403);

    // Invoke A2A v1.0 cancel directly on Driver A's executor:
    // 1) Without cancelToken -> MUST be rejected (anti-spoofing)
    // 2) With valid passengerId + cancelToken -> MUST void Stripe pre-auth via onReleaseByokPreAuth!
    const drvASrv = gw.drivers.get(drvA.driverId)!;
    const peerAuth = new HmacJwtPeerAuth("w30-atk7-net-secret-minimum-32-chars-012345");
    const peerJwt = await peerAuth.issueToken(drvA.driverId, ["openride:booking:cancel", "openride:quote"]);
    const sendA2a = async (dataPayload: Record<string, unknown>) => {
      const res = await fetch(`${drvASrv.url}/jsonrpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "A2A-Version": "1.0",
          Authorization: `Bearer ${peerJwt}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: `rpc_${crypto.randomUUID()}`,
          method: "SendMessage",
          params: {
            message: {
              messageId: crypto.randomUUID(),
              role: "ROLE_USER",
              parts: [{ data: dataPayload }],
            },
          },
        }),
      });
      return { status: res.status, raw: await res.text() };
    };

    const a2aForged = await sendA2a({
      kind: "openride.cancel_booking",
      bookingId: bId,
      passengerId: q.guestPassengerId,
      actor: "passenger",
      reason: "forged_peer_spoofing_passenger",
    });
    expect(a2aForged.status).toBe(200);
    expect(a2aForged.raw).toContain("PASSENGER_SPOOFING_BLOCKED");
    expect(drvASrv.ledger.getBookingSettlement(drvA.driverId, bId)?.paymentStatus).toBe("preauth_held");

    const a2aCancel = await sendA2a({
      kind: "openride.cancel_booking",
      bookingId: bId,
      passengerId: q.guestPassengerId,
      actor: "driver",
      reason: "a2a_direct_driver_cancel",
    });
    expect(a2aCancel.status).toBe(200);
    expect(a2aCancel.raw).toContain("openride.cancellation_receipt");
    expect(stripeCalls.some((u) => u === `https://api.stripe.com/v1/payment_intents/${piId}/cancel`)).toBe(true);
    expect(drvASrv.ledger.getBookingSettlement(drvA.driverId, bId)?.paymentStatus).toBe("voided");

    // 7e. Support Pix endpoint rejects hostile / invalid amounts and accepts valid integer cents
    for (const badAmt of ["-100", "0", "50", "12.34", "999999999", "abc"]) {
      const supRes = await fetch(`${gw.url}/api/public/support-pix?amountCents=${encodeURIComponent(badAmt)}`);
      expect(supRes.status).toBe(400);
    }
    const supOk = await fetch(`${gw.url}/api/public/support-pix?amountCents=1000`);
    expect(supOk.status).toBe(200);
    const supOkJson = (await supOk.json()) as { enabled: boolean; pixBrCode: string };
    expect(supOkJson.enabled).toBe(true);
    expect(verifyPixBrCodeCrc(supOkJson.pixBrCode)).toBe(true);
  });

  it("REGRESSION-W30.1: BYOK /retry-refund on failed preauth_pending cs_* void NEVER captures 100%, recovers from transient failure, and open-request dispatcher uses live bound port URL", async () => {
    const dataDir = makeTempDir("openride-w30-reg1-");
    const fakeNowMs = Date.parse("2026-12-22T16:00:00.000Z");
    const stripeCalls: Array<{ url: string; method: string; body: string }> = [];
    const sentEmails: Array<{ toEmail: string; subject: string; text: string }> = [];
    let failExpireOnce = true;

    const mockStripeFetch: typeof fetch = async (inputUrl, init) => {
      const urlStr = String(inputUrl);
      const method = String(init?.method ?? "GET");
      const body = typeof init?.body === "string" ? init.body : "";
      stripeCalls.push({ url: urlStr, method, body });
      if (urlStr === "https://api.stripe.com/v1/checkout/sessions") {
        // Return checkout session without payment_intent yet (preauth_pending cs_*)
        return new Response(
          JSON.stringify({
            id: "cs_test_w30_pending_1",
            url: "https://checkout.stripe.com/c/pay/cs_test_w30_pending_1",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (urlStr === "https://api.stripe.com/v1/checkout/sessions/cs_test_w30_pending_1/expire") {
        if (failExpireOnce) {
          failExpireOnce = false;
          return new Response(JSON.stringify({ error: { message: "transient 503" } }), { status: 503 });
        }
        return new Response(JSON.stringify({ id: "cs_test_w30_pending_1", status: "expired" }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: { message: `unexpected ${urlStr}` } }), { status: 500 });
    };

    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: false,
      networkSecret: `w30-reg-net-${"a".repeat(24)}`,
      pixWebhookSecret: `w30-reg-pix-${"b".repeat(24)}`,
      reviewerPassword: "StrongReviewerW30!2026",
      kycVaultKey: `w30-reg-kyc-${"c".repeat(24)}`,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      byokCardFetchImpl: mockStripeFetch,
      emailAlertNotifier: {
        providerName: "resend",
        sendEmailAlert: async (msg) => {
          sentEmails.push({ toEmail: msg.toEmail, subject: msg.subject, text: msg.text });
          return { ok: true, provider: "resend", externalId: `mail_${sentEmails.length}` };
        },
      },
      now: () => new Date(fakeNowMs),
    });
    gateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-reg-w30@example.com",
      displayName: "Motorista Regressao W30",
      lat: -23.5614,
      lng: -46.6559,
    });
    expect(
      (
        await fetch(`${gw.url}/api/me/alerts`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: drv.cookie },
          body: JSON.stringify({
            emailAlertsEnabled: true,
            alertEmail: "drv-reg-w30@example.com",
            alertRadiusKm: 20,
            alertFromBaseWhenOffline: true,
          }),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await fetch(`${gw.url}/api/me/payment-gateway`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: drv.cookie },
          body: JSON.stringify({
            provider: "stripe",
            enabled: true,
            secretKey: `sk_test_${"R".repeat(24)}`,
            webhookSecret: ["whsec", "reg", "w30", "secret"].join("_"),
          }),
        })
      ).status,
    ).toBe(200);

    // 1. Confirm card_preauth_byok -> preauth_pending cs_*; cancel while /expire returns 503 -> refund_pending with refundedCents=0
    const q = (await (
      await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          driverId: drv.driverId,
          passengerId: "pax_reg_w30",
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
          dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
          scheduledAtIso: new Date(fakeNowMs + 2 * 3_600_000).toISOString(),
        }),
      })
    ).json()) as { guestPassengerId: string; response: { quoteId: string } };
    const c = (await (
      await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          quoteId: q.response.quoteId,
          passengerId: q.guestPassengerId,
          paymentMethod: "card_preauth_byok",
          idempotencyKey: "idem_reg_w30_cs",
        }),
      })
    ).json()) as {
      passengerCancelToken: string;
      response: { bookingId: string; paymentSettlement: { externalPaymentId?: string } };
    };
    const bId = c.response.bookingId;
    expect(c.response.paymentSettlement.externalPaymentId).toBe("cs_test_w30_pending_1");

    const cancelRes = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drv.driverId,
        bookingId: bId,
        cancelToken: c.passengerCancelToken,
        reason: "Desistiu antes de concluir checkout",
      }),
    });
    expect(cancelRes.status).toBe(200);
    const stPending = gw.drivers.get(drv.driverId)!.ledger.getBookingSettlement(drv.driverId, bId);
    expect(stPending?.paymentStatus).toBe("refund_pending");
    expect(stPending?.refundedCents).toBe(0);

    // 2. Retry refund MUST call /expire (void), NEVER /capture, and settle cleanly as 'voided'!
    const retryRes = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bId)}/retry-refund`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
    });
    expect(retryRes.status).toBe(200);
    const retryJson = (await retryRes.json()) as { paymentStatus: string };
    expect(retryJson.paymentStatus).toBe("voided");
    expect(stripeCalls.some((call) => call.url.includes("/capture"))).toBe(false);
    expect(
      stripeCalls.filter((call) => call.url === "https://api.stripe.com/v1/checkout/sessions/cs_test_w30_pending_1/expire"),
    ).toHaveLength(2);

    // 3. Booking confirmation email dispatched via createOpenRequestDispatcher MUST contain live bound port (never :0)
    await new Promise((r) => setTimeout(r, 80));
    const bookingMail = sentEmails.find((m) => m.text.includes(bId));
    expect(bookingMail).toBeDefined();
    expect(bookingMail!.text).toContain(gw.url);
    expect(bookingMail!.text).not.toContain(":0/");
  });
});
