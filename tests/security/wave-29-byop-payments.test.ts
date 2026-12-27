import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import {
  generateMandateKeyPair,
  signPaymentMandate,
  validateSafeDriverPaymentLink,
  verifyPaymentMandate,
} from "@openride/protocol";
import {
  OsmBrazilGeocoder,
  verifyMercadoPagoWebhookSignature,
  verifyStripeWebhookSignature,
} from "@openride/mcp-driver-tools";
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

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 29 — Direct Multi-Payment BYOP (Google Pay / Tap-to-Pay / Allowlisted Payment Link / Cash) & Bilateral Security", () => {
  it("RT-29-1: enforces strict anti-phishing allowlist on driver payment links and supports AP2 allowedPaymentMethods binding", async () => {
    // 1. Legitimate regulated payment checkout links pass
    const okLinks = [
      ["https://checkout.infinitepay.io/motorista-exemplo", "InfinitePay"],
      ["https://link.mercadopago.com.br/motorista-sp", "Mercado Pago"],
      ["https://mpago.la/2XyZ123", "Mercado Pago"],
      ["https://pag.ae/7abcDEF12", "PagBank / PagSeguro"],
      ["https://pay.sumup.com/b2c/Q123456", "SumUp"],
      ["https://buy.stripe.com/test_1234567890", "Stripe"],
      ["https://www.asaas.com/c/123456789", "Asaas"],
    ] as const;
    for (const [url, expectedProvider] of okLinks) {
      const res = validateSafeDriverPaymentLink(url);
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.providerLabel).toBe(expectedProvider);
      }
    }

    // 2. Hostile / phishing / shortener / punycode / IP / HTTP / spoofed subdomain links MUST be blocked!
    const badLinks = [
      "http://checkout.infinitepay.io/inseguro",
      "javascript:alert(1)",
      "https://bit.ly/pix-falso",
      "https://pagar-openride-pix.example.com/roubo",
      "https://checkout.infinitepay.io.evil.test/steal",
      "https://127.0.0.1/pay",
      `https://cred:sec${"@"}checkout.infinitepay.io/pay`,
      "https://checkout.infinitepay.io:8443/pay",
      "https://xn--mercadopgo-54a.com.br/pay",
      "https://checkout.infinitepay.io/",
      "https://sandbox.asaas.com/c/123", // sandbox blocked in prod default
    ];
    for (const bad of badLinks) {
      expect(validateSafeDriverPaymentLink(bad).ok).toBe(false);
    }
    // Sandbox Asaas allowed ONLY when allowSandbox=true
    expect(validateSafeDriverPaymentLink("https://sandbox.asaas.com/c/123", { allowSandbox: true }).ok).toBe(true);

    // 3. Wave 29C: AP2 cryptographic mandate enforces allowedPaymentMethods when specified
    const kp = await generateMandateKeyPair();
    const now = Date.parse("2026-12-22T18:00:00.000Z");
    const jws = await signPaymentMandate(
      {
        mandateId: "mnd_w29_test",
        passengerId: "pax_w29",
        quoteId: "qt_w29",
        providerDriverId: "drv_w29",
        maxAmountCents: 10000,
        allowedPaymentMethods: ["tap_to_pay_on_pickup", "pix_on_pickup"],
        issuedAtIso: new Date(now).toISOString(),
        expiresAtIso: new Date(now + 600_000).toISOString(),
      },
      kp.privateKeyJwk,
    );

    const verifiedOk = await verifyPaymentMandate(jws, kp.publicKeyJwk as Record<string, unknown>, {
      quoteId: "qt_w29",
      providerDriverId: "drv_w29",
      passengerId: "pax_w29",
      acceptedFareCents: 6500,
      paymentMethod: "tap_to_pay_on_pickup",
      nowMs: now + 1000,
    });
    expect(verifiedOk.verified).toBe(true);

    await expect(
      verifyPaymentMandate(jws, kp.publicKeyJwk as Record<string, unknown>, {
        quoteId: "qt_w29",
        providerDriverId: "drv_w29",
        passengerId: "pax_w29",
        acceptedFareCents: 6500,
        paymentMethod: "cash_on_pickup",
        nowMs: now + 1000,
      }),
    ).rejects.toThrow(/not authorized by signed AP2 mandate/i);
  });

  it("RT-29-1..RT-29-6 E2E: encrypts payment link in enc:v2, hides it before confirm, blocks unaccepted methods, supports Google Pay Tap-to-Pay & bilateral driver payment confirmation with cross-driver 403 isolation", async () => {
    const dataDir = makeTempDir("openride-w29-e2e-");
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: false,
      networkSecret: "w29-network-secret-minimum-32-chars-01234567",
      pixWebhookSecret: "w29-pix-webhook-secret-minimum-32-chars-0123",
      reviewerPassword: "StrongReviewerW29!2026",
      kycVaultKey: "w29-kyc-vault-secret-minimum-32-chars-987654",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // Register Driver A and Driver B
    const regA = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-a-w29@example.com",
        password: "StrongPasswordW29!",
        displayName: "Motorista A BYOP",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "drv-a-pix@example.com",
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regA.status).toBe(201);
    const cookieA = cookiePair(regA.headers.get("set-cookie"));
    const drvAId = ((await regA.json()) as { driver: { driverId: string } }).driver.driverId;

    const regB = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-b-w29@example.com",
        password: "StrongPasswordW29!",
        displayName: "Motorista B Isolado",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "drv-b-pix@example.com",
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regB.status).toBe(201);
    const cookieB = cookiePair(regB.headers.get("set-cookie"));

    // 1. Phishing link MUST be rejected 422 on PUT /api/me/payment-methods
    const badLinkRes = await fetch(`${gw.url}/api/me/payment-methods`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({
        tapToPayEnabled: true,
        driverPaymentLinkUrl: "https://golpe-pix.example.test/checkout",
      }),
    });
    expect(badLinkRes.status).toBe(422);
    const badLinkJson = (await badLinkRes.json()) as { code?: string };
    expect(badLinkJson.code).toBe("INVALID_PAYMENT_LINK");

    // 2. Valid regulated link + Tap-to-Pay (Google Pay / Apple Pay / Card) saved cleanly (cash left OFF)
    const validLink = "https://checkout.infinitepay.io/motorista-a-exemplo";
    const okPayRes = await fetch(`${gw.url}/api/me/payment-methods`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({
        tapToPayEnabled: true,
        cashEnabled: false,
        driverPaymentLinkUrl: validLink,
      }),
    });
    expect(okPayRes.status).toBe(200);
    const okPayJson = (await okPayRes.json()) as {
      directPaymentOptions: {
        hasPaymentLink: boolean;
        paymentLinkProviderLabel: string;
        tapToPayEnabled: boolean;
        cashEnabled: boolean;
        acceptedPaymentMethods: string[];
      };
    };
    expect(okPayJson.directPaymentOptions.hasPaymentLink).toBe(true);
    expect(okPayJson.directPaymentOptions.paymentLinkProviderLabel).toBe("InfinitePay");
    expect(okPayJson.directPaymentOptions.tapToPayEnabled).toBe(true);
    expect(okPayJson.directPaymentOptions.acceptedPaymentMethods).toEqual(
      expect.arrayContaining(["pix_on_pickup", "tap_to_pay_on_pickup", "driver_payment_link"]),
    );
    expect(okPayJson.directPaymentOptions.acceptedPaymentMethods).not.toContain("cash_on_pickup");

    // 3. Verify payment_link_enc is encrypted at rest in auth.sqlite with enc:v2: (zero plaintext on disk!)
    const rawDb = new DatabaseSync(path.join(dataDir, "db", "auth.sqlite"), { readOnly: true });
    try {
      const row = rawDb
        .prepare(`SELECT payment_link_enc, payment_link_provider, tap_to_pay_enabled FROM driver_accounts WHERE driver_id = ?`)
        .get(drvAId) as {
        payment_link_enc: string;
        payment_link_provider: string;
        tap_to_pay_enabled: number;
      };
      expect(row.payment_link_enc).toMatch(/^enc:v2:/);
      expect(row.payment_link_enc).not.toContain("infinitepay");
      expect(row.payment_link_provider).toBe("InfinitePay");
      expect(row.tap_to_pay_enabled).toBe(1);
    } finally {
      rawDb.close();
    }

    // 4. Privacy before accept: /api/public/drivers and /api/directory/discover show badges ONLY, NEVER the private link!
    const pubDrvRes = await fetch(`${gw.url}/api/public/drivers`);
    expect(pubDrvRes.status).toBe(200);
    const pubDrvText = await pubDrvRes.text();
    expect(pubDrvText).not.toContain("checkout.infinitepay.io");
    expect(pubDrvText).not.toContain("drv-a-pix@example.com");
    const pubDrvJson = JSON.parse(pubDrvText) as {
      drivers: Array<{ driverId: string; acceptedPaymentMethods: string[]; supportsContactlessOnPickup: boolean }>;
    };
    const drvAPub = pubDrvJson.drivers.find((d) => d.driverId === drvAId);
    expect(drvAPub?.supportsContactlessOnPickup).toBe(true);
    expect(drvAPub?.acceptedPaymentMethods).toContain("tap_to_pay_on_pickup");
    expect(drvAPub?.acceptedPaymentMethods).toContain("driver_payment_link");

    const discTapRes = await fetch(`${gw.url}/api/directory/discover?paymentMethod=tap_to_pay_on_pickup`);
    expect(discTapRes.status).toBe(200);
    const discTapText = await discTapRes.text();
    expect(discTapText).not.toContain("checkout.infinitepay.io");
    const discTapJson = JSON.parse(discTapText) as { agents: Array<{ driverId: string }> };
    expect(discTapJson.agents.some((a) => a.driverId === drvAId)).toBe(true);

    // 5. Quote Driver A, reject unaccepted method (cash_on_pickup -> 422), then confirm with driver_payment_link & tap_to_pay_on_pickup
    const quoteAtIso = new Date(Date.now() + 2 * 3_600_000).toISOString();
    const q1Res = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvAId,
        passengerId: "pax_w29_user",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
        scheduledAtIso: quoteAtIso,
      }),
    });
    expect(q1Res.status).toBe(200);
    const q1 = (await q1Res.json()) as { guestPassengerId?: string; response: { quoteId: string } };
    const pax1 = q1.guestPassengerId ?? "pax_w29_user";

    // Unaccepted method MUST fail 422 PAYMENT_METHOD_NOT_ACCEPTED!
    const badMethodConfirm = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: q1.response.quoteId,
        passengerId: pax1,
        paymentMethod: "cash_on_pickup",
        idempotencyKey: "idem_w29_bad_cash",
      }),
    });
    expect(badMethodConfirm.status).toBe(422);
    const badMethodJson = (await badMethodConfirm.json()) as { code?: string };
    expect(badMethodJson.code).toBe("PAYMENT_METHOD_NOT_ACCEPTED");

    // Accepted method: driver_payment_link reveals the verified InfinitePay URL ONLY after confirmation, with platformFeeCents === 0!
    const linkConfirmRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: q1.response.quoteId,
        passengerId: pax1,
        paymentMethod: "driver_payment_link",
        idempotencyKey: "idem_w29_link_ok",
      }),
    });
    expect(linkConfirmRes.status).toBe(200);
    const linkConfirm = (await linkConfirmRes.json()) as {
      response: {
        bookingId: string;
        paymentSettlement: {
          method: string;
          status: string;
          platformFeeCents: number;
          paymentLinkUrl?: string;
          paymentLinkProviderLabel?: string;
          pixPayload?: string;
        };
      };
    };
    const bookingId1 = linkConfirm.response.bookingId;
    expect(linkConfirm.response.paymentSettlement.method).toBe("driver_payment_link");
    expect(linkConfirm.response.paymentSettlement.status).toBe("awaiting_driver_payment_link");
    expect(linkConfirm.response.paymentSettlement.platformFeeCents).toBe(0);
    expect(linkConfirm.response.paymentSettlement.paymentLinkUrl).toBe(validLink);
    expect(linkConfirm.response.paymentSettlement.paymentLinkProviderLabel).toBe("InfinitePay");

    // 6. Bilateral confirmation of payment received + cross-driver isolation (Driver B gets 404/403, Driver A succeeds!)
    const crossConfirm = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bookingId1)}/confirm-payment-received`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieB },
        body: JSON.stringify({}),
      },
    );
    expect([403, 404]).toContain(crossConfirm.status);

    const ownConfirm = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(bookingId1)}/confirm-payment-received`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieA },
        body: JSON.stringify({ note: "Recebido no Google Pay via InfinitePay" }),
      },
    );
    expect(ownConfirm.status).toBe(200);
    const ownConfirmJson = (await ownConfirm.json()) as {
      ok: boolean;
      settlement: { paymentStatus: string; paymentConfirmedByDriverAtIso?: string };
    };
    expect(ownConfirmJson.ok).toBe(true);
    expect(ownConfirmJson.settlement.paymentStatus).toBe("pay_on_pickup_confirmed");
    expect(ownConfirmJson.settlement.paymentConfirmedByDriverAtIso).toBeTruthy();

    // 7. Second quote confirmed via tap_to_pay_on_pickup (Google Pay / Apple Pay / Card NFC on pickup)
    const q2Res = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvAId,
        passengerId: "pax_w29_user_2",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
        scheduledAtIso: new Date(Date.now() + 5 * 3_600_000).toISOString(),
      }),
    });
    expect(q2Res.status).toBe(200);
    const q2 = (await q2Res.json()) as { guestPassengerId?: string; response: { quoteId: string } };
    const tapConfirmRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: q2.response.quoteId,
        passengerId: q2.guestPassengerId ?? "pax_w29_user_2",
        paymentMethod: "tap_to_pay_on_pickup",
        idempotencyKey: "idem_w29_tap_ok",
      }),
    });
    expect(tapConfirmRes.status).toBe(200);
    const tapConfirm = (await tapConfirmRes.json()) as {
      response: {
        paymentSettlement: {
          method: string;
          status: string;
          platformFeeCents: number;
          onPickupAcceptedHints?: string[];
          pixPayload?: string;
        };
      };
    };
    expect(tapConfirm.response.paymentSettlement.method).toBe("tap_to_pay_on_pickup");
    expect(tapConfirm.response.paymentSettlement.status).toBe("pay_on_pickup");
    expect(tapConfirm.response.paymentSettlement.platformFeeCents).toBe(0);
    expect(tapConfirm.response.paymentSettlement.onPickupAcceptedHints).toContain("Google Pay");
    expect(tapConfirm.response.paymentSettlement.pixPayload).toBeTruthy();
  });

  it("Wave 29B (RT-29-2..RT-29-6): Stripe & Mercado Pago BYOK pre-auth Hold -> Capture on PIN, Void on free cancel, partial late-fee capture, anti-SSRF, cross-driver webhook 403, replay guard, enc:v2 storage & LGPD cascade delete", async () => {
    // 1. Direct unit tests for Stripe & Mercado Pago HMAC-SHA256 webhook verification (including replay window)
    const mpSecret = "mp_wh_secret_unit_test_1234567890";
    const nowSec = Math.floor(Date.now() / 1000);
    const mpManifest = `id:pay_999;request-id:req-abc-1;ts:${nowSec};`;
    const mpSig = crypto.createHmac("sha256", mpSecret).update(mpManifest, "utf-8").digest("hex");
    expect(
      verifyMercadoPagoWebhookSignature({
        xSignature: `ts=${nowSec},v1=${mpSig}`,
        xRequestId: "req-abc-1",
        dataId: "pay_999",
        webhookSecret: mpSecret,
        nowSec,
      }).ok,
    ).toBe(true);
    // Tampered dataId or expired timestamp (> 5 min) MUST fail
    expect(
      verifyMercadoPagoWebhookSignature({
        xSignature: `ts=${nowSec},v1=${mpSig}`,
        xRequestId: "req-abc-1",
        dataId: "pay_OTHER",
        webhookSecret: mpSecret,
        nowSec,
      }).ok,
    ).toBe(false);
    expect(
      verifyMercadoPagoWebhookSignature({
        xSignature: `ts=${nowSec - 600},v1=${mpSig}`,
        xRequestId: "req-abc-1",
        dataId: "pay_999",
        webhookSecret: mpSecret,
        nowSec,
      }).ok,
    ).toBe(false);

    // 2. Full E2E gateway test with mocked official Stripe HTTPS API (verifies ZERO application_fee_amount!)
    const stripeCalls: Array<{ url: string; method: string; body: string; auth: string }> = [];
    let piCounter = 0;
    const mockStripeFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = String(init?.method ?? "GET");
      const body = typeof init?.body === "string" ? init.body : "";
      const headers = new Headers(init?.headers);
      stripeCalls.push({ url, method, body, auth: headers.get("authorization") ?? "" });

      if (url === "https://api.stripe.com/v1/checkout/sessions") {
        piCounter += 1;
        const piId = `pi_w29b_mock_${piCounter}`;
        return new Response(
          JSON.stringify({
            id: `cs_w29b_${piCounter}`,
            payment_intent: piId,
            url: `https://checkout.stripe.com/c/pay/${piId}`,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/capture")) {
        const params = new URLSearchParams(body);
        return new Response(
          JSON.stringify({
            id: `ch_w29b_${piCounter}`,
            amount_received: Number(params.get("amount_to_capture") || 0),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/cancel")) {
        return new Response(
          JSON.stringify({ id: `void_w29b_${piCounter}`, status: "canceled" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ error: { message: "unexpected url" } }), { status: 404 });
    };

    const dataDir = makeTempDir("openride-w29b-");
    let fakeNowMs = Date.parse("2026-12-23T12:00:00.000Z");
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: false,
      requirePassengerAuth: false,
      strictRideLifecycle: true,
      now: () => new Date(fakeNowMs),
      byokCardFetchImpl: mockStripeFetch,
      networkSecret: "w29b-network-secret-minimum-32-chars-0123456",
      pixWebhookSecret: "w29b-pix-webhook-secret-minimum-32-chars-012",
      reviewerPassword: "StrongReviewerW29B!2026",
      kycVaultKey: "w29b-kyc-vault-secret-minimum-32-chars-98765",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // Register Driver A and Driver B
    const regA = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-a-w29b@example.com",
        password: "StrongPasswordW29B!",
        displayName: "Motorista A PreAuth",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "drv-a-29b@example.com",
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regA.status).toBe(201);
    const cookieA = cookiePair(regA.headers.get("set-cookie"));
    const drvAId = ((await regA.json()) as { driver: { driverId: string } }).driver.driverId;

    const regB = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-b-w29b@example.com",
        password: "StrongPasswordW29B!",
        displayName: "Motorista B Outro",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "drv-b-29b@example.com",
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regB.status).toBe(201);
    const cookieB = cookiePair(regB.headers.get("set-cookie"));

    // 2a. Anti-SSRF: custom gateway URL rejected 422; simulator rejected in mode=real
    const ssrfTry = await fetch(`${gw.url}/api/me/payment-gateway`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({
        provider: "stripe",
        enabled: true,
        apiBaseUrl: "http://169.254.169.254/latest/meta-data",
      }),
    });
    expect(ssrfTry.status).toBe(422);

    const simTry = await fetch(`${gw.url}/api/me/payment-gateway`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({
        provider: "byok_simulator",
        enabled: true,
        webhookSecret: ["whsec", "sim", "placeholder"].join("_"),
      }),
    });
    expect(simTry.status).toBe(422);

    // 2b. Configure real Stripe BYOK credentials for Driver A (synthetic prefixes) & Driver B
    const stripeKeyA = `sk_test_${"A".repeat(24)}`;
    const whSecretA = ["whsec", "driver", "a", "unit", "test"].join("_");
    const whSecretB = ["whsec", "driver", "b", "unit", "test"].join("_");
    const saveA = await fetch(`${gw.url}/api/me/payment-gateway`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({
        provider: "stripe",
        enabled: true,
        secretKey: stripeKeyA,
        webhookSecret: whSecretA,
      }),
    });
    expect(saveA.status).toBe(200);
    const saveAJson = (await saveA.json()) as {
      byokGateway: { ready: boolean; provider: string; webhookUrl: string };
      acceptedPaymentMethods: string[];
    };
    expect(saveAJson.byokGateway.ready).toBe(true);
    expect(saveAJson.acceptedPaymentMethods).toContain("card_preauth_byok");
    expect(JSON.stringify(saveAJson)).not.toContain(stripeKeyA);
    expect(JSON.stringify(saveAJson)).not.toContain(whSecretA);

    await fetch(`${gw.url}/api/me/payment-gateway`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieB },
      body: JSON.stringify({
        provider: "stripe",
        enabled: true,
        secretKey: `sk_test_${"B".repeat(24)}`,
        webhookSecret: whSecretB,
      }),
    });

    // 2c. Verify encrypted storage (enc:v2:) in auth.sqlite!
    const rawDb = new DatabaseSync(path.join(dataDir, "db", "auth.sqlite"), { readOnly: true });
    try {
      const row = rawDb
        .prepare(`SELECT secret_key_enc, webhook_secret_enc FROM driver_payment_gateways WHERE driver_id = ?`)
        .get(drvAId) as { secret_key_enc: string; webhook_secret_enc: string };
      expect(row.secret_key_enc).toMatch(/^enc:v2:/);
      expect(row.webhook_secret_enc).toMatch(/^enc:v2:/);
      expect(row.secret_key_enc).not.toContain(stripeKeyA);
      expect(row.webhook_secret_enc).not.toContain(whSecretA);
    } finally {
      rawDb.close();
    }

    // 2d. Reject > 5-day advance pre-auth (card holds expire in 7 days!)
    const farQuoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvAId,
        passengerId: "pax_far",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
        scheduledAtIso: new Date(fakeNowMs + 8 * 24 * 3_600_000).toISOString(),
      }),
    });
    const farQuote = (await farQuoteRes.json()) as { guestPassengerId: string; response: { quoteId: string } };
    const farConfirm = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: farQuote.response.quoteId,
        passengerId: farQuote.guestPassengerId,
        paymentMethod: "card_preauth_byok",
        idempotencyKey: "idem_w29b_far",
      }),
    });
    expect(farConfirm.status).toBe(422);
    expect(((await farConfirm.json()) as { code?: string }).code).toBe("PREAUTH_WINDOW_TOO_FAR");

    // Helper to sign Stripe webhook payload
    const signStripe = (rawBody: string, secret: string, tsSec: number): string => {
      const v1 = crypto.createHmac("sha256", secret).update(`${tsSec}.${rawBody}`, "utf-8").digest("hex");
      return `t=${tsSec},v1=${v1}`;
    };

    // 3. Ride 1: Confirm card_preauth_byok -> Cross-driver webhook 403 -> Valid webhook -> PIN capture!
    const ride1SchedIso = new Date(fakeNowMs + 2 * 3_600_000).toISOString();
    const q1Res = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvAId,
        passengerId: "pax_29b_1",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
        scheduledAtIso: ride1SchedIso,
      }),
    });
    const q1 = (await q1Res.json()) as { guestPassengerId: string; response: { quoteId: string } };
    const c1Res = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: q1.response.quoteId,
        passengerId: q1.guestPassengerId,
        paymentMethod: "card_preauth_byok",
        idempotencyKey: "idem_w29b_r1",
      }),
    });
    expect(c1Res.status).toBe(200);
    const c1 = (await c1Res.json()) as {
      boardingPin: string;
      response: {
        bookingId: string;
        fareCents: number;
        paymentSettlement: {
          status: string;
          platformFeeCents: number;
          preauthCheckoutUrl?: string;
          externalPaymentId?: string;
        };
      };
    };
    expect(c1.response.paymentSettlement.status).toBe("preauth_pending");
    expect(c1.response.paymentSettlement.platformFeeCents).toBe(0);
    expect(c1.response.paymentSettlement.preauthCheckoutUrl).toContain("https://checkout.stripe.com/");
    // Verify ZERO platform fee / marketplace cut in outgoing Stripe Checkout API call!
    expect(stripeCalls[0]!.auth).toBe(`Bearer ${stripeKeyA}`);
    expect(stripeCalls[0]!.body).toContain("capture_method%5D=manual");
    expect(stripeCalls[0]!.body).not.toContain("application_fee");

    const booking1 = c1.response.bookingId;
    const extPi1 = c1.response.paymentSettlement.externalPaymentId!;
    const whBody1 = JSON.stringify({
      id: "evt_w29b_hold_1",
      type: "payment_intent.amount_capturable_updated",
      data: {
        object: {
          id: extPi1,
          metadata: { openride_booking_id: booking1, openride_driver_id: drvAId },
        },
      },
    });
    const tsNow = Math.floor(fakeNowMs / 1000);

    // 3a. Cross-driver spoofing: Driver B's webhook secret MUST be rejected 403 on Driver A's endpoint!
    const spoofWh = await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drvAId)}/stripe`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": signStripe(whBody1, whSecretB, tsNow),
      },
      body: whBody1,
    });
    expect(spoofWh.status).toBe(403);

    // 3b. Valid Driver A webhook transitions booking1 -> preauth_held, and replay is deduplicated!
    const validWh1 = await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drvAId)}/stripe`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": signStripe(whBody1, whSecretA, tsNow),
      },
      body: whBody1,
    });
    expect(validWh1.status).toBe(200);
    expect(((await validWh1.json()) as { paymentStatus: string }).paymentStatus).toBe("preauth_held");
    expect(verifyStripeWebhookSignature(Buffer.from(whBody1), signStripe(whBody1, whSecretA, tsNow), whSecretA, tsNow).ok).toBe(true);

    const replayWh1 = await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drvAId)}/stripe`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": signStripe(whBody1, whSecretA, tsNow),
      },
      body: whBody1,
    });
    expect(replayWh1.status).toBe(200);
    expect(((await replayWh1.json()) as { idempotentReplay?: boolean }).idempotentReplay).toBe(true);

    // 3c. Driver validates 4-digit PIN -> IN_PROGRESS triggers automatic Stripe capture!
    const start1 = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(booking1)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: c1.boardingPin }),
    });
    expect(start1.status).toBe(200);
    const st1After = gw.drivers.get(drvAId)!.ledger.getBookingSettlement(drvAId, booking1);
    expect(st1After?.paymentStatus).toBe("captured");
    expect(
      stripeCalls.filter((c) => c.url === `https://api.stripe.com/v1/payment_intents/${extPi1}/capture`),
    ).toHaveLength(1);

    // 3d. Completing Ride 1 preserves 'captured' status with ZERO double-capture!
    const complete1 = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(booking1)}/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({}),
    });
    expect(complete1.status).toBe(200);
    expect(
      stripeCalls.filter((c) => c.url === `https://api.stripe.com/v1/payment_intents/${extPi1}/capture`),
    ).toHaveLength(1);

    // 4. Ride 2: preauth_held cancelled by passenger in free window -> automatic Stripe VOID!
    const q2Res = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvAId,
        passengerId: "pax_29b_2",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
        scheduledAtIso: new Date(fakeNowMs + 5 * 3_600_000).toISOString(),
      }),
    });
    const q2 = (await q2Res.json()) as { guestPassengerId: string; response: { quoteId: string } };
    const c2Res = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: q2.response.quoteId,
        passengerId: q2.guestPassengerId,
        paymentMethod: "card_preauth_byok",
        idempotencyKey: "idem_w29b_r2",
      }),
    });
    const c2 = (await c2Res.json()) as {
      passengerCancelToken: string;
      response: { bookingId: string; paymentSettlement: { externalPaymentId?: string } };
    };
    const booking2 = c2.response.bookingId;
    const extPi2 = c2.response.paymentSettlement.externalPaymentId!;
    const whBody2 = JSON.stringify({
      id: "evt_w29b_hold_2",
      type: "payment_intent.amount_capturable_updated",
      data: { object: { id: extPi2, metadata: { openride_booking_id: booking2, openride_driver_id: drvAId } } },
    });
    expect(
      (
        await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drvAId)}/stripe`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Stripe-Signature": signStripe(whBody2, whSecretA, tsNow) },
          body: whBody2,
        })
      ).status,
    ).toBe(200);

    const cancel2 = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvAId,
        bookingId: booking2,
        cancelToken: c2.passengerCancelToken,
        reason: "Desisti antes do embarque",
      }),
    });
    expect(cancel2.status).toBe(200);
    const cancel2Json = (await cancel2.json()) as { response: { paymentStatus: string; retainedAmountCents: number } };
    expect(cancel2Json.response.paymentStatus).toBe("voided");
    expect(cancel2Json.response.retainedAmountCents).toBe(0);
    expect(stripeCalls.some((c) => c.url === `https://api.stripe.com/v1/payment_intents/${extPi2}/cancel`)).toBe(true);

    // Anti-fraud invariant: cannot claim/capture a cancelled/voided pre-auth!
    const postVoidClaim = gw.drivers.get(drvAId)!.ledger.claimByokPreAuthForCapture!(drvAId, booking2);
    expect(postVoidClaim.ok).toBe(false);

    // 4b. Ride 3: late passenger cancel (>5min grace & <1h before pickup) -> partial late-fee capture!
    const q3Res = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvAId,
        passengerId: "pax_29b_3",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera" },
        scheduledAtIso: new Date(fakeNowMs + 40 * 60_000).toISOString(),
      }),
    });
    const q3 = (await q3Res.json()) as { guestPassengerId: string; response: { quoteId: string } };
    const c3Res = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: q3.response.quoteId,
        passengerId: q3.guestPassengerId,
        paymentMethod: "card_preauth_byok",
        idempotencyKey: "idem_w29b_r3",
      }),
    });
    const c3 = (await c3Res.json()) as {
      passengerCancelToken: string;
      response: { bookingId: string; fareCents: number; paymentSettlement: { externalPaymentId?: string } };
    };
    const booking3 = c3.response.bookingId;
    const extPi3 = c3.response.paymentSettlement.externalPaymentId!;
    const whBody3 = JSON.stringify({
      id: "evt_w29b_hold_3",
      type: "payment_intent.amount_capturable_updated",
      data: { object: { id: extPi3, metadata: { openride_booking_id: booking3, openride_driver_id: drvAId } } },
    });
    expect(
      (
        await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(drvAId)}/stripe`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Stripe-Signature": signStripe(whBody3, whSecretA, tsNow) },
          body: whBody3,
        })
      ).status,
    ).toBe(200);

    // Advance clock 10 minutes past the 5-min free grace window (still 30 min before pickup -> 20% late fee!)
    fakeNowMs += 10 * 60_000;
    const cancel3 = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvAId,
        bookingId: booking3,
        cancelToken: c3.passengerCancelToken,
        reason: "Cancelamento tardio",
      }),
    });
    expect(cancel3.status).toBe(200);
    const cancel3Json = (await cancel3.json()) as {
      response: { paymentStatus: string; retainedAmountCents: number; refundAmountCents: number };
    };
    expect(cancel3Json.response.paymentStatus).toBe("captured");
    expect(cancel3Json.response.retainedAmountCents).toBeGreaterThan(0);
    expect(cancel3Json.response.retainedAmountCents + cancel3Json.response.refundAmountCents).toBe(
      c3.response.fareCents,
    );
    const partialCapCall = stripeCalls.find(
      (c) => c.url === `https://api.stripe.com/v1/payment_intents/${extPi3}/capture`,
    );
    expect(partialCapCall?.body).toContain(`amount_to_capture=${cancel3Json.response.retainedAmountCents}`);

    // 5. LGPD Art. 18: deleting Driver A cascades and wipes driver_payment_gateways!
    const delRes = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({ confirmText: "EXCLUIR MINHA CONTA", password: "StrongPasswordW29B!" }),
    });
    expect(delRes.status).toBe(200);
    const rawDbAfter = new DatabaseSync(path.join(dataDir, "db", "auth.sqlite"), { readOnly: true });
    try {
      const rem = rawDbAfter
        .prepare(`SELECT COUNT(*) AS cnt FROM driver_payment_gateways WHERE driver_id = ?`)
        .get(drvAId) as { cnt: number };
      expect(Number(rem.cnt)).toBe(0);
    } finally {
      rawDbAfter.close();
    }
  });
});
