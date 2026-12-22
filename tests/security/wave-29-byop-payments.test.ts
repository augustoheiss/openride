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
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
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
});
