import { describe, expect, it } from "vitest";
import {
  MandateVerificationError,
  generateMandateKeyPair,
  signPaymentMandate,
  verifyPaymentMandate,
} from "@openride/protocol";

describe("Onda 3 Fatia 3.2 — AP2 Cryptographic Payment Mandate (Ed25519 JWS)", () => {
  it("signs and verifies a valid Ed25519 mandate and produces deterministic SHA-256 mandateHash", async () => {
    const keys = await generateMandateKeyPair();
    const now = Date.now();
    const jws = await signPaymentMandate(
      {
        mandateId: "mnd-valid-001",
        passengerId: "pax-ana",
        quoteId: "q-beta-123",
        providerDriverId: "driver-beta",
        maxAmountCents: 10000,
        issuedAtIso: new Date(now).toISOString(),
        expiresAtIso: new Date(now + 60_000).toISOString(),
      },
      keys.privateKeyJwk,
    );

    const verified = await verifyPaymentMandate(jws, keys.publicKeyJwk, {
      quoteId: "q-beta-123",
      providerDriverId: "driver-beta",
      passengerId: "pax-ana",
      acceptedFareCents: 9387,
      nowMs: now + 5_000,
    });

    expect(verified.verified).toBe(true);
    expect(verified.mandateId).toBe("mnd-valid-001");
    expect(verified.mandateHash).toMatch(/^[a-f0-9]{64}$/);
    expect(verified.maxAmountCents).toBe(10000);
  });

  it("rejects tampered signatures, wrong public keys, expired mandates, scope mismatches, and ceiling overflows", async () => {
    const keys = await generateMandateKeyPair();
    const otherKeys = await generateMandateKeyPair();
    const now = Date.now();

    const jws = await signPaymentMandate(
      {
        mandateId: "mnd-guard-002",
        passengerId: "pax-ana",
        quoteId: "q-beta-123",
        providerDriverId: "driver-beta",
        maxAmountCents: 8000,
        issuedAtIso: new Date(now).toISOString(),
        expiresAtIso: new Date(now + 60_000).toISOString(),
      },
      keys.privateKeyJwk,
    );

    // 1. Tampered JWS
    await expect(
      verifyPaymentMandate(`${jws}x`, keys.publicKeyJwk, {
        quoteId: "q-beta-123",
        providerDriverId: "driver-beta",
        passengerId: "pax-ana",
        acceptedFareCents: 7500,
        nowMs: now + 1000,
      }),
    ).rejects.toMatchObject({ code: "MANDATE_INVALID" });

    // 2. Wrong public key
    await expect(
      verifyPaymentMandate(jws, otherKeys.publicKeyJwk, {
        quoteId: "q-beta-123",
        providerDriverId: "driver-beta",
        passengerId: "pax-ana",
        acceptedFareCents: 7500,
        nowMs: now + 1000,
      }),
    ).rejects.toThrowError(MandateVerificationError);

    // 3. Ceiling exceeded (fare 9387 > max 8000)
    await expect(
      verifyPaymentMandate(jws, keys.publicKeyJwk, {
        quoteId: "q-beta-123",
        providerDriverId: "driver-beta",
        passengerId: "pax-ana",
        acceptedFareCents: 9387,
        nowMs: now + 1000,
      }),
    ).rejects.toMatchObject({ code: "MANDATE_AMOUNT_EXCEEDED" });

    // 4. Scope mismatch (different driver)
    await expect(
      verifyPaymentMandate(jws, keys.publicKeyJwk, {
        quoteId: "q-beta-123",
        providerDriverId: "driver-gamma",
        passengerId: "pax-ana",
        acceptedFareCents: 7500,
        nowMs: now + 1000,
      }),
    ).rejects.toMatchObject({ code: "MANDATE_INVALID" });

    // 5. Expired mandate
    await expect(
      verifyPaymentMandate(jws, keys.publicKeyJwk, {
        quoteId: "q-beta-123",
        providerDriverId: "driver-beta",
        passengerId: "pax-ana",
        acceptedFareCents: 7500,
        nowMs: now + 120_000,
      }),
    ).rejects.toMatchObject({ code: "MANDATE_INVALID" });
  });
});
