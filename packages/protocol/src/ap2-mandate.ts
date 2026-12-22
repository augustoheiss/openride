import crypto from "node:crypto";
import { CompactSign, compactVerify, exportJWK, generateKeyPair, importJWK, type JWK } from "jose";
import { z } from "zod";
import { PaymentMethodSchema, type PaymentMethod, type RejectionCode } from "./schemas.js";

export const AP2_OPENRIDE_PROTOCOL = "ap2-openride-v1" as const;

export const PaymentMandatePayloadSchema = z.object({
  mandateId: z.string().min(4).max(128),
  protocol: z.literal(AP2_OPENRIDE_PROTOCOL).default(AP2_OPENRIDE_PROTOCOL),
  passengerId: z.string().min(2).max(64),
  quoteId: z.string().min(3).max(128),
  providerDriverId: z.string().min(2).max(64),
  maxAmountCents: z.number().int().positive(),
  currency: z.literal("BRL").default("BRL"),
  /** Wave 29C: optional list of payment methods authorized by the passenger's AP2 mandate */
  allowedPaymentMethods: z.array(PaymentMethodSchema).min(1).max(8).optional(),
  issuedAtIso: z.string().datetime({ offset: true }),
  expiresAtIso: z.string().datetime({ offset: true }),
});
export type PaymentMandatePayload = z.infer<typeof PaymentMandatePayloadSchema>;

export class MandateVerificationError extends Error {
  readonly code: RejectionCode;

  constructor(code: RejectionCode, message: string) {
    super(message);
    this.name = "MandateVerificationError";
    this.code = code;
  }
}

export interface MandateKeyPairJwk {
  publicKeyJwk: JWK;
  privateKeyJwk: JWK;
}

export async function generateMandateKeyPair(): Promise<MandateKeyPairJwk> {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", {
    crv: "Ed25519",
    extractable: true,
  });
  const publicKeyJwk = await exportJWK(publicKey);
  const privateKeyJwk = await exportJWK(privateKey);
  publicKeyJwk.alg = "EdDSA";
  privateKeyJwk.alg = "EdDSA";
  return { publicKeyJwk, privateKeyJwk };
}

export async function signPaymentMandate(
  input: Omit<PaymentMandatePayload, "protocol" | "currency"> & {
    protocol?: typeof AP2_OPENRIDE_PROTOCOL;
    currency?: "BRL";
  },
  privateKeyJwk: JWK,
): Promise<string> {
  const payload = PaymentMandatePayloadSchema.parse({
    protocol: AP2_OPENRIDE_PROTOCOL,
    currency: "BRL",
    ...input,
  });

  const key = await importJWK(privateKeyJwk, "EdDSA");
  const encoded = new TextEncoder().encode(JSON.stringify(payload));
  return new CompactSign(encoded)
    .setProtectedHeader({ alg: "EdDSA", typ: "ap2+jws" })
    .sign(key);
}

export interface VerifyMandateExpected {
  quoteId: string;
  providerDriverId: string;
  passengerId: string;
  acceptedFareCents: number;
  paymentMethod?: PaymentMethod;
  nowMs?: number;
}

export interface VerifiedMandateResult {
  verified: true;
  protocol: typeof AP2_OPENRIDE_PROTOCOL;
  mandateId: string;
  mandateHash: string;
  maxAmountCents: number;
  payload: PaymentMandatePayload;
}

export async function verifyPaymentMandate(
  jws: string,
  publicKeyJwk: Record<string, unknown>,
  expected: VerifyMandateExpected,
): Promise<VerifiedMandateResult> {
  if (!Number.isSafeInteger(expected.acceptedFareCents) || expected.acceptedFareCents <= 0) {
    throw new MandateVerificationError(
      "MANDATE_INVALID",
      "Expected acceptedFareCents must be a positive safe integer",
    );
  }

  let payloadBytes: Uint8Array;
  try {
    const key = await importJWK(publicKeyJwk as JWK, "EdDSA");
    const verified = await compactVerify(jws, key, { algorithms: ["EdDSA"] });
    if (verified.protectedHeader.typ !== "ap2+jws") {
      throw new Error(`Unexpected JWS typ '${String(verified.protectedHeader.typ ?? "")}'`);
    }
    payloadBytes = verified.payload;
  } catch (err) {
    throw new MandateVerificationError(
      "MANDATE_INVALID",
      `Invalid AP2 Ed25519 mandate signature: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let payload: PaymentMandatePayload;
  try {
    const json = JSON.parse(new TextDecoder().decode(payloadBytes));
    payload = PaymentMandatePayloadSchema.parse(json);
  } catch (err) {
    throw new MandateVerificationError(
      "MANDATE_INVALID",
      `Malformed AP2 mandate payload: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const nowMs = expected.nowMs ?? Date.now();
  const issuedMs = Date.parse(payload.issuedAtIso);
  const expiresMs = Date.parse(payload.expiresAtIso);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || issuedMs > expiresMs) {
    throw new MandateVerificationError(
      "MANDATE_INVALID",
      `AP2 mandate '${payload.mandateId}' has invalid issuedAtIso/expiresAtIso timestamps`,
    );
  }
  if (issuedMs > nowMs + 60_000) {
    throw new MandateVerificationError(
      "MANDATE_INVALID",
      `AP2 mandate '${payload.mandateId}' issuedAtIso is in the future`,
    );
  }
  if (nowMs > expiresMs) {
    throw new MandateVerificationError(
      "MANDATE_INVALID",
      `AP2 mandate '${payload.mandateId}' expired at ${payload.expiresAtIso}`,
    );
  }

  if (
    payload.quoteId !== expected.quoteId ||
    payload.providerDriverId !== expected.providerDriverId ||
    payload.passengerId !== expected.passengerId
  ) {
    throw new MandateVerificationError(
      "MANDATE_INVALID",
      `AP2 mandate scope mismatch (mandate bound to quote=${payload.quoteId}, driver=${payload.providerDriverId}, pax=${payload.passengerId})`,
    );
  }

  if (expected.acceptedFareCents > payload.maxAmountCents) {
    throw new MandateVerificationError(
      "MANDATE_AMOUNT_EXCEEDED",
      `Accepted fare (${expected.acceptedFareCents} cents) exceeds signed AP2 mandate ceiling (${payload.maxAmountCents} cents)`,
    );
  }

  if (
    expected.paymentMethod &&
    payload.allowedPaymentMethods &&
    payload.allowedPaymentMethods.length > 0 &&
    !payload.allowedPaymentMethods.includes(expected.paymentMethod)
  ) {
    throw new MandateVerificationError(
      "MANDATE_INVALID",
      `Payment method '${expected.paymentMethod}' is not authorized by signed AP2 mandate '${payload.mandateId}'`,
    );
  }

  const mandateHash = crypto.createHash("sha256").update(jws).digest("hex");

  return {
    verified: true,
    protocol: AP2_OPENRIDE_PROTOCOL,
    mandateId: payload.mandateId,
    mandateHash,
    maxAmountCents: payload.maxAmountCents,
    payload,
  };
}
