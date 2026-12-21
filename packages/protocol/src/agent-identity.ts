import crypto from "node:crypto";
import {
  CompactSign,
  FlattenedSign,
  calculateJwkThumbprint,
  compactVerify,
  exportJWK,
  flattenedVerify,
  generateKeyPair,
  importJWK,
  type JWK,
} from "jose";
import { z } from "zod";
import { OPENRIDE_DISPATCH_EXTENSION_URI, ServiceRoleSchema } from "./service-roles.js";

export const OPENRIDE_ATTESTATION_PROTOCOL = "openride-attestation-v2" as const;
export const OPENRIDE_CARD_JWS_TYP = "openride-card+jws" as const;
export const OPENRIDE_ATTESTATION_JWS_TYP = "openride-attestation+jws" as const;

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map<string, number>(
  [...BASE58_ALPHABET].map((ch, idx) => [ch, idx]),
);

// Multicodec varint prefix for Ed25519 public key (0xed 0x01)
const ED25519_MULTICODEC_PREFIX = Uint8Array.from([0xed, 0x01]);

export function encodeBase58Btc(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros += 1;
  }

  const digits: number[] = [0];
  for (let i = leadingZeros; i < bytes.length; i += 1) {
    let carry = bytes[i]!;
    for (let j = 0; j < digits.length; j += 1) {
      carry += digits[j]! << 8;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }

  let out = "1".repeat(leadingZeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    out += BASE58_ALPHABET[digits[i]!]!;
  }
  return out;
}

export function decodeBase58Btc(encoded: string): Uint8Array {
  if (!encoded) return new Uint8Array(0);
  let leadingOnes = 0;
  while (leadingOnes < encoded.length && encoded[leadingOnes] === "1") {
    leadingOnes += 1;
  }

  const bytes: number[] = [0];
  for (let i = leadingOnes; i < encoded.length; i += 1) {
    const val = BASE58_MAP.get(encoded[i]!);
    if (val === undefined) {
      throw new Error(`Invalid base58btc character '${encoded[i]}'`);
    }
    let carry = val;
    for (let j = 0; j < bytes.length; j += 1) {
      carry += bytes[j]! * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  const result = new Uint8Array(leadingOnes + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    result[leadingOnes + i] = bytes[bytes.length - 1 - i]!;
  }
  return result;
}

export const Ed25519PublicKeyJwkSchema = z.object({
  kty: z.literal("OKP"),
  crv: z.literal("Ed25519"),
  x: z.string().min(40).max(64),
  alg: z.literal("EdDSA").optional(),
});
export type Ed25519PublicKeyJwk = z.infer<typeof Ed25519PublicKeyJwkSchema>;

export const DID_KEY_RE = /^did:key:z[1-9A-HJ-NP-Za-km-z]{40,64}$/;
export const DID_WEB_RE = /^did:web:[A-Za-z0-9.-]+(?:%3A[0-9]{1,5})?(?::[A-Za-z0-9._%-]+)*$/;

export function publicKeyJwkToDidKey(jwk: JWK | Ed25519PublicKeyJwk): string {
  const parsed = Ed25519PublicKeyJwkSchema.parse(jwk);
  const rawPub = Buffer.from(parsed.x, "base64url");
  if (rawPub.length !== 32) {
    throw new Error(`Invalid Ed25519 public key byte length (${rawPub.length}, expected 32)`);
  }
  const prefixed = new Uint8Array(ED25519_MULTICODEC_PREFIX.length + rawPub.length);
  prefixed.set(ED25519_MULTICODEC_PREFIX, 0);
  prefixed.set(rawPub, ED25519_MULTICODEC_PREFIX.length);
  return `did:key:z${encodeBase58Btc(prefixed)}`;
}

export function didKeyToPublicKeyJwk(did: string): Ed25519PublicKeyJwk {
  if (!DID_KEY_RE.test(did)) {
    throw new Error(`Malformed Ed25519 did:key identifier '${did}'`);
  }
  const multibasePayload = did.slice("did:key:z".length);
  const decoded = decodeBase58Btc(multibasePayload);
  if (
    decoded.length !== 34 ||
    decoded[0] !== ED25519_MULTICODEC_PREFIX[0] ||
    decoded[1] !== ED25519_MULTICODEC_PREFIX[1]
  ) {
    throw new Error(`Unsupported or corrupted Ed25519 did:key multicodec payload`);
  }
  const rawPub = decoded.subarray(2);
  return {
    kty: "OKP",
    crv: "Ed25519",
    x: Buffer.from(rawPub).toString("base64url"),
    alg: "EdDSA",
  };
}

export function formatShortDid(did: string): string {
  if (did.length <= 24) return did;
  return `${did.slice(0, 16)}…${did.slice(-6)}`;
}

export interface AgentIdentityKeyPair {
  agentDid: string;
  keyThumbprint: string;
  publicKeyJwk: Ed25519PublicKeyJwk;
  privateKeyJwk: JWK;
}

export async function computeEd25519Thumbprint(jwk: JWK | Ed25519PublicKeyJwk): Promise<string> {
  const parsed = Ed25519PublicKeyJwkSchema.parse(jwk);
  return calculateJwkThumbprint(parsed, "sha256");
}

export async function generateAgentIdentityKeyPair(): Promise<AgentIdentityKeyPair> {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", {
    crv: "Ed25519",
    extractable: true,
  });
  const exportedPub = await exportJWK(publicKey);
  const exportedPriv = await exportJWK(privateKey);
  const publicKeyJwk: Ed25519PublicKeyJwk = {
    kty: "OKP",
    crv: "Ed25519",
    x: String(exportedPub.x),
    alg: "EdDSA",
  };
  exportedPriv.alg = "EdDSA";

  const agentDid = publicKeyJwkToDidKey(publicKeyJwk);
  const keyThumbprint = await computeEd25519Thumbprint(publicKeyJwk);

  return {
    agentDid,
    keyThumbprint,
    publicKeyJwk,
    privateKeyJwk: exportedPriv,
  };
}

/**
 * Deterministic RFC 8785-style canonical JSON serialization.
 * Recursively sorts object keys lexicographically and drops `undefined` object properties.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean" || typeof value === "number") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      return "null";
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalizeJson(item))).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`);
    return `{${entries.join(",")}}`;
  }
  return "null";
}

export function stripCardSignatures(card: Record<string, unknown>): Record<string, unknown> {
  const clone: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(card)) {
    if (k === "signatures" || v === undefined) continue;
    clone[k] = v;
  }
  return clone;
}

export interface AgentCardJwsSignature {
  protected: string;
  signature: string;
  header: {
    signedAtIso: string;
    canonicalizer: "openride-jcs-v2";
    [key: string]: unknown;
  };
}

export const AgentCardJwsSignatureSchema = z.object({
  protected: z.string().min(10),
  signature: z.string().min(20),
  header: z.record(z.string(), z.unknown()).optional(),
});

/**
 * Produces an A2A v1.0 AgentCardSignature (detached Flattened JWS over canonicalized card JSON).
 */
export async function signAgentCardPayload(
  card: Record<string, unknown>,
  signer: { agentDid: string; privateKeyJwk: JWK },
  signedAtIso: string = new Date().toISOString(),
): Promise<AgentCardJwsSignature> {
  const canonicalPayload = canonicalizeJson(stripCardSignatures(card));
  const payloadBytes = new TextEncoder().encode(canonicalPayload);
  const key = await importJWK(signer.privateKeyJwk, "EdDSA");

  const jws = await new FlattenedSign(payloadBytes)
    .setProtectedHeader({
      alg: "EdDSA",
      typ: OPENRIDE_CARD_JWS_TYP,
      kid: signer.agentDid,
      signedAtIso,
      canonicalizer: "openride-jcs-v2",
    })
    .sign(key);

  if (!jws.protected || !jws.signature) {
    throw new Error("Failed to construct Flattened JWS signature for AgentCard");
  }

  return {
    protected: jws.protected,
    signature: jws.signature,
    header: {
      signedAtIso,
      canonicalizer: "openride-jcs-v2",
    },
  };
}

export interface VerifiedAgentCardSignatureResult {
  valid: true;
  agentDid: string;
  keyThumbprint: string;
  signedAtIso?: string;
  cardHashSha256: string;
}

function extractUniversalExtFromCard(
  card: Record<string, unknown>,
): Record<string, unknown> | undefined {
  const caps = card.capabilities;
  if (!caps || typeof caps !== "object") return undefined;
  const exts = (caps as { extensions?: unknown }).extensions;
  if (!Array.isArray(exts)) return undefined;
  const found = exts.find(
    (e) =>
      e &&
      typeof e === "object" &&
      (e as { uri?: unknown }).uri === OPENRIDE_DISPATCH_EXTENSION_URI,
  ) as { params?: unknown } | undefined;
  if (!found?.params || typeof found.params !== "object") return undefined;
  return found.params as Record<string, unknown>;
}

/**
 * Verifies that an A2A v1.0 AgentCard carries a valid Ed25519 self-signature matching its did:key.
 */
export async function verifyAgentCardSelfSignature(
  card: Record<string, unknown>,
  expectedAgentDid?: string,
): Promise<VerifiedAgentCardSignatureResult> {
  const rawSigs = card.signatures;
  if (!Array.isArray(rawSigs) || rawSigs.length === 0) {
    throw new Error("AgentCard has no cryptographic signatures");
  }

  const extParams = extractUniversalExtFromCard(card);
  const metaDid =
    typeof extParams?.agentDid === "string" ? extParams.agentDid : undefined;
  const metaPubJwk =
    extParams?.publicKeyJwk && typeof extParams.publicKeyJwk === "object"
      ? Ed25519PublicKeyJwkSchema.parse(extParams.publicKeyJwk)
      : undefined;

  if (metaDid && metaPubJwk) {
    const derivedFromPub = publicKeyJwkToDidKey(metaPubJwk);
    if (derivedFromPub !== metaDid) {
      throw new Error(
        `AgentCard publicKeyJwk does not match declared agentDid '${metaDid}'`,
      );
    }
  }

  const canonicalPayload = canonicalizeJson(stripCardSignatures(card));
  const payloadB64 = Buffer.from(canonicalPayload, "utf8").toString("base64url");
  const cardHashSha256 = crypto
    .createHash("sha256")
    .update(canonicalPayload, "utf8")
    .digest("hex");

  let lastError: string = "No valid OpenRide Ed25519 signature found";

  for (const rawSig of rawSigs) {
    const parsedSig = AgentCardJwsSignatureSchema.safeParse(rawSig);
    if (!parsedSig.success) continue;
    try {
      const protectedJson = JSON.parse(
        Buffer.from(parsedSig.data.protected, "base64url").toString("utf8"),
      ) as { alg?: unknown; typ?: unknown; kid?: unknown; signedAtIso?: unknown };

      if (protectedJson.alg !== "EdDSA") {
        lastError = `Unsupported AgentCard signature algorithm '${String(protectedJson.alg)}'`;
        continue;
      }
      if (protectedJson.typ !== OPENRIDE_CARD_JWS_TYP) {
        lastError = `Unexpected AgentCard signature typ '${String(protectedJson.typ)}'`;
        continue;
      }
      const kid = typeof protectedJson.kid === "string" ? protectedJson.kid : "";
      if (!DID_KEY_RE.test(kid)) {
        lastError = `AgentCard signature kid is not a valid did:key`;
        continue;
      }
      if (metaDid && kid !== metaDid) {
        lastError = `AgentCard signature kid '${kid}' does not match metadata agentDid '${metaDid}'`;
        continue;
      }
      if (expectedAgentDid && kid !== expectedAgentDid) {
        lastError = `AgentCard signature kid '${kid}' does not match expected '${expectedAgentDid}'`;
        continue;
      }

      const pubJwk = didKeyToPublicKeyJwk(kid);
      const pubKey = await importJWK(pubJwk, "EdDSA");
      await flattenedVerify(
        {
          protected: parsedSig.data.protected,
          signature: parsedSig.data.signature,
          payload: payloadB64,
        },
        pubKey,
        { algorithms: ["EdDSA"] },
      );

      const keyThumbprint = await computeEd25519Thumbprint(pubJwk);
      // SEC-P1-9: ONLY trust cryptographically signed `signedAtIso` from the JWS protected header —
      // never fall back to unprotected header metadata that intermediaries could forge!
      const protectedSignedAt =
        typeof protectedJson.signedAtIso === "string" ? protectedJson.signedAtIso : undefined;
      const unprotectedSignedAt =
        typeof parsedSig.data.header?.signedAtIso === "string"
          ? parsedSig.data.header.signedAtIso
          : undefined;
      if (protectedSignedAt && unprotectedSignedAt && protectedSignedAt !== unprotectedSignedAt) {
        lastError = "AgentCard unprotected signedAtIso header does not match signed protected header";
        continue;
      }
      if (!protectedSignedAt && unprotectedSignedAt) {
        lastError = "AgentCard signedAtIso must be signed inside the JWS protected header";
        continue;
      }
      const signedAtIso = protectedSignedAt;

      return {
        valid: true,
        agentDid: kid,
        keyThumbprint,
        signedAtIso,
        cardHashSha256,
      };
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
  }

  throw new Error(`Invalid AgentCard signature: ${lastError}`);
}

export const ComplianceAttestationClaimsSchema = z.object({
  identityVerified: z.boolean(),
  cnhValid: z.boolean().optional(),
  cnhCategory: z.enum(["A", "B", "C", "D", "E", "AB", "AC", "AD", "AE"]).optional(),
  earConfirmed: z.boolean().default(false),
  crlvConfirmed: z.boolean().default(false),
  appInsuranceConfirmed: z.boolean().default(false),
  equipmentVerified: z.array(z.string().min(2).max(64)).max(16).optional(),
  commercialRegistryVerified: z.boolean().optional(),
});
export type ComplianceAttestationClaims = z.infer<typeof ComplianceAttestationClaimsSchema>;

export const ComplianceAttestationPayloadSchema = z.object({
  attestationId: z.string().min(4).max(128),
  protocol: z.literal(OPENRIDE_ATTESTATION_PROTOCOL).default(OPENRIDE_ATTESTATION_PROTOCOL),
  issuerDid: z.string().regex(DID_WEB_RE, "issuerDid must be a valid did:web identifier"),
  issuerDisplayName: z.string().min(2).max(80),
  subjectDid: z.string().regex(DID_KEY_RE, "subjectDid must be a valid Ed25519 did:key"),
  serviceRole: ServiceRoleSchema,
  verificationLevel: z.enum(["self_declared", "network_vouched", "kyc_verified"]),
  claims: ComplianceAttestationClaimsSchema,
  issuedAtIso: z.string().datetime({ offset: true }),
  expiresAtIso: z.string().datetime({ offset: true }),
});
export type ComplianceAttestationPayload = z.infer<typeof ComplianceAttestationPayloadSchema>;

export async function signComplianceAttestation(
  input: Omit<ComplianceAttestationPayload, "protocol"> & {
    protocol?: typeof OPENRIDE_ATTESTATION_PROTOCOL;
  },
  issuerPrivateKeyJwk: JWK,
): Promise<string> {
  const payload = ComplianceAttestationPayloadSchema.parse({
    protocol: OPENRIDE_ATTESTATION_PROTOCOL,
    ...input,
  });
  const key = await importJWK(issuerPrivateKeyJwk, "EdDSA");
  const encoded = new TextEncoder().encode(canonicalizeJson(payload));
  return new CompactSign(encoded)
    .setProtectedHeader({
      alg: "EdDSA",
      typ: OPENRIDE_ATTESTATION_JWS_TYP,
      kid: payload.issuerDid,
    })
    .sign(key);
}

export interface VerifyAttestationOptions {
  expectedSubjectDid?: string;
  expectedIssuerDid?: string;
  expectedServiceRole?: string;
  nowMs?: number;
  revokedAttestationIds?: ReadonlySet<string>;
}

export interface VerifiedComplianceAttestation {
  verified: true;
  payload: ComplianceAttestationPayload;
  attestationHash: string;
}

export async function verifyComplianceAttestation(
  jws: string,
  issuerPublicKeyJwk: JWK | Ed25519PublicKeyJwk,
  opts: VerifyAttestationOptions = {},
): Promise<VerifiedComplianceAttestation> {
  const parsedPub = Ed25519PublicKeyJwkSchema.parse(issuerPublicKeyJwk);
  const key = await importJWK(parsedPub, "EdDSA");
  const verified = await compactVerify(jws, key, { algorithms: ["EdDSA"] });
  if (verified.protectedHeader.typ !== OPENRIDE_ATTESTATION_JWS_TYP) {
    throw new Error(
      `Unexpected attestation JWS typ '${String(verified.protectedHeader.typ ?? "")}'`,
    );
  }

  const payload = ComplianceAttestationPayloadSchema.parse(
    JSON.parse(new TextDecoder().decode(verified.payload)),
  );

  if (
    verified.protectedHeader.kid &&
    verified.protectedHeader.kid !== payload.issuerDid
  ) {
    throw new Error("Attestation header kid does not match payload issuerDid");
  }
  if (opts.expectedIssuerDid && payload.issuerDid !== opts.expectedIssuerDid) {
    throw new Error(
      `Attestation issuerDid '${payload.issuerDid}' does not match expected '${opts.expectedIssuerDid}'`,
    );
  }
  if (opts.expectedSubjectDid && payload.subjectDid !== opts.expectedSubjectDid) {
    throw new Error(
      `Attestation subjectDid '${payload.subjectDid}' does not match expected '${opts.expectedSubjectDid}'`,
    );
  }
  if (opts.expectedServiceRole && payload.serviceRole !== opts.expectedServiceRole) {
    throw new Error(
      `Attestation serviceRole '${payload.serviceRole}' does not match expected '${opts.expectedServiceRole}'`,
    );
  }
  const nowMs = opts.nowMs ?? Date.now();
  const issuedMs = Date.parse(payload.issuedAtIso);
  const expMs = Date.parse(payload.expiresAtIso);
  if (!Number.isFinite(issuedMs) || issuedMs > nowMs + 60_000) {
    throw new Error("Compliance attestation issuedAtIso is invalid or in the future");
  }
  if (!Number.isFinite(expMs) || expMs <= nowMs || expMs <= issuedMs) {
    throw new Error("Compliance attestation has expired or has an invalid validity window");
  }
  if (opts.revokedAttestationIds?.has(payload.attestationId)) {
    throw new Error(`Compliance attestation '${payload.attestationId}' has been revoked`);
  }

  const attestationHash = crypto.createHash("sha256").update(jws, "utf8").digest("hex");
  return {
    verified: true,
    payload,
    attestationHash,
  };
}
