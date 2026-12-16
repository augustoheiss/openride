import crypto from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function base32Decode(encoded: string): Buffer {
  const clean = encoded.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/**
 * Generates a cryptographically strong 160-bit Base32 TOTP secret (RFC 6238).
 */
export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20));
}

/**
 * Computes a 6-digit RFC 6238 TOTP code for a given Base32 secret and Unix timestamp (ms).
 */
export function generateTotpCode(secretBase32: string, nowMs: number = Date.now(), stepSeconds = 30): string {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(nowMs / 1000 / stepSeconds);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);

  const hmac = crypto.createHmac("sha1", key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

/**
 * Verifies a 6-digit TOTP token using constant-time comparison across ±window steps (default ±1 = ±30s)
 * and returns the matched 30s time-step counter for RFC 6238 §5.2 anti-replay tracking.
 */
export function verifyTotpCodeWithStep(
  secretBase32: string,
  rawCode: string,
  nowMs: number = Date.now(),
  windowSteps = 1,
): { valid: true; matchedStep: number } | { valid: false } {
  const clean = rawCode.trim().replace(/\s+/g, "");
  if (!/^\d{6}$/.test(clean)) return { valid: false };
  const providedBuf = Buffer.from(clean, "utf-8");
  const baseStep = Math.floor(nowMs / 1000 / 30);

  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidate = generateTotpCode(secretBase32, nowMs + delta * 30_000);
    const candidateBuf = Buffer.from(candidate, "utf-8");
    if (
      providedBuf.length === candidateBuf.length &&
      crypto.timingSafeEqual(providedBuf, candidateBuf)
    ) {
      return { valid: true, matchedStep: baseStep + delta };
    }
  }
  return { valid: false };
}

/**
 * Verifies a 6-digit TOTP token using constant-time comparison across ±window steps (default ±1 = ±30s).
 */
export function verifyTotpCode(
  secretBase32: string,
  rawCode: string,
  nowMs: number = Date.now(),
  windowSteps = 1,
): boolean {
  return verifyTotpCodeWithStep(secretBase32, rawCode, nowMs, windowSteps).valid;
}

export function buildTotpOtpAuthUri(input: {
  issuer: string;
  accountLabel: string;
  secretBase32: string;
}): string {
  const issuerEnc = encodeURIComponent(input.issuer);
  const labelEnc = encodeURIComponent(`${input.issuer}:${input.accountLabel}`);
  return `otpauth://totp/${labelEnc}?secret=${encodeURIComponent(input.secretBase32)}&issuer=${issuerEnc}&algorithm=SHA1&digits=6&period=30`;
}

/**
 * Generates 64-bit cryptographically random single-use recovery codes (16 hex chars, 4x4 groups).
 */
export function generateRecoveryCodes(count = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const hex = crypto.randomBytes(8).toString("hex").toUpperCase();
    codes.push(`${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}`);
  }
  return codes;
}

/**
 * Computes a keyed HMAC-SHA256 (preferred) or legacy SHA-256 digest of a 2FA code / recovery code.
 */
export function hashTwoFactorCode(raw: string, hmacKey?: Buffer): string {
  const normalized = raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (hmacKey) {
    return crypto.createHmac("sha256", hmacKey).update(`openride:2fa:${normalized}`).digest("hex");
  }
  return crypto.createHash("sha256").update(normalized).digest("hex");
}

export function generateNumericEmailOtp(): string {
  return String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
}
