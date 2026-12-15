/**
 * Pure EMVCo / Banco Central do Brasil (BCB) Pix BR Code ("Pix Copia e Cola") generator & verifier.
 * Zero external dependencies, zero gateway fees, 100% compatible with Brazilian banks.
 */

import crypto from "node:crypto";

export interface PixBrCodeInput {
  /** Driver or project Pix key (EVP random key, email, phone +55..., or CNPJ/CPF stored privately outside Git) */
  pixKey: string;
  /** Beneficiary display name (sanitized to ASCII, max 25 chars per BCB spec) */
  merchantName: string;
  /** Beneficiary city (sanitized to ASCII, max 15 chars per BCB spec) */
  merchantCity: string;
  /** Optional exact amount in integer cents (e.g. 8667 => "86.67"). Omit for BCB open-value static Pix. */
  amountCents?: number;
  /** Transaction identifier (sanitized to alphanumeric [A-Za-z0-9], max 25 chars) */
  txid?: string;
  /** Optional short description inside Tag 26 subtag 02 (clamped to keep Tag 26 <= 99 bytes) */
  description?: string;
}

export function crc16Ccitt(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let crc = 0xffff;

  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }

  return crc.toString(16).toUpperCase().padStart(4, "0");
}

export function sanitizeEmvAscii(raw: string, maxLen: number): string {
  const cleaned = raw
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^A-Za-z0-9 .-]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .toUpperCase();

  return cleaned.slice(0, maxLen).trim();
}

export function sanitizePixTxid(raw?: string): string {
  if (!raw) return "***";
  const cleaned = raw.replace(/[^A-Za-z0-9]/g, "");
  if (cleaned.length === 0) return "***";
  if (cleaned.length <= 25) return cleaned;
  // Deterministic 25-char BCB-compliant txid via SHA-256 so long driverId prefixes never collide
  const hashSuffix = crypto
    .createHash("sha256")
    .update(raw)
    .digest("hex")
    .slice(0, 23)
    .toUpperCase();
  return `OR${hashSuffix}`;
}

function tlv(tag: string, value: string): string {
  const byteLength = new TextEncoder().encode(value).length;
  if (byteLength > 99) {
    throw new RangeError(`EMV TLV tag ${tag} value exceeds 99 bytes (${byteLength})`);
  }
  return `${tag}${String(byteLength).padStart(2, "0")}${value}`;
}

export function generatePixBrCode(input: PixBrCodeInput): string {
  const pixKey = input.pixKey.trim();
  if (!pixKey) {
    throw new RangeError("pixKey must be a non-empty string");
  }
  if (!/^[\x21-\x7E]+$/.test(pixKey)) {
    throw new RangeError("pixKey must contain only printable ASCII characters without spaces");
  }
  if (input.amountCents !== undefined) {
    if (!Number.isSafeInteger(input.amountCents) || input.amountCents <= 0) {
      throw new RangeError("amountCents must be a positive safe integer");
    }
    const formattedAmount = (input.amountCents / 100).toFixed(2);
    if (formattedAmount.length > 13) {
      throw new RangeError("amountCents exceeds EMVCo Tag 54 13-character limit");
    }
  }

  const merchantName = sanitizeEmvAscii(input.merchantName, 25);
  const merchantCity = sanitizeEmvAscii(input.merchantCity, 15);
  if (!merchantName || !merchantCity) {
    throw new RangeError("merchantName and merchantCity must contain valid ASCII characters");
  }

  const gui = tlv("00", "br.gov.bcb.pix");
  const keyField = tlv("01", pixKey);
  const usedBytesInTag26 = new TextEncoder().encode(`${gui}${keyField}`).length;
  const maxDescValueBytes = Math.min(40, 99 - usedBytesInTag26 - 4);
  const sanitizedDesc =
    input.description && maxDescValueBytes > 0
      ? sanitizeEmvAscii(input.description, maxDescValueBytes)
      : "";
  const descField = sanitizedDesc ? tlv("02", sanitizedDesc) : "";
  const merchantAccountInfo = tlv("26", `${gui}${keyField}${descField}`);

  const amountField =
    input.amountCents !== undefined ? tlv("54", (input.amountCents / 100).toFixed(2)) : "";
  const txid = sanitizePixTxid(input.txid);
  const additionalData = tlv("62", tlv("05", txid));

  const payloadWithoutCrc =
    tlv("00", "01") +
    merchantAccountInfo +
    tlv("52", "0000") +
    tlv("53", "986") +
    amountField +
    tlv("58", "BR") +
    tlv("59", merchantName) +
    tlv("60", merchantCity) +
    additionalData +
    "6304";

  const checksum = crc16Ccitt(payloadWithoutCrc);
  return `${payloadWithoutCrc}${checksum}`;
}

export function verifyPixBrCodeCrc(payload: string): boolean {
  if (payload.length < 12) return false;
  const tagIdx = payload.length - 8;
  if (payload.slice(tagIdx, tagIdx + 4) !== "6304") {
    return false;
  }
  const providedCrc = payload.slice(payload.length - 4).toUpperCase();
  const expectedCrc = crc16Ccitt(payload.slice(0, payload.length - 4));
  return providedCrc === expectedCrc;
}
