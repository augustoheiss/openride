import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export type AllowedKycMimeType = "application/pdf" | "image/jpeg" | "image/png";

export const MAX_KYC_DOC_BYTES = 5 * 1024 * 1024; // 5 MB hard cap

export class KycDocumentValidationError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode = 415) {
    super(message);
    this.name = "KycDocumentValidationError";
    this.statusCode = statusCode;
  }
}

/**
 * Inspects real binary magic-bytes (never trusts client-declared MIME or file extension!).
 * Allows exclusively PDF (%PDF-), JPEG (FF D8 FF) and PNG (89 50 4E 47 0D 0A 1A 0A).
 * Rejects SVG, HTML, scripts, executables and polyglot text files with HTTP 415.
 */
export function detectAllowedKycMimeType(buffer: Buffer): AllowedKycMimeType | null {
  if (buffer.length < 8) return null;

  // PDF: "%PDF-"
  if (
    buffer[0] === 0x25 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x44 &&
    buffer[3] === 0x46 &&
    buffer[4] === 0x2d
  ) {
    return "application/pdf";
  }

  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return "image/jpeg";
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return "image/png";
  }

  return null;
}

function deriveVaultKey32V1(secret: string): Buffer {
  if (/^[0-9a-f]{64}$/i.test(secret.trim())) {
    return Buffer.from(secret.trim(), "hex");
  }
  return crypto.scryptSync(secret, "openride-kyc-vault-v1", 32);
}

/**
 * RT-P1-10: Always derives a domain-separated 32-byte HKDF subkey even for 64-hex secrets.
 */
export function deriveKycVaultKeyV2(secret: string): Buffer {
  const trimmed = secret.trim();
  const ikm = /^[0-9a-f]{64}$/i.test(trimmed)
    ? Buffer.from(trimmed, "hex")
    : Buffer.from(secret, "utf-8");
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      ikm,
      Buffer.from("openride:kyc-vault-salt:v2", "utf-8"),
      Buffer.from("openride:kyc-vault:v2", "utf-8"),
      32,
    ),
  );
}

const KYC_VAULT_V2_MAGIC = Buffer.from("ORKV2", "ascii");

/**
 * Ephemeral AES-256-GCM encrypted vault for driver CNH/EAR & Seguro APP review documents.
 * LGPD minimization by design:
 * - Stored strictly outside public/ in isolated `<vaultDir>/<docId>.enc` (0700 dir, 0600 file).
 * - Never copied by `backup-sqlite.ts`.
 * - Zero-filled and unlinked immediately upon reviewer decision (APPROVED/REJECTED) or TTL expiry (7 days).
 */
export class EncryptedKycVault {
  private readonly vaultDir: string;
  private readonly keyV1: Buffer;
  private readonly keyV2: Buffer;

  constructor(vaultDir: string, secret: string) {
    this.vaultDir = vaultDir;
    this.keyV1 = deriveVaultKey32V1(secret);
    this.keyV2 = deriveKycVaultKeyV2(secret);
    fs.mkdirSync(this.vaultDir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.vaultDir, 0o700);
    } catch {
      // Windows best-effort
    }
  }

  private resolveSafeDocPath(docId: string): string {
    if (!/^[a-z0-9_-]{8,80}$/i.test(docId)) {
      throw new KycDocumentValidationError("Identificador de documento inválido.", 400);
    }
    return path.join(this.vaultDir, `${docId}.enc`);
  }

  storeDocument(buffer: Buffer): {
    docId: string;
    mimeType: AllowedKycMimeType;
    byteSize: number;
    sha256: string;
    filePath: string;
  } {
    if (buffer.length === 0) {
      throw new KycDocumentValidationError("Arquivo vazio.", 400);
    }
    if (buffer.length > MAX_KYC_DOC_BYTES) {
      throw new KycDocumentValidationError("Documento excede o limite máximo de 5 MB.", 413);
    }

    const mimeType = detectAllowedKycMimeType(buffer);
    if (!mimeType) {
      throw new KycDocumentValidationError(
        "Formato não suportado. Envie apenas PDF (CNH Digital CDT), JPEG ou PNG válidos.",
        415,
      );
    }

    const docId = `kyc_${crypto.randomBytes(12).toString("hex")}`;
    const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.keyV2, iv);
    cipher.setAAD(Buffer.from(`openride:kyc-doc:v2:${docId}`, "utf-8"));
    const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
    const authTag = cipher.getAuthTag();

    // Wire format v2: [5-byte "ORKV2"][12-byte IV][16-byte GCM AuthTag][ciphertext]
    const packed = Buffer.concat([KYC_VAULT_V2_MAGIC, iv, authTag, encrypted]);
    const filePath = this.resolveSafeDocPath(docId);
    fs.writeFileSync(filePath, packed, { mode: 0o600 });

    return {
      docId,
      mimeType,
      byteSize: buffer.length,
      sha256,
      filePath,
    };
  }

  readDocument(docId: string): Buffer | null {
    const filePath = this.resolveSafeDocPath(docId);
    if (!fs.existsSync(filePath)) return null;
    const packed = fs.readFileSync(filePath);
    if (packed.length < 29) return null;

    if (
      packed.length >= KYC_VAULT_V2_MAGIC.length + 29 &&
      packed.subarray(0, KYC_VAULT_V2_MAGIC.length).equals(KYC_VAULT_V2_MAGIC)
    ) {
      const off = KYC_VAULT_V2_MAGIC.length;
      const iv = packed.subarray(off, off + 12);
      const authTag = packed.subarray(off + 12, off + 28);
      const ciphertext = packed.subarray(off + 28);
      const decipher = crypto.createDecipheriv("aes-256-gcm", this.keyV2, iv);
      decipher.setAAD(Buffer.from(`openride:kyc-doc:v2:${docId}`, "utf-8"));
      decipher.setAuthTag(authTag);
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    }

    // Legacy v1 compatibility for pending KYC docs stored before Wave 28
    const iv = packed.subarray(0, 12);
    const authTag = packed.subarray(12, 28);
    const ciphertext = packed.subarray(28);

    const decipher = crypto.createDecipheriv("aes-256-gcm", this.keyV1, iv);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }

  /**
   * Overwrites encrypted blob with zeroes and removes it from disk (LGPD purge).
   */
  purgeDocument(docId: string): boolean {
    const filePath = this.resolveSafeDocPath(docId);
    if (!fs.existsSync(filePath)) return false;
    try {
      const size = fs.statSync(filePath).size;
      if (size > 0) {
        fs.writeFileSync(filePath, Buffer.alloc(size, 0));
      }
      fs.unlinkSync(filePath);
      return true;
    } catch {
      return false;
    }
  }

  exists(docId: string): boolean {
    try {
      return fs.existsSync(this.resolveSafeDocPath(docId));
    } catch {
      return false;
    }
  }

  /**
   * Purges any abandoned encrypted KYC files older than `maxAgeMs` (default 7 days).
   */
  purgeExpiredFiles(maxAgeMs = 7 * 24 * 3_600_000, nowMs = Date.now()): string[] {
    const purged: string[] = [];
    if (!fs.existsSync(this.vaultDir)) return purged;
    for (const entry of fs.readdirSync(this.vaultDir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".enc")) continue;
      const full = path.join(this.vaultDir, entry.name);
      const st = fs.statSync(full);
      if (nowMs - st.mtimeMs > maxAgeMs) {
        const docId = entry.name.slice(0, -4);
        if (this.purgeDocument(docId)) {
          purged.push(docId);
        }
      }
    }
    return purged;
  }
}
