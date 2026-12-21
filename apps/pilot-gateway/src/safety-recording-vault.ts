import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { SafetyRecordingMediaKind, SafetyRecordingRole } from "@openride/protocol";

export type AllowedSafetyMediaMimeType =
  | "audio/webm"
  | "video/webm"
  | "audio/ogg"
  | "audio/mp4"
  | "video/mp4"
  | "audio/wav"
  | "audio/mpeg";

export const MAX_SAFETY_RECORDING_BYTES = 15 * 1024 * 1024; // 15 MB hard cap
export const DEFAULT_SAFETY_VAULT_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024; // 2 GB global cap
export const SAFETY_VAULT_DEFAULT_TTL_MS = 7 * 24 * 3_600_000; // 7 days

export interface SafetyRecordingVaultOptions {
  /** Global disk cap in bytes across all encrypted .enc files in this vault (default 2 GB) */
  maxTotalBytes?: number;
}

export class SafetyRecordingValidationError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode = 415) {
    super(message);
    this.name = "SafetyRecordingValidationError";
    this.statusCode = statusCode;
  }
}

/**
 * Inspects real binary magic-bytes of uploaded audio/video recordings (never trusts declared MIME!).
 * Allows exclusively WebM/Matroska (1A 45 DF A3), Ogg (OggS), MP4/M4A (ftyp at offset 4),
 * WAV (RIFF....WAVE), and MP3 (ID3 or MPEG frame sync FF FB/FF F3/FF F2).
 * Rejects HTML, SVG, JS, PDF, executables and polyglot text files with HTTP 415.
 */
export function detectAllowedSafetyMediaMimeType(
  buffer: Buffer,
  mediaKindHint: SafetyRecordingMediaKind = "audio",
): AllowedSafetyMediaMimeType | null {
  if (buffer.length < 12) return null;

  // WebM / EBML: 1A 45 DF A3
  if (
    buffer[0] === 0x1a &&
    buffer[1] === 0x45 &&
    buffer[2] === 0xdf &&
    buffer[3] === 0xa3
  ) {
    return mediaKindHint === "video" ? "video/webm" : "audio/webm";
  }

  // Ogg: "OggS" (4F 67 67 53)
  if (
    buffer[0] === 0x4f &&
    buffer[1] === 0x67 &&
    buffer[2] === 0x67 &&
    buffer[3] === 0x53
  ) {
    return "audio/ogg";
  }

  // ISO BMFF (MP4 / M4A): "ftyp" at offset 4..7
  if (
    buffer[4] === 0x66 &&
    buffer[5] === 0x74 &&
    buffer[6] === 0x79 &&
    buffer[7] === 0x70
  ) {
    return mediaKindHint === "video" ? "video/mp4" : "audio/mp4";
  }

  // WAV: "RIFF" (0..3) and "WAVE" (8..11)
  if (
    buffer[0] === 0x52 &&
    buffer[1] === 0x49 &&
    buffer[2] === 0x46 &&
    buffer[3] === 0x46 &&
    buffer[8] === 0x57 &&
    buffer[9] === 0x41 &&
    buffer[10] === 0x56 &&
    buffer[11] === 0x45
  ) {
    return "audio/wav";
  }

  // MP3: "ID3" tag OR MPEG sync word FF FB / FF F3 / FF F2
  if (
    (buffer[0] === 0x49 && buffer[1] === 0x44 && buffer[2] === 0x33) ||
    (buffer[0] === 0xff && (buffer[1] === 0xfb || buffer[1] === 0xf3 || buffer[1] === 0xf2))
  ) {
    return "audio/mpeg";
  }

  return null;
}

function deriveSafetyVaultKey32(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(secret, "utf-8"),
      Buffer.alloc(0),
      "openride:safety-vault-v1",
      32,
    ),
  );
}

function buildRecordingAad(input: {
  bookingId: string;
  recordingId: string;
  recordedByRole: SafetyRecordingRole;
}): Buffer {
  return Buffer.from(
    `openride:safety-rec:v1:${input.bookingId}:${input.recordingId}:${input.recordedByRole}`,
    "utf-8",
  );
}

/**
 * Wave 22 — Ephemeral AES-256-GCM Encrypted Emergency Vault for Ride Safety Recordings.
 * - Stored strictly outside `public/` in `<dataDir>/safety-vault/<fileId>.enc` (mode 0600).
 * - Authenticated with per-recording AAD (`bookingId:recordingId:recordedByRole`).
 * - Auto-purged (zero-filled + unlinked) after 7 days unless `legalHold` is set (e.g. SOS).
 * - Strictly isolated: only the recording owner (`passenger` or `driver`) can download or delete.
 */
export class SafetyRecordingVault {
  private readonly vaultDir: string;
  private readonly key: Buffer;
  private readonly maxTotalBytes: number;

  constructor(vaultDir: string, secret: string, options: SafetyRecordingVaultOptions = {}) {
    this.vaultDir = vaultDir;
    this.key = deriveSafetyVaultKey32(secret);
    const envMax = Number(process.env.OPENRIDE_SAFETY_VAULT_MAX_BYTES ?? "");
    const rawMax =
      options.maxTotalBytes ??
      (Number.isFinite(envMax) && envMax > 0 ? envMax : DEFAULT_SAFETY_VAULT_MAX_TOTAL_BYTES);
    this.maxTotalBytes = Math.max(1024, Math.floor(rawMax));
    fs.mkdirSync(this.vaultDir, { recursive: true });
  }

  getTotalUsedBytes(): number {
    if (!fs.existsSync(this.vaultDir)) return 0;
    let total = 0;
    for (const entry of fs.readdirSync(this.vaultDir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".enc")) continue;
      try {
        total += fs.statSync(path.join(this.vaultDir, entry.name)).size;
      } catch {
        // Ignore concurrent deletion
      }
    }
    return total;
  }

  private resolveSafeFilePath(fileId: string): string {
    if (!/^[a-z0-9_-]{8,96}$/i.test(fileId)) {
      throw new SafetyRecordingValidationError("Identificador de gravação inválido.", 400);
    }
    return path.join(this.vaultDir, `${fileId}.enc`);
  }

  storeRecording(input: {
    buffer: Buffer;
    bookingId: string;
    recordingId: string;
    recordedByRole: SafetyRecordingRole;
    mediaKind: SafetyRecordingMediaKind;
  }): {
    vaultFileId: string;
    mimeType: AllowedSafetyMediaMimeType;
    byteSize: number;
    sha256: string;
    filePath: string;
  } {
    if (input.buffer.length === 0) {
      throw new SafetyRecordingValidationError("Arquivo de gravação vazio.", 400);
    }
    if (input.buffer.length > MAX_SAFETY_RECORDING_BYTES) {
      throw new SafetyRecordingValidationError(
        "Gravação excede o limite máximo de 15 MB do cofre temporário.",
        413,
      );
    }

    // RT-P1-6: Enforce global vault disk quota before allocating & writing encrypted payload
    const projectedBytes = this.getTotalUsedBytes() + input.buffer.length + 28;
    if (projectedBytes > this.maxTotalBytes) {
      throw new SafetyRecordingValidationError(
        "Cota global de armazenamento do cofre de segurança atingida. Mantenha a gravação no aparelho ou envie para seu Google Drive.",
        507,
      );
    }

    const mimeType = detectAllowedSafetyMediaMimeType(input.buffer, input.mediaKind);
    if (!mimeType) {
      throw new SafetyRecordingValidationError(
        "Formato de mídia inválido. Envie apenas áudio ou vídeo válido (WebM, MP4/M4A, Ogg, WAV ou MP3).",
        415,
      );
    }

    const vaultFileId = `srec_${crypto.randomBytes(12).toString("hex")}`;
    const sha256 = crypto.createHash("sha256").update(input.buffer).digest("hex");
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.key, iv);
    cipher.setAAD(
      buildRecordingAad({
        bookingId: input.bookingId,
        recordingId: input.recordingId,
        recordedByRole: input.recordedByRole,
      }),
    );
    const encrypted = Buffer.concat([cipher.update(input.buffer), cipher.final()]);
    const authTag = cipher.getAuthTag();

    const packed = Buffer.concat([iv, authTag, encrypted]);
    const filePath = this.resolveSafeFilePath(vaultFileId);
    fs.writeFileSync(filePath, packed, { mode: 0o600 });

    return {
      vaultFileId,
      mimeType,
      byteSize: input.buffer.length,
      sha256,
      filePath,
    };
  }

  readRecording(input: {
    vaultFileId: string;
    bookingId: string;
    recordingId: string;
    recordedByRole: SafetyRecordingRole;
  }): Buffer | null {
    const filePath = this.resolveSafeFilePath(input.vaultFileId);
    if (!fs.existsSync(filePath)) return null;
    const packed = fs.readFileSync(filePath);
    if (packed.length < 29) return null;

    const iv = packed.subarray(0, 12);
    const authTag = packed.subarray(12, 28);
    const ciphertext = packed.subarray(28);

    const decipher = crypto.createDecipheriv("aes-256-gcm", this.key, iv);
    decipher.setAAD(
      buildRecordingAad({
        bookingId: input.bookingId,
        recordingId: input.recordingId,
        recordedByRole: input.recordedByRole,
      }),
    );
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }

  purgeRecording(vaultFileId: string): boolean {
    const filePath = this.resolveSafeFilePath(vaultFileId);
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

  exists(vaultFileId: string): boolean {
    try {
      return fs.existsSync(this.resolveSafeFilePath(vaultFileId));
    } catch {
      return false;
    }
  }

  /**
   * Purges expired encrypted recordings older than `maxAgeMs` (default 7 days),
   * strictly skipping any file listed in `protectedVaultFileIds` (e.g. SOS legal hold).
   */
  purgeExpiredFiles(
    maxAgeMs = SAFETY_VAULT_DEFAULT_TTL_MS,
    nowMs = Date.now(),
    protectedVaultFileIds?: ReadonlySet<string>,
  ): string[] {
    const purged: string[] = [];
    if (!fs.existsSync(this.vaultDir)) return purged;
    for (const entry of fs.readdirSync(this.vaultDir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".enc")) continue;
      const vaultFileId = entry.name.slice(0, -4);
      if (protectedVaultFileIds?.has(vaultFileId)) continue;
      const full = path.join(this.vaultDir, entry.name);
      try {
        const st = fs.statSync(full);
        if (nowMs - st.mtimeMs > maxAgeMs) {
          if (this.purgeRecording(vaultFileId)) {
            purged.push(vaultFileId);
          }
        }
      } catch {
        // Ignore concurrent deletion
      }
    }
    return purged;
  }
}
