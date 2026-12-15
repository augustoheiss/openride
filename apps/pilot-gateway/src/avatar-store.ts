import fs from "node:fs";
import path from "node:path";

export const MAX_AVATAR_BYTES = 2 * 1024 * 1024; // 2 MB

export type AvatarMimeType = "image/jpeg" | "image/png" | "image/webp";

export class AvatarValidationError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = "AvatarValidationError";
    this.statusCode = statusCode;
  }
}

function detectImageType(buf: Buffer): { mimeType: AvatarMimeType; ext: string } | null {
  if (buf.length < 12) return null;
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { mimeType: "image/jpeg", ext: "jpg" };
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return { mimeType: "image/png", ext: "png" };
  }
  // WebP: RIFF....WEBP
  if (
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return { mimeType: "image/webp", ext: "webp" };
  }
  return null;
}

/**
 * Strips EXIF / XMP / comment metadata segments (APP1..APP15 except APP0 JFIF & APP2 ICC, and COM)
 * from JPEG buffers so smartphone GPS coordinates & device serials NEVER leak publicly (LGPD!).
 */
export function stripJpegMetadata(buf: Buffer): Buffer {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return buf;
  const parts: Buffer[] = [buf.subarray(0, 2)];
  let pos = 2;
  while (pos + 1 < buf.length) {
    if (buf[pos] !== 0xff) {
      parts.push(buf.subarray(pos));
      break;
    }
    let markerPos = pos + 1;
    while (markerPos < buf.length && buf[markerPos] === 0xff) markerPos += 1;
    if (markerPos >= buf.length) break;
    const marker = buf[markerPos]!;
    // SOS (Start of Scan, 0xDA) or EOI (0xD9): keep remainder verbatim
    if (marker === 0xda || marker === 0xd9) {
      parts.push(buf.subarray(pos));
      break;
    }
    // Standalone RST / TEM markers have no length field
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      parts.push(buf.subarray(pos, markerPos + 1));
      pos = markerPos + 1;
      continue;
    }
    if (markerPos + 2 >= buf.length) {
      parts.push(buf.subarray(pos));
      break;
    }
    const segLen = buf.readUInt16BE(markerPos + 1);
    const segEnd = markerPos + 1 + segLen;
    if (segLen < 2 || segEnd > buf.length) {
      parts.push(buf.subarray(pos));
      break;
    }
    // Drop APP1 (EXIF/XMP), APP13 (IPTC), COM (0xFE)
    const isSensitiveMeta = marker === 0xe1 || marker === 0xed || marker === 0xfe;
    if (!isSensitiveMeta) {
      parts.push(buf.subarray(pos, segEnd));
    }
    pos = segEnd;
  }
  return Buffer.concat(parts);
}

/**
 * Strips eXIf / tEXt / zTXt / iTXt metadata chunks from PNG buffers (LGPD privacy).
 */
export function stripPngMetadata(buf: Buffer): Buffer {
  if (buf.length < 16) return buf;
  const parts: Buffer[] = [buf.subarray(0, 8)];
  let pos = 8;
  const dropTypes = new Set(["eXIf", "tEXt", "zTXt", "iTXt"]);
  while (pos + 12 <= buf.length) {
    const length = buf.readUInt32BE(pos);
    const type = buf.subarray(pos + 4, pos + 8).toString("ascii");
    const chunkEnd = pos + 12 + length;
    if (chunkEnd > buf.length) {
      parts.push(buf.subarray(pos));
      break;
    }
    if (!dropTypes.has(type)) {
      parts.push(buf.subarray(pos, chunkEnd));
    }
    pos = chunkEnd;
    if (type === "IEND") break;
  }
  return Buffer.concat(parts);
}

/**
 * Strips EXIF and XMP RIFF chunks from WebP buffers and updates RIFF container length.
 */
export function stripWebpMetadata(buf: Buffer): Buffer {
  if (buf.length < 16) return buf;
  const chunks: Buffer[] = [];
  let pos = 12;
  let stripped = false;
  while (pos + 8 <= buf.length) {
    const fourcc = buf.subarray(pos, pos + 4).toString("ascii");
    const chunkSize = buf.readUInt32LE(pos + 4);
    const paddedSize = chunkSize + (chunkSize % 2);
    const chunkEnd = pos + 8 + paddedSize;
    if (chunkEnd > buf.length) return buf;
    if (fourcc === "EXIF" || fourcc === "XMP ") {
      stripped = true;
    } else {
      chunks.push(buf.subarray(pos, chunkEnd));
    }
    pos = chunkEnd;
  }
  if (!stripped) return buf;
  const body = Buffer.concat(chunks);
  const header = Buffer.alloc(12);
  header.write("RIFF", 0, "ascii");
  header.writeUInt32LE(4 + body.length, 4);
  header.write("WEBP", 8, "ascii");
  return Buffer.concat([header, body]);
}

export class DriverAvatarStore {
  private readonly dir: string;

  constructor(dir: string) {
    this.dir = dir;
    fs.mkdirSync(dir, { recursive: true });
  }

  private safePrefix(driverId: string): string {
    const clean = driverId.replace(/[^A-Za-z0-9._-]/g, "");
    if (clean.length < 2) {
      throw new AvatarValidationError("Identificador de motorista inválido.", 400);
    }
    return clean;
  }

  saveAvatar(driverId: string, rawBuffer: Buffer): { filename: string; mimeType: AvatarMimeType; byteSize: number } {
    if (!rawBuffer || rawBuffer.length === 0) {
      throw new AvatarValidationError("Envie uma imagem válida (JPEG, PNG ou WebP).", 400);
    }
    if (rawBuffer.length > MAX_AVATAR_BYTES) {
      throw new AvatarValidationError("Foto muito grande (máximo 2 MB).", 413);
    }
    const detected = detectImageType(rawBuffer);
    if (!detected) {
      throw new AvatarValidationError(
        "Formato de imagem não permitido. Use apenas JPEG, PNG ou WebP (SVG/HTML bloqueados).",
        415,
      );
    }

    const sanitized =
      detected.mimeType === "image/jpeg"
        ? stripJpegMetadata(rawBuffer)
        : detected.mimeType === "image/png"
          ? stripPngMetadata(rawBuffer)
          : stripWebpMetadata(rawBuffer);

    const prefix = this.safePrefix(driverId);
    // Remove any previous avatar extension for this driver
    this.deleteAvatar(driverId);

    const filename = `${prefix}.${detected.ext}`;
    const fullPath = path.join(this.dir, filename);
    const tmpPath = `${fullPath}.tmp`;
    fs.writeFileSync(tmpPath, sanitized);
    fs.renameSync(tmpPath, fullPath);
    return {
      filename,
      mimeType: detected.mimeType,
      byteSize: sanitized.length,
    };
  }

  readAvatar(driverId: string): { buffer: Buffer; mimeType: AvatarMimeType } | null {
    const prefix = this.safePrefix(driverId);
    const candidates: Array<{ ext: string; mimeType: AvatarMimeType }> = [
      { ext: "jpg", mimeType: "image/jpeg" },
      { ext: "png", mimeType: "image/png" },
      { ext: "webp", mimeType: "image/webp" },
    ];
    for (const c of candidates) {
      const fullPath = path.join(this.dir, `${prefix}.${c.ext}`);
      if (fs.existsSync(fullPath)) {
        return { buffer: fs.readFileSync(fullPath), mimeType: c.mimeType };
      }
    }
    return null;
  }

  hasAvatar(driverId: string): boolean {
    const prefix = this.safePrefix(driverId);
    return ["jpg", "png", "webp"].some((ext) => fs.existsSync(path.join(this.dir, `${prefix}.${ext}`)));
  }

  deleteAvatar(driverId: string): boolean {
    const prefix = this.safePrefix(driverId);
    let deleted = false;
    for (const ext of ["jpg", "png", "webp"]) {
      const fullPath = path.join(this.dir, `${prefix}.${ext}`);
      if (fs.existsSync(fullPath)) {
        fs.rmSync(fullPath, { force: true });
        deleted = true;
      }
    }
    return deleted;
  }
}
