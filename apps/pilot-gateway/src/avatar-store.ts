import crypto from "node:crypto";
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
 * Strictly strips EXIF / XMP / IPTC / APP1..APP15 (except APP0 JFIF & APP2 ICC_PROFILE) and COM
 * segments from JPEG buffers AND parses entropy-coded SOS scans through the first real EOI (0xFF 0xD9),
 * truncating 100% of trailing bytes after EOI (blocks Android Motion Photo / Ultra HDR / polyglot EXIF leaks).
 */
export function stripJpegMetadata(buf: Buffer): Buffer {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    throw new AvatarValidationError("Imagem JPEG inválida ou corrompida.", 400);
  }
  const parts: Buffer[] = [buf.subarray(0, 2)];
  let pos = 2;
  let sawSos = false;
  let sawEoi = false;
  while (pos + 1 < buf.length) {
    if (buf[pos] !== 0xff) {
      throw new AvatarValidationError("Imagem JPEG malformada (segmento inválido).", 400);
    }
    let markerPos = pos + 1;
    while (markerPos < buf.length && buf[markerPos] === 0xff) markerPos += 1;
    if (markerPos >= buf.length) break;
    const marker = buf[markerPos]!;

    // EOI (0xD9): emit clean 2-byte EOI and discard ALL trailing bytes (Motion Photo / Ultra HDR / XMP trailers)
    if (marker === 0xd9) {
      parts.push(Buffer.from([0xff, 0xd9]));
      sawEoi = true;
      break;
    }

    // SOS (Start of Scan, 0xDA): validate header, copy scan entropy data, stop at next real marker (handles progressive JPEGs & post-EOI trailers)
    if (marker === 0xda) {
      if (markerPos + 2 >= buf.length) {
        throw new AvatarValidationError("Imagem JPEG truncada no marcador SOS.", 400);
      }
      const sosLen = buf.readUInt16BE(markerPos + 1);
      const sosHeaderEnd = markerPos + 1 + sosLen;
      if (sosLen < 2 || sosHeaderEnd > buf.length) {
        throw new AvatarValidationError("Cabeçalho SOS JPEG truncado ou corrompido.", 400);
      }
      sawSos = true;
      let scanPos = sosHeaderEnd;
      let nextMarkerStart = -1;
      while (scanPos < buf.length) {
        if (buf[scanPos] !== 0xff) {
          scanPos += 1;
          continue;
        }
        const ffStart = scanPos;
        let mPos = scanPos + 1;
        while (mPos < buf.length && buf[mPos] === 0xff) mPos += 1;
        if (mPos >= buf.length) {
          break;
        }
        const b = buf[mPos]!;
        // 0x00 is byte-stuffed literal 0xFF; 0xD0..0xD7 are inline RST restart markers
        if (b === 0x00 || (b >= 0xd0 && b <= 0xd7)) {
          scanPos = mPos + 1;
          continue;
        }
        nextMarkerStart = ffStart;
        break;
      }
      if (nextMarkerStart < 0) {
        throw new AvatarValidationError("Imagem JPEG incompleta (sem marcador EOI após SOS).", 400);
      }
      parts.push(buf.subarray(pos, nextMarkerStart));
      pos = nextMarkerStart;
      continue;
    }

    // Standalone RST / TEM markers have no length field
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      parts.push(buf.subarray(pos, markerPos + 1));
      pos = markerPos + 1;
      continue;
    }
    if (markerPos + 2 >= buf.length) {
      throw new AvatarValidationError("Imagem JPEG truncada.", 400);
    }
    const segLen = buf.readUInt16BE(markerPos + 1);
    const segEnd = markerPos + 1 + segLen;
    if (segLen < 2 || segEnd > buf.length) {
      throw new AvatarValidationError("Imagem JPEG truncada ou corrompida.", 400);
    }
    const isAppMeta = marker >= 0xe1 && marker <= 0xef;
    const isIccProfile =
      marker === 0xe2 &&
      segEnd - (markerPos + 3) >= 12 &&
      buf.subarray(markerPos + 3, markerPos + 15).toString("ascii") === "ICC_PROFILE\0";
    const isSensitiveMeta = (isAppMeta && !isIccProfile) || marker === 0xfe;
    if (!isSensitiveMeta) {
      parts.push(buf.subarray(pos, segEnd));
    }
    pos = segEnd;
  }
  if (!sawSos || !sawEoi) {
    throw new AvatarValidationError("Imagem JPEG incompleta (sem marcador SOS/EOI).", 400);
  }
  return Buffer.concat(parts);
}

/**
 * Strictly strips eXIf / tEXt / zTXt / iTXt metadata chunks from PNG buffers (LGPD privacy).
 * Rejects truncated/corrupted PNG chunks instead of preserving unstripped tails.
 */
export function stripPngMetadata(buf: Buffer): Buffer {
  if (buf.length < 16) {
    throw new AvatarValidationError("Imagem PNG inválida ou corrompida.", 400);
  }
  const parts: Buffer[] = [buf.subarray(0, 8)];
  let pos = 8;
  const dropTypes = new Set(["eXIf", "tEXt", "zTXt", "iTXt"]);
  let sawIend = false;
  while (pos + 12 <= buf.length) {
    const length = buf.readUInt32BE(pos);
    const type = buf.subarray(pos + 4, pos + 8).toString("ascii");
    const chunkEnd = pos + 12 + length;
    if (chunkEnd > buf.length) {
      throw new AvatarValidationError("Imagem PNG truncada ou corrompida.", 400);
    }
    if (!dropTypes.has(type)) {
      parts.push(buf.subarray(pos, chunkEnd));
    }
    pos = chunkEnd;
    if (type === "IEND") {
      sawIend = true;
      break;
    }
  }
  if (!sawIend) {
    throw new AvatarValidationError("Imagem PNG incompleta (sem chunk IEND).", 400);
  }
  return Buffer.concat(parts);
}

const ALLOWED_WEBP_CHUNKS = new Set(["VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF", "ICCP"]);
const WEBP_IMAGE_PAYLOAD_CHUNKS = new Set(["VP8 ", "VP8L", "ANMF"]);

/**
 * Strictly allows only safe WebP visual chunks (`VP8 `, `VP8L`, `VP8X`, `ALPH`, `ANIM`, `ANMF`, `ICCP`),
 * strips EXIF, XMP and any unknown/proprietary chunks, clears EXIF/XMP flags in VP8X, requires an image
 * payload chunk, rejects trailing bytes past RIFF length, and updates RIFF container length.
 */
export function stripWebpMetadata(buf: Buffer): Buffer {
  if (buf.length < 16) {
    throw new AvatarValidationError("Imagem WebP inválida ou corrompida.", 400);
  }
  const declaredRiffSize = buf.readUInt32LE(4);
  const declaredRiffEnd = 8 + declaredRiffSize;
  if (declaredRiffSize < 4 || declaredRiffEnd > buf.length) {
    throw new AvatarValidationError("Cabeçalho RIFF WebP truncado ou corrompido.", 400);
  }
  if (declaredRiffEnd !== buf.length) {
    throw new AvatarValidationError("Imagem WebP rejeitada: bytes extras após o container RIFF.", 400);
  }

  const chunks: Buffer[] = [];
  let pos = 12;
  let modified = false;
  let hasImagePayload = false;
  while (pos + 8 <= declaredRiffEnd) {
    const fourcc = buf.subarray(pos, pos + 4).toString("ascii");
    const chunkSize = buf.readUInt32LE(pos + 4);
    const paddedSize = chunkSize + (chunkSize % 2);
    const chunkEnd = pos + 8 + paddedSize;
    if (chunkEnd > declaredRiffEnd) {
      throw new AvatarValidationError("Imagem WebP truncada ou corrompida.", 400);
    }
    if (!ALLOWED_WEBP_CHUNKS.has(fourcc)) {
      modified = true;
    } else if (fourcc === "VP8X" && chunkSize >= 10) {
      const vp8xCopy = Buffer.from(buf.subarray(pos, chunkEnd));
      const oldFlags = vp8xCopy[8]!;
      const newFlags = oldFlags & ~(0x08 | 0x04); // Clear EXIF (bit 3) and XMP (bit 2)
      if (newFlags !== oldFlags) {
        vp8xCopy[8] = newFlags;
        modified = true;
      }
      chunks.push(vp8xCopy);
    } else {
      if (WEBP_IMAGE_PAYLOAD_CHUNKS.has(fourcc)) hasImagePayload = true;
      chunks.push(buf.subarray(pos, chunkEnd));
    }
    pos = chunkEnd;
  }
  if (pos !== declaredRiffEnd) {
    throw new AvatarValidationError("Imagem WebP com bytes remanescentes inválidos.", 400);
  }
  if (!hasImagePayload) {
    throw new AvatarValidationError("Imagem WebP sem bloco visual (VP8/VP8L/ANMF).", 400);
  }
  if (!modified) return buf;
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
    this.dir = path.resolve(dir);
    fs.mkdirSync(this.dir, { recursive: true });
  }

  private safePrefix(driverId: string): string {
    const clean = driverId.replace(/[^A-Za-z0-9_-]/g, "");
    if (clean.length < 2 || clean.length > 80) {
      throw new AvatarValidationError("Identificador de motorista inválido.", 400);
    }
    return clean;
  }

  private resolveSafePath(filename: string): string {
    const resolved = path.resolve(this.dir, filename);
    if (!resolved.startsWith(`${this.dir}${path.sep}`)) {
      throw new AvatarValidationError("Caminho de avatar bloqueado por segurança.", 400);
    }
    return resolved;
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
    const fullPath = this.resolveSafePath(filename);
    const tmpPath = this.resolveSafePath(
      `${filename}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`,
    );
    try {
      fs.writeFileSync(tmpPath, sanitized);
      fs.renameSync(tmpPath, fullPath);
    } finally {
      if (fs.existsSync(tmpPath)) {
        fs.rmSync(tmpPath, { force: true });
      }
    }
    return {
      filename,
      mimeType: detected.mimeType,
      byteSize: sanitized.length,
    };
  }

  readAvatar(driverId: string): { buffer: Buffer; mimeType: AvatarMimeType; ext: string } | null {
    const prefix = this.safePrefix(driverId);
    const candidates: Array<{ ext: string; mimeType: AvatarMimeType }> = [
      { ext: "jpg", mimeType: "image/jpeg" },
      { ext: "png", mimeType: "image/png" },
      { ext: "webp", mimeType: "image/webp" },
    ];
    for (const c of candidates) {
      const fullPath = this.resolveSafePath(`${prefix}.${c.ext}`);
      if (fs.existsSync(fullPath)) {
        return { buffer: fs.readFileSync(fullPath), mimeType: c.mimeType, ext: c.ext };
      }
    }
    return null;
  }

  hasAvatar(driverId: string): boolean {
    const prefix = this.safePrefix(driverId);
    return ["jpg", "png", "webp"].some((ext) => fs.existsSync(this.resolveSafePath(`${prefix}.${ext}`)));
  }

  deleteAvatar(driverId: string): boolean {
    const prefix = this.safePrefix(driverId);
    let deleted = false;
    for (const ext of ["jpg", "png", "webp"]) {
      const fullPath = this.resolveSafePath(`${prefix}.${ext}`);
      if (fs.existsSync(fullPath)) {
        fs.rmSync(fullPath, { force: true });
        deleted = true;
      }
    }
    return deleted;
  }
}
