import zlib from "node:zlib";
import type { CnhCategory, KycDocumentKind } from "@openride/protocol";

export interface ExtractedCdtMetadata {
  documentKind: KycDocumentKind;
  /** Structural heuristic marker only (does NOT cryptographically validate ICP-Brasil chain; verify via Vio app). */
  hasIcpSignature: boolean;
  icpMarkerHeuristicOnly?: boolean;
  cnhCategory?: CnhCategory;
  cnhExpiresAtIso?: string;
  hasEar?: boolean;
  vehiclePlate?: string;
  vehicleYear?: number;
  vehicleModel?: string;
  vehicleColor?: string;
  crlvExerciseYear?: number;
  /** True if at least one operational field or official ICP signature was detected */
  detectedAny: boolean;
}

const MAX_PDF_BYTES = 5 * 1024 * 1024;
const MAX_STREAMS_TO_INSPECT = 40;
const MAX_SINGLE_STREAM_INFLATED = 512 * 1024;
const MAX_TOTAL_INFLATED = 2 * 1024 * 1024;

const KNOWN_VEHICLE_COLORS = [
  "BRANCA",
  "BRANCO",
  "PRETA",
  "PRETO",
  "PRATA",
  "CINZA",
  "VERMELHA",
  "VERMELHO",
  "AZUL",
  "VERDE",
  "BEGE",
  "AMARELA",
  "AMARELO",
  "MARROM",
  "DOURADA",
  "DOURADO",
  "LARANJA",
  "VINHO",
  "ROXA",
  "ROXO",
];

function decodePdfLiteralString(raw: string): string {
  // Unescape standard PDF literal escapes \(, \), \\, \n, \r, \t, octal \ddd
  return raw
    .replace(/\\([0-7]{1,3})/g, (_m, oct: string) => String.fromCharCode(parseInt(oct, 8)))
    .replace(/\\n/g, "\n")
    .replace(/\\r/g, " ")
    .replace(/\\t/g, " ")
    .replace(/\\([()\\])/g, "$1");
}

function decodePdfHexString(hex: string): string {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length < 2) return "";
  const padded = clean.length % 2 === 1 ? `${clean}0` : clean;
  const buf = Buffer.from(padded, "hex");
  // Detect UTF-16BE BOM (FE FF) or alternating null high-bytes
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    let out = "";
    for (let i = 2; i + 1 < buf.length; i += 2) {
      out += String.fromCharCode((buf[i]! << 8) | buf[i + 1]!);
    }
    return out;
  }
  return buf.toString("latin1");
}

function extractTextOperatorsFromStream(content: string): string {
  const chunks: string[] = [];

  // 1. Literal strings inside Tj / ' / " / TJ arrays: (TEXT)
  const litRe = /\((?:\\.|[^\\()]){1,400}\)/g;
  let m: RegExpExecArray | null;
  while ((m = litRe.exec(content)) !== null) {
    const inner = decodePdfLiteralString(m[0].slice(1, -1));
    if (/[A-Za-z0-9]/.test(inner)) {
      chunks.push(inner);
    }
  }

  // 2. Hex strings <...> used in some ToUnicode/CDT PDFs
  const hexRe = /<([0-9A-Fa-f\s]{4,400})>/g;
  while ((m = hexRe.exec(content)) !== null) {
    const decoded = decodePdfHexString(m[1]!);
    if (/^[ -~\u00C0-\u00FF\s]+$/.test(decoded) && /[A-Za-z0-9]/.test(decoded)) {
      chunks.push(decoded);
    }
  }

  return chunks.join(" ");
}

function extractReadableTextFromPdf(pdfBuf: Buffer): { text: string; hasIcpSignature: boolean } {
  if (pdfBuf.byteLength === 0 || pdfBuf.byteLength > MAX_PDF_BYTES) {
    return { text: "", hasIcpSignature: false };
  }
  // Must start with %PDF-
  if (pdfBuf.subarray(0, 5).toString("latin1") !== "%PDF-") {
    return { text: "", hasIcpSignature: false };
  }

  const rawLatin1 = pdfBuf.toString("latin1");
  const hasSigDict =
    (/\/SubFilter\s*\/adbe\.pkcs7\.(detached|sha1)/i.test(rawLatin1) ||
      /\/Type\s*\/Sig\b/i.test(rawLatin1)) &&
    /\/ByteRange\s*\[/i.test(rawLatin1);
  const hasGovAuthority =
    /SERPRO|ICP-BRASIL|SENATRAN|DENATRAN|CARTEIRA DIGITAL DE TR|CNH DIGITAL|CRLV-E/i.test(rawLatin1);
  const hasIcpSignature = hasSigDict && hasGovAuthority;

  const textParts: string[] = [];
  let cursor = 0;
  let inspectedStreams = 0;
  let totalInflated = 0;

  while (inspectedStreams < MAX_STREAMS_TO_INSPECT && totalInflated < MAX_TOTAL_INFLATED) {
    const streamIdx = pdfBuf.indexOf("stream", cursor, "latin1");
    if (streamIdx === -1) break;

    // Look back slightly to see if this object header indicates FlateDecode
    const dictStart = Math.max(0, streamIdx - 320);
    const dictSnippet = pdfBuf.subarray(dictStart, streamIdx).toString("latin1");
    const isFlate = /\/FlateDecode\b/.test(dictSnippet);
    const isImage = /\/Subtype\s*\/Image\b/.test(dictSnippet);

    let dataStart = streamIdx + 6;
    if (pdfBuf[dataStart] === 0x0d && pdfBuf[dataStart + 1] === 0x0a) {
      dataStart += 2;
    } else if (pdfBuf[dataStart] === 0x0a || pdfBuf[dataStart] === 0x0d) {
      dataStart += 1;
    }

    const endStreamIdx = pdfBuf.indexOf("endstream", dataStart, "latin1");
    if (endStreamIdx === -1) break;
    cursor = endStreamIdx + 9;
    inspectedStreams += 1;

    if (isImage) continue;

    let dataEnd = endStreamIdx;
    while (dataEnd > dataStart && (pdfBuf[dataEnd - 1] === 0x0a || pdfBuf[dataEnd - 1] === 0x0d)) {
      dataEnd -= 1;
    }
    const rawStream = pdfBuf.subarray(dataStart, dataEnd);
    if (rawStream.byteLength === 0 || rawStream.byteLength > MAX_SINGLE_STREAM_INFLATED) {
      continue;
    }

    let decodedStr = "";
    if (isFlate) {
      try {
        const remaining = Math.min(MAX_SINGLE_STREAM_INFLATED, MAX_TOTAL_INFLATED - totalInflated);
        if (remaining <= 0) break;
        const inflated = zlib.inflateSync(rawStream, { maxOutputLength: remaining });
        totalInflated += inflated.byteLength;
        decodedStr = inflated.toString("latin1");
      } catch {
        continue;
      }
    } else {
      totalInflated += rawStream.byteLength;
      decodedStr = rawStream.toString("latin1");
    }

    const extracted = extractTextOperatorsFromStream(decodedStr);
    if (extracted) {
      textParts.push(extracted);
    }
  }

  // Normalize whitespace & diacritics-preserving uppercase view
  const combined = textParts.join(" ").replace(/\s+/g, " ").trim();
  return { text: combined, hasIcpSignature };
}

function parseBrDateToIso(ddmmyyyy: string): string | undefined {
  const m = /^(\d{2})\/(\d{2})\/(\d{4})$/.exec(ddmmyyyy.trim());
  if (!m) return undefined;
  const day = Number(m[1]);
  const month = Number(m[2]);
  const year = Number(m[3]);
  if (year < 2020 || year > 2045 || month < 1 || month > 12 || day < 1 || day > 31) {
    return undefined;
  }
  const iso = `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}T23:59:59.000Z`;
  return Number.isFinite(Date.parse(iso)) ? iso : undefined;
}

function normalizeCnhCategory(raw: string): CnhCategory | undefined {
  const up = raw.trim().toUpperCase().replace(/[^A-E]/g, "");
  if (
    up === "A" ||
    up === "B" ||
    up === "C" ||
    up === "D" ||
    up === "E" ||
    up === "AB" ||
    up === "AC" ||
    up === "AD" ||
    up === "AE"
  ) {
    return up;
  }
  return undefined;
}

function toTitleCaseSimple(val: string): string {
  return val
    .trim()
    .toLowerCase()
    .replace(/\b([a-z\u00e0-\u00ff])/g, (m) => m.toUpperCase());
}

/**
 * Extracts strictly operational, non-PII vehicle & CNH metadata from official Brazilian CDT
 * (CNH do Brasil) PDF exports so drivers don't have to re-type plate/model/color/expiry.
 * Never returns CPF, RG, owner name, RENAVAM, or residential address.
 */
export function extractCdtPdfMetadata(
  pdfBuf: Buffer,
  documentKind: KycDocumentKind,
): ExtractedCdtMetadata {
  const base: ExtractedCdtMetadata = {
    documentKind,
    hasIcpSignature: false,
    detectedAny: false,
  };

  try {
    const { text, hasIcpSignature } = extractReadableTextFromPdf(pdfBuf);
    base.hasIcpSignature = hasIcpSignature;
    if (hasIcpSignature) {
      base.icpMarkerHeuristicOnly = true;
    }
    if (!text) {
      base.detectedAny = hasIcpSignature;
      return base;
    }

    const upper = text.toUpperCase();

    if (documentKind === "cnh_ear") {
      // Category: look near CAT. HAB. / CATEGORIA
      const catMatch =
        /\b(?:CAT\.?\s*HAB\.?|CATEGORIA(?:\s+HABILITA[CÇ][AÃ]O)?)\s*[:\-]?\s*([A-E]{1,2})\b/.exec(
          upper,
        );
      if (catMatch?.[1]) {
        base.cnhCategory = normalizeCnhCategory(catMatch[1]);
      }

      // Validity date: look near VALIDADE
      const valMatch = /\bVALIDADE\s*[:\-]?\s*(\d{2}\/\d{2}\/\d{4})/.exec(upper);
      if (valMatch?.[1]) {
        base.cnhExpiresAtIso = parseBrDateToIso(valMatch[1]);
      }

      // EAR (Exerce Atividade Remunerada)
      if (
        /\bEXERCE\s+ATIVIDADE\s+REMUNERADA\b/.test(upper) ||
        /\b(?:OBSERVA[CÇ][OÕ]ES|OBS\.?)[^]{0,80}\bEAR\b/.test(upper)
      ) {
        base.hasEar = true;
      }
    } else if (documentKind === "vehicle_crlv") {
      // Plate: Mercosul AAA0A00 or legacy AAA0000 near PLACA
      const plateNearLabel =
        /\bPLACA\s*[:\-]?\s*([A-Z]{3}[-\s]?[0-9][A-Z0-9][0-9]{2})\b/.exec(upper);
      if (plateNearLabel?.[1]) {
        base.vehiclePlate = plateNearLabel[1].replace(/[-\s]/g, "");
      } else {
        const genericMercosul = /\b([A-Z]{3}[0-9][A-Z][0-9]{2})\b/.exec(upper);
        if (genericMercosul?.[1]) {
          base.vehiclePlate = genericMercosul[1];
        }
      }

      // Year (Ano Modelo preferred, fallback Ano Fabricação)
      const yearMatch =
        /\b(?:ANO\s*(?:MODELO|MOD\.?))\s*[:\-]?\s*(199\d|20[0-3]\d)\b/.exec(upper) ??
        /\b(?:ANO\s*(?:FABRICA[CÇ][AÃ]O|FAB\.?))\s*[:\-]?\s*(199\d|20[0-3]\d)\b/.exec(upper);
      if (yearMatch?.[1]) {
        const parsedYear = Number(yearMatch[1]);
        if (parsedYear >= 1995 && parsedYear <= 2032) {
          base.vehicleYear = parsedYear;
        }
      }

      // Exercise year (Exercício CRLV)
      const exerciseMatch = /\bEXERC[IÍ]CIO\s*[:\-]?\s*(202\d|203\d)\b/.exec(upper);
      if (exerciseMatch?.[1]) {
        base.crlvExerciseYear = Number(exerciseMatch[1]);
      }

      // Brand / Model (strictly capped and stripped of sensitive tokens)
      const modelMatch =
        /\b(?:MARCA\s*\/\s*MODELO(?:\s*\/\s*VERS[AÃ]O)?|MODELO)\s*[:\-]?\s*([A-Z0-9][A-Z0-9\s./-]{2,48}?)(?=\s+(?:ANO|COR|PLACA|CHASSI|RENAVAM|COMBUST|ESP[EÉ]CIE|CATEGORIA|$))/.exec(
          upper,
        );
      if (modelMatch?.[1]) {
        const cleanedModel = modelMatch[1].replace(/\s+/g, " ").trim().slice(0, 60);
        if (cleanedModel.length >= 3 && !/\d{11}/.test(cleanedModel)) {
          base.vehicleModel = cleanedModel;
        }
      }

      // Predominant color (\b before AND after COR prevents matching "COR" inside "COROLLA", "ECOSPORT", etc.)
      const colorNearLabel = /\bCOR(?:\s+PREDOMINANTE)?\b\s*[:\-]?\s*([A-ZÇÃÕ]{4,18})\b/.exec(upper);
      if (colorNearLabel?.[1] && KNOWN_VEHICLE_COLORS.includes(colorNearLabel[1])) {
        base.vehicleColor = toTitleCaseSimple(colorNearLabel[1]);
      }
    }

    base.detectedAny = Boolean(
      base.hasIcpSignature ||
        base.cnhCategory ||
        base.cnhExpiresAtIso ||
        base.hasEar ||
        base.vehiclePlate ||
        base.vehicleYear ||
        base.vehicleModel ||
        base.vehicleColor ||
        base.crlvExerciseYear,
    );
    return base;
  } catch {
    return base;
  }
}
