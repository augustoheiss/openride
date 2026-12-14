import fs from "node:fs";
import path from "node:path";
import QRCode from "qrcode";
import {
  generatePixBrCode,
  sanitizeEmvAscii,
  verifyPixBrCodeCrc,
} from "@openride/protocol";

export interface SupportPixConfig {
  /** Voluntary community support Pix key (configured via OPENRIDE_SUPPORT_PIX_KEY in .env) */
  pixKey: string;
  /** Beneficiary name displayed in the donor's banking app (max 25 ASCII chars per BCB spec) */
  recipientName: string;
  /** Beneficiary city displayed in the donor's banking app (max 15 ASCII chars per BCB spec) */
  city: string;
  /** Optional short description inside Tag 26 subtag 02 */
  description?: string;
}

export interface SupportPixPayload {
  enabled: true;
  voluntaryOnly: true;
  pixKey: string;
  recipientName: string;
  city: string;
  description: string;
  amountCents: number | null;
  amountBrl: string | null;
  pixBrCode: string;
  qrSvgDataUri: string;
  suggestedAmountsCents: readonly number[];
}

export const SUGGESTED_SUPPORT_AMOUNTS_CENTS = [500, 1000, 2000, 5000] as const;
export const MIN_SUPPORT_AMOUNT_CENTS = 100; // R$ 1,00
export const MAX_SUPPORT_AMOUNT_CENTS = 10_000_000; // R$ 100.000,00

/**
 * Loads key=value pairs from a local .env file without overriding variables
 * already defined in process.env. Silently skips if .env does not exist.
 */
export function loadLocalDotEnvIfPresent(
  envFilePath: string = path.resolve(process.cwd(), ".env"),
): boolean {
  if (!fs.existsSync(envFilePath)) return false;
  const content = fs.readFileSync(envFilePath, "utf-8");
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    if (process.env[key] !== undefined && process.env[key] !== "") continue;

    let value = line.slice(eqIdx + 1).trim();
    if (
      (value.startsWith("\"") && value.endsWith("\"")) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    process.env[key] = value;
  }
  return true;
}

export function resolveSupportPixConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): SupportPixConfig | undefined {
  const pixKey = env.OPENRIDE_SUPPORT_PIX_KEY?.trim();
  if (!pixKey) return undefined;

  const recipientName =
    sanitizeEmvAscii(env.OPENRIDE_SUPPORT_RECIPIENT_NAME?.trim() || "OPENRIDE PROJETO", 25) ||
    "OPENRIDE PROJETO";
  const city =
    sanitizeEmvAscii(env.OPENRIDE_SUPPORT_CITY?.trim() || "SAO PAULO", 15) || "SAO PAULO";
  const description =
    env.OPENRIDE_SUPPORT_DESCRIPTION?.trim() || "Apoio voluntario OpenRide";

  return {
    pixKey,
    recipientName,
    city,
    description,
  };
}

export async function renderPixQrSvgDataUri(brCode: string): Promise<string> {
  const svg = await QRCode.toString(brCode, {
    type: "svg",
    errorCorrectionLevel: "M",
    margin: 3,
    width: 280,
    color: {
      dark: "#000000",
      light: "#ffffff",
    },
  });
  return `data:image/svg+xml;base64,${Buffer.from(svg, "utf-8").toString("base64")}`;
}

export async function buildSupportPixPayload(
  config: SupportPixConfig,
  amountCents?: number,
): Promise<SupportPixPayload> {
  const pixKey = config.pixKey.trim();
  if (!pixKey) {
    throw new RangeError("OPENRIDE_SUPPORT_PIX_KEY não pode estar vazia.");
  }

  if (amountCents !== undefined) {
    if (
      !Number.isSafeInteger(amountCents) ||
      amountCents < MIN_SUPPORT_AMOUNT_CENTS ||
      amountCents > MAX_SUPPORT_AMOUNT_CENTS
    ) {
      throw new RangeError(
        `amountCents deve ser um inteiro entre ${MIN_SUPPORT_AMOUNT_CENTS} (R$ 1,00) e ${MAX_SUPPORT_AMOUNT_CENTS}.`,
      );
    }
  }

  const recipientName =
    sanitizeEmvAscii(config.recipientName || "OPENRIDE PROJETO", 25) || "OPENRIDE PROJETO";
  const city = sanitizeEmvAscii(config.city || "SAO PAULO", 15) || "SAO PAULO";
  const description = config.description?.trim() || "Apoio voluntario OpenRide";

  const pixBrCode = generatePixBrCode({
    pixKey,
    merchantName: recipientName,
    merchantCity: city,
    amountCents,
    txid: "OPENRIDEAPOIO",
    description,
  });

  if (!verifyPixBrCodeCrc(pixBrCode)) {
    throw new Error("Falha interna: CRC16 do Pix BR Code inválido.");
  }

  const qrSvgDataUri = await renderPixQrSvgDataUri(pixBrCode);

  return {
    enabled: true,
    voluntaryOnly: true,
    pixKey,
    recipientName,
    city,
    description,
    amountCents: amountCents ?? null,
    amountBrl:
      amountCents !== undefined
        ? `R$ ${(amountCents / 100).toFixed(2).replace(".", ",")}`
        : null,
    pixBrCode,
    qrSvgDataUri,
    suggestedAmountsCents: SUGGESTED_SUPPORT_AMOUNTS_CENTS,
  };
}
