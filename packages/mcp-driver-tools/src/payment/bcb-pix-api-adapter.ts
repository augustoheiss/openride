import crypto from "node:crypto";
import dns from "node:dns/promises";
import { isIP } from "node:net";
import {
  createPinnedSafeFetch,
  type PaymentMethod,
  type PaymentPort,
  type PaymentSettlementReceipt,
  type PixRefundCommand,
  type PixRefundResult,
} from "@openride/protocol";
import {
  BrCodePixPaymentAdapter,
  type DriverPixAccountConfig,
} from "./brcode-pix-adapter.js";

const BLOCKED_PIX_HOSTS = new Set([
  "0.0.0.0",
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
  "::",
  "::0",
]);

function normalizePixHost(host: string): string {
  return host.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}

function parsePixIpv4Uint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const oct = Number(part);
    if (oct < 0 || oct > 255) return null;
    val = ((val << 8) | oct) >>> 0;
  }
  return val;
}

function isBlockedIpv4Uint32(ip: number, allowLoopback: boolean): boolean {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;
  if (a === 0 || (a === 169 && b === 254)) return true;
  if (a === 127) return !allowLoopback;
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

function parsePixIpv6BigInt(rawIp: string): bigint | null {
  const withoutZone = rawIp.split("%")[0] ?? rawIp;
  let ip = withoutZone.toLowerCase();
  const lastColon = ip.lastIndexOf(":");
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes(".")) {
    const v4 = parsePixIpv4Uint32(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    ip = `${ip.slice(0, lastColon + 1)}${((v4 >>> 16) & 0xffff).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;
  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

function isPrivateOrBlockedIp(ip: string, allowLoopback: boolean): boolean {
  const lower = normalizePixHost(ip);
  const ver = isIP(lower);
  if (ver === 4) {
    const u32 = parsePixIpv4Uint32(lower);
    return u32 === null ? true : isBlockedIpv4Uint32(u32, allowLoopback);
  }
  if (ver === 6) {
    const v6 = parsePixIpv6BigInt(lower);
    if (v6 === null) return true;
    if (v6 === 0n) return true;
    if (v6 === 1n) return !allowLoopback;
    const top16 = Number((v6 >> 112n) & 0xffffn);
    const top32 = Number((v6 >> 96n) & 0xffffffffn);
    const top96 = v6 >> 32n;
    const low32 = Number(v6 & 0xffffffffn) >>> 0;
    if (
      top96 === 0xffffn ||
      top96 === 0xffff00000000n ||
      top96 === 0x0064ff9b0000000000000000n ||
      top96 === 0n
    ) {
      return isBlockedIpv4Uint32(low32, allowLoopback);
    }
    if ((v6 >> 80n) === 0x0064ff9b0001n) return true;
    if (top16 === 0x2002) {
      const embeddedV4 = Number((v6 >> 80n) & 0xffffffffn) >>> 0;
      if (isBlockedIpv4Uint32(embeddedV4, allowLoopback)) return true;
    }
    if (
      (top16 & 0xffc0) === 0xfe80 ||
      (top16 & 0xfe00) === 0xfc00 ||
      (top16 & 0xff00) === 0xff00 ||
      (v6 >> 64n) === 0x0100000000000000n ||
      top32 === 0x20010db8
    ) {
      return true;
    }
  }
  return false;
}

export async function assertSafePixApiBaseUrl(
  rawUrl: string,
  options: { requireHttps?: boolean; allowLoopback?: boolean; allowUnresolvedHostname?: boolean } = {},
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("URL da API Pix inválida.");
  }
  const allowLoopback = options.allowLoopback ?? false;
  const requireHttps = options.requireHttps ?? !allowLoopback;

  if (requireHttps) {
    if (parsed.protocol !== "https:") {
      throw new Error("URL da API Pix em produção deve usar HTTPS.");
    }
  } else if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Protocolo não permitido na URL da API Pix (somente HTTPS/HTTP).");
  }

  const host = normalizePixHost(parsed.hostname);
  if (!host || BLOCKED_PIX_HOSTS.has(host) || host.endsWith(".internal") || host.endsWith(".local")) {
    throw new Error("Host bloqueado por proteção anti-SSRF na API Pix.");
  }
  if (host === "localhost" || host.endsWith(".localhost")) {
    if (!allowLoopback) {
      throw new Error("Host loopback bloqueado em modo de produção na API Pix.");
    }
    return parsed;
  }

  if (isIP(host) !== 0) {
    if (isPrivateOrBlockedIp(host, allowLoopback)) {
      throw new Error("Endereço IP interno/privado bloqueado por proteção anti-SSRF na API Pix.");
    }
    return parsed;
  }

  try {
    const records = await dns.lookup(host, { all: true });
    for (const rec of records) {
      if (isPrivateOrBlockedIp(rec.address, allowLoopback)) {
        throw new Error("DNS da API Pix resolveu para endereço interno/privado bloqueado.");
      }
    }
  } catch (err) {
    if (
      err instanceof Error &&
      err.message.includes("interno/privado bloqueado")
    ) {
      throw err;
    }
    if (!options.allowUnresolvedHostname) {
      throw new Error("Não foi possível resolver o DNS público da URL da API Pix.");
    }
  }
  return parsed;
}

export type PixApiProviderKind = "bcb_simulator" | "efi" | "inter" | "asaas" | "generic_bcb";

export interface DriverPixApiConfig extends DriverPixAccountConfig {
  provider: PixApiProviderKind;
  apiBaseUrl?: string;
  apiToken?: string;
}

export type DriverPixApiConfigResolver = (driverId: string) => DriverPixApiConfig | undefined;

interface SimulatedRefundEntry {
  refundId: string;
  endToEndId: string;
  amountCents: number;
  providerReference: string;
}

/**
 * Deterministic in-memory simulator of the official Banco Central Pix API v2
 * (PUT /v2/pix/{e2eid}/devolucao/{id}) for local development and automated security tests.
 * Supports idempotent refunds and simulated insufficient-funds failures.
 */
export class InMemoryBcbPixSimulator {
  private readonly refundsByKey = new Map<string, SimulatedRefundEntry>();
  private readonly insufficientFundsDrivers = new Set<string>();
  public refundCallsCount = 0;

  setDriverInsufficientFunds(driverId: string, insufficient: boolean): void {
    if (insufficient) this.insufficientFundsDrivers.add(driverId);
    else this.insufficientFundsDrivers.delete(driverId);
  }

  refund(cmd: PixRefundCommand): PixRefundResult {
    this.refundCallsCount += 1;
    const idempotencyKey = `${cmd.endToEndId}:${cmd.refundId}`;
    const existing = this.refundsByKey.get(idempotencyKey);
    if (existing) {
      return {
        ok: true,
        status: "refunded",
        refundId: existing.refundId,
        endToEndId: existing.endToEndId,
        refundedAmountCents: existing.amountCents,
        providerReference: existing.providerReference,
      };
    }

    if (this.insufficientFundsDrivers.has(cmd.providerDriverId)) {
      return {
        ok: false,
        code: "INSUFFICIENT_FUNDS",
        reason:
          "SALDO_INSUFICIENTE na conta Pix do motorista. Estorno marcado como pendente para reprocessamento automático.",
      };
    }

    const rtrId = `D${crypto.createHash("sha256").update(idempotencyKey).digest("hex").slice(0, 24).toUpperCase()}`;
    const entry: SimulatedRefundEntry = {
      refundId: cmd.refundId,
      endToEndId: cmd.endToEndId,
      amountCents: cmd.amountCents,
      providerReference: rtrId,
    };
    this.refundsByKey.set(idempotencyKey, entry);

    return {
      ok: true,
      status: "refunded",
      refundId: cmd.refundId,
      endToEndId: cmd.endToEndId,
      refundedAmountCents: cmd.amountCents,
      providerReference: rtrId,
    };
  }
}

/**
 * Dual-mode PaymentPort adapter:
 * - Mode A (pix_on_pickup / pix_direct): delegates to BrCodePixPaymentAdapter (R$ 0.00 fee, zero custody).
 * - Mode B (pix_api_prepaid): supports automatic BCB Pix refunds via PUT /v2/pix/{e2eid}/devolucao/{refundId}
 *   using the DRIVER'S OWN Pix API credentials (Efí / Inter / Asaas / BCB-compatible) or local BCB simulator.
 *   Platform never holds custody of passenger funds.
 */
export class BcbPixApiPaymentAdapter implements PaymentPort {
  private readonly brCodeAdapter: BrCodePixPaymentAdapter;
  readonly simulator: InMemoryBcbPixSimulator;
  private readonly customFetchImpl?: typeof fetch;
  private readonly timeoutMs: number;
  private readonly allowSimulatorFallback: boolean;

  constructor(
    private readonly resolvePixConfig: (driverId: string) => DriverPixAccountConfig | undefined,
    private readonly resolvePixApiConfig?: DriverPixApiConfigResolver,
    options: {
      simulator?: InMemoryBcbPixSimulator;
      fetchImpl?: typeof fetch;
      timeoutMs?: number;
      allowSimulatorFallback?: boolean;
    } = {},
  ) {
    this.brCodeAdapter = new BrCodePixPaymentAdapter(resolvePixConfig);
    this.simulator = options.simulator ?? new InMemoryBcbPixSimulator();
    this.customFetchImpl = options.fetchImpl;
    this.timeoutMs = options.timeoutMs ?? 6000;
    this.allowSimulatorFallback = options.allowSimulatorFallback ?? true;
  }

  async prepareSettlement(input: {
    bookingId: string;
    providerDriverId: string;
    grossFareCents: number;
    referralCreditCents: number;
    method: PaymentMethod;
  }): Promise<PaymentSettlementReceipt> {
    return this.brCodeAdapter.prepareSettlement(input);
  }

  async refundPixPayment(cmd: PixRefundCommand): Promise<PixRefundResult> {
    if (cmd.amountCents <= 0) {
      return {
        ok: false,
        code: "PROVIDER_ERROR",
        reason: "Valor de devolução deve ser maior que zero.",
      };
    }

    const apiCfg = this.resolvePixApiConfig?.(cmd.providerDriverId);

    // If driver configured an external BCB Pix API endpoint + token, invoke official BCB v2 refund endpoint
    if (apiCfg && apiCfg.provider !== "bcb_simulator" && apiCfg.apiBaseUrl && apiCfg.apiToken) {
      let safeBaseUrl: URL;
      try {
        safeBaseUrl = await assertSafePixApiBaseUrl(apiCfg.apiBaseUrl, {
          allowLoopback: this.allowSimulatorFallback,
          requireHttps: !this.allowSimulatorFallback,
        });
      } catch (err) {
        return {
          ok: false,
          code: "PROVIDER_ERROR",
          reason: err instanceof Error ? err.message : "URL da API Pix bloqueada por segurança.",
        };
      }

      const cleanPath = safeBaseUrl.pathname.replace(/\/+$/, "");
      // SEC-A4: Normalize/validate refundId against official BCB Pix v2 pattern ^[a-zA-Z0-9]{1,35}$
      const safeRefundId = cmd.refundId.replace(/[^a-zA-Z0-9]/g, "").slice(0, 35);
      if (!safeRefundId) {
        return {
          ok: false,
          code: "PROVIDER_ERROR",
          reason: "Identificador de devolução Pix inválido para o padrão BCB v2.",
        };
      }
      const url = `${safeBaseUrl.origin}${cleanPath}/v2/pix/${encodeURIComponent(cmd.endToEndId)}/devolucao/${encodeURIComponent(safeRefundId)}`;
      const outboundFetch =
        this.customFetchImpl ??
        createPinnedSafeFetch({
          allowLoopback: this.allowSimulatorFallback,
          timeoutMs: this.timeoutMs,
          requiredOrigin: safeBaseUrl.origin,
        });
      try {
        const res = await outboundFetch(url, {
          method: "PUT",
          redirect: "error",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${apiCfg.apiToken}`,
          },
          body: JSON.stringify({
            valor: (cmd.amountCents / 100).toFixed(2),
            natureza: "ORIGINAL",
            descricao: cmd.reason.slice(0, 140),
          }),
          signal: AbortSignal.timeout(this.timeoutMs),
        });

        const text = await res.text();
        if (!res.ok) {
          if (res.status === 422 || /SALDO_INSUFICIENTE|INSUFFICIENT/i.test(text)) {
            return {
              ok: false,
              code: "INSUFFICIENT_FUNDS",
              reason: `Saldo insuficiente na conta Pix do motorista (${res.status}).`,
            };
          }
          return {
            ok: false,
            code: "PROVIDER_ERROR",
            reason: `API Pix BCB retornou HTTP ${res.status} (resposta externa omitida por segurança).`,
          };
        }

        let parsed: { rtrId?: string; id?: string; status?: string; motivo?: string };
        try {
          parsed = JSON.parse(text) as { rtrId?: string; id?: string; status?: string; motivo?: string };
        } catch {
          return {
            ok: false,
            code: "PROVIDER_ERROR",
            reason: "API Pix BCB retornou resposta não-JSON inesperada — estorno mantido pendente para conferência.",
          };
        }

        const bcbStatus = typeof parsed.status === "string" ? parsed.status.toUpperCase() : undefined;
        if (bcbStatus === "NAO_REALIZADO" || bcbStatus === "REJEITADO") {
          return {
            ok: false,
            code: "PROVIDER_ERROR",
            reason: `API Pix BCB recusou a devolução (${bcbStatus}).`,
          };
        }
        if (bcbStatus === "EM_PROCESSAMENTO") {
          return {
            ok: false,
            code: "PROVIDER_ERROR",
            reason: "Devolução Pix ainda EM_PROCESSAMENTO no banco — reprocessar/confirmar em instantes.",
          };
        }

        const rtrId = parsed.rtrId ?? parsed.id ?? cmd.refundId;

        return {
          ok: true,
          status: "refunded",
          refundId: cmd.refundId,
          endToEndId: cmd.endToEndId,
          refundedAmountCents: cmd.amountCents,
          providerReference: rtrId,
        };
      } catch (err) {
        return {
          ok: false,
          code: "PROVIDER_ERROR",
          reason: err instanceof Error ? err.message : String(err),
        };
      }
    }

    if (!this.allowSimulatorFallback) {
      return {
        ok: false,
        code: "PROVIDER_NOT_CONFIGURED",
        reason:
          "API Pix bancária externa não configurada pelo motorista — estorno automático indisponível em modo real (marcado como pendente para devolução manual ou após configurar API Pix).",
      };
    }

    // Default local BCB Pix simulator (for tests and local pilot validation without external bank credentials)
    return this.simulator.refund(cmd);
  }
}
