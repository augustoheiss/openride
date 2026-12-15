import crypto from "node:crypto";
import dns from "node:dns/promises";
import { isIP } from "node:net";
import {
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
  "::",
  "::0",
]);

function isPrivateOrBlockedIp(ip: string, allowLoopback: boolean): boolean {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, "");
  const ver = isIP(lower);
  if (ver === 4) {
    if (lower.startsWith("0.") || lower.startsWith("169.254.")) return true;
    if (lower.startsWith("127.")) return !allowLoopback;
    if (
      lower.startsWith("10.") ||
      lower.startsWith("192.168.") ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(lower) ||
      /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(lower)
    ) {
      return true;
    }
    return false;
  }
  if (ver === 6) {
    if (lower === "::1" || lower === "0:0:0:0:0:0:0:1") return !allowLoopback;
    if (
      lower === "::" ||
      lower === "::0" ||
      lower.startsWith("fe80:") ||
      /^fe[89ab][0-9a-f]:/.test(lower) ||
      /^f[cd][0-9a-f]{2}:/.test(lower)
    ) {
      return true;
    }
    const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(lower)?.[1];
    if (mapped) return isPrivateOrBlockedIp(mapped, allowLoopback);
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

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (BLOCKED_PIX_HOSTS.has(host)) {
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
  private readonly fetchImpl: typeof fetch;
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
    this.fetchImpl = options.fetchImpl ?? fetch;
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
      try {
        await assertSafePixApiBaseUrl(apiCfg.apiBaseUrl, {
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

      const base = apiCfg.apiBaseUrl.replace(/\/+$/, "");
      const url = `${base}/v2/pix/${encodeURIComponent(cmd.endToEndId)}/devolucao/${encodeURIComponent(cmd.refundId)}`;
      try {
        const res = await this.fetchImpl(url, {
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

        let rtrId = cmd.refundId;
        try {
          const parsed = JSON.parse(text) as { rtrId?: string; id?: string };
          rtrId = parsed.rtrId ?? parsed.id ?? cmd.refundId;
        } catch {
          // non-JSON 200 fallback
        }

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
