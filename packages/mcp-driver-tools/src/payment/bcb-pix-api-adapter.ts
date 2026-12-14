import crypto from "node:crypto";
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
      const base = apiCfg.apiBaseUrl.replace(/\/+$/, "");
      const url = `${base}/v2/pix/${encodeURIComponent(cmd.endToEndId)}/devolucao/${encodeURIComponent(cmd.refundId)}`;
      try {
        const res = await this.fetchImpl(url, {
          method: "PUT",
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
            reason: `API Pix BCB retornou HTTP ${res.status}: ${text.slice(0, 180)}`,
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
