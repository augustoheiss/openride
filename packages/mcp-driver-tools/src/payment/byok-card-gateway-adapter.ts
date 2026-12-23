import crypto from "node:crypto";
import { createPinnedSafeFetch } from "@openride/protocol";

export type ByokCardGatewayProvider = "stripe" | "mercadopago" | "byok_simulator";

export interface DriverByokCardGatewayConfig {
  provider: ByokCardGatewayProvider;
  secretKey?: string;
  webhookSecret?: string;
  enabled: boolean;
}

export type DriverByokCardGatewayResolver = (
  driverId: string,
) => DriverByokCardGatewayConfig | undefined;

export interface CreateByokPreAuthInput {
  driverId: string;
  bookingId: string;
  amountCents: number;
  description: string;
  successUrl: string;
  cancelUrl: string;
  idempotencyKey: string;
}

export type CreateByokPreAuthResult =
  | {
      ok: true;
      provider: ByokCardGatewayProvider;
      externalPaymentId: string;
      checkoutUrl: string;
      initialStatus: "preauth_pending" | "preauth_held";
    }
  | {
      ok: false;
      code: "GATEWAY_NOT_CONFIGURED" | "PROVIDER_ERROR";
      reason: string;
    };

export interface CaptureByokPreAuthInput {
  driverId: string;
  bookingId: string;
  externalPaymentId: string;
  captureAmountCents: number;
  idempotencyKey: string;
}

export type CaptureByokPreAuthResult =
  | {
      ok: true;
      provider: ByokCardGatewayProvider;
      externalPaymentId: string;
      capturedAmountCents: number;
      providerReference: string;
    }
  | {
      ok: false;
      code: "GATEWAY_NOT_CONFIGURED" | "INVALID_STATE" | "PROVIDER_ERROR";
      reason: string;
    };

export interface VoidByokPreAuthInput {
  driverId: string;
  bookingId: string;
  externalPaymentId: string;
  idempotencyKey: string;
}

export type VoidByokPreAuthResult =
  | {
      ok: true;
      provider: ByokCardGatewayProvider;
      externalPaymentId: string;
      providerReference: string;
    }
  | {
      ok: false;
      code: "GATEWAY_NOT_CONFIGURED" | "INVALID_STATE" | "PROVIDER_ERROR";
      reason: string;
    };

export interface RefundCapturedByokInput {
  driverId: string;
  bookingId: string;
  externalPaymentId: string;
  refundAmountCents: number;
  reason?: string;
  idempotencyKey: string;
}

export type RefundCapturedByokResult =
  | {
      ok: true;
      provider: ByokCardGatewayProvider;
      externalPaymentId: string;
      refundedAmountCents: number;
      providerReference: string;
    }
  | {
      ok: false;
      code: "GATEWAY_NOT_CONFIGURED" | "INVALID_STATE" | "PROVIDER_ERROR";
      reason: string;
    };

export type FetchMercadoPagoPaymentResult =
  | {
      ok: true;
      id: string;
      status: string;
      currencyId: string;
      transactionAmountCents: number;
      externalReference?: string;
      metadataDriverId?: string;
      metadataBookingId?: string;
    }
  | {
      ok: false;
      code: "GATEWAY_NOT_CONFIGURED" | "PROVIDER_ERROR";
      reason: string;
    };

// Hardcoded official API bases (RT-29-4: drivers NEVER supply arbitrary gateway hosts -> zero SSRF)
const STRIPE_API_BASE = "https://api.stripe.com/v1";
const MERCADOPAGO_API_BASE = "https://api.mercadopago.com";

export const BYOK_WEBHOOK_REPLAY_TOLERANCE_SECONDS = 300;

function timingSafeHexEqual(aHex: string, bHex: string): boolean {
  const a = Buffer.from(aHex.trim().toLowerCase(), "utf-8");
  const b = Buffer.from(bHex.trim().toLowerCase(), "utf-8");
  if (a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Verifies Stripe official `Stripe-Signature` header (`t=<unix>,v1=<hmac_sha256_hex>`)
 * using the driver's OWN webhook signing secret and a strict 5-minute replay window.
 */
export function verifyStripeWebhookSignature(
  rawBody: Buffer,
  sigHeader: string | undefined,
  webhookSecret: string,
  nowSec: number = Math.floor(Date.now() / 1000),
): { ok: true; timestampSec: number } | { ok: false; reason: string } {
  if (!sigHeader || !webhookSecret) {
    return { ok: false, reason: "Assinatura Stripe-Signature ou segredo ausente." };
  }
  const parts = sigHeader.split(",").map((p) => p.trim());
  let tsStr = "";
  const v1Sigs: string[] = [];
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k === "t") tsStr = v;
    else if (k === "v1") v1Sigs.push(v);
  }
  if (!/^\d{9,12}$/.test(tsStr) || v1Sigs.length === 0) {
    return { ok: false, reason: "Formato de Stripe-Signature inválido." };
  }
  const ts = Number(tsStr);
  if (Math.abs(nowSec - ts) > BYOK_WEBHOOK_REPLAY_TOLERANCE_SECONDS) {
    return { ok: false, reason: "Webhook Stripe fora da janela anti-replay (5 min)." };
  }
  const signedPayload = `${tsStr}.${rawBody.toString("utf-8")}`;
  const expected = crypto
    .createHmac("sha256", webhookSecret)
    .update(signedPayload, "utf-8")
    .digest("hex");
  const matched = v1Sigs.some((sig) => timingSafeHexEqual(sig, expected));
  if (!matched) {
    return { ok: false, reason: "Assinatura HMAC Stripe inválida para este motorista." };
  }
  return { ok: true, timestampSec: ts };
}

/**
 * Verifies Mercado Pago official `x-signature` (`ts=<unix>,v1=<hmac_sha256_hex>`)
 * over the canonical manifest `id:${dataId};request-id:${xRequestId};ts:${ts};`
 * using the driver's OWN webhook signing secret and a strict 5-minute replay window.
 */
export function verifyMercadoPagoWebhookSignature(input: {
  xSignature: string | undefined;
  xRequestId: string | undefined;
  dataId: string | undefined;
  webhookSecret: string;
  nowSec?: number;
}): { ok: true; timestampSec: number } | { ok: false; reason: string } {
  const { xSignature, xRequestId, dataId, webhookSecret } = input;
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  if (!xSignature || !xRequestId || !dataId || !webhookSecret) {
    return { ok: false, reason: "Cabeçalhos x-signature/x-request-id/data.id ou segredo ausentes." };
  }
  let tsStr = "";
  let v1 = "";
  for (const part of xSignature.split(",")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k === "ts") tsStr = v;
    else if (k === "v1") v1 = v;
  }
  if (!/^\d{9,12}$/.test(tsStr) || !v1) {
    return { ok: false, reason: "Formato de x-signature Mercado Pago inválido." };
  }
  const ts = Number(tsStr);
  if (Math.abs(nowSec - ts) > BYOK_WEBHOOK_REPLAY_TOLERANCE_SECONDS) {
    return { ok: false, reason: "Webhook Mercado Pago fora da janela anti-replay (5 min)." };
  }
  const manifest = `id:${dataId.toLowerCase()};request-id:${xRequestId};ts:${tsStr};`;
  const expected = crypto
    .createHmac("sha256", webhookSecret)
    .update(manifest, "utf-8")
    .digest("hex");
  if (!timingSafeHexEqual(v1, expected)) {
    return { ok: false, reason: "Assinatura HMAC Mercado Pago inválida para este motorista." };
  }
  return { ok: true, timestampSec: ts };
}

interface SimulatedPreAuthRecord {
  driverId: string;
  bookingId: string;
  externalPaymentId: string;
  amountCents: number;
  capturedCents: number;
  refundedCents: number;
  status: "preauth_pending" | "preauth_held" | "captured" | "voided" | "refunded";
  checkoutUrl: string;
}

/**
 * Deterministic in-memory Hold -> Capture / Void / Refund simulator for local development and security tests.
 * Enforces strict single-terminal state machine (cannot capture after void, cannot void after capture).
 */
export class InMemoryByokCardSimulator {
  private readonly records = new Map<string, SimulatedPreAuthRecord>();
  public createCalls = 0;
  public captureCalls = 0;
  public voidCalls = 0;
  public refundCalls = 0;

  createPreAuth(input: CreateByokPreAuthInput): CreateByokPreAuthResult {
    this.createCalls += 1;
    const existing = this.records.get(input.bookingId);
    if (existing) {
      return {
        ok: true,
        provider: "byok_simulator",
        externalPaymentId: existing.externalPaymentId,
        checkoutUrl: existing.checkoutUrl,
        initialStatus: existing.status === "preauth_held" ? "preauth_held" : "preauth_pending",
      };
    }
    const extId = `pi_sim_${crypto.createHash("sha256").update(`${input.driverId}:${input.bookingId}`).digest("hex").slice(0, 18)}`;
    const checkoutUrl = `https://checkout.stripe.com/c/pay/${extId}`;
    this.records.set(input.bookingId, {
      driverId: input.driverId,
      bookingId: input.bookingId,
      externalPaymentId: extId,
      amountCents: input.amountCents,
      capturedCents: 0,
      refundedCents: 0,
      status: "preauth_pending",
      checkoutUrl,
    });
    return {
      ok: true,
      provider: "byok_simulator",
      externalPaymentId: extId,
      checkoutUrl,
      initialStatus: "preauth_pending",
    };
  }

  markHeld(externalPaymentId: string): SimulatedPreAuthRecord | null {
    for (const rec of this.records.values()) {
      if (rec.externalPaymentId === externalPaymentId) {
        if (rec.status === "preauth_pending") {
          rec.status = "preauth_held";
        }
        return rec;
      }
    }
    return null;
  }

  capture(input: CaptureByokPreAuthInput): CaptureByokPreAuthResult {
    this.captureCalls += 1;
    const rec = [...this.records.values()].find(
      (r) => r.externalPaymentId === input.externalPaymentId && r.driverId === input.driverId,
    );
    if (!rec) {
      return { ok: false, code: "INVALID_STATE", reason: "Pré-autorização não encontrada no simulador." };
    }
    if (rec.status === "captured") {
      return {
        ok: true,
        provider: "byok_simulator",
        externalPaymentId: rec.externalPaymentId,
        capturedAmountCents: rec.capturedCents,
        providerReference: `ch_sim_${rec.externalPaymentId.slice(-10)}`,
      };
    }
    if (rec.status !== "preauth_held") {
      return {
        ok: false,
        code: "INVALID_STATE",
        reason: `Captura bloqueada: pré-autorização está em estado '${rec.status}'.`,
      };
    }
    const capped = Math.min(rec.amountCents, Math.max(1, Math.round(input.captureAmountCents)));
    rec.capturedCents = capped;
    rec.status = "captured";
    return {
      ok: true,
      provider: "byok_simulator",
      externalPaymentId: rec.externalPaymentId,
      capturedAmountCents: capped,
      providerReference: `ch_sim_${rec.externalPaymentId.slice(-10)}`,
    };
  }

  voidHold(input: VoidByokPreAuthInput): VoidByokPreAuthResult {
    this.voidCalls += 1;
    const rec = [...this.records.values()].find(
      (r) => r.externalPaymentId === input.externalPaymentId && r.driverId === input.driverId,
    );
    if (!rec) {
      return { ok: false, code: "INVALID_STATE", reason: "Pré-autorização não encontrada no simulador." };
    }
    if (rec.status === "voided") {
      return {
        ok: true,
        provider: "byok_simulator",
        externalPaymentId: rec.externalPaymentId,
        providerReference: `void_sim_${rec.externalPaymentId.slice(-10)}`,
      };
    }
    if (rec.status === "captured" || rec.status === "refunded") {
      return {
        ok: false,
        code: "INVALID_STATE",
        reason: "Liberação (void) bloqueada: cobrança já foi capturada.",
      };
    }
    rec.status = "voided";
    return {
      ok: true,
      provider: "byok_simulator",
      externalPaymentId: rec.externalPaymentId,
      providerReference: `void_sim_${rec.externalPaymentId.slice(-10)}`,
    };
  }

  refundCaptured(input: RefundCapturedByokInput): RefundCapturedByokResult {
    this.refundCalls += 1;
    const rec = [...this.records.values()].find(
      (r) => r.externalPaymentId === input.externalPaymentId && r.driverId === input.driverId,
    );
    if (!rec) {
      return { ok: false, code: "INVALID_STATE", reason: "Cobrança BYOK não encontrada no simulador." };
    }
    if (rec.status === "refunded") {
      return {
        ok: true,
        provider: "byok_simulator",
        externalPaymentId: rec.externalPaymentId,
        refundedAmountCents: rec.refundedCents,
        providerReference: `re_sim_${rec.externalPaymentId.slice(-10)}`,
      };
    }
    if (rec.status !== "captured") {
      return {
        ok: false,
        code: "INVALID_STATE",
        reason: `Estorno bloqueado: pagamento está em estado '${rec.status}'.`,
      };
    }
    const capped = Math.min(rec.capturedCents || rec.amountCents, Math.max(1, Math.round(input.refundAmountCents)));
    rec.refundedCents = capped;
    rec.status = "refunded";
    return {
      ok: true,
      provider: "byok_simulator",
      externalPaymentId: rec.externalPaymentId,
      refundedAmountCents: capped,
      providerReference: `re_sim_${rec.externalPaymentId.slice(-10)}`,
    };
  }

  getByBooking(bookingId: string): SimulatedPreAuthRecord | undefined {
    return this.records.get(bookingId);
  }
}

/**
 * BYOK Card / Google Pay / Apple Pay Pre-Authorization Adapter (Hold -> Capture / Void).
 *
 * Security & Zero-Intermediation invariants:
 * - Always authenticates with the DRIVER'S OWN secret key (zero platform account, zero application_fee).
 * - Uses hardcoded official Stripe / Mercado Pago HTTPS API endpoints via createPinnedSafeFetch (zero SSRF).
 * - Never falls back to simulator in real production mode (`allowSimulatorFallback: false`).
 */
export class ByokCardGatewayAdapter {
  readonly simulator: InMemoryByokCardSimulator;
  private readonly customFetchImpl?: typeof fetch;
  private readonly timeoutMs: number;
  private readonly allowSimulatorFallback: boolean;

  constructor(
    private readonly resolveConfig: DriverByokCardGatewayResolver,
    options: {
      simulator?: InMemoryByokCardSimulator;
      fetchImpl?: typeof fetch;
      timeoutMs?: number;
      allowSimulatorFallback?: boolean;
    } = {},
  ) {
    this.simulator = options.simulator ?? new InMemoryByokCardSimulator();
    this.customFetchImpl = options.fetchImpl;
    this.timeoutMs = options.timeoutMs ?? 8000;
    this.allowSimulatorFallback = options.allowSimulatorFallback ?? false;
  }

  private getFetch(): typeof fetch {
    if (this.customFetchImpl) return this.customFetchImpl;
    return createPinnedSafeFetch({ allowLoopback: false, timeoutMs: this.timeoutMs });
  }

  async createPreAuthCheckout(input: CreateByokPreAuthInput): Promise<CreateByokPreAuthResult> {
    const cfg = this.resolveConfig(input.driverId);
    if (!cfg || !cfg.enabled) {
      return {
        ok: false,
        code: "GATEWAY_NOT_CONFIGURED",
        reason: "Este motorista não ativou pré-autorização de cartão/Google Pay (BYOK).",
      };
    }
    if (cfg.provider === "byok_simulator") {
      if (!this.allowSimulatorFallback) {
        return {
          ok: false,
          code: "GATEWAY_NOT_CONFIGURED",
          reason: "Simulador BYOK desativado em modo real. Configure Stripe ou Mercado Pago próprio.",
        };
      }
      return this.simulator.createPreAuth(input);
    }
    if (!cfg.secretKey) {
      return {
        ok: false,
        code: "GATEWAY_NOT_CONFIGURED",
        reason: "Credencial do gateway próprio do motorista não configurada.",
      };
    }

    const fetchFn = this.getFetch();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      if (cfg.provider === "stripe") {
        // Stripe Checkout Session in manual capture mode (Google Pay + Apple Pay + Card enabled on driver's account; 0 platform fee)
        const form = new URLSearchParams();
        form.set("mode", "payment");
        form.set("success_url", input.successUrl);
        form.set("cancel_url", input.cancelUrl);
        form.set("client_reference_id", input.bookingId);
        form.set("payment_intent_data[capture_method]", "manual");
        form.set("payment_intent_data[metadata][openride_booking_id]", input.bookingId);
        form.set("payment_intent_data[metadata][openride_driver_id]", input.driverId);
        form.set("line_items[0][quantity]", "1");
        form.set("line_items[0][price_data][currency]", "brl");
        form.set("line_items[0][price_data][unit_amount]", String(input.amountCents));
        form.set("line_items[0][price_data][product_data][name]", input.description.slice(0, 120));

        const res = await fetchFn(`${STRIPE_API_BASE}/checkout/sessions`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${cfg.secretKey}`,
            "Content-Type": "application/x-www-form-urlencoded",
            "Idempotency-Key": `openride:preauth:${input.idempotencyKey}`.slice(0, 120),
          },
          body: form.toString(),
          signal: controller.signal,
          redirect: "error",
        });
        const data = (await res.json().catch(() => ({}))) as {
          id?: string;
          url?: string;
          payment_intent?: string;
          error?: { message?: string };
        };
        if (!res.ok || !data.url || (!data.payment_intent && !data.id)) {
          return {
            ok: false,
            code: "PROVIDER_ERROR",
            reason: `Stripe rejeitou pré-autorização (HTTP ${res.status}): ${data.error?.message || "erro desconhecido"}.`,
          };
        }
        return {
          ok: true,
          provider: "stripe",
          externalPaymentId: String(data.payment_intent || data.id),
          checkoutUrl: data.url,
          initialStatus: "preauth_pending",
        };
      }

      // Mercado Pago Checkout Preference on driver's own account (zero marketplace_fee!)
      const res = await fetchFn(`${MERCADOPAGO_API_BASE}/checkout/preferences`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${cfg.secretKey}`,
          "Content-Type": "application/json",
          "X-Idempotency-Key": `openride:preauth:${input.idempotencyKey}`.slice(0, 120),
        },
        body: JSON.stringify({
          external_reference: input.bookingId,
          items: [
            {
              id: input.bookingId,
              title: input.description.slice(0, 120),
              quantity: 1,
              currency_id: "BRL",
              unit_price: Number((input.amountCents / 100).toFixed(2)),
            },
          ],
          back_urls: {
            success: input.successUrl,
            failure: input.cancelUrl,
            pending: input.successUrl,
          },
          auto_return: "approved",
          binary_mode: false,
          metadata: {
            openride_booking_id: input.bookingId,
            openride_driver_id: input.driverId,
            preauth_mode: "manual",
          },
        }),
        signal: controller.signal,
        redirect: "error",
      });
      const data = (await res.json().catch(() => ({}))) as {
        id?: string;
        init_point?: string;
        message?: string;
      };
      if (!res.ok || !data.id || !data.init_point) {
        return {
          ok: false,
          code: "PROVIDER_ERROR",
          reason: `Mercado Pago rejeitou criação do checkout (HTTP ${res.status}): ${data.message || "erro desconhecido"}.`,
        };
      }
      return {
        ok: true,
        provider: "mercadopago",
        externalPaymentId: data.id,
        checkoutUrl: data.init_point,
        initialStatus: "preauth_pending",
      };
    } catch (err) {
      return {
        ok: false,
        code: "PROVIDER_ERROR",
        reason: `Falha de rede no gateway BYOK: ${err instanceof Error ? err.message : String(err)}`,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async capturePreAuth(input: CaptureByokPreAuthInput): Promise<CaptureByokPreAuthResult> {
    const cfg = this.resolveConfig(input.driverId);
    if (!cfg || !cfg.enabled) {
      return {
        ok: false,
        code: "GATEWAY_NOT_CONFIGURED",
        reason: "Gateway BYOK não configurado para este motorista.",
      };
    }
    if (cfg.provider === "byok_simulator") {
      if (!this.allowSimulatorFallback) {
        return {
          ok: false,
          code: "GATEWAY_NOT_CONFIGURED",
          reason: "Simulador BYOK desativado em modo real.",
        };
      }
      return this.simulator.capture(input);
    }
    if (!cfg.secretKey) {
      return {
        ok: false,
        code: "GATEWAY_NOT_CONFIGURED",
        reason: "Credencial do gateway BYOK ausente.",
      };
    }

    const fetchFn = this.getFetch();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      if (cfg.provider === "stripe") {
        const form = new URLSearchParams();
        form.set("amount_to_capture", String(Math.max(1, Math.round(input.captureAmountCents))));
        const res = await fetchFn(
          `${STRIPE_API_BASE}/payment_intents/${encodeURIComponent(input.externalPaymentId)}/capture`,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${cfg.secretKey}`,
              "Content-Type": "application/x-www-form-urlencoded",
              "Idempotency-Key": `openride:capture:${input.idempotencyKey}`.slice(0, 120),
            },
            body: form.toString(),
            signal: controller.signal,
            redirect: "error",
          },
        );
        const data = (await res.json().catch(() => ({}))) as {
          id?: string;
          amount_received?: number;
          error?: { message?: string };
        };
        if (!res.ok) {
          return {
            ok: false,
            code: "PROVIDER_ERROR",
            reason: `Stripe recusou captura (HTTP ${res.status}): ${data.error?.message || "erro"}.`,
          };
        }
        return {
          ok: true,
          provider: "stripe",
          externalPaymentId: input.externalPaymentId,
          capturedAmountCents: Number(data.amount_received ?? input.captureAmountCents),
          providerReference: String(data.id || input.externalPaymentId),
        };
      }

      // Mercado Pago capture on driver's own account
      const res = await fetchFn(
        `${MERCADOPAGO_API_BASE}/v1/payments/${encodeURIComponent(input.externalPaymentId)}`,
        {
          method: "PUT",
          headers: {
            Authorization: `Bearer ${cfg.secretKey}`,
            "Content-Type": "application/json",
            "X-Idempotency-Key": `openride:capture:${input.idempotencyKey}`.slice(0, 120),
          },
          body: JSON.stringify({
            capture: true,
            transaction_amount: Number((input.captureAmountCents / 100).toFixed(2)),
          }),
          signal: controller.signal,
          redirect: "error",
        },
      );
      const data = (await res.json().catch(() => ({}))) as { id?: string | number; message?: string };
      if (!res.ok) {
        return {
          ok: false,
          code: "PROVIDER_ERROR",
          reason: `Mercado Pago recusou captura (HTTP ${res.status}): ${data.message || "erro"}.`,
        };
      }
      return {
        ok: true,
        provider: "mercadopago",
        externalPaymentId: input.externalPaymentId,
        capturedAmountCents: input.captureAmountCents,
        providerReference: String(data.id ?? input.externalPaymentId),
      };
    } catch (err) {
      return {
        ok: false,
        code: "PROVIDER_ERROR",
        reason: `Falha de rede ao capturar pré-autorização: ${err instanceof Error ? err.message : String(err)}`,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async voidPreAuth(input: VoidByokPreAuthInput): Promise<VoidByokPreAuthResult> {
    const cfg = this.resolveConfig(input.driverId);
    if (!cfg || !cfg.enabled) {
      return {
        ok: false,
        code: "GATEWAY_NOT_CONFIGURED",
        reason: "Gateway BYOK não configurado para este motorista.",
      };
    }
    if (cfg.provider === "byok_simulator") {
      if (!this.allowSimulatorFallback) {
        return {
          ok: false,
          code: "GATEWAY_NOT_CONFIGURED",
          reason: "Simulador BYOK desativado em modo real.",
        };
      }
      return this.simulator.voidHold(input);
    }
    if (!cfg.secretKey) {
      return {
        ok: false,
        code: "GATEWAY_NOT_CONFIGURED",
        reason: "Credencial do gateway BYOK ausente.",
      };
    }

    const fetchFn = this.getFetch();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      if (cfg.provider === "stripe") {
        // Expire uncompleted Checkout Sessions (cs_*) cleanly; cancel PaymentIntents (pi_*) otherwise
        const isCheckoutSession = input.externalPaymentId.startsWith("cs_");
        const endpoint = isCheckoutSession
          ? `${STRIPE_API_BASE}/checkout/sessions/${encodeURIComponent(input.externalPaymentId)}/expire`
          : `${STRIPE_API_BASE}/payment_intents/${encodeURIComponent(input.externalPaymentId)}/cancel`;
        const res = await fetchFn(endpoint, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${cfg.secretKey}`,
            "Content-Type": "application/x-www-form-urlencoded",
            "Idempotency-Key": `openride:void:${input.idempotencyKey}`.slice(0, 120),
          },
          body: isCheckoutSession ? "" : "cancellation_reason=requested_by_customer",
          signal: controller.signal,
          redirect: "error",
        });
        const data = (await res.json().catch(() => ({}))) as { id?: string; error?: { message?: string } };
        if (!res.ok) {
          return {
            ok: false,
            code: "PROVIDER_ERROR",
            reason: `Stripe recusou liberação (HTTP ${res.status}): ${data.error?.message || "erro"}.`,
          };
        }
        return {
          ok: true,
          provider: "stripe",
          externalPaymentId: input.externalPaymentId,
          providerReference: String(data.id || input.externalPaymentId),
        };
      }

      // Mercado Pago cancel/void authorized hold
      const res = await fetchFn(
        `${MERCADOPAGO_API_BASE}/v1/payments/${encodeURIComponent(input.externalPaymentId)}`,
        {
          method: "PUT",
          headers: {
            Authorization: `Bearer ${cfg.secretKey}`,
            "Content-Type": "application/json",
            "X-Idempotency-Key": `openride:void:${input.idempotencyKey}`.slice(0, 120),
          },
          body: JSON.stringify({ status: "cancelled" }),
          signal: controller.signal,
          redirect: "error",
        },
      );
      const data = (await res.json().catch(() => ({}))) as { id?: string | number; message?: string };
      if (!res.ok) {
        return {
          ok: false,
          code: "PROVIDER_ERROR",
          reason: `Mercado Pago recusou liberação (HTTP ${res.status}): ${data.message || "erro"}.`,
        };
      }
      return {
        ok: true,
        provider: "mercadopago",
        externalPaymentId: input.externalPaymentId,
        providerReference: String(data.id ?? input.externalPaymentId),
      };
    } catch (err) {
      return {
        ok: false,
        code: "PROVIDER_ERROR",
        reason: `Falha de rede ao liberar pré-autorização: ${err instanceof Error ? err.message : String(err)}`,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Refunds an already-captured BYOK card payment on the driver's OWN Stripe / Mercado Pago account
   * (e.g. when a driver cancels/interrupts a ride after boarding PIN capture).
   */
  async refundCapturedPayment(input: RefundCapturedByokInput): Promise<RefundCapturedByokResult> {
    if (!Number.isSafeInteger(input.refundAmountCents) || input.refundAmountCents <= 0) {
      return {
        ok: false,
        code: "INVALID_STATE",
        reason: "Valor de estorno BYOK deve ser inteiro positivo em centavos.",
      };
    }
    const cfg = this.resolveConfig(input.driverId);
    if (!cfg || !cfg.enabled) {
      return {
        ok: false,
        code: "GATEWAY_NOT_CONFIGURED",
        reason: "Gateway BYOK não configurado para este motorista.",
      };
    }
    if (cfg.provider === "byok_simulator") {
      if (!this.allowSimulatorFallback) {
        return {
          ok: false,
          code: "GATEWAY_NOT_CONFIGURED",
          reason: "Simulador BYOK desativado em modo real.",
        };
      }
      return this.simulator.refundCaptured(input);
    }
    if (!cfg.secretKey) {
      return {
        ok: false,
        code: "GATEWAY_NOT_CONFIGURED",
        reason: "Credencial do gateway BYOK ausente.",
      };
    }

    const fetchFn = this.getFetch();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      if (cfg.provider === "stripe") {
        const form = new URLSearchParams();
        form.set("payment_intent", input.externalPaymentId);
        form.set("amount", String(Math.round(input.refundAmountCents)));
        form.set("reason", "requested_by_customer");
        const res = await fetchFn(`${STRIPE_API_BASE}/refunds`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${cfg.secretKey}`,
            "Content-Type": "application/x-www-form-urlencoded",
            "Idempotency-Key": `openride:refund:${input.idempotencyKey}`.slice(0, 120),
          },
          body: form.toString(),
          signal: controller.signal,
          redirect: "error",
        });
        const data = (await res.json().catch(() => ({}))) as {
          id?: string;
          amount?: number;
          error?: { message?: string };
        };
        if (!res.ok) {
          return {
            ok: false,
            code: "PROVIDER_ERROR",
            reason: `Stripe recusou estorno (HTTP ${res.status}): ${data.error?.message || "erro"}.`,
          };
        }
        return {
          ok: true,
          provider: "stripe",
          externalPaymentId: input.externalPaymentId,
          refundedAmountCents: Number(data.amount ?? input.refundAmountCents),
          providerReference: String(data.id || input.externalPaymentId),
        };
      }

      const res = await fetchFn(
        `${MERCADOPAGO_API_BASE}/v1/payments/${encodeURIComponent(input.externalPaymentId)}/refunds`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${cfg.secretKey}`,
            "Content-Type": "application/json",
            "X-Idempotency-Key": `openride:refund:${input.idempotencyKey}`.slice(0, 120),
          },
          body: JSON.stringify({
            amount: Number((input.refundAmountCents / 100).toFixed(2)),
          }),
          signal: controller.signal,
          redirect: "error",
        },
      );
      const data = (await res.json().catch(() => ({}))) as { id?: string | number; message?: string };
      if (!res.ok) {
        return {
          ok: false,
          code: "PROVIDER_ERROR",
          reason: `Mercado Pago recusou estorno (HTTP ${res.status}): ${data.message || "erro"}.`,
        };
      }
      return {
        ok: true,
        provider: "mercadopago",
        externalPaymentId: input.externalPaymentId,
        refundedAmountCents: input.refundAmountCents,
        providerReference: String(data.id ?? input.externalPaymentId),
      };
    } catch (err) {
      return {
        ok: false,
        code: "PROVIDER_ERROR",
        reason: `Falha de rede ao estornar pagamento BYOK: ${err instanceof Error ? err.message : String(err)}`,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Authoritatively fetches a Mercado Pago payment directly from api.mercadopago.com using the driver's
   * encrypted access token. Required because Mercado Pago's `x-signature` header signs ONLY
   * `id`, `request-id` and `ts` — NOT the JSON webhook body (prevents body-tampering attacks!).
   */
  async fetchMercadoPagoPayment(
    driverId: string,
    paymentId: string,
  ): Promise<FetchMercadoPagoPaymentResult> {
    const cleanId = paymentId.trim();
    if (!/^[A-Za-z0-9_-]{4,64}$/.test(cleanId)) {
      return { ok: false, code: "PROVIDER_ERROR", reason: "Identificador de pagamento Mercado Pago inválido." };
    }
    const cfg = this.resolveConfig(driverId);
    if (!cfg || !cfg.enabled || cfg.provider !== "mercadopago" || !cfg.secretKey) {
      return {
        ok: false,
        code: "GATEWAY_NOT_CONFIGURED",
        reason: "Gateway Mercado Pago não configurado para este motorista.",
      };
    }

    const fetchFn = this.getFetch();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetchFn(
        `${MERCADOPAGO_API_BASE}/v1/payments/${encodeURIComponent(cleanId)}`,
        {
          method: "GET",
          headers: {
            Authorization: `Bearer ${cfg.secretKey}`,
            Accept: "application/json",
          },
          signal: controller.signal,
          redirect: "error",
        },
      );
      const data = (await res.json().catch(() => ({}))) as {
        id?: string | number;
        status?: string;
        currency_id?: string;
        transaction_amount?: number;
        external_reference?: string;
        metadata?: Record<string, unknown>;
        message?: string;
      };
      if (!res.ok || data.id === undefined || !data.status) {
        return {
          ok: false,
          code: "PROVIDER_ERROR",
          reason: `Mercado Pago não confirmou pagamento '${cleanId}' (HTTP ${res.status}): ${data.message || "indisponível"}.`,
        };
      }
      const amt = Number(data.transaction_amount ?? 0);
      return {
        ok: true,
        id: String(data.id),
        status: String(data.status).toLowerCase(),
        currencyId: String(data.currency_id ?? "").toUpperCase(),
        transactionAmountCents: Number.isFinite(amt) ? Math.round(amt * 100) : 0,
        externalReference:
          typeof data.external_reference === "string" ? data.external_reference.trim() : undefined,
        metadataDriverId:
          data.metadata?.openride_driver_id !== undefined
            ? String(data.metadata.openride_driver_id).trim()
            : undefined,
        metadataBookingId:
          data.metadata?.openride_booking_id !== undefined
            ? String(data.metadata.openride_booking_id).trim()
            : undefined,
      };
    } catch (err) {
      return {
        ok: false,
        code: "PROVIDER_ERROR",
        reason: `Falha ao verificar pagamento Mercado Pago: ${err instanceof Error ? err.message : String(err)}`,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
