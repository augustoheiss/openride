import fs from "node:fs";
import path from "node:path";
import express from "express";
import { rateLimit } from "express-rate-limit";
import { loadDriverPolicyFromFile, saveDriverPolicyAtomic, type RunningDriverAgentServer } from "@openride/agents";
import {
  DriverPolicySchema,
  SAFE_IDENTIFIER_RE,
  centsToBrl,
  resolveDriverAcceptedPaymentMethods,
  type PaymentMethod,
} from "@openride/protocol";
import {
  ByokCardGatewayAdapter,
  verifyMercadoPagoWebhookSignature,
  verifyStripeWebhookSignature,
  type ByokCardGatewayProvider,
} from "@openride/mcp-driver-tools";
import type { AuthenticatedDriver, DriverAuthService } from "../driver-auth.js";
import type { DriverAgentMultiplexer } from "../driver-multiplexer.js";
import type { LiveNotificationService } from "../live-notifications.js";
import type { GatewayRouteContext } from "./gateway-context.js";

/** Card networks typically expire manual pre-authorizations after 7 days; block >5 days ahead */
export const MAX_BYOK_PREAUTH_ADVANCE_MS = 5 * 24 * 3_600_000;

const STRIPE_SECRET_KEY_RE = /^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}$/;
const MP_SECRET_KEY_RE = /^(?:APP_USR|TEST)-[A-Za-z0-9-]{16,}$/;

export interface PaymentByokWebhookDeps {
  mode: "demo" | "real";
  allowByokSimulator: boolean;
  auth: DriverAuthService;
  drivers: Map<string, RunningDriverAgentServer>;
  multiplexer: DriverAgentMultiplexer;
  byokCardGateway: ByokCardGatewayAdapter;
  liveNotifications: LiveNotificationService;
  nowFn: () => Date;
  pushBookingTrackingUpdate: (driverId: string, bookingId: string) => void;
  onTrace: GatewayRouteContext["onTrace"];
}

/**
 * Isolated per-driver webhook router for Stripe & Mercado Pago BYOK pre-authorization events.
 * Mounted BEFORE express.json() so the exact raw Buffer is preserved for HMAC-SHA256 verification.
 *
 * Security invariants (RT-29-4):
 * - Always authenticates with the SPECIFIC driverId's own encrypted webhookSecret (prevents cross-driver spoofing).
 * - Enforces <= 5 min replay window + durable SQLite deduplication (`processed_webhook_messages`).
 */
export function createPaymentByokWebhookRouter(deps: PaymentByokWebhookDeps): express.Router {
  const router = express.Router();
  const webhookRateLimit = rateLimit({
    windowMs: 60_000,
    limit: 120,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    validate: { xForwardedForHeader: false },
    message: { error: "Muitas requisições ao webhook de pagamento. Tente novamente em instantes." },
  });

  router.post(
    "/api/webhooks/payment/:driverId/:provider",
    webhookRateLimit,
    express.raw({ type: "application/json", limit: "256kb" }),
    async (req, res) => {
      const driverId = String(req.params.driverId ?? "").trim();
      const provider = String(req.params.provider ?? "").trim().toLowerCase();

      if (!SAFE_IDENTIFIER_RE.test(driverId)) {
        return res.status(400).json({ error: "Identificador de motorista inválido." });
      }
      if (
        provider !== "stripe" &&
        provider !== "mercadopago" &&
        !(provider === "byok_simulator" && deps.allowByokSimulator)
      ) {
        return res.status(404).json({ error: "Provedor de webhook de pagamento inválido." });
      }

      const rawBody = Buffer.isBuffer(req.body)
        ? req.body
        : Buffer.from(typeof req.body === "string" ? req.body : "", "utf-8");
      if (rawBody.length === 0) {
        return res.status(400).json({ error: "Payload do webhook vazio." });
      }

      const cfg = deps.auth.getDriverByokGatewayConfig(driverId);
      if (!cfg || !cfg.enabled || cfg.provider !== provider || !cfg.webhookSecret) {
        return res.status(403).json({
          code: "BYOK_WEBHOOK_UNAUTHORIZED",
          error: "Gateway BYOK não habilitado ou credencial de webhook não configurada para este motorista.",
        });
      }

      let payload: Record<string, unknown>;
      try {
        payload = JSON.parse(rawBody.toString("utf-8")) as Record<string, unknown>;
      } catch {
        return res.status(400).json({ error: "JSON inválido no webhook de pagamento." });
      }

      const nowMs = deps.nowFn().getTime();
      const nowSec = Math.floor(nowMs / 1000);
      const nowIso = new Date(nowMs).toISOString();

      if (provider === "stripe" || provider === "byok_simulator") {
        const sigCheck = verifyStripeWebhookSignature(
          rawBody,
          req.header("stripe-signature") ?? undefined,
          cfg.webhookSecret,
          nowSec,
        );
        if (!sigCheck.ok) {
          return res.status(403).json({ code: "INVALID_WEBHOOK_SIGNATURE", error: sigCheck.reason });
        }
      } else {
        const dataObj = (payload.data && typeof payload.data === "object"
          ? (payload.data as Record<string, unknown>)
          : {}) as Record<string, unknown>;
        const dataId =
          (typeof req.query["data.id"] === "string" ? req.query["data.id"] : undefined) ??
          (dataObj.id !== undefined ? String(dataObj.id) : undefined);
        const sigCheck = verifyMercadoPagoWebhookSignature({
          xSignature: req.header("x-signature") ?? undefined,
          xRequestId: req.header("x-request-id") ?? undefined,
          dataId,
          webhookSecret: cfg.webhookSecret,
          nowSec,
        });
        if (!sigCheck.ok) {
          return res.status(403).json({ code: "INVALID_WEBHOOK_SIGNATURE", error: sigCheck.reason });
        }
      }

      // Extract eventId, eventType, bookingId and externalPaymentId cleanly per provider
      let eventId = typeof payload.id === "string" ? payload.id : "";
      let eventType = typeof payload.type === "string" ? payload.type : String(payload.action ?? "");
      let bookingId = "";
      let externalPaymentId = "";
      let stripeDataObj: Record<string, unknown> | undefined;

      if (provider === "stripe" || provider === "byok_simulator") {
        const dataObj =
          payload.data && typeof payload.data === "object"
            ? ((payload.data as Record<string, unknown>).object as Record<string, unknown> | undefined)
            : undefined;
        stripeDataObj = dataObj;
        const meta =
          dataObj?.metadata && typeof dataObj.metadata === "object"
            ? (dataObj.metadata as Record<string, unknown>)
            : {};
        bookingId = String(
          meta.openride_booking_id ?? dataObj?.client_reference_id ?? payload.bookingId ?? "",
        ).trim();
        externalPaymentId = String(
          dataObj?.payment_intent ?? dataObj?.id ?? payload.externalPaymentId ?? "",
        ).trim();
        const metaDriver = meta.openride_driver_id ? String(meta.openride_driver_id).trim() : "";
        if (metaDriver && metaDriver !== driverId) {
          return res.status(403).json({
            code: "CROSS_DRIVER_WEBHOOK_BLOCKED",
            error: "Metadados do evento pertencem a outro motorista.",
          });
        }
      } else {
        const dataObj =
          payload.data && typeof payload.data === "object"
            ? (payload.data as Record<string, unknown>)
            : {};
        const dataId =
          (typeof req.query["data.id"] === "string" ? req.query["data.id"] : undefined) ??
          (dataObj.id !== undefined ? String(dataObj.id) : undefined);
        externalPaymentId = String(dataId ?? payload.externalPaymentId ?? "").trim();
        if (!eventId) {
          eventId = String(req.header("x-request-id") ?? `${externalPaymentId}:${eventType}`);
        }
      }

      if (!eventId) {
        return res.status(400).json({ error: "Evento de webhook sem identificador único." });
      }
      const dedupKey = `byok:${driverId}:${provider}:${eventId}`;

      const srv = deps.drivers.get(driverId);
      const ledger = srv?.ledger ?? deps.multiplexer.sharedLedger;

      if (provider === "mercadopago") {
        // Defense-in-depth against MP webhook body tampering: x-signature signs ONLY (data.id, request-id, ts),
        // NOT the JSON body — ALWAYS verify payment status, amount, currency & external_reference directly with api.mercadopago.com!
        if (!externalPaymentId) {
          return res.status(200).json({ ok: true, ignored: true, reason: "missing_mp_payment_id" });
        }
        const mpAuth = await deps.byokCardGateway.fetchMercadoPagoPayment(driverId, externalPaymentId);
        if (!mpAuth.ok) {
          // Return 502 so Mercado Pago automatically retries webhooks on transient upstream errors without poisoning dedupKey!
          return res.status(502).json({
            code: "MP_AUTHORITATIVE_CHECK_FAILED",
            error: mpAuth.reason,
          });
        }
        if (mpAuth.metadataDriverId && mpAuth.metadataDriverId !== driverId) {
          return res.status(403).json({
            code: "CROSS_DRIVER_WEBHOOK_BLOCKED",
            error: "Pagamento Mercado Pago pertence a outro motorista.",
          });
        }
        if (mpAuth.status !== "authorized") {
          return res.status(200).json({ ok: true, ignored: true, status: mpAuth.status });
        }
        bookingId = String(mpAuth.externalReference ?? mpAuth.metadataBookingId ?? "").trim();
        if (!bookingId) {
          return res.status(200).json({ ok: true, ignored: true, reason: "missing_booking_reference" });
        }
        const existingMp = ledger.getBookingSettlement(driverId, bookingId);
        if (!existingMp || existingMp.paymentMethod !== "card_preauth_byok") {
          return res.status(200).json({ ok: true, ignored: true, reason: "booking_not_eligible" });
        }
        if (mpAuth.currencyId !== "BRL") {
          return res.status(422).json({
            code: "WEBHOOK_CURRENCY_MISMATCH",
            error: `Moeda do pagamento Mercado Pago inválida (${mpAuth.currencyId}); esperado BRL.`,
          });
        }
        if (mpAuth.transactionAmountCents < existingMp.grossFareCents) {
          return res.status(422).json({
            code: "WEBHOOK_AMOUNT_MISMATCH",
            error: "Valor pré-autorizado no Mercado Pago inferior à tarifa fechada da corrida.",
          });
        }
      } else {
        const isHoldAuthorizedEvent =
          eventType === "payment_intent.amount_capturable_updated" ||
          eventType === "checkout.session.completed" ||
          eventType === "payment.authorized" ||
          eventType === "preauth.held";

        if (!isHoldAuthorizedEvent || !bookingId || !externalPaymentId) {
          return res.status(200).json({ ok: true, ignored: true, eventType });
        }

        const existingStripe = ledger.getBookingSettlement(driverId, bookingId);
        if (!existingStripe || existingStripe.paymentMethod !== "card_preauth_byok") {
          return res.status(200).json({ ok: true, ignored: true, reason: "booking_not_eligible" });
        }

        // Strict integrity checks on Stripe signed payload (currency, capturable amount & payment status)
        if (stripeDataObj) {
          if (typeof stripeDataObj.currency === "string" && stripeDataObj.currency.trim() !== "") {
            if (stripeDataObj.currency.trim().toLowerCase() !== "brl") {
              return res.status(422).json({
                code: "WEBHOOK_CURRENCY_MISMATCH",
                error: "Moeda do evento Stripe incompatível (esperado BRL).",
              });
            }
          }
          const rawAmount =
            stripeDataObj.amount_capturable ??
            stripeDataObj.amount_total ??
            stripeDataObj.amount;
          if (rawAmount !== undefined && rawAmount !== null) {
            const parsedAmount = Number(rawAmount);
            if (!Number.isSafeInteger(parsedAmount) || parsedAmount < existingStripe.grossFareCents) {
              return res.status(422).json({
                code: "WEBHOOK_AMOUNT_MISMATCH",
                error: "Valor pré-autorizado no Stripe inferior à tarifa fechada da corrida.",
              });
            }
          }
          if (eventType === "payment_intent.amount_capturable_updated") {
            const piStatus = typeof stripeDataObj.status === "string" ? stripeDataObj.status.toLowerCase() : "";
            if (piStatus && piStatus !== "requires_capture" && piStatus !== "succeeded") {
              return res.status(200).json({ ok: true, ignored: true, status: piStatus });
            }
          }
          if (eventType === "checkout.session.completed") {
            const paySt =
              typeof stripeDataObj.payment_status === "string"
                ? stripeDataObj.payment_status.toLowerCase()
                : "";
            if (paySt === "unpaid") {
              return res.status(200).json({ ok: true, ignored: true, paymentStatus: paySt });
            }
          }
        }
      }

      // Durable SQLite deduplication AFTER authoritative validation (prevents transient PSP error from poisoning retries)
      if (!deps.multiplexer.sharedLedger.tryMarkWebhookProcessed(dedupKey, nowIso)) {
        return res.status(200).json({ ok: true, idempotentReplay: true });
      }

      const updated = ledger.recordByokPreAuthHeld?.({
        driverId,
        bookingId,
        externalPaymentId,
        provider,
        nowIso,
      });
      if (!updated) {
        return res.status(200).json({ ok: true, ignored: true, reason: "booking_not_eligible" });
      }
      if (provider === "byok_simulator") {
        deps.byokCardGateway.simulator.markHeld(externalPaymentId);
      }

      deps.pushBookingTrackingUpdate(driverId, bookingId);
      await deps.liveNotifications
        .publish({
          ownerType: "passenger_booking",
          ownerId: `${driverId}:${bookingId}`,
          category: "ride_status",
          title: "🔒 Pré-autorização confirmada!",
          body: "Seu limite foi reservado na conta do motorista. A cobrança só ocorre ao validar o PIN no embarque.",
          url: "/book",
          badge: "PRÉ-AUTORIZADO",
          pushTag: `preauth-held-${bookingId}`,
          metadata: { bookingId, driverId, paymentStatus: "preauth_held" },
        })
        .catch(() => undefined);

      deps.onTrace({
        timestampIso: nowIso,
        agentId: driverId,
        phase: "booking_confirmed",
        summary: `Pré-autorização BYOK (${provider}) confirmada (preauth_held) para ${bookingId}.`,
      });

      return res.status(200).json({
        ok: true,
        bookingId,
        paymentStatus: updated.paymentStatus,
        externalPaymentId: updated.externalPaymentId,
      });
    },
  );

  return router;
}

export function createPaymentByokDriverRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const byokConfigRateLimit = rateLimit({
    windowMs: 60_000,
    limit: 30,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    validate: { xForwardedForHeader: false },
    message: { error: "Muitas alterações de gateway em sequência. Aguarde um minuto." },
  });
  const {
    auth,
    dataDir,
    directory,
    drivers,
    getPublicBaseUrl,
    mode,
    allowByokSimulator,
    requireOwnDriverSession,
  } = ctx;

  router.put("/api/me/payment-gateway", byokConfigRateLimit, requireOwnDriverSession, async (req, res) => {
    const session = (req as express.Request & { driverSession: AuthenticatedDriver }).driverSession;

    // RT-29-4 anti-SSRF invariant: never accept custom gateway base URLs from drivers
    if (req.body?.apiBaseUrl || req.body?.gatewayUrl || req.body?.baseUrl) {
      return res.status(422).json({
        code: "CUSTOM_GATEWAY_URL_FORBIDDEN",
        error:
          "Por segurança anti-SSRF, os endpoints oficiais de Stripe e Mercado Pago são fixos e não aceitam URL customizada.",
      });
    }

    const clearSecrets = req.body?.clearSecrets === true;
    const enabled = Boolean(req.body?.enabled) && !clearSecrets;
    const rawProvider = String(req.body?.provider ?? "").trim().toLowerCase();
    const existing = auth.getDriverByokGatewaySummary(session.driverId);
    const provider = (rawProvider || existing.provider || "stripe") as ByokCardGatewayProvider;

    if (
      provider !== "stripe" &&
      provider !== "mercadopago" &&
      !(provider === "byok_simulator" && allowByokSimulator)
    ) {
      return res.status(422).json({
        code: "INVALID_BYOK_PROVIDER",
        error:
          provider === "byok_simulator"
            ? "Simulador BYOK não é permitido em modo real. Selecione Stripe ou Mercado Pago."
            : "Provedor inválido. Use 'stripe' ou 'mercadopago'.",
      });
    }

    const secretKey = typeof req.body?.secretKey === "string" ? req.body.secretKey.trim() : "";
    const webhookSecret =
      typeof req.body?.webhookSecret === "string" ? req.body.webhookSecret.trim() : "";

    if (!clearSecrets) {
      if (secretKey) {
        if (provider === "stripe" && !STRIPE_SECRET_KEY_RE.test(secretKey)) {
          return res.status(422).json({
            code: "INVALID_SECRET_KEY",
            error: "Chave secreta Stripe inválida (esperado prefixo sk_live_, sk_test_, rk_live_ ou rk_test_).",
          });
        }
        if (provider === "mercadopago" && !MP_SECRET_KEY_RE.test(secretKey)) {
          return res.status(422).json({
            code: "INVALID_SECRET_KEY",
            error: "Access Token Mercado Pago inválido (esperado prefixo APP_USR- ou TEST-).",
          });
        }
      }
      if (webhookSecret && webhookSecret.length < 16) {
        return res.status(422).json({
          code: "INVALID_WEBHOOK_SECRET",
          error: "Segredo de assinatura de webhook deve ter no mínimo 16 caracteres.",
        });
      }
    }

    auth.updateDriverByokGatewayConfig(session.driverId, {
      provider,
      enabled,
      secretKey: secretKey || undefined,
      webhookSecret: webhookSecret || undefined,
      clearSecrets,
    });

    const summary = auth.getDriverByokGatewaySummary(session.driverId);

    // Synchronize policy.acceptedPaymentMethods with BYOK readiness
    const srv = drivers.get(session.driverId);
    const policyFile = path.join(dataDir, "policies", `${session.driverId}.json`);
    const currentPolicy =
      srv?.policy ?? (fs.existsSync(policyFile) ? loadDriverPolicyFromFile(policyFile) : null);
    let acceptedPaymentMethods: string[] = ["pix_on_pickup"];
    if (currentPolicy) {
      const currentList = resolveDriverAcceptedPaymentMethods(currentPolicy) as PaymentMethod[];
      const nextSet = new Set<PaymentMethod>(currentList);
      if (summary.ready) nextSet.add("card_preauth_byok");
      else nextSet.delete("card_preauth_byok");
      if (nextSet.size === 0) nextSet.add("pix_on_pickup");
      const merged = DriverPolicySchema.parse({
        ...currentPolicy,
        acceptedPaymentMethods: [...nextSet],
      });
      const updatedPolicy = srv ? srv.updatePolicy(merged) : merged;
      saveDriverPolicyAtomic(policyFile, updatedPolicy);
      acceptedPaymentMethods = resolveDriverAcceptedPaymentMethods(updatedPolicy);
      if (srv) {
        await directory
          .registerAgent({
            url: srv.url,
            baseLocation: srv.policy.baseLocation,
            ttlSeconds: 600,
            allowLoopbackOverride: true,
            trustedLocalRegistration: true,
          })
          .catch(() => {});
      }
    }

    const pubBase = getPublicBaseUrl(req).replace(/\/+$/, "");
    const webhookUrl = `${pubBase}/api/webhooks/payment/${encodeURIComponent(session.driverId)}/${encodeURIComponent(summary.provider || provider)}`;

    // Security audit trail & anti-account-takeover alert whenever payment gateway credentials change
    void ctx.liveNotifications
      .publish({
        ownerType: "driver",
        ownerId: session.driverId,
        category: "security_alert",
        title: "🔐 Configuração de gateway de pagamento (BYOK) atualizada",
        body: clearSecrets
          ? "As credenciais do seu gateway próprio (BYOK) foram removidas."
          : `Gateway ${summary.provider || provider} ${summary.enabled ? "ativado" : "desativado"} na sua conta.`,
        url: "/meu-painel",
        badge: "SEGURANÇA",
        metadata: { provider: summary.provider || provider, enabled: summary.enabled, cleared: clearSecrets },
      })
      .catch(() => {});
    if (ctx.emailAlertNotifier.providerName !== "disabled" && session.email) {
      void ctx.emailAlertNotifier
        .sendEmailAlert({
          toEmail: session.email,
          subject: "[OpenRide Segurança] Alteração no seu gateway de pagamento (BYOK)",
          text:
            `Olá, ${session.displayName}!\n\n` +
            `As configurações do seu gateway próprio de cartão/Google Pay (${summary.provider || provider}) foram alteradas em ${ctx.nowFn().toISOString()}.\n` +
            `Status: ${clearSecrets ? "Credenciais removidas" : summary.enabled ? "Ativo" : "Desativado"}.\n\n` +
            `Se você não reconhece esta alteração, acesse ${pubBase}/meu-painel imediatamente, altere sua senha e ative 2FA.`,
          priority: "critical",
        })
        .catch(() => {});
    }

    return res.json({
      ok: true,
      mode,
      byokGateway: { ...summary, webhookUrl },
      acceptedPaymentMethods,
    });
  });

  return router;
}

export async function createByokCardHoldForBooking(
  ctx: GatewayRouteContext,
  input: {
    driverId: string;
    driverDisplayName: string;
    bookingId: string;
    fareCents: number;
    idempotencyKey: string;
    req: express.Request;
  },
): Promise<{
  ok: true;
  provider: ByokCardGatewayProvider;
  externalPaymentId: string;
  checkoutUrl: string;
  status: "preauth_pending" | "preauth_held";
} | { ok: false; reason: string }> {
  const pubBase = ctx.getPublicBaseUrl(input.req).replace(/\/+$/, "");
  const drvSrv = ctx.drivers.get(input.driverId);
  const serviceLabel = drvSrv?.policy.jobTitle?.trim() || "Serviço OpenRide";
  const created = await ctx.byokCardGateway.createPreAuthCheckout({
    driverId: input.driverId,
    bookingId: input.bookingId,
    amountCents: input.fareCents,
    description: `${serviceLabel} com ${input.driverDisplayName} (${input.bookingId})`,
    successUrl: `${pubBase}/book?preauth=ok&booking=${encodeURIComponent(input.bookingId)}`,
    cancelUrl: `${pubBase}/book?preauth=cancelled&booking=${encodeURIComponent(input.bookingId)}`,
    idempotencyKey: input.idempotencyKey,
  });
  if (!created.ok) {
    return { ok: false, reason: created.reason };
  }
  const srv = ctx.drivers.get(input.driverId);
  const ledger = srv?.ledger ?? ctx.multiplexer.sharedLedger;
  ledger.recordByokPreAuthCreated?.({
    driverId: input.driverId,
    bookingId: input.bookingId,
    externalPaymentId: created.externalPaymentId,
    provider: created.provider,
    initialStatus: created.initialStatus,
    nowIso: ctx.nowFn().toISOString(),
  });
  return {
    ok: true,
    provider: created.provider,
    externalPaymentId: created.externalPaymentId,
    checkoutUrl: created.checkoutUrl,
    status: created.initialStatus,
  };
}

export async function captureByokCardHoldOnBoarding(
  ctx: GatewayRouteContext,
  input: { driverId: string; bookingId: string },
): Promise<{ captured: boolean; status?: string; note?: string }> {
  const srv = ctx.drivers.get(input.driverId);
  const ledger = srv?.ledger ?? ctx.multiplexer.sharedLedger;
  if (typeof ledger.claimByokPreAuthForCapture !== "function") {
    return { captured: false };
  }
  const nowIso = ctx.nowFn().toISOString();
  const claimed = ledger.claimByokPreAuthForCapture(input.driverId, input.bookingId, nowIso);
  if (!claimed.ok) {
    return { captured: false };
  }
  let capRes: Awaited<ReturnType<ByokCardGatewayAdapter["capturePreAuth"]>>;
  try {
    capRes = await ctx.byokCardGateway.capturePreAuth({
      driverId: input.driverId,
      bookingId: input.bookingId,
      externalPaymentId: claimed.externalPaymentId,
      captureAmountCents: claimed.grossFareCents,
      idempotencyKey: input.bookingId,
    });
  } catch (err) {
    ledger.releaseByokCaptureToHeld?.(input.driverId, input.bookingId, ctx.nowFn().toISOString());
    const reason = err instanceof Error ? err.message : String(err);
    ctx.onTrace({
      timestampIso: nowIso,
      agentId: input.driverId,
      phase: "rejected",
      summary: `Erro inesperado ao capturar pré-autorização BYOK de ${input.bookingId}: ${reason}`,
    });
    return { captured: false, status: "preauth_held", note: reason };
  }
  if (!capRes.ok) {
    ledger.releaseByokCaptureToHeld?.(input.driverId, input.bookingId, ctx.nowFn().toISOString());
    ctx.onTrace({
      timestampIso: nowIso,
      agentId: input.driverId,
      phase: "rejected",
      summary: `Falha ao capturar pré-autorização BYOK de ${input.bookingId}: ${capRes.reason}`,
    });
    return { captured: false, status: "preauth_held", note: capRes.reason };
  }
  ledger.completeByokPreAuthTransition?.({
    driverId: input.driverId,
    bookingId: input.bookingId,
    status: "captured",
    retainedCents: capRes.capturedAmountCents,
    refundedCents: 0,
    note: `Pré-autorização capturada no embarque (${capRes.provider}: ${capRes.providerReference}).`,
    nowIso,
  });
  ctx.pushBookingTrackingUpdate(input.driverId, input.bookingId);
  ctx.onTrace({
    timestampIso: nowIso,
    agentId: input.driverId,
    phase: "booking_confirmed",
    summary: `Pré-autorização BYOK capturada no embarque (${input.bookingId} · R$ ${centsToBrl(capRes.capturedAmountCents).toFixed(2)}).`,
  });
  return { captured: true, status: "captured" };
}

export async function releaseByokPreAuthOnCancellation(
  deps: {
    byokCardGateway: ByokCardGatewayAdapter;
    nowFn: () => Date;
  },
  input: {
    srv: RunningDriverAgentServer;
    bookingId: string;
    externalPaymentId: string;
    retainedCents: number;
    refundCents: number;
    isCapturedRefund?: boolean;
    baseExplanation: string;
  },
): Promise<{ finalStatus: "voided" | "captured" | "refunded" | "refund_pending"; explanation: string }> {
  const nowIso = deps.nowFn().toISOString();

  if (input.isCapturedRefund) {
    const refundRes = await deps.byokCardGateway.refundCapturedPayment({
      driverId: input.srv.driverId,
      bookingId: input.bookingId,
      externalPaymentId: input.externalPaymentId,
      refundAmountCents: input.refundCents,
      idempotencyKey: `${input.bookingId}:cancel-refund`,
    });
    if (refundRes.ok) {
      input.srv.ledger.completeByokPreAuthTransition?.({
        driverId: input.srv.driverId,
        bookingId: input.bookingId,
        status: "refunded",
        retainedCents: input.retainedCents,
        refundedCents: refundRes.refundedAmountCents,
        note: `Estorno automático no cartão/Google Pay concluído (${refundRes.provider}: ${refundRes.providerReference}).`,
        nowIso,
      });
      return {
        finalStatus: "refunded",
        explanation: `${input.baseExplanation} Estorno automático de R$ ${centsToBrl(refundRes.refundedAmountCents).toFixed(2).replace(".", ",")} concluído no cartão/Google Pay (${refundRes.providerReference}).`,
      };
    }
    input.srv.ledger.completeByokPreAuthTransition?.({
      driverId: input.srv.driverId,
      bookingId: input.bookingId,
      status: "refund_pending",
      retainedCents: input.retainedCents,
      refundedCents: input.refundCents,
      note: `Estorno BYOK pendente: ${refundRes.reason}`,
      nowIso,
    });
    return {
      finalStatus: "refund_pending",
      explanation: `${input.baseExplanation} Atenção: estorno no cartão ficou pendente (${refundRes.reason}).`,
    };
  }

  if (input.retainedCents > 0) {
    const partialCap = await deps.byokCardGateway.capturePreAuth({
      driverId: input.srv.driverId,
      bookingId: input.bookingId,
      externalPaymentId: input.externalPaymentId,
      captureAmountCents: input.retainedCents,
      idempotencyKey: `${input.bookingId}:late-fee`,
    });
    if (partialCap.ok) {
      input.srv.ledger.completeByokPreAuthTransition?.({
        driverId: input.srv.driverId,
        bookingId: input.bookingId,
        status: "captured",
        retainedCents: partialCap.capturedAmountCents,
        refundedCents: input.refundCents,
        note: `Cancelamento tardio: taxa retida (R$ ${centsToBrl(partialCap.capturedAmountCents).toFixed(2)}) capturada e saldo remanescente liberado (${partialCap.providerReference}).`,
        nowIso,
      });
      return {
        finalStatus: "captured",
        explanation: `${input.baseExplanation} Captura parcial de R$ ${centsToBrl(partialCap.capturedAmountCents).toFixed(2).replace(".", ",")} concluída e restante liberado automaticamente no cartão.`,
      };
    }
    input.srv.ledger.completeByokPreAuthTransition?.({
      driverId: input.srv.driverId,
      bookingId: input.bookingId,
      status: "refund_pending",
      retainedCents: input.retainedCents,
      refundedCents: input.refundCents,
      note: `Ajuste BYOK pendente: ${partialCap.reason}`,
      nowIso,
    });
    return {
      finalStatus: "refund_pending",
      explanation: `${input.baseExplanation} Atenção: ajuste da pré-autorização ficou pendente (${partialCap.reason}).`,
    };
  }

  const voidRes = await deps.byokCardGateway.voidPreAuth({
    driverId: input.srv.driverId,
    bookingId: input.bookingId,
    externalPaymentId: input.externalPaymentId,
    idempotencyKey: input.bookingId,
  });
  if (voidRes.ok) {
    input.srv.ledger.completeByokPreAuthTransition?.({
      driverId: input.srv.driverId,
      bookingId: input.bookingId,
      status: "voided",
      retainedCents: 0,
      refundedCents: input.refundCents,
      note: `Pré-autorização liberada automaticamente (${voidRes.provider}: ${voidRes.providerReference}).`,
      nowIso,
    });
    return {
      finalStatus: "voided",
      explanation: `${input.baseExplanation} Pré-autorização liberada (void) automaticamente no cartão/Google Pay (${voidRes.providerReference}).`,
    };
  }
  input.srv.ledger.completeByokPreAuthTransition?.({
    driverId: input.srv.driverId,
    bookingId: input.bookingId,
    status: "refund_pending",
    retainedCents: 0,
    refundedCents: input.refundCents,
    note: `Liberação BYOK pendente: ${voidRes.reason}`,
    nowIso,
  });
  return {
    finalStatus: "refund_pending",
    explanation: `${input.baseExplanation} Atenção: liberação da pré-autorização ficou pendente (${voidRes.reason}).`,
  };
}
