import crypto from "node:crypto";
import {
  OpenRideResponseSchema,
  hashPickupVerificationCode,
  matchesServiceRoleFilter,
  type PaymentMethod,
  type RideBookingReceipt,
  type RideCancellationReceipt,
  type RidePlace,
  type RideQuoteOffer,
  type ServiceRole,
} from "@openride/protocol";
import { extractDataPayloadFromTaskOrMessage } from "../a2a-helpers.js";
import type { DiscoveredDriver, PassengerAgentClient } from "../passenger/passenger-client.js";

export interface CompositeProviderCandidate {
  driverId: string;
  url: string;
  agentDid?: string;
  primaryRole?: ServiceRole;
}

export interface MerchantDeliveryCompositionInput {
  requesterId: string;
  merchantRole?: ServiceRole;
  deliveryRole?: ServiceRole;
  merchantItems: Array<{ sku: string; quantity: number }>;
  merchantPickupPlace: RidePlace;
  customerDropoffPlace: RidePlace;
  parcelWeightKg?: number;
  requiresThermalBag?: boolean;
  requiresColdChain?: boolean;
  maxMerchantBudgetCents?: number;
  maxDeliveryBudgetCents?: number;
  paymentMethod?: PaymentMethod;
  now?: () => Date;
  /** Optional hook invoked right before confirming delivery leg (useful for testing saga rollback!) */
  beforeConfirmDelivery?: (ctx: {
    correlationId: string;
    merchantReceipt: RideBookingReceipt;
    deliveryOffer: RideQuoteOffer;
  }) => Promise<void> | void;
}

export interface ConfirmedCompositeLeg {
  discovered: DiscoveredDriver;
  offer: RideQuoteOffer;
  receipt: RideBookingReceipt;
}

export type CompositeMerchantDeliveryResult =
  | {
      ok: true;
      correlationId: string;
      pickupVerificationCode: string;
      pickupVerificationCodeHash: string;
      totalCombinedCents: number;
      totalPlatformFeeCents: number;
      totalLlmTokensUsed: number;
      merchantLeg: ConfirmedCompositeLeg;
      deliveryLeg: ConfirmedCompositeLeg;
    }
  | {
      ok: false;
      stage: "discovery" | "merchant_quote" | "delivery_quote" | "merchant_confirm" | "delivery_confirm";
      reason: string;
      sagaRolledBack: boolean;
      rolledBackMerchantCancellation?: RideCancellationReceipt;
    };

export interface MultiAgentOrchestratorOptions {
  passengerClient: PassengerAgentClient;
  discoverProviders: (query: {
    role: string;
    lat?: number;
    lng?: number;
  }) => Promise<CompositeProviderCandidate[]> | CompositeProviderCandidate[];
}

/**
 * Wave 16D — RFC-0002 Pattern A: Requester-Orchestrated Multi-Agent Composition with Saga Rollback.
 *
 * Chains independent agents of complementary roles (e.g. `commerce.merchant.restaurant` ->
 * `logistics.delivery.moto`) by verifying Ed25519 AgentCard signatures, quoting both
 * deterministically (0 LLM tokens), binding them via `correlationId` + `pickupVerificationCode`,
 * settling directly with R$ 0,00 platform fee, and automatically cancelling Leg 1 in the free
 * grace window if Leg 2 fails to confirm.
 */
export class MultiAgentCompositionOrchestrator {
  constructor(private readonly opts: MultiAgentOrchestratorOptions) {}

  async executeMerchantAndDelivery(
    input: MerchantDeliveryCompositionInput,
  ): Promise<CompositeMerchantDeliveryResult> {
    const nowFn = input.now ?? (() => new Date());
    const merchantRole = input.merchantRole ?? "commerce.merchant.restaurant";
    const deliveryRole = input.deliveryRole ?? "logistics.delivery.moto";
    const paymentMethod = input.paymentMethod ?? "pix_direct";

    // 1. Discover Merchant & Delivery agents via Federated Directory
    const [merchantCandidates, deliveryCandidates] = await Promise.all([
      this.opts.discoverProviders({
        role: merchantRole,
        lat: input.merchantPickupPlace.lat,
        lng: input.merchantPickupPlace.lng,
      }),
      this.opts.discoverProviders({
        role: deliveryRole,
        lat: input.merchantPickupPlace.lat,
        lng: input.merchantPickupPlace.lng,
      }),
    ]);

    if (merchantCandidates.length === 0) {
      return {
        ok: false,
        stage: "discovery",
        reason: `Nenhum agente disponível para o papel '${merchantRole}'.`,
        sagaRolledBack: false,
      };
    }
    if (deliveryCandidates.length === 0) {
      return {
        ok: false,
        stage: "discovery",
        reason: `Nenhum agente de entrega disponível para o papel '${deliveryRole}'.`,
        sagaRolledBack: false,
      };
    }

    // 2. Cryptographically verify Ed25519 AgentCard self-signatures on BOTH agents
    const merchantCandidate = merchantCandidates[0]!;
    const deliveryCandidate = deliveryCandidates[0]!;
    const [merchantDisc, deliveryDisc] = await Promise.all([
      this.opts.passengerClient.discoverDriver(merchantCandidate.url),
      this.opts.passengerClient.discoverDriver(deliveryCandidate.url),
    ]);
    if (!merchantDisc.signatureVerified || !deliveryDisc.signatureVerified) {
      return {
        ok: false,
        stage: "discovery",
        reason: "Falha na verificação criptográfica Ed25519 do AgentCard de um dos agentes.",
        sagaRolledBack: false,
      };
    }
    if (
      merchantCandidate.agentDid &&
      merchantDisc.universalMetadata?.agentDid &&
      merchantDisc.universalMetadata.agentDid !== merchantCandidate.agentDid
    ) {
      return {
        ok: false,
        stage: "discovery",
        reason: "DID do AgentCard do estabelecimento diverge do diretório.",
        sagaRolledBack: false,
      };
    }
    if (
      deliveryCandidate.agentDid &&
      deliveryDisc.universalMetadata?.agentDid &&
      deliveryDisc.universalMetadata.agentDid !== deliveryCandidate.agentDid
    ) {
      return {
        ok: false,
        stage: "discovery",
        reason: "DID do AgentCard do entregador diverge do diretório.",
        sagaRolledBack: false,
      };
    }
    const merchantRoles = merchantDisc.universalMetadata?.serviceRoles ?? [];
    const deliveryRoles = deliveryDisc.universalMetadata?.serviceRoles ?? [];
    if (merchantRoles.length > 0 && !matchesServiceRoleFilter(merchantRoles, merchantRole)) {
      return {
        ok: false,
        stage: "discovery",
        reason: `Agente de estabelecimento não anuncia o papel '${merchantRole}'.`,
        sagaRolledBack: false,
      };
    }
    if (deliveryRoles.length > 0 && !matchesServiceRoleFilter(deliveryRoles, deliveryRole)) {
      return {
        ok: false,
        stage: "discovery",
        reason: `Agente entregador não anuncia o papel '${deliveryRole}'.`,
        sagaRolledBack: false,
      };
    }

    const correlationId = `comp_${crypto.randomBytes(8).toString("hex")}`;
    const pickupVerificationCode = String(crypto.randomInt(100000, 999999));
    const pickupVerificationCodeHash = hashPickupVerificationCode(
      correlationId,
      pickupVerificationCode,
    );

    const nowMs = nowFn().getTime();
    const orderScheduledAtIso = new Date(nowMs + 2 * 60_000).toISOString();

    // 3. Deterministic Quote — Leg 1 (Merchant / Restaurant)
    const merchantQuoteRes = await this.opts.passengerClient.requestQuote(merchantCandidate.url, {
      kind: "openride.quote_request",
      requestId: `${correlationId}_m`,
      passengerId: input.requesterId,
      pickup: input.merchantPickupPlace,
      dropoff: input.merchantPickupPlace,
      scheduledAtIso: orderScheduledAtIso,
      passengersCount: 1,
      maxBudgetCents: input.maxMerchantBudgetCents,
      allowHandoff: false,
      serviceRole: merchantRole,
      rolePayload: {
        items: input.merchantItems,
        correlationId,
      },
    });
    if (merchantQuoteRes.response.kind !== "openride.quote_offer") {
      return {
        ok: false,
        stage: "merchant_quote",
        reason:
          merchantQuoteRes.response.kind === "openride.rejection"
            ? `${merchantQuoteRes.response.code}: ${merchantQuoteRes.response.reason}`
            : "Comerciante não emitiu cotação válida.",
        sagaRolledBack: false,
      };
    }
    const merchantOffer = merchantQuoteRes.response;

    // 4. Deterministic Quote — Leg 2 (Delivery Courier scheduled for when merchant food is ready!)
    const readyAtMs = nowMs + (merchantOffer.estimatedDurationMin + 2) * 60_000;
    const deliveryScheduledAtIso = new Date(readyAtMs).toISOString();
    const deliveryQuoteRes = await this.opts.passengerClient.requestQuote(deliveryCandidate.url, {
      kind: "openride.quote_request",
      requestId: `${correlationId}_d`,
      passengerId: input.requesterId,
      pickup: input.merchantPickupPlace,
      dropoff: input.customerDropoffPlace,
      scheduledAtIso: deliveryScheduledAtIso,
      passengersCount: 1,
      maxBudgetCents: input.maxDeliveryBudgetCents,
      allowHandoff: true,
      serviceRole: deliveryRole,
      rolePayload: {
        parcelWeightKg: input.parcelWeightKg ?? 1.2,
        requiresThermalBag: input.requiresThermalBag ?? true,
        requiresColdChain: input.requiresColdChain ?? false,
        correlationId,
        pickupVerificationCodeHash,
      },
    });
    if (deliveryQuoteRes.response.kind !== "openride.quote_offer") {
      return {
        ok: false,
        stage: "delivery_quote",
        reason:
          deliveryQuoteRes.response.kind === "openride.rejection"
            ? `${deliveryQuoteRes.response.code}: ${deliveryQuoteRes.response.reason}`
            : "Entregador não emitiu cotação válida.",
        sagaRolledBack: false,
      };
    }
    const deliveryOffer = deliveryQuoteRes.response;

    // 5. Confirm Leg 1 (Merchant) atomically with a SEC-C1 cancel token for saga rollback safety
    const merchantCancelToken = crypto.randomBytes(24).toString("hex");
    const merchantCancelTokenHash = crypto
      .createHash("sha256")
      .update(merchantCancelToken)
      .digest("hex");
    const merchantConfirmRes = await this.opts.passengerClient.confirmBooking(
      merchantOffer,
      {
        kind: "openride.confirm_booking",
        idempotencyKey: `${correlationId}:merchant`,
        quoteId: merchantOffer.quoteId,
        passengerId: input.requesterId,
        acceptedFareCents: merchantOffer.fareCents,
        paymentMethod,
        // Never leak plaintext pickupVerificationCode into persisted address fields; bind via correlationId + hash prefix
        pickupAddressDetail: `Retirada correlacionada (${correlationId} · hash ${pickupVerificationCodeHash.slice(0, 12)})`,
        cancelTokenHash: merchantCancelTokenHash,
      },
    );
    if (merchantConfirmRes.response.kind !== "openride.booking_receipt") {
      return {
        ok: false,
        stage: "merchant_confirm",
        reason:
          merchantConfirmRes.response.kind === "openride.rejection"
            ? `${merchantConfirmRes.response.code}: ${merchantConfirmRes.response.reason}`
            : "Falha ao confirmar pedido no estabelecimento.",
        sagaRolledBack: false,
      };
    }
    const merchantReceipt = merchantConfirmRes.response;

    // 6. Confirm Leg 2 (Delivery) — with SEC-C1 cancel token & automatic Saga Rollback of Leg 1 if Leg 2 fails!
    const deliveryCancelToken = crypto.randomBytes(24).toString("hex");
    const deliveryCancelTokenHash = crypto
      .createHash("sha256")
      .update(deliveryCancelToken)
      .digest("hex");
    let deliveryConfirmFailureReason: string | null = null;
    let deliveryReceipt: RideBookingReceipt | null = null;
    try {
      await input.beforeConfirmDelivery?.({
        correlationId,
        merchantReceipt,
        deliveryOffer,
      });
      const deliveryConfirmRes = await this.opts.passengerClient.confirmBooking(
        deliveryOffer,
        {
          kind: "openride.confirm_booking",
          idempotencyKey: `${correlationId}:delivery`,
          quoteId: deliveryOffer.quoteId,
          passengerId: input.requesterId,
          acceptedFareCents: deliveryOffer.fareCents,
          paymentMethod,
          pickupAddressDetail: `Coleta correlacionada (${correlationId} · hash ${pickupVerificationCodeHash.slice(0, 12)})`,
          cancelTokenHash: deliveryCancelTokenHash,
        },
      );
      if (deliveryConfirmRes.response.kind === "openride.booking_receipt") {
        deliveryReceipt = deliveryConfirmRes.response;
      } else if (deliveryConfirmRes.response.kind === "openride.rejection") {
        deliveryConfirmFailureReason = `${deliveryConfirmRes.response.code}: ${deliveryConfirmRes.response.reason}`;
      } else {
        deliveryConfirmFailureReason = "Entregador retornou resposta inesperada na confirmação.";
      }
    } catch (err) {
      deliveryConfirmFailureReason = err instanceof Error ? err.message : String(err);
    }

    if (!deliveryReceipt) {
      // Automatic Saga Compensation: cancel Merchant Leg 1 within its free grace window!
      let rolledBackMerchantCancellation: RideCancellationReceipt | undefined;
      try {
        const cancelRes = await this.opts.passengerClient.cancelBooking(
          merchantOffer.providerUrl,
          {
            kind: "openride.cancel_booking",
            bookingId: merchantReceipt.bookingId,
            passengerId: input.requesterId,
            actor: "passenger",
            reason: `saga_rollback_delivery_failed:${correlationId}`,
            cancelToken: merchantCancelToken,
          },
        );
        const parsedCancel = OpenRideResponseSchema.safeParse(
          extractDataPayloadFromTaskOrMessage(cancelRes.raw),
        );
        if (parsedCancel.success && parsedCancel.data.kind === "openride.cancellation_receipt") {
          rolledBackMerchantCancellation = parsedCancel.data;
        }
      } catch {
        // Record best-effort rollback state
      }

      return {
        ok: false,
        stage: "delivery_confirm",
        reason: deliveryConfirmFailureReason ?? "Falha ao confirmar entregador.",
        sagaRolledBack: Boolean(rolledBackMerchantCancellation),
        rolledBackMerchantCancellation,
      };
    }

    return {
      ok: true,
      correlationId,
      pickupVerificationCode,
      pickupVerificationCodeHash,
      totalCombinedCents: merchantReceipt.fareCents + deliveryReceipt.fareCents,
      totalPlatformFeeCents:
        merchantReceipt.paymentSettlement.platformFeeCents +
        deliveryReceipt.paymentSettlement.platformFeeCents,
      totalLlmTokensUsed:
        merchantOffer.policyAudit.llmTokensUsed + deliveryOffer.policyAudit.llmTokensUsed,
      merchantLeg: {
        discovered: merchantDisc,
        offer: merchantOffer,
        receipt: merchantReceipt,
      },
      deliveryLeg: {
        discovered: deliveryDisc,
        offer: deliveryOffer,
        receipt: deliveryReceipt,
      },
    };
  }
}
