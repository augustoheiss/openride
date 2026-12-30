import type { CancellationPolicy, PaymentMode } from "./schemas.js";
import { centsToBrl } from "./policy-guard.js";

export type CancellationActor = "passenger" | "driver";

export type CancellationDenialCode =
  | "BOOKING_ALREADY_COMPLETED"
  | "BOOKING_ALREADY_CANCELLED"
  | "RIDE_ALREADY_STARTED"
  | "RIDE_ALREADY_ENDED";

export type RefundRuleCode =
  | "DRIVER_CANCELLED_FULL_REFUND"
  | "FREE_GRACE_WINDOW"
  | "FREE_ADVANCE_WINDOW"
  | "LATE_PASSENGER_CANCELLATION";

export type CancellationEvaluationResult =
  | {
      allowed: true;
      refundCents: number;
      retainedCents: number;
      refundPercent: number;
      ruleApplied: RefundRuleCode;
      explanation: string;
    }
  | {
      allowed: false;
      code: CancellationDenialCode;
      reason: string;
    };

export const DEFAULT_CANCELLATION_POLICY: CancellationPolicy = {
  freeGraceMinutesAfterBooking: 5,
  freeCancelMinHoursBeforePickup: 1,
  latePassengerRefundPercent: 80,
  driverCancelRefundPercent: 100,
};

/**
 * Pure deterministic cancellation & refund evaluator (0 LLM tokens).
 * SECURITY INVARIANT:
 * - Completed rides can NEVER be cancelled or refunded by anyone (anti-fraud).
 * - Passengers can NEVER trigger automatic cancellation/refund once the ride start or end time has passed.
 */
export function calculateCancellationRefund(input: {
  actor: CancellationActor;
  fareCents: number;
  bookedAtIso: string;
  scheduledAtIso: string;
  estimatedEndAtIso: string;
  cancelledAtIso: string;
  rideStatus: "CONFIRMED" | "COMPLETED" | "CANCELLED";
  /** True when the provider has already departed toward pickup (EN_ROUTE_PICKUP / ARRIVED_PICKUP). */
  driverEnRoute?: boolean;
  policy?: CancellationPolicy;
}): CancellationEvaluationResult {
  const policy = input.policy ?? DEFAULT_CANCELLATION_POLICY;

  if (input.rideStatus === "COMPLETED") {
    return {
      allowed: false,
      code: "BOOKING_ALREADY_COMPLETED",
      reason:
        "Cancelamento e estorno bloqueados por segurança: esta corrida já foi concluída.",
    };
  }

  if (input.rideStatus === "CANCELLED") {
    return {
      allowed: false,
      code: "BOOKING_ALREADY_CANCELLED",
      reason: "Esta reserva já foi cancelada anteriormente.",
    };
  }

  const nowMs = Date.parse(input.cancelledAtIso);
  const bookedMs = Date.parse(input.bookedAtIso);
  const startMs = Date.parse(input.scheduledAtIso);
  const endMs = Date.parse(input.estimatedEndAtIso);

  if (!Number.isFinite(nowMs)) {
    return {
      allowed: false,
      code: "RIDE_ALREADY_STARTED",
      reason: "Carimbo de data/hora do cancelamento inválido.",
    };
  }

  if (input.actor === "passenger") {
    if (Number.isFinite(endMs) && nowMs >= endMs) {
      return {
        allowed: false,
        code: "RIDE_ALREADY_ENDED",
        reason:
          "Cancelamento e estorno bloqueados por segurança: o horário de término da corrida já passou.",
      };
    }
    if (Number.isFinite(startMs) && nowMs >= startMs) {
      return {
        allowed: false,
        code: "RIDE_ALREADY_STARTED",
        reason:
          "Cancelamento automático bloqueado por segurança: a corrida já atingiu o horário de embarque/andamento.",
      };
    }
  }

  if (input.actor === "driver") {
    const refundPercent = policy.driverCancelRefundPercent;
    const refundCents = Math.round((input.fareCents * refundPercent) / 100);
    return {
      allowed: true,
      refundCents,
      retainedCents: input.fareCents - refundCents,
      refundPercent,
      ruleApplied: "DRIVER_CANCELLED_FULL_REFUND",
      explanation: `Cancelado pelo motorista: devolução integral de ${refundPercent}% (R$ ${centsToBrl(refundCents).toFixed(2).replace(".", ",")}).`,
    };
  }

  // Passenger cancelling after provider already departed to pickup (EN_ROUTE_PICKUP / ARRIVED_PICKUP):
  // bypass free grace/advance windows and apply configured late cancellation retention rule.
  if (input.driverEnRoute) {
    const refundPercent = policy.latePassengerRefundPercent;
    const refundCents = Math.round((input.fareCents * refundPercent) / 100);
    const retainedCents = input.fareCents - refundCents;
    return {
      allowed: true,
      refundCents,
      retainedCents,
      refundPercent,
      ruleApplied: "LATE_PASSENGER_CANCELLATION",
      explanation: `Cancelamento com o prestador já a caminho ou no local: devolução de ${refundPercent}% (R$ ${centsToBrl(refundCents).toFixed(2).replace(".", ",")}) e retenção de R$ ${centsToBrl(retainedCents).toFixed(2).replace(".", ",")}.`,
    };
  }

  // Passenger cancelling before ride starts
  const elapsedSinceBookingMin = (nowMs - bookedMs) / 60_000;
  if (elapsedSinceBookingMin >= 0 && elapsedSinceBookingMin <= policy.freeGraceMinutesAfterBooking) {
    return {
      allowed: true,
      refundCents: input.fareCents,
      retainedCents: 0,
      refundPercent: 100,
      ruleApplied: "FREE_GRACE_WINDOW",
      explanation: `Cancelamento dentro da janela grátis de ${policy.freeGraceMinutesAfterBooking} min após a reserva: 100% de devolução.`,
    };
  }

  const hoursUntilPickup = (startMs - nowMs) / 3_600_000;
  if (hoursUntilPickup >= policy.freeCancelMinHoursBeforePickup) {
    return {
      allowed: true,
      refundCents: input.fareCents,
      retainedCents: 0,
      refundPercent: 100,
      ruleApplied: "FREE_ADVANCE_WINDOW",
      explanation: `Cancelamento com antecedência (>= ${policy.freeCancelMinHoursBeforePickup}h antes do embarque): 100% de devolução.`,
    };
  }

  const refundPercent = policy.latePassengerRefundPercent;
  const refundCents = Math.round((input.fareCents * refundPercent) / 100);
  const retainedCents = input.fareCents - refundCents;
  return {
    allowed: true,
    refundCents,
    retainedCents,
    refundPercent,
    ruleApplied: "LATE_PASSENGER_CANCELLATION",
    explanation: `Cancelamento a menos de ${policy.freeCancelMinHoursBeforePickup}h do embarque: devolução de ${refundPercent}% (R$ ${centsToBrl(refundCents).toFixed(2).replace(".", ",")}) e retenção de R$ ${centsToBrl(retainedCents).toFixed(2).replace(".", ",")}.`,
  };
}

export function formatCancellationPolicySummary(
  policy: CancellationPolicy = DEFAULT_CANCELLATION_POLICY,
  paymentMode: PaymentMode | string = "pix_on_pickup",
): string {
  const modeLabel =
    paymentMode === "pix_api_prepaid"
      ? "Pré-pago via API Pix do motorista (estorno automático via BCB e2eid)"
      : paymentMode === "tap_to_pay_on_pickup"
        ? "Pagar no embarque por aproximação (Google Pay, Apple Pay, Cartão ou Pix — confira placa e PIN antes de pagar)"
        : paymentMode === "driver_payment_link"
          ? "Link oficial de pagamento do motorista (Google Pay / Cartão — confira o nome do titular antes de pagar; 0% taxa plataforma)"
          : paymentMode === "cash_on_pickup"
            ? "Pagar em dinheiro no embarque (nenhum valor cobrado antecipadamente)"
            : paymentMode === "card_preauth_byok"
              ? "Pré-autorização no cartão/Google Pay na conta do motorista (liberada automaticamente se cancelar antes do embarque)"
              : "Pagar no embarque via Pix direto (nenhum valor cobrado antecipadamente — confira placa e PIN antes de pagar)";

  return (
    `${modeLabel}. ` +
    `Cancelamento grátis até ${policy.freeCancelMinHoursBeforePickup}h antes do embarque ou em até ${policy.freeGraceMinutesAfterBooking} min após reservar (antes do deslocamento do prestador); ` +
    `cancelamento pelo prestador = ${policy.driverCancelRefundPercent}% estornado; ` +
    `cancelamento tardio ou com deslocamento já iniciado = ${policy.latePassengerRefundPercent}% estornado. ` +
    `Após o início/conclusão do serviço, cancelamento e estorno automático ficam bloqueados.`
  );
}
