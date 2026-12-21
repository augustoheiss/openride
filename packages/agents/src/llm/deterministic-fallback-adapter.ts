import {
  calculateProfitability,
  centsToBrl,
  validateProposedOffer,
  type LlmNegotiationContext,
  type LlmNegotiationPort,
  type LlmNegotiationProposal,
} from "@openride/protocol";

/**
 * Default zero-token negotiation adapter (90/10 Economic Rule).
 * Handles counter-offers and extra-wait exceptions purely deterministically.
 */
export class DeterministicNegotiationAdapter implements LlmNegotiationPort {
  async evaluateException(ctx: LlmNegotiationContext): Promise<LlmNegotiationProposal> {
    const recalculated = calculateProfitability(
      {
        tripKm: ctx.route.tripKm,
        tripMinutes: ctx.route.tripMinutes,
        deadheadKm: ctx.route.deadheadKm,
        extraWaitMinutes: ctx.counterOffer.extraWaitMinutes,
        referralCreditCents: ctx.currentOffer.referralCreditCents,
      },
      ctx.policy,
    );

    const effectiveRole =
      ctx.originalRequest.serviceRole ?? ctx.policy.primaryRole ?? "mobility.passenger.private";
    const extraWaitSurchargeCents =
      Math.max(0, ctx.counterOffer.extraWaitMinutes) * ctx.policy.extraWaitPerMinCents;
    const serviceRoleFloorCents =
      effectiveRole !== "mobility.passenger.private"
        ? ctx.currentOffer.fareCents + extraWaitSurchargeCents
        : 0;

    // RT-P2-7 + Wave 25 invariant: Non-passenger service roles (tow/freight/delivery) never allow
    // counter-offers below deterministic service-role floor + extraWaitMinutes surcharge.
    if (
      effectiveRole !== "mobility.passenger.private" &&
      ctx.counterOffer.proposedFareCents < serviceRoleFloorCents
    ) {
      return {
        decision: "reject",
        proposedFareCents: serviceRoleFloorCents,
        rationale: `Counter-offer of R$ ${centsToBrl(ctx.counterOffer.proposedFareCents).toFixed(2)} falls below service-role floor + extra wait surcharge (R$ ${centsToBrl(serviceRoleFloorCents).toFixed(2)}).`,
        llmInvoked: false,
        tokensUsed: 0,
      };
    }

    const floorCents = Math.max(
      ctx.policy.minFareCents,
      serviceRoleFloorCents,
      recalculated.operatingCostCents +
        ctx.currentOffer.referralCreditCents +
        Math.ceil(recalculated.totalKm * ctx.policy.minNetPerKmCents) +
        extraWaitSurchargeCents,
    );

    // If passenger's proposed fare satisfies the driver's floor, accept it cleanly
    if (ctx.counterOffer.proposedFareCents >= floorCents) {
      try {
        validateProposedOffer(
          {
            fareCents: ctx.counterOffer.proposedFareCents,
            pickupZone: ctx.originalRequest.pickup.zoneLabel,
            dropoffZone: ctx.originalRequest.dropoff.zoneLabel,
            tripKm: ctx.route.tripKm,
            deadheadKm: ctx.route.deadheadKm,
            extraWaitMinutes: ctx.counterOffer.extraWaitMinutes,
            referralCreditCents: ctx.currentOffer.referralCreditCents,
          },
          ctx.policy,
        );

        return {
          decision: "accept_proposed",
          proposedFareCents: ctx.counterOffer.proposedFareCents,
          rationale: `Counter-offer of R$ ${centsToBrl(ctx.counterOffer.proposedFareCents).toFixed(2)} accepted deterministically above net floor.`,
          llmInvoked: false,
          tokensUsed: 0,
        };
      } catch {
        // Fall through to counter/reject
      }
    }

    // If passenger is within 25% of the minimum profitable floor, issue counter-offer at floor
    if (ctx.counterOffer.proposedFareCents >= Math.round(floorCents * 0.75)) {
      return {
        decision: "counter",
        proposedFareCents: floorCents,
        rationale: `Proposed fare is below net floor; counter-offering minimum sustainable fare R$ ${centsToBrl(floorCents).toFixed(2)}.`,
        llmInvoked: false,
        tokensUsed: 0,
      };
    }

    return {
      decision: "reject",
      proposedFareCents: ctx.counterOffer.proposedFareCents,
      rationale: `Proposed fare R$ ${centsToBrl(ctx.counterOffer.proposedFareCents).toFixed(2)} is far below minimum floor R$ ${centsToBrl(floorCents).toFixed(2)}.`,
      llmInvoked: false,
      tokensUsed: 0,
    };
  }
}
