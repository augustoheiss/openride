import type {
  DriverPolicy,
  GeoPoint,
  PaymentMethod,
  PaymentSettlementReceipt,
  RideCounterOffer,
  RideQuoteOffer,
  RideQuoteRequest,
} from "./schemas.js";

export interface RouteEstimate {
  tripKm: number;
  tripMinutes: number;
  deadheadKm: number;
  deadheadMinutes: number;
  provider: string;
}

export interface RoutingPort {
  estimateRoute(input: {
    driverBase: GeoPoint;
    pickup: GeoPoint;
    dropoff: GeoPoint;
    scheduledAtIso: string;
  }): Promise<RouteEstimate>;
}

export interface ScheduledSlot {
  slotId: string;
  driverId: string;
  passengerId: string;
  quoteId: string;
  requestId: string;
  status: "HELD" | "CONFIRMED" | "CANCELLED" | "EXPIRED";
  startAtIso: string;
  endAtIso: string;
  fareCents: number;
  holdExpiresAtIso?: string;
  idempotencyKey?: string;
  bookingId?: string;
}

export interface HoldSlotCommand {
  driverId: string;
  passengerId: string;
  quoteId: string;
  requestId: string;
  startAtIso: string;
  endAtIso: string;
  fareCents: number;
  ttlSeconds: number;
  maxActiveHoldsPerPassenger: number;
}

export type HoldSlotResult =
  | { ok: true; slot: ScheduledSlot }
  | { ok: false; code: "SLOT_CONFLICT" | "HOLD_LIMIT_EXCEEDED"; reason: string };

export interface ConfirmSlotCommand {
  driverId: string;
  passengerId: string;
  quoteId: string;
  requestId: string;
  idempotencyKey: string;
  startAtIso: string;
  endAtIso: string;
  fareCents: number;
  bookingId: string;
}

export type ConfirmSlotResult =
  | { ok: true; slot: ScheduledSlot; replayed: boolean }
  | { ok: false; code: "SLOT_CONFLICT" | "QUOTE_EXPIRED"; reason: string };

export interface BlockSlotCommand {
  driverId: string;
  startAtIso: string;
  endAtIso: string;
  reason?: string;
}

export type ConsumeMandateResult =
  | { ok: true; replayedSameIdempotency: boolean }
  | { ok: false; code: "MANDATE_REPLAYED"; reason: string };

export interface ScheduleLedgerPort {
  isAvailable(driverId: string, startAtIso: string, endAtIso: string, nowIso?: string): boolean;
  listActiveSlots(driverId: string, nowIso?: string): ScheduledSlot[];
  holdSlot(cmd: HoldSlotCommand, nowIso?: string): HoldSlotResult;
  confirmSlot(cmd: ConfirmSlotCommand, nowIso?: string): ConfirmSlotResult;
  blockSlot(cmd: BlockSlotCommand, nowIso?: string): ConfirmSlotResult;
  releaseHold(driverId: string, quoteId: string): boolean;
  cancelBooking(driverId: string, bookingId: string, passengerId: string): boolean;
  tryMarkWebhookProcessed(messageId: string, nowIso?: string): boolean;
  tryConsumeMandate(mandateId: string, idempotencyKey: string, nowIso?: string): ConsumeMandateResult;
  close(): void;
}

export interface LlmNegotiationContext {
  policy: DriverPolicy;
  originalRequest: RideQuoteRequest;
  currentOffer: RideQuoteOffer;
  counterOffer: RideCounterOffer;
  route: RouteEstimate;
}

export interface LlmNegotiationProposal {
  decision: "accept_proposed" | "counter" | "reject";
  proposedFareCents: number;
  rationale: string;
  llmInvoked: boolean;
  tokensUsed: number;
}

export interface LlmNegotiationPort {
  evaluateException(ctx: LlmNegotiationContext): Promise<LlmNegotiationProposal>;
}

export interface PaymentPort {
  prepareSettlement(input: {
    bookingId: string;
    providerDriverId: string;
    grossFareCents: number;
    referralCreditCents: number;
    method: PaymentMethod;
  }): Promise<PaymentSettlementReceipt>;
}

export interface VerifiedPeer {
  agentId: string;
  scopes: string[];
}

export interface PeerAuthPort {
  issueToken(agentId: string, scopes?: string[], ttlSeconds?: number): Promise<string>;
  verifyToken(token: string): Promise<VerifiedPeer>;
}
