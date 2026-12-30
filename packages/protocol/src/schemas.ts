import { z } from "zod";
import { ServiceRoleSchema } from "./service-roles.js";

export const OPENRIDE_PROTOCOL_VERSION = "0.1.0" as const;
export const OPENRIDE_APP_VERSION = "0.9.1" as const;
export const OPENRIDE_EXTENSION_URI = "https://openride.dev/ext/mobility/v1" as const;
export const OPENRIDE_FINANCE_EXTENSION_URI = "https://openride.dev/ext/driver-finance/v1" as const;

export const GeoPointSchema = z.object({
  lat: z.number().min(-90).max(90),
  lng: z.number().min(-180).max(180),
});
export type GeoPoint = z.infer<typeof GeoPointSchema>;

export const RidePlaceSchema = GeoPointSchema.extend({
  zoneLabel: z.string().min(2).max(120),
  /** Detailed street address is only exchanged after HOLD/CONFIRMED, never in public discovery */
  addressDetail: z.string().max(240).optional(),
});
export type RidePlace = z.infer<typeof RidePlaceSchema>;

export const VehicleClassSchema = z.enum(["sedan", "suv", "executive", "van"]);
export type VehicleClass = z.infer<typeof VehicleClassSchema>;

export const ComplianceDeclarationSchema = z.object({
  hasEarDeclaration: z.boolean(),
  hasAppInsuranceDeclaration: z.boolean(),
  verificationLevel: z.enum(["self_declared", "network_vouched", "kyc_verified"]),
});
export type ComplianceDeclaration = z.infer<typeof ComplianceDeclarationSchema>;

export const ServiceAreaSchema = z.object({
  city: z.string().min(2).max(80),
  state: z.string().length(2),
  coverageZones: z.array(z.string().min(2).max(80)).min(1),
});
export type ServiceArea = z.infer<typeof ServiceAreaSchema>;

export const SAFE_IDENTIFIER_RE = /^[A-Za-z0-9._:-]{2,64}$/;

export const OpenRideAgentCardMetadataSchema = z.object({
  protocolVersion: z.literal(OPENRIDE_PROTOCOL_VERSION),
  driverId: z.string().regex(SAFE_IDENTIFIER_RE, "driverId must contain only safe ASCII identifier characters"),
  displayName: z.string().min(2).max(80),
  serviceArea: ServiceAreaSchema,
  vehicleClass: VehicleClassSchema,
  acceptsScheduled: z.boolean(),
  supportsHandoff: z.boolean(),
  compliance: ComplianceDeclarationSchema,
});
export type OpenRideAgentCardMetadata = z.infer<typeof OpenRideAgentCardMetadataSchema>;

export const WorkingWindowSchema = z
  .object({
    /** 0 = Sunday ... 6 = Saturday */
    dayOfWeek: z.number().int().min(0).max(6),
    startHour: z.number().int().min(0).max(23),
    endHour: z.number().int().min(1).max(24),
  })
  .refine((w) => w.endHour > w.startHour, {
    message: "endHour must be greater than startHour",
  });
export type WorkingWindow = z.infer<typeof WorkingWindowSchema>;

export const TrustedPeerSchema = z.object({
  agentId: z.string().regex(SAFE_IDENTIFIER_RE, "agentId must contain only safe ASCII identifier characters"),
  displayName: z.string().min(2).max(80),
  url: z.string().url(),
  /** Referral credit in integer cents agreed bilaterally when handing off a confirmed ride */
  referralCreditCents: z.number().int().min(0).max(10_000),
});
export type TrustedPeer = z.infer<typeof TrustedPeerSchema>;

export const HandoffPolicySchema = z.object({
  enabled: z.boolean(),
  /** Hard upper bound (3) prevents unbounded handoff chains */
  maxHops: z.number().int().min(0).max(3),
  timeoutMs: z.number().int().min(250).max(15_000),
  maxFanOut: z.number().int().min(1).max(10),
});
export type HandoffPolicy = z.infer<typeof HandoffPolicySchema>;

export const PaymentModeSchema = z.enum([
  "pix_on_pickup",
  "tap_to_pay_on_pickup",
  "pix_api_prepaid",
  "card_preauth_byok",
]);
export type PaymentMode = z.infer<typeof PaymentModeSchema>;

export const PaymentMethodSchema = z.enum([
  "pix_direct",
  "pix_scheduled",
  "pix_on_pickup",
  "pix_api_prepaid",
  "tap_to_pay_on_pickup",
  "driver_payment_link",
  "cash_on_pickup",
  "card_preauth_byok",
]);
export type PaymentMethod = z.infer<typeof PaymentMethodSchema>;

export const CancellationPolicySchema = z.object({
  /** Free 100% cancellation window immediately after confirming booking */
  freeGraceMinutesAfterBooking: z.number().int().min(0).max(60).default(5),
  /** Minimum hours before scheduled pickup for 100% passenger refund */
  freeCancelMinHoursBeforePickup: z.number().min(0).max(72).default(1),
  /** Refund percentage when passenger cancels after the free advance window but before pickup */
  latePassengerRefundPercent: z.number().int().min(0).max(100).default(80),
  /** Refund percentage when the driver cancels before completion (always defaults to 100%) */
  driverCancelRefundPercent: z.number().int().min(100).max(100).default(100),
});
export type CancellationPolicy = z.infer<typeof CancellationPolicySchema>;

export const DriverPolicySchema = z.object({
  driverId: z.string().regex(SAFE_IDENTIFIER_RE, "driverId must contain only safe ASCII identifier characters"),
  displayName: z.string().min(2).max(80),
  vehicleClass: VehicleClassSchema,
  serviceArea: ServiceAreaSchema,
  baseLocation: GeoPointSchema,
  baseFareCents: z.number().int().min(0),
  pricePerKmCents: z.number().int().positive(),
  pricePerMinCents: z.number().int().min(0),
  minFareCents: z.number().int().positive(),
  operatingCostPerKmCents: z.number().int().min(0),
  minNetPerKmCents: z.number().int().positive(),
  extraWaitPerMinCents: z.number().int().min(0).default(100),
  maxDeadheadKm: z.number().positive(),
  quoteTtlSeconds: z.number().int().min(5).max(3600).default(180),
  holdTtlSeconds: z.number().int().min(1).max(900).default(180),
  maxActiveHoldsPerPassenger: z.number().int().min(1).max(5).default(1),
  avoidZones: z.array(z.string().min(2)).default([]),
  /** Optional IANA timezone for evaluating workingHours (e.g. "America/Sao_Paulo"). Unset preserves ISO offset / UTC. */
  timezone: z.string().min(3).max(64).optional(),
  /** Empty array means 24/7 availability */
  workingHours: z.array(WorkingWindowSchema).default([]),
  trustedPeers: z.array(TrustedPeerSchema).default([]),
  handoff: HandoffPolicySchema,
  compliance: ComplianceDeclarationSchema,
  defaultPaymentMode: PaymentModeSchema.default("pix_on_pickup"),
  /** Wave 29 BYOP: optional explicit list of direct payment methods accepted by this driver */
  acceptedPaymentMethods: z.array(PaymentMethodSchema).min(1).max(8).optional(),
  cancellationPolicy: CancellationPolicySchema.default({
    freeGraceMinutesAfterBooking: 5,
    freeCancelMinHoursBeforePickup: 1,
    latePassengerRefundPercent: 80,
    driverCancelRefundPercent: 100,
  }),
  /** RFC-0002 optional universal service role / job title & capabilities (defaults to mobility.passenger.private) */
  primaryRole: ServiceRoleSchema.optional(),
  serviceRoles: z.array(ServiceRoleSchema).min(1).max(8).optional(),
  jobTitle: z.string().min(2).max(80).optional(),
  capabilities: z.record(z.string(), z.unknown()).optional(),
});
export type DriverPolicy = z.infer<typeof DriverPolicySchema>;

export const RideQuoteRequestSchema = z.object({
  kind: z.literal("openride.quote_request"),
  requestId: z.string().min(3).max(128),
  passengerId: z.string().min(2).max(64),
  pickup: RidePlaceSchema,
  dropoff: RidePlaceSchema,
  scheduledAtIso: z.string().datetime({ offset: true }),
  passengersCount: z.number().int().min(1).max(8).default(1),
  luggageNotes: z.string().max(240).optional(),
  maxBudgetCents: z.number().int().positive().optional(),
  allowHandoff: z.boolean().default(true),
  /** Optional RFC-0002 service role & structured role payload (e.g. tow truck rescue parameters) */
  serviceRole: ServiceRoleSchema.optional(),
  rolePayload: z.record(z.string(), z.unknown()).optional(),
});
export type RideQuoteRequest = z.infer<typeof RideQuoteRequestSchema>;

export const RideHandoffRequestSchema = z.object({
  kind: z.literal("openride.handoff_request"),
  handoffId: z.string().min(3).max(128),
  originDriverId: z.string().min(2).max(64),
  hopCount: z.number().int().min(1).max(3),
  maxHops: z.number().int().min(1).max(3),
  visitedAgentIds: z.array(z.string().min(2)).min(1),
  deadlineIso: z.string().datetime({ offset: true }),
  referralCreditCents: z.number().int().min(0).max(10_000),
  rideRequest: RideQuoteRequestSchema,
});
export type RideHandoffRequest = z.infer<typeof RideHandoffRequestSchema>;

export const RideCounterOfferSchema = z.object({
  kind: z.literal("openride.counter_offer"),
  quoteId: z.string().min(3).max(128),
  passengerId: z.string().min(2).max(64),
  proposedFareCents: z.number().int().positive(),
  extraWaitMinutes: z.number().int().min(0).max(240).default(0),
  notes: z.string().max(400).default(""),
});
export type RideCounterOffer = z.infer<typeof RideCounterOfferSchema>;

export const RideConfirmCommandSchema = z.object({
  kind: z.literal("openride.confirm_booking"),
  idempotencyKey: z.string().min(4).max(128),
  quoteId: z.string().min(3).max(128),
  passengerId: z.string().min(2).max(64),
  acceptedFareCents: z.number().int().positive(),
  paymentMethod: PaymentMethodSchema.default("pix_direct"),
  pickupAddressDetail: z.string().max(240).optional(),
  /** Optional AP2-style compact JWS (Ed25519) authorizing maxAmountCents for this quoteId */
  paymentMandateJws: z.string().min(20).max(4096).optional(),
  /** Ed25519 public key JWK verifying paymentMandateJws */
  passengerPublicKeyJwk: z.record(z.string(), z.unknown()).optional(),
  /** Optional SHA-256 hex hash of a client-generated secret cancelToken for SEC-C1 A2A cancellation / saga rollback */
  cancelTokenHash: z.string().regex(/^[0-9a-f]{64}$/).optional(),
});
export type RideConfirmCommand = z.infer<typeof RideConfirmCommandSchema>;

export const RideCancelCommandSchema = z.object({
  kind: z.literal("openride.cancel_booking"),
  bookingId: z.string().min(3).max(128),
  passengerId: z.string().min(2).max(64),
  actor: z.enum(["passenger", "driver"]).default("passenger"),
  reason: z.string().max(240).default("passenger_requested"),
  /** Secret cancelToken issued at booking confirmation (required when actor === "passenger") */
  cancelToken: z.string().min(8).max(128).optional(),
});
export type RideCancelCommand = z.infer<typeof RideCancelCommandSchema>;

export const FinancePeriodKindSchema = z.enum([
  "day",
  "week",
  "month",
  "year",
  "by_year",
  "all",
  "custom",
]);
export type FinancePeriodKind = z.infer<typeof FinancePeriodKindSchema>;

export const DriverFinanceSummaryQuerySchema = z.object({
  kind: z.literal("openride.finance.summary"),
  requestId: z.string().min(2).max(128).default("fin_req"),
  period: FinancePeriodKindSchema.default("month"),
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  timezone: z.string().min(2).max(64).optional(),
});
export type DriverFinanceSummaryQuery = z.infer<typeof DriverFinanceSummaryQuerySchema>;

export const DriverFinanceAnalystContextQuerySchema = z.object({
  kind: z.literal("openride.finance.analyst_context"),
  requestId: z.string().min(2).max(128).default("fin_analyst"),
  period: FinancePeriodKindSchema.default("month"),
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  timezone: z.string().min(2).max(64).optional(),
});
export type DriverFinanceAnalystContextQuery = z.infer<
  typeof DriverFinanceAnalystContextQuerySchema
>;

export const DriverFinanceRecordEntryActionSchema = z.object({
  kind: z.literal("openride.finance.record_entry"),
  requestId: z.string().min(2).max(128).default("fin_record"),
  entryType: z.enum([
    "revenue",
    "expense",
    "deposit",
    "waiver",
    "partner_in",
    "partner_out",
  ]),
  category: z.string().min(2).max(64),
  amountCents: z.number().int().min(0),
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  description: z.string().max(240).optional(),
  odometerKm: z.number().min(0).max(5_000_000).optional(),
  liters: z.number().min(0).max(1000).optional(),
  periodStart: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  periodEnd: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  sourceRef: z.string().max(128).optional(),
});
export type DriverFinanceRecordEntryAction = z.infer<typeof DriverFinanceRecordEntryActionSchema>;

export const DriverFinanceCpkCheckQuerySchema = z.object({
  kind: z.literal("openride.finance.cpk_check"),
  requestId: z.string().min(2).max(128).default("fin_cpk"),
});
export type DriverFinanceCpkCheckQuery = z.infer<typeof DriverFinanceCpkCheckQuerySchema>;

export const RideStatusQuerySchema = z.object({
  kind: z.literal("openride.ride_status"),
  requestId: z.string().min(2).max(128).default("status_req"),
  bookingId: z.string().min(3).max(128),
  passengerId: z.string().min(2).max(64),
});
export type RideStatusQuery = z.infer<typeof RideStatusQuerySchema>;

export const OpenRideActionSchema = z.discriminatedUnion("kind", [
  RideQuoteRequestSchema,
  RideHandoffRequestSchema,
  RideCounterOfferSchema,
  RideConfirmCommandSchema,
  RideCancelCommandSchema,
  RideStatusQuerySchema,
  DriverFinanceSummaryQuerySchema,
  DriverFinanceAnalystContextQuerySchema,
  DriverFinanceRecordEntryActionSchema,
  DriverFinanceCpkCheckQuerySchema,
]);
export type OpenRideAction = z.infer<typeof OpenRideActionSchema>;

export const PolicyAuditSchema = z.object({
  deterministic: z.boolean(),
  llmInvoked: z.boolean(),
  llmTokensUsed: z.number().int().min(0),
  guardPassed: z.literal(true),
  note: z.string().max(240).optional(),
});
export type PolicyAudit = z.infer<typeof PolicyAuditSchema>;

export const QuotePricingBreakdownSchema = z.object({
  calloutBaseCents: z.number().int().min(0).optional(),
  deadheadFeeCents: z.number().int().min(0).optional(),
  loadedDistanceFeeCents: z.number().int().min(0).optional(),
  wheelSkatesAddonCents: z.number().int().min(0).optional(),
  winchAddonCents: z.number().int().min(0).optional(),
  nightEmergencyAddonCents: z.number().int().min(0).optional(),
  undergroundGarageAddonCents: z.number().int().min(0).optional(),
  extraWaitFeeCents: z.number().int().min(0).optional(),
  tollsFeeCents: z.number().int().min(0).optional(),
  floorAdjustmentCents: z.number().int().min(0).optional(),
});
export type QuotePricingBreakdown = z.infer<typeof QuotePricingBreakdownSchema>;

export const RideQuoteOfferSchema = z.object({
  kind: z.literal("openride.quote_offer"),
  quoteId: z.string().min(3).max(128),
  requestId: z.string().min(3).max(128),
  providerDriverId: z.string().min(2).max(64),
  providerDisplayName: z.string().min(2).max(80),
  providerUrl: z.string().url(),
  viaHandoffFromDriverId: z.string().min(2).max(64).optional(),
  handoffChain: z.array(z.string().min(2)).min(1),
  referralCreditCents: z.number().int().min(0),
  fareCents: z.number().int().positive(),
  fareBrl: z.number().positive(),
  estimatedDistanceKm: z.number().positive(),
  estimatedDurationMin: z.number().int().positive(),
  deadheadKm: z.number().min(0),
  scheduledAtIso: z.string().datetime({ offset: true }),
  estimatedEndAtIso: z.string().datetime({ offset: true }),
  expiresAtIso: z.string().datetime({ offset: true }),
  policyAudit: PolicyAuditSchema,
  pricingBreakdown: QuotePricingBreakdownSchema.optional(),
});
export type RideQuoteOffer = z.infer<typeof RideQuoteOfferSchema>;

export const RejectionCodeSchema = z.enum([
  "AVOIDED_ZONE",
  "DEADHEAD_EXCEEDED",
  "BELOW_MIN_FARE",
  "BELOW_MIN_NET_PER_KM",
  "OUTSIDE_WORKING_HOURS",
  "BUDGET_BELOW_POLICY_FLOOR",
  "POLICY_FLOOR_VIOLATION",
  "SCHEDULE_BUSY_NO_HANDOFF",
  "HANDOFF_EXHAUSTED",
  "HANDOFF_CYCLE_DETECTED",
  "HANDOFF_MAX_HOPS_EXCEEDED",
  "HANDOFF_DEADLINE_EXPIRED",
  "QUOTE_NOT_FOUND",
  "QUOTE_EXPIRED",
  "FARE_MISMATCH",
  "SLOT_CONFLICT",
  "HOLD_LIMIT_EXCEEDED",
  "UNAUTHORIZED_PEER",
  "MANDATE_INVALID",
  "MANDATE_AMOUNT_EXCEEDED",
  "MANDATE_REPLAYED",
  "BOOKING_ALREADY_COMPLETED",
  "RIDE_ALREADY_STARTED",
  "RIDE_ALREADY_ENDED",
  "DRIVER_NOT_VERIFIED",
  "DRIVER_CNH_EXPIRED",
  "PAYMENT_MODE_REQUIRED",
  "PAYMENT_METHOD_NOT_ACCEPTED",
  "SCHEDULE_IN_PAST",
  "INVALID_CANCEL_TOKEN",
  "UNAUTHORIZED_FINANCE_ACCESS",
  "PASSENGER_SPOOFING_BLOCKED",
  "BOOKING_NOT_FOUND",
  "CAPABILITY_MISMATCH",
  "CARPOOL_COST_CAP_EXCEEDED",
  "INVALID_ACTION",
]);
export type RejectionCode = z.infer<typeof RejectionCodeSchema>;

export const RideRejectionSchema = z.object({
  kind: z.literal("openride.rejection"),
  requestId: z.string().min(1),
  providerDriverId: z.string().min(2),
  code: RejectionCodeSchema,
  reason: z.string().min(2).max(300),
  attemptedHandoffPeers: z.array(z.string()).default([]),
  llmTokensUsed: z.number().int().min(0).default(0),
});
export type RideRejection = z.infer<typeof RideRejectionSchema>;

export const PaymentSettlementStatusSchema = z.enum([
  "pay_on_pickup",
  "pay_on_pickup_confirmed",
  "pending_direct_pix",
  "confirmed_direct_pix",
  "awaiting_driver_payment_link",
  "paid_pix_api",
  "preauth_pending",
  "preauth_held",
  "capturing",
  "captured",
  "voided",
  "refunding",
  "refund_pending",
  "refunded",
]);
export type PaymentSettlementStatus = z.infer<typeof PaymentSettlementStatusSchema>;

export const PaymentSettlementReceiptSchema = z.object({
  method: PaymentMethodSchema,
  referenceCode: z.string().min(4).max(128),
  status: PaymentSettlementStatusSchema,
  grossFareCents: z.number().int().positive(),
  driverNetCents: z.number().int().positive(),
  platformFeeCents: z.number().int().min(0),
  referralCreditCents: z.number().int().min(0),
  /** Optional official BCB EMV BR Code ("Pix Copia e Cola") payload when driver Pix key is configured */
  pixPayload: z.string().min(20).max(512).optional(),
  /** Optional allowlisted direct checkout link owned by the driver (Google Pay / Apple Pay / Card) */
  paymentLinkUrl: z.string().url().max(300).optional(),
  paymentLinkProviderLabel: z.string().min(2).max(64).optional(),
  /** Optional BYOK Hold -> Capture checkout URL on the driver's own Stripe / Mercado Pago account */
  preauthCheckoutUrl: z.string().url().max(600).optional(),
  preauthProvider: z.enum(["stripe", "mercadopago", "byok_simulator"]).optional(),
  externalPaymentId: z.string().min(4).max(128).optional(),
  /** Optional on-pickup contactless hints (e.g. Google Pay, Apple Pay, Card NFC, Pix) */
  onPickupAcceptedHints: z.array(z.string().min(2).max(48)).max(6).optional(),
  /** Timestamp when driver confirmed receiving direct on-pickup/link payment */
  paymentConfirmedByDriverAtIso: z.string().datetime({ offset: true }).optional(),
  /** Official BCB endToEndId once Pix API payment is confirmed */
  endToEndId: z.string().min(8).max(64).optional(),
  refundId: z.string().min(4).max(64).optional(),
  refundedAmountCents: z.number().int().min(0).optional(),
  refundPolicySummary: z.string().max(400).optional(),
});
export type PaymentSettlementReceipt = z.infer<typeof PaymentSettlementReceiptSchema>;

export const MandateVerificationSummarySchema = z.object({
  verified: z.literal(true),
  protocol: z.literal("ap2-openride-v1"),
  mandateId: z.string().min(4).max(128),
  mandateHash: z.string().length(64),
  maxAmountCents: z.number().int().positive(),
});
export type MandateVerificationSummary = z.infer<typeof MandateVerificationSummarySchema>;

export const RideBookingReceiptSchema = z.object({
  kind: z.literal("openride.booking_receipt"),
  bookingId: z.string().min(3).max(128),
  idempotencyKey: z.string().min(4).max(128),
  quoteId: z.string().min(3).max(128),
  requestId: z.string().min(3).max(128),
  providerDriverId: z.string().min(2).max(64),
  providerDisplayName: z.string().min(2).max(80),
  viaHandoffFromDriverId: z.string().min(2).max(64).optional(),
  handoffChain: z.array(z.string()).min(1),
  passengerId: z.string().min(2).max(64),
  scheduledAtIso: z.string().datetime({ offset: true }),
  estimatedEndAtIso: z.string().datetime({ offset: true }),
  fareCents: z.number().int().positive(),
  fareBrl: z.number().positive(),
  paymentSettlement: PaymentSettlementReceiptSchema,
  mandateVerification: MandateVerificationSummarySchema.optional(),
  boardingPin: z.string().regex(/^\d{4}$/).optional(),
  shareTrackingUrl: z.string().url().optional(),
  confirmedAtIso: z.string().datetime({ offset: true }),
});
export type RideBookingReceipt = z.infer<typeof RideBookingReceiptSchema>;

export const RideCancellationReceiptSchema = z.object({
  kind: z.literal("openride.cancellation_receipt"),
  bookingId: z.string().min(3).max(128),
  providerDriverId: z.string().min(2).max(64),
  cancelledBy: z.enum(["passenger", "driver"]),
  cancelledAtIso: z.string().datetime({ offset: true }),
  reason: z.string().max(240),
  paymentStatus: PaymentSettlementStatusSchema,
  refundRequired: z.boolean(),
  refundAmountCents: z.number().int().min(0),
  retainedAmountCents: z.number().int().min(0),
  refundPercent: z.number().int().min(0).max(100),
  refundId: z.string().min(4).max(64).optional(),
  endToEndId: z.string().min(8).max(64).optional(),
  explanation: z.string().max(400),
});
export type RideCancellationReceipt = z.infer<typeof RideCancellationReceiptSchema>;

export const DriverFinanceResponseSchema = z.object({
  kind: z.literal("openride.finance.response"),
  requestId: z.string().min(1).max(128),
  driverId: z.string().min(2).max(64),
  action: z.enum([
    "openride.finance.summary",
    "openride.finance.analyst_context",
    "openride.finance.record_entry",
    "openride.finance.cpk_check",
  ]),
  generatedAtIso: z.string().datetime({ offset: true }),
  llmTokensUsed: z.literal(0),
  payload: z.record(z.string(), z.unknown()),
});
export type DriverFinanceResponse = z.infer<typeof DriverFinanceResponseSchema>;

export const RideStatusResponseSchema = z.object({
  kind: z.literal("openride.ride_status_response"),
  requestId: z.string().min(1).max(128),
  bookingId: z.string().min(3).max(128),
  driverId: z.string().min(2).max(64),
  liveStatus: z.enum([
    "CONFIRMED",
    "EN_ROUTE_PICKUP",
    "ARRIVED_PICKUP",
    "IN_PROGRESS",
    "COMPLETED",
    "CANCELLED",
  ]),
  boardingPin: z.string().regex(/^\d{4}$/).optional(),
  boardingPinVerifiedAtIso: z.string().datetime({ offset: true }).optional(),
  shareTrackingUrl: z.string().url().optional(),
  driverPosition: z
    .object({
      lat: z.number().min(-90).max(90),
      lng: z.number().min(-180).max(180),
      speedKmh: z.number().min(0).optional(),
      headingDeg: z.number().min(0).max(360).optional(),
    })
    .optional(),
  etaMinutes: z.number().int().min(0).optional(),
  remainingKm: z.number().min(0).optional(),
  sosAlert: z
    .object({
      triggeredAtIso: z.string().datetime({ offset: true }),
      triggeredBy: z.enum(["passenger", "driver"]),
    })
    .optional(),
  recordingActiveByDriver: z.boolean().optional(),
  recordingActiveByPassenger: z.boolean().optional(),
  updatedAtIso: z.string().datetime({ offset: true }),
});
export type RideStatusResponse = z.infer<typeof RideStatusResponseSchema>;

export const OpenRideResponseSchema = z.discriminatedUnion("kind", [
  RideQuoteOfferSchema,
  RideRejectionSchema,
  RideBookingReceiptSchema,
  RideCancellationReceiptSchema,
  RideStatusResponseSchema,
  DriverFinanceResponseSchema,
]);
export type OpenRideResponse = z.infer<typeof OpenRideResponseSchema>;
