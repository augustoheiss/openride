import type {
  CancellationPolicy,
  DriverPolicy,
  GeoPoint,
  PaymentMethod,
  PaymentSettlementReceipt,
  PaymentSettlementStatus,
  RideCounterOffer,
  RideQuoteOffer,
  RideQuoteRequest,
} from "./schemas.js";
import type { CancellationActor, CancellationDenialCode } from "./cancellation-policy.js";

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
  status: "HELD" | "CONFIRMED" | "COMPLETED" | "CANCELLED" | "EXPIRED";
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

export interface BookingSettlementRecord {
  bookingId: string;
  driverId: string;
  passengerId: string;
  rideStatus: "CONFIRMED" | "COMPLETED" | "CANCELLED";
  paymentMethod: PaymentMethod;
  paymentStatus: PaymentSettlementStatus;
  referenceCode: string;
  grossFareCents: number;
  endToEndId?: string;
  refundId?: string;
  refundedCents: number;
  refundNote?: string;
  cancelledBy?: CancellationActor;
  cancelReason?: string;
  cancelledAtIso?: string;
  startedAtIso?: string;
  completedAtIso?: string;
  tripKm?: number;
  deadheadKm?: number;
  estimatedDurationMin?: number;
  actualDurationMin?: number;
  operatingCostCents?: number;
  referralCreditCents?: number;
  viaHandoffFromDriverId?: string;
  cancelTokenHash?: string;
  paymentConfirmedByDriverAtIso?: string;
  paymentConfirmedNote?: string;
  externalPaymentId?: string;
  externalPaymentProvider?: string;
  bookedAtIso: string;
  updatedAtIso: string;
}

export type LiveRideStatus =
  | "CONFIRMED"
  | "EN_ROUTE_PICKUP"
  | "ARRIVED_PICKUP"
  | "IN_PROGRESS"
  | "COMPLETED"
  | "CANCELLED";

export interface BookingLiveTrackingRecord {
  bookingId: string;
  driverId: string;
  liveStatus: LiveRideStatus;
  pickupLat?: number;
  pickupLng?: number;
  pickupLabel?: string;
  dropoffLat?: number;
  dropoffLng?: number;
  dropoffLabel?: string;
  driverLat?: number;
  driverLng?: number;
  driverSpeedKmh?: number;
  driverHeadingDeg?: number;
  arrivedPickupAtIso?: string;
  passengerBoardingConfirmedAtIso?: string;
  driverBoardingConfirmedAtIso?: string;
  boardingPinHash?: string;
  boardingPinEnc?: string;
  boardingPinVerifiedAtIso?: string;
  boardingPinFailedAttempts?: number;
  boardingPinTotalFailedAttempts?: number;
  boardingPinLockedUntilIso?: string;
  shareTokenHash?: string;
  shareTokenEnc?: string;
  sosTriggeredAtIso?: string;
  sosTriggeredBy?: "passenger" | "driver";
  sosLat?: number;
  sosLng?: number;
  passengerNotes?: string;
  passengerContactEnc?: string;
  terminatedEarlyReason?: string;
  terminatedAtLat?: number;
  terminatedAtLng?: number;
  updatedAtIso: string;
}

export interface BookingRouteBreadcrumbRecord {
  id: number;
  bookingId: string;
  driverId: string;
  passengerId?: string;
  lat: number;
  lng: number;
  speedKmh?: number;
  headingDeg?: number;
  recordedAtIso: string;
}

export type SafetyRecordingRole = "passenger" | "driver";
export type SafetyRecordingMediaKind = "audio" | "video" | "external";
export type SafetyRecordingStorageMode =
  | "local_device"
  | "emergency_vault"
  | "google_drive"
  | "external_seal";
export type SafetyRecordingStatus =
  | "RECORDING"
  | "SEALED"
  | "UPLOADED_VAULT"
  | "UPLOADED_DRIVE"
  | "PURGED";

export interface BookingSafetyRecordingRecord {
  recordingId: string;
  bookingId: string;
  driverId: string;
  passengerId: string;
  recordedByRole: SafetyRecordingRole;
  mediaKind: SafetyRecordingMediaKind;
  mimeType: string;
  storageMode: SafetyRecordingStorageMode;
  status: SafetyRecordingStatus;
  durationSec: number;
  byteSize: number;
  chunkCount: number;
  manifestSha256?: string;
  vaultFileId?: string;
  driveFileId?: string;
  driveWebUrl?: string;
  legalHold: boolean;
  startedAtIso: string;
  endedAtIso?: string;
  expiresAtIso?: string;
  purgedAtIso?: string;
  createdAtIso: string;
  updatedAtIso: string;
}

export interface PassengerBookingCountSummary {
  totalBookings: number;
  completedRides: number;
  cancelledRides: number;
  activeBookings: number;
}

export interface UpsertBookingSettlementInput {
  bookingId: string;
  driverId: string;
  passengerId: string;
  paymentMethod: PaymentMethod;
  paymentStatus: PaymentSettlementStatus;
  referenceCode: string;
  grossFareCents: number;
  cancelTokenHash?: string;
  bookedAtIso?: string;
  tripKm?: number;
  deadheadKm?: number;
  estimatedDurationMin?: number;
  operatingCostCents?: number;
  referralCreditCents?: number;
  viaHandoffFromDriverId?: string;
}

export type BeginCancellationResult =
  | {
      ok: true;
      needsPixApiRefund: boolean;
      needsByokPreAuthRelease?: boolean;
      needsByokCapturedRefund?: boolean;
      externalPaymentId?: string;
      externalPaymentProvider?: string;
      endToEndId?: string;
      refundId?: string;
      refundCents: number;
      retainedCents: number;
      refundPercent: number;
      explanation: string;
      settlement: BookingSettlementRecord;
    }
  | {
      ok: false;
      code: CancellationDenialCode | "BOOKING_NOT_FOUND";
      reason: string;
    };

export type MarkCompletedResult =
  | { ok: true; settlement: BookingSettlementRecord }
  | { ok: false; code: "BOOKING_NOT_FOUND" | "ALREADY_CANCELLED" | "ALREADY_COMPLETED"; reason: string };

export type MarkPaymentReceivedResult =
  | { ok: true; settlement: BookingSettlementRecord }
  | {
      ok: false;
      code: "BOOKING_NOT_FOUND" | "ALREADY_CANCELLED" | "INVALID_PAYMENT_STATE";
      reason: string;
    };

export interface ScheduleLedgerPort {
  isAvailable(driverId: string, startAtIso: string, endAtIso: string, nowIso?: string): boolean;
  listActiveSlots(driverId: string, nowIso?: string): ScheduledSlot[];
  getBookingById(driverId: string, bookingId: string): ScheduledSlot | undefined;
  holdSlot(cmd: HoldSlotCommand, nowIso?: string): HoldSlotResult;
  confirmSlot(cmd: ConfirmSlotCommand, nowIso?: string): ConfirmSlotResult;
  blockSlot(cmd: BlockSlotCommand, nowIso?: string): ConfirmSlotResult;
  removeManualBlock(driverId: string, slotId: string): boolean;
  releaseHold(driverId: string, quoteId: string): boolean;
  cancelBooking(driverId: string, bookingId: string, passengerId: string): boolean;
  upsertBookingSettlement(input: UpsertBookingSettlementInput): BookingSettlementRecord;
  getBookingSettlement(driverId: string, bookingId: string): BookingSettlementRecord | undefined;
  listBookingSettlements(driverId: string): BookingSettlementRecord[];
  listAllBookingSettlements?(driverId: string): BookingSettlementRecord[];
  markBookingStarted?(
    driverId: string,
    bookingId: string,
    startedAtIso?: string,
  ): BookingSettlementRecord | null;
  recordPixPaymentPaid(input: {
    driverId: string;
    bookingId?: string;
    referenceCode?: string;
    endToEndId: string;
    paidAmountCents: number;
    paidAtIso?: string;
  }): BookingSettlementRecord | null;
  beginBookingCancellation(input: {
    driverId: string;
    bookingId: string;
    actor: CancellationActor;
    reason: string;
    policy: CancellationPolicy;
    cancelledAtIso?: string;
  }): BeginCancellationResult;
  completeBookingRefund(input: {
    driverId: string;
    bookingId: string;
    status: "refunded" | "refund_pending";
    refundId: string;
    refundedCents: number;
    note?: string;
    nowIso?: string;
  }): BookingSettlementRecord | null;
  markBookingCompleted(
    driverId: string,
    bookingId: string,
    completedAtIso?: string,
  ): MarkCompletedResult;
  markPaymentReceivedByDriver?(
    driverId: string,
    bookingId: string,
    confirmedAtIso?: string,
    note?: string,
  ): MarkPaymentReceivedResult;
  recordByokPreAuthCreated?(input: {
    driverId: string;
    bookingId: string;
    externalPaymentId: string;
    provider: string;
    initialStatus?: "preauth_pending" | "preauth_held";
    nowIso?: string;
  }): BookingSettlementRecord | null;
  recordByokPreAuthHeld?(input: {
    driverId: string;
    bookingId: string;
    externalPaymentId: string;
    provider: string;
    nowIso?: string;
  }): BookingSettlementRecord | null;
  claimByokPreAuthForCapture?(
    driverId: string,
    bookingId: string,
    nowIso?: string,
  ): {
    ok: true;
    externalPaymentId: string;
    provider: string;
    grossFareCents: number;
    settlement: BookingSettlementRecord;
  } | {
    ok: false;
    reason: string;
  };
  completeByokPreAuthTransition?(input: {
    driverId: string;
    bookingId: string;
    status: "captured" | "voided" | "refund_pending" | "refunded";
    retainedCents?: number;
    refundedCents?: number;
    note?: string;
    nowIso?: string;
  }): BookingSettlementRecord | null;
  releaseByokCaptureToHeld?(
    driverId: string,
    bookingId: string,
    nowIso?: string,
  ): boolean;
  claimByokRefundRetry?(
    driverId: string,
    bookingId: string,
    nowIso?: string,
  ): BookingSettlementRecord | null;
  upsertBookingTracking(input: {
    bookingId: string;
    driverId: string;
    liveStatus: LiveRideStatus;
    pickupLat?: number;
    pickupLng?: number;
    pickupLabel?: string;
    dropoffLat?: number;
    dropoffLng?: number;
    dropoffLabel?: string;
    driverLat?: number;
    driverLng?: number;
    driverSpeedKmh?: number;
    driverHeadingDeg?: number;
    arrivedPickupAtIso?: string;
    boardingPinHash?: string;
    boardingPinEnc?: string;
    boardingPinVerifiedAtIso?: string;
    shareTokenHash?: string;
    shareTokenEnc?: string;
    passengerNotes?: string;
    passengerContactEnc?: string;
    updatedAtIso?: string;
  }): BookingLiveTrackingRecord;
  getBookingTracking(driverId: string, bookingId: string): BookingLiveTrackingRecord | undefined;
  listBookingTrackings(driverId: string): BookingLiveTrackingRecord[];
  purgeLiveTrackingByDriver?(driverId: string): number;
  purgeDriverLedgerData?(
    driverId: string,
    nowIso?: string,
  ): {
    anonymizedSettlements: number;
    deletedSlots: number;
    purgedMandates: number;
    clearedHandoffRefs: number;
  };
  purgePassengerLedgerData?(
    passengerId: string,
    nowIso?: string,
  ): {
    scrubbedTrackingRows: number;
    anonymizedSettlements: number;
    anonymizedSlots: number;
    purgedMandates: number;
  };
  confirmPassengerBoarding?(
    driverId: string,
    bookingId: string,
    nowIso?: string,
  ): BookingLiveTrackingRecord | null;
  recordFailedBoardingPinAttempt?(input: {
    driverId: string;
    bookingId: string;
    nowIso?: string;
    maxAttempts?: number;
    maxLifetimeAttempts?: number;
    lockMinutes?: number;
  }): {
    failedAttempts: number;
    totalFailedAttempts: number;
    lockedUntilIso?: string;
    locked: boolean;
    permanentlyLocked: boolean;
    justTriggeredLockout: boolean;
  } | null;
  claimRefundRetry?(
    driverId: string,
    bookingId: string,
    nowIso?: string,
  ): BookingSettlementRecord | null;
  releaseRefundRetryToPending?(
    driverId: string,
    bookingId: string,
    nowIso?: string,
  ): boolean;
  resetBoardingPinAttempts?(driverId: string, bookingId: string, nowIso?: string): void;
  recordEarlyTerminationAudit?(input: {
    driverId: string;
    bookingId: string;
    reason: string;
    lat?: number;
    lng?: number;
    nowIso?: string;
  }): BookingLiveTrackingRecord | null;
  countCompletedRides?(driverId: string): number;
  listPassengerSettlements?(passengerId: string, limit?: number): BookingSettlementRecord[];
  countPassengerBookings?(passengerId: string): PassengerBookingCountSummary;
  hasActiveInProgressRideForPassenger?(passengerId: string): boolean;
  recordSosAlert?(input: {
    driverId: string;
    bookingId: string;
    triggeredBy: "passenger" | "driver";
    lat?: number;
    lng?: number;
    nowIso?: string;
  }): BookingLiveTrackingRecord | null;
  findBookingTrackingByShareTokenHash?(
    shareTokenHash: string,
  ): BookingLiveTrackingRecord | undefined;
  listActiveConfirmedOrRunningBookings?(): Array<{
    slot: ScheduledSlot;
    settlement?: BookingSettlementRecord;
    tracking?: BookingLiveTrackingRecord;
  }>;
  appendRouteBreadcrumb?(input: {
    bookingId: string;
    driverId: string;
    passengerId?: string;
    lat: number;
    lng: number;
    speedKmh?: number;
    headingDeg?: number;
    recordedAtIso?: string;
  }): BookingRouteBreadcrumbRecord | null;
  listRouteBreadcrumbs?(
    driverId: string,
    bookingId: string,
    limit?: number,
  ): BookingRouteBreadcrumbRecord[];
  purgeRouteBreadcrumbsByDriver?(driverId: string): number;
  purgeRouteBreadcrumbsByPassenger?(passengerId: string): number;
  createSafetyRecording?(input: {
    recordingId: string;
    bookingId: string;
    driverId: string;
    passengerId: string;
    recordedByRole: SafetyRecordingRole;
    mediaKind: SafetyRecordingMediaKind;
    mimeType: string;
    storageMode: SafetyRecordingStorageMode;
    status?: SafetyRecordingStatus;
    startedAtIso?: string;
    expiresAtIso?: string;
  }): BookingSafetyRecordingRecord;
  updateSafetyRecording?(input: {
    recordingId: string;
    mimeType?: string;
    status?: SafetyRecordingStatus;
    storageMode?: SafetyRecordingStorageMode;
    durationSec?: number;
    byteSize?: number;
    chunkCount?: number;
    manifestSha256?: string;
    vaultFileId?: string | null;
    driveFileId?: string | null;
    driveWebUrl?: string | null;
    legalHold?: boolean;
    endedAtIso?: string;
    expiresAtIso?: string;
    purgedAtIso?: string;
    nowIso?: string;
  }): BookingSafetyRecordingRecord | null;
  getSafetyRecording?(recordingId: string): BookingSafetyRecordingRecord | undefined;
  listSafetyRecordingsForBooking?(
    driverId: string,
    bookingId: string,
  ): BookingSafetyRecordingRecord[];
  listSafetyRecordingsByPassenger?(
    passengerId: string,
    limit?: number,
  ): BookingSafetyRecordingRecord[];
  listSafetyRecordingsByDriver?(
    driverId: string,
    limit?: number,
  ): BookingSafetyRecordingRecord[];
  setLegalHoldOnBookingRecordings?(
    driverId: string,
    bookingId: string,
    nowIso?: string,
  ): number;
  reconcilePurgedSafetyVaultFiles?(vaultFileIds: string[], nowIso?: string): number;
  purgeSafetyRecordingsByPassenger?(passengerId: string): { deletedRows: number; vaultFileIds: string[] };
  purgeSafetyRecordingsByDriver?(driverId: string): { deletedRows: number; vaultFileIds: string[] };
  tryMarkWebhookProcessed(messageId: string, nowIso?: string): boolean;
  isMandateReplayed(mandateId: string, idempotencyKey: string): boolean;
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

export interface PixRefundCommand {
  providerDriverId: string;
  bookingId: string;
  endToEndId: string;
  refundId: string;
  amountCents: number;
  reason: string;
}

export type PixRefundResult =
  | {
      ok: true;
      status: "refunded";
      refundId: string;
      endToEndId: string;
      refundedAmountCents: number;
      providerReference: string;
    }
  | {
      ok: false;
      code: "INSUFFICIENT_FUNDS" | "PROVIDER_NOT_CONFIGURED" | "PROVIDER_ERROR";
      reason: string;
    };

export interface PaymentPort {
  prepareSettlement(input: {
    bookingId: string;
    providerDriverId: string;
    grossFareCents: number;
    referralCreditCents: number;
    method: PaymentMethod;
  }): Promise<PaymentSettlementReceipt>;
  refundPixPayment?(cmd: PixRefundCommand): Promise<PixRefundResult>;
}

export interface VerifiedPeer {
  agentId: string;
  scopes: string[];
}

export interface PeerAuthPort {
  issueToken(
    agentId: string,
    scopes?: string[],
    ttlSeconds?: number,
    audience?: string,
  ): Promise<string>;
  verifyToken(token: string, expectedAudience?: string): Promise<VerifiedPeer>;
}
