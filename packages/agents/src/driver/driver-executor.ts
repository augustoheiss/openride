import crypto from "node:crypto";
import {
  AgentEvent,
  type AgentExecutor,
  type ExecutionEventBus,
  type RequestContext,
} from "@a2a-js/sdk/server";
import {
  MandateVerificationError,
  OpenRideActionSchema,
  PolicyViolationError,
  centsToBrl,
  evaluateDeliveryPolicy,
  evaluateFreightMovingPolicy,
  evaluateMerchantOrderPolicy,
  evaluatePolicyForRequest,
  evaluateTowTruckPolicy,
  isPaymentMethodAcceptedByPolicy,
  isRoleEnabled,
  isWithinWorkingHours,
  matchesServiceRoleFilter,
  validateProposedOffer,
  verifyPaymentMandate,
  type DriverFinanceAnalystContextQuery,
  type DriverFinanceCpkCheckQuery,
  type DriverFinanceRecordEntryAction,
  type DriverFinanceResponse,
  type DriverFinanceSummaryQuery,
  type DriverPolicy,
  type LlmNegotiationPort,
  type MandateVerificationSummary,
  type PaymentPort,
  type RejectionCode,
  type RideBookingReceipt,
  type RideCancelCommand,
  type RideCancellationReceipt,
  type RideConfirmCommand,
  type RideCounterOffer,
  type RideHandoffRequest,
  type RideQuoteOffer,
  type RideQuoteRequest,
  type RideRejection,
  type RideStatusQuery,
  type RideStatusResponse,
  type RouteEstimate,
  type ScheduleLedgerPort,
} from "@openride/protocol";
import type { EmbeddedMcpDriverToolkit } from "@openride/mcp-driver-tools";
import {
  Role,
  TaskState,
  createOpenRideArtifact,
  createOpenRideMessage,
  extractDataPayloadFromParts,
  type AgentTraceEvent,
} from "../a2a-helpers.js";
import { HandoffCoordinator, validateIncomingHandoff } from "./handoff-coordinator.js";

interface StoredQuote {
  offer: RideQuoteOffer;
  request: RideQuoteRequest;
  route: RouteEstimate;
  referralCreditCents: number;
  baseEstimatedEndAtIso: string;
}

export type DriverFinanceAction =
  | DriverFinanceSummaryQuery
  | DriverFinanceAnalystContextQuery
  | DriverFinanceRecordEntryAction
  | DriverFinanceCpkCheckQuery;

export type DriverFinanceActionHandler = (
  action: DriverFinanceAction,
  actor: { agentId: string; scopes: string[] },
) => Promise<Record<string, unknown>> | Record<string, unknown>;

export type DriverBookingConfirmedHook = (input: {
  bookingId: string;
  driverId: string;
  passengerId: string;
  confirmedAtIso: string;
}) => Promise<{ boardingPin?: string; shareTrackingUrl?: string } | void> | { boardingPin?: string; shareTrackingUrl?: string } | void;

export type DriverRideStatusHandler = (input: {
  requestId: string;
  bookingId: string;
  driverId: string;
  passengerId: string;
}) => Promise<RideStatusResponse | null> | RideStatusResponse | null;

export type DriverByokPreAuthReleaseHook = (input: {
  driverId: string;
  bookingId: string;
  externalPaymentId: string;
  retainedCents: number;
  refundCents: number;
  isCapturedRefund: boolean;
  baseExplanation: string;
}) => Promise<{
  finalStatus: "voided" | "captured" | "refunded" | "refund_pending";
  explanation: string;
}>;

export interface DriverAgentExecutorOptions {
  policy: DriverPolicy;
  getPublicUrl: () => string;
  mcpToolkit: EmbeddedMcpDriverToolkit;
  ledger: ScheduleLedgerPort;
  paymentPort: PaymentPort;
  llmNegotiationPort: LlmNegotiationPort;
  handoffCoordinator: HandoffCoordinator;
  requirePeerAuthForHandoff: boolean;
  /** Require authenticated passenger (or internal gateway auth) for passenger A2A actions */
  requireAuthenticatedPassenger?: boolean;
  /** Enforce that scheduledAtIso is not in the past (enabled in real mode) */
  enforceFutureSchedule?: boolean;
  /** Optional clock override for testing */
  now?: () => Date;
  /** Require secret cancelToken on A2A passenger cancellations (default: true) */
  requirePassengerCancelToken?: boolean;
  /** Optional allowlist of trusted Ed25519 public JWKs for AP2 payment mandates */
  trustedMandatePublicKeys?: ReadonlyArray<Record<string, unknown>>;
  /** P3: Optional OPENRIDE_ENABLED_ROLES rollout allowlist enforced on direct A2A quotes too */
  enabledRoles?: ReadonlySet<string> | null;
  /** Private authenticated A2A finance handler (never exposed on public AgentCard) */
  financeActionHandler?: DriverFinanceActionHandler;
  /** Optional gateway hook invoked after A2A confirm_booking to attach boarding PIN & share URL */
  onBookingConfirmed?: DriverBookingConfirmedHook;
  /** Optional gateway handler for openride.ride_status queries */
  rideStatusHandler?: DriverRideStatusHandler;
  /** Optional gateway hook invoked after A2A cancel_booking to void/capture/refund BYOK card holds */
  onReleaseByokPreAuth?: DriverByokPreAuthReleaseHook;
  onTrace?: (event: AgentTraceEvent) => void;
}

export class DriverAgentExecutor implements AgentExecutor {
  private static readonly MAX_RECEIPTS_CACHE = 1000;
  private static readonly MAX_QUOTES_CACHE = 2000;
  private readonly quotes = new Map<string, StoredQuote>();
  private readonly receiptsByIdempotency = new Map<string, RideBookingReceipt>();

  constructor(private readonly opts: DriverAgentExecutorOptions) {}

  private pruneExpiredQuotesAndReceipts(nowMs: number = Date.now()): void {
    const expiredCutoffMs = nowMs - 5 * 60_000;
    for (const [quoteId, stored] of this.quotes.entries()) {
      if (Date.parse(stored.offer.expiresAtIso) < expiredCutoffMs) {
        this.quotes.delete(quoteId);
      }
    }
    while (this.quotes.size > DriverAgentExecutor.MAX_QUOTES_CACHE) {
      const oldestQuoteKey = this.quotes.keys().next().value;
      if (oldestQuoteKey === undefined) break;
      this.quotes.delete(oldestQuoteKey);
    }
    while (this.receiptsByIdempotency.size > DriverAgentExecutor.MAX_RECEIPTS_CACHE) {
      const oldestKey = this.receiptsByIdempotency.keys().next().value;
      if (oldestKey === undefined) break;
      this.receiptsByIdempotency.delete(oldestKey);
    }
  }

  private trace(
    phase: AgentTraceEvent["phase"],
    summary: string,
    data?: Record<string, unknown>,
  ): void {
    this.opts.onTrace?.({
      timestampIso: new Date().toISOString(),
      agentId: this.opts.policy.driverId,
      phase,
      summary,
      data,
    });
  }

  private publishInitialTask(ctx: RequestContext, eventBus: ExecutionEventBus): void {
    const existing = ctx.task;
    eventBus.publish(
      AgentEvent.task({
        id: ctx.taskId,
        contextId: ctx.contextId,
        status: {
          state: TaskState.TASK_STATE_WORKING,
          message: undefined,
          timestamp: new Date().toISOString(),
        },
        artifacts: existing?.artifacts ?? [],
        history: existing?.history ? [...existing.history, ctx.userMessage] : [ctx.userMessage],
        metadata: existing?.metadata,
      }),
    );
  }

  private publishRejection(
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
    rejection: RideRejection,
  ): void {
    const safeRejection: RideRejection =
      rejection.reason.length > 295
        ? { ...rejection, reason: `${rejection.reason.slice(0, 292)}...` }
        : rejection;
    this.trace("rejected", `${safeRejection.code}: ${safeRejection.reason}`, {
      requestId: safeRejection.requestId,
      code: safeRejection.code,
      attemptedHandoffPeers: safeRejection.attemptedHandoffPeers,
    });

    eventBus.publish(
      AgentEvent.artifactUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        artifact: createOpenRideArtifact(
          "openride-rejection",
          `Ride rejected (${safeRejection.code})`,
          safeRejection,
        ),
        append: false,
        lastChunk: true,
        metadata: undefined,
      }),
    );

    eventBus.publish(
      AgentEvent.statusUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        status: {
          state: TaskState.TASK_STATE_REJECTED,
          message: createOpenRideMessage({
            role: Role.ROLE_AGENT,
            data: rejection,
            textSummary: `[${this.opts.policy.displayName}] ${rejection.code}: ${rejection.reason}`,
            contextId: ctx.contextId,
            taskId: ctx.taskId,
          }),
          timestamp: new Date().toISOString(),
        },
        metadata: undefined,
      }),
    );
  }

  private publishOffer(
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
    offer: RideQuoteOffer,
    terminalForSubtask: boolean,
  ): void {
    eventBus.publish(
      AgentEvent.artifactUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        artifact: createOpenRideArtifact(
          "openride-quote-offer",
          `Quote ${offer.quoteId} — R$ ${offer.fareBrl.toFixed(2)}`,
          offer,
        ),
        append: false,
        lastChunk: true,
        metadata: undefined,
      }),
    );

    eventBus.publish(
      AgentEvent.statusUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        status: {
          state: terminalForSubtask
            ? TaskState.TASK_STATE_COMPLETED
            : TaskState.TASK_STATE_INPUT_REQUIRED,
          message: createOpenRideMessage({
            role: Role.ROLE_AGENT,
            data: offer,
            textSummary: `Quote ${offer.quoteId} by ${offer.providerDisplayName}: R$ ${offer.fareBrl.toFixed(2)} (${offer.estimatedDistanceKm} km, ${offer.estimatedDurationMin} min)`,
            contextId: ctx.contextId,
            taskId: ctx.taskId,
          }),
          timestamp: new Date().toISOString(),
        },
        metadata: undefined,
      }),
    );
  }

  private verifyAuthenticatedPassengerOwnership(
    ctx: RequestContext,
    claimedPassengerId: string,
    requiredScope: "openride:quote" | "openride:book" | "openride:ride:read",
    requestId: string,
    eventBus: ExecutionEventBus,
  ): boolean {
    const user = ctx.context.user as
      | { isAuthenticated?: boolean; userName?: string; role?: string; scopes?: string[] }
      | undefined;

    // SEC-P0-B: A peer driver JWT MUST NEVER impersonate a passenger on passenger actions.
    if (user?.isAuthenticated && user.role === "peer") {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "PASSENGER_SPOOFING_BLOCKED",
        reason: `Token JWT de peer/motorista ('${user.userName ?? "peer"}') não pode executar ações de passageiro.`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return false;
    }

    if (!user?.isAuthenticated) {
      if (this.opts.requireAuthenticatedPassenger) {
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId,
          providerDriverId: this.opts.policy.driverId,
          code: "UNAUTHORIZED_PEER",
          reason: "Autenticação de passageiro obrigatória para executar esta ação A2A.",
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return false;
      }
      return true;
    }

    if (user.role !== "passenger" && user.role !== "gateway_internal") {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "PASSENGER_SPOOFING_BLOCKED",
        reason: `Papel autenticado '${user.role ?? "unknown"}' não autorizado para ações de passageiro.`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return false;
    }

    if (!user.userName || user.userName !== claimedPassengerId) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "PASSENGER_SPOOFING_BLOCKED",
        reason: `Token de passageiro autenticado pertence a '${user.userName ?? "desconhecido"}' e não pode agir em nome de '${claimedPassengerId}'.`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return false;
    }
    const scopes = Array.isArray(user.scopes) ? user.scopes : [];
    const hasScope =
      scopes.length === 0 ||
      scopes.includes("openride:passenger:*") ||
      scopes.includes(requiredScope);
    if (!hasScope) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "UNAUTHORIZED_PEER",
        reason: `Token A2A do passageiro não possui o escopo '${requiredScope}'.`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return false;
    }
    return true;
  }

  async execute(ctx: RequestContext, eventBus: ExecutionEventBus): Promise<void> {
    // A2A v1.0 contract: ALWAYS publish a `task` or `message` event first
    this.publishInitialTask(ctx, eventBus);

    const rawData = extractDataPayloadFromParts(ctx.userMessage.parts);
    const parsed = OpenRideActionSchema.safeParse(rawData);

    if (!parsed.success) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: ctx.taskId,
        providerDriverId: this.opts.policy.driverId,
        code: "INVALID_ACTION",
        reason: `Invalid OpenRide action payload: ${parsed.error.issues[0]?.message ?? "schema mismatch"}`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    const action = parsed.data;
    switch (action.kind) {
      case "openride.quote_request":
        if (
          !this.verifyAuthenticatedPassengerOwnership(
            ctx,
            action.passengerId,
            "openride:quote",
            action.requestId,
            eventBus,
          )
        ) {
          return;
        }
        await this.handleQuoteRequest(action, ctx, eventBus);
        return;
      case "openride.handoff_request":
        await this.handleHandoffRequest(action, ctx, eventBus);
        return;
      case "openride.counter_offer":
        if (
          !this.verifyAuthenticatedPassengerOwnership(
            ctx,
            action.passengerId,
            "openride:quote",
            action.quoteId,
            eventBus,
          )
        ) {
          return;
        }
        await this.handleCounterOffer(action, ctx, eventBus);
        return;
      case "openride.confirm_booking":
        if (
          !this.verifyAuthenticatedPassengerOwnership(
            ctx,
            action.passengerId,
            "openride:book",
            action.quoteId,
            eventBus,
          )
        ) {
          return;
        }
        await this.handleConfirmBooking(action, ctx, eventBus);
        return;
      case "openride.cancel_booking":
        if (
          action.actor === "passenger" &&
          !this.verifyAuthenticatedPassengerOwnership(
            ctx,
            action.passengerId,
            "openride:book",
            action.bookingId,
            eventBus,
          )
        ) {
          return;
        }
        await this.handleCancelBooking(action, ctx, eventBus);
        return;
      case "openride.ride_status":
        if (
          !this.verifyAuthenticatedPassengerOwnership(
            ctx,
            action.passengerId,
            "openride:ride:read",
            action.requestId,
            eventBus,
          )
        ) {
          return;
        }
        await this.handleRideStatus(action, ctx, eventBus);
        return;
      case "openride.finance.summary":
      case "openride.finance.analyst_context":
      case "openride.finance.record_entry":
      case "openride.finance.cpk_check":
        await this.handleFinanceAction(action, ctx, eventBus);
        return;
    }
  }

  private async handleRideStatus(
    query: RideStatusQuery,
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
  ): Promise<void> {
    const slot = this.opts.ledger.getBookingById(this.opts.policy.driverId, query.bookingId);
    const settlement = this.opts.ledger.getBookingSettlement(
      this.opts.policy.driverId,
      query.bookingId,
    );
    const ownerPassengerId = settlement?.passengerId ?? slot?.passengerId;
    if (!ownerPassengerId || ownerPassengerId !== query.passengerId) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: query.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "BOOKING_NOT_FOUND",
        reason: `Reserva '${query.bookingId}' não encontrada para este passageiro.`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    let statusPayload: RideStatusResponse | null = null;
    if (this.opts.rideStatusHandler) {
      statusPayload = await this.opts.rideStatusHandler({
        requestId: query.requestId,
        bookingId: query.bookingId,
        driverId: this.opts.policy.driverId,
        passengerId: query.passengerId,
      });
    }
    if (!statusPayload) {
      const trk = this.opts.ledger.getBookingTracking(
        this.opts.policy.driverId,
        query.bookingId,
      );
      const liveStatus = trk?.liveStatus ?? settlement?.rideStatus ?? "CONFIRMED";
      const hideDriverPos = liveStatus === "CONFIRMED" || liveStatus === "CANCELLED";
      statusPayload = {
        kind: "openride.ride_status_response",
        requestId: query.requestId,
        bookingId: query.bookingId,
        driverId: this.opts.policy.driverId,
        liveStatus,
        boardingPinVerifiedAtIso: trk?.boardingPinVerifiedAtIso,
        driverPosition:
          !hideDriverPos && trk?.driverLat !== undefined && trk?.driverLng !== undefined
            ? {
                lat: trk.driverLat,
                lng: trk.driverLng,
                speedKmh: trk.driverSpeedKmh,
                headingDeg: trk.driverHeadingDeg,
              }
            : undefined,
        sosAlert: trk?.sosTriggeredAtIso
          ? {
              triggeredAtIso: trk.sosTriggeredAtIso,
              triggeredBy: trk.sosTriggeredBy ?? "passenger",
            }
          : undefined,
        updatedAtIso: trk?.updatedAtIso ?? settlement?.updatedAtIso ?? new Date().toISOString(),
      };
    }

    eventBus.publish(
      AgentEvent.artifactUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        artifact: createOpenRideArtifact(
          "openride-ride-status",
          `Ride status ${statusPayload.bookingId} (${statusPayload.liveStatus})`,
          statusPayload,
        ),
        append: false,
        lastChunk: true,
        metadata: undefined,
      }),
    );

    eventBus.publish(
      AgentEvent.statusUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        status: {
          state: TaskState.TASK_STATE_COMPLETED,
          message: createOpenRideMessage({
            role: Role.ROLE_AGENT,
            data: statusPayload,
            textSummary: `Booking ${statusPayload.bookingId} status: ${statusPayload.liveStatus}`,
            contextId: ctx.contextId,
            taskId: ctx.taskId,
          }),
          timestamp: new Date().toISOString(),
        },
        metadata: undefined,
      }),
    );
  }

  private async handleFinanceAction(
    action: DriverFinanceAction,
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
  ): Promise<void> {
    const user = ctx.context.user as
      | { isAuthenticated?: boolean; userName?: string; scopes?: string[] }
      | undefined;

    if (!user?.isAuthenticated) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: action.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "UNAUTHORIZED_FINANCE_ACCESS",
        reason: "Acesso financeiro A2A exige Bearer JWT autenticado do motorista.",
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    const scopes = Array.isArray(user.scopes) ? user.scopes : [];
    const requiredScope =
      action.kind === "openride.finance.record_entry"
        ? "openride:finance:write"
        : "openride:finance:read";
    const hasScope =
      scopes.includes(requiredScope) ||
      scopes.includes("openride:finance:*") ||
      (requiredScope === "openride:finance:read" && scopes.includes("openride:finance:write"));

    const isOwner = user.userName === this.opts.policy.driverId || scopes.includes("openride:finance:delegate");
    if (!hasScope || !isOwner) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: action.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "UNAUTHORIZED_FINANCE_ACCESS",
        reason: `Escopo '${requiredScope}' ou propriedade da conta do motorista não autorizada.`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    if (!this.opts.financeActionHandler) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: action.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "INVALID_ACTION",
        reason: "Módulo financeiro A2A não habilitado neste agente.",
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    let payload: Record<string, unknown>;
    try {
      payload = await this.opts.financeActionHandler(action, {
        agentId: user.userName ?? this.opts.policy.driverId,
        scopes,
      });
    } catch (err) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: action.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "UNAUTHORIZED_FINANCE_ACCESS",
        reason:
          err instanceof Error
            ? err.message
            : "Acesso financeiro A2A indisponível no modo atual.",
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    const response: DriverFinanceResponse = {
      kind: "openride.finance.response",
      requestId: action.requestId,
      driverId: this.opts.policy.driverId,
      action: action.kind,
      generatedAtIso: new Date().toISOString(),
      llmTokensUsed: 0,
      payload,
    };

    eventBus.publish(
      AgentEvent.artifactUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        artifact: createOpenRideArtifact(
          "openride-finance-response",
          `Finance ${action.kind} (${this.opts.policy.driverId})`,
          response,
        ),
        append: false,
        lastChunk: true,
        metadata: undefined,
      }),
    );

    eventBus.publish(
      AgentEvent.statusUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        status: {
          state: TaskState.TASK_STATE_COMPLETED,
          message: createOpenRideMessage({
            role: Role.ROLE_AGENT,
            data: response,
            textSummary: `Finance ${action.kind} completed for ${this.opts.policy.driverId} (0 LLM tokens).`,
            contextId: ctx.contextId,
            taskId: ctx.taskId,
          }),
          timestamp: new Date().toISOString(),
        },
        metadata: undefined,
      }),
    );
  }

  async cancelTask(taskId: string, eventBus: ExecutionEventBus): Promise<void> {
    eventBus.publish(
      AgentEvent.statusUpdate({
        taskId,
        contextId: taskId,
        status: {
          state: TaskState.TASK_STATE_CANCELED,
          message: undefined,
          timestamp: new Date().toISOString(),
        },
        metadata: undefined,
      }),
    );
  }

  private static jwkThumbprintKey(jwk: Record<string, unknown>): string | null {
    const kty = typeof jwk.kty === "string" ? jwk.kty : "";
    const crv = typeof jwk.crv === "string" ? jwk.crv : "";
    const x = typeof jwk.x === "string" ? jwk.x : "";
    if (!kty || !crv || !x) return null;
    return `${kty}:${crv}:${x}`;
  }

  /**
   * P3: Resolves the canonical allowlisted JWK (never passing untrusted extra JWK fields from
   * client payload into `verifyPaymentMandate` when an explicit allowlist is configured).
   */
  private resolveTrustedMandatePublicKey(
    jwk: Record<string, unknown>,
  ): Record<string, unknown> | null {
    const trusted = this.opts.trustedMandatePublicKeys;
    if (!trusted || trusted.length === 0) return jwk;
    const candidate = DriverAgentExecutor.jwkThumbprintKey(jwk);
    if (!candidate) return null;
    return trusted.find((k) => DriverAgentExecutor.jwkThumbprintKey(k) === candidate) ?? null;
  }

  private async evaluateLocalQuote(
    request: RideQuoteRequest,
    referralCreditCents: number,
    handoffProvenance?: {
      viaHandoffFromDriverId: string;
      visitedAgentIds: string[];
    },
  ): Promise<
    | { ok: true; offer: RideQuoteOffer; route: RouteEstimate }
    | { ok: false; busy: boolean; code: RejectionCode; reason: string }
  > {
    const policy = this.opts.policy;

    if (this.opts.enforceFutureSchedule) {
      const nowMs = this.opts.now ? this.opts.now().getTime() : Date.now();
      const scheduledMs = Date.parse(request.scheduledAtIso);
      if (!Number.isFinite(scheduledMs) || scheduledMs < nowMs - 5 * 60_000) {
        return {
          ok: false,
          busy: false,
          code: "SCHEDULE_IN_PAST",
          reason: `Scheduled time '${request.scheduledAtIso}' is in the past.`,
        };
      }
    }

    const route = await this.opts.mcpToolkit.estimateRoute({
      pickup: { lat: request.pickup.lat, lng: request.pickup.lng },
      dropoff: { lat: request.dropoff.lat, lng: request.dropoff.lng },
      scheduledAtIso: request.scheduledAtIso,
    });

    this.trace("mcp_tool", `MCP estimate_route -> ${route.tripKm} km trip, ${route.deadheadKm} km deadhead`, {
      requestId: request.requestId,
      route,
    });

    const agentRoles =
      policy.serviceRoles && policy.serviceRoles.length > 0
        ? policy.serviceRoles
        : [policy.primaryRole ?? "mobility.passenger.private"];
    const effectiveRole = request.serviceRole ?? policy.primaryRole ?? "mobility.passenger.private";

    // P3: Enforce OPENRIDE_ENABLED_ROLES rollout gate on direct A2A JSON-RPC quotes as well
    if (this.opts.enabledRoles && !isRoleEnabled(effectiveRole, this.opts.enabledRoles)) {
      return {
        ok: false,
        busy: false,
        code: "CAPABILITY_MISMATCH",
        reason: `O papel '${effectiveRole}' ainda não está habilitado nesta instância (OPENRIDE_ENABLED_ROLES).`,
      };
    }

    if (request.serviceRole && !matchesServiceRoleFilter(agentRoles, request.serviceRole)) {
      return {
        ok: false,
        busy: false,
        code: "CAPABILITY_MISMATCH",
        reason: `Agente '${policy.driverId}' não atende o papel solicitado '${request.serviceRole}' (papéis ativos: ${agentRoles.join(", ")}).`,
      };
    }

    let fareCents: number;
    let fareBrl: number;
    let netPerKmCents: number;
    let effectiveDurationMin = route.tripMinutes;
    let policyAuditNote: string;
    let pricingBreakdown: RideQuoteOffer["pricingBreakdown"];

    // SEC-P1-7: Enforce driver workingHours uniformly across ALL service-role cartridges
    if (
      effectiveRole !== "mobility.passenger.private" &&
      !isWithinWorkingHours(request.scheduledAtIso, policy)
    ) {
      return {
        ok: false,
        busy: false,
        code: "OUTSIDE_WORKING_HOURS",
        reason: `Scheduled time ${request.scheduledAtIso} is outside provider working windows`,
      };
    }

    if (effectiveRole === "roadside.tow_truck") {
      const rp = request.rolePayload ?? {};
      const towEval = evaluateTowTruckPolicy(
        {
          targetVehicleType:
            typeof rp.targetVehicleType === "string"
              ? (rp.targetVehicleType as "moto" | "carro_passeio" | "suv_4x4" | "utilitario" | "pesado")
              : "carro_passeio",
          targetVehicleWeightKg:
            typeof rp.targetVehicleWeightKg === "number" ? rp.targetVehicleWeightKg : undefined,
          wheelsLocked: rp.wheelsLocked === true,
          needsWinch: rp.needsWinch === true,
          inUndergroundGarage: rp.inUndergroundGarage === true,
          garageHeightCm:
            typeof rp.garageHeightCm === "number" ? rp.garageHeightCm : undefined,
          isNightEmergency: rp.isNightEmergency === true,
          extraWaitMinutes:
            typeof rp.extraWaitMinutes === "number" && Number.isFinite(rp.extraWaitMinutes)
              ? Math.max(0, Math.min(1440, Math.round(rp.extraWaitMinutes)))
              : 0,
          estimatedTollsCents:
            typeof rp.estimatedTollsCents === "number" && Number.isFinite(rp.estimatedTollsCents)
              ? Math.max(0, Math.min(500_000, Math.round(rp.estimatedTollsCents)))
              : 0,
          pickupZone: request.pickup.zoneLabel,
          dropoffZone: request.dropoff.zoneLabel,
          tripKm: route.tripKm,
          deadheadKm: route.deadheadKm,
          maxBudgetCents: request.maxBudgetCents,
          referralCreditCents,
        },
        policy,
      );
      if (!towEval.approved) {
        const primary = towEval.violations[0]!;
        return {
          ok: false,
          busy: false,
          code: primary.code,
          reason: primary.reason,
        };
      }
      fareCents = towEval.breakdown.fareCents;
      fareBrl = towEval.breakdown.fareBrl;
      netPerKmCents = towEval.breakdown.netPerKmCents;
      pricingBreakdown = {
        calloutBaseCents: towEval.breakdown.calloutBaseCents,
        deadheadFeeCents: towEval.breakdown.deadheadFeeCents,
        loadedDistanceFeeCents: towEval.breakdown.loadedDistanceFeeCents,
        wheelSkatesAddonCents: towEval.breakdown.wheelSkatesAddonCents,
        winchAddonCents: towEval.breakdown.winchAddonCents,
        nightEmergencyAddonCents: towEval.breakdown.nightEmergencyAddonCents,
        undergroundGarageAddonCents: towEval.breakdown.undergroundGarageAddonCents,
        extraWaitFeeCents: towEval.breakdown.extraWaitFeeCents,
        tollsFeeCents: towEval.breakdown.tollsFeeCents,
        floorAdjustmentCents: towEval.breakdown.floorAdjustmentCents,
      };
      policyAuditNote = `Deterministic Tow Truck PolicyGuard quote (net R$ ${centsToBrl(netPerKmCents).toFixed(2)}/km)`;
    } else if (effectiveRole.startsWith("logistics.delivery.")) {
      const rp = request.rolePayload ?? {};
      const delivEval = evaluateDeliveryPolicy(
        {
          parcelWeightKg: typeof rp.parcelWeightKg === "number" ? rp.parcelWeightKg : 1,
          requiresThermalBag: rp.requiresThermalBag === true,
          requiresColdChain: rp.requiresColdChain === true,
          pickupZone: request.pickup.zoneLabel,
          dropoffZone: request.dropoff.zoneLabel,
          tripKm: route.tripKm,
          deadheadKm: route.deadheadKm,
          maxBudgetCents: request.maxBudgetCents,
          referralCreditCents,
        },
        policy,
      );
      if (!delivEval.approved) {
        const primary = delivEval.violations[0]!;
        return { ok: false, busy: false, code: primary.code, reason: primary.reason };
      }
      fareCents = delivEval.fareCents;
      fareBrl = delivEval.fareBrl;
      netPerKmCents = delivEval.netPerKmCents;
      policyAuditNote = `Deterministic Delivery PolicyGuard quote (net R$ ${centsToBrl(netPerKmCents).toFixed(2)}/km)`;
    } else if (
      effectiveRole.startsWith("logistics.freight.") ||
      effectiveRole.startsWith("logistics.moving.")
    ) {
      const rp = request.rolePayload ?? {};
      const freightEval = evaluateFreightMovingPolicy(
        {
          cargoWeightKg: typeof rp.cargoWeightKg === "number" ? rp.cargoWeightKg : 100,
          cargoVolumeM3: typeof rp.cargoVolumeM3 === "number" ? rp.cargoVolumeM3 : 1.5,
          helpersRequested: typeof rp.helpersRequested === "number" ? rp.helpersRequested : 0,
          stairFlightsCount: typeof rp.stairFlightsCount === "number" ? rp.stairFlightsCount : 0,
          pickupZone: request.pickup.zoneLabel,
          dropoffZone: request.dropoff.zoneLabel,
          tripKm: route.tripKm,
          deadheadKm: route.deadheadKm,
          maxBudgetCents: request.maxBudgetCents,
          referralCreditCents,
        },
        policy,
      );
      if (!freightEval.approved) {
        const primary = freightEval.violations[0]!;
        return { ok: false, busy: false, code: primary.code, reason: primary.reason };
      }
      fareCents = freightEval.fareCents;
      fareBrl = freightEval.fareBrl;
      netPerKmCents = freightEval.netPerKmCents;
      policyAuditNote = `Deterministic Freight/Moving PolicyGuard quote (net R$ ${centsToBrl(netPerKmCents).toFixed(2)}/km)`;
    } else if (effectiveRole.startsWith("commerce.merchant.")) {
      const rp = request.rolePayload ?? {};
      const items = Array.isArray(rp.items)
        ? (rp.items as Array<{ sku: string; quantity: number }>)
        : [];
      const merchantEval = evaluateMerchantOrderPolicy(
        { items, maxBudgetCents: request.maxBudgetCents },
        policy,
      );
      if (!merchantEval.approved) {
        const primary = merchantEval.violations[0]!;
        return { ok: false, busy: false, code: primary.code, reason: primary.reason };
      }
      fareCents = merchantEval.fareCents;
      fareBrl = merchantEval.fareBrl;
      netPerKmCents = 0;
      effectiveDurationMin = merchantEval.estimatedDurationMin ?? 20;
      policyAuditNote = `Deterministic Merchant Catalog quote (prep ${effectiveDurationMin} min, 0 LLM tokens)`;
    } else {
      const evalRes = evaluatePolicyForRequest(request, route, policy, referralCreditCents);
      if (!evalRes.approved) {
        const primary = evalRes.violations[0]!;
        return {
          ok: false,
          busy: false,
          code: primary.code,
          reason: primary.reason,
        };
      }
      fareCents = evalRes.profitability.fareCents;
      fareBrl = evalRes.profitability.fareBrl;
      netPerKmCents = evalRes.profitability.netPerKmCents;
      policyAuditNote = `Deterministic MCP quote (net R$ ${centsToBrl(netPerKmCents).toFixed(2)}/km)`;
    }

    const startMs = Date.parse(request.scheduledAtIso);
    const totalBlockMin = effectiveDurationMin + Math.max(10, route.deadheadMinutes);
    const estimatedEndAtIso = new Date(startMs + totalBlockMin * 60_000).toISOString();

    const avail = await this.opts.mcpToolkit.checkAvailability({
      startAtIso: request.scheduledAtIso,
      endAtIso: estimatedEndAtIso,
    });

    this.trace(
      "mcp_tool",
      `MCP check_availability -> ${avail.available ? "AVAILABLE" : "BUSY"} (${request.scheduledAtIso}..${estimatedEndAtIso})`,
      { requestId: request.requestId, available: avail.available },
    );

    if (!avail.available) {
      return {
        ok: false,
        busy: true,
        code: "SCHEDULE_BUSY_NO_HANDOFF",
        reason: `Driver '${policy.driverId}' already has a booking overlapping ${request.scheduledAtIso}`,
      };
    }

    const quoteId = `q_${policy.driverId}_${crypto.randomBytes(16).toString("hex")}`;
    const expiresAtIso = new Date(Date.now() + policy.quoteTtlSeconds * 1000).toISOString();

    const offer: RideQuoteOffer = {
      kind: "openride.quote_offer",
      quoteId,
      requestId: request.requestId,
      providerDriverId: policy.driverId,
      providerDisplayName: policy.displayName,
      providerUrl: this.opts.getPublicUrl(),
      viaHandoffFromDriverId: handoffProvenance?.viaHandoffFromDriverId,
      handoffChain: handoffProvenance
        ? [...handoffProvenance.visitedAgentIds, policy.driverId]
        : [policy.driverId],
      referralCreditCents,
      fareCents,
      fareBrl,
      estimatedDistanceKm: Math.max(0.1, route.tripKm),
      estimatedDurationMin: Math.max(1, effectiveDurationMin),
      deadheadKm: route.deadheadKm,
      scheduledAtIso: request.scheduledAtIso,
      estimatedEndAtIso,
      expiresAtIso,
      policyAudit: {
        deterministic: true,
        llmInvoked: false,
        llmTokensUsed: 0,
        guardPassed: true,
        note: policyAuditNote,
      },
      ...(pricingBreakdown ? { pricingBreakdown } : {}),
    };

    this.pruneExpiredQuotesAndReceipts();
    this.quotes.set(quoteId, {
      offer,
      request,
      route,
      referralCreditCents,
      baseEstimatedEndAtIso: estimatedEndAtIso,
    });

    this.trace("policy_eval", `Quote ${quoteId} approved deterministically: R$ ${offer.fareBrl.toFixed(2)} (0 LLM tokens)`, {
      quoteId,
      fareBrl: offer.fareBrl,
      netPerKmBrl: centsToBrl(netPerKmCents),
      serviceRole: effectiveRole,
      llmTokensUsed: 0,
    });

    return { ok: true, offer, route };
  }

  private async handleQuoteRequest(
    request: RideQuoteRequest,
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
  ): Promise<void> {
    const local = await this.evaluateLocalQuote(request, 0);

    if (local.ok) {
      this.publishOffer(ctx, eventBus, local.offer, false);
      return;
    }

    const isHandoffEligibleFailure =
      local.busy ||
      local.code === "DEADHEAD_EXCEEDED" ||
      local.code === "AVOIDED_ZONE" ||
      local.code === "OUTSIDE_WORKING_HOURS" ||
      local.code === "CAPABILITY_MISMATCH";

    // If busy, out-of-area, outside working hours or equipment-mismatched and handoff is allowed,
    // delegate to trusted peers in parallel.
    if (request.allowHandoff && this.opts.policy.handoff.enabled && isHandoffEligibleFailure) {
      const handoffRes = await this.opts.handoffCoordinator.delegateToPeers(request);
      if (handoffRes.bestOffer) {
        this.publishOffer(ctx, eventBus, handoffRes.bestOffer, false);
        return;
      }

      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: handoffRes.attemptedPeers.length > 0 ? "HANDOFF_EXHAUSTED" : local.code,
        reason:
          handoffRes.attemptedPeers.length > 0
            ? `${local.reason} Nenhum parceiro de confiança pôde atender (tentados: ${handoffRes.attemptedPeers.join(", ")}).`
            : local.reason,
        attemptedHandoffPeers: handoffRes.attemptedPeers,
        llmTokensUsed: 0,
      });
      return;
    }

    this.publishRejection(ctx, eventBus, {
      kind: "openride.rejection",
      requestId: request.requestId,
      providerDriverId: this.opts.policy.driverId,
      code: local.code,
      reason: local.reason,
      attemptedHandoffPeers: [],
      llmTokensUsed: 0,
    });
  }

  private async handleHandoffRequest(
    handoff: RideHandoffRequest,
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
  ): Promise<void> {
    // Peer JWT Authentication + Scope Gate (RT-P1-1: never accept finance-only JWTs for handoff)
    if (this.opts.requirePeerAuthForHandoff) {
      const peerUser = ctx.context.user as
        | { isAuthenticated?: boolean; userName?: string; role?: string; scopes?: string[] }
        | undefined;
      const peerScopes = Array.isArray(peerUser?.scopes) ? peerUser.scopes : [];
      if (
        !peerUser?.isAuthenticated ||
        peerUser.role === "driver_finance" ||
        !peerScopes.includes("openride:handoff")
      ) {
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: handoff.rideRequest.requestId,
          providerDriverId: this.opts.policy.driverId,
          code: "UNAUTHORIZED_PEER",
          reason: "Handoff requires a valid closed-network peer Bearer JWT with 'openride:handoff' scope",
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return;
      }
    }

    const validation = validateIncomingHandoff(handoff, this.opts.policy.driverId);
    if (!validation.valid) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: handoff.rideRequest.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: validation.code ?? "HANDOFF_CYCLE_DETECTED",
        reason: validation.reason ?? "Invalid handoff envelope",
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    this.trace(
      "handoff_received",
      `Authenticated handoff ${handoff.handoffId} from ${handoff.originDriverId} (hop ${handoff.hopCount}/${handoff.maxHops})`,
      { handoffId: handoff.handoffId, visitedAgentIds: handoff.visitedAgentIds },
    );

    const directReferrer =
      handoff.visitedAgentIds[handoff.visitedAgentIds.length - 1] ?? handoff.originDriverId;
    const local = await this.evaluateLocalQuote(
      handoff.rideRequest,
      handoff.referralCreditCents,
      {
        viaHandoffFromDriverId: directReferrer,
        visitedAgentIds: handoff.visitedAgentIds,
      },
    );
    if (local.ok) {
      this.publishOffer(ctx, eventBus, local.offer, true);
      return;
    }

    const canMultiHopHandoff =
      local.busy ||
      local.code === "DEADHEAD_EXCEEDED" ||
      local.code === "AVOIDED_ZONE" ||
      local.code === "OUTSIDE_WORKING_HOURS" ||
      local.code === "CAPABILITY_MISMATCH";

    if (canMultiHopHandoff && handoff.hopCount < handoff.maxHops && this.opts.policy.handoff.enabled) {
      const delegated = await this.opts.handoffCoordinator.delegateToPeers(
        handoff.rideRequest,
        handoff,
      );
      if (delegated.bestOffer) {
        this.publishOffer(ctx, eventBus, delegated.bestOffer, true);
        return;
      }
    }

    this.publishRejection(ctx, eventBus, {
      kind: "openride.rejection",
      requestId: handoff.rideRequest.requestId,
      providerDriverId: this.opts.policy.driverId,
      code: local.code,
      reason: local.reason,
      attemptedHandoffPeers: [],
      llmTokensUsed: 0,
    });
  }

  private async handleCounterOffer(
    counter: RideCounterOffer,
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
  ): Promise<void> {
    const stored = this.quotes.get(counter.quoteId);
    if (!stored || counter.passengerId !== stored.request.passengerId) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: counter.quoteId,
        providerDriverId: this.opts.policy.driverId,
        code: "QUOTE_NOT_FOUND",
        reason: `Quote '${counter.quoteId}' not found on driver '${this.opts.policy.driverId}'`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    if (Date.now() > Date.parse(stored.offer.expiresAtIso)) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "QUOTE_EXPIRED",
        reason: `Quote '${counter.quoteId}' expired at ${stored.offer.expiresAtIso}`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    const effectiveRole =
      stored.request.serviceRole ?? this.opts.policy.primaryRole ?? "mobility.passenger.private";
    if (effectiveRole.startsWith("commerce.merchant.")) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "POLICY_FLOOR_VIOLATION",
        reason: "Pedidos de catálogo de comerciante têm preços tabelados por SKU e não aceitam contraproposta.",
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    const proposal = await this.opts.llmNegotiationPort.evaluateException({
      policy: this.opts.policy,
      originalRequest: stored.request,
      currentOffer: stored.offer,
      counterOffer: counter,
      route: stored.route,
    });

    this.trace("llm_exception", `Exception evaluator proposed '${proposal.decision}' at R$ ${centsToBrl(proposal.proposedFareCents).toFixed(2)}`, {
      llmInvoked: proposal.llmInvoked,
      tokensUsed: proposal.tokensUsed,
      decision: proposal.decision,
    });

    if (proposal.decision === "reject") {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "POLICY_FLOOR_VIOLATION",
        reason: proposal.rationale,
        attemptedHandoffPeers: [],
        llmTokensUsed: proposal.tokensUsed,
      });
      return;
    }

    // SOVEREIGN DETERMINISTIC POLICY GUARD — never trusts LLM output blindly
    try {
      // RT-P2-7: Include extraWaitMinutes surcharge in multi-service (tow/freight/delivery) counter-offer floor
      const extraWaitSurchargeCents =
        Math.max(0, counter.extraWaitMinutes) * this.opts.policy.extraWaitPerMinCents;
      const minServiceRoleFloorCents = stored.offer.fareCents + extraWaitSurchargeCents;
      if (
        effectiveRole !== "mobility.passenger.private" &&
        proposal.proposedFareCents < minServiceRoleFloorCents
      ) {
        throw new PolicyViolationError(
          "POLICY_FLOOR_VIOLATION",
          `Counter-offer R$ ${centsToBrl(proposal.proposedFareCents).toFixed(2)} cannot fall below service-role quote floor + extra wait surcharge R$ ${centsToBrl(minServiceRoleFloorCents).toFixed(2)} for '${effectiveRole}'`,
        );
      }
      validateProposedOffer(
        {
          fareCents: proposal.proposedFareCents,
          pickupZone: stored.request.pickup.zoneLabel,
          dropoffZone: stored.request.dropoff.zoneLabel,
          tripKm: stored.route.tripKm,
          deadheadKm: stored.route.deadheadKm,
          extraWaitMinutes: counter.extraWaitMinutes,
          referralCreditCents: stored.referralCreditCents,
        },
        this.opts.policy,
      );
    } catch (err) {
      const code: RejectionCode =
        err instanceof PolicyViolationError ? err.code : "POLICY_FLOOR_VIOLATION";
      const reason =
        err instanceof Error
          ? `PolicyGuard blocked proposal: ${err.message}`
          : "PolicyGuard blocked unsafe proposal";

      this.trace("policy_guard_block", reason, {
        proposedFareCents: proposal.proposedFareCents,
        llmInvoked: proposal.llmInvoked,
      });

      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code,
        reason,
        attemptedHandoffPeers: [],
        llmTokensUsed: proposal.tokensUsed,
      });
      return;
    }

    // Always anchor wait-time extension to the original baseEstimatedEndAtIso so repeated
    // counter-offers can never accumulate unpaid extraWaitMinutes.
    const extendedEndAtIso =
      counter.extraWaitMinutes > 0
        ? new Date(
            Date.parse(stored.baseEstimatedEndAtIso) + counter.extraWaitMinutes * 60_000,
          ).toISOString()
        : stored.baseEstimatedEndAtIso;

    if (counter.extraWaitMinutes > 0) {
      const avail = await this.opts.mcpToolkit.checkAvailability({
        startAtIso: stored.offer.scheduledAtIso,
        endAtIso: extendedEndAtIso,
      });
      if (!avail.available) {
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: stored.request.requestId,
          providerDriverId: this.opts.policy.driverId,
          code: "SLOT_CONFLICT",
          reason: `Extra wait of ${counter.extraWaitMinutes} min conflicts with another scheduled slot.`,
          attemptedHandoffPeers: [],
          llmTokensUsed: proposal.tokensUsed,
        });
        return;
      }
    }

    const updatedOffer: RideQuoteOffer = {
      ...stored.offer,
      fareCents: proposal.proposedFareCents,
      fareBrl: centsToBrl(proposal.proposedFareCents),
      estimatedEndAtIso: extendedEndAtIso,
      expiresAtIso: new Date(Date.now() + this.opts.policy.quoteTtlSeconds * 1000).toISOString(),
      policyAudit: {
        deterministic: !proposal.llmInvoked,
        llmInvoked: proposal.llmInvoked,
        llmTokensUsed: proposal.tokensUsed,
        guardPassed: true,
        note: proposal.rationale,
      },
    };

    this.quotes.set(counter.quoteId, { ...stored, offer: updatedOffer });
    this.publishOffer(ctx, eventBus, updatedOffer, false);
  }

  private async handleConfirmBooking(
    cmd: RideConfirmCommand,
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
  ): Promise<void> {
    this.pruneExpiredQuotesAndReceipts();

    // Fast-path idempotency replay (bound strictly to the original passengerId)
    const existingReceipt = this.receiptsByIdempotency.get(cmd.idempotencyKey);
    if (existingReceipt) {
      if (existingReceipt.passengerId !== cmd.passengerId) {
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: cmd.quoteId,
          providerDriverId: this.opts.policy.driverId,
          code: "INVALID_ACTION",
          reason: `Idempotency key '${cmd.idempotencyKey}' already belongs to another passenger.`,
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return;
      }
      this.publishReceipt(ctx, eventBus, existingReceipt);
      return;
    }

    const stored = this.quotes.get(cmd.quoteId);
    if (!stored || cmd.passengerId !== stored.request.passengerId) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: cmd.quoteId,
        providerDriverId: this.opts.policy.driverId,
        code: "QUOTE_NOT_FOUND",
        reason: `Quote '${cmd.quoteId}' not found on driver '${this.opts.policy.driverId}'`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    if (Date.now() > Date.parse(stored.offer.expiresAtIso)) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "QUOTE_EXPIRED",
        reason: `Quote '${cmd.quoteId}' expired before confirmation`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    if (cmd.acceptedFareCents !== stored.offer.fareCents) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "FARE_MISMATCH",
        reason: `Accepted fare R$ ${centsToBrl(cmd.acceptedFareCents).toFixed(2)} does not match quoted fare R$ ${stored.offer.fareBrl.toFixed(2)}`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    if (
      this.opts.policy.defaultPaymentMode === "pix_api_prepaid" &&
      cmd.paymentMethod !== "pix_api_prepaid"
    ) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "PAYMENT_MODE_REQUIRED",
        reason: `Driver '${this.opts.policy.driverId}' requires prepaid Pix ('pix_api_prepaid') for bookings.`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    if (!isPaymentMethodAcceptedByPolicy(this.opts.policy, cmd.paymentMethod)) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: "PAYMENT_METHOD_NOT_ACCEPTED",
        reason: `Driver '${this.opts.policy.driverId}' does not accept payment method '${cmd.paymentMethod}'.`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    if (cmd.paymentMethod === "card_preauth_byok") {
      const nowMs = this.opts.now ? this.opts.now().getTime() : Date.now();
      const schedMs = Date.parse(stored.offer.scheduledAtIso);
      if (Number.isFinite(schedMs) && schedMs - nowMs > 5 * 24 * 3_600_000) {
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: stored.request.requestId,
          providerDriverId: this.opts.policy.driverId,
          code: "PAYMENT_METHOD_NOT_ACCEPTED",
          reason:
            "Card pre-authorization (card_preauth_byok) is only allowed up to 5 days before pickup.",
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return;
      }
    }

    // Optional AP2 Cryptographic Payment Mandate Verification (Ed25519 JWS; consumed only after holdSlot succeeds!)
    let mandateVerification: MandateVerificationSummary | undefined;
    if (cmd.paymentMandateJws) {
      if (!cmd.passengerPublicKeyJwk) {
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: stored.request.requestId,
          providerDriverId: this.opts.policy.driverId,
          code: "MANDATE_INVALID",
          reason: "paymentMandateJws provided without passengerPublicKeyJwk",
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return;
      }

      const canonicalTrustedJwk = this.resolveTrustedMandatePublicKey(cmd.passengerPublicKeyJwk);
      if (!canonicalTrustedJwk) {
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: stored.request.requestId,
          providerDriverId: this.opts.policy.driverId,
          code: "MANDATE_INVALID",
          reason: "AP2 mandate signer public key is not in this driver's trusted issuer keys.",
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return;
      }

      try {
        const verified = await verifyPaymentMandate(
          cmd.paymentMandateJws,
          canonicalTrustedJwk,
          {
            quoteId: cmd.quoteId,
            providerDriverId: this.opts.policy.driverId,
            passengerId: cmd.passengerId,
            acceptedFareCents: cmd.acceptedFareCents,
            paymentMethod: cmd.paymentMethod,
          },
        );

        mandateVerification = {
          verified: true,
          protocol: verified.protocol,
          mandateId: verified.mandateId,
          mandateHash: verified.mandateHash,
          maxAmountCents: verified.maxAmountCents,
        };

        // Read-only replay check before holdSlot so replaying a consumed mandate on the same quote returns MANDATE_REPLAYED,
        // while keeping atomic consumption strictly AFTER holdSlot succeeds so SLOT_CONFLICT never burns a fresh mandate.
        if (this.opts.ledger.isMandateReplayed(mandateVerification.mandateId, cmd.idempotencyKey)) {
          this.publishRejection(ctx, eventBus, {
            kind: "openride.rejection",
            requestId: stored.request.requestId,
            providerDriverId: this.opts.policy.driverId,
            code: "MANDATE_REPLAYED",
            reason: `AP2 mandate '${mandateVerification.mandateId}' was already consumed under another booking`,
            attemptedHandoffPeers: [],
            llmTokensUsed: 0,
          });
          return;
        }
      } catch (err) {
        const code: RejectionCode =
          err instanceof MandateVerificationError ? err.code : "MANDATE_INVALID";
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: stored.request.requestId,
          providerDriverId: this.opts.policy.driverId,
          code,
          reason: err instanceof Error ? err.message : "Invalid AP2 mandate",
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return;
      }
    }

    // Place atomic hold then promote to confirmed via MCP Server
    const holdRes = await this.opts.mcpToolkit.holdSlot({
      passengerId: cmd.passengerId,
      quoteId: cmd.quoteId,
      requestId: stored.request.requestId,
      startAtIso: stored.offer.scheduledAtIso,
      endAtIso: stored.offer.estimatedEndAtIso,
      fareCents: stored.offer.fareCents,
    });

    if (!holdRes.ok) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: holdRes.code,
        reason: holdRes.reason,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    // Consume AP2 mandate atomically only AFTER holdSlot succeeded so SLOT_CONFLICT never burns a valid mandate
    if (mandateVerification) {
      const consumed = this.opts.ledger.tryConsumeMandate(
        mandateVerification.mandateId,
        cmd.idempotencyKey,
      );
      if (!consumed.ok) {
        await this.opts.mcpToolkit.releaseHold(cmd.quoteId);
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: stored.request.requestId,
          providerDriverId: this.opts.policy.driverId,
          code: consumed.code,
          reason: consumed.reason,
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return;
      }
    }

    const bookingId = `bk_${this.opts.policy.driverId}_${crypto.randomBytes(16).toString("hex")}`;
    const confirmRes = await this.opts.mcpToolkit.confirmSlot({
      passengerId: cmd.passengerId,
      quoteId: cmd.quoteId,
      requestId: stored.request.requestId,
      idempotencyKey: cmd.idempotencyKey,
      startAtIso: stored.offer.scheduledAtIso,
      endAtIso: stored.offer.estimatedEndAtIso,
      fareCents: stored.offer.fareCents,
      bookingId,
    });

    if (!confirmRes.ok) {
      await this.opts.mcpToolkit.releaseHold(cmd.quoteId).catch(() => {});
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: stored.request.requestId,
        providerDriverId: this.opts.policy.driverId,
        code: confirmRes.code,
        reason: confirmRes.reason,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    const finalBookingId = confirmRes.slot.bookingId ?? bookingId;
    const settlement = await this.opts.paymentPort.prepareSettlement({
      bookingId: finalBookingId,
      providerDriverId: this.opts.policy.driverId,
      grossFareCents: stored.offer.fareCents,
      referralCreditCents: stored.referralCreditCents,
      method: cmd.paymentMethod,
    });

    const confirmedAtIso = (this.opts.now ? this.opts.now() : new Date()).toISOString();
    const totalKmForCost = stored.route.tripKm + stored.route.deadheadKm;
    const operatingCostCents = Math.round(
      totalKmForCost * this.opts.policy.operatingCostPerKmCents,
    );

    // BUG-02 fix: ALWAYS persist booking_settlements and initial live tracking on A2A confirmation
    this.opts.ledger.upsertBookingSettlement({
      bookingId: finalBookingId,
      driverId: this.opts.policy.driverId,
      passengerId: cmd.passengerId,
      paymentMethod: settlement.method,
      paymentStatus: settlement.status,
      referenceCode: settlement.referenceCode,
      grossFareCents: stored.offer.fareCents,
      bookedAtIso: confirmedAtIso,
      tripKm: Number(stored.route.tripKm.toFixed(2)),
      deadheadKm: Number(stored.route.deadheadKm.toFixed(2)),
      estimatedDurationMin: stored.offer.estimatedDurationMin,
      cancelTokenHash: cmd.cancelTokenHash,
      operatingCostCents,
      referralCreditCents: stored.referralCreditCents,
      viaHandoffFromDriverId: stored.offer.viaHandoffFromDriverId,
    });

    this.opts.ledger.upsertBookingTracking({
      bookingId: finalBookingId,
      driverId: this.opts.policy.driverId,
      liveStatus: "CONFIRMED",
      pickupLat: stored.request.pickup.lat,
      pickupLng: stored.request.pickup.lng,
      pickupLabel: stored.request.pickup.zoneLabel,
      dropoffLat: stored.request.dropoff.lat,
      dropoffLng: stored.request.dropoff.lng,
      dropoffLabel: stored.request.dropoff.zoneLabel,
      updatedAtIso: confirmedAtIso,
    });

    const safetyExtras = this.opts.onBookingConfirmed
      ? await this.opts.onBookingConfirmed({
          bookingId: finalBookingId,
          driverId: this.opts.policy.driverId,
          passengerId: cmd.passengerId,
          confirmedAtIso,
        })
      : undefined;

    const receipt: RideBookingReceipt = {
      kind: "openride.booking_receipt",
      bookingId: finalBookingId,
      idempotencyKey: cmd.idempotencyKey,
      quoteId: cmd.quoteId,
      requestId: stored.request.requestId,
      providerDriverId: this.opts.policy.driverId,
      providerDisplayName: this.opts.policy.displayName,
      viaHandoffFromDriverId: stored.offer.viaHandoffFromDriverId,
      handoffChain: stored.offer.handoffChain,
      passengerId: cmd.passengerId,
      scheduledAtIso: stored.offer.scheduledAtIso,
      estimatedEndAtIso: stored.offer.estimatedEndAtIso,
      fareCents: stored.offer.fareCents,
      fareBrl: stored.offer.fareBrl,
      paymentSettlement: settlement,
      mandateVerification,
      boardingPin: safetyExtras?.boardingPin,
      shareTrackingUrl: safetyExtras?.shareTrackingUrl,
      confirmedAtIso,
    };

    this.receiptsByIdempotency.set(cmd.idempotencyKey, receipt);

    this.trace(
      "booking_confirmed",
      `Booking ${receipt.bookingId} confirmed! Fare R$ ${receipt.fareBrl.toFixed(2)} — Platform fee R$ 0.00 (Pix ref ${settlement.referenceCode})`,
      {
        bookingId: receipt.bookingId,
        quoteId: cmd.quoteId,
        fareBrl: receipt.fareBrl,
        platformFeeCents: settlement.platformFeeCents,
      },
    );

    this.publishReceipt(ctx, eventBus, receipt);
  }

  private publishReceipt(
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
    receipt: RideBookingReceipt,
  ): void {
    eventBus.publish(
      AgentEvent.artifactUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        artifact: createOpenRideArtifact(
          "openride-booking-receipt",
          `Confirmed booking ${receipt.bookingId}`,
          receipt,
        ),
        append: false,
        lastChunk: true,
        metadata: undefined,
      }),
    );

    eventBus.publish(
      AgentEvent.statusUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        status: {
          state: TaskState.TASK_STATE_COMPLETED,
          message: createOpenRideMessage({
            role: Role.ROLE_AGENT,
            data: receipt,
            textSummary: `Booking ${receipt.bookingId} confirmed with ${receipt.providerDisplayName} for R$ ${receipt.fareBrl.toFixed(2)} (Pix direct, 0% platform fee).`,
            contextId: ctx.contextId,
            taskId: ctx.taskId,
          }),
          timestamp: new Date().toISOString(),
        },
        metadata: undefined,
      }),
    );
  }

  private async handleCancelBooking(
    cmd: RideCancelCommand,
    ctx: RequestContext,
    eventBus: ExecutionEventBus,
  ): Promise<void> {
    // SECURITY INVARIANT (RT-P1-1): actor="driver" MUST be authenticated as this driver's own agent
    // with an explicit operational scope — finance-only JWTs (`openride:finance:*`) MUST NEVER cancel rides!
    if (cmd.actor === "driver") {
      const user = ctx.context.user as
        | { isAuthenticated?: boolean; userName?: string; role?: string; scopes?: string[] }
        | undefined;
      const scopes = Array.isArray(user?.scopes) ? user.scopes : [];
      const hasOperationalCancelScope = scopes.some(
        (s) =>
          s === "openride:driver:ops" ||
          s === "openride:driver:*" ||
          s === "openride:booking:cancel" ||
          s === "openride:handoff",
      );
      if (
        !user?.isAuthenticated ||
        user.userName !== this.opts.policy.driverId ||
        user.role === "driver_finance" ||
        !hasOperationalCancelScope
      ) {
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: cmd.bookingId,
          providerDriverId: this.opts.policy.driverId,
          code: "UNAUTHORIZED_PEER",
          reason:
            "Cancelamento como motorista via A2A exige JWT operacional do próprio motorista (tokens financeiros não podem cancelar corridas).",
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return;
      }
    }

    const slot = this.opts.ledger.getBookingById(this.opts.policy.driverId, cmd.bookingId);
    if (!slot || (cmd.actor === "passenger" && slot.passengerId !== cmd.passengerId)) {
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: cmd.bookingId,
        providerDriverId: this.opts.policy.driverId,
        code: "INVALID_ACTION",
        reason: `Booking '${cmd.bookingId}' not found for passenger '${cmd.passengerId}'.`,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    // SECURITY INVARIANT (SEC-C1 + Wave-29): Passenger A2A cancellation MUST either be authenticated
    // as the owning passenger A2A agent (`Bearer orp_...` with openride:book) OR present valid cancelToken.
    const cancelUser = ctx.context.user as
      | { isAuthenticated?: boolean; userName?: string; role?: string; scopes?: string[] }
      | undefined;
    const cancelScopes = Array.isArray(cancelUser?.scopes) ? cancelUser.scopes : [];
    const isAuthenticatedPassengerOwner =
      Boolean(cancelUser?.isAuthenticated) &&
      cancelUser?.role === "passenger" &&
      cancelUser?.userName === cmd.passengerId &&
      cancelScopes.some((s) => s === "openride:book" || s === "openride:passenger:*");

    if (
      cmd.actor === "passenger" &&
      this.opts.requirePassengerCancelToken !== false &&
      !isAuthenticatedPassengerOwner
    ) {
      const settlement = this.opts.ledger.getBookingSettlement(
        this.opts.policy.driverId,
        cmd.bookingId,
      );
      const providedToken = cmd.cancelToken?.trim() ?? "";
      const expectedHash = settlement?.cancelTokenHash ?? "";
      let tokenMatches = false;
      if (providedToken.length >= 8 && expectedHash.length > 0) {
        const providedHash = crypto.createHash("sha256").update(providedToken).digest("hex");
        const a = Buffer.from(providedHash, "utf8");
        const b = Buffer.from(expectedHash, "utf8");
        tokenMatches = a.length === b.length && crypto.timingSafeEqual(a, b);
      }
      if (!tokenMatches) {
        this.publishRejection(ctx, eventBus, {
          kind: "openride.rejection",
          requestId: cmd.bookingId,
          providerDriverId: this.opts.policy.driverId,
          code: "INVALID_CANCEL_TOKEN",
          reason: "Cancelamento como passageiro via A2A exige cancelToken válido da reserva.",
          attemptedHandoffPeers: [],
          llmTokensUsed: 0,
        });
        return;
      }
    }

    const cancelNowIso = (this.opts.now ? this.opts.now() : new Date()).toISOString();
    const began = this.opts.ledger.beginBookingCancellation({
      driverId: this.opts.policy.driverId,
      bookingId: cmd.bookingId,
      actor: cmd.actor,
      reason: cmd.reason,
      policy: this.opts.policy.cancellationPolicy,
      cancelledAtIso: cancelNowIso,
    });

    if (!began.ok) {
      const code: RejectionCode =
        began.code === "BOOKING_ALREADY_COMPLETED" ||
        began.code === "RIDE_ALREADY_STARTED" ||
        began.code === "RIDE_ALREADY_ENDED"
          ? began.code
          : "INVALID_ACTION";
      this.publishRejection(ctx, eventBus, {
        kind: "openride.rejection",
        requestId: cmd.bookingId,
        providerDriverId: this.opts.policy.driverId,
        code,
        reason: began.reason,
        attemptedHandoffPeers: [],
        llmTokensUsed: 0,
      });
      return;
    }

    let finalPaymentStatus = began.settlement.paymentStatus;
    let finalExplanation = began.explanation;

    if (
      began.needsPixApiRefund &&
      began.endToEndId &&
      began.refundId &&
      began.refundCents > 0 &&
      typeof this.opts.paymentPort.refundPixPayment === "function"
    ) {
      const refundRes = await this.opts.paymentPort.refundPixPayment({
        providerDriverId: this.opts.policy.driverId,
        bookingId: cmd.bookingId,
        endToEndId: began.endToEndId,
        refundId: began.refundId,
        amountCents: began.refundCents,
        reason: cmd.reason,
      });
      if (refundRes.ok) {
        finalPaymentStatus = "refunded";
        this.opts.ledger.completeBookingRefund({
          driverId: this.opts.policy.driverId,
          bookingId: cmd.bookingId,
          status: "refunded",
          refundId: began.refundId,
          refundedCents: began.refundCents,
          note: `Estorno Pix BCB confirmado (${refundRes.providerReference}).`,
          nowIso: cancelNowIso,
        });
        finalExplanation = `${began.explanation} Estorno Pix automático concluído (${refundRes.providerReference}).`;
      } else {
        finalPaymentStatus = "refund_pending";
        this.opts.ledger.completeBookingRefund({
          driverId: this.opts.policy.driverId,
          bookingId: cmd.bookingId,
          status: "refund_pending",
          refundId: began.refundId,
          refundedCents: began.refundCents,
          note: refundRes.reason,
          nowIso: cancelNowIso,
        });
        finalExplanation = `${began.explanation} Atenção: estorno ficou PENDENTE (${refundRes.reason}).`;
      }
    } else if (
      (began.needsByokPreAuthRelease || began.needsByokCapturedRefund) &&
      began.externalPaymentId &&
      this.opts.onReleaseByokPreAuth
    ) {
      const rel = await this.opts.onReleaseByokPreAuth({
        driverId: this.opts.policy.driverId,
        bookingId: cmd.bookingId,
        externalPaymentId: began.externalPaymentId,
        retainedCents: began.retainedCents,
        refundCents: began.refundCents,
        isCapturedRefund: Boolean(began.needsByokCapturedRefund),
        baseExplanation: began.explanation,
      });
      finalPaymentStatus = rel.finalStatus;
      finalExplanation = rel.explanation;
    }

    const receipt: RideCancellationReceipt = {
      kind: "openride.cancellation_receipt",
      bookingId: cmd.bookingId,
      providerDriverId: this.opts.policy.driverId,
      cancelledBy: cmd.actor,
      cancelledAtIso: began.settlement.cancelledAtIso ?? cancelNowIso,
      reason: cmd.reason,
      paymentStatus: finalPaymentStatus,
      refundRequired: Boolean(began.needsPixApiRefund || began.needsByokCapturedRefund),
      refundAmountCents: began.refundCents,
      retainedAmountCents: began.retainedCents,
      refundPercent: began.refundPercent,
      refundId: began.refundId,
      endToEndId: began.endToEndId,
      explanation: finalExplanation,
    };

    eventBus.publish(
      AgentEvent.artifactUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        artifact: createOpenRideArtifact(
          "openride-cancellation-receipt",
          `Cancelled booking ${receipt.bookingId}`,
          receipt,
        ),
        append: false,
        lastChunk: true,
        metadata: undefined,
      }),
    );

    eventBus.publish(
      AgentEvent.statusUpdate({
        taskId: ctx.taskId,
        contextId: ctx.contextId,
        status: {
          state: TaskState.TASK_STATE_CANCELED,
          message: createOpenRideMessage({
            role: Role.ROLE_AGENT,
            data: receipt,
            textSummary: receipt.explanation,
            contextId: ctx.contextId,
            taskId: ctx.taskId,
          }),
          timestamp: new Date().toISOString(),
        },
        metadata: undefined,
      }),
    );
  }
}
