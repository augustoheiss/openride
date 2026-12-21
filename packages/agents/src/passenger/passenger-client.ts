import { AgentCard, type Message, type Task } from "@a2a-js/sdk";
import {
  ClientFactory,
  ClientFactoryOptions,
  DefaultAgentCardResolver,
  JsonRpcTransportFactory,
} from "@a2a-js/sdk/client";
import {
  OpenRideResponseSchema,
  assertSafeAgentUrlWithDns,
  assertSameOrigin,
  createPinnedSafeFetch,
  verifyAgentCardSelfSignature,
  type OpenRideAgentCardMetadata,
  type OpenRideResponse,
  type OpenRideUniversalAgentMetadata,
  type RideCancelCommand,
  type RideConfirmCommand,
  type RideCounterOffer,
  type RideQuoteOffer,
  type RideQuoteRequest,
  type RideStatusQuery,
  type SafeUrlOptions,
} from "@openride/protocol";
import {
  Role,
  createOpenRideMessage,
  extractAgentCardMetadata,
  extractDataPayloadFromTaskOrMessage,
  extractUniversalAgentCardMetadata,
} from "../a2a-helpers.js";

export interface DiscoveredDriver {
  url: string;
  agentCard: AgentCard;
  metadata: OpenRideAgentCardMetadata | null;
  universalMetadata: OpenRideUniversalAgentMetadata | null;
  signatureVerified: boolean;
}

export interface A2AActionResult {
  response: OpenRideResponse;
  taskId?: string;
  contextId?: string;
  raw: Task | Message;
}

export interface PassengerAgentClientOptions extends SafeUrlOptions {
  timeoutMs?: number;
  /** Optional revocable OpenRide passenger A2A Bearer token (`orp_...`) */
  bearerToken?: string;
  /** Optional trusted internal headers attached ONLY for matching allowedOrigins (never sent to external peers) */
  getTrustedHeadersForOrigin?: (origin: string) => Record<string, string> | undefined;
}

function ensureTrailingSlash(url: string): string {
  return `${url.replace(/\/+$/, "")}/`;
}

export class PassengerAgentClient {
  private readonly timeoutMs: number;
  private readonly securityOptions: SafeUrlOptions;
  private readonly bearerToken?: string;
  private readonly getTrustedHeadersForOrigin?: (origin: string) => Record<string, string> | undefined;

  constructor(options: PassengerAgentClientOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.securityOptions = {
      allowLoopback: options.allowLoopback ?? true,
      allowedOrigins: options.allowedOrigins,
    };
    this.bearerToken = options.bearerToken?.trim() || undefined;
    this.getTrustedHeadersForOrigin = options.getTrustedHeadersForOrigin;
  }

  private createScopedClientDeps(
    expectedOrigin: string,
    perCallTrustedHeaders?: Record<string, string>,
  ): {
    cardResolver: DefaultAgentCardResolver;
    factory: ClientFactory;
  } {
    // Pin IP + enforce same origin across /.well-known/agent-card.json and supportedInterfaces[0].url
    const basePinnedFetch = createPinnedSafeFetch({
      ...this.securityOptions,
      timeoutMs: this.timeoutMs,
      requiredOrigin: expectedOrigin,
    });
    const trustedOriginHeaders = this.getTrustedHeadersForOrigin?.(expectedOrigin);
    const extraHeaders: Record<string, string> = {
      ...(trustedOriginHeaders ?? {}),
      ...(trustedOriginHeaders && perCallTrustedHeaders ? perCallTrustedHeaders : {}),
    };
    if (this.bearerToken && !extraHeaders.Authorization && !extraHeaders.authorization) {
      extraHeaders.Authorization = `Bearer ${this.bearerToken}`;
    }
    const hasExtraHeaders = Object.keys(extraHeaders).length > 0;
    const safeFetch: typeof fetch = hasExtraHeaders
      ? (input, init) => {
          const merged = new Headers(init?.headers);
          for (const [k, v] of Object.entries(extraHeaders)) {
            if (!merged.has(k)) merged.set(k, v);
          }
          return basePinnedFetch(input, { ...init, headers: merged });
        }
      : basePinnedFetch;
    const cardResolver = new DefaultAgentCardResolver({ fetchImpl: safeFetch });
    const factory = new ClientFactory(
      ClientFactoryOptions.createFrom(ClientFactoryOptions.default, {
        cardResolver,
        transports: [new JsonRpcTransportFactory({ fetchImpl: safeFetch })],
      }),
    );
    return { cardResolver, factory };
  }

  async discoverDriver(driverBaseUrl: string): Promise<DiscoveredDriver> {
    const safeUrl = await assertSafeAgentUrlWithDns(driverBaseUrl, this.securityOptions);
    const { cardResolver } = this.createScopedClientDeps(safeUrl.origin);
    const agentCard = await cardResolver.resolve(ensureTrailingSlash(safeUrl.toString()));
    const interfaces = Array.isArray(agentCard.supportedInterfaces)
      ? agentCard.supportedInterfaces
      : [];
    for (const iface of interfaces) {
      if (iface?.url) {
        await assertSafeAgentUrlWithDns(iface.url, this.securityOptions);
        assertSameOrigin(iface.url, safeUrl.toString(), "AgentCard.supportedInterfaces.url");
      }
    }
    const universalMetadata = extractUniversalAgentCardMetadata(agentCard);
    let signatureVerified = false;
    if (Array.isArray(agentCard.signatures) && agentCard.signatures.length > 0) {
      await verifyAgentCardSelfSignature(
        AgentCard.toJSON(agentCard) as Record<string, unknown>,
        universalMetadata?.agentDid,
      );
      signatureVerified = true;
    }
    return {
      url: driverBaseUrl,
      agentCard,
      metadata: extractAgentCardMetadata(agentCard),
      universalMetadata,
      signatureVerified,
    };
  }

  private static extractTrustedPassengerHeader(
    payload: unknown,
  ): Record<string, string> | undefined {
    if (!payload || typeof payload !== "object") return undefined;
    const pid = (payload as Record<string, unknown>).passengerId;
    if (typeof pid === "string" && pid.trim().length > 0 && pid.trim().length <= 120) {
      return { "x-openride-gateway-passenger-id": pid.trim() };
    }
    return undefined;
  }

  private async sendAction(
    driverBaseUrl: string,
    payload: unknown,
    textSummary: string,
    taskRef?: { taskId?: string; contextId?: string },
  ): Promise<A2AActionResult> {
    const safeUrl = await assertSafeAgentUrlWithDns(driverBaseUrl, this.securityOptions);
    const { factory } = this.createScopedClientDeps(
      safeUrl.origin,
      PassengerAgentClient.extractTrustedPassengerHeader(payload),
    );
    const client = await factory.createFromUrl(ensureTrailingSlash(safeUrl.toString()));
    const raw = await client.sendMessage({
      tenant: "",
      message: createOpenRideMessage({
        role: Role.ROLE_USER,
        data: payload,
        textSummary,
        taskId: taskRef?.taskId,
        contextId: taskRef?.contextId,
      }),
      configuration: {
        acceptedOutputModes: ["application/json", "text/plain"],
        taskPushNotificationConfig: undefined,
        returnImmediately: false,
      },
      metadata: undefined,
    });

    const data = extractDataPayloadFromTaskOrMessage(raw);
    const response = OpenRideResponseSchema.parse(data);

    const taskId = "id" in raw ? raw.id : raw.taskId || undefined;
    const contextId = raw.contextId || undefined;

    return { response, taskId, contextId, raw };
  }

  async requestQuote(
    driverBaseUrl: string,
    request: RideQuoteRequest,
  ): Promise<A2AActionResult> {
    return this.sendAction(
      driverBaseUrl,
      request,
      `Request quote ${request.requestId} (${request.pickup.zoneLabel} -> ${request.dropoff.zoneLabel})`,
    );
  }

  async sendCounterOffer(
    offer: RideQuoteOffer,
    counterOffer: RideCounterOffer,
    taskRef?: { taskId?: string; contextId?: string },
  ): Promise<A2AActionResult> {
    return this.sendAction(
      offer.providerUrl,
      counterOffer,
      `Counter-offer on quote ${counterOffer.quoteId}`,
      taskRef,
    );
  }

  /**
   * Confirms directly with offer.providerUrl — automatically connecting to the colleague's
   * A2A endpoint when the quote originated from a federated handoff.
   */
  async confirmBooking(
    offer: RideQuoteOffer,
    cmd: RideConfirmCommand,
    taskRef?: { taskId?: string; contextId?: string },
  ): Promise<A2AActionResult> {
    const isSameOriginTask = offer.viaHandoffFromDriverId === undefined;
    const res = await this.sendAction(
      offer.providerUrl,
      cmd,
      `Confirm booking for quote ${cmd.quoteId}`,
      isSameOriginTask ? taskRef : undefined,
    );
    // RT-P0-1: Strictly bind returned booking receipt to the original quote offer and confirm command.
    if (res.response.kind === "openride.booking_receipt") {
      const r = res.response;
      if (
        r.providerDriverId !== offer.providerDriverId ||
        r.quoteId !== offer.quoteId ||
        r.passengerId !== cmd.passengerId ||
        r.fareCents !== offer.fareCents ||
        r.paymentSettlement.method !== cmd.paymentMethod
      ) {
        throw new Error(
          `INVALID_PROVIDER_RECEIPT: provider '${offer.providerDriverId}' returned mismatched receipt fields (driver=${r.providerDriverId}, quote=${r.quoteId}, pax=${r.passengerId}, fare=${r.fareCents}, method=${r.paymentSettlement.method})`,
        );
      }
    }
    return res;
  }

  async queryRideStatus(
    driverBaseUrl: string,
    query: RideStatusQuery,
  ): Promise<A2AActionResult> {
    return this.sendAction(
      driverBaseUrl,
      query,
      `Query live ride status for booking ${query.bookingId}`,
    );
  }

  async cancelBooking(
    driverBaseUrl: string,
    cmd: RideCancelCommand,
  ): Promise<{ raw: Task | Message }> {
    const safeUrl = await assertSafeAgentUrlWithDns(driverBaseUrl, this.securityOptions);
    const { factory } = this.createScopedClientDeps(
      safeUrl.origin,
      PassengerAgentClient.extractTrustedPassengerHeader(cmd),
    );
    const client = await factory.createFromUrl(ensureTrailingSlash(safeUrl.toString()));
    const raw = await client.sendMessage({
      tenant: "",
      message: createOpenRideMessage({
        role: Role.ROLE_USER,
        data: cmd,
        textSummary: `Cancel booking ${cmd.bookingId}`,
      }),
      configuration: {
        acceptedOutputModes: ["application/json", "text/plain"],
        taskPushNotificationConfig: undefined,
        returnImmediately: false,
      },
      metadata: undefined,
    });
    return { raw };
  }
}
