import type { AgentCard, Message, Task } from "@a2a-js/sdk";
import {
  ClientFactory,
  ClientFactoryOptions,
  DefaultAgentCardResolver,
  JsonRpcTransportFactory,
} from "@a2a-js/sdk/client";
import {
  OpenRideResponseSchema,
  type OpenRideAgentCardMetadata,
  type OpenRideResponse,
  type RideCancelCommand,
  type RideConfirmCommand,
  type RideCounterOffer,
  type RideQuoteOffer,
  type RideQuoteRequest,
} from "@openride/protocol";
import {
  Role,
  createOpenRideMessage,
  extractAgentCardMetadata,
  extractDataPayloadFromTaskOrMessage,
} from "../a2a-helpers.js";

export interface DiscoveredDriver {
  url: string;
  agentCard: AgentCard;
  metadata: OpenRideAgentCardMetadata | null;
}

export interface A2AActionResult {
  response: OpenRideResponse;
  taskId?: string;
  contextId?: string;
  raw: Task | Message;
}

export class PassengerAgentClient {
  private readonly factory: ClientFactory;
  private readonly cardResolver: DefaultAgentCardResolver;

  constructor(options: { timeoutMs?: number } = {}) {
    const timeoutMs = options.timeoutMs ?? 10_000;
    const safeFetch: typeof fetch = (input, init) =>
      fetch(input, {
        ...init,
        redirect: "error",
        signal: init?.signal
          ? AbortSignal.any([init.signal, AbortSignal.timeout(timeoutMs)])
          : AbortSignal.timeout(timeoutMs),
      });
    this.cardResolver = new DefaultAgentCardResolver({ fetchImpl: safeFetch });
    this.factory = new ClientFactory(
      ClientFactoryOptions.createFrom(ClientFactoryOptions.default, {
        cardResolver: this.cardResolver,
        transports: [new JsonRpcTransportFactory({ fetchImpl: safeFetch })],
      }),
    );
  }

  async discoverDriver(driverBaseUrl: string): Promise<DiscoveredDriver> {
    const agentCard = await this.cardResolver.resolve(driverBaseUrl);
    return {
      url: driverBaseUrl,
      agentCard,
      metadata: extractAgentCardMetadata(agentCard),
    };
  }

  private async sendAction(
    driverBaseUrl: string,
    payload: unknown,
    textSummary: string,
    taskRef?: { taskId?: string; contextId?: string },
  ): Promise<A2AActionResult> {
    const client = await this.factory.createFromUrl(driverBaseUrl);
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
    return this.sendAction(
      offer.providerUrl,
      cmd,
      `Confirm booking for quote ${cmd.quoteId}`,
      isSameOriginTask ? taskRef : undefined,
    );
  }

  async cancelBooking(
    driverBaseUrl: string,
    cmd: RideCancelCommand,
  ): Promise<{ raw: Task | Message }> {
    const client = await this.factory.createFromUrl(driverBaseUrl);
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
