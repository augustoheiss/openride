import crypto from "node:crypto";
import {
  ClientFactory,
  ClientFactoryOptions,
  DefaultAgentCardResolver,
  JsonRpcTransportFactory,
  createAuthenticatingFetchWithRetry,
} from "@a2a-js/sdk/client";
import {
  RideQuoteOfferSchema,
  assertSafeAgentUrlWithDns,
  assertSameOrigin,
  createPinnedSafeFetch,
  type DriverPolicy,
  type PeerAuthPort,
  type RejectionCode,
  type RideHandoffRequest,
  type RideQuoteOffer,
  type RideQuoteRequest,
  type SafeUrlOptions,
  type TrustedPeer,
} from "@openride/protocol";
import {
  Role,
  createOpenRideMessage,
  extractAgentCardMetadata,
  extractDataPayloadFromTaskOrMessage,
  extractUniversalAgentCardMetadata,
  type AgentTraceEvent,
} from "../a2a-helpers.js";

export interface HandoffValidationResult {
  valid: boolean;
  code?: RejectionCode;
  reason?: string;
}

export function validateIncomingHandoff(
  handoff: RideHandoffRequest,
  selfDriverId: string,
  nowMs: number = Date.now(),
): HandoffValidationResult {
  if (handoff.visitedAgentIds.includes(selfDriverId)) {
    return {
      valid: false,
      code: "HANDOFF_CYCLE_DETECTED",
      reason: `Cycle detected: driver '${selfDriverId}' already in visitedAgentIds [${handoff.visitedAgentIds.join(", ")}]`,
    };
  }

  if (handoff.hopCount > handoff.maxHops) {
    return {
      valid: false,
      code: "HANDOFF_MAX_HOPS_EXCEEDED",
      reason: `Handoff hopCount (${handoff.hopCount}) exceeds maxHops (${handoff.maxHops})`,
    };
  }

  const deadlineMs = Date.parse(handoff.deadlineIso);
  if (Number.isNaN(deadlineMs) || nowMs > deadlineMs) {
    return {
      valid: false,
      code: "HANDOFF_DEADLINE_EXPIRED",
      reason: `Handoff deadline ${handoff.deadlineIso} already expired`,
    };
  }

  return { valid: true };
}

interface CircuitState {
  failures: number;
  openUntilMs: number;
}

export interface HandoffDelegationResult {
  bestOffer?: RideQuoteOffer;
  attemptedPeers: string[];
  skippedPeers: string[];
}

export class HandoffCoordinator {
  private readonly circuits = new Map<string, CircuitState>();
  private readonly circuitFailureThreshold = 3;
  private readonly circuitCooldownMs = 60_000;

  private readonly securityOptions: SafeUrlOptions;

  constructor(
    private readonly policy: DriverPolicy,
    private readonly peerAuth?: PeerAuthPort,
    private readonly onTrace?: (event: AgentTraceEvent) => void,
    securityOptions?: SafeUrlOptions,
  ) {
    this.securityOptions = securityOptions ?? { allowLoopback: true };
  }

  getCircuitStatus(peerId: string, nowMs: number = Date.now()): { open: boolean; failures: number } {
    const state = this.circuits.get(peerId);
    if (!state) return { open: false, failures: 0 };
    if (state.openUntilMs > nowMs) {
      return { open: true, failures: state.failures };
    }
    return { open: false, failures: state.failures };
  }

  private isCircuitOpen(peerId: string, nowMs: number): boolean {
    const state = this.circuits.get(peerId);
    if (!state) return false;
    if (state.openUntilMs > nowMs) {
      return true;
    }
    if (state.openUntilMs > 0) {
      this.circuits.delete(peerId);
    }
    return false;
  }

  private recordSuccess(peerId: string): void {
    this.circuits.delete(peerId);
  }

  private recordFailure(peerId: string, nowMs: number): void {
    const prev = this.circuits.get(peerId) ?? { failures: 0, openUntilMs: 0 };
    const failures = prev.failures + 1;
    const openUntilMs =
      failures >= this.circuitFailureThreshold ? nowMs + this.circuitCooldownMs : 0;
    this.circuits.set(peerId, { failures, openUntilMs });
  }

  async delegateToPeers(
    rideRequest: RideQuoteRequest,
    incoming?: Pick<
      RideHandoffRequest,
      "handoffId" | "originDriverId" | "hopCount" | "maxHops" | "visitedAgentIds" | "deadlineIso"
    >,
  ): Promise<HandoffDelegationResult> {
    if (!this.policy.handoff.enabled || this.policy.trustedPeers.length === 0) {
      return { attemptedPeers: [], skippedPeers: [] };
    }

    const nowMs = Date.now();
    const visited = new Set<string>(incoming?.visitedAgentIds ?? []);
    visited.add(this.policy.driverId);

    const nextHopCount = (incoming?.hopCount ?? 0) + 1;
    const effectiveMaxHops = Math.min(
      this.policy.handoff.maxHops,
      incoming?.maxHops ?? this.policy.handoff.maxHops,
    );

    if (nextHopCount > effectiveMaxHops) {
      return { attemptedPeers: [], skippedPeers: this.policy.trustedPeers.map((p) => p.agentId) };
    }

    const parentDeadlineMs = incoming ? Date.parse(incoming.deadlineIso) : Number.POSITIVE_INFINITY;
    const ownDeadlineMs = nowMs + this.policy.handoff.timeoutMs;
    const effectiveDeadlineMs = Math.min(parentDeadlineMs, ownDeadlineMs);
    const remainingMs = effectiveDeadlineMs - nowMs;

    if (remainingMs <= 50) {
      return { attemptedPeers: [], skippedPeers: this.policy.trustedPeers.map((p) => p.agentId) };
    }

    const skippedPeers: string[] = [];
    const eligiblePeers: TrustedPeer[] = [];

    for (const peer of this.policy.trustedPeers) {
      if (visited.has(peer.agentId) || this.isCircuitOpen(peer.agentId, nowMs)) {
        skippedPeers.push(peer.agentId);
        continue;
      }
      if (eligiblePeers.length < this.policy.handoff.maxFanOut) {
        eligiblePeers.push(peer);
      } else {
        skippedPeers.push(peer.agentId);
      }
    }

    if (eligiblePeers.length === 0) {
      return { attemptedPeers: [], skippedPeers };
    }

    const handoffId = incoming?.handoffId ?? `hoff_${crypto.randomUUID()}`;
    const originDriverId = incoming?.originDriverId ?? this.policy.driverId;
    const deadlineIso = new Date(effectiveDeadlineMs).toISOString();

    this.onTrace?.({
      timestampIso: new Date().toISOString(),
      agentId: this.policy.driverId,
      phase: "handoff_fanout",
      summary: `Busy — delegating ride ${rideRequest.requestId} in parallel to ${eligiblePeers.length} trusted peer(s) (hop ${nextHopCount}/${effectiveMaxHops})`,
      data: {
        handoffId,
        hopCount: nextHopCount,
        peers: eligiblePeers.map((p) => p.agentId),
        skippedPeers,
      },
    });

    const settled = await Promise.allSettled(
      eligiblePeers.map(async (peer) => {
        // Scope each peer's JWT strictly to aud = peer.agentId so a malicious peer cannot replay
        // the networkSecret-signed token against another driver in the network.
        const peerToken = this.peerAuth
          ? await this.peerAuth.issueToken(
              this.policy.driverId,
              ["openride:handoff"],
              60,
              peer.agentId,
            )
          : undefined;
        return this.queryPeer(
          peer,
          {
            kind: "openride.handoff_request",
            handoffId,
            originDriverId,
            hopCount: nextHopCount,
            maxHops: effectiveMaxHops,
            visitedAgentIds: [...visited],
            deadlineIso,
            referralCreditCents: peer.referralCreditCents,
            rideRequest,
          },
          remainingMs,
          peerToken,
        );
      }),
    );

    const validOffers: RideQuoteOffer[] = [];
    const attemptedPeers = eligiblePeers.map((p) => p.agentId);

    for (let i = 0; i < settled.length; i++) {
      const outcome = settled[i]!;
      const peer = eligiblePeers[i]!;
      if (outcome.status === "fulfilled") {
        this.recordSuccess(peer.agentId);
        if (outcome.value) {
          validOffers.push(outcome.value);
        }
      } else {
        this.recordFailure(peer.agentId, Date.now());
      }
    }

    if (validOffers.length === 0) {
      return { attemptedPeers, skippedPeers };
    }

    // Choose lowest fare, tie-break by lowest deadhead distance
    validOffers.sort((a, b) => a.fareCents - b.fareCents || a.deadheadKm - b.deadheadKm);
    const winner = validOffers[0]!;

    const enrichedOffer: RideQuoteOffer = {
      ...winner,
      viaHandoffFromDriverId: this.policy.driverId,
      handoffChain: winner.handoffChain.includes(this.policy.driverId)
        ? winner.handoffChain
        : [this.policy.driverId, ...winner.handoffChain],
    };

    return { bestOffer: enrichedOffer, attemptedPeers, skippedPeers };
  }

  private isAllowedLocalOrigin(origin: string): boolean {
    const raw = this.securityOptions.allowedOrigins;
    if (!raw) return false;
    const list = typeof raw === "function" ? raw() : raw;
    for (const item of list) {
      if (item === origin) return true;
    }
    return false;
  }

  private async queryPeer(
    peer: TrustedPeer,
    handoffPayload: RideHandoffRequest,
    timeoutMs: number,
    bearerToken?: string,
  ): Promise<RideQuoteOffer | null> {
    const safePeerUrl = await assertSafeAgentUrlWithDns(peer.url, this.securityOptions);
    const isPeerLocal = this.isAllowedLocalOrigin(safePeerUrl.origin);
    const deadlineSignal = AbortSignal.timeout(timeoutMs);
    // IP-pinned + origin-locked safe fetch blocks 2nd-order SSRF from malicious AgentCard
    // supportedInterfaces[0].url AND prevents Bearer JWT exfiltration to foreign origins!
    const pinnedOriginFetch = createPinnedSafeFetch({
      ...this.securityOptions,
      timeoutMs,
      requiredOrigin: safePeerUrl.origin,
    });
    const timedFetch: typeof fetch = (input, init) =>
      pinnedOriginFetch(input, {
        ...init,
        signal: init?.signal
          ? AbortSignal.any([init.signal, deadlineSignal])
          : deadlineSignal,
      });

    const fetchImpl = bearerToken
      ? createAuthenticatingFetchWithRetry(timedFetch, {
          headers: async () => ({ Authorization: `Bearer ${bearerToken}` }),
          shouldRetryWithHeaders: async () => undefined,
        })
      : timedFetch;

    const factory = new ClientFactory(
      ClientFactoryOptions.createFrom(ClientFactoryOptions.default, {
        cardResolver: new DefaultAgentCardResolver({ fetchImpl: timedFetch }),
        transports: [new JsonRpcTransportFactory({ fetchImpl })],
      }),
    );

    // Trailing slash preserves path prefixes (e.g. /a2a/:driverId) when resolving .well-known/agent-card.json
    const client = await factory.createFromUrl(`${safePeerUrl.toString().replace(/\/+$/, "")}/`);
    const result = await client.sendMessage(
      {
        tenant: "",
        message: createOpenRideMessage({
          role: Role.ROLE_USER,
          data: handoffPayload,
          textSummary: `OpenRide handoff ${handoffPayload.handoffId} (hop ${handoffPayload.hopCount}) from ${this.policy.driverId}`,
        }),
        configuration: {
          acceptedOutputModes: ["application/json", "text/plain"],
          taskPushNotificationConfig: undefined,
          returnImmediately: false,
        },
        metadata: undefined,
      },
      { signal: deadlineSignal },
    );

    const data = extractDataPayloadFromTaskOrMessage(result);
    const parsedOffer = RideQuoteOfferSchema.safeParse(data);
    if (!parsedOffer.success) return null;
    const offer = parsedOffer.data;

    // RT-P0-1: In production (allowLoopback=false), external peers MUST NEVER point offer.providerUrl
    // to loopback or local gateway origins (`allowedOrigins`).
    const offerSecurityOptions: SafeUrlOptions =
      this.securityOptions.allowLoopback === true
        ? { allowLoopback: true }
        : isPeerLocal
          ? this.securityOptions
          : { allowLoopback: false };
    const safeOfferUrl = await assertSafeAgentUrlWithDns(offer.providerUrl, offerSecurityOptions);
    if (this.securityOptions.allowLoopback === false && !isPeerLocal && this.isAllowedLocalOrigin(safeOfferUrl.origin)) {
      return null;
    }

    if (offer.providerDriverId === peer.agentId) {
      assertSameOrigin(offer.providerUrl, safePeerUrl.toString(), "offer.providerUrl");
    } else {
      // Multi-hop handoff offer (e.g. Alfa -> Beta -> Gamma): enforce chain integrity &
      // verify live AgentCard at offer.providerUrl advertises the exact claimed providerDriverId.
      if (
        !offer.handoffChain.includes(peer.agentId) ||
        offer.handoffChain.length > handoffPayload.maxHops + 1
      ) {
        return null;
      }
      const multiHopFetch = createPinnedSafeFetch({
        ...offerSecurityOptions,
        timeoutMs,
        requiredOrigin: safeOfferUrl.origin,
      });
      const multiHopResolver = new DefaultAgentCardResolver({
        fetchImpl: (input, init) =>
          multiHopFetch(input, {
            ...init,
            signal: init?.signal
              ? AbortSignal.any([init.signal, deadlineSignal])
              : deadlineSignal,
          }),
      });
      const targetCard = await multiHopResolver.resolve(
        `${safeOfferUrl.toString().replace(/\/+$/, "")}/`,
      );
      const cardMetaV1 = extractAgentCardMetadata(targetCard);
      const cardMetaV2 = extractUniversalAgentCardMetadata(targetCard);
      const advertisedDriverId = cardMetaV1?.driverId ?? cardMetaV2?.agentId;
      if (!advertisedDriverId || advertisedDriverId !== offer.providerDriverId) {
        return null;
      }
    }

    const visited = new Set(handoffPayload.visitedAgentIds);
    const expMs = Date.parse(offer.expiresAtIso);
    if (
      offer.requestId !== handoffPayload.rideRequest.requestId ||
      visited.has(offer.providerDriverId) ||
      !Number.isFinite(expMs) ||
      expMs <= Date.now() ||
      (handoffPayload.rideRequest.maxBudgetCents !== undefined &&
        offer.fareCents > handoffPayload.rideRequest.maxBudgetCents)
    ) {
      return null;
    }
    return offer;
  }
}
