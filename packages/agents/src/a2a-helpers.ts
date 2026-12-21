import crypto from "node:crypto";
import {
  AgentCard,
  Role,
  TaskState,
  type Artifact,
  type Message,
  type Part,
  type Task,
} from "@a2a-js/sdk";
import type { JWK } from "jose";
import {
  OPENRIDE_DISPATCH_EXTENSION_URI,
  OPENRIDE_DISPATCH_PROTOCOL_VERSION,
  OPENRIDE_EXTENSION_URI,
  OPENRIDE_PROTOCOL_VERSION,
  OpenRideAgentCardMetadataSchema,
  OpenRideUniversalAgentMetadataSchema,
  assertNoPiiInAgentCardMetadata,
  resolveDefaultJobTitle,
  signAgentCardPayload,
  type AgentAvailabilityStatus,
  type AgentReputationSummary,
  type AgentSafetyCapability,
  type DriverPolicy,
  type Ed25519PublicKeyJwk,
  type OpenRideAgentCardMetadata,
  type OpenRideUniversalAgentMetadata,
  type ServiceRole,
} from "@openride/protocol";

export interface AgentDiscoveryProfile {
  availabilityStatus?: AgentAvailabilityStatus;
  acceptsOnDemand?: boolean;
  vehicleFeatures?: string[];
  maxPassengers?: number;
  luggageCapacity?: "standard" | "large" | "cargo";
  languages?: string[];
  reputation?: AgentReputationSummary;
  safetyCapabilities?: AgentSafetyCapability[];
  h3Cells?: string[];
  requirePassengerAuth?: boolean;
}

export interface AgentCardIdentityOptions {
  agentDid: string;
  keyThumbprint: string;
  publicKeyJwk: Ed25519PublicKeyJwk;
  attestations?: string[];
  h3Cells?: string[];
  discoveryProfile?: AgentDiscoveryProfile;
}

export interface AgentTraceEvent {
  timestampIso: string;
  agentId: string;
  phase:
    | "discovery"
    | "mcp_tool"
    | "policy_eval"
    | "handoff_fanout"
    | "handoff_received"
    | "llm_exception"
    | "policy_guard_block"
    | "booking_confirmed"
    | "rejected";
  summary: string;
  data?: Record<string, unknown>;
}

export function buildDriverAgentCard(
  policy: DriverPolicy,
  baseUrl: string,
  identity?: AgentCardIdentityOptions,
): AgentCard {
  const primaryRole: ServiceRole = policy.primaryRole ?? "mobility.passenger.private";
  const serviceRoles: ServiceRole[] =
    policy.serviceRoles && policy.serviceRoles.length > 0
      ? policy.serviceRoles
      : [primaryRole];
  const jobTitle = policy.jobTitle?.trim() || resolveDefaultJobTitle(primaryRole);

  const metadata: OpenRideAgentCardMetadata = OpenRideAgentCardMetadataSchema.parse({
    protocolVersion: OPENRIDE_PROTOCOL_VERSION,
    driverId: policy.driverId,
    displayName: policy.displayName,
    serviceArea: policy.serviceArea,
    vehicleClass: policy.vehicleClass,
    acceptsScheduled: true,
    supportsHandoff: policy.handoff.enabled,
    compliance: policy.compliance,
  });

  // Fail-fast LGPD guard: never publish AgentCard containing PII
  assertNoPiiInAgentCardMetadata(metadata);

  const normalizedBase = baseUrl.replace(/\/+$/, "");

  const extensions: Array<{
    uri: string;
    description: string;
    required: boolean;
    params: Record<string, unknown>;
  }> = [
    {
      uri: OPENRIDE_EXTENSION_URI,
      description: "OpenRide Mobility Profile v0.1 metadata (zero PII)",
      required: false,
      params: metadata as unknown as Record<string, unknown>,
    },
  ];

  if (identity) {
    const dp = identity.discoveryProfile;
    const features = dp?.vehicleFeatures ?? [];
    const defaultMaxPassengers = features.includes("seven_seats")
      ? 6
      : policy.vehicleClass === "van"
        ? 7
        : 4;
    const defaultLuggage: "standard" | "large" | "cargo" =
      policy.vehicleClass === "van"
        ? "cargo"
        : features.includes("big_trunk") || policy.vehicleClass === "suv"
          ? "large"
          : "standard";
    const cancel = policy.cancellationPolicy;
    const cancelSummaryPtBr =
      policy.defaultPaymentMode === "pix_api_prepaid"
        ? `Pix antecipado: 100% grátis até ${cancel.freeGraceMinutesAfterBooking} min após reserva ou >=${cancel.freeCancelMinHoursBeforePickup}h antes; após isso, ${cancel.latePassengerRefundPercent}% estorno.`
        : `Pix no embarque: cancelamento livre antes do início da corrida (0% taxa de plataforma).`;

    const universalMeta: OpenRideUniversalAgentMetadata =
      OpenRideUniversalAgentMetadataSchema.parse({
        protocolVersion: OPENRIDE_DISPATCH_PROTOCOL_VERSION,
        agentId: policy.driverId,
        agentDid: identity.agentDid,
        keyThumbprint: identity.keyThumbprint,
        publicKeyJwk: identity.publicKeyJwk,
        displayName: policy.displayName,
        jobTitle,
        primaryRole,
        serviceRoles,
        serviceArea: {
          ...policy.serviceArea,
          h3Cells: dp?.h3Cells ?? identity.h3Cells ?? [],
        },
        capabilities: policy.capabilities ?? {},
        settlementRails:
          policy.defaultPaymentMode === "pix_api_prepaid"
            ? ["pix_api_prepaid", "pix_direct", "ap2_ed25519"]
            : ["pix_direct", "ap2_ed25519"],
        acceptsScheduled: true,
        acceptsOnDemand:
          dp?.acceptsOnDemand ??
          (dp?.availabilityStatus !== undefined
            ? dp.availabilityStatus === "online_available"
            : true),
        supportsHandoff: policy.handoff.enabled,
        supportsCrossRoleComposition: serviceRoles.some(
          (r) => r.startsWith("roadside.") || r.startsWith("logistics.") || r.startsWith("commerce."),
        ),
        attestations: identity.attestations ?? [],
        availabilityStatus: dp?.availabilityStatus,
        workingHours: {
          timezone: policy.timezone,
          operates24h: policy.workingHours.length === 0,
          windows: policy.workingHours,
        },
        vehicleSpecs: {
          vehicleClass: policy.vehicleClass,
          maxPassengers: dp?.maxPassengers ?? defaultMaxPassengers,
          luggageCapacity: dp?.luggageCapacity ?? defaultLuggage,
          features,
        },
        languages: dp?.languages ?? ["pt-BR"],
        reputation: dp?.reputation,
        paymentPolicy: {
          defaultMode: policy.defaultPaymentMode,
          zeroPlatformFee: true,
          currency: "BRL",
        },
        cancellationPolicy: {
          freeGraceMinutesAfterBooking: cancel.freeGraceMinutesAfterBooking,
          freeCancelMinHoursBeforePickup: cancel.freeCancelMinHoursBeforePickup,
          latePassengerRefundPercent: cancel.latePassengerRefundPercent,
          driverCancelRefundPercent: cancel.driverCancelRefundPercent,
          summaryPtBr: cancelSummaryPtBr,
        },
        safetyCapabilities: dp?.safetyCapabilities ?? [
          "boarding_pin_4d",
          "live_share_tracking",
          "bilateral_safety_recording",
          "audited_sos",
        ],
      });

    assertNoPiiInAgentCardMetadata(universalMeta);

    extensions.push({
      uri: OPENRIDE_DISPATCH_EXTENSION_URI,
      description: "OpenRide Universal Service & Dispatch Profile v0.2 (did:key + jobTitle + zero PII)",
      required: false,
      params: universalMeta as unknown as Record<string, unknown>,
    });
  }

  const requirePaxAuth = Boolean(identity?.discoveryProfile?.requirePassengerAuth);
  const passengerSkillSecurity: Array<{ schemes: Record<string, { list: string[] }> }> = requirePaxAuth
    ? [
        { schemes: { passengerBearer: { list: ["openride:quote", "openride:book"] } } },
        { schemes: { peerBearer: { list: ["openride:handoff"] } } },
      ]
    : [];
  const rideStatusSecurity: Array<{ schemes: Record<string, { list: string[] }> }> = requirePaxAuth
    ? [{ schemes: { passengerBearer: { list: ["openride:ride:read"] } } }]
    : [];

  const isLegacyPassengerOnly =
    primaryRole === "mobility.passenger.private" && !policy.jobTitle;
  const cardName = isLegacyPassengerOnly
    ? `${policy.displayName} (OpenRide Driver Agent)`
    : `${policy.displayName} — ${jobTitle} (OpenRide Agent)`;
  const cardDescription = isLegacyPassengerOnly
    ? `Sovereign OpenRide A2A driver agent serving ${policy.serviceArea.city}/${policy.serviceArea.state} (${policy.vehicleClass}). Zero platform commission.`
    : `Sovereign OpenRide A2A agent (${jobTitle} / ${primaryRole}) serving ${policy.serviceArea.city}/${policy.serviceArea.state}. Zero platform commission.`;

  return {
    name: cardName,
    description: cardDescription,
    supportedInterfaces: [
      {
        url: `${normalizedBase}/a2a/jsonrpc`,
        protocolBinding: "JSONRPC",
        tenant: "",
        protocolVersion: "1.0",
      },
    ],
    provider: {
      organization: "OpenRide Federated Network",
      url: normalizedBase,
    },
    version: OPENRIDE_PROTOCOL_VERSION,
    capabilities: {
      streaming: true,
      pushNotifications: false,
      extensions,
    },
    securitySchemes: {
      passengerBearer: {
        scheme: {
          $case: "httpAuthSecurityScheme",
          value: {
            description:
              "Revocable personal Bearer token (orp_...) issued by a verified OpenRide passenger account (Google Sign-In or verified Email) via POST /api/passenger/a2a-tokens",
            scheme: "Bearer",
            bearerFormat: "OpenRide-Passenger-Token",
          },
        },
      },
      peerBearer: {
        scheme: {
          $case: "httpAuthSecurityScheme",
          value: {
            description: "Closed-network JWT Bearer authentication for trusted peer handoffs",
            scheme: "Bearer",
            bearerFormat: "JWT",
          },
        },
      },
    },
    securityRequirements: [],
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json", "text/plain"],
    skills: [
      {
        id: "openride.quote_ride",
        name: "Quote Scheduled Ride",
        description:
          "Evaluates scheduled ride requests deterministically against private driver profitability rules and schedule.",
        tags: ["mobility", "quote", "scheduled", "openride"],
        examples: ["Quote scheduled ride from Centro to Aeroporto Afonso Pena"],
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        securityRequirements: passengerSkillSecurity,
      },
      {
        id: "openride.accept_handoff",
        name: "Accept Trusted Peer Handoff",
        description: "Receives authenticated A2A ride handoffs from busy peers in the closed network.",
        tags: ["mobility", "handoff", "federation", "openride"],
        examples: ["Handle peer handoff request with hop and cycle protection"],
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        securityRequirements: [{ schemes: { peerBearer: { list: ["openride:handoff"] } } }],
      },
      {
        id: "openride.confirm_booking",
        name: "Confirm Atomic Ride Booking",
        description:
          "Atomically locks the driver schedule with idempotency key, direct Pix settlement, 4-digit boarding PIN and live read-only share URL.",
        tags: ["mobility", "booking", "pix", "openride"],
        examples: ["Confirm quoted ride with idempotency key"],
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        securityRequirements: passengerSkillSecurity,
      },
      {
        id: "openride.negotiate_exception",
        name: "Negotiate Counter-Offer Under PolicyGuard",
        description:
          "Evaluates passenger counter-offers and extra-wait exceptions strictly bounded by deterministic financial floors.",
        tags: ["mobility", "negotiation", "policy-guard", "openride"],
        examples: ["Evaluate counter-offer with 15 min waiting time"],
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        securityRequirements: passengerSkillSecurity,
      },
      {
        id: "openride.ride_status",
        name: "Check Live Ride Status & Safety Shield",
        description:
          "Returns live ride lifecycle stage, 4-digit boarding PIN, read-only share link, ETA, recording status and SOS status for the authenticated passenger's own booking (hiding driver location while CONFIRMED).",
        tags: ["mobility", "tracking", "safety", "openride"],
        examples: ["Check live status of booking bk_driver_123"],
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        securityRequirements: rideStatusSecurity,
      },
    ],
    signatures: [],
  };
}

export function extractAgentCardMetadata(card: AgentCard): OpenRideAgentCardMetadata | null {
  const ext = card.capabilities?.extensions?.find((e) => e.uri === OPENRIDE_EXTENSION_URI);
  if (!ext?.params) return null;
  const parsed = OpenRideAgentCardMetadataSchema.safeParse(ext.params);
  return parsed.success ? parsed.data : null;
}

export function extractUniversalAgentCardMetadata(
  card: AgentCard,
): OpenRideUniversalAgentMetadata | null {
  const ext = card.capabilities?.extensions?.find(
    (e) => e.uri === OPENRIDE_DISPATCH_EXTENSION_URI,
  );
  if (!ext?.params) return null;
  const parsed = OpenRideUniversalAgentMetadataSchema.safeParse(ext.params);
  return parsed.success ? parsed.data : null;
}

export async function signAgentCardInPlace(
  card: AgentCard,
  signer: { agentDid: string; privateKeyJwk: JWK },
  signedAtIso: string = new Date().toISOString(),
): Promise<AgentCard> {
  // Sign the exact A2A v1.0 wire JSON produced by AgentCard.toJSON() so both raw HTTP
  // clients (fetch / Python a2a-sdk) and @a2a-js/sdk DefaultAgentCardResolver verify identically.
  const wireJson = AgentCard.toJSON(card) as Record<string, unknown>;
  const sig = await signAgentCardPayload(wireJson, signer, signedAtIso);
  card.signatures = [sig];
  return card;
}

export function createDataParts(data: unknown, textSummary: string): Part[] {
  return [
    {
      content: { $case: "text", value: textSummary },
      metadata: undefined,
      filename: "",
      mediaType: "text/plain",
    },
    {
      content: { $case: "data", value: data },
      metadata: undefined,
      filename: "",
      mediaType: "application/json",
    },
  ];
}

export function createOpenRideMessage(options: {
  role: Role;
  data: unknown;
  textSummary: string;
  contextId?: string;
  taskId?: string;
}): Message {
  return {
    messageId: `msg_${crypto.randomUUID()}`,
    contextId: options.contextId ?? "",
    taskId: options.taskId ?? "",
    role: options.role,
    parts: createDataParts(options.data, options.textSummary),
    metadata: undefined,
    extensions: [OPENRIDE_EXTENSION_URI],
    referenceTaskIds: [],
  };
}

export function createOpenRideArtifact(name: string, description: string, data: unknown): Artifact {
  return {
    artifactId: `art_${crypto.randomUUID()}`,
    name,
    description,
    parts: [
      {
        content: { $case: "data", value: data },
        metadata: undefined,
        filename: `${name}.json`,
        mediaType: "application/json",
      },
    ],
    metadata: undefined,
    extensions: [OPENRIDE_EXTENSION_URI],
  };
}

export function extractDataPayloadFromParts(parts: Part[] | undefined): unknown {
  if (!parts) return undefined;
  for (const part of parts) {
    if (part.content?.$case === "data") {
      return part.content.value;
    }
  }
  return undefined;
}

export function extractDataPayloadFromTaskOrMessage(result: Task | Message): unknown {
  if ("parts" in result) {
    return extractDataPayloadFromParts(result.parts);
  }
  // Prefer the latest artifact if present, otherwise fall back to status.message
  if (result.artifacts && result.artifacts.length > 0) {
    const lastArtifact = result.artifacts[result.artifacts.length - 1];
    const fromArtifact = extractDataPayloadFromParts(lastArtifact?.parts);
    if (fromArtifact !== undefined) {
      return fromArtifact;
    }
  }
  return extractDataPayloadFromParts(result.status?.message?.parts);
}

export { Role, TaskState };
