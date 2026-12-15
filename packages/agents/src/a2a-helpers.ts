import crypto from "node:crypto";
import {
  Role,
  TaskState,
  type AgentCard,
  type Artifact,
  type Message,
  type Part,
  type Task,
} from "@a2a-js/sdk";
import {
  OPENRIDE_EXTENSION_URI,
  OPENRIDE_PROTOCOL_VERSION,
  OpenRideAgentCardMetadataSchema,
  assertNoPiiInAgentCardMetadata,
  type DriverPolicy,
  type OpenRideAgentCardMetadata,
} from "@openride/protocol";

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

export function buildDriverAgentCard(policy: DriverPolicy, baseUrl: string): AgentCard {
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

  return {
    name: `${policy.displayName} (OpenRide Driver Agent)`,
    description: `Sovereign OpenRide A2A driver agent serving ${policy.serviceArea.city}/${policy.serviceArea.state} (${policy.vehicleClass}). Zero platform commission.`,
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
      extensions: [
        {
          uri: OPENRIDE_EXTENSION_URI,
          description: "OpenRide Mobility Profile v0.1 metadata (zero PII)",
          required: false,
          params: metadata as unknown as Record<string, unknown>,
        },
      ],
    },
    securitySchemes: {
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
        securityRequirements: [],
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
        description: "Atomically locks the driver schedule with idempotency key and direct Pix settlement.",
        tags: ["mobility", "booking", "pix", "openride"],
        examples: ["Confirm quoted ride with idempotency key"],
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        securityRequirements: [],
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
        securityRequirements: [],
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
