import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  GeoPointSchema,
  OPENRIDE_PROTOCOL_VERSION,
  calculateProfitability,
  type ConfirmSlotResult,
  type DriverPolicy,
  type HoldSlotResult,
  type ProfitabilityResult,
  type RouteEstimate,
  type RoutingPort,
  type ScheduleLedgerPort,
} from "@openride/protocol";
import { z } from "zod";

export interface DriverMcpServerDeps {
  policy: DriverPolicy;
  routing: RoutingPort;
  ledger: ScheduleLedgerPort;
}

function jsonToolResponse(payload: unknown, isError = false) {
  return {
    isError,
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(payload),
      },
    ],
  };
}

export function createDriverMcpServer(deps: DriverMcpServerDeps): McpServer {
  const { policy, routing, ledger } = deps;

  const server = new McpServer({
    name: `openride-driver-tools-${policy.driverId}`,
    version: OPENRIDE_PROTOCOL_VERSION,
  });

  server.registerTool(
    "estimate_route",
    {
      title: "Estimate Urban Route & Deadhead",
      description:
        "Deterministically calculates trip distance, trip duration, and deadhead distance from the driver's base.",
      inputSchema: {
        pickup: GeoPointSchema,
        dropoff: GeoPointSchema,
        scheduledAtIso: z.string().datetime({ offset: true }),
      },
    },
    async ({ pickup, dropoff, scheduledAtIso }) => {
      const estimate = await routing.estimateRoute({
        driverBase: policy.baseLocation,
        pickup,
        dropoff,
        scheduledAtIso,
      });
      return jsonToolResponse(estimate);
    },
  );

  server.registerTool(
    "calculate_profitability",
    {
      title: "Calculate Driver Profitability (Integer Cents)",
      description:
        "Evaluates fare, operating costs, deadhead impact, and minimum net BRL/km floor against the driver's private policy.",
      inputSchema: {
        tripKm: z.number().positive(),
        tripMinutes: z.number().positive(),
        deadheadKm: z.number().min(0),
        extraWaitMinutes: z.number().int().min(0).optional(),
        referralCreditCents: z.number().int().min(0).optional(),
      },
    },
    async (args) => {
      const result = calculateProfitability(args, policy);
      return jsonToolResponse(result);
    },
  );

  server.registerTool(
    "check_availability",
    {
      title: "Check Driver Schedule Availability",
      description: "Atomically checks whether the driver has an open schedule window.",
      inputSchema: {
        startAtIso: z.string().datetime({ offset: true }),
        endAtIso: z.string().datetime({ offset: true }),
        nowIso: z.string().datetime({ offset: true }).optional(),
      },
    },
    async ({ startAtIso, endAtIso, nowIso }) => {
      const available = ledger.isAvailable(policy.driverId, startAtIso, endAtIso, nowIso);
      return jsonToolResponse({ driverId: policy.driverId, available, startAtIso, endAtIso });
    },
  );

  server.registerTool(
    "hold_slot",
    {
      title: "Place Temporary Schedule Hold (TTL)",
      description:
        "Atomically places a short-TTL schedule hold preventing concurrent double-booking.",
      inputSchema: {
        passengerId: z.string().min(2),
        quoteId: z.string().min(3),
        requestId: z.string().min(3),
        startAtIso: z.string().datetime({ offset: true }),
        endAtIso: z.string().datetime({ offset: true }),
        fareCents: z.number().int().positive(),
        ttlSeconds: z.number().int().positive().optional(),
        nowIso: z.string().datetime({ offset: true }).optional(),
      },
    },
    async (args) => {
      const result = ledger.holdSlot(
        {
          driverId: policy.driverId,
          passengerId: args.passengerId,
          quoteId: args.quoteId,
          requestId: args.requestId,
          startAtIso: args.startAtIso,
          endAtIso: args.endAtIso,
          fareCents: args.fareCents,
          ttlSeconds: args.ttlSeconds ?? policy.holdTtlSeconds,
          maxActiveHoldsPerPassenger: policy.maxActiveHoldsPerPassenger,
        },
        args.nowIso,
      );
      return jsonToolResponse(result, !result.ok);
    },
  );

  server.registerTool(
    "confirm_slot",
    {
      title: "Confirm Schedule Booking (Idempotent)",
      description: "Atomically confirms a ride booking with idempotency key and conflict check.",
      inputSchema: {
        passengerId: z.string().min(2),
        quoteId: z.string().min(3),
        requestId: z.string().min(3),
        idempotencyKey: z.string().min(4),
        startAtIso: z.string().datetime({ offset: true }),
        endAtIso: z.string().datetime({ offset: true }),
        fareCents: z.number().int().positive(),
        bookingId: z.string().min(3),
        nowIso: z.string().datetime({ offset: true }).optional(),
      },
    },
    async (args) => {
      const result = ledger.confirmSlot(
        {
          driverId: policy.driverId,
          passengerId: args.passengerId,
          quoteId: args.quoteId,
          requestId: args.requestId,
          idempotencyKey: args.idempotencyKey,
          startAtIso: args.startAtIso,
          endAtIso: args.endAtIso,
          fareCents: args.fareCents,
          bookingId: args.bookingId,
        },
        args.nowIso,
      );
      return jsonToolResponse(result, !result.ok);
    },
  );

  server.registerTool(
    "release_hold",
    {
      title: "Release Temporary Hold",
      description: "Releases a held schedule slot by quoteId.",
      inputSchema: {
        quoteId: z.string().min(3),
      },
    },
    async ({ quoteId }) => {
      const released = ledger.releaseHold(policy.driverId, quoteId);
      return jsonToolResponse({ released, quoteId });
    },
  );

  return server;
}

export async function startStdioDriverMcpServer(deps: DriverMcpServerDeps): Promise<McpServer> {
  const server = createDriverMcpServer(deps);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  return server;
}

export interface EmbeddedMcpDriverToolkit {
  estimateRoute(args: {
    pickup: { lat: number; lng: number };
    dropoff: { lat: number; lng: number };
    scheduledAtIso: string;
  }): Promise<RouteEstimate>;
  calculateProfitability(args: {
    tripKm: number;
    tripMinutes: number;
    deadheadKm: number;
    extraWaitMinutes?: number;
    referralCreditCents?: number;
  }): Promise<ProfitabilityResult>;
  checkAvailability(args: {
    startAtIso: string;
    endAtIso: string;
    nowIso?: string;
  }): Promise<{ driverId: string; available: boolean }>;
  holdSlot(args: {
    passengerId: string;
    quoteId: string;
    requestId: string;
    startAtIso: string;
    endAtIso: string;
    fareCents: number;
    ttlSeconds?: number;
    nowIso?: string;
  }): Promise<HoldSlotResult>;
  confirmSlot(args: {
    passengerId: string;
    quoteId: string;
    requestId: string;
    idempotencyKey: string;
    startAtIso: string;
    endAtIso: string;
    fareCents: number;
    bookingId: string;
    nowIso?: string;
  }): Promise<ConfirmSlotResult>;
  releaseHold(quoteId: string): Promise<{ released: boolean; quoteId: string }>;
  listTools(): Promise<string[]>;
  close(): Promise<void>;
}

function parseToolJson<T>(res: Awaited<ReturnType<Client["callTool"]>>): T {
  const content = (res as { content?: Array<{ type: string; text?: string }> }).content;
  const textPart = content?.find((c) => c.type === "text" && typeof c.text === "string");
  if (!textPart?.text) {
    throw new Error("MCP tool returned empty response");
  }
  return JSON.parse(textPart.text) as T;
}

/**
 * Connects a real MCP Client to the Driver McpServer over an InMemoryTransport pair.
 * Every DriverAgent tool call genuinely speaks MCP JSON-RPC with Zod schema validation.
 */
export async function createEmbeddedMcpDriverToolkit(
  deps: DriverMcpServerDeps,
): Promise<EmbeddedMcpDriverToolkit> {
  const server = createDriverMcpServer(deps);
  const client = new Client({
    name: `openride-driver-agent-${deps.policy.driverId}`,
    version: OPENRIDE_PROTOCOL_VERSION,
  });

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);

  return {
    async estimateRoute(args) {
      const res = await client.callTool({ name: "estimate_route", arguments: args });
      return parseToolJson<RouteEstimate>(res);
    },
    async calculateProfitability(args) {
      const res = await client.callTool({ name: "calculate_profitability", arguments: args });
      return parseToolJson<ProfitabilityResult>(res);
    },
    async checkAvailability(args) {
      const res = await client.callTool({ name: "check_availability", arguments: args });
      return parseToolJson<{ driverId: string; available: boolean }>(res);
    },
    async holdSlot(args) {
      const res = await client.callTool({ name: "hold_slot", arguments: args });
      return parseToolJson<HoldSlotResult>(res);
    },
    async confirmSlot(args) {
      const res = await client.callTool({ name: "confirm_slot", arguments: args });
      return parseToolJson<ConfirmSlotResult>(res);
    },
    async releaseHold(quoteId) {
      const res = await client.callTool({ name: "release_hold", arguments: { quoteId } });
      return parseToolJson<{ released: boolean; quoteId: string }>(res);
    },
    async listTools() {
      const list = await client.listTools();
      return list.tools.map((t) => t.name);
    },
    async close() {
      await client.close();
      await server.close();
    },
  };
}
