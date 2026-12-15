import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  FinancePeriodKindSchema,
  GeoPointSchema,
  OPENRIDE_PROTOCOL_VERSION,
  calculateProfitability,
  type ConfirmSlotResult,
  type DriverPolicy,
  type FinancePeriodKind,
  type HoldSlotResult,
  type ProfitabilityResult,
  type RouteEstimate,
  type RoutingPort,
  type ScheduleLedgerPort,
} from "@openride/protocol";
import {
  SqliteDriverFinanceStore,
  compileFinanceAnalystContext,
  exportFinanceCsv,
  type CreateFinanceEntryInput,
  type DynamicCpkReport,
  type FinanceEntry,
  type MoedaCsvFormat,
  type WalletSummary,
} from "@openride/finance-engine";
import { z } from "zod";
import { SqliteScheduleLedger } from "./ledger/sqlite-schedule-ledger.js";

export interface DriverMcpServerDeps {
  policy: DriverPolicy;
  routing: RoutingPort;
  ledger: ScheduleLedgerPort;
  financeStore?: SqliteDriverFinanceStore;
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
  const financeStore =
    deps.financeStore ??
    (ledger instanceof SqliteScheduleLedger
      ? new SqliteDriverFinanceStore(ledger.getDatabase())
      : undefined);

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

  if (financeStore) {
    const syncBookingsIntoWallet = () => {
      const settlements = ledger.listAllBookingSettlements
        ? ledger.listAllBookingSettlements(policy.driverId)
        : ledger.listBookingSettlements(policy.driverId);
      const goals = financeStore.getGoals(policy.driverId);
      financeStore.syncFromBookingSettlements(policy.driverId, settlements, goals.timezone);
    };

    server.registerTool(
      "get_driver_wallet_summary",
      {
        title: "Get Driver Wallet Summary (Day/Week/Month/Year/ByYear/All + R$/h)",
        description:
          "Deterministically computes revenue, expenses, net profit, R$/h online and in-ride, CPK, and 0-100 health score in integer cents (0 LLM tokens).",
        inputSchema: {
          period: FinancePeriodKindSchema.default("month"),
          date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
          from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
          to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
          timezone: z.string().min(2).max(64).optional(),
        },
      },
      async (args) => {
        syncBookingsIntoWallet();
        const summary = financeStore.computeWalletSummary(policy.driverId, {
          period: args.period,
          anchorDate: args.date,
          from: args.from,
          to: args.to,
          timezone: args.timezone,
          policyOperatingCostPerKmCents: policy.operatingCostPerKmCents,
        });
        return jsonToolResponse(summary);
      },
    );

    server.registerTool(
      "record_driver_finance_entry",
      {
        title: "Record Driver Revenue, Cost, Prorated Expense or Deposit",
        description:
          "Records a sovereign integer-cent financial ledger entry (supports Assistente Moeda periodStart..periodEnd proration for annual insurance/IPVA).",
        inputSchema: {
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
          odometerKm: z.number().min(0).optional(),
          liters: z.number().min(0).optional(),
          periodStart: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
          periodEnd: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
          sourceRef: z.string().max(128).optional(),
        },
      },
      async (args) => {
        const entry = financeStore.recordEntry(policy.driverId, {
          ...args,
          source: "a2a_agent",
        });
        return jsonToolResponse(entry);
      },
    );

    server.registerTool(
      "compute_driver_cpk",
      {
        title: "Compute Dynamic Vehicle CPK & PolicyGuard Drift",
        description:
          "Calculates dynamic cost-per-km (fuel, wear, depreciation, insurance/IPVA), Weibull maintenance risk, and compares against PolicyGuard floor.",
        inputSchema: {},
      },
      async () => {
        syncBookingsIntoWallet();
        const summary = financeStore.computeWalletSummary(policy.driverId, {
          period: "month",
          policyOperatingCostPerKmCents: policy.operatingCostPerKmCents,
        });
        return jsonToolResponse(summary.cpk);
      },
    );

    server.registerTool(
      "get_driver_financial_analyst_context",
      {
        title: "Get Deterministic Financial Analyst Context (Assistente Moeda Protocol)",
        description:
          "Compiles a zero-LLM-token Markdown + JSON DRE, hourly economics, CPK, and health report ready for any personal AI agent.",
        inputSchema: {
          period: FinancePeriodKindSchema.default("month"),
          date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
          from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
          to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
          timezone: z.string().min(2).max(64).optional(),
        },
      },
      async (args) => {
        syncBookingsIntoWallet();
        const summary = financeStore.computeWalletSummary(policy.driverId, {
          period: args.period,
          anchorDate: args.date,
          from: args.from,
          to: args.to,
          timezone: args.timezone,
          policyOperatingCostPerKmCents: policy.operatingCostPerKmCents,
        });
        return jsonToolResponse(compileFinanceAnalystContext(summary));
      },
    );

    server.registerTool(
      "export_moeda_csv",
      {
        title: "Export Lossless CSV (Assistente Moeda v3 / Sekundo Omni-CSV / Excel)",
        description:
          "Exports the driver's complete sovereign ledger in lossless Assistente Moeda v3, Sekundo Omni-CSV, or PT-BR Excel format.",
        inputSchema: {
          format: z.enum(["moeda_v3", "sekundo_omni", "excel_tabular"]).default("moeda_v3"),
        },
      },
      async ({ format }) => {
        syncBookingsIntoWallet();
        const exported = exportFinanceCsv({
          format,
          driverId: policy.driverId,
          entries: financeStore.listEntries(policy.driverId),
          goals: financeStore.getGoals(policy.driverId),
          vehicle: financeStore.getVehicleProfile(policy.driverId),
        });
        return jsonToolResponse(exported);
      },
    );
  }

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
  getDriverWalletSummary?(args?: {
    period?: FinancePeriodKind;
    date?: string;
    from?: string;
    to?: string;
    timezone?: string;
  }): Promise<WalletSummary>;
  recordDriverFinanceEntry?(args: CreateFinanceEntryInput): Promise<FinanceEntry>;
  computeDriverCpk?(): Promise<DynamicCpkReport>;
  exportMoedaCsv?(format?: MoedaCsvFormat): Promise<{
    filename: string;
    contentType: string;
    content: string;
  }>;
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
    async getDriverWalletSummary(args = {}) {
      const res = await client.callTool({
        name: "get_driver_wallet_summary",
        arguments: { period: "month", ...args },
      });
      return parseToolJson<WalletSummary>(res);
    },
    async recordDriverFinanceEntry(args) {
      const res = await client.callTool({
        name: "record_driver_finance_entry",
        arguments: args,
      });
      return parseToolJson<FinanceEntry>(res);
    },
    async computeDriverCpk() {
      const res = await client.callTool({ name: "compute_driver_cpk", arguments: {} });
      return parseToolJson<DynamicCpkReport>(res);
    },
    async exportMoedaCsv(format = "moeda_v3") {
      const res = await client.callTool({ name: "export_moeda_csv", arguments: { format } });
      return parseToolJson<{ filename: string; contentType: string; content: string }>(res);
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
