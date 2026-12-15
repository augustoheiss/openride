import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import type { AgentCard } from "@a2a-js/sdk";
import {
  DefaultRequestHandler,
  InMemoryTaskStore,
  UnauthenticatedUser,
  type User,
} from "@a2a-js/sdk/server";
import {
  UserBuilder,
  agentCardHandler,
  jsonRpcHandler,
} from "@a2a-js/sdk/server/express";
import {
  DriverPolicySchema,
  OPENRIDE_PROTOCOL_VERSION,
  extractBearerToken,
  type DriverPolicy,
  type LlmNegotiationPort,
  type PaymentPort,
  type PeerAuthPort,
  type RoutingPort,
  type ScheduleLedgerPort,
} from "@openride/protocol";
import {
  HaversineRouteEstimator,
  SimulatedPixSettlementAdapter,
  SqliteScheduleLedger,
  createEmbeddedMcpDriverToolkit,
} from "@openride/mcp-driver-tools";
import { buildDriverAgentCard, type AgentTraceEvent } from "../a2a-helpers.js";
import { DeterministicNegotiationAdapter } from "../llm/deterministic-fallback-adapter.js";
import { DriverAgentExecutor, type DriverFinanceActionHandler } from "./driver-executor.js";
import { HandoffCoordinator } from "./handoff-coordinator.js";

export interface AuthenticatedPeerUser extends User {
  scopes?: string[];
}

export interface StartDriverAgentServerOptions {
  policy: DriverPolicy;
  port?: number;
  host?: string;
  dbPath?: string;
  ledger?: ScheduleLedgerPort;
  routing?: RoutingPort;
  paymentPort?: PaymentPort;
  llmNegotiationPort?: LlmNegotiationPort;
  peerAuth?: PeerAuthPort;
  requirePeerAuthForHandoff?: boolean;
  financeActionHandler?: DriverFinanceActionHandler;
  onTrace?: (event: AgentTraceEvent) => void;
}

export interface RunningDriverAgentServer {
  driverId: string;
  url: string;
  port: number;
  policy: DriverPolicy;
  agentCard: AgentCard;
  ledger: ScheduleLedgerPort;
  handoffCoordinator: HandoffCoordinator;
  server: Server;
  updatePolicy(nextPolicy: DriverPolicy): DriverPolicy;
  close(): Promise<void>;
}

export async function startDriverAgentServer(
  options: StartDriverAgentServerOptions,
): Promise<RunningDriverAgentServer> {
  // Crash Early: reject malformed policy before opening ports or DB
  const policy = DriverPolicySchema.parse(options.policy);
  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? 0;

  const ownsLedger = !options.ledger;
  const ledger = options.ledger ?? new SqliteScheduleLedger(options.dbPath ?? ":memory:");
  const routing = options.routing ?? new HaversineRouteEstimator();
  const paymentPort = options.paymentPort ?? new SimulatedPixSettlementAdapter();
  const llmNegotiationPort =
    options.llmNegotiationPort ?? new DeterministicNegotiationAdapter();

  const mcpToolkit = await createEmbeddedMcpDriverToolkit({
    policy,
    routing,
    ledger,
  });

  let boundUrl = `http://${host}:${requestedPort || 80}`;
  const agentCard = buildDriverAgentCard(policy, boundUrl);

  const handoffCoordinator = new HandoffCoordinator(policy, options.peerAuth, options.onTrace);
  const executor = new DriverAgentExecutor({
    policy,
    getPublicUrl: () => boundUrl,
    mcpToolkit,
    ledger,
    paymentPort,
    llmNegotiationPort,
    handoffCoordinator,
    requirePeerAuthForHandoff:
      options.requirePeerAuthForHandoff ?? Boolean(options.peerAuth),
    financeActionHandler: options.financeActionHandler,
    onTrace: options.onTrace,
  });

  const taskStore = new InMemoryTaskStore();
  const requestHandler = new DefaultRequestHandler(agentCard, taskStore, executor);

  const userBuilder: UserBuilder = options.peerAuth
    ? async (req): Promise<AuthenticatedPeerUser> => {
        const token = extractBearerToken(req.headers.authorization);
        if (!token) {
          return new UnauthenticatedUser();
        }
        try {
          const verified = await options.peerAuth!.verifyToken(token);
          return {
            isAuthenticated: true,
            userName: verified.agentId,
            scopes: verified.scopes,
          };
        } catch {
          return new UnauthenticatedUser();
        }
      }
    : UserBuilder.noAuthentication;

  const app = express();

  app.get("/health", (_req, res) => {
    res.json({
      ok: true,
      driverId: policy.driverId,
      displayName: policy.displayName,
      protocolVersion: OPENRIDE_PROTOCOL_VERSION,
    });
  });

  app.use(
    "/.well-known/agent-card.json",
    agentCardHandler({ agentCardProvider: requestHandler }),
  );

  app.use(
    "/a2a/jsonrpc",
    jsonRpcHandler({
      requestHandler,
      userBuilder,
    }),
  );

  const server = await new Promise<Server>((resolve, reject) => {
    const srv = app.listen(requestedPort, host, () => resolve(srv));
    srv.on("error", reject);
  });

  const address = server.address() as AddressInfo;
  boundUrl = `http://${host}:${address.port}`;
  agentCard.supportedInterfaces[0]!.url = `${boundUrl}/a2a/jsonrpc`;
  if (agentCard.provider) {
    agentCard.provider.url = boundUrl;
  }

  return {
    driverId: policy.driverId,
    url: boundUrl,
    port: address.port,
    policy,
    agentCard,
    ledger,
    handoffCoordinator,
    server,
    updatePolicy(nextPolicy: DriverPolicy): DriverPolicy {
      const validated = DriverPolicySchema.parse(nextPolicy);
      if (validated.driverId !== policy.driverId) {
        throw new Error(`Cannot change driverId from '${policy.driverId}' to '${validated.driverId}'`);
      }
      // Validate public AgentCard PII invariants before mutating live policy & AgentCard
      const nextCard = buildDriverAgentCard(validated, boundUrl);
      Object.assign(policy, validated);
      Object.assign(agentCard, nextCard);
      return policy;
    },
    async close() {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await mcpToolkit.close();
      if (ownsLedger) {
        ledger.close();
      }
    },
  };
}
