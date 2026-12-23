import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import { AgentCard, type ListTasksRequest, type ListTasksResponse, type Task } from "@a2a-js/sdk";
import {
  DefaultRequestHandler,
  UnauthenticatedUser,
  type ServerCallContext,
  type TaskStore,
  type User,
} from "@a2a-js/sdk/server";
import {
  UserBuilder,
  jsonRpcHandler,
} from "@a2a-js/sdk/server/express";
import {
  DriverPolicySchema,
  OPENRIDE_PROTOCOL_VERSION,
  extractBearerToken,
  generateAgentIdentityKeyPair,
  type AgentIdentityKeyPair,
  type DriverPolicy,
  type LlmNegotiationPort,
  type PaymentPort,
  type PeerAuthPort,
  type RoutingPort,
  type SafeUrlOptions,
  type ScheduleLedgerPort,
} from "@openride/protocol";
import {
  HaversineRouteEstimator,
  SimulatedPixSettlementAdapter,
  SqliteScheduleLedger,
  createEmbeddedMcpDriverToolkit,
} from "@openride/mcp-driver-tools";
import {
  buildDriverAgentCard,
  signAgentCardInPlace,
  type AgentDiscoveryProfile,
  type AgentTraceEvent,
} from "../a2a-helpers.js";
import { DeterministicNegotiationAdapter } from "../llm/deterministic-fallback-adapter.js";
import {
  DriverAgentExecutor,
  type DriverBookingConfirmedHook,
  type DriverByokPreAuthReleaseHook,
  type DriverFinanceActionHandler,
  type DriverRideStatusHandler,
} from "./driver-executor.js";
import { HandoffCoordinator } from "./handoff-coordinator.js";

export interface AuthenticatedPeerUser extends User {
  role?: "peer" | "passenger" | "driver" | "driver_finance" | "gateway_internal";
  scopes?: string[];
}

export type PassengerA2aAuthResolver = (
  req: express.Request,
) =>
  | Promise<{ passengerId: string; scopes: string[] } | null>
  | { passengerId: string; scopes: string[] }
  | null;

export type GatewayInternalA2aAuthResolver = (
  req: express.Request,
) =>
  | Promise<{ passengerId: string; scopes: string[] } | null>
  | { passengerId: string; scopes: string[] }
  | null;

interface StoredTaskEntry {
  task: Task;
  expiresAtMs: number;
}

/**
 * Bounded LRU + TTL replacement for @a2a-js/sdk's unbounded InMemoryTaskStore.
 * Prevents unbounded RAM growth under sustained or viral A2A traffic while preserving
 * tenant/owner scoping, structuredClone isolation, and cursor pagination.
 */
export class BoundedInMemoryTaskStore implements TaskStore {
  private readonly scopes = new Map<string, Map<string, StoredTaskEntry>>();
  private totalEntries = 0;

  constructor(
    private readonly maxTasks: number = 500,
    private readonly ttlMs: number = 2 * 3_600_000,
  ) {}

  private static classifyTaskSensitivity(task: Task): {
    hasBookingReceipt: boolean;
    hasRideStatus: boolean;
  } {
    let hasBookingReceipt = false;
    let hasRideStatus = false;
    const artifacts = Array.isArray(task.artifacts) ? task.artifacts : [];
    for (const art of artifacts) {
      const name = (art.name ?? "").toLowerCase();
      if (name === "openride-booking-receipt") hasBookingReceipt = true;
      if (name === "openride-ride-status") hasRideStatus = true;
      const parts = Array.isArray(art.parts) ? art.parts : [];
      for (const p of parts) {
        const d = (p as { data?: Record<string, unknown> }).data;
        if (d?.kind === "openride.booking_receipt") hasBookingReceipt = true;
        if (d?.kind === "openride.ride_status_response") hasRideStatus = true;
      }
    }
    return { hasBookingReceipt, hasRideStatus };
  }

  private static canPassengerReadTask(user: AuthenticatedPeerUser | undefined, task: Task): boolean {
    if (!user?.isAuthenticated || !user.userName) return false;
    if (user.role !== "passenger") return true;
    const scopes = Array.isArray(user.scopes) ? user.scopes : [];
    const hasWildcard = scopes.includes("openride:passenger:*");
    const hasRideRead = hasWildcard || scopes.includes("openride:ride:read");
    const hasBook = hasWildcard || scopes.includes("openride:book");
    const { hasBookingReceipt, hasRideStatus } = BoundedInMemoryTaskStore.classifyTaskSensitivity(task);
    if (hasRideStatus && !hasRideRead) return false;
    if (hasBookingReceipt && !hasRideRead && !hasBook) return false;
    return true;
  }

  private static hasFullRideReadScope(user?: AuthenticatedPeerUser): boolean {
    if (!user?.isAuthenticated || !user.userName) return false;
    if (user.role === "gateway_internal") return true;
    const scopes = Array.isArray(user.scopes) ? user.scopes : [];
    if (user.role === "passenger") {
      return scopes.includes("openride:passenger:*") || scopes.includes("openride:ride:read");
    }
    if (user.role === "peer") {
      return scopes.includes("openride:handoff");
    }
    return false;
  }

  private scopeKey(context: ServerCallContext): string {
    const tenant = context.tenant ?? "";
    const user = context.user as AuthenticatedPeerUser | undefined;
    if (!user?.isAuthenticated || !user.userName) {
      return `${tenant}\0unauthenticated`;
    }
    if (user.role === "gateway_internal") {
      return `${tenant}\0passenger\0${user.userName}`;
    }
    if (user.role === "passenger") {
      const scopes = Array.isArray(user.scopes) ? user.scopes : [];
      const bucket = BoundedInMemoryTaskStore.hasFullRideReadScope(user)
        ? "passenger"
        : scopes.includes("openride:book")
          ? "passenger_book"
          : "passenger_limited";
      return `${tenant}\0${bucket}\0${user.userName}`;
    }
    const roleBucket = user.role ?? "authenticated";
    return `${tenant}\0${roleBucket}\0${user.userName}`;
  }

  private pruneExpired(nowMs: number = Date.now()): void {
    for (const [sKey, bucket] of this.scopes.entries()) {
      for (const [taskId, entry] of bucket.entries()) {
        if (entry.expiresAtMs <= nowMs) {
          bucket.delete(taskId);
          this.totalEntries -= 1;
        }
      }
      if (bucket.size === 0) {
        this.scopes.delete(sKey);
      }
    }
  }

  private evictOldestIfNeeded(): void {
    while (this.totalEntries > this.maxTasks) {
      let oldestScopeKey: string | null = null;
      let oldestTaskId: string | null = null;
      for (const [sKey, bucket] of this.scopes.entries()) {
        const firstKey = bucket.keys().next().value;
        if (firstKey !== undefined) {
          oldestScopeKey = sKey;
          oldestTaskId = firstKey;
          break;
        }
      }
      if (!oldestScopeKey || !oldestTaskId) break;
      const bucket = this.scopes.get(oldestScopeKey);
      if (bucket?.delete(oldestTaskId)) {
        this.totalEntries -= 1;
        if (bucket.size === 0) {
          this.scopes.delete(oldestScopeKey);
        }
      } else {
        break;
      }
    }
  }

  async save(task: Task, context: ServerCallContext): Promise<void> {
    const nowMs = Date.now();
    this.pruneExpired(nowMs);
    const sKey = this.scopeKey(context);
    let bucket = this.scopes.get(sKey);
    if (!bucket) {
      bucket = new Map();
      this.scopes.set(sKey, bucket);
    }
    if (bucket.has(task.id)) {
      bucket.delete(task.id);
      this.totalEntries -= 1;
    }
    bucket.set(task.id, {
      task: structuredClone(task),
      expiresAtMs: nowMs + this.ttlMs,
    });
    this.totalEntries += 1;
    // Refresh scope insertion order for LRU across scopes
    this.scopes.delete(sKey);
    this.scopes.set(sKey, bucket);
    this.evictOldestIfNeeded();
  }

  async load(taskId: string, context: ServerCallContext): Promise<Task | undefined> {
    const nowMs = Date.now();
    const sKey = this.scopeKey(context);
    const bucket = this.scopes.get(sKey);
    if (!bucket) return undefined;
    const entry = bucket.get(taskId);
    if (!entry) return undefined;
    if (entry.expiresAtMs <= nowMs) {
      bucket.delete(taskId);
      this.totalEntries -= 1;
      if (bucket.size === 0) this.scopes.delete(sKey);
      return undefined;
    }
    // Touch for LRU
    bucket.delete(taskId);
    bucket.set(taskId, entry);
    const user = context.user as AuthenticatedPeerUser | undefined;
    if (user?.role === "passenger" && !BoundedInMemoryTaskStore.canPassengerReadTask(user, entry.task)) {
      return undefined;
    }
    return structuredClone(entry.task);
  }

  async list(params: ListTasksRequest, context: ServerCallContext): Promise<ListTasksResponse> {
    const pageSize = Math.max(1, Math.min(100, params.pageSize ?? 50));
    const user = context.user as AuthenticatedPeerUser | undefined;
    // SEC-P0-A / RT-P1-1 / RT-P1-3: Never dump tasks from unauthenticated or finance-only callers.
    if (!user?.isAuthenticated || !user.userName || user.role === "driver_finance") {
      return {
        tasks: [],
        nextPageToken: "",
        pageSize,
        totalSize: 0,
      };
    }

    const nowMs = Date.now();
    this.pruneExpired(nowMs);
    const sKey = this.scopeKey(context);
    const bucket = this.scopes.get(sKey);
    const allTasks = bucket ? [...bucket.values()].map((e) => e.task) : [];

    let filtered = allTasks;
    if (user.role === "passenger" && !BoundedInMemoryTaskStore.hasFullRideReadScope(user)) {
      filtered = filtered.filter((t) => BoundedInMemoryTaskStore.canPassengerReadTask(user, t));
    }
    if (params.contextId) {
      filtered = filtered.filter((t) => t.contextId === params.contextId);
    }
    if (params.status !== undefined && params.status !== 0) {
      filtered = filtered.filter((t) => t.status?.state === params.status);
    }
    if (params.statusTimestampAfter) {
      const afterMs = Date.parse(params.statusTimestampAfter);
      if (Number.isFinite(afterMs)) {
        filtered = filtered.filter((t) => {
          const ts = Date.parse(t.status?.timestamp ?? "");
          return Number.isFinite(ts) && ts > afterMs;
        });
      }
    }

    filtered.sort((a, b) => {
      const ta = a.status?.timestamp ?? "";
      const tb = b.status?.timestamp ?? "";
      if (tb !== ta) return tb.localeCompare(ta);
      return b.id.localeCompare(a.id);
    });

    const totalSize = filtered.length;
    let startIndex = 0;
    if (params.pageToken) {
      try {
        const decoded = Buffer.from(params.pageToken, "base64").toString("utf8");
        const sep = decoded.indexOf("|");
        if (sep > -1) {
          const cursorTs = decoded.slice(0, sep);
          const cursorId = decoded.slice(sep + 1);
          const idx = filtered.findIndex(
            (t) => (t.status?.timestamp ?? "") === cursorTs && t.id === cursorId,
          );
          if (idx >= 0) startIndex = idx + 1;
        }
      } catch {
        // Ignore malformed cursor
      }
    }

    const slice = filtered.slice(startIndex, startIndex + pageSize);
    const hasMore = startIndex + slice.length < totalSize;
    const last = slice[slice.length - 1];
    const nextPageToken =
      hasMore && last
        ? Buffer.from(`${last.status?.timestamp ?? ""}|${last.id}`, "utf8").toString("base64")
        : "";

    const tasks = slice.map((t) => {
      const copy = structuredClone(t);
      if (!params.includeArtifacts) {
        copy.artifacts = [];
      }
      return copy;
    });

    return {
      tasks,
      nextPageToken,
      pageSize,
      totalSize,
    };
  }

  get size(): number {
    return this.totalEntries;
  }
}

export interface StartDriverAgentServerOptions {
  policy: DriverPolicy;
  port?: number;
  host?: string;
  baseUrl?: string;
  dbPath?: string;
  ledger?: ScheduleLedgerPort;
  routing?: RoutingPort;
  paymentPort?: PaymentPort;
  llmNegotiationPort?: LlmNegotiationPort;
  peerAuth?: PeerAuthPort;
  requirePeerAuthForHandoff?: boolean;
  enforceFutureSchedule?: boolean;
  now?: () => Date;
  requirePassengerCancelToken?: boolean;
  trustedMandatePublicKeys?: ReadonlyArray<Record<string, unknown>>;
  enabledRoles?: ReadonlySet<string> | null;
  peerNetworkSecurity?: SafeUrlOptions;
  maxTasksInMemory?: number;
  taskTtlMs?: number;
  financeActionHandler?: DriverFinanceActionHandler;
  /** Optional passenger A2A Bearer / cookie resolver for direct passenger agents */
  passengerAuth?: PassengerA2aAuthResolver;
  /** Optional internal gateway header resolver binding proxied calls to the authenticated passenger */
  gatewayInternalAuth?: GatewayInternalA2aAuthResolver;
  /** Require authenticated passenger (or internal gateway auth) for passenger A2A actions */
  requireAuthenticatedPassenger?: boolean;
  /** Optional post-confirmation hook (generates 4-digit boarding PIN & share URL) */
  onBookingConfirmed?: DriverBookingConfirmedHook;
  /** Optional live ride status handler for openride.ride_status skill */
  rideStatusHandler?: DriverRideStatusHandler;
  /** Optional hook to release/void/refund BYOK card holds when cancelled via A2A */
  onReleaseByokPreAuth?: DriverByokPreAuthReleaseHook;
  /** Optional dynamic LGPD-safe discovery profile for AgentCard */
  discoveryProfile?: AgentDiscoveryProfile;
  /** Optional persistent Ed25519 sovereign identity (auto-generated if omitted) */
  agentIdentity?: AgentIdentityKeyPair;
  /** Optional signed Verifiable Compliance Attestation JWS strings */
  attestations?: string[];
  onTrace?: (event: AgentTraceEvent) => void;
}

export interface DriverAgentRuntime {
  driverId: string;
  agentDid: string;
  agentIdentity: AgentIdentityKeyPair;
  policy: DriverPolicy;
  agentCard: AgentCard;
  ledger: ScheduleLedgerPort;
  handoffCoordinator: HandoffCoordinator;
  router: express.Router;
  getBaseUrl(): string;
  setBaseUrl(nextBaseUrl: string, jsonRpcSuffix?: string): void;
  ensureSignedAgentCard(): Promise<AgentCard>;
  updatePolicy(nextPolicy: DriverPolicy): DriverPolicy;
  close(): Promise<void>;
}

export interface RunningDriverAgentServer {
  driverId: string;
  agentDid?: string;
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

/**
 * Headless in-process A2A Driver Agent runtime (zero TCP sockets, zero extra Express app).
 * Can be mounted on a shared multiplexed Express router or wrapped in a standalone HTTP server.
 */
export async function createDriverAgentRuntime(
  options: StartDriverAgentServerOptions,
): Promise<DriverAgentRuntime> {
  // Crash Early: reject malformed policy before allocating resources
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

  const agentIdentity = options.agentIdentity ?? (await generateAgentIdentityKeyPair());
  const attestations = options.attestations ?? [];

  let boundUrl = (options.baseUrl ?? `http://${host}:${requestedPort || 80}`).replace(/\/+$/, "");
  let rpcSuffix = "/a2a/jsonrpc";
  const cardIdentityOpts = () => ({
    agentDid: agentIdentity.agentDid,
    keyThumbprint: agentIdentity.keyThumbprint,
    publicKeyJwk: agentIdentity.publicKeyJwk,
    attestations,
    discoveryProfile: options.discoveryProfile,
  });
  const agentCard = buildDriverAgentCard(policy, boundUrl, cardIdentityOpts());
  let pendingSignaturePromise: Promise<AgentCard> = signAgentCardInPlace(agentCard, agentIdentity);
  await pendingSignaturePromise;

  const scheduleCardResign = (): void => {
    const prev = pendingSignaturePromise.catch(() => agentCard);
    pendingSignaturePromise = prev.then(() => signAgentCardInPlace(agentCard, agentIdentity));
  };

  const handoffCoordinator = new HandoffCoordinator(
    policy,
    options.peerAuth,
    options.onTrace,
    options.peerNetworkSecurity,
  );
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
    requireAuthenticatedPassenger: options.requireAuthenticatedPassenger,
    enforceFutureSchedule: options.enforceFutureSchedule,
    now: options.now,
    requirePassengerCancelToken: options.requirePassengerCancelToken,
    trustedMandatePublicKeys: options.trustedMandatePublicKeys,
    enabledRoles: options.enabledRoles,
    financeActionHandler: options.financeActionHandler,
    onBookingConfirmed: options.onBookingConfirmed,
    rideStatusHandler: options.rideStatusHandler,
    onReleaseByokPreAuth: options.onReleaseByokPreAuth,
    onTrace: options.onTrace,
  });

  const taskStore = new BoundedInMemoryTaskStore(
    options.maxTasksInMemory ?? 500,
    options.taskTtlMs ?? 2 * 3_600_000,
  );
  const requestHandler = new DefaultRequestHandler(agentCard, taskStore, executor);

  const userBuilder: UserBuilder =
    options.gatewayInternalAuth || options.peerAuth || options.passengerAuth
      ? async (req): Promise<AuthenticatedPeerUser> => {
          if (options.gatewayInternalAuth) {
            try {
              const internal = await options.gatewayInternalAuth(req);
              if (internal) {
                return {
                  isAuthenticated: true,
                  userName: internal.passengerId,
                  role: "gateway_internal",
                  scopes: internal.scopes,
                };
              }
            } catch {
              // Invalid internal gateway auth
            }
          }
          if (options.peerAuth) {
            const token = extractBearerToken(req.headers.authorization);
            if (token && !token.startsWith("orp_")) {
              try {
                const verified = await options.peerAuth.verifyToken(token, policy.driverId);
                const isFinanceOnly =
                  verified.scopes.length > 0 &&
                  verified.scopes.every((s) => s.startsWith("openride:finance:"));
                return {
                  isAuthenticated: true,
                  userName: verified.agentId,
                  role: isFinanceOnly ? "driver_finance" : "peer",
                  scopes: verified.scopes,
                };
              } catch {
                // Fall through to passenger auth if available
              }
            }
          }
          if (options.passengerAuth) {
            try {
              const pax = await options.passengerAuth(req);
              if (pax) {
                return {
                  isAuthenticated: true,
                  userName: pax.passengerId,
                  role: "passenger",
                  scopes: pax.scopes,
                };
              }
            } catch {
              // Invalid passenger credentials
            }
          }
          return new UnauthenticatedUser();
        }
      : UserBuilder.noAuthentication;

  const router = express.Router();

  router.get("/health", (_req, res) => {
    res.json({
      ok: true,
      driverId: policy.driverId,
      displayName: policy.displayName,
      protocolVersion: OPENRIDE_PROTOCOL_VERSION,
    });
  });

  router.get("/.well-known/agent-card.json", async (_req, res) => {
    await pendingSignaturePromise.catch(() => agentCard);
    res.json(AgentCard.toJSON(agentCard));
  });

  const rpcMiddleware = jsonRpcHandler({
    requestHandler,
    userBuilder,
  });
  router.use("/a2a/jsonrpc", rpcMiddleware);
  router.use("/jsonrpc", rpcMiddleware);

  const applyBaseUrl = (nextBaseUrl: string, jsonRpcSuffix?: string): void => {
    boundUrl = nextBaseUrl.replace(/\/+$/, "");
    if (jsonRpcSuffix) {
      rpcSuffix = jsonRpcSuffix.startsWith("/") ? jsonRpcSuffix : `/${jsonRpcSuffix}`;
    }
    agentCard.supportedInterfaces[0]!.url = `${boundUrl}${rpcSuffix}`;
    if (agentCard.provider) {
      agentCard.provider.url = boundUrl;
    }
    scheduleCardResign();
  };

  return {
    driverId: policy.driverId,
    agentDid: agentIdentity.agentDid,
    agentIdentity,
    policy,
    agentCard,
    ledger,
    handoffCoordinator,
    router,
    getBaseUrl: () => boundUrl,
    setBaseUrl: applyBaseUrl,
    ensureSignedAgentCard: async () => pendingSignaturePromise,
    updatePolicy(nextPolicy: DriverPolicy): DriverPolicy {
      const validated = DriverPolicySchema.parse(nextPolicy);
      if (validated.driverId !== policy.driverId) {
        throw new Error(`Cannot change driverId from '${policy.driverId}' to '${validated.driverId}'`);
      }
      // Validate public AgentCard PII invariants before mutating live policy & AgentCard
      const nextCard = buildDriverAgentCard(validated, boundUrl, cardIdentityOpts());
      nextCard.supportedInterfaces[0]!.url = `${boundUrl}${rpcSuffix}`;
      Object.assign(policy, validated);
      Object.assign(agentCard, nextCard);
      scheduleCardResign();
      return policy;
    },
    async close() {
      await mcpToolkit.close();
      if (ownsLedger) {
        ledger.close();
      }
    },
  };
}

export async function startDriverAgentServer(
  options: StartDriverAgentServerOptions,
): Promise<RunningDriverAgentServer> {
  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? 0;
  const runtime = await createDriverAgentRuntime(options);

  const app = express();
  app.use(runtime.router);

  const server = await new Promise<Server>((resolve, reject) => {
    const srv = app.listen(requestedPort, host, () => resolve(srv));
    srv.on("error", reject);
  });

  const address = server.address() as AddressInfo;
  const boundUrl = `http://${host}:${address.port}`;
  runtime.setBaseUrl(boundUrl, "/a2a/jsonrpc");
  await runtime.ensureSignedAgentCard();

  return {
    driverId: runtime.driverId,
    agentDid: runtime.agentDid,
    url: boundUrl,
    port: address.port,
    policy: runtime.policy,
    agentCard: runtime.agentCard,
    ledger: runtime.ledger,
    handoffCoordinator: runtime.handoffCoordinator,
    server,
    updatePolicy: runtime.updatePolicy,
    async close() {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await runtime.close();
    },
  };
}
