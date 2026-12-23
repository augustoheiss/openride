import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Server } from "node:http";
import type { DatabaseSync, SQLInputValue } from "node:sqlite";
import { AgentCard } from "@a2a-js/sdk";
import {
  DriverPolicySchema,
  type AgentIdentityKeyPair,
  type DriverPolicy,
  type PaymentPort,
  type PeerAuthPort,
  type RoutingPort,
  type SafeUrlOptions,
} from "@openride/protocol";
import {
  HandoffCoordinator,
  buildDriverAgentCard,
  createDriverAgentRuntime,
  signAgentCardInPlace,
  type AgentDiscoveryProfile,
  type AgentTraceEvent,
  type DriverAgentRuntime,
  type DriverBookingConfirmedHook,
  type DriverByokPreAuthReleaseHook,
  type DriverFinanceActionHandler,
  type DriverRideStatusHandler,
  type GatewayInternalA2aAuthResolver,
  type PassengerA2aAuthResolver,
  type RunningDriverAgentServer,
} from "@openride/agents";
import { SqliteScheduleLedger } from "@openride/mcp-driver-tools";
import { SqliteDriverFinanceStore } from "@openride/finance-engine";

export interface MultiplexedDriverIdentityInfo {
  identity: AgentIdentityKeyPair;
  attestations: string[];
}

const SYSTEM_SQLITE_FILES = new Set([
  "auth.sqlite",
  "agent-identities.sqlite",
  "chat.sqlite",
  "recommendations.sqlite",
  "directory.sqlite",
  "telemetry.sqlite",
  "gateway-webhooks.sqlite",
  "open-requests.sqlite",
  "maps-cache.sqlite",
  "live-notifications.sqlite",
  "drivers-ledger.sqlite",
]);

const MIGRATABLE_TABLES = [
  "schedule_slots",
  "booking_settlements",
  "booking_live_tracking",
  "booking_route_breadcrumbs",
  "booking_safety_recordings",
  "consumed_mandates",
  "processed_webhook_messages",
  "driver_finance_entries",
  "driver_work_sessions",
  "driver_finance_goals",
  "driver_vehicle_profiles",
  "driver_finance_api_keys",
] as const;

export interface DriverAgentMultiplexerOptions {
  dataDir: string;
  routing: RoutingPort;
  paymentPort: PaymentPort;
  peerAuth: PeerAuthPort;
  enforceFutureSchedule: boolean;
  now: () => Date;
  requirePassengerCancelToken: boolean;
  trustedMandatePublicKeys: ReadonlyArray<Record<string, unknown>>;
  enabledRoles?: ReadonlySet<string> | null;
  getPeerNetworkSecurity: () => SafeUrlOptions;
  buildFinanceActionHandler: (
    driverId: string,
    getPolicy: () => DriverPolicy,
    ledger: SqliteScheduleLedger,
  ) => DriverFinanceActionHandler;
  getDiscoveryProfile?: (driverId: string, policy: DriverPolicy) => AgentDiscoveryProfile | undefined;
  passengerAuth?: PassengerA2aAuthResolver;
  gatewayInternalAuth?: GatewayInternalA2aAuthResolver;
  requireAuthenticatedPassenger?: boolean;
  onBookingConfirmed?: DriverBookingConfirmedHook;
  rideStatusHandler?: DriverRideStatusHandler;
  onReleaseByokPreAuth?: DriverByokPreAuthReleaseHook;
  onTrace: (event: AgentTraceEvent) => void;
  /** Maximum number of simultaneously warm A2A/MCP runtimes kept in RAM (LRU eviction above this cap). */
  maxWarmRuntimes?: number;
  maxTasksPerRuntime?: number;
  taskTtlMs?: number;
}

export interface LegacyMigrationSummary {
  migratedFiles: string[];
  skippedAlreadyMigrated: string[];
  rowsCopiedByTable: Record<string, number>;
}

function listTableNames(db: DatabaseSync): Set<string> {
  const rows = db
    .prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`)
    .all() as Array<{ name: string }>;
  return new Set(rows.map((r) => r.name));
}

function listTableColumns(db: DatabaseSync, tableName: string): string[] {
  const rows = db.prepare(`PRAGMA table_info(${tableName})`).all() as Array<{ name: string }>;
  return rows.map((r) => r.name);
}

/**
 * Wave 3 — Single-Router A2A Driver Agent Multiplexer + Shared SQLite Ledger.
 *
 * Replaces spawning 1 Express HTTP server + 1 TCP port + 1 SQLite WAL (3 FDs) per approved driver
 * with:
 *   - 1 shared SQLite database (`db/drivers-ledger.sqlite`) hosting all driver schedules, settlements,
 *     live tracking and opt-in finance rows (strictly isolated by `driver_id`);
 *   - O(1) lightweight in-memory handles (`drivers` Map) compatible with `RunningDriverAgentServer`;
 *   - Lazy-loaded A2A + embedded MCP runtimes bounded by an LRU cap (`maxWarmRuntimes`), mounted
 *     directly inside the gateway Express router (`/a2a/:driverId/*`) with zero loopback HTTP proxying.
 */
export class DriverAgentMultiplexer {
  readonly sharedLedger: SqliteScheduleLedger;
  readonly sharedFinanceStore: SqliteDriverFinanceStore;
  readonly drivers = new Map<string, RunningDriverAgentServer>();

  private readonly driverIdentities = new Map<string, MultiplexedDriverIdentityInfo>();
  private readonly signedCardCache = new Map<
    string,
    { fingerprint: string; signedJson: Record<string, unknown> }
  >();
  private readonly warmRuntimes = new Map<string, DriverAgentRuntime>();
  private readonly warmingPromises = new Map<string, Promise<DriverAgentRuntime>>();
  private readonly maxWarmRuntimes: number;
  private readonly dbDir: string;
  private gatewayBaseUrl: string;
  private gatewayPort = 0;
  private gatewayHttpServer: Server | null = null;
  private closed = false;
  private _evictionCount = 0;

  get evictionCount(): number {
    return this._evictionCount;
  }

  constructor(private readonly opts: DriverAgentMultiplexerOptions) {
    this.dbDir = path.join(opts.dataDir, "db");
    fs.mkdirSync(this.dbDir, { recursive: true });
    this.maxWarmRuntimes = Math.max(1, opts.maxWarmRuntimes ?? 100);
    this.gatewayBaseUrl = "http://127.0.0.1:80";

    const sharedDbPath = path.join(this.dbDir, "drivers-ledger.sqlite");
    this.sharedLedger = new SqliteScheduleLedger(sharedDbPath);
    this.sharedFinanceStore = new SqliteDriverFinanceStore(this.sharedLedger.getDatabase());
    this.sharedLedger.getDatabase().exec(`
      CREATE TABLE IF NOT EXISTS migrated_legacy_driver_dbs (
        filename TEXT PRIMARY KEY,
        migrated_at_iso TEXT NOT NULL
      );
    `);
  }

  get warmRuntimeCount(): number {
    return this.warmRuntimes.size;
  }

  get maxWarmCap(): number {
    return this.maxWarmRuntimes;
  }

  /**
   * Idempotently migrates legacy per-driver `db/<driverId>.sqlite` files into `db/drivers-ledger.sqlite`.
   * Opens each legacy file via `SqliteScheduleLedger` first so pre-Wave-9 schemas are upgraded in place
   * (preserving full v0.7/v0.8 matrix compatibility), copies rows via `INSERT OR IGNORE`, and leaves
   * legacy files untouched on disk for safe rollback.
   */
  migrateLegacyPerDriverDatabases(nowIso: string = this.opts.now().toISOString()): LegacyMigrationSummary {
    const summary: LegacyMigrationSummary = {
      migratedFiles: [],
      skippedAlreadyMigrated: [],
      rowsCopiedByTable: {},
    };
    if (!fs.existsSync(this.dbDir)) return summary;

    const dstDb = this.sharedLedger.getDatabase();
    const alreadyRows = dstDb
      .prepare(`SELECT filename FROM migrated_legacy_driver_dbs`)
      .all() as Array<{ filename: string }>;
    const alreadySet = new Set(alreadyRows.map((r) => r.filename));
    const dstTables = listTableNames(dstDb);

    const entries = fs
      .readdirSync(this.dbDir, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".sqlite") && !SYSTEM_SQLITE_FILES.has(e.name))
      .sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (alreadySet.has(entry.name)) {
        summary.skippedAlreadyMigrated.push(entry.name);
        continue;
      }
      const legacyPath = path.join(this.dbDir, entry.name);
      let legacyLedger: SqliteScheduleLedger | null = null;
      try {
        // Opening via SqliteScheduleLedger upgrades pre-Wave-9 DDL in place cleanly
        legacyLedger = new SqliteScheduleLedger(legacyPath);
        const srcDb = legacyLedger.getDatabase();
        const srcTables = listTableNames(srcDb);
        if (
          srcTables.has("driver_finance_entries") ||
          srcTables.has("driver_work_sessions") ||
          srcTables.has("driver_finance_goals")
        ) {
          // Ensure finance schema DDL is also uniform on legacy DB before copying
          new SqliteDriverFinanceStore(srcDb);
        }

        dstDb.exec("BEGIN IMMEDIATE;");
        try {
          for (const tbl of MIGRATABLE_TABLES) {
            if (!srcTables.has(tbl) || !dstTables.has(tbl)) continue;
            const srcCols = new Set(listTableColumns(srcDb, tbl));
            const dstCols = listTableColumns(dstDb, tbl);
            const commonCols = dstCols.filter((c) => srcCols.has(c));
            if (commonCols.length === 0) continue;

            const colList = commonCols.join(", ");
            const placeholders = commonCols.map(() => "?").join(", ");
            const rows = srcDb.prepare(`SELECT ${colList} FROM ${tbl}`).all() as Array<
              Record<string, SQLInputValue>
            >;
            if (rows.length === 0) continue;

            const insertStmt = dstDb.prepare(
              `INSERT OR IGNORE INTO ${tbl} (${colList}) VALUES (${placeholders})`,
            );
            let inserted = 0;
            for (const row of rows) {
              const vals = commonCols.map((c) => row[c] ?? null);
              const res = insertStmt.run(...vals);
              inserted += Number(res.changes ?? 0);
            }
            if (inserted > 0) {
              summary.rowsCopiedByTable[tbl] = (summary.rowsCopiedByTable[tbl] ?? 0) + inserted;
            }
          }

          dstDb
            .prepare(
              `INSERT OR REPLACE INTO migrated_legacy_driver_dbs (filename, migrated_at_iso) VALUES (?, ?)`,
            )
            .run(entry.name, nowIso);
          dstDb.exec("COMMIT;");
          summary.migratedFiles.push(entry.name);
        } catch (err) {
          try {
            dstDb.exec("ROLLBACK;");
          } catch {
            // ignore rollback error
          }
          throw err;
        }
      } finally {
        legacyLedger?.close();
      }
    }

    return summary;
  }

  /**
   * LGPD Art. 18 helper: if a deleted account also had a pre-Wave-3 legacy `db/<driverId>.sqlite`
   * file left on disk from an earlier version, purge its personal finance and tracking rows there too.
   */
  purgeLegacyDriverFileIfPresent(driverId: string): void {
    const legacyPath = path.join(this.dbDir, `${driverId}.sqlite`);
    if (!fs.existsSync(legacyPath)) return;
    const legacyLedger = new SqliteScheduleLedger(legacyPath);
    try {
      legacyLedger.purgeLiveTrackingByDriver(driverId);
      const legacyFin = new SqliteDriverFinanceStore(legacyLedger.getDatabase());
      legacyFin.purgeAllPersonalFinanceData(driverId);
    } finally {
      legacyLedger.close();
    }
  }

  /**
   * Called once `app.listen()` has bound the gateway TCP port so all registered driver handles,
   * AgentCards, and warm runtimes point to the live gateway origin (`http://host:port/a2a/:driverId`).
   */
  bindGatewayServer(baseUrl: string, port: number, httpServer: Server): void {
    let normalizedBase = baseUrl.replace(/\/+$/, "");
    try {
      const parsed = new URL(normalizedBase);
      if (parsed.hostname === "0.0.0.0" || parsed.hostname === "::" || parsed.hostname === "[::]") {
        parsed.hostname = "127.0.0.1";
        normalizedBase = parsed.origin;
      }
    } catch {
      // Keep original string if unparseable
    }
    this.gatewayBaseUrl = normalizedBase;
    this.gatewayPort = port;
    this.gatewayHttpServer = httpServer;

    for (const [driverId, handle] of this.drivers.entries()) {
      const driverUrl = this.buildDriverBaseUrl(driverId);
      handle.url = driverUrl;
      handle.port = port;
      handle.server = httpServer;
      handle.agentCard.supportedInterfaces[0]!.url = `${driverUrl}/jsonrpc`;
      if (handle.agentCard.provider) {
        handle.agentCard.provider.url = driverUrl;
      }
      const warm = this.warmRuntimes.get(driverId);
      if (warm) {
        warm.setBaseUrl(driverUrl, "/jsonrpc");
      }
    }
  }

  buildDriverBaseUrl(driverId: string): string {
    return `${this.gatewayBaseUrl}/a2a/${encodeURIComponent(driverId)}`;
  }

  getDriverIdentityInfo(driverId: string): MultiplexedDriverIdentityInfo | undefined {
    return this.driverIdentities.get(driverId);
  }

  invalidateSignedCardCache(driverId: string): void {
    for (const key of [...this.signedCardCache.keys()]) {
      if (key.startsWith(`${driverId}|`)) {
        this.signedCardCache.delete(key);
      }
    }
  }

  /**
   * Returns a cached Ed25519-signed AgentCard JSON payload for a given (driverId, interfaceBase, pubBase, slug),
   * avoiding expensive Ed25519 signing on every unauthenticated GET /.well-known/agent-card.json request.
   */
  async getSignedAgentCardJson(input: {
    driverId: string;
    interfaceBase: string;
    pubBase: string;
    slugOrId: string;
    nowIso: string;
  }): Promise<Record<string, unknown> | null> {
    const srv = this.drivers.get(input.driverId);
    if (!srv) return null;
    const idInfo = this.driverIdentities.get(input.driverId);
    const discoveryProfile = this.opts.getDiscoveryProfile?.(input.driverId, srv.policy);
    const cacheKey = `${input.driverId}|${input.interfaceBase}|${input.pubBase}|${input.slugOrId}`;
    const fingerprint = crypto
      .createHash("sha256")
      .update(
        JSON.stringify({
          policy: srv.policy,
          agentDid: idInfo?.identity.agentDid ?? null,
          attestations: idInfo?.attestations ?? [],
          discoveryProfile: discoveryProfile ?? null,
          interfaceBase: input.interfaceBase,
          pubBase: input.pubBase,
          slugOrId: input.slugOrId,
        }),
      )
      .digest("hex");

    const hit = this.signedCardCache.get(cacheKey);
    if (hit && hit.fingerprint === fingerprint) {
      return hit.signedJson;
    }

    const baseCardUrl = `${input.interfaceBase}/a2a/${encodeURIComponent(input.driverId)}`;
    const card = idInfo
      ? buildDriverAgentCard(srv.policy, baseCardUrl, {
          agentDid: idInfo.identity.agentDid,
          keyThumbprint: idInfo.identity.keyThumbprint,
          publicKeyJwk: idInfo.identity.publicKeyJwk,
          attestations: idInfo.attestations,
          discoveryProfile,
        })
      : structuredClone(srv.agentCard);
    if (card.supportedInterfaces?.[0]) {
      card.supportedInterfaces[0].url =
        `${input.interfaceBase}/a2a/${encodeURIComponent(input.driverId)}/jsonrpc`;
    }
    if (card.provider) {
      card.provider.url = `${input.pubBase}/book/${encodeURIComponent(input.slugOrId)}`;
    }
    if (idInfo) {
      await signAgentCardInPlace(card, idInfo.identity, input.nowIso);
    }
    const signedJson = AgentCard.toJSON(card) as Record<string, unknown>;
    this.signedCardCache.set(cacheKey, { fingerprint, signedJson });
    // Cap signed card cache to avoid unbounded memory growth under host header churn
    while (this.signedCardCache.size > 1000) {
      const oldest = this.signedCardCache.keys().next().value;
      if (!oldest) break;
      this.signedCardCache.delete(oldest);
    }
    return signedJson;
  }

  /**
   * Registers or updates a driver handle in O(1) memory without opening a TCP port or SQLite connection.
   * The full A2A/MCP runtime is lazily created on first JSON-RPC invocation.
   */
  registerDriver(
    rawPolicy: DriverPolicy,
    identityInfo?: MultiplexedDriverIdentityInfo,
  ): RunningDriverAgentServer {
    const validated = DriverPolicySchema.parse(rawPolicy);
    let identityChanged = false;
    if (identityInfo) {
      const prev = this.driverIdentities.get(validated.driverId);
      identityChanged =
        !prev ||
        prev.identity.agentDid !== identityInfo.identity.agentDid ||
        JSON.stringify(prev.attestations) !== JSON.stringify(identityInfo.attestations);
      this.driverIdentities.set(validated.driverId, identityInfo);
    }
    const effectiveIdentity = this.driverIdentities.get(validated.driverId);
    this.invalidateSignedCardCache(validated.driverId);

    const existing = this.drivers.get(validated.driverId);
    if (existing) {
      if (effectiveIdentity) {
        existing.agentDid = effectiveIdentity.identity.agentDid;
      }
      existing.updatePolicy(validated);
      // If attestations or identity changed, evict warm runtime so next RPC rebuilds with fresh attestations
      if (identityChanged && this.warmRuntimes.has(validated.driverId)) {
        void this.evictRuntime(validated.driverId);
      }
      return existing;
    }

    const policy = { ...validated };
    const driverId = policy.driverId;
    const initialUrl = this.buildDriverBaseUrl(driverId);
    const buildUnsignedCard = (p: DriverPolicy, baseUrl: string): AgentCard => {
      const idInfo = this.driverIdentities.get(driverId);
      const discoveryProfile = this.opts.getDiscoveryProfile?.(driverId, p);
      const card = buildDriverAgentCard(
        p,
        baseUrl,
        idInfo
          ? {
              agentDid: idInfo.identity.agentDid,
              keyThumbprint: idInfo.identity.keyThumbprint,
              publicKeyJwk: idInfo.identity.publicKeyJwk,
              attestations: idInfo.attestations,
              discoveryProfile,
            }
          : undefined,
      );
      card.supportedInterfaces[0]!.url = `${baseUrl}/jsonrpc`;
      return card;
    };
    const agentCard: AgentCard = buildUnsignedCard(policy, initialUrl);
    if (effectiveIdentity) {
      void signAgentCardInPlace(agentCard, effectiveIdentity.identity).catch(() => {});
    }

    const handoffCoordinator = new HandoffCoordinator(
      policy,
      this.opts.peerAuth,
      this.opts.onTrace,
      this.opts.getPeerNetworkSecurity(),
    );

    const handle: RunningDriverAgentServer = {
      driverId,
      agentDid: effectiveIdentity?.identity.agentDid,
      url: initialUrl,
      port: this.gatewayPort,
      policy,
      agentCard,
      ledger: this.sharedLedger,
      handoffCoordinator,
      server: this.gatewayHttpServer as Server,
      updatePolicy: (nextPolicy: DriverPolicy): DriverPolicy => {
        const parsedNext = DriverPolicySchema.parse(nextPolicy);
        if (parsedNext.driverId !== driverId) {
          throw new Error(`Cannot change driverId from '${driverId}' to '${parsedNext.driverId}'`);
        }
        const currentUrl = this.buildDriverBaseUrl(driverId);
        const nextCard = buildUnsignedCard(parsedNext, currentUrl);
        Object.assign(policy, parsedNext);
        Object.assign(agentCard, nextCard);
        this.invalidateSignedCardCache(driverId);
        const idInfo = this.driverIdentities.get(driverId);
        if (idInfo) {
          // Sign the LIVE agentCard object in-place (not the discarded temporary nextCard!)
          void signAgentCardInPlace(agentCard, idInfo.identity).catch(() => {});
        }
        const warm = this.warmRuntimes.get(driverId);
        if (warm) {
          warm.updatePolicy(parsedNext);
        }
        return policy;
      },
      close: async () => {
        await this.evictRuntime(driverId);
      },
    };

    this.drivers.set(driverId, handle);
    return handle;
  }

  async unregisterDriver(driverId: string): Promise<void> {
    this.drivers.delete(driverId);
    this.driverIdentities.delete(driverId);
    this.invalidateSignedCardCache(driverId);
    await this.evictRuntime(driverId);
  }

  /**
   * Lazily warms (or returns cached) A2A + embedded MCP runtime for a registered driver,
   * refreshing LRU order and evicting the least-recently-used runtime when above `maxWarmRuntimes`.
   */
  async getOrWarmRuntime(driverId: string): Promise<DriverAgentRuntime | null> {
    if (this.closed) return null;
    const handle = this.drivers.get(driverId);
    if (!handle) return null;

    const existing = this.warmRuntimes.get(driverId);
    if (existing) {
      // Refresh LRU insertion order
      this.warmRuntimes.delete(driverId);
      this.warmRuntimes.set(driverId, existing);
      return existing;
    }

    const inFlight = this.warmingPromises.get(driverId);
    if (inFlight) {
      return inFlight;
    }

    const warmPromise = (async (): Promise<DriverAgentRuntime> => {
      const driverUrl = this.buildDriverBaseUrl(driverId);
      const idInfo = this.driverIdentities.get(driverId);
      const runtime = await createDriverAgentRuntime({
        policy: handle.policy,
        baseUrl: driverUrl,
        ledger: this.sharedLedger,
        routing: this.opts.routing,
        paymentPort: this.opts.paymentPort,
        peerAuth: this.opts.peerAuth,
        enforceFutureSchedule: this.opts.enforceFutureSchedule,
        now: this.opts.now,
        requirePassengerCancelToken: this.opts.requirePassengerCancelToken,
        trustedMandatePublicKeys: this.opts.trustedMandatePublicKeys,
        enabledRoles: this.opts.enabledRoles,
        peerNetworkSecurity: this.opts.getPeerNetworkSecurity(),
        maxTasksInMemory: this.opts.maxTasksPerRuntime ?? 500,
        taskTtlMs: this.opts.taskTtlMs ?? 2 * 3_600_000,
        agentIdentity: idInfo?.identity,
        attestations: idInfo?.attestations,
        discoveryProfile: this.opts.getDiscoveryProfile?.(driverId, handle.policy),
        passengerAuth: this.opts.passengerAuth,
        gatewayInternalAuth: this.opts.gatewayInternalAuth,
        requireAuthenticatedPassenger: this.opts.requireAuthenticatedPassenger,
        onBookingConfirmed: this.opts.onBookingConfirmed,
        rideStatusHandler: this.opts.rideStatusHandler,
        onReleaseByokPreAuth: this.opts.onReleaseByokPreAuth,
        financeActionHandler: this.opts.buildFinanceActionHandler(
          driverId,
          () => handle.policy,
          this.sharedLedger,
        ),
        onTrace: this.opts.onTrace,
      });
      runtime.setBaseUrl(driverUrl, "/jsonrpc");

      // Handle might have been unregistered while warming
      if (this.closed || !this.drivers.has(driverId)) {
        await runtime.close().catch(() => undefined);
        throw new Error(`Driver '${driverId}' was decommissioned while warming`);
      }

      // Sync any policy edits that happened during warm-up
      runtime.updatePolicy(handle.policy);
      this.warmRuntimes.set(driverId, runtime);
      await this.evictOverflowRuntimes(driverId);
      return runtime;
    })();

    this.warmingPromises.set(driverId, warmPromise);
    try {
      return await warmPromise;
    } catch {
      return null;
    } finally {
      this.warmingPromises.delete(driverId);
    }
  }

  private async evictOverflowRuntimes(keepDriverId: string): Promise<void> {
    while (this.warmRuntimes.size > this.maxWarmRuntimes) {
      let victimId: string | null = null;
      for (const candidateId of this.warmRuntimes.keys()) {
        if (candidateId !== keepDriverId) {
          victimId = candidateId;
          break;
        }
      }
      if (!victimId) break;
      this._evictionCount += 1;
      await this.evictRuntime(victimId);
    }
  }

  async evictRuntime(driverId: string): Promise<void> {
    const rt = this.warmRuntimes.get(driverId);
    if (!rt) return;
    this.warmRuntimes.delete(driverId);
    await rt.close().catch(() => undefined);
  }

  async closeAll(): Promise<void> {
    this.closed = true;
    const warmList = [...this.warmRuntimes.values()];
    this.warmRuntimes.clear();
    this.drivers.clear();
    for (const rt of warmList) {
      await rt.close().catch(() => undefined);
    }
    this.sharedFinanceStore.close();
    this.sharedLedger.close();
  }
}
