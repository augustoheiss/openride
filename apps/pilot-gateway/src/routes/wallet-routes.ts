import express from "express";
import { z } from "zod";
import {
  FinancePeriodKindSchema,
  type DriverPolicy,
  type PeerAuthPort,
  type ScheduleLedgerPort,
} from "@openride/protocol";
import {
  CreateFinanceEntryInputSchema,
  CsvImportLimitError,
  DEFAULT_MAX_CSV_IMPORT_ROWS,
  SqliteDriverFinanceStore,
  UpdateFinanceGoalsInputSchema,
  UpdateVehicleTcoProfileInputSchema,
  buildOpenRideFinanceAgentPrompt,
  compileFinanceAnalystContext,
  exportFinanceCsv,
  parseFinanceCsvImport,
  type MoedaCsvFormat,
} from "@openride/finance-engine";
import type { AuthenticatedDriver } from "../driver-auth.js";
import { SlidingWindowRateLimiter } from "../rate-limiter.js";

export interface DriverFinanceContext {
  driverId: string;
  policy: DriverPolicy;
  ledger: ScheduleLedgerPort;
  financeStore: SqliteDriverFinanceStore;
  savePolicyOperatingCostPerKmCents: (nextCents: number) => DriverPolicy;
}

export type FinanceStorageMode = "local_first" | "cloud_opt_in";

export interface WalletRouterDeps {
  requireDriverSession: (
    req: express.Request,
    res: express.Response,
  ) => AuthenticatedDriver | null;
  getDriverFinanceContext: (driverId: string) => DriverFinanceContext | undefined;
  listAllDriverFinanceContexts: () => DriverFinanceContext[];
  isCloudSyncEnabled: (driverId: string) => boolean;
  setCloudSyncEnabled: (driverId: string, enabled: boolean) => void;
  /** RT-P1-1: Restrict A2A JWT issuance to active/approved drivers when KYC is required */
  isDriverActiveForA2a?: (driverId: string) => boolean;
  /** RT-P2-8: O(1) indexed lookup on shared SqliteDriverFinanceStore avoiding O(N) disk reads */
  verifySharedFinanceApiKey?: (
    rawKey: string,
    nowIso?: string,
  ) => { driverId: string; keyId: string; scopes: string[] } | null;
  peerAuth: PeerAuthPort;
  apiKeyRateLimiter?: SlidingWindowRateLimiter;
  getClientIp?: (req: express.Request) => string;
  nowMs?: () => number;
}

const StorageModeBodySchema = z.object({
  mode: z.enum(["local_first", "cloud_opt_in"]),
  purgeServerData: z.boolean().optional(),
});

const CloudSyncSnapshotBodySchema = z.object({
  entries: z.array(CreateFinanceEntryInputSchema).max(1000).optional(),
  sessions: z
    .array(
      z.object({
        startedAtIso: z.string().datetime({ offset: true }),
        endedAtIso: z.string().datetime({ offset: true }),
        notes: z.string().max(240).optional(),
      }),
    )
    .max(500)
    .optional(),
  goals: UpdateFinanceGoalsInputSchema.optional(),
  vehicle: UpdateVehicleTcoProfileInputSchema.optional(),
});

const ManualWorkSessionBodySchema = z.object({
  startedAtIso: z.string().datetime({ offset: true }),
  endedAtIso: z.string().datetime({ offset: true }),
  notes: z.string().max(240).optional(),
});

const CsvImportBodySchema = z.object({
  csvText: z.string().min(10).max(1_500_000),
});

const BatchSyncBodySchema = z.object({
  entries: z.array(CreateFinanceEntryInputSchema).min(1).max(500),
});

const CreateApiKeyBodySchema = z.object({
  label: z.string().min(2).max(80).default("Agente Financeiro Pessoal"),
  scopes: z
    .array(z.enum(["openride:finance:read", "openride:finance:write"]))
    .min(1)
    .default(["openride:finance:read", "openride:finance:write"]),
});

function parseCsvFormat(raw: unknown): MoedaCsvFormat {
  if (raw === "sekundo_omni" || raw === "excel_tabular" || raw === "moeda_v3") {
    return raw;
  }
  return "moeda_v3";
}

function syncDriverSettlementsIntoWallet(ctx: DriverFinanceContext): void {
  const settlements = ctx.ledger.listAllBookingSettlements
    ? ctx.ledger.listAllBookingSettlements(ctx.driverId)
    : ctx.ledger.listBookingSettlements(ctx.driverId);
  const goals = ctx.financeStore.getGoals(ctx.driverId);
  ctx.financeStore.syncFromBookingSettlements(ctx.driverId, settlements, goals.timezone);
}

export function createWalletAndMoedaRouter(deps: WalletRouterDeps): express.Router {
  const router = express.Router();
  const getNowMs = () => (deps.nowMs ? deps.nowMs() : Date.now());
  const apiKeyLimiter = deps.apiKeyRateLimiter ?? new SlidingWindowRateLimiter(20, 15 * 60_000);
  const walletWriteRateLimiter = new SlidingWindowRateLimiter(10, 60_000);
  const walletEntryWriteRateLimiter = new SlidingWindowRateLimiter(60, 60_000);
  const resolveIp = (req: express.Request): string =>
    deps.getClientIp ? deps.getClientIp(req) : req.ip || req.socket.remoteAddress || "unknown";

  function requireCloudOptIn(driverId: string, res: express.Response): boolean {
    if (deps.isCloudSyncEnabled(driverId)) {
      return true;
    }
    res.status(403).json({
      code: "CLOUD_FINANCE_OPT_IN_REQUIRED",
      mode: "local_first",
      error:
        "Modo Local-First ativo: seus dados financeiros ficam somente no seu aparelho (zero gravação no servidor). Ative o Cofre Remoto (opt-in) na aba Carteira apenas se quiser sincronizar com agentes A2A/Assistente Moeda remotos.",
    });
    return false;
  }

  function resolveApiKeyAuth(
    req: express.Request,
    res: express.Response,
    requiredScope: "openride:finance:read" | "openride:finance:write",
  ): { ctx: DriverFinanceContext; scopes: string[] } | { status: number; code?: string; error: string } {
    const rateKey = `finapi:${resolveIp(req)}`;
    const rate = apiKeyLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return {
        status: 429,
        error: `Muitas tentativas inválidas de chave financeira. Aguarde ${rate.retryAfterSeconds}s.`,
      };
    }

    const rawKey = (
      req.header("x-openride-finance-key") ??
      req.header("x-spreadsheet-key") ??
      ""
    ).trim();

    if (!rawKey) {
      apiKeyLimiter.recordFailure(rateKey);
      return {
        status: 401,
        error:
          "Chave financeira ausente. Informe o cabeçalho 'X-OpenRide-Finance-Key' ou 'X-Spreadsheet-Key'.",
      };
    }

    const nowIso = new Date(getNowMs()).toISOString();
    // RT-P2-8: O(1) indexed SQLite lookup by key_hash before loading a single driver's policy context
    if (deps.verifySharedFinanceApiKey) {
      const verified = deps.verifySharedFinanceApiKey(rawKey, nowIso);
      if (verified) {
        apiKeyLimiter.reset(rateKey);
        if (!deps.isCloudSyncEnabled(verified.driverId)) {
          return {
            status: 403,
            code: "CLOUD_FINANCE_OPT_IN_REQUIRED",
            error:
              "O motorista desativou o Cofre Remoto (Modo Local-First ativo). Dados financeiros não estão disponíveis via servidor.",
          };
        }
        const allowed =
          verified.scopes.includes(requiredScope) ||
          verified.scopes.includes("openride:finance:*") ||
          (requiredScope === "openride:finance:read" &&
            verified.scopes.includes("openride:finance:write"));
        if (!allowed) {
          return {
            status: 403,
            error: `Chave sem permissão para '${requiredScope}'.`,
          };
        }
        const ctx = deps.getDriverFinanceContext(verified.driverId);
        if (ctx) {
          return { ctx, scopes: verified.scopes };
        }
      }
      apiKeyLimiter.recordFailure(rateKey);
      return {
        status: 401,
        error: "Chave financeira inválida ou revogada.",
      };
    }

    for (const ctx of deps.listAllDriverFinanceContexts()) {
      const verified = ctx.financeStore.verifyFinanceApiKey(rawKey, nowIso);
      if (verified && verified.driverId === ctx.driverId) {
        apiKeyLimiter.reset(rateKey);
        if (!deps.isCloudSyncEnabled(ctx.driverId)) {
          return {
            status: 403,
            code: "CLOUD_FINANCE_OPT_IN_REQUIRED",
            error:
              "O motorista desativou o Cofre Remoto (Modo Local-First ativo). Dados financeiros não estão disponíveis via servidor.",
          };
        }
        const allowed =
          verified.scopes.includes(requiredScope) ||
          verified.scopes.includes("openride:finance:*") ||
          (requiredScope === "openride:finance:read" &&
            verified.scopes.includes("openride:finance:write"));
        if (!allowed) {
          return {
            status: 403,
            error: `Chave sem permissão para '${requiredScope}'.`,
          };
        }
        return { ctx, scopes: verified.scopes };
      }
    }

    apiKeyLimiter.recordFailure(rateKey);
    return {
      status: 401,
      error: "Chave financeira inválida ou revogada.",
    };
  }

  function buildSummaryFromQuery(ctx: DriverFinanceContext, req: express.Request) {
    syncDriverSettlementsIntoWallet(ctx);
    const periodParsed = FinancePeriodKindSchema.safeParse(req.query.period ?? "month");
    const period = periodParsed.success ? periodParsed.data : "month";
    const anchorDate = typeof req.query.date === "string" ? req.query.date : undefined;
    const from = typeof req.query.from === "string" ? req.query.from : undefined;
    const to = typeof req.query.to === "string" ? req.query.to : undefined;
    const timezone = typeof req.query.timezone === "string" ? req.query.timezone : undefined;

    return ctx.financeStore.computeWalletSummary(ctx.driverId, {
      period,
      anchorDate,
      from,
      to,
      timezone,
      policyOperatingCostPerKmCents: ctx.policy.operatingCostPerKmCents,
      nowMs: getNowMs(),
    });
  }

  // =========================================================================
  // 0. Sovereign Privacy Mode (Local-First Default vs Explicit Cloud Opt-In)
  // =========================================================================

  router.get("/api/me/wallet/storage-mode", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });

    const cloudSyncEnabled = deps.isCloudSyncEnabled(ctx.driverId);
    res.setHeader("Cache-Control", "no-store");
    return res.json({
      driverId: ctx.driverId,
      mode: cloudSyncEnabled ? "cloud_opt_in" : "local_first",
      cloudSyncEnabled,
      serverRecordCounts: ctx.financeStore.countPersonalFinanceRecords(ctx.driverId),
    });
  });

  router.put("/api/me/wallet/storage-mode", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });

    const parsed = StorageModeBodySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Modo inválido (use 'local_first' ou 'cloud_opt_in')." });
    }

    const enableCloud = parsed.data.mode === "cloud_opt_in";
    deps.setCloudSyncEnabled(ctx.driverId, enableCloud);

    let purgedRows = 0;
    if (enableCloud) {
      syncDriverSettlementsIntoWallet(ctx);
    } else if (parsed.data.purgeServerData !== false) {
      purgedRows = ctx.financeStore.purgeAllPersonalFinanceData(ctx.driverId).deletedRows;
    }

    res.setHeader("Cache-Control", "no-store");
    return res.json({
      ok: true,
      driverId: ctx.driverId,
      mode: enableCloud ? "cloud_opt_in" : "local_first",
      cloudSyncEnabled: enableCloud,
      purgedRows,
      serverRecordCounts: ctx.financeStore.countPersonalFinanceRecords(ctx.driverId),
    });
  });

  /**
   * Read-only operational feed of completed OpenRide rides (booking_settlements).
   * Used by the Local-First IndexedDB Wallet in the browser to pull completed OpenRide rides
   * onto the driver's device WITHOUT writing any personal financial records to the server!
   */
  router.get("/api/me/wallet/ride-feed", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });

    const settlements = ctx.ledger.listAllBookingSettlements
      ? ctx.ledger.listAllBookingSettlements(ctx.driverId)
      : ctx.ledger.listBookingSettlements(ctx.driverId);

    const completedRides = settlements
      .filter((s) => s.driverId === ctx.driverId && s.rideStatus === "COMPLETED")
      .map((s) => ({
        bookingId: s.bookingId,
        fareCents: s.grossFareCents,
        paymentMode: s.paymentMethod,
        completedAtIso: s.completedAtIso ?? s.bookedAtIso,
        tripKm: s.tripKm,
        deadheadKm: s.deadheadKm,
        durationMin: s.actualDurationMin ?? s.estimatedDurationMin ?? 20,
        estimatedCostCents: s.operatingCostCents,
        referralCreditCents: s.referralCreditCents,
        viaHandoffFromDriverId: s.viaHandoffFromDriverId,
      }));

    res.setHeader("Cache-Control", "no-store");
    return res.json({
      driverId: ctx.driverId,
      policyOperatingCostPerKmCents: ctx.policy.operatingCostPerKmCents,
      rides: completedRides,
    });
  });

  router.post("/api/me/wallet/cloud-sync", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const rateKey = `wallet-sync:${session.driverId}`;
    const rate = walletWriteRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas sincronizações em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    walletWriteRateLimiter.recordFailure(rateKey);

    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const parsed = CloudSyncSnapshotBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      return res.status(400).json({ error: "Snapshot de sincronização inválido.", details: parsed.error.issues });
    }

    const nowIso = new Date(getNowMs()).toISOString();
    try {
      if (parsed.data.goals) {
        ctx.financeStore.updateGoals(ctx.driverId, parsed.data.goals, nowIso);
      }
      if (parsed.data.vehicle) {
        ctx.financeStore.updateVehicleProfile(ctx.driverId, parsed.data.vehicle, nowIso);
      }
      const syncedEntries = parsed.data.entries?.length
        ? ctx.financeStore.recordEntriesBatch(ctx.driverId, parsed.data.entries, nowIso).length
        : 0;
      const syncedSessions = parsed.data.sessions?.length
        ? ctx.financeStore.recordManualWorkSessionsBatch(ctx.driverId, parsed.data.sessions)
        : 0;
      syncDriverSettlementsIntoWallet(ctx);
      return res.json({
        ok: true,
        syncedEntries,
        syncedSessions,
        serverRecordCounts: ctx.financeStore.countPersonalFinanceRecords(ctx.driverId),
      });
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("WALLET_QUOTA_EXCEEDED")) {
        return res.status(429).json({ code: "WALLET_QUOTA_EXCEEDED", error: err.message });
      }
      throw err;
    }
  });

  // =========================================================================
  // 1. Driver Authenticated Wallet Cockpit APIs (/api/me/wallet/* — Cloud Opt-In)
  // =========================================================================

  router.get("/api/me/wallet/summary", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const summary = buildSummaryFromQuery(ctx, req);
    res.setHeader("Cache-Control", "no-store");
    return res.json(summary);
  });

  router.get("/api/me/wallet/entries", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    syncDriverSettlementsIntoWallet(ctx);
    const fromDate = typeof req.query.from === "string" ? req.query.from : undefined;
    const toDate = typeof req.query.to === "string" ? req.query.to : undefined;
    const limit = req.query.limit ? Number(req.query.limit) : 200;
    const entries = ctx.financeStore.listEntries(ctx.driverId, { fromDate, toDate, limit });
    res.setHeader("Cache-Control", "no-store");
    return res.json({ driverId: ctx.driverId, entries });
  });

  router.post("/api/me/wallet/entries", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const rateKey = `wallet-entry:${ctx.driverId}`;
    const rate = walletEntryWriteRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitos lançamentos financeiros em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    walletEntryWriteRateLimiter.recordFailure(rateKey);

    const parsed = CreateFinanceEntryInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: "Lançamento financeiro inválido.",
        details: parsed.error.issues,
      });
    }

    try {
      const entry = ctx.financeStore.recordEntry(
        ctx.driverId,
        { ...parsed.data, source: parsed.data.source ?? "manual" },
        new Date(getNowMs()).toISOString(),
      );
      return res.status(201).json({ ok: true, entry });
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("WALLET_QUOTA_EXCEEDED")) {
        return res.status(429).json({ code: "WALLET_QUOTA_EXCEEDED", error: err.message });
      }
      throw err;
    }
  });

  router.delete("/api/me/wallet/entries/:entryId", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const deleted = ctx.financeStore.deleteEntry(ctx.driverId, String(req.params.entryId));
    if (!deleted) {
      return res.status(404).json({ error: "Lançamento não encontrado." });
    }
    return res.json({ ok: true, deleted: true });
  });

  router.get("/api/me/wallet/sessions", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const sessions = ctx.financeStore.listWorkSessions(ctx.driverId, 100);
    return res.json({ driverId: ctx.driverId, sessions });
  });

  router.post("/api/me/wallet/sessions", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const parsed = ManualWorkSessionBodySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: "Turno manual inválido (informe startedAtIso e endedAtIso).",
        details: parsed.error.issues,
      });
    }
    try {
      const workSession = ctx.financeStore.recordManualWorkSession(ctx.driverId, parsed.data);
      return res.status(201).json({ ok: true, session: workSession });
    } catch (err) {
      return res.status(400).json({
        error: err instanceof Error ? err.message : "Erro ao salvar turno.",
      });
    }
  });

  router.get("/api/me/wallet/goals", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    return res.json({ goals: ctx.financeStore.getGoals(ctx.driverId) });
  });

  router.put("/api/me/wallet/goals", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const parsed = UpdateFinanceGoalsInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Metas inválidas.", details: parsed.error.issues });
    }
    const goals = ctx.financeStore.updateGoals(
      ctx.driverId,
      parsed.data,
      new Date(getNowMs()).toISOString(),
    );
    return res.json({ ok: true, goals });
  });

  router.get("/api/me/wallet/vehicle", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    return res.json({ vehicle: ctx.financeStore.getVehicleProfile(ctx.driverId) });
  });

  router.put("/api/me/wallet/vehicle", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const parsed = UpdateVehicleTcoProfileInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: "Parâmetros de TCO/CPK do veículo inválidos.",
        details: parsed.error.issues,
      });
    }
    const vehicle = ctx.financeStore.updateVehicleProfile(
      ctx.driverId,
      parsed.data,
      new Date(getNowMs()).toISOString(),
    );
    const summary = ctx.financeStore.computeWalletSummary(ctx.driverId, {
      period: "month",
      policyOperatingCostPerKmCents: ctx.policy.operatingCostPerKmCents,
      nowMs: getNowMs(),
    });
    return res.json({ ok: true, vehicle, cpk: summary.cpk });
  });

  router.post("/api/me/wallet/apply-cpk-to-policy", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });

    const explicitCpk = req.body?.operatingCostPerKmCents;
    let nextCents: number;
    if (typeof explicitCpk === "number" && Number.isFinite(explicitCpk) && explicitCpk >= 0 && explicitCpk <= 5000) {
      nextCents = Math.round(explicitCpk);
    } else {
      if (!requireCloudOptIn(ctx.driverId, res)) return;
      const summary = ctx.financeStore.computeWalletSummary(ctx.driverId, {
        period: "month",
        policyOperatingCostPerKmCents: ctx.policy.operatingCostPerKmCents,
        nowMs: getNowMs(),
      });
      nextCents = summary.cpk.totalCpkCents;
    }
    const updatedPolicy = ctx.savePolicyOperatingCostPerKmCents(nextCents);
    return res.json({
      ok: true,
      operatingCostPerKmCents: updatedPolicy.operatingCostPerKmCents,
      policy: updatedPolicy,
    });
  });

  router.get("/api/me/wallet/export", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    syncDriverSettlementsIntoWallet(ctx);
    const format = parseCsvFormat(req.query.format);
    const exported = exportFinanceCsv({
      format,
      driverId: ctx.driverId,
      entries: ctx.financeStore.listEntries(ctx.driverId),
      goals: ctx.financeStore.getGoals(ctx.driverId),
      vehicle: ctx.financeStore.getVehicleProfile(ctx.driverId),
      exportedAtIso: new Date(getNowMs()).toISOString(),
    });

    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", exported.contentType);
    res.setHeader("Content-Disposition", `attachment; filename="${exported.filename}"`);
    return res.status(200).send(exported.content);
  });

  router.post("/api/me/wallet/import", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const rateKey = `wallet-import:${session.driverId}`;
    const rate = walletWriteRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas importações CSV em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    walletWriteRateLimiter.recordFailure(rateKey);

    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const parsed = CsvImportBodySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Envie o conteúdo CSV em 'csvText' (máx. 1,5 MB)." });
    }

    try {
      const decoded = parseFinanceCsvImport(parsed.data.csvText, {
        maxEntries: DEFAULT_MAX_CSV_IMPORT_ROWS,
      });
      const nowIso = new Date(getNowMs()).toISOString();
      const imported = ctx.financeStore.recordEntriesBatch(ctx.driverId, decoded.entries, nowIso);
      if (decoded.goals) {
        ctx.financeStore.updateGoals(ctx.driverId, decoded.goals, nowIso);
      }

      return res.status(200).json({
        ok: true,
        detectedFormat: decoded.detectedFormat,
        importedCount: imported.length,
        skippedRows: decoded.skippedRows,
        importedGoals: Boolean(decoded.goals),
      });
    } catch (err) {
      if (err instanceof CsvImportLimitError) {
        return res.status(413).json({
          code: err.code,
          error: err.message,
          maxEntries: err.maxEntries,
        });
      }
      if (err instanceof Error && err.message.startsWith("WALLET_QUOTA_EXCEEDED")) {
        return res.status(429).json({ code: "WALLET_QUOTA_EXCEEDED", error: err.message });
      }
      throw err;
    }
  });

  router.get("/api/me/wallet/api-keys", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    return res.json({
      driverId: ctx.driverId,
      keys: ctx.financeStore.listFinanceApiKeys(ctx.driverId),
    });
  });

  router.post("/api/me/wallet/api-keys", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const parsed = CreateApiKeyBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      return res.status(400).json({ error: "Parâmetros de chave inválidos." });
    }

    const created = ctx.financeStore.createFinanceApiKey(
      ctx.driverId,
      parsed.data.label,
      parsed.data.scopes,
      new Date(getNowMs()).toISOString(),
    );
    res.setHeader("Cache-Control", "no-store");
    return res.status(201).json({
      ok: true,
      key: created.record,
      rawKey: created.rawKey,
      note: "Guarde esta chave agora — ela não será exibida novamente. Compatível com X-OpenRide-Finance-Key e X-Spreadsheet-Key (Assistente Moeda / Sekundo).",
    });
  });

  router.delete("/api/me/wallet/api-keys/:keyId", (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const revoked = ctx.financeStore.revokeFinanceApiKey(
      ctx.driverId,
      String(req.params.keyId),
      new Date(getNowMs()).toISOString(),
    );
    if (!revoked) {
      return res.status(404).json({ error: "Chave não encontrada ou já revogada." });
    }
    return res.json({ ok: true, revoked: true });
  });

  router.post("/api/me/wallet/a2a-token", async (req, res) => {
    const session = deps.requireDriverSession(req, res);
    if (!session) return;
    if (deps.isDriverActiveForA2a && !deps.isDriverActiveForA2a(session.driverId)) {
      return res.status(403).json({
        code: "KYC_REQUIRED_FOR_A2A_TOKEN",
        error:
          "Sua conta de motorista/prestador precisa estar aprovada e ativa para emitir tokens A2A financeiros.",
      });
    }
    const ctx = deps.getDriverFinanceContext(session.driverId);
    if (!ctx) return res.status(404).json({ error: "Agente do motorista não encontrado." });
    if (!requireCloudOptIn(ctx.driverId, res)) return;

    const ttlSeconds = Math.max(60, Math.min(3600, Number(req.body?.ttlSeconds) || 900));
    // RT-P1-1: Bind audience strictly to ctx.driverId (NEVER global openride-closed-network!)
    const token = await deps.peerAuth.issueToken(
      ctx.driverId,
      ["openride:finance:read", "openride:finance:write"],
      ttlSeconds,
      ctx.driverId,
    );
    res.setHeader("Cache-Control", "no-store");
    return res.json({
      ok: true,
      driverId: ctx.driverId,
      token,
      ttlSeconds,
      scopes: ["openride:finance:read", "openride:finance:write"],
      extensionUri: "https://openride.dev/ext/driver-finance/v1",
    });
  });

  // =========================================================================
  // 2. Assistente Moeda / Sekundo 3-Step External Agent API (/api/v1/finance/*)
  // =========================================================================

  router.get("/api/v1/finance/agent-prompt", (req, res) => {
    const auth = resolveApiKeyAuth(req, res, "openride:finance:read");
    if ("error" in auth) return res.status(auth.status).json({ error: auth.error });
    res.setHeader("Cache-Control", "no-store");
    return res.json(buildOpenRideFinanceAgentPrompt(auth.ctx.driverId));
  });

  router.get("/api/v1/finance/ai-analyst", (req, res) => {
    const auth = resolveApiKeyAuth(req, res, "openride:finance:read");
    if ("error" in auth) return res.status(auth.status).json({ error: auth.error });
    const summary = buildSummaryFromQuery(auth.ctx, req);
    res.setHeader("Cache-Control", "no-store");
    return res.json(compileFinanceAnalystContext(summary));
  });

  router.get("/api/v1/finance/summary", (req, res) => {
    const auth = resolveApiKeyAuth(req, res, "openride:finance:read");
    if ("error" in auth) return res.status(auth.status).json({ error: auth.error });
    const summary = buildSummaryFromQuery(auth.ctx, req);
    res.setHeader("Cache-Control", "no-store");
    return res.json(summary);
  });

  router.get("/api/v1/finance/transactions", (req, res) => {
    const auth = resolveApiKeyAuth(req, res, "openride:finance:read");
    if ("error" in auth) return res.status(auth.status).json({ error: auth.error });
    syncDriverSettlementsIntoWallet(auth.ctx);
    const fromDate = typeof req.query.from === "string" ? req.query.from : undefined;
    const toDate = typeof req.query.to === "string" ? req.query.to : undefined;
    const limit = req.query.limit ? Number(req.query.limit) : 500;
    const entries = auth.ctx.financeStore.listEntries(auth.ctx.driverId, {
      fromDate,
      toDate,
      limit,
    });
    res.setHeader("Cache-Control", "no-store");
    return res.json({ driverId: auth.ctx.driverId, count: entries.length, transactions: entries });
  });

  router.post("/api/v1/finance/transactions", (req, res) => {
    const auth = resolveApiKeyAuth(req, res, "openride:finance:write");
    if ("error" in auth) return res.status(auth.status).json({ error: auth.error });
    const rateKey = `wallet-tx:${auth.ctx.driverId}`;
    const rate = walletEntryWriteRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas transações em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    walletEntryWriteRateLimiter.recordFailure(rateKey);

    const parsed = CreateFinanceEntryInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Transação inválida.", details: parsed.error.issues });
    }
    try {
      const entry = auth.ctx.financeStore.recordEntry(
        auth.ctx.driverId,
        { ...parsed.data, source: parsed.data.source ?? "a2a_agent" },
        new Date(getNowMs()).toISOString(),
      );
      return res.status(201).json({ ok: true, transaction: entry });
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("WALLET_QUOTA_EXCEEDED")) {
        return res.status(429).json({ code: "WALLET_QUOTA_EXCEEDED", error: err.message });
      }
      throw err;
    }
  });

  router.post("/api/v1/finance/transactions/batch-sync", (req, res) => {
    const auth = resolveApiKeyAuth(req, res, "openride:finance:write");
    if ("error" in auth) return res.status(auth.status).json({ error: auth.error });
    const rateKey = `wallet-batch:${auth.ctx.driverId}`;
    const rate = walletWriteRateLimiter.check(rateKey);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas sincronizações em lote em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
      });
    }
    walletWriteRateLimiter.recordFailure(rateKey);

    const parsed = BatchSyncBodySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Lote inválido.", details: parsed.error.issues });
    }
    const nowIso = new Date(getNowMs()).toISOString();
    try {
      const saved = auth.ctx.financeStore.recordEntriesBatch(
        auth.ctx.driverId,
        parsed.data.entries.map((item) => ({ ...item, source: item.source ?? "a2a_agent" })),
        nowIso,
      );
      return res.status(200).json({ ok: true, syncedCount: saved.length, transactions: saved });
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("WALLET_QUOTA_EXCEEDED")) {
        return res.status(429).json({ code: "WALLET_QUOTA_EXCEEDED", error: err.message });
      }
      throw err;
    }
  });

  router.get("/api/v1/finance/export", (req, res) => {
    const auth = resolveApiKeyAuth(req, res, "openride:finance:read");
    if ("error" in auth) return res.status(auth.status).json({ error: auth.error });
    syncDriverSettlementsIntoWallet(auth.ctx);
    const format = parseCsvFormat(req.query.format);
    const exported = exportFinanceCsv({
      format,
      driverId: auth.ctx.driverId,
      entries: auth.ctx.financeStore.listEntries(auth.ctx.driverId),
      goals: auth.ctx.financeStore.getGoals(auth.ctx.driverId),
      vehicle: auth.ctx.financeStore.getVehicleProfile(auth.ctx.driverId),
      exportedAtIso: new Date(getNowMs()).toISOString(),
    });
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", exported.contentType);
    res.setHeader("Content-Disposition", `attachment; filename="${exported.filename}"`);
    return res.status(200).send(exported.content);
  });

  return router;
}
