import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { BookingSettlementRecord, FinancePeriodKind } from "@openride/protocol";
import {
  DEFAULT_DRIVER_TIMEZONE,
  sanitizeTimezone,
  toLocalYmd,
} from "./date-utils.js";
import { computeWalletSummaryFromData } from "./browser.js";
import {
  CreateFinanceEntryInputSchema,
  DriverFinanceGoalsSchema,
  UpdateFinanceGoalsInputSchema,
  UpdateVehicleTcoProfileInputSchema,
  VehicleTcoProfileSchema,
  WeeklyGoalOverridesSchema,
  type CreateFinanceEntryInput,
  type DriverFinanceApiKeyRecord,
  type DriverFinanceGoals,
  type FinanceEntry,
  type FinanceEntrySource,
  type FinanceEntryType,
  type UpdateFinanceGoalsInput,
  type UpdateVehicleTcoProfileInput,
  type VehicleTcoProfile,
  type WalletSummary,
  type WeeklyGoalOverrides,
  type WorkSessionRecord,
} from "./types.js";

interface EntryRow {
  entry_id: string;
  driver_id: string;
  entry_type: FinanceEntryType;
  category: string;
  amount_cents: number;
  date: string;
  occurred_at_iso: string | null;
  description: string | null;
  trip_km: number | null;
  deadhead_km: number | null;
  duration_min: number | null;
  estimated_cost_cents: number | null;
  odometer_km: number | null;
  liters: number | null;
  period_start: string | null;
  period_end: string | null;
  source: FinanceEntrySource;
  source_ref: string | null;
  created_at_iso: string;
  updated_at_iso: string;
}

interface WorkSessionRow {
  session_id: string;
  driver_id: string;
  started_at_iso: string;
  ended_at_iso: string | null;
  last_heartbeat_at_iso: string;
  duration_minutes: number;
  source: "gps_auto" | "manual";
  notes: string | null;
}

interface GoalsRow {
  driver_id: string;
  timezone: string;
  monthly_revenue_target_cents: number;
  monthly_survival_expense_cents: number;
  daily_target_cents: number;
  weekly_target_cents: number | null;
  weekly_goal_overrides_json: string | null;
  hourly_target_cents: number;
  reserve_target_cents: number;
  working_days_per_month: number;
  updated_at_iso: string;
}

interface VehicleRow {
  driver_id: string;
  label: string;
  purchase_price_cents: number;
  vehicle_age_years: number;
  odometer_km: number;
  monthly_km: number;
  fuel_efficiency_km_per_liter: number;
  fuel_price_cents_per_liter: number;
  annual_insurance_cents: number;
  annual_ipva_licensing_cents: number;
  maintenance_base_cents_per_km: number;
  tires_and_wash_cents_per_km: number;
  annual_depreciation_pct: number;
  updated_at_iso: string;
}

interface ApiKeyRow {
  key_id: string;
  driver_id: string;
  label: string;
  key_prefix: string;
  key_hash: string;
  scopes_json: string;
  created_at_iso: string;
  last_used_at_iso: string | null;
  revoked_at_iso: string | null;
}

function rowToEntry(r: EntryRow): FinanceEntry {
  return {
    entryId: r.entry_id,
    driverId: r.driver_id,
    entryType: r.entry_type,
    category: r.category,
    amountCents: r.amount_cents,
    date: r.date,
    occurredAtIso: r.occurred_at_iso ?? undefined,
    description: r.description ?? undefined,
    tripKm: r.trip_km ?? undefined,
    deadheadKm: r.deadhead_km ?? undefined,
    durationMin: r.duration_min ?? undefined,
    estimatedCostCents: r.estimated_cost_cents ?? undefined,
    odometerKm: r.odometer_km ?? undefined,
    liters: r.liters ?? undefined,
    periodStart: r.period_start ?? undefined,
    periodEnd: r.period_end ?? undefined,
    source: r.source,
    sourceRef: r.source_ref ?? undefined,
    createdAtIso: r.created_at_iso,
    updatedAtIso: r.updated_at_iso,
  };
}

function rowToSession(r: WorkSessionRow): WorkSessionRecord {
  return {
    sessionId: r.session_id,
    driverId: r.driver_id,
    startedAtIso: r.started_at_iso,
    endedAtIso: r.ended_at_iso ?? undefined,
    lastHeartbeatAtIso: r.last_heartbeat_at_iso,
    durationMinutes: r.duration_minutes,
    source: r.source,
    notes: r.notes ?? undefined,
  };
}

function hashApiKey(rawKey: string): string {
  return crypto.createHash("sha256").update(rawKey).digest("hex");
}

const GPS_SESSION_GAP_MS = 20 * 60_000;

export class SqliteDriverFinanceStore {
  private readonly db: DatabaseSync;
  private readonly ownsDb: boolean;

  constructor(dbOrPath: DatabaseSync | string = ":memory:") {
    if (typeof dbOrPath === "string") {
      if (dbOrPath !== ":memory:") {
        fs.mkdirSync(path.dirname(dbOrPath), { recursive: true });
      }
      this.db = new DatabaseSync(dbOrPath);
      if (dbOrPath !== ":memory:") {
        this.db.exec("PRAGMA journal_mode = WAL;");
      }
      this.db.exec("PRAGMA busy_timeout = 5000;");
      this.ownsDb = true;
    } else {
      this.db = dbOrPath;
      this.ownsDb = false;
    }
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS driver_finance_entries (
        entry_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        entry_type TEXT NOT NULL CHECK (entry_type IN ('revenue', 'expense', 'deposit', 'waiver', 'partner_in', 'partner_out')),
        category TEXT NOT NULL,
        amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0),
        date TEXT NOT NULL,
        occurred_at_iso TEXT,
        description TEXT,
        trip_km REAL,
        deadhead_km REAL,
        duration_min INTEGER,
        estimated_cost_cents INTEGER,
        odometer_km REAL,
        liters REAL,
        period_start TEXT,
        period_end TEXT,
        source TEXT NOT NULL DEFAULT 'manual',
        source_ref TEXT,
        created_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_finance_entries_driver_date
        ON driver_finance_entries (driver_id, date DESC);

      CREATE UNIQUE INDEX IF NOT EXISTS idx_finance_entries_driver_source_ref
        ON driver_finance_entries (driver_id, source_ref)
        WHERE source_ref IS NOT NULL;

      CREATE TABLE IF NOT EXISTS driver_work_sessions (
        session_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        started_at_iso TEXT NOT NULL,
        ended_at_iso TEXT,
        last_heartbeat_at_iso TEXT NOT NULL,
        duration_minutes INTEGER NOT NULL DEFAULT 0,
        source TEXT NOT NULL CHECK (source IN ('gps_auto', 'manual')),
        notes TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_work_sessions_driver_start
        ON driver_work_sessions (driver_id, started_at_iso DESC);

      CREATE TABLE IF NOT EXISTS driver_finance_goals (
        driver_id TEXT PRIMARY KEY,
        timezone TEXT NOT NULL DEFAULT 'America/Sao_Paulo',
        monthly_revenue_target_cents INTEGER NOT NULL DEFAULT 800000,
        monthly_survival_expense_cents INTEGER NOT NULL DEFAULT 350000,
        daily_target_cents INTEGER NOT NULL DEFAULT 32000,
        weekly_target_cents INTEGER NOT NULL DEFAULT 150000,
        weekly_goal_overrides_json TEXT NOT NULL DEFAULT '{}',
        hourly_target_cents INTEGER NOT NULL DEFAULT 6000,
        reserve_target_cents INTEGER NOT NULL DEFAULT 1500000,
        working_days_per_month INTEGER NOT NULL DEFAULT 24,
        updated_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS driver_vehicle_profiles (
        driver_id TEXT PRIMARY KEY,
        label TEXT NOT NULL DEFAULT 'Meu Veículo',
        purchase_price_cents INTEGER NOT NULL DEFAULT 8500000,
        vehicle_age_years REAL NOT NULL DEFAULT 3,
        odometer_km REAL NOT NULL DEFAULT 45000,
        monthly_km REAL NOT NULL DEFAULT 3500,
        fuel_efficiency_km_per_liter REAL NOT NULL DEFAULT 11.5,
        fuel_price_cents_per_liter INTEGER NOT NULL DEFAULT 619,
        annual_insurance_cents INTEGER NOT NULL DEFAULT 360000,
        annual_ipva_licensing_cents INTEGER NOT NULL DEFAULT 240000,
        maintenance_base_cents_per_km INTEGER NOT NULL DEFAULT 24,
        tires_and_wash_cents_per_km INTEGER NOT NULL DEFAULT 10,
        annual_depreciation_pct REAL NOT NULL DEFAULT 10,
        updated_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS driver_finance_api_keys (
        key_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        label TEXT NOT NULL,
        key_prefix TEXT NOT NULL,
        key_hash TEXT NOT NULL UNIQUE,
        scopes_json TEXT NOT NULL,
        created_at_iso TEXT NOT NULL,
        last_used_at_iso TEXT,
        revoked_at_iso TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_finance_api_keys_driver
        ON driver_finance_api_keys (driver_id, revoked_at_iso);
    `);

    // Retrocompatible column migration for v0.7/v0.8 SQLite databases
    const goalCols = new Set(
      (
        this.db.prepare(`PRAGMA table_info(driver_finance_goals)`).all() as Array<{ name: string }>
      ).map((c) => c.name),
    );
    if (!goalCols.has("weekly_target_cents")) {
      this.db.exec(
        `ALTER TABLE driver_finance_goals ADD COLUMN weekly_target_cents INTEGER NOT NULL DEFAULT 150000;`,
      );
    }
    if (!goalCols.has("weekly_goal_overrides_json")) {
      this.db.exec(
        `ALTER TABLE driver_finance_goals ADD COLUMN weekly_goal_overrides_json TEXT NOT NULL DEFAULT '{}';`,
      );
    }
  }

  private withImmediateTx<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const result = fn();
      this.db.exec("COMMIT;");
      return result;
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  private recordEntryInCurrentTx(
    driverId: string,
    rawInput: CreateFinanceEntryInput,
    nowIso: string,
    maxEntriesPerDriver = 50_000,
  ): FinanceEntry {
    const input = CreateFinanceEntryInputSchema.parse(rawInput);
    const source: FinanceEntrySource = input.source ?? "manual";
    const sourceRef = input.sourceRef?.trim() || null;

    if (sourceRef) {
      const existing = this.db
        .prepare(
          `SELECT * FROM driver_finance_entries WHERE driver_id = ? AND source_ref = ?`,
        )
        .get(driverId, sourceRef) as EntryRow | undefined;
      if (existing) {
        this.db
          .prepare(
            `UPDATE driver_finance_entries
               SET entry_type = ?, category = ?, amount_cents = ?, date = ?,
                   occurred_at_iso = COALESCE(?, occurred_at_iso),
                   description = COALESCE(?, description),
                   trip_km = COALESCE(?, trip_km),
                   deadhead_km = COALESCE(?, deadhead_km),
                   duration_min = COALESCE(?, duration_min),
                   estimated_cost_cents = COALESCE(?, estimated_cost_cents),
                   odometer_km = COALESCE(?, odometer_km),
                   liters = COALESCE(?, liters),
                   period_start = ?,
                   period_end = ?,
                   updated_at_iso = ?
               WHERE entry_id = ?`,
          )
          .run(
            input.entryType,
            input.category.trim(),
            input.amountCents,
            input.date,
            input.occurredAtIso ?? null,
            input.description?.trim() ?? null,
            input.tripKm ?? null,
            input.deadheadKm ?? null,
            input.durationMin ?? null,
            input.estimatedCostCents ?? null,
            input.odometerKm ?? null,
            input.liters ?? null,
            input.periodStart ?? null,
            input.periodEnd ?? null,
            nowIso,
            existing.entry_id,
          );
        const updated = this.db
          .prepare(`SELECT * FROM driver_finance_entries WHERE entry_id = ?`)
          .get(existing.entry_id) as unknown as EntryRow;
        return rowToEntry(updated);
      }
    }

    const cntRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM driver_finance_entries WHERE driver_id = ?`)
      .get(driverId) as { cnt?: number };
    if (Number(cntRow?.cnt ?? 0) >= maxEntriesPerDriver) {
      throw new Error(
        `WALLET_QUOTA_EXCEEDED: limite máximo de ${maxEntriesPerDriver} lançamentos financeiros por conta atingido.`,
      );
    }

    const entryId = `fin_${crypto.randomBytes(8).toString("hex")}`;
    this.db
      .prepare(
        `INSERT INTO driver_finance_entries (
            entry_id, driver_id, entry_type, category, amount_cents, date, occurred_at_iso,
            description, trip_km, deadhead_km, duration_min, estimated_cost_cents,
            odometer_km, liters, period_start, period_end, source, source_ref,
            created_at_iso, updated_at_iso
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        entryId,
        driverId,
        input.entryType,
        input.category.trim(),
        input.amountCents,
        input.date,
        input.occurredAtIso ?? null,
        input.description?.trim() ?? null,
        input.tripKm ?? null,
        input.deadheadKm ?? null,
        input.durationMin ?? null,
        input.estimatedCostCents ?? null,
        input.odometerKm ?? null,
        input.liters ?? null,
        input.periodStart ?? null,
        input.periodEnd ?? null,
        source,
        sourceRef,
        nowIso,
        nowIso,
      );

    const inserted = this.db
      .prepare(`SELECT * FROM driver_finance_entries WHERE entry_id = ?`)
      .get(entryId) as unknown as EntryRow;
    return rowToEntry(inserted);
  }

  recordEntry(
    driverId: string,
    rawInput: CreateFinanceEntryInput,
    nowIso: string = new Date().toISOString(),
  ): FinanceEntry {
    return this.withImmediateTx(() => this.recordEntryInCurrentTx(driverId, rawInput, nowIso));
  }

  /**
   * RT-P1-7: Atomically inserts/updates a bounded batch of entries inside a SINGLE SQLite transaction,
   * eliminating per-row BEGIN IMMEDIATE fsync amplification and shared-DB lock starvation.
   */
  recordEntriesBatch(
    driverId: string,
    rawInputs: ReadonlyArray<CreateFinanceEntryInput>,
    nowIso: string = new Date().toISOString(),
    maxEntriesPerDriver = 50_000,
  ): FinanceEntry[] {
    if (rawInputs.length === 0) return [];
    return this.withImmediateTx(() => {
      const results: FinanceEntry[] = [];
      for (const item of rawInputs) {
        results.push(this.recordEntryInCurrentTx(driverId, item, nowIso, maxEntriesPerDriver));
      }
      return results;
    });
  }

  deleteEntry(driverId: string, entryId: string): boolean {
    const res = this.db
      .prepare(`DELETE FROM driver_finance_entries WHERE driver_id = ? AND entry_id = ?`)
      .run(driverId, entryId);
    return Number(res.changes) > 0;
  }

  listEntries(
    driverId: string,
    options: { fromDate?: string; toDate?: string; limit?: number } = {},
  ): FinanceEntry[] {
    let sql = `SELECT * FROM driver_finance_entries WHERE driver_id = ?`;
    const params: Array<string | number> = [driverId];

    if (options.fromDate && options.toDate) {
      sql += ` AND ((date >= ? AND date <= ?) OR (period_start IS NOT NULL AND period_end IS NOT NULL AND period_start <= ? AND period_end >= ?))`;
      params.push(options.fromDate, options.toDate, options.toDate, options.fromDate);
    }
    sql += ` ORDER BY date DESC, created_at_iso DESC`;
    if (options.limit && options.limit > 0) {
      sql += ` LIMIT ?`;
      params.push(Math.min(5000, Math.round(options.limit)));
    }

    const rows = this.db.prepare(sql).all(...params) as unknown as EntryRow[];
    return rows.map(rowToEntry);
  }

  /**
   * Idempotently syncs completed OpenRide bookings into the driver's sovereign finance ledger.
   * Uses `source_ref = 'booking:<bookingId>'` so syncing multiple times NEVER creates duplicates.
   */
  syncFromBookingSettlements(
    driverId: string,
    settlements: BookingSettlementRecord[],
    timezone: string = DEFAULT_DRIVER_TIMEZONE,
  ): { syncedCount: number } {
    let syncedCount = 0;
    const safeTz = sanitizeTimezone(timezone);

    for (const s of settlements) {
      if (s.driverId !== driverId || s.rideStatus !== "COMPLETED") continue;
      const occurredAtIso = s.completedAtIso ?? s.bookedAtIso;
      const date = toLocalYmd(occurredAtIso, safeTz);
      const durationMin = s.actualDurationMin ?? s.estimatedDurationMin ?? 20;

      this.recordEntry(
        driverId,
        {
          entryType: "revenue",
          category: "Corrida OpenRide",
          amountCents: s.grossFareCents,
          date,
          occurredAtIso,
          description: `Reserva ${s.bookingId} (${s.paymentMethod})`,
          tripKm: s.tripKm,
          deadheadKm: s.deadheadKm,
          durationMin,
          estimatedCostCents: s.operatingCostCents,
          source: "openride_booking",
          sourceRef: `booking:${s.bookingId}`,
        },
        occurredAtIso,
      );
      syncedCount += 1;

      if (s.viaHandoffFromDriverId && s.referralCreditCents && s.referralCreditCents > 0) {
        this.recordEntry(
          driverId,
          {
            entryType: "partner_out",
            category: "Crédito Handoff Pago",
            amountCents: s.referralCreditCents,
            date,
            occurredAtIso,
            description: `Repasse de indicação para ${s.viaHandoffFromDriverId} (${s.bookingId})`,
            source: "openride_handoff",
            sourceRef: `handoff_out:${s.bookingId}`,
          },
          occurredAtIso,
        );
      }
    }
    return { syncedCount };
  }

  /**
   * Automatically starts or extends a driver's GPS work session when /api/me/gps is called.
   * If the previous open session had no heartbeat for > 20 min, closes it at its last heartbeat first.
   */
  touchWorkSessionFromGps(
    driverId: string,
    nowIso: string = new Date().toISOString(),
  ): WorkSessionRecord {
    const nowMs = Date.parse(nowIso);
    return this.withImmediateTx(() => {
      const active = this.db
        .prepare(
          `SELECT * FROM driver_work_sessions
           WHERE driver_id = ? AND source = 'gps_auto' AND ended_at_iso IS NULL
           ORDER BY started_at_iso DESC LIMIT 1`,
        )
        .get(driverId) as WorkSessionRow | undefined;

      if (active) {
        const lastHbMs = Date.parse(active.last_heartbeat_at_iso);
        if (nowMs - lastHbMs <= GPS_SESSION_GAP_MS) {
          const durationMin = Math.max(
            1,
            Math.round((nowMs - Date.parse(active.started_at_iso)) / 60_000),
          );
          this.db
            .prepare(
              `UPDATE driver_work_sessions
               SET last_heartbeat_at_iso = ?, duration_minutes = ?
               WHERE session_id = ?`,
            )
            .run(nowIso, durationMin, active.session_id);
          const updated = this.db
            .prepare(`SELECT * FROM driver_work_sessions WHERE session_id = ?`)
            .get(active.session_id) as unknown as WorkSessionRow;
          return rowToSession(updated);
        }

        // Gap > 20 min: finalize stale session at its last heartbeat
        const staleDur = Math.max(
          1,
          Math.round((lastHbMs - Date.parse(active.started_at_iso)) / 60_000),
        );
        this.db
          .prepare(
            `UPDATE driver_work_sessions
             SET ended_at_iso = last_heartbeat_at_iso, duration_minutes = ?
             WHERE session_id = ?`,
          )
          .run(staleDur, active.session_id);
      }

      const sessionId = `ws_${crypto.randomBytes(8).toString("hex")}`;
      this.db
        .prepare(
          `INSERT INTO driver_work_sessions (
            session_id, driver_id, started_at_iso, ended_at_iso, last_heartbeat_at_iso,
            duration_minutes, source, notes
          ) VALUES (?, ?, ?, NULL, ?, 1, 'gps_auto', 'Turno automático via GPS ao vivo')`,
        )
        .run(sessionId, driverId, nowIso, nowIso);
      const inserted = this.db
        .prepare(`SELECT * FROM driver_work_sessions WHERE session_id = ?`)
        .get(sessionId) as unknown as WorkSessionRow;
      return rowToSession(inserted);
    });
  }

  closeActiveWorkSession(
    driverId: string,
    nowIso: string = new Date().toISOString(),
  ): WorkSessionRecord | null {
    const nowMs = Date.parse(nowIso);
    return this.withImmediateTx(() => {
      const active = this.db
        .prepare(
          `SELECT * FROM driver_work_sessions
           WHERE driver_id = ? AND ended_at_iso IS NULL
           ORDER BY started_at_iso DESC LIMIT 1`,
        )
        .get(driverId) as WorkSessionRow | undefined;
      if (!active) return null;
      const startMs = Date.parse(active.started_at_iso);
      const lastHbMs = Date.parse(active.last_heartbeat_at_iso);
      const effectiveEndMs = nowMs - lastHbMs > GPS_SESSION_GAP_MS ? lastHbMs : nowMs;
      const effectiveEndIso = new Date(Math.max(startMs, effectiveEndMs)).toISOString();
      const durationMin = Math.max(1, Math.round((Math.max(startMs, effectiveEndMs) - startMs) / 60_000));
      this.db
        .prepare(
          `UPDATE driver_work_sessions
           SET ended_at_iso = ?, last_heartbeat_at_iso = ?, duration_minutes = ?
           WHERE session_id = ?`,
        )
        .run(effectiveEndIso, effectiveEndIso, durationMin, active.session_id);
      const updated = this.db
        .prepare(`SELECT * FROM driver_work_sessions WHERE session_id = ?`)
        .get(active.session_id) as unknown as WorkSessionRow;
      return rowToSession(updated);
    });
  }

  recordManualWorkSession(
    driverId: string,
    input: { startedAtIso: string; endedAtIso: string; notes?: string },
  ): WorkSessionRecord {
    return this.withImmediateTx(() => this.recordManualWorkSessionInCurrentTx(driverId, input));
  }

  private recordManualWorkSessionInCurrentTx(
    driverId: string,
    input: { startedAtIso: string; endedAtIso: string; notes?: string },
    maxSessionsPerDriver = 20_000,
  ): WorkSessionRecord {
    const startMs = Date.parse(input.startedAtIso);
    const endMs = Date.parse(input.endedAtIso);
    if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) {
      throw new Error("Horário de término do turno deve ser posterior ao início.");
    }
    const cntRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM driver_work_sessions WHERE driver_id = ?`)
      .get(driverId) as { cnt?: number };
    if (Number(cntRow?.cnt ?? 0) >= maxSessionsPerDriver) {
      throw new Error(
        `WALLET_QUOTA_EXCEEDED: limite máximo de ${maxSessionsPerDriver} turnos de trabalho por conta atingido.`,
      );
    }
    const durationMin = Math.min(24 * 60, Math.max(1, Math.round((endMs - startMs) / 60_000)));
    const sessionId = `ws_${crypto.randomBytes(8).toString("hex")}`;
    const startIso = new Date(startMs).toISOString();
    const endIso = new Date(endMs).toISOString();
    this.db
      .prepare(
        `INSERT INTO driver_work_sessions (
          session_id, driver_id, started_at_iso, ended_at_iso, last_heartbeat_at_iso,
          duration_minutes, source, notes
        ) VALUES (?, ?, ?, ?, ?, ?, 'manual', ?)`,
      )
      .run(sessionId, driverId, startIso, endIso, endIso, durationMin, input.notes?.trim() ?? null);
    const inserted = this.db
      .prepare(`SELECT * FROM driver_work_sessions WHERE session_id = ?`)
      .get(sessionId) as unknown as WorkSessionRow;
    return rowToSession(inserted);
  }

  recordManualWorkSessionsBatch(
    driverId: string,
    sessions: ReadonlyArray<{ startedAtIso: string; endedAtIso: string; notes?: string }>,
    maxSessionsPerDriver = 20_000,
  ): number {
    if (sessions.length === 0) return 0;
    return this.withImmediateTx(() => {
      let count = 0;
      for (const s of sessions) {
        try {
          this.recordManualWorkSessionInCurrentTx(driverId, s, maxSessionsPerDriver);
          count += 1;
        } catch (err) {
          if (err instanceof Error && err.message.startsWith("WALLET_QUOTA_EXCEEDED")) {
            throw err;
          }
          // Skip invalid or zero-duration session
        }
      }
      return count;
    });
  }

  listWorkSessions(driverId: string, limit = 500): WorkSessionRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM driver_work_sessions
         WHERE driver_id = ?
         ORDER BY started_at_iso DESC
         LIMIT ?`,
      )
      .all(driverId, Math.min(2000, Math.max(1, limit))) as unknown as WorkSessionRow[];
    return rows.map(rowToSession);
  }

  getGoals(driverId: string): DriverFinanceGoals {
    const row = this.db
      .prepare(`SELECT * FROM driver_finance_goals WHERE driver_id = ?`)
      .get(driverId) as GoalsRow | undefined;
    if (!row) {
      return DriverFinanceGoalsSchema.parse({
        driverId,
        weeklyTargetCents: 150_000,
        weeklyGoalOverrides: {},
        updatedAtIso: new Date().toISOString(),
      });
    }
    let parsedOverrides: WeeklyGoalOverrides = {};
    if (row.weekly_goal_overrides_json) {
      try {
        const rawObj = JSON.parse(row.weekly_goal_overrides_json);
        const validated = WeeklyGoalOverridesSchema.safeParse(rawObj);
        if (validated.success) {
          parsedOverrides = validated.data;
        }
      } catch {
        parsedOverrides = {};
      }
    }
    return {
      driverId: row.driver_id,
      timezone: sanitizeTimezone(row.timezone),
      monthlyRevenueTargetCents: row.monthly_revenue_target_cents,
      monthlySurvivalExpenseCents: row.monthly_survival_expense_cents,
      dailyTargetCents: row.daily_target_cents,
      weeklyTargetCents:
        typeof row.weekly_target_cents === "number" && Number.isFinite(row.weekly_target_cents)
          ? row.weekly_target_cents
          : Math.round(row.daily_target_cents * 7),
      weeklyGoalOverrides: parsedOverrides,
      hourlyTargetCents: row.hourly_target_cents,
      reserveTargetCents: row.reserve_target_cents,
      workingDaysPerMonth: row.working_days_per_month,
      updatedAtIso: row.updated_at_iso,
    };
  }

  updateGoals(
    driverId: string,
    rawPatch: UpdateFinanceGoalsInput,
    nowIso: string = new Date().toISOString(),
  ): DriverFinanceGoals {
    const patch = UpdateFinanceGoalsInputSchema.parse(rawPatch);
    const cur = this.getGoals(driverId);
    const nextWeeklyTargetCents =
      patch.weeklyTargetCents ??
      cur.weeklyTargetCents ??
      Math.round((patch.dailyTargetCents ?? cur.dailyTargetCents) * 7);
    const nextOverrides: WeeklyGoalOverrides =
      patch.weeklyGoalOverrides !== undefined
        ? { ...patch.weeklyGoalOverrides }
        : { ...(cur.weeklyGoalOverrides ?? {}) };
    const next: DriverFinanceGoals = {
      driverId,
      timezone: patch.timezone ? sanitizeTimezone(patch.timezone) : cur.timezone,
      monthlyRevenueTargetCents:
        patch.monthlyRevenueTargetCents ?? cur.monthlyRevenueTargetCents,
      monthlySurvivalExpenseCents:
        patch.monthlySurvivalExpenseCents ?? cur.monthlySurvivalExpenseCents,
      dailyTargetCents: patch.dailyTargetCents ?? cur.dailyTargetCents,
      weeklyTargetCents: nextWeeklyTargetCents,
      weeklyGoalOverrides: nextOverrides,
      hourlyTargetCents: patch.hourlyTargetCents ?? cur.hourlyTargetCents,
      reserveTargetCents: patch.reserveTargetCents ?? cur.reserveTargetCents,
      workingDaysPerMonth: patch.workingDaysPerMonth ?? cur.workingDaysPerMonth,
      updatedAtIso: nowIso,
    };

    this.db
      .prepare(
        `INSERT INTO driver_finance_goals (
          driver_id, timezone, monthly_revenue_target_cents, monthly_survival_expense_cents,
          daily_target_cents, weekly_target_cents, weekly_goal_overrides_json,
          hourly_target_cents, reserve_target_cents, working_days_per_month, updated_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(driver_id) DO UPDATE SET
          timezone = excluded.timezone,
          monthly_revenue_target_cents = excluded.monthly_revenue_target_cents,
          monthly_survival_expense_cents = excluded.monthly_survival_expense_cents,
          daily_target_cents = excluded.daily_target_cents,
          weekly_target_cents = excluded.weekly_target_cents,
          weekly_goal_overrides_json = excluded.weekly_goal_overrides_json,
          hourly_target_cents = excluded.hourly_target_cents,
          reserve_target_cents = excluded.reserve_target_cents,
          working_days_per_month = excluded.working_days_per_month,
          updated_at_iso = excluded.updated_at_iso`,
      )
      .run(
        driverId,
        next.timezone,
        next.monthlyRevenueTargetCents,
        next.monthlySurvivalExpenseCents,
        next.dailyTargetCents,
        next.weeklyTargetCents ?? 150_000,
        JSON.stringify(next.weeklyGoalOverrides ?? {}),
        next.hourlyTargetCents,
        next.reserveTargetCents,
        next.workingDaysPerMonth,
        next.updatedAtIso,
      );
    return next;
  }

  getVehicleProfile(driverId: string): VehicleTcoProfile {
    const row = this.db
      .prepare(`SELECT * FROM driver_vehicle_profiles WHERE driver_id = ?`)
      .get(driverId) as VehicleRow | undefined;
    if (!row) {
      return VehicleTcoProfileSchema.parse({
        driverId,
        updatedAtIso: new Date().toISOString(),
      });
    }
    return {
      driverId: row.driver_id,
      label: row.label,
      purchasePriceCents: row.purchase_price_cents,
      vehicleAgeYears: row.vehicle_age_years,
      odometerKm: row.odometer_km,
      monthlyKm: row.monthly_km,
      fuelEfficiencyKmPerLiter: row.fuel_efficiency_km_per_liter,
      fuelPriceCentsPerLiter: row.fuel_price_cents_per_liter,
      annualInsuranceCents: row.annual_insurance_cents,
      annualIpvaLicensingCents: row.annual_ipva_licensing_cents,
      maintenanceBaseCentsPerKm: row.maintenance_base_cents_per_km,
      tiresAndWashCentsPerKm: row.tires_and_wash_cents_per_km,
      annualDepreciationPct: row.annual_depreciation_pct,
      updatedAtIso: row.updated_at_iso,
    };
  }

  updateVehicleProfile(
    driverId: string,
    rawPatch: UpdateVehicleTcoProfileInput,
    nowIso: string = new Date().toISOString(),
  ): VehicleTcoProfile {
    const patch = UpdateVehicleTcoProfileInputSchema.parse(rawPatch);
    const cur = this.getVehicleProfile(driverId);
    const next: VehicleTcoProfile = {
      driverId,
      label: patch.label ?? cur.label,
      purchasePriceCents: patch.purchasePriceCents ?? cur.purchasePriceCents,
      vehicleAgeYears: patch.vehicleAgeYears ?? cur.vehicleAgeYears,
      odometerKm: patch.odometerKm ?? cur.odometerKm,
      monthlyKm: patch.monthlyKm ?? cur.monthlyKm,
      fuelEfficiencyKmPerLiter:
        patch.fuelEfficiencyKmPerLiter ?? cur.fuelEfficiencyKmPerLiter,
      fuelPriceCentsPerLiter: patch.fuelPriceCentsPerLiter ?? cur.fuelPriceCentsPerLiter,
      annualInsuranceCents: patch.annualInsuranceCents ?? cur.annualInsuranceCents,
      annualIpvaLicensingCents:
        patch.annualIpvaLicensingCents ?? cur.annualIpvaLicensingCents,
      maintenanceBaseCentsPerKm:
        patch.maintenanceBaseCentsPerKm ?? cur.maintenanceBaseCentsPerKm,
      tiresAndWashCentsPerKm: patch.tiresAndWashCentsPerKm ?? cur.tiresAndWashCentsPerKm,
      annualDepreciationPct: patch.annualDepreciationPct ?? cur.annualDepreciationPct,
      updatedAtIso: nowIso,
    };

    this.db
      .prepare(
        `INSERT INTO driver_vehicle_profiles (
          driver_id, label, purchase_price_cents, vehicle_age_years, odometer_km, monthly_km,
          fuel_efficiency_km_per_liter, fuel_price_cents_per_liter, annual_insurance_cents,
          annual_ipva_licensing_cents, maintenance_base_cents_per_km, tires_and_wash_cents_per_km,
          annual_depreciation_pct, updated_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(driver_id) DO UPDATE SET
          label = excluded.label,
          purchase_price_cents = excluded.purchase_price_cents,
          vehicle_age_years = excluded.vehicle_age_years,
          odometer_km = excluded.odometer_km,
          monthly_km = excluded.monthly_km,
          fuel_efficiency_km_per_liter = excluded.fuel_efficiency_km_per_liter,
          fuel_price_cents_per_liter = excluded.fuel_price_cents_per_liter,
          annual_insurance_cents = excluded.annual_insurance_cents,
          annual_ipva_licensing_cents = excluded.annual_ipva_licensing_cents,
          maintenance_base_cents_per_km = excluded.maintenance_base_cents_per_km,
          tires_and_wash_cents_per_km = excluded.tires_and_wash_cents_per_km,
          annual_depreciation_pct = excluded.annual_depreciation_pct,
          updated_at_iso = excluded.updated_at_iso`,
      )
      .run(
        driverId,
        next.label,
        next.purchasePriceCents,
        next.vehicleAgeYears,
        next.odometerKm,
        next.monthlyKm,
        next.fuelEfficiencyKmPerLiter,
        next.fuelPriceCentsPerLiter,
        next.annualInsuranceCents,
        next.annualIpvaLicensingCents,
        next.maintenanceBaseCentsPerKm,
        next.tiresAndWashCentsPerKm,
        next.annualDepreciationPct,
        next.updatedAtIso,
      );
    return next;
  }

  // ------------------------------------------------------------------
  // Revocable Finance API Keys (Assistente Moeda / A2A External Agents)
  // ------------------------------------------------------------------
  createFinanceApiKey(
    driverId: string,
    label: string,
    scopes: string[] = ["openride:finance:read", "openride:finance:write"],
    nowIso: string = new Date().toISOString(),
  ): { record: DriverFinanceApiKeyRecord; rawKey: string } {
    const keyId = `fKey_${crypto.randomBytes(6).toString("hex")}`;
    const rawKey = `orfk_${crypto.randomBytes(24).toString("base64url")}`;
    const keyPrefix = rawKey.slice(0, 12);
    const keyHash = hashApiKey(rawKey);
    const cleanLabel = label.trim().slice(0, 80) || "Agente Financeiro";

    this.db
      .prepare(
        `INSERT INTO driver_finance_api_keys (
          key_id, driver_id, label, key_prefix, key_hash, scopes_json, created_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(keyId, driverId, cleanLabel, keyPrefix, keyHash, JSON.stringify(scopes), nowIso);

    return {
      rawKey,
      record: {
        keyId,
        driverId,
        label: cleanLabel,
        keyPrefix,
        scopes,
        createdAtIso: nowIso,
      },
    };
  }

  listFinanceApiKeys(driverId: string): DriverFinanceApiKeyRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM driver_finance_api_keys
         WHERE driver_id = ? AND revoked_at_iso IS NULL
         ORDER BY created_at_iso DESC`,
      )
      .all(driverId) as unknown as ApiKeyRow[];
    return rows.map((r) => ({
      keyId: r.key_id,
      driverId: r.driver_id,
      label: r.label,
      keyPrefix: r.key_prefix,
      scopes: JSON.parse(r.scopes_json) as string[],
      createdAtIso: r.created_at_iso,
      lastUsedAtIso: r.last_used_at_iso ?? undefined,
      revokedAtIso: r.revoked_at_iso ?? undefined,
    }));
  }

  revokeFinanceApiKey(
    driverId: string,
    keyId: string,
    nowIso: string = new Date().toISOString(),
  ): boolean {
    const res = this.db
      .prepare(
        `UPDATE driver_finance_api_keys
         SET revoked_at_iso = ?
         WHERE driver_id = ? AND key_id = ? AND revoked_at_iso IS NULL`,
      )
      .run(nowIso, driverId, keyId);
    return Number(res.changes) > 0;
  }

  /** RT-P2-5: Revokes all active finance API keys (`orfk_...`) for a driver on password reset/change. */
  revokeAllFinanceApiKeys(
    driverId: string,
    nowIso: string = new Date().toISOString(),
  ): number {
    const res = this.db
      .prepare(
        `UPDATE driver_finance_api_keys
         SET revoked_at_iso = ?
         WHERE driver_id = ? AND revoked_at_iso IS NULL`,
      )
      .run(nowIso, driverId);
    return Number(res.changes ?? 0);
  }

  verifyFinanceApiKey(
    rawKey: string,
    nowIso: string = new Date().toISOString(),
  ): { driverId: string; keyId: string; scopes: string[] } | null {
    if (!rawKey || !rawKey.startsWith("orfk_")) return null;
    const hash = hashApiKey(rawKey);
    const row = this.db
      .prepare(
        `SELECT * FROM driver_finance_api_keys
         WHERE key_hash = ? AND revoked_at_iso IS NULL`,
      )
      .get(hash) as ApiKeyRow | undefined;
    if (!row) return null;
    this.db
      .prepare(`UPDATE driver_finance_api_keys SET last_used_at_iso = ? WHERE key_id = ?`)
      .run(nowIso, row.key_id);
    return {
      driverId: row.driver_id,
      keyId: row.key_id,
      scopes: JSON.parse(row.scopes_json) as string[],
    };
  }

  /**
   * Counts how many personal financial rows exist on the server for a driver
   * (used to verify zero personal finance retention in Local-First mode).
   */
  countPersonalFinanceRecords(driverId: string): {
    entries: number;
    workSessions: number;
    goals: number;
    vehicleProfiles: number;
    activeApiKeys: number;
    total: number;
  } {
    const count = (sql: string): number =>
      Number((this.db.prepare(sql).get(driverId) as { cnt: number } | undefined)?.cnt ?? 0);
    const entries = count(`SELECT COUNT(*) AS cnt FROM driver_finance_entries WHERE driver_id = ?`);
    const workSessions = count(`SELECT COUNT(*) AS cnt FROM driver_work_sessions WHERE driver_id = ?`);
    const goals = count(`SELECT COUNT(*) AS cnt FROM driver_finance_goals WHERE driver_id = ?`);
    const vehicleProfiles = count(`SELECT COUNT(*) AS cnt FROM driver_vehicle_profiles WHERE driver_id = ?`);
    const activeApiKeys = count(
      `SELECT COUNT(*) AS cnt FROM driver_finance_api_keys WHERE driver_id = ? AND revoked_at_iso IS NULL`,
    );
    return {
      entries,
      workSessions,
      goals,
      vehicleProfiles,
      activeApiKeys,
      total: entries + workSessions + goals + vehicleProfiles + activeApiKeys,
    };
  }

  /**
   * Permanently deletes ALL personal financial data stored on the server for a driver
   * (entries, work sessions, goals, vehicle TCO profiles, and finance API keys).
   * Operational booking_settlements are untouched.
   */
  purgeAllPersonalFinanceData(driverId: string): { deletedRows: number } {
    let deletedRows = 0;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const statements = [
        `DELETE FROM driver_finance_entries WHERE driver_id = ?`,
        `DELETE FROM driver_work_sessions WHERE driver_id = ?`,
        `DELETE FROM driver_finance_goals WHERE driver_id = ?`,
        `DELETE FROM driver_vehicle_profiles WHERE driver_id = ?`,
        `DELETE FROM driver_finance_api_keys WHERE driver_id = ?`,
      ];
      for (const sql of statements) {
        const res = this.db.prepare(sql).run(driverId);
        deletedRows += Number(res.changes ?? 0);
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    return { deletedRows };
  }

  /**
   * Computes complete deterministic WalletSummary (0 LLM tokens, integer cents).
   */
  computeWalletSummary(
    driverId: string,
    options: {
      period?: FinancePeriodKind;
      anchorDate?: string;
      from?: string;
      to?: string;
      timezone?: string;
      policyOperatingCostPerKmCents?: number;
      nowMs?: number;
    } = {},
  ): WalletSummary {
    return computeWalletSummaryFromData({
      driverId,
      entries: this.listEntries(driverId),
      sessions: this.listWorkSessions(driverId, 2000),
      goals: this.getGoals(driverId),
      vehicle: this.getVehicleProfile(driverId),
      period: options.period,
      anchorDate: options.anchorDate,
      from: options.from,
      to: options.to,
      timezone: options.timezone,
      policyOperatingCostPerKmCents: options.policyOperatingCostPerKmCents,
      nowMs: options.nowMs,
    });
  }

  close(): void {
    if (this.ownsDb) {
      this.db.close();
    }
  }
}
