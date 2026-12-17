import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  calculateCancellationRefund,
  type BeginCancellationResult,
  type BlockSlotCommand,
  type BookingLiveTrackingRecord,
  type BookingSettlementRecord,
  type CancellationActor,
  type CancellationPolicy,
  type ConfirmSlotCommand,
  type ConfirmSlotResult,
  type ConsumeMandateResult,
  type HoldSlotCommand,
  type HoldSlotResult,
  type LiveRideStatus,
  type MarkCompletedResult,
  type PaymentMethod,
  type PaymentSettlementStatus,
  type ScheduleLedgerPort,
  type ScheduledSlot,
  type UpsertBookingSettlementInput,
} from "@openride/protocol";

interface SlotRow {
  slot_id: string;
  driver_id: string;
  passenger_id: string;
  quote_id: string;
  request_id: string;
  status: "HELD" | "CONFIRMED" | "COMPLETED" | "CANCELLED" | "EXPIRED";
  start_at_iso: string;
  end_at_iso: string;
  fare_cents: number;
  hold_expires_at_iso: string | null;
  idempotency_key: string | null;
  booking_id: string | null;
}

interface SettlementRow {
  booking_id: string;
  driver_id: string;
  passenger_id: string;
  ride_status: "CONFIRMED" | "COMPLETED" | "CANCELLED";
  payment_method: PaymentMethod;
  payment_status: PaymentSettlementStatus;
  reference_code: string;
  gross_fare_cents: number;
  e2eid: string | null;
  refund_id: string | null;
  refunded_cents: number;
  refund_note: string | null;
  cancelled_by: CancellationActor | null;
  cancel_reason: string | null;
  cancelled_at_iso: string | null;
  started_at_iso: string | null;
  completed_at_iso: string | null;
  trip_km: number | null;
  deadhead_km: number | null;
  estimated_duration_min: number | null;
  actual_duration_min: number | null;
  operating_cost_cents: number | null;
  referral_credit_cents: number | null;
  via_handoff_from_driver_id: string | null;
  cancel_token_hash: string | null;
  booked_at_iso: string;
  updated_at_iso: string;
}

function rowToSettlement(row: SettlementRow): BookingSettlementRecord {
  return {
    bookingId: row.booking_id,
    driverId: row.driver_id,
    passengerId: row.passenger_id,
    rideStatus: row.ride_status,
    paymentMethod: row.payment_method,
    paymentStatus: row.payment_status,
    referenceCode: row.reference_code,
    grossFareCents: row.gross_fare_cents,
    endToEndId: row.e2eid ?? undefined,
    refundId: row.refund_id ?? undefined,
    refundedCents: row.refunded_cents,
    refundNote: row.refund_note ?? undefined,
    cancelledBy: row.cancelled_by ?? undefined,
    cancelReason: row.cancel_reason ?? undefined,
    cancelledAtIso: row.cancelled_at_iso ?? undefined,
    startedAtIso: row.started_at_iso ?? undefined,
    completedAtIso: row.completed_at_iso ?? undefined,
    tripKm: row.trip_km ?? undefined,
    deadheadKm: row.deadhead_km ?? undefined,
    estimatedDurationMin: row.estimated_duration_min ?? undefined,
    actualDurationMin: row.actual_duration_min ?? undefined,
    operatingCostCents: row.operating_cost_cents ?? undefined,
    referralCreditCents: row.referral_credit_cents ?? undefined,
    viaHandoffFromDriverId: row.via_handoff_from_driver_id ?? undefined,
    cancelTokenHash: row.cancel_token_hash ?? undefined,
    bookedAtIso: row.booked_at_iso,
    updatedAtIso: row.updated_at_iso,
  };
}

interface TrackingRow {
  booking_id: string;
  driver_id: string;
  live_status: LiveRideStatus;
  pickup_lat: number | null;
  pickup_lng: number | null;
  pickup_label: string | null;
  dropoff_lat: number | null;
  dropoff_lng: number | null;
  dropoff_label: string | null;
  driver_lat: number | null;
  driver_lng: number | null;
  driver_speed_kmh: number | null;
  passenger_boarding_confirmed_at_iso: string | null;
  driver_boarding_confirmed_at_iso: string | null;
  terminated_early_reason: string | null;
  terminated_at_lat: number | null;
  terminated_at_lng: number | null;
  updated_at_iso: string;
}

function rowToTracking(row: TrackingRow): BookingLiveTrackingRecord {
  return {
    bookingId: row.booking_id,
    driverId: row.driver_id,
    liveStatus: row.live_status,
    pickupLat: row.pickup_lat ?? undefined,
    pickupLng: row.pickup_lng ?? undefined,
    pickupLabel: row.pickup_label ?? undefined,
    dropoffLat: row.dropoff_lat ?? undefined,
    dropoffLng: row.dropoff_lng ?? undefined,
    dropoffLabel: row.dropoff_label ?? undefined,
    driverLat: row.driver_lat ?? undefined,
    driverLng: row.driver_lng ?? undefined,
    driverSpeedKmh: row.driver_speed_kmh ?? undefined,
    passengerBoardingConfirmedAtIso: row.passenger_boarding_confirmed_at_iso ?? undefined,
    driverBoardingConfirmedAtIso: row.driver_boarding_confirmed_at_iso ?? undefined,
    terminatedEarlyReason: row.terminated_early_reason ?? undefined,
    terminatedAtLat: row.terminated_at_lat ?? undefined,
    terminatedAtLng: row.terminated_at_lng ?? undefined,
    updatedAtIso: row.updated_at_iso,
  };
}

function normalizeIso(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    throw new RangeError(`Invalid ISO timestamp: ${iso}`);
  }
  return date.toISOString();
}

function rowToSlot(row: SlotRow): ScheduledSlot {
  return {
    slotId: row.slot_id,
    driverId: row.driver_id,
    passengerId: row.passenger_id,
    quoteId: row.quote_id,
    requestId: row.request_id,
    status: row.status,
    startAtIso: row.start_at_iso,
    endAtIso: row.end_at_iso,
    fareCents: row.fare_cents,
    holdExpiresAtIso: row.hold_expires_at_iso ?? undefined,
    idempotencyKey: row.idempotency_key ?? undefined,
    bookingId: row.booking_id ?? undefined,
  };
}

export class SqliteScheduleLedger implements ScheduleLedgerPort {
  private readonly db: DatabaseSync;
  readonly dbPath: string;

  constructor(dbPath = ":memory:") {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.initSchema();
  }

  getDatabase(): DatabaseSync {
    return this.db;
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schedule_slots (
        slot_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        passenger_id TEXT NOT NULL,
        quote_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('HELD', 'CONFIRMED', 'COMPLETED', 'CANCELLED', 'EXPIRED')),
        start_at_iso TEXT NOT NULL,
        end_at_iso TEXT NOT NULL,
        fare_cents INTEGER NOT NULL CHECK (fare_cents > 0),
        hold_expires_at_iso TEXT,
        idempotency_key TEXT,
        booking_id TEXT,
        created_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL,
        UNIQUE (driver_id, quote_id),
        UNIQUE (driver_id, idempotency_key),
        UNIQUE (driver_id, booking_id)
      );

      CREATE INDEX IF NOT EXISTS idx_schedule_driver_window
        ON schedule_slots (driver_id, status, start_at_iso, end_at_iso);

      CREATE INDEX IF NOT EXISTS idx_schedule_hold_expiry
        ON schedule_slots (status, hold_expires_at_iso);

      CREATE TABLE IF NOT EXISTS processed_webhook_messages (
        message_id TEXT PRIMARY KEY,
        processed_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS consumed_mandates (
        mandate_id TEXT PRIMARY KEY,
        idempotency_key TEXT NOT NULL,
        consumed_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS booking_settlements (
        booking_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        passenger_id TEXT NOT NULL,
        ride_status TEXT NOT NULL CHECK (ride_status IN ('CONFIRMED', 'COMPLETED', 'CANCELLED')),
        payment_method TEXT NOT NULL,
        payment_status TEXT NOT NULL,
        reference_code TEXT NOT NULL,
        gross_fare_cents INTEGER NOT NULL CHECK (gross_fare_cents > 0),
        e2eid TEXT,
        refund_id TEXT,
        refunded_cents INTEGER NOT NULL DEFAULT 0,
        refund_note TEXT,
        cancelled_by TEXT,
        cancel_reason TEXT,
        cancelled_at_iso TEXT,
        started_at_iso TEXT,
        completed_at_iso TEXT,
        trip_km REAL,
        deadhead_km REAL,
        estimated_duration_min INTEGER,
        actual_duration_min INTEGER,
        operating_cost_cents INTEGER,
        referral_credit_cents INTEGER,
        via_handoff_from_driver_id TEXT,
        cancel_token_hash TEXT,
        booked_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_settlements_driver_ref
        ON booking_settlements (driver_id, reference_code);

      CREATE UNIQUE INDEX IF NOT EXISTS idx_settlements_e2eid_unique
        ON booking_settlements (e2eid)
        WHERE e2eid IS NOT NULL;

      CREATE TABLE IF NOT EXISTS booking_live_tracking (
        booking_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        live_status TEXT NOT NULL CHECK (live_status IN ('CONFIRMED', 'EN_ROUTE_PICKUP', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED')),
        pickup_lat REAL,
        pickup_lng REAL,
        pickup_label TEXT,
        dropoff_lat REAL,
        dropoff_lng REAL,
        dropoff_label TEXT,
        driver_lat REAL,
        driver_lng REAL,
        driver_speed_kmh REAL,
        passenger_boarding_confirmed_at_iso TEXT,
        driver_boarding_confirmed_at_iso TEXT,
        terminated_early_reason TEXT,
        terminated_at_lat REAL,
        terminated_at_lng REAL,
        updated_at_iso TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_tracking_driver
        ON booking_live_tracking (driver_id, updated_at_iso);
    `);

    // BUG-01 idempotent migration: upgrade pre-Wave-9 schedule_slots tables to allow 'COMPLETED' status
    const slotTableSql = this.db
      .prepare(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'schedule_slots'`)
      .get() as { sql?: string } | undefined;
    if (slotTableSql?.sql && !slotTableSql.sql.includes("'COMPLETED'")) {
      this.withImmediateTx(() => {
        this.db.exec(`
          DROP TABLE IF EXISTS schedule_slots_v9;
          CREATE TABLE schedule_slots_v9 (
            slot_id TEXT PRIMARY KEY,
            driver_id TEXT NOT NULL,
            passenger_id TEXT NOT NULL,
            quote_id TEXT NOT NULL,
            request_id TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('HELD', 'CONFIRMED', 'COMPLETED', 'CANCELLED', 'EXPIRED')),
            start_at_iso TEXT NOT NULL,
            end_at_iso TEXT NOT NULL,
            fare_cents INTEGER NOT NULL CHECK (fare_cents > 0),
            hold_expires_at_iso TEXT,
            idempotency_key TEXT,
            booking_id TEXT,
            created_at_iso TEXT NOT NULL,
            updated_at_iso TEXT NOT NULL,
            UNIQUE (driver_id, quote_id),
            UNIQUE (driver_id, idempotency_key),
            UNIQUE (driver_id, booking_id)
          );
          INSERT INTO schedule_slots_v9
            SELECT slot_id, driver_id, passenger_id, quote_id, request_id, status,
                   start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
                   idempotency_key, booking_id, created_at_iso, updated_at_iso
            FROM schedule_slots;
          DROP TABLE schedule_slots;
          ALTER TABLE schedule_slots_v9 RENAME TO schedule_slots;
          CREATE INDEX IF NOT EXISTS idx_schedule_driver_window
            ON schedule_slots (driver_id, status, start_at_iso, end_at_iso);
          CREATE INDEX IF NOT EXISTS idx_schedule_hold_expiry
            ON schedule_slots (status, hold_expires_at_iso);
        `);
      });
    }

    // Additive columns for Wave 9 economics & Wave 10 boarding check-in (transactional)
    this.withImmediateTx(() => {
      const settlementCols = this.db
        .prepare(`PRAGMA table_info(booking_settlements)`)
        .all() as Array<{ name: string }>;
      const existingSettlementCols = new Set(settlementCols.map((c) => c.name));
      const additiveCols: Array<[string, string]> = [
        ["started_at_iso", "TEXT"],
        ["trip_km", "REAL"],
        ["deadhead_km", "REAL"],
        ["estimated_duration_min", "INTEGER"],
        ["actual_duration_min", "INTEGER"],
        ["operating_cost_cents", "INTEGER"],
        ["referral_credit_cents", "INTEGER"],
        ["via_handoff_from_driver_id", "TEXT"],
      ];
      for (const [colName, colType] of additiveCols) {
        if (!existingSettlementCols.has(colName)) {
          this.db.exec(`ALTER TABLE booking_settlements ADD COLUMN ${colName} ${colType};`);
        }
      }

      const trackingCols = this.db
        .prepare(`PRAGMA table_info(booking_live_tracking)`)
        .all() as Array<{ name: string }>;
      const existingTrackingCols = new Set(trackingCols.map((c) => c.name));
      const additiveTrackingCols: Array<[string, string]> = [
        ["passenger_boarding_confirmed_at_iso", "TEXT"],
        ["driver_boarding_confirmed_at_iso", "TEXT"],
        ["terminated_early_reason", "TEXT"],
        ["terminated_at_lat", "REAL"],
        ["terminated_at_lng", "REAL"],
      ];
      for (const [colName, colType] of additiveTrackingCols) {
        if (!existingTrackingCols.has(colName)) {
          this.db.exec(`ALTER TABLE booking_live_tracking ADD COLUMN ${colName} ${colType};`);
        }
      }
    });
  }

  private withImmediateTx<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const result = fn();
      this.db.exec("COMMIT;");
      return result;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {
        // SQLite may have already rolled back on fatal error
      }
      throw err;
    }
  }

  private expireStaleHolds(nowNormalizedIso: string): void {
    this.db
      .prepare(
        `UPDATE schedule_slots
         SET status = 'EXPIRED', updated_at_iso = ?
         WHERE status = 'HELD' AND hold_expires_at_iso IS NOT NULL AND hold_expires_at_iso <= ?`,
      )
      .run(nowNormalizedIso, nowNormalizedIso);
  }

  private hasOverlap(
    driverId: string,
    startIso: string,
    endIso: string,
    excludeQuoteId?: string,
  ): boolean {
    const stmt = excludeQuoteId
      ? this.db.prepare(
          `SELECT 1 AS hit FROM schedule_slots
           WHERE driver_id = ?
             AND status IN ('HELD', 'CONFIRMED')
             AND quote_id != ?
             AND start_at_iso < ?
             AND end_at_iso > ?
           LIMIT 1`,
        )
      : this.db.prepare(
          `SELECT 1 AS hit FROM schedule_slots
           WHERE driver_id = ?
             AND status IN ('HELD', 'CONFIRMED')
             AND start_at_iso < ?
             AND end_at_iso > ?
           LIMIT 1`,
        );

    const row = excludeQuoteId
      ? stmt.get(driverId, excludeQuoteId, endIso, startIso)
      : stmt.get(driverId, endIso, startIso);
    return Boolean(row);
  }

  isAvailable(
    driverId: string,
    startAtIso: string,
    endAtIso: string,
    nowIso: string = new Date().toISOString(),
  ): boolean {
    const start = normalizeIso(startAtIso);
    const end = normalizeIso(endAtIso);
    if (start >= end) {
      throw new RangeError("startAtIso must be strictly before endAtIso");
    }
    const now = normalizeIso(nowIso);

    return this.withImmediateTx(() => {
      this.expireStaleHolds(now);
      return !this.hasOverlap(driverId, start, end);
    });
  }

  getBookingById(driverId: string, bookingId: string): ScheduledSlot | undefined {
    const row = this.db
      .prepare(
        `SELECT slot_id, driver_id, passenger_id, quote_id, request_id, status,
                start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
                idempotency_key, booking_id
         FROM schedule_slots
         WHERE driver_id = ? AND booking_id = ?`,
      )
      .get(driverId, bookingId) as SlotRow | undefined;
    return row ? rowToSlot(row) : undefined;
  }

  listActiveSlots(driverId: string, nowIso: string = new Date().toISOString()): ScheduledSlot[] {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      this.expireStaleHolds(now);
      const rows = this.db
        .prepare(
          `SELECT slot_id, driver_id, passenger_id, quote_id, request_id, status,
                  start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
                  idempotency_key, booking_id
           FROM schedule_slots
           WHERE driver_id = ? AND status IN ('HELD', 'CONFIRMED')
           ORDER BY start_at_iso ASC`,
        )
        .all(driverId) as unknown as SlotRow[];
      return rows.map(rowToSlot);
    });
  }

  holdSlot(cmd: HoldSlotCommand, nowIso: string = new Date().toISOString()): HoldSlotResult {
    const start = normalizeIso(cmd.startAtIso);
    const end = normalizeIso(cmd.endAtIso);
    if (start >= end) {
      throw new RangeError("startAtIso must be strictly before endAtIso");
    }
    if (cmd.ttlSeconds <= 0) {
      throw new RangeError("ttlSeconds must be positive");
    }

    const nowDate = new Date(normalizeIso(nowIso));
    const now = nowDate.toISOString();
    const holdExpiresAtIso = new Date(nowDate.getTime() + cmd.ttlSeconds * 1000).toISOString();

    return this.withImmediateTx<HoldSlotResult>(() => {
      this.expireStaleHolds(now);

      // Idempotent hold for the same quoteId and passenger
      const existing = this.db
        .prepare(
          `SELECT slot_id, driver_id, passenger_id, quote_id, request_id, status,
                  start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
                  idempotency_key, booking_id
           FROM schedule_slots
           WHERE quote_id = ? AND driver_id = ?`,
        )
        .get(cmd.quoteId, cmd.driverId) as SlotRow | undefined;

      if (existing) {
        if (existing.status === "HELD" && existing.passenger_id === cmd.passengerId) {
          return { ok: true, slot: rowToSlot(existing) };
        }
        return {
          ok: false,
          code: "SLOT_CONFLICT",
          reason: `Quote '${cmd.quoteId}' already processed with status '${existing.status}'`,
        };
      }

      // Anti-DoS guard: cap simultaneous active holds per passenger on this driver
      const holdCountRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM schedule_slots
           WHERE driver_id = ? AND passenger_id = ? AND status = 'HELD'`,
        )
        .get(cmd.driverId, cmd.passengerId) as { cnt: number };

      if (holdCountRow.cnt >= cmd.maxActiveHoldsPerPassenger) {
        return {
          ok: false,
          code: "HOLD_LIMIT_EXCEEDED",
          reason: `Passenger '${cmd.passengerId}' reached max active holds (${cmd.maxActiveHoldsPerPassenger}) for driver '${cmd.driverId}'`,
        };
      }

      if (this.hasOverlap(cmd.driverId, start, end)) {
        return {
          ok: false,
          code: "SLOT_CONFLICT",
          reason: `Driver '${cmd.driverId}' already has an active slot overlapping ${start}..${end}`,
        };
      }

      const slotId = `slot_${crypto.randomUUID()}`;
      this.db
        .prepare(
          `INSERT INTO schedule_slots (
            slot_id, driver_id, passenger_id, quote_id, request_id, status,
            start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
            idempotency_key, booking_id, created_at_iso, updated_at_iso
          ) VALUES (?, ?, ?, ?, ?, 'HELD', ?, ?, ?, ?, NULL, NULL, ?, ?)`,
        )
        .run(
          slotId,
          cmd.driverId,
          cmd.passengerId,
          cmd.quoteId,
          cmd.requestId,
          start,
          end,
          cmd.fareCents,
          holdExpiresAtIso,
          now,
          now,
        );

      return {
        ok: true,
        slot: {
          slotId,
          driverId: cmd.driverId,
          passengerId: cmd.passengerId,
          quoteId: cmd.quoteId,
          requestId: cmd.requestId,
          status: "HELD",
          startAtIso: start,
          endAtIso: end,
          fareCents: cmd.fareCents,
          holdExpiresAtIso,
        },
      };
    });
  }

  confirmSlot(cmd: ConfirmSlotCommand, nowIso: string = new Date().toISOString()): ConfirmSlotResult {
    const start = normalizeIso(cmd.startAtIso);
    const end = normalizeIso(cmd.endAtIso);
    if (start >= end) {
      throw new RangeError("startAtIso must be strictly before endAtIso");
    }
    const now = normalizeIso(nowIso);

    return this.withImmediateTx<ConfirmSlotResult>(() => {
      this.expireStaleHolds(now);

      // 1. Idempotency replay check
      const replayed = this.db
        .prepare(
          `SELECT slot_id, driver_id, passenger_id, quote_id, request_id, status,
                  start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
                  idempotency_key, booking_id
           FROM schedule_slots
           WHERE idempotency_key = ? AND driver_id = ?`,
        )
        .get(cmd.idempotencyKey, cmd.driverId) as SlotRow | undefined;

      if (replayed) {
        if (replayed.passenger_id !== cmd.passengerId || replayed.quote_id !== cmd.quoteId) {
          return {
            ok: false,
            code: "SLOT_CONFLICT",
            reason: `Idempotency key '${cmd.idempotencyKey}' already belongs to another passenger or quote`,
          };
        }
        return { ok: true, slot: rowToSlot(replayed), replayed: true };
      }

      // 2. Check existing quote slot
      const existingByQuote = this.db
        .prepare(
          `SELECT slot_id, driver_id, passenger_id, quote_id, request_id, status,
                  start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
                  idempotency_key, booking_id
           FROM schedule_slots
           WHERE quote_id = ? AND driver_id = ?`,
        )
        .get(cmd.quoteId, cmd.driverId) as SlotRow | undefined;

      if (existingByQuote) {
        if (existingByQuote.status === "EXPIRED" || existingByQuote.status === "CANCELLED") {
          return {
            ok: false,
            code: "QUOTE_EXPIRED",
            reason: `Hold for quote '${cmd.quoteId}' is no longer active (${existingByQuote.status})`,
          };
        }
        if (existingByQuote.status === "CONFIRMED" || existingByQuote.status === "COMPLETED") {
          return {
            ok: false,
            code: "SLOT_CONFLICT",
            reason: `Quote '${cmd.quoteId}' was already confirmed under another idempotency key`,
          };
        }
        if (existingByQuote.passenger_id !== cmd.passengerId) {
          return {
            ok: false,
            code: "SLOT_CONFLICT",
            reason: `Quote '${cmd.quoteId}' is held by another passenger`,
          };
        }

        if (this.hasOverlap(cmd.driverId, start, end, cmd.quoteId)) {
          return {
            ok: false,
            code: "SLOT_CONFLICT",
            reason: `Schedule conflict detected while confirming quote '${cmd.quoteId}'`,
          };
        }

        this.db
          .prepare(
            `UPDATE schedule_slots
             SET status = 'CONFIRMED',
                 hold_expires_at_iso = NULL,
                 idempotency_key = ?,
                 booking_id = ?,
                 fare_cents = ?,
                 updated_at_iso = ?
             WHERE slot_id = ?`,
          )
          .run(cmd.idempotencyKey, cmd.bookingId, cmd.fareCents, now, existingByQuote.slot_id);

        return {
          ok: true,
          replayed: false,
          slot: {
            slotId: existingByQuote.slot_id,
            driverId: cmd.driverId,
            passengerId: cmd.passengerId,
            quoteId: cmd.quoteId,
            requestId: cmd.requestId,
            status: "CONFIRMED",
            startAtIso: existingByQuote.start_at_iso,
            endAtIso: existingByQuote.end_at_iso,
            fareCents: cmd.fareCents,
            idempotencyKey: cmd.idempotencyKey,
            bookingId: cmd.bookingId,
          },
        };
      }

      // 3. Direct confirm without prior hold: verify overlap atomically
      if (this.hasOverlap(cmd.driverId, start, end)) {
        return {
          ok: false,
          code: "SLOT_CONFLICT",
          reason: `Driver '${cmd.driverId}' already has an active booking overlapping ${start}..${end}`,
        };
      }

      const slotId = `slot_${crypto.randomUUID()}`;
      this.db
        .prepare(
          `INSERT INTO schedule_slots (
            slot_id, driver_id, passenger_id, quote_id, request_id, status,
            start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
            idempotency_key, booking_id, created_at_iso, updated_at_iso
          ) VALUES (?, ?, ?, ?, ?, 'CONFIRMED', ?, ?, ?, NULL, ?, ?, ?, ?)`,
        )
        .run(
          slotId,
          cmd.driverId,
          cmd.passengerId,
          cmd.quoteId,
          cmd.requestId,
          start,
          end,
          cmd.fareCents,
          cmd.idempotencyKey,
          cmd.bookingId,
          now,
          now,
        );

      return {
        ok: true,
        replayed: false,
        slot: {
          slotId,
          driverId: cmd.driverId,
          passengerId: cmd.passengerId,
          quoteId: cmd.quoteId,
          requestId: cmd.requestId,
          status: "CONFIRMED",
          startAtIso: start,
          endAtIso: end,
          fareCents: cmd.fareCents,
          idempotencyKey: cmd.idempotencyKey,
          bookingId: cmd.bookingId,
        },
      };
    });
  }

  blockSlot(cmd: BlockSlotCommand, nowIso: string = new Date().toISOString()): ConfirmSlotResult {
    const id = `manual_${crypto.randomUUID().slice(0, 8)}`;
    return this.confirmSlot(
      {
        driverId: cmd.driverId,
        passengerId: cmd.reason ? `manual:${cmd.reason}` : "manual:driver_block",
        quoteId: `q_${id}`,
        requestId: `req_${id}`,
        idempotencyKey: `idem_${id}`,
        startAtIso: cmd.startAtIso,
        endAtIso: cmd.endAtIso,
        fareCents: 1,
        bookingId: `blk_${id}`,
      },
      nowIso,
    );
  }

  removeManualBlock(driverId: string, slotId: string): boolean {
    const now = new Date().toISOString();
    return this.withImmediateTx(() => {
      const res = this.db
        .prepare(
          `UPDATE schedule_slots
           SET status = 'CANCELLED', updated_at_iso = ?
           WHERE driver_id = ? AND slot_id = ? AND passenger_id LIKE 'manual:%' AND status = 'CONFIRMED'`,
        )
        .run(now, driverId, slotId);
      return Number(res.changes) > 0;
    });
  }

  tryMarkWebhookProcessed(
    messageId: string,
    nowIso: string = new Date().toISOString(),
  ): boolean {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      const res = this.db
        .prepare(
          `INSERT OR IGNORE INTO processed_webhook_messages (message_id, processed_at_iso)
           VALUES (?, ?)`,
        )
        .run(messageId, now);
      return Number(res.changes) > 0;
    });
  }

  isMandateReplayed(mandateId: string, idempotencyKey: string): boolean {
    const existing = this.db
      .prepare(`SELECT idempotency_key FROM consumed_mandates WHERE mandate_id = ?`)
      .get(mandateId) as { idempotency_key: string } | undefined;
    return Boolean(existing && existing.idempotency_key !== idempotencyKey);
  }

  tryConsumeMandate(
    mandateId: string,
    idempotencyKey: string,
    nowIso: string = new Date().toISOString(),
  ): ConsumeMandateResult {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx<ConsumeMandateResult>(() => {
      const existing = this.db
        .prepare(`SELECT idempotency_key FROM consumed_mandates WHERE mandate_id = ?`)
        .get(mandateId) as { idempotency_key: string } | undefined;

      if (existing) {
        if (existing.idempotency_key === idempotencyKey) {
          return { ok: true, replayedSameIdempotency: true };
        }
        return {
          ok: false,
          code: "MANDATE_REPLAYED",
          reason: `AP2 mandate '${mandateId}' was already consumed under another booking`,
        };
      }

      this.db
        .prepare(
          `INSERT INTO consumed_mandates (mandate_id, idempotency_key, consumed_at_iso)
           VALUES (?, ?, ?)`,
        )
        .run(mandateId, idempotencyKey, now);

      return { ok: true, replayedSameIdempotency: false };
    });
  }

  releaseHold(driverId: string, quoteId: string): boolean {
    const now = new Date().toISOString();
    return this.withImmediateTx(() => {
      const res = this.db
        .prepare(
          `UPDATE schedule_slots
           SET status = 'CANCELLED', updated_at_iso = ?
           WHERE driver_id = ? AND quote_id = ? AND status = 'HELD'`,
        )
        .run(now, driverId, quoteId);
      return Number(res.changes) > 0;
    });
  }

  cancelBooking(driverId: string, bookingId: string, passengerId: string): boolean {
    const now = new Date().toISOString();
    return this.withImmediateTx(() => {
      const settlement = this.db
        .prepare(`SELECT ride_status FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as { ride_status: string } | undefined;
      if (settlement?.ride_status === "COMPLETED") {
        return false;
      }

      const res = this.db
        .prepare(
          `UPDATE schedule_slots
           SET status = 'CANCELLED', updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ? AND passenger_id = ? AND status = 'CONFIRMED'`,
        )
        .run(now, driverId, bookingId, passengerId);
      return Number(res.changes) > 0;
    });
  }

  upsertBookingSettlement(input: UpsertBookingSettlementInput): BookingSettlementRecord {
    const now = normalizeIso(input.bookedAtIso ?? new Date().toISOString());
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE booking_id = ? AND driver_id = ?`)
        .get(input.bookingId, input.driverId) as SettlementRow | undefined;
      if (existing) {
        // Merge cancelTokenHash and ride economics fields if they were not yet recorded
        this.db
          .prepare(
            `UPDATE booking_settlements
             SET cancel_token_hash = COALESCE(cancel_token_hash, ?),
                 trip_km = COALESCE(trip_km, ?),
                 deadhead_km = COALESCE(deadhead_km, ?),
                 estimated_duration_min = COALESCE(estimated_duration_min, ?),
                 operating_cost_cents = COALESCE(operating_cost_cents, ?),
                 referral_credit_cents = COALESCE(referral_credit_cents, ?),
                 via_handoff_from_driver_id = COALESCE(via_handoff_from_driver_id, ?),
                 updated_at_iso = ?
             WHERE booking_id = ? AND driver_id = ?`,
          )
          .run(
            input.cancelTokenHash ?? null,
            input.tripKm ?? null,
            input.deadheadKm ?? null,
            input.estimatedDurationMin ?? null,
            input.operatingCostCents ?? null,
            input.referralCreditCents ?? null,
            input.viaHandoffFromDriverId ?? null,
            now,
            input.bookingId,
            input.driverId,
          );
        const merged = this.db
          .prepare(`SELECT * FROM booking_settlements WHERE booking_id = ?`)
          .get(input.bookingId) as unknown as SettlementRow;
        return rowToSettlement(merged);
      }

      this.db
        .prepare(
          `INSERT INTO booking_settlements (
            booking_id, driver_id, passenger_id, ride_status, payment_method, payment_status,
            reference_code, gross_fare_cents, e2eid, refund_id, refunded_cents, refund_note,
            cancelled_by, cancel_reason, cancelled_at_iso, started_at_iso, completed_at_iso,
            trip_km, deadhead_km, estimated_duration_min, actual_duration_min,
            operating_cost_cents, referral_credit_cents, via_handoff_from_driver_id,
            cancel_token_hash, booked_at_iso, updated_at_iso
          ) VALUES (?, ?, ?, 'CONFIRMED', ?, ?, ?, ?, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          input.bookingId,
          input.driverId,
          input.passengerId,
          input.paymentMethod,
          input.paymentStatus,
          input.referenceCode,
          input.grossFareCents,
          input.tripKm ?? null,
          input.deadheadKm ?? null,
          input.estimatedDurationMin ?? null,
          input.operatingCostCents ?? null,
          input.referralCreditCents ?? null,
          input.viaHandoffFromDriverId ?? null,
          input.cancelTokenHash ?? null,
          now,
          now,
        );

      const inserted = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE booking_id = ?`)
        .get(input.bookingId) as unknown as SettlementRow;
      return rowToSettlement(inserted);
    });
  }

  getBookingSettlement(driverId: string, bookingId: string): BookingSettlementRecord | undefined {
    const row = this.db
      .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
      .get(driverId, bookingId) as SettlementRow | undefined;
    return row ? rowToSettlement(row) : undefined;
  }

  listBookingSettlements(driverId: string): BookingSettlementRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM booking_settlements
         WHERE driver_id = ?
         ORDER BY booked_at_iso DESC
         LIMIT 50`,
      )
      .all(driverId) as unknown as SettlementRow[];
    return rows.map(rowToSettlement);
  }

  listAllBookingSettlements(driverId: string): BookingSettlementRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM booking_settlements
         WHERE driver_id = ?
         ORDER BY COALESCE(completed_at_iso, booked_at_iso) DESC`,
      )
      .all(driverId) as unknown as SettlementRow[];
    return rows.map(rowToSettlement);
  }

  markBookingStarted(
    driverId: string,
    bookingId: string,
    startedAtIso: string = new Date().toISOString(),
  ): BookingSettlementRecord | null {
    const now = normalizeIso(startedAtIso);
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as SettlementRow | undefined;
      if (!existing) return null;
      this.db
        .prepare(
          `UPDATE booking_settlements
           SET started_at_iso = COALESCE(started_at_iso, ?),
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(now, now, driverId, bookingId);
      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE booking_id = ?`)
        .get(bookingId) as unknown as SettlementRow;
      return rowToSettlement(updated);
    });
  }

  recordPixPaymentPaid(input: {
    driverId: string;
    bookingId?: string;
    referenceCode?: string;
    endToEndId: string;
    paidAmountCents: number;
    paidAtIso?: string;
  }): BookingSettlementRecord | null {
    const now = normalizeIso(input.paidAtIso ?? new Date().toISOString());
    return this.withImmediateTx(() => {
      const row = input.bookingId
        ? (this.db
            .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
            .get(input.driverId, input.bookingId) as SettlementRow | undefined)
        : input.referenceCode
          ? (this.db
              .prepare(
                `SELECT * FROM booking_settlements WHERE driver_id = ? AND reference_code = ?`,
              )
              .get(input.driverId, input.referenceCode) as SettlementRow | undefined)
          : undefined;

      if (!row) return null;
      // Reject mismatched amount or already cancelled/completed/refunded bookings
      if (row.gross_fare_cents !== input.paidAmountCents) return null;
      if (row.ride_status !== "CONFIRMED") return null;
      if (
        row.payment_status === "refunding" ||
        row.payment_status === "refunded" ||
        row.payment_status === "refund_pending"
      ) {
        return null;
      }
      if (row.payment_status === "paid_pix_api") {
        // Idempotent replay only if the exact same BCB e2eid is reported
        return row.e2eid === input.endToEndId ? rowToSettlement(row) : null;
      }

      // SEC-A4: Prevent replaying the same BCB e2eid across two distinct bookings (double-credit / double-refund)
      const e2eConflict = this.db
        .prepare(`SELECT booking_id FROM booking_settlements WHERE e2eid = ? AND booking_id != ?`)
        .get(input.endToEndId, row.booking_id) as { booking_id: string } | undefined;
      if (e2eConflict) {
        return null;
      }

      this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = 'paid_pix_api',
               e2eid = ?,
               updated_at_iso = ?
           WHERE booking_id = ?`,
        )
        .run(input.endToEndId, now, row.booking_id);

      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE booking_id = ?`)
        .get(row.booking_id) as unknown as SettlementRow;
      return rowToSettlement(updated);
    });
  }

  markBookingCompleted(
    driverId: string,
    bookingId: string,
    completedAtIso: string = new Date().toISOString(),
  ): MarkCompletedResult {
    const now = normalizeIso(completedAtIso);
    return this.withImmediateTx<MarkCompletedResult>(() => {
      const slot = this.db
        .prepare(`SELECT * FROM schedule_slots WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as SlotRow | undefined;
      if (!slot) {
        return {
          ok: false,
          code: "BOOKING_NOT_FOUND",
          reason: `Reserva '${bookingId}' não encontrada.`,
        };
      }

      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as SettlementRow | undefined;

      if (slot.status === "CANCELLED" || existing?.ride_status === "CANCELLED") {
        return {
          ok: false,
          code: "ALREADY_CANCELLED",
          reason: "Esta reserva já foi cancelada e não pode ser marcada como concluída.",
        };
      }
      if (slot.status === "COMPLETED" || existing?.ride_status === "COMPLETED") {
        return {
          ok: false,
          code: "ALREADY_COMPLETED",
          reason: "Esta corrida já foi marcada como concluída.",
        };
      }

      // Compute actual ride duration in minutes for R$/h metrics
      const slotDurationMin = Math.max(
        1,
        Math.round((Date.parse(slot.end_at_iso) - Date.parse(slot.start_at_iso)) / 60_000),
      );
      let actualDurationMin = existing?.estimated_duration_min ?? slotDurationMin;
      if (existing?.started_at_iso) {
        const elapsedMin = Math.round(
          (Date.parse(now) - Date.parse(existing.started_at_iso)) / 60_000,
        );
        if (Number.isFinite(elapsedMin) && elapsedMin >= 1 && elapsedMin <= 1440) {
          actualDurationMin = elapsedMin;
        }
      }

      // BUG-01 fix: mark schedule_slots.status = 'COMPLETED' so slot leaves activeSlots & frees remaining agenda
      this.db
        .prepare(
          `UPDATE schedule_slots
           SET status = 'COMPLETED', updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(now, driverId, bookingId);

      if (!existing) {
        this.db
          .prepare(
            `INSERT INTO booking_settlements (
              booking_id, driver_id, passenger_id, ride_status, payment_method, payment_status,
              reference_code, gross_fare_cents, e2eid, refund_id, refunded_cents, refund_note,
              cancelled_by, cancel_reason, cancelled_at_iso, started_at_iso, completed_at_iso,
              trip_km, deadhead_km, estimated_duration_min, actual_duration_min,
              operating_cost_cents, referral_credit_cents, via_handoff_from_driver_id,
              cancel_token_hash, booked_at_iso, updated_at_iso
            ) VALUES (?, ?, ?, 'COMPLETED', 'pix_on_pickup', 'confirmed_direct_pix', ?, ?, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, ?, NULL, NULL, ?, ?, NULL, NULL, NULL, NULL, ?, ?)`,
          )
          .run(
            bookingId,
            driverId,
            slot.passenger_id,
            bookingId,
            slot.fare_cents,
            now,
            slotDurationMin,
            actualDurationMin,
            now,
            now,
          );
      } else {
        const nextPaymentStatus =
          existing.payment_status === "paid_pix_api" ? "paid_pix_api" : "confirmed_direct_pix";
        this.db
          .prepare(
            `UPDATE booking_settlements
             SET ride_status = 'COMPLETED',
                 payment_status = ?,
                 completed_at_iso = ?,
                 actual_duration_min = COALESCE(actual_duration_min, ?),
                 updated_at_iso = ?
             WHERE booking_id = ?`,
          )
          .run(nextPaymentStatus, now, actualDurationMin, now, bookingId);
      }

      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE booking_id = ?`)
        .get(bookingId) as unknown as SettlementRow;

      this.db
        .prepare(
          `UPDATE booking_live_tracking
           SET live_status = 'COMPLETED', updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(now, driverId, bookingId);

      return { ok: true, settlement: rowToSettlement(updated) };
    });
  }

  upsertBookingTracking(input: {
    bookingId: string;
    driverId: string;
    liveStatus: LiveRideStatus;
    pickupLat?: number;
    pickupLng?: number;
    pickupLabel?: string;
    dropoffLat?: number;
    dropoffLng?: number;
    dropoffLabel?: string;
    driverLat?: number;
    driverLng?: number;
    driverSpeedKmh?: number;
    updatedAtIso?: string;
  }): BookingLiveTrackingRecord {
    const now = normalizeIso(input.updatedAtIso ?? new Date().toISOString());
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_live_tracking WHERE booking_id = ? AND driver_id = ?`)
        .get(input.bookingId, input.driverId) as unknown as TrackingRow | undefined;

      const driverBoardingAt = input.liveStatus === "IN_PROGRESS" ? now : null;
      if (!existing) {
        this.db
          .prepare(
            `INSERT INTO booking_live_tracking (
              booking_id, driver_id, live_status,
              pickup_lat, pickup_lng, pickup_label,
              dropoff_lat, dropoff_lng, dropoff_label,
              driver_lat, driver_lng, driver_speed_kmh,
              driver_boarding_confirmed_at_iso, updated_at_iso
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            input.bookingId,
            input.driverId,
            input.liveStatus,
            input.pickupLat ?? null,
            input.pickupLng ?? null,
            input.pickupLabel ?? null,
            input.dropoffLat ?? null,
            input.dropoffLng ?? null,
            input.dropoffLabel ?? null,
            input.driverLat ?? null,
            input.driverLng ?? null,
            input.driverSpeedKmh ?? null,
            driverBoardingAt,
            now,
          );
      } else {
        this.db
          .prepare(
            `UPDATE booking_live_tracking
             SET live_status = ?,
                 pickup_lat = COALESCE(?, pickup_lat),
                 pickup_lng = COALESCE(?, pickup_lng),
                 pickup_label = COALESCE(?, pickup_label),
                 dropoff_lat = COALESCE(?, dropoff_lat),
                 dropoff_lng = COALESCE(?, dropoff_lng),
                 dropoff_label = COALESCE(?, dropoff_label),
                 driver_lat = COALESCE(?, driver_lat),
                 driver_lng = COALESCE(?, driver_lng),
                 driver_speed_kmh = COALESCE(?, driver_speed_kmh),
                 driver_boarding_confirmed_at_iso = COALESCE(driver_boarding_confirmed_at_iso, ?),
                 updated_at_iso = ?
             WHERE booking_id = ? AND driver_id = ?`,
          )
          .run(
            input.liveStatus,
            input.pickupLat ?? null,
            input.pickupLng ?? null,
            input.pickupLabel ?? null,
            input.dropoffLat ?? null,
            input.dropoffLng ?? null,
            input.dropoffLabel ?? null,
            input.driverLat ?? null,
            input.driverLng ?? null,
            input.driverSpeedKmh ?? null,
            driverBoardingAt,
            now,
            input.bookingId,
            input.driverId,
          );
      }

      const saved = this.db
        .prepare(`SELECT * FROM booking_live_tracking WHERE booking_id = ?`)
        .get(input.bookingId) as unknown as TrackingRow;
      return rowToTracking(saved);
    });
  }

  getBookingTracking(driverId: string, bookingId: string): BookingLiveTrackingRecord | undefined {
    const row = this.db
      .prepare(`SELECT * FROM booking_live_tracking WHERE driver_id = ? AND booking_id = ?`)
      .get(driverId, bookingId) as unknown as TrackingRow | undefined;
    return row ? rowToTracking(row) : undefined;
  }

  listBookingTrackings(driverId: string): BookingLiveTrackingRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM booking_live_tracking
         WHERE driver_id = ?
         ORDER BY updated_at_iso DESC
         LIMIT 50`,
      )
      .all(driverId) as unknown as TrackingRow[];
    return rows.map(rowToTracking);
  }

  confirmPassengerBoarding(
    driverId: string,
    bookingId: string,
    nowIso: string = new Date().toISOString(),
  ): BookingLiveTrackingRecord | null {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      const slot = this.db
        .prepare(`SELECT status FROM schedule_slots WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as { status?: string } | undefined;
      if (!slot || slot.status === "CANCELLED" || slot.status === "EXPIRED") {
        return null;
      }
      const existing = this.db
        .prepare(`SELECT * FROM booking_live_tracking WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as unknown as TrackingRow | undefined;
      if (!existing) {
        this.db
          .prepare(
            `INSERT INTO booking_live_tracking (
              booking_id, driver_id, live_status, passenger_boarding_confirmed_at_iso, updated_at_iso
            ) VALUES (?, ?, 'CONFIRMED', ?, ?)`,
          )
          .run(bookingId, driverId, now, now);
      } else {
        this.db
          .prepare(
            `UPDATE booking_live_tracking
             SET passenger_boarding_confirmed_at_iso = COALESCE(passenger_boarding_confirmed_at_iso, ?),
                 updated_at_iso = ?
             WHERE driver_id = ? AND booking_id = ?`,
          )
          .run(now, now, driverId, bookingId);
      }
      const saved = this.db
        .prepare(`SELECT * FROM booking_live_tracking WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as unknown as TrackingRow | undefined;
      return saved ? rowToTracking(saved) : null;
    });
  }

  recordEarlyTerminationAudit(input: {
    driverId: string;
    bookingId: string;
    reason: string;
    lat?: number;
    lng?: number;
    nowIso?: string;
  }): BookingLiveTrackingRecord | null {
    const now = normalizeIso(input.nowIso ?? new Date().toISOString());
    const cleanReason = input.reason.trim().slice(0, 240);
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_live_tracking WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as unknown as TrackingRow | undefined;
      if (!existing) return null;
      const lat = Number.isFinite(input.lat) ? input.lat! : existing.driver_lat;
      const lng = Number.isFinite(input.lng) ? input.lng! : existing.driver_lng;
      this.db
        .prepare(
          `UPDATE booking_live_tracking
           SET terminated_early_reason = ?,
               terminated_at_lat = COALESCE(?, terminated_at_lat),
               terminated_at_lng = COALESCE(?, terminated_at_lng),
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(cleanReason, lat ?? null, lng ?? null, now, input.driverId, input.bookingId);
      const saved = this.db
        .prepare(`SELECT * FROM booking_live_tracking WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as unknown as TrackingRow | undefined;
      return saved ? rowToTracking(saved) : null;
    });
  }

  countCompletedRides(driverId: string): number {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM booking_settlements
         WHERE driver_id = ? AND ride_status = 'COMPLETED'`,
      )
      .get(driverId) as { cnt: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  beginBookingCancellation(input: {
    driverId: string;
    bookingId: string;
    actor: CancellationActor;
    reason: string;
    policy: CancellationPolicy;
    cancelledAtIso?: string;
  }): BeginCancellationResult {
    const now = normalizeIso(input.cancelledAtIso ?? new Date().toISOString());
    return this.withImmediateTx<BeginCancellationResult>(() => {
      const slot = this.db
        .prepare(`SELECT * FROM schedule_slots WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as SlotRow | undefined;

      if (!slot) {
        return {
          ok: false,
          code: "BOOKING_NOT_FOUND",
          reason: `Reserva '${input.bookingId}' não encontrada.`,
        };
      }

      let settlement = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as SettlementRow | undefined;

      if (!settlement) {
        // Synthesize settlement record for legacy confirmed slots using original slot creation time
        const slotCreatedAt = (slot as SlotRow & { created_at_iso?: string }).created_at_iso ?? now;
        this.db
          .prepare(
            `INSERT INTO booking_settlements (
              booking_id, driver_id, passenger_id, ride_status, payment_method, payment_status,
              reference_code, gross_fare_cents, e2eid, refund_id, refunded_cents, refund_note,
              cancelled_by, cancel_reason, cancelled_at_iso, completed_at_iso,
              cancel_token_hash, booked_at_iso, updated_at_iso
            ) VALUES (?, ?, ?, ?, 'pix_on_pickup', 'pay_on_pickup', ?, ?, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, ?, ?)`,
          )
          .run(
            input.bookingId,
            input.driverId,
            slot.passenger_id,
            slot.status === "CANCELLED" ? "CANCELLED" : "CONFIRMED",
            input.bookingId,
            slot.fare_cents,
            slotCreatedAt,
            now,
          );
        settlement = this.db
          .prepare(`SELECT * FROM booking_settlements WHERE booking_id = ?`)
          .get(input.bookingId) as unknown as SettlementRow;
      }

      const effectiveRideStatus =
        slot.status === "COMPLETED" || settlement.ride_status === "COMPLETED"
          ? "COMPLETED"
          : slot.status === "CANCELLED" || settlement.ride_status === "CANCELLED"
            ? "CANCELLED"
            : "CONFIRMED";

      // Also block automatic passenger cancellation if driver already explicitly started the ride (IN_PROGRESS or started_at_iso)!
      const liveTrack = this.db
        .prepare(`SELECT live_status FROM booking_live_tracking WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as { live_status?: string } | undefined;

      if (
        input.actor === "passenger" &&
        (liveTrack?.live_status === "IN_PROGRESS" || Boolean(settlement.started_at_iso))
      ) {
        return {
          ok: false,
          code: "RIDE_ALREADY_STARTED",
          reason:
            "Cancelamento e estorno bloqueados por segurança: o motorista já iniciou a corrida.",
        };
      }

      const evaluation = calculateCancellationRefund({
        actor: input.actor,
        fareCents: settlement.gross_fare_cents,
        bookedAtIso: settlement.booked_at_iso,
        scheduledAtIso: slot.start_at_iso,
        estimatedEndAtIso: slot.end_at_iso,
        cancelledAtIso: now,
        rideStatus: effectiveRideStatus,
        policy: input.policy,
      });

      if (!evaluation.allowed) {
        return {
          ok: false,
          code: evaluation.code,
          reason: evaluation.reason,
        };
      }

      // Free driver schedule slot atomically immediately
      this.db
        .prepare(
          `UPDATE schedule_slots
           SET status = 'CANCELLED', updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(now, input.driverId, input.bookingId);

      const wasPaidViaPixApi =
        settlement.payment_status === "paid_pix_api" && Boolean(settlement.e2eid);
      const needsPixApiRefund = wasPaidViaPixApi && evaluation.refundCents > 0;
      // SEC-A4: Official BCB Pix v2 refund id MUST match ^[a-zA-Z0-9]{1,35}$ (no underscores!)
      const refundId = needsPixApiRefund
        ? `RF${crypto.createHash("sha256").update(input.bookingId).digest("hex").slice(0, 20).toUpperCase()}`
        : null;
      const nextPaymentStatus: PaymentSettlementStatus = needsPixApiRefund
        ? "refunding"
        : settlement.payment_status;

      this.db
        .prepare(
          `UPDATE booking_settlements
           SET ride_status = 'CANCELLED',
               payment_status = ?,
               refund_id = ?,
               refunded_cents = ?,
               refund_note = ?,
               cancelled_by = ?,
               cancel_reason = ?,
               cancelled_at_iso = ?,
               updated_at_iso = ?
           WHERE booking_id = ?`,
        )
        .run(
          nextPaymentStatus,
          refundId,
          needsPixApiRefund ? evaluation.refundCents : 0,
          evaluation.explanation,
          input.actor,
          input.reason,
          now,
          now,
          input.bookingId,
        );

      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE booking_id = ?`)
        .get(input.bookingId) as unknown as SettlementRow;

      this.db
        .prepare(
          `UPDATE booking_live_tracking
           SET live_status = 'CANCELLED', updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(now, input.driverId, input.bookingId);

      return {
        ok: true,
        needsPixApiRefund,
        endToEndId: updated.e2eid ?? undefined,
        refundId: refundId ?? undefined,
        refundCents: needsPixApiRefund ? evaluation.refundCents : 0,
        retainedCents: needsPixApiRefund ? evaluation.retainedCents : 0,
        refundPercent: evaluation.refundPercent,
        explanation: needsPixApiRefund
          ? evaluation.explanation
          : `Corrida cancelada (${input.actor === "driver" ? "motorista" : "passageiro"}). Nenhum valor antecipado foi cobrado — horário liberado na agenda.`,
        settlement: rowToSettlement(updated),
      };
    });
  }

  completeBookingRefund(input: {
    driverId: string;
    bookingId: string;
    status: "refunded" | "refund_pending";
    refundId: string;
    refundedCents: number;
    note?: string;
    nowIso?: string;
  }): BookingSettlementRecord | null {
    const now = normalizeIso(input.nowIso ?? new Date().toISOString());
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as SettlementRow | undefined;
      if (!existing) return null;
      // SECURITY INVARIANT: never mark refund on a COMPLETED booking!
      if (existing.ride_status === "COMPLETED") return null;

      this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = ?,
               refund_id = ?,
               refunded_cents = ?,
               refund_note = COALESCE(?, refund_note),
               updated_at_iso = ?
           WHERE booking_id = ?`,
        )
        .run(
          input.status,
          input.refundId,
          input.refundedCents,
          input.note ?? null,
          now,
          input.bookingId,
        );

      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE booking_id = ?`)
        .get(input.bookingId) as unknown as SettlementRow;
      return rowToSettlement(updated);
    });
  }

  /**
   * LGPD Art. 18 erasure helper: deletes persisted GPS/route live tracking coordinates
   * for a driver when deleting their account (settlements stay governed by Art. 16, I).
   */
  purgeLiveTrackingByDriver(driverId: string): number {
    return this.withImmediateTx(() => {
      const res = this.db
        .prepare(`DELETE FROM booking_live_tracking WHERE driver_id = ?`)
        .run(driverId);
      return Number(res.changes ?? 0);
    });
  }

  close(): void {
    this.db.close();
  }
}
