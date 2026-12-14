import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  BlockSlotCommand,
  ConfirmSlotCommand,
  ConfirmSlotResult,
  ConsumeMandateResult,
  HoldSlotCommand,
  HoldSlotResult,
  ScheduleLedgerPort,
  ScheduledSlot,
} from "@openride/protocol";

interface SlotRow {
  slot_id: string;
  driver_id: string;
  passenger_id: string;
  quote_id: string;
  request_id: string;
  status: "HELD" | "CONFIRMED" | "CANCELLED" | "EXPIRED";
  start_at_iso: string;
  end_at_iso: string;
  fare_cents: number;
  hold_expires_at_iso: string | null;
  idempotency_key: string | null;
  booking_id: string | null;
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

  constructor(dbPath = ":memory:") {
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

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schedule_slots (
        slot_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        passenger_id TEXT NOT NULL,
        quote_id TEXT NOT NULL UNIQUE,
        request_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('HELD', 'CONFIRMED', 'CANCELLED', 'EXPIRED')),
        start_at_iso TEXT NOT NULL,
        end_at_iso TEXT NOT NULL,
        fare_cents INTEGER NOT NULL CHECK (fare_cents > 0),
        hold_expires_at_iso TEXT,
        idempotency_key TEXT UNIQUE,
        booking_id TEXT UNIQUE,
        created_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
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
    `);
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
        if (existingByQuote.status === "CONFIRMED") {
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

  close(): void {
    this.db.close();
  }
}
