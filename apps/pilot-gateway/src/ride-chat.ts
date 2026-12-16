import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export type ChatSenderRole = "driver" | "passenger" | "system";

export interface RideChatMessage {
  messageId: string;
  bookingId: string;
  driverId: string;
  passengerId?: string;
  senderRole: ChatSenderRole;
  senderName: string;
  body: string;
  createdAtIso: string;
}

const MAX_MESSAGES_PER_BOOKING = 200;

export class RideChatService {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`PRAGMA journal_mode = WAL;`);
    this.db.exec(`PRAGMA busy_timeout = 5000;`);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS booking_chat_messages (
        message_id TEXT PRIMARY KEY,
        booking_id TEXT NOT NULL,
        driver_id TEXT NOT NULL,
        passenger_id TEXT,
        sender_role TEXT NOT NULL,
        sender_name TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at_iso TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_chat_booking_time
        ON booking_chat_messages (driver_id, booking_id, created_at_iso);
    `);

    // Idempotent additive migration for passenger_id (LGPD Art. 18 passenger export/erasure)
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const cols = this.db
        .prepare(`PRAGMA table_info(booking_chat_messages)`)
        .all() as Array<{ name: string }>;
      if (!cols.some((c) => c.name === "passenger_id")) {
        this.db.exec(`ALTER TABLE booking_chat_messages ADD COLUMN passenger_id TEXT;`);
      }
      this.db.exec(`
        CREATE INDEX IF NOT EXISTS idx_chat_passenger
          ON booking_chat_messages (passenger_id, created_at_iso);
      `);
      this.db.exec("COMMIT;");
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  postMessage(input: {
    driverId: string;
    bookingId: string;
    passengerId?: string;
    senderRole: ChatSenderRole;
    senderName: string;
    body: string;
    nowIso?: string;
  }): RideChatMessage {
    const cleanBody = input.body.replace(/\r\n/g, "\n").trim().slice(0, 500);
    if (!cleanBody) {
      throw new Error("A mensagem não pode estar vazia.");
    }
    const cleanName = input.senderName.trim().slice(0, 80) || (input.senderRole === "driver" ? "Motorista" : "Passageiro");
    const messageId = `msg_${crypto.randomBytes(8).toString("hex")}`;
    const createdAtIso = input.nowIso ?? new Date().toISOString();

    const countRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM booking_chat_messages WHERE driver_id = ? AND booking_id = ?`)
      .get(input.driverId, input.bookingId) as { cnt: number };
    if (Number(countRow?.cnt ?? 0) >= MAX_MESSAGES_PER_BOOKING) {
      throw new Error("Limite máximo de mensagens atingido para esta corrida.");
    }

    this.db
      .prepare(
        `INSERT INTO booking_chat_messages (
          message_id, booking_id, driver_id, passenger_id, sender_role, sender_name, body, created_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        messageId,
        input.bookingId,
        input.driverId,
        input.passengerId ?? null,
        input.senderRole,
        cleanName,
        cleanBody,
        createdAtIso,
      );

    return {
      messageId,
      bookingId: input.bookingId,
      driverId: input.driverId,
      passengerId: input.passengerId,
      senderRole: input.senderRole,
      senderName: cleanName,
      body: cleanBody,
      createdAtIso,
    };
  }

  /**
   * Returns the latest `limit` messages ordered chronologically (oldest -> newest) so message #101+
   * is never hidden silently behind older history.
   */
  listMessages(driverId: string, bookingId: string, limit = 100): RideChatMessage[] {
    const clamped = Math.max(1, Math.min(200, Math.round(limit)));
    const rows = this.db
      .prepare(
        `SELECT message_id, booking_id, driver_id, passenger_id, sender_role, sender_name, body, created_at_iso
         FROM booking_chat_messages
         WHERE driver_id = ? AND booking_id = ?
         ORDER BY created_at_iso DESC, rowid DESC
         LIMIT ?`,
      )
      .all(driverId, bookingId, clamped) as Array<{
      message_id: string;
      booking_id: string;
      driver_id: string;
      passenger_id: string | null;
      sender_role: string;
      sender_name: string;
      body: string;
      created_at_iso: string;
    }>;

    return rows.reverse().map((r) => ({
      messageId: r.message_id,
      bookingId: r.booking_id,
      driverId: r.driver_id,
      passengerId: r.passenger_id ?? undefined,
      senderRole: r.sender_role as ChatSenderRole,
      senderName: r.sender_name,
      body: r.body,
      createdAtIso: r.created_at_iso,
    }));
  }

  listByDriver(driverId: string, limit = 500): RideChatMessage[] {
    const clamped = Math.max(1, Math.min(2000, Math.round(limit)));
    const rows = this.db
      .prepare(
        `SELECT message_id, booking_id, driver_id, passenger_id, sender_role, sender_name, body, created_at_iso
         FROM booking_chat_messages
         WHERE driver_id = ?
         ORDER BY created_at_iso DESC, rowid DESC
         LIMIT ?`,
      )
      .all(driverId, clamped) as Array<{
      message_id: string;
      booking_id: string;
      driver_id: string;
      passenger_id: string | null;
      sender_role: string;
      sender_name: string;
      body: string;
      created_at_iso: string;
    }>;
    return rows.map((r) => ({
      messageId: r.message_id,
      bookingId: r.booking_id,
      driverId: r.driver_id,
      passengerId: r.passenger_id ?? undefined,
      senderRole: r.sender_role as ChatSenderRole,
      senderName: r.sender_name,
      body: r.body,
      createdAtIso: r.created_at_iso,
    }));
  }

  listByPassenger(passengerId: string, limit = 500): RideChatMessage[] {
    const clamped = Math.max(1, Math.min(2000, Math.round(limit)));
    const rows = this.db
      .prepare(
        `SELECT message_id, booking_id, driver_id, passenger_id, sender_role, sender_name, body, created_at_iso
         FROM booking_chat_messages
         WHERE passenger_id = ?
         ORDER BY created_at_iso DESC, rowid DESC
         LIMIT ?`,
      )
      .all(passengerId, clamped) as Array<{
      message_id: string;
      booking_id: string;
      driver_id: string;
      passenger_id: string | null;
      sender_role: string;
      sender_name: string;
      body: string;
      created_at_iso: string;
    }>;
    return rows.map((r) => ({
      messageId: r.message_id,
      bookingId: r.booking_id,
      driverId: r.driver_id,
      passengerId: r.passenger_id ?? undefined,
      senderRole: r.sender_role as ChatSenderRole,
      senderName: r.sender_name,
      body: r.body,
      createdAtIso: r.created_at_iso,
    }));
  }

  purgeByDriver(driverId: string): number {
    return Number(
      this.db.prepare(`DELETE FROM booking_chat_messages WHERE driver_id = ?`).run(driverId).changes,
    );
  }

  purgeByPassenger(passengerId: string): number {
    return Number(
      this.db
        .prepare(`DELETE FROM booking_chat_messages WHERE passenger_id = ?`)
        .run(passengerId).changes,
    );
  }

  close(): void {
    this.db.close();
  }
}
