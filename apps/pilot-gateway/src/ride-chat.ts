import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export type ChatSenderRole = "driver" | "passenger" | "system";

export interface RideChatMessage {
  messageId: string;
  bookingId: string;
  driverId: string;
  senderRole: ChatSenderRole;
  senderName: string;
  body: string;
  createdAtIso: string;
}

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
        sender_role TEXT NOT NULL,
        sender_name TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at_iso TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_chat_booking_time
        ON booking_chat_messages (driver_id, booking_id, created_at_iso);
    `);
  }

  postMessage(input: {
    driverId: string;
    bookingId: string;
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

    this.db
      .prepare(
        `INSERT INTO booking_chat_messages (
          message_id, booking_id, driver_id, sender_role, sender_name, body, created_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        messageId,
        input.bookingId,
        input.driverId,
        input.senderRole,
        cleanName,
        cleanBody,
        createdAtIso,
      );

    return {
      messageId,
      bookingId: input.bookingId,
      driverId: input.driverId,
      senderRole: input.senderRole,
      senderName: cleanName,
      body: cleanBody,
      createdAtIso,
    };
  }

  listMessages(driverId: string, bookingId: string, limit = 100): RideChatMessage[] {
    const clamped = Math.max(1, Math.min(200, Math.round(limit)));
    const rows = this.db
      .prepare(
        `SELECT message_id, booking_id, driver_id, sender_role, sender_name, body, created_at_iso
         FROM booking_chat_messages
         WHERE driver_id = ? AND booking_id = ?
         ORDER BY created_at_iso ASC
         LIMIT ?`,
      )
      .all(driverId, bookingId, clamped) as Array<{
      message_id: string;
      booking_id: string;
      driver_id: string;
      sender_role: string;
      sender_name: string;
      body: string;
      created_at_iso: string;
    }>;

    return rows.map((r) => ({
      messageId: r.message_id,
      bookingId: r.booking_id,
      driverId: r.driver_id,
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

  close(): void {
    this.db.close();
  }
}
