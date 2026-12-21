import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export type RecommendationAuthorRole = "passenger" | "driver";
export type RecommendationModerationStatus = "PENDING" | "APPROVED" | "REJECTED";

export interface RideRecommendationRecord {
  recId: string;
  bookingId: string;
  driverId: string;
  passengerHash: string;
  authorRole: RecommendationAuthorRole;
  targetRole: RecommendationAuthorRole;
  rating: number;
  comment: string;
  status: RecommendationModerationStatus;
  moderatorNote?: string;
  moderatedAtIso?: string;
  createdAtIso: string;
}

export interface PublicAnonymousRecommendation {
  recId: string;
  authorLabel: string;
  rating: number;
  comment: string;
  publishedAtIso: string;
}

export type ExportedRecommendationRecord =
  | {
      recId: string;
      direction: "authored";
      authorRole: RecommendationAuthorRole;
      targetRole: RecommendationAuthorRole;
      rating: number;
      comment: string;
      status: RecommendationModerationStatus;
      createdAtIso: string;
      moderatedAtIso?: string;
    }
  | {
      recId: string;
      direction: "received_approved_anonymous";
      authorLabel: string;
      rating: number;
      comment: string;
      publishedAtIso: string;
    };

export class RecommendationService {
  private readonly db: DatabaseSync;
  private readonly hmacKey?: Buffer;

  constructor(dbPath: string, hmacSecret?: string) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.hmacKey = hmacSecret
      ? Buffer.from(
          crypto.hkdfSync(
            "sha256",
            Buffer.from(hmacSecret, "utf8"),
            Buffer.alloc(0),
            "openride:recommendations-pax-hash:v1",
            32,
          ),
        )
      : undefined;
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`PRAGMA journal_mode = WAL;`);
    this.db.exec(`PRAGMA busy_timeout = 5000;`);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS ride_recommendations (
        rec_id TEXT PRIMARY KEY,
        booking_id TEXT NOT NULL,
        driver_id TEXT NOT NULL,
        passenger_hash TEXT NOT NULL,
        author_role TEXT NOT NULL,
        target_role TEXT NOT NULL,
        rating INTEGER NOT NULL,
        comment TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING',
        moderator_note TEXT,
        moderated_at_iso TEXT,
        created_at_iso TEXT NOT NULL,
        UNIQUE(booking_id, author_role)
      );
      CREATE INDEX IF NOT EXISTS idx_rec_status_time
        ON ride_recommendations (status, created_at_iso DESC);
      CREATE INDEX IF NOT EXISTS idx_rec_driver_status
        ON ride_recommendations (driver_id, target_role, status);
    `);
  }

  private legacyPassengerHash(passengerId: string): string {
    return crypto
      .createHash("sha256")
      .update(`pax-anon:${passengerId}`)
      .digest("hex")
      .slice(0, 24);
  }

  private hashPassengerId(passengerId: string): string {
    if (!this.hmacKey) return this.legacyPassengerHash(passengerId);
    return crypto
      .createHmac("sha256", this.hmacKey)
      .update(`pax-anon:${passengerId}`)
      .digest("hex")
      .slice(0, 24);
  }

  private passengerHashesForLookup(passengerId: string): [string, string] {
    const primary = this.hashPassengerId(passengerId);
    const legacy = this.legacyPassengerHash(passengerId);
    return [primary, legacy];
  }

  submit(input: {
    bookingId: string;
    driverId: string;
    passengerId: string;
    authorRole: RecommendationAuthorRole;
    rating: number;
    comment: string;
    nowIso?: string;
  }): { ok: true; record: RideRecommendationRecord } | { ok: false; code: string; error: string } {
    const rating = Math.round(Number(input.rating));
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return { ok: false, code: "INVALID_RATING", error: "A nota deve ser um inteiro entre 1 e 5." };
    }
    const comment = input.comment.replace(/\r\n/g, "\n").trim().slice(0, 400);
    if (comment.length < 4) {
      return { ok: false, code: "COMMENT_TOO_SHORT", error: "Escreva uma recomendação com pelo menos 4 caracteres." };
    }

    const existing = this.db
      .prepare(`SELECT rec_id FROM ride_recommendations WHERE booking_id = ? AND author_role = ?`)
      .get(input.bookingId, input.authorRole);
    if (existing) {
      return {
        ok: false,
        code: "ALREADY_SUBMITTED",
        error: "Já existe uma recomendação enviada para esta corrida.",
      };
    }

    const recId = `rec_${crypto.randomBytes(8).toString("hex")}`;
    const targetRole: RecommendationAuthorRole = input.authorRole === "passenger" ? "driver" : "passenger";
    const passengerHash = this.hashPassengerId(input.passengerId);
    const createdAtIso = input.nowIso ?? new Date().toISOString();

    // ALWAYS starts as PENDING — never published without admin approval!
    this.db
      .prepare(
        `INSERT INTO ride_recommendations (
          rec_id, booking_id, driver_id, passenger_hash, author_role, target_role,
          rating, comment, status, created_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)`,
      )
      .run(
        recId,
        input.bookingId,
        input.driverId,
        passengerHash,
        input.authorRole,
        targetRole,
        rating,
        comment,
        createdAtIso,
      );

    return {
      ok: true,
      record: {
        recId,
        bookingId: input.bookingId,
        driverId: input.driverId,
        passengerHash,
        authorRole: input.authorRole,
        targetRole,
        rating,
        comment,
        status: "PENDING",
        createdAtIso,
      },
    };
  }

  moderate(input: {
    recId: string;
    decision: "APPROVED" | "REJECTED";
    moderatorNote?: string;
    nowIso?: string;
  }): RideRecommendationRecord | null {
    const nowIso = input.nowIso ?? new Date().toISOString();
    const note = input.moderatorNote?.trim().slice(0, 240) || null;
    const res = this.db
      .prepare(
        `UPDATE ride_recommendations
         SET status = ?, moderator_note = ?, moderated_at_iso = ?
         WHERE rec_id = ?`,
      )
      .run(input.decision, note, nowIso, input.recId);
    if (Number(res.changes) === 0) return null;
    return this.getById(input.recId);
  }

  getById(recId: string): RideRecommendationRecord | null {
    const row = this.db
      .prepare(`SELECT * FROM ride_recommendations WHERE rec_id = ?`)
      .get(recId) as Record<string, unknown> | undefined;
    return row ? this.mapRow(row) : null;
  }

  listForAdmin(status?: RecommendationModerationStatus): RideRecommendationRecord[] {
    const rows = status
      ? (this.db
          .prepare(`SELECT * FROM ride_recommendations WHERE status = ? ORDER BY created_at_iso DESC LIMIT 200`)
          .all(status) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(`SELECT * FROM ride_recommendations ORDER BY CASE status WHEN 'PENDING' THEN 0 ELSE 1 END, created_at_iso DESC LIMIT 200`)
          .all() as Array<Record<string, unknown>>);
    return rows.map((r) => this.mapRow(r));
  }

  listApprovedForDriver(driverId: string): {
    count: number;
    avgRating: number | null;
    items: PublicAnonymousRecommendation[];
  } {
    const rows = this.db
      .prepare(
        `SELECT rec_id, rating, comment, moderated_at_iso, created_at_iso
         FROM ride_recommendations
         WHERE driver_id = ? AND target_role = 'driver' AND status = 'APPROVED'
         ORDER BY COALESCE(moderated_at_iso, created_at_iso) DESC
         LIMIT 50`,
      )
      .all(driverId) as Array<{
      rec_id: string;
      rating: number;
      comment: string;
      moderated_at_iso: string | null;
      created_at_iso: string;
    }>;

    const count = rows.length;
    const avgRating =
      count > 0
        ? Number((rows.reduce((sum, r) => sum + Number(r.rating), 0) / count).toFixed(2))
        : null;
    return {
      count,
      avgRating,
      items: rows.map((r) => ({
        recId: r.rec_id,
        authorLabel: "Passageiro anônimo (corrida verificada)",
        rating: Number(r.rating),
        comment: r.comment,
        publishedAtIso: r.moderated_at_iso ?? r.created_at_iso,
      })),
    };
  }

  listApprovedForPassenger(passengerId: string): {
    count: number;
    avgRating: number | null;
    items: PublicAnonymousRecommendation[];
  } {
    const [primary, legacy] = this.passengerHashesForLookup(passengerId);
    const rows = this.db
      .prepare(
        `SELECT rec_id, rating, comment, moderated_at_iso, created_at_iso
         FROM ride_recommendations
         WHERE (passenger_hash = ? OR passenger_hash = ?) AND target_role = 'passenger' AND status = 'APPROVED'
         ORDER BY COALESCE(moderated_at_iso, created_at_iso) DESC
         LIMIT 50`,
      )
      .all(primary, legacy) as Array<{
      rec_id: string;
      rating: number;
      comment: string;
      moderated_at_iso: string | null;
      created_at_iso: string;
    }>;
    const count = rows.length;
    const avgRating =
      count > 0
        ? Number((rows.reduce((sum, r) => sum + Number(r.rating), 0) / count).toFixed(2))
        : null;
    return {
      count,
      avgRating,
      items: rows.map((r) => ({
        recId: r.rec_id,
        authorLabel: "Motorista anônimo (corrida verificada)",
        rating: Number(r.rating),
        comment: r.comment,
        publishedAtIso: r.moderated_at_iso ?? r.created_at_iso,
      })),
    };
  }

  listByDriverForExport(driverId: string): ExportedRecommendationRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM ride_recommendations
         WHERE driver_id = ?
           AND (author_role = 'driver' OR (target_role = 'driver' AND status = 'APPROVED'))
         ORDER BY created_at_iso DESC LIMIT 500`,
      )
      .all(driverId) as Array<Record<string, unknown>>;
    return rows.map((raw) => {
      const r = this.mapRow(raw);
      if (r.authorRole === "driver") {
        return {
          recId: r.recId,
          direction: "authored",
          authorRole: r.authorRole,
          targetRole: r.targetRole,
          rating: r.rating,
          comment: r.comment,
          status: r.status,
          createdAtIso: r.createdAtIso,
          moderatedAtIso: r.moderatedAtIso,
        };
      }
      return {
        recId: r.recId,
        direction: "received_approved_anonymous",
        authorLabel: "Passageiro anônimo (corrida verificada)",
        rating: r.rating,
        comment: r.comment,
        publishedAtIso: r.moderatedAtIso ?? r.createdAtIso,
      };
    });
  }

  listByPassengerForExport(passengerId: string): ExportedRecommendationRecord[] {
    const [primary, legacy] = this.passengerHashesForLookup(passengerId);
    const rows = this.db
      .prepare(
        `SELECT * FROM ride_recommendations
         WHERE (passenger_hash = ? OR passenger_hash = ?)
           AND (author_role = 'passenger' OR (target_role = 'passenger' AND status = 'APPROVED'))
         ORDER BY created_at_iso DESC LIMIT 500`,
      )
      .all(primary, legacy) as Array<Record<string, unknown>>;
    return rows.map((raw) => {
      const r = this.mapRow(raw);
      if (r.authorRole === "passenger") {
        return {
          recId: r.recId,
          direction: "authored",
          authorRole: r.authorRole,
          targetRole: r.targetRole,
          rating: r.rating,
          comment: r.comment,
          status: r.status,
          createdAtIso: r.createdAtIso,
          moderatedAtIso: r.moderatedAtIso,
        };
      }
      return {
        recId: r.recId,
        direction: "received_approved_anonymous",
        authorLabel: "Motorista anônimo (corrida verificada)",
        rating: r.rating,
        comment: r.comment,
        publishedAtIso: r.moderatedAtIso ?? r.createdAtIso,
      };
    });
  }

  purgeByDriver(driverId: string): number {
    return Number(
      this.db.prepare(`DELETE FROM ride_recommendations WHERE driver_id = ?`).run(driverId).changes,
    );
  }

  purgeByPassenger(passengerId: string): number {
    const [primary, legacy] = this.passengerHashesForLookup(passengerId);
    return Number(
      this.db
        .prepare(`DELETE FROM ride_recommendations WHERE passenger_hash = ? OR passenger_hash = ?`)
        .run(primary, legacy).changes,
    );
  }

  private mapRow(row: Record<string, unknown>): RideRecommendationRecord {
    return {
      recId: String(row.rec_id),
      bookingId: String(row.booking_id),
      driverId: String(row.driver_id),
      passengerHash: String(row.passenger_hash),
      authorRole: String(row.author_role) as RecommendationAuthorRole,
      targetRole: String(row.target_role) as RecommendationAuthorRole,
      rating: Number(row.rating),
      comment: String(row.comment),
      status: String(row.status) as RecommendationModerationStatus,
      moderatorNote: row.moderator_note ? String(row.moderator_note) : undefined,
      moderatedAtIso: row.moderated_at_iso ? String(row.moderated_at_iso) : undefined,
      createdAtIso: String(row.created_at_iso),
    };
  }

  close(): void {
    this.db.close();
  }
}
