import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  calculateCancellationRefund,
  type BeginCancellationResult,
  type BlockSlotCommand,
  type BookingLiveTrackingRecord,
  type BookingRouteBreadcrumbRecord,
  type BookingSafetyRecordingRecord,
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
  type MarkPaymentReceivedResult,
  type PassengerBookingCountSummary,
  type PaymentMethod,
  type PaymentSettlementStatus,
  type SafetyRecordingMediaKind,
  type SafetyRecordingRole,
  type SafetyRecordingStatus,
  type SafetyRecordingStorageMode,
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
  payment_confirmed_by_driver_at_iso: string | null;
  payment_confirmed_note: string | null;
  external_payment_id: string | null;
  external_payment_provider: string | null;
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
    paymentConfirmedByDriverAtIso: row.payment_confirmed_by_driver_at_iso ?? undefined,
    paymentConfirmedNote: row.payment_confirmed_note ?? undefined,
    externalPaymentId: row.external_payment_id ?? undefined,
    externalPaymentProvider: row.external_payment_provider ?? undefined,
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
  driver_heading_deg: number | null;
  arrived_pickup_at_iso: string | null;
  boarding_pin_hash: string | null;
  boarding_pin_enc: string | null;
  boarding_pin_verified_at_iso: string | null;
  boarding_pin_failed_attempts: number | null;
  boarding_pin_total_failed_attempts: number | null;
  boarding_pin_locked_until_iso: string | null;
  share_token_hash: string | null;
  share_token_enc: string | null;
  sos_triggered_at_iso: string | null;
  sos_triggered_by: "passenger" | "driver" | null;
  sos_lat: number | null;
  sos_lng: number | null;
  passenger_notes: string | null;
  passenger_contact_enc: string | null;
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
    driverHeadingDeg: row.driver_heading_deg ?? undefined,
    arrivedPickupAtIso: row.arrived_pickup_at_iso ?? undefined,
    boardingPinHash: row.boarding_pin_hash ?? undefined,
    boardingPinEnc: row.boarding_pin_enc ?? undefined,
    boardingPinVerifiedAtIso: row.boarding_pin_verified_at_iso ?? undefined,
    boardingPinFailedAttempts: row.boarding_pin_failed_attempts ?? 0,
    boardingPinTotalFailedAttempts: row.boarding_pin_total_failed_attempts ?? 0,
    boardingPinLockedUntilIso: row.boarding_pin_locked_until_iso ?? undefined,
    shareTokenHash: row.share_token_hash ?? undefined,
    shareTokenEnc: row.share_token_enc ?? undefined,
    sosTriggeredAtIso: row.sos_triggered_at_iso ?? undefined,
    sosTriggeredBy: row.sos_triggered_by ?? undefined,
    sosLat: row.sos_lat ?? undefined,
    sosLng: row.sos_lng ?? undefined,
    passengerNotes: row.passenger_notes ?? undefined,
    passengerContactEnc: row.passenger_contact_enc ?? undefined,
    passengerBoardingConfirmedAtIso: row.passenger_boarding_confirmed_at_iso ?? undefined,
    driverBoardingConfirmedAtIso: row.driver_boarding_confirmed_at_iso ?? undefined,
    terminatedEarlyReason: row.terminated_early_reason ?? undefined,
    terminatedAtLat: row.terminated_at_lat ?? undefined,
    terminatedAtLng: row.terminated_at_lng ?? undefined,
    updatedAtIso: row.updated_at_iso,
  };
}

interface BreadcrumbRow {
  id: number;
  booking_id: string;
  driver_id: string;
  passenger_id: string | null;
  lat: number;
  lng: number;
  speed_kmh: number | null;
  heading_deg: number | null;
  recorded_at_iso: string;
}

function rowToBreadcrumb(row: BreadcrumbRow): BookingRouteBreadcrumbRecord {
  return {
    id: row.id,
    bookingId: row.booking_id,
    driverId: row.driver_id,
    passengerId: row.passenger_id ?? undefined,
    lat: row.lat,
    lng: row.lng,
    speedKmh: row.speed_kmh ?? undefined,
    headingDeg: row.heading_deg ?? undefined,
    recordedAtIso: row.recorded_at_iso,
  };
}

interface SafetyRecordingRow {
  recording_id: string;
  booking_id: string;
  driver_id: string;
  passenger_id: string;
  recorded_by_role: SafetyRecordingRole;
  media_kind: SafetyRecordingMediaKind;
  mime_type: string;
  storage_mode: SafetyRecordingStorageMode;
  status: SafetyRecordingStatus;
  duration_sec: number;
  byte_size: number;
  chunk_count: number;
  manifest_sha256: string | null;
  vault_file_id: string | null;
  drive_file_id: string | null;
  drive_web_url: string | null;
  legal_hold: number;
  started_at_iso: string;
  ended_at_iso: string | null;
  expires_at_iso: string | null;
  purged_at_iso: string | null;
  created_at_iso: string;
  updated_at_iso: string;
}

function rowToSafetyRecording(row: SafetyRecordingRow): BookingSafetyRecordingRecord {
  return {
    recordingId: row.recording_id,
    bookingId: row.booking_id,
    driverId: row.driver_id,
    passengerId: row.passenger_id,
    recordedByRole: row.recorded_by_role,
    mediaKind: row.media_kind,
    mimeType: row.mime_type,
    storageMode: row.storage_mode,
    status: row.status,
    durationSec: row.duration_sec,
    byteSize: row.byte_size,
    chunkCount: row.chunk_count,
    manifestSha256: row.manifest_sha256 ?? undefined,
    vaultFileId: row.vault_file_id ?? undefined,
    driveFileId: row.drive_file_id ?? undefined,
    driveWebUrl: row.drive_web_url ?? undefined,
    legalHold: row.legal_hold === 1,
    startedAtIso: row.started_at_iso,
    endedAtIso: row.ended_at_iso ?? undefined,
    expiresAtIso: row.expires_at_iso ?? undefined,
    purgedAtIso: row.purged_at_iso ?? undefined,
    createdAtIso: row.created_at_iso,
    updatedAtIso: row.updated_at_iso,
  };
}

function haversineMeters(lat1: number, lng1: number, lat2: number, lng2: number): number {
  const R = 6_371_000;
  const toRad = (d: number) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLng = toRad(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) ** 2;
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(Math.max(0, 1 - a)));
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
        live_status TEXT NOT NULL CHECK (live_status IN ('CONFIRMED', 'EN_ROUTE_PICKUP', 'ARRIVED_PICKUP', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED')),
        pickup_lat REAL,
        pickup_lng REAL,
        pickup_label TEXT,
        dropoff_lat REAL,
        dropoff_lng REAL,
        dropoff_label TEXT,
        driver_lat REAL,
        driver_lng REAL,
        driver_speed_kmh REAL,
        driver_heading_deg REAL,
        arrived_pickup_at_iso TEXT,
        boarding_pin_hash TEXT,
        boarding_pin_enc TEXT,
        boarding_pin_verified_at_iso TEXT,
        boarding_pin_failed_attempts INTEGER NOT NULL DEFAULT 0,
        boarding_pin_total_failed_attempts INTEGER NOT NULL DEFAULT 0,
        boarding_pin_locked_until_iso TEXT,
        share_token_hash TEXT,
        share_token_enc TEXT,
        sos_triggered_at_iso TEXT,
        sos_triggered_by TEXT,
        sos_lat REAL,
        sos_lng REAL,
        passenger_notes TEXT,
        passenger_contact_enc TEXT,
        passenger_boarding_confirmed_at_iso TEXT,
        driver_boarding_confirmed_at_iso TEXT,
        terminated_early_reason TEXT,
        terminated_at_lat REAL,
        terminated_at_lng REAL,
        updated_at_iso TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_tracking_driver
        ON booking_live_tracking (driver_id, updated_at_iso);

      CREATE INDEX IF NOT EXISTS idx_settlements_passenger
        ON booking_settlements (passenger_id, booked_at_iso);

      CREATE TABLE IF NOT EXISTS booking_route_breadcrumbs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        booking_id TEXT NOT NULL,
        driver_id TEXT NOT NULL,
        passenger_id TEXT,
        lat REAL NOT NULL,
        lng REAL NOT NULL,
        speed_kmh REAL,
        heading_deg REAL,
        recorded_at_iso TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_breadcrumbs_booking
        ON booking_route_breadcrumbs (driver_id, booking_id, recorded_at_iso);

      CREATE INDEX IF NOT EXISTS idx_breadcrumbs_passenger
        ON booking_route_breadcrumbs (passenger_id);

      CREATE TABLE IF NOT EXISTS booking_safety_recordings (
        recording_id TEXT PRIMARY KEY,
        booking_id TEXT NOT NULL,
        driver_id TEXT NOT NULL,
        passenger_id TEXT NOT NULL,
        recorded_by_role TEXT NOT NULL CHECK (recorded_by_role IN ('passenger', 'driver')),
        media_kind TEXT NOT NULL CHECK (media_kind IN ('audio', 'video', 'external')),
        mime_type TEXT NOT NULL,
        storage_mode TEXT NOT NULL CHECK (storage_mode IN ('local_device', 'emergency_vault', 'google_drive', 'external_seal')),
        status TEXT NOT NULL CHECK (status IN ('RECORDING', 'SEALED', 'UPLOADED_VAULT', 'UPLOADED_DRIVE', 'PURGED')),
        duration_sec INTEGER NOT NULL DEFAULT 0,
        byte_size INTEGER NOT NULL DEFAULT 0,
        chunk_count INTEGER NOT NULL DEFAULT 0,
        manifest_sha256 TEXT,
        vault_file_id TEXT,
        drive_file_id TEXT,
        drive_web_url TEXT,
        legal_hold INTEGER NOT NULL DEFAULT 0,
        started_at_iso TEXT NOT NULL,
        ended_at_iso TEXT,
        expires_at_iso TEXT,
        purged_at_iso TEXT,
        created_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_safety_rec_booking
        ON booking_safety_recordings (driver_id, booking_id, started_at_iso);

      CREATE INDEX IF NOT EXISTS idx_safety_rec_passenger
        ON booking_safety_recordings (passenger_id, started_at_iso);

      CREATE INDEX IF NOT EXISTS idx_safety_rec_driver
        ON booking_safety_recordings (driver_id, started_at_iso);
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
        ["payment_confirmed_by_driver_at_iso", "TEXT"],
        ["payment_confirmed_note", "TEXT"],
        ["external_payment_id", "TEXT"],
        ["external_payment_provider", "TEXT"],
      ];
      for (const [colName, colType] of additiveCols) {
        if (!existingSettlementCols.has(colName)) {
          this.db.exec(`ALTER TABLE booking_settlements ADD COLUMN ${colName} ${colType};`);
        }
      }

      const trackingTableSql = this.db
        .prepare(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'booking_live_tracking'`)
        .get() as { sql?: string } | undefined;
      if (trackingTableSql?.sql && !trackingTableSql.sql.includes("'ARRIVED_PICKUP'")) {
        const existingOldCols = (
          this.db.prepare(`PRAGMA table_info(booking_live_tracking)`).all() as Array<{ name: string }>
        ).map((c) => c.name);
        const newSchemaCols = [
          "booking_id",
          "driver_id",
          "live_status",
          "pickup_lat",
          "pickup_lng",
          "pickup_label",
          "dropoff_lat",
          "dropoff_lng",
          "dropoff_label",
          "driver_lat",
          "driver_lng",
          "driver_speed_kmh",
          "driver_heading_deg",
          "arrived_pickup_at_iso",
          "boarding_pin_hash",
          "boarding_pin_enc",
          "boarding_pin_verified_at_iso",
          "share_token_hash",
          "share_token_enc",
          "sos_triggered_at_iso",
          "sos_triggered_by",
          "sos_lat",
          "sos_lng",
          "passenger_notes",
          "passenger_contact_enc",
          "passenger_boarding_confirmed_at_iso",
          "driver_boarding_confirmed_at_iso",
          "terminated_early_reason",
          "terminated_at_lat",
          "terminated_at_lng",
          "updated_at_iso",
        ];
        const copyCols = existingOldCols.filter((c) => newSchemaCols.includes(c));
        const colCsv = copyCols.join(", ");
        this.db.exec(`
          DROP TABLE IF EXISTS booking_live_tracking_v20;
          CREATE TABLE booking_live_tracking_v20 (
            booking_id TEXT PRIMARY KEY,
            driver_id TEXT NOT NULL,
            live_status TEXT NOT NULL CHECK (live_status IN ('CONFIRMED', 'EN_ROUTE_PICKUP', 'ARRIVED_PICKUP', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED')),
            pickup_lat REAL,
            pickup_lng REAL,
            pickup_label TEXT,
            dropoff_lat REAL,
            dropoff_lng REAL,
            dropoff_label TEXT,
            driver_lat REAL,
            driver_lng REAL,
            driver_speed_kmh REAL,
            driver_heading_deg REAL,
            arrived_pickup_at_iso TEXT,
            boarding_pin_hash TEXT,
            boarding_pin_enc TEXT,
            boarding_pin_verified_at_iso TEXT,
            share_token_hash TEXT,
            share_token_enc TEXT,
            sos_triggered_at_iso TEXT,
            sos_triggered_by TEXT,
            sos_lat REAL,
            sos_lng REAL,
            passenger_notes TEXT,
            passenger_contact_enc TEXT,
            passenger_boarding_confirmed_at_iso TEXT,
            driver_boarding_confirmed_at_iso TEXT,
            terminated_early_reason TEXT,
            terminated_at_lat REAL,
            terminated_at_lng REAL,
            updated_at_iso TEXT NOT NULL
          );
          INSERT INTO booking_live_tracking_v20 (${colCsv}) SELECT ${colCsv} FROM booking_live_tracking;
          DROP TABLE booking_live_tracking;
          ALTER TABLE booking_live_tracking_v20 RENAME TO booking_live_tracking;
          CREATE INDEX IF NOT EXISTS idx_tracking_driver
            ON booking_live_tracking (driver_id, updated_at_iso);
        `);
      }

      const trackingCols = this.db
        .prepare(`PRAGMA table_info(booking_live_tracking)`)
        .all() as Array<{ name: string }>;
      const existingTrackingCols = new Set(trackingCols.map((c) => c.name));
      const additiveTrackingCols: Array<[string, string]> = [
        ["driver_heading_deg", "REAL"],
        ["arrived_pickup_at_iso", "TEXT"],
        ["boarding_pin_hash", "TEXT"],
        ["boarding_pin_enc", "TEXT"],
        ["boarding_pin_verified_at_iso", "TEXT"],
        ["boarding_pin_failed_attempts", "INTEGER NOT NULL DEFAULT 0"],
        ["boarding_pin_total_failed_attempts", "INTEGER NOT NULL DEFAULT 0"],
        ["boarding_pin_locked_until_iso", "TEXT"],
        ["share_token_hash", "TEXT"],
        ["share_token_enc", "TEXT"],
        ["sos_triggered_at_iso", "TEXT"],
        ["sos_triggered_by", "TEXT"],
        ["sos_lat", "REAL"],
        ["sos_lng", "REAL"],
        ["passenger_notes", "TEXT"],
        ["passenger_contact_enc", "TEXT"],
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
      this.db.exec(`
        CREATE UNIQUE INDEX IF NOT EXISTS idx_tracking_share_token
          ON booking_live_tracking (share_token_hash)
          WHERE share_token_hash IS NOT NULL;
      `);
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
      // Reject mismatched amount or non-CONFIRMED bookings
      if (!Number.isSafeInteger(input.paidAmountCents) || row.gross_fare_cents !== input.paidAmountCents) {
        return null;
      }
      if (row.ride_status !== "CONFIRMED") return null;
      // Only Pix payment methods may be settled via /webhooks/pix (prevents cross-method corruption of BYOK/cash/tap bookings!)
      const isPixMethod =
        row.payment_method === "pix_api_prepaid" ||
        row.payment_method === "pix_on_pickup" ||
        row.payment_method === "pix_direct" ||
        row.payment_method === "pix_scheduled";
      if (!isPixMethod) {
        return null;
      }
      if (row.payment_status === "paid_pix_api") {
        // Idempotent replay only if the exact same BCB e2eid is reported
        return row.e2eid === input.endToEndId ? rowToSettlement(row) : null;
      }
      // Strictly allow transitions ONLY from unpaid/pending Pix states
      if (
        row.payment_status !== "pay_on_pickup" &&
        row.payment_status !== "pending_direct_pix"
      ) {
        return null;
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
          existing.payment_status === "paid_pix_api" ||
          existing.payment_status === "captured" ||
          existing.payment_status === "pay_on_pickup_confirmed"
            ? existing.payment_status
            : "confirmed_direct_pix";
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
           SET live_status = 'COMPLETED', passenger_contact_enc = NULL, updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(now, driverId, bookingId);

      return { ok: true, settlement: rowToSettlement(updated) };
    });
  }

  markPaymentReceivedByDriver(
    driverId: string,
    bookingId: string,
    confirmedAtIso: string = new Date().toISOString(),
    note?: string,
  ): MarkPaymentReceivedResult {
    const now = normalizeIso(confirmedAtIso);
    const cleanNote = note ? note.trim().slice(0, 160) : null;
    return this.withImmediateTx<MarkPaymentReceivedResult>(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as SettlementRow | undefined;

      if (!existing) {
        return {
          ok: false,
          code: "BOOKING_NOT_FOUND",
          reason: `Reserva '${bookingId}' não encontrada para este motorista.`,
        };
      }
      if (existing.ride_status === "CANCELLED") {
        return {
          ok: false,
          code: "ALREADY_CANCELLED",
          reason: "Esta reserva foi cancelada e não pode ser marcada como paga.",
        };
      }
      // Security invariant: never allow manual confirmation to overwrite BYOK pre-auth, refunds, voids, or unverified prepaid Pix API!
      if (
        existing.payment_status === "refunding" ||
        existing.payment_status === "refund_pending" ||
        existing.payment_status === "refunded" ||
        existing.payment_status === "voided" ||
        existing.payment_status === "capturing"
      ) {
        return {
          ok: false,
          code: "INVALID_PAYMENT_STATE",
          reason: `Não é possível confirmar pagamento manual no status '${existing.payment_status}'.`,
        };
      }
      if (
        existing.payment_method === "card_preauth_byok" &&
        existing.payment_status !== "captured"
      ) {
        return {
          ok: false,
          code: "INVALID_PAYMENT_STATE",
          reason:
            "Pagamentos por pré-autorização (BYOK) são capturados automaticamente ao validar o PIN no embarque — não podem ser marcados manualmente.",
        };
      }
      if (
        existing.payment_method === "pix_api_prepaid" &&
        existing.payment_status !== "paid_pix_api"
      ) {
        return {
          ok: false,
          code: "INVALID_PAYMENT_STATE",
          reason:
            "Pix antecipado via API bancária só pode ser confirmado pelo webhook autenticado do banco (e2eid).",
        };
      }

      const nextStatus: PaymentSettlementStatus =
        existing.payment_status === "paid_pix_api" || existing.payment_status === "captured"
          ? existing.payment_status
          : "pay_on_pickup_confirmed";

      this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = ?,
               payment_confirmed_by_driver_at_iso = COALESCE(payment_confirmed_by_driver_at_iso, ?),
               payment_confirmed_note = COALESCE(?, payment_confirmed_note),
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(nextStatus, now, cleanNote, now, driverId, bookingId);

      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as unknown as SettlementRow;

      return { ok: true, settlement: rowToSettlement(updated) };
    });
  }

  recordByokPreAuthCreated(input: {
    driverId: string;
    bookingId: string;
    externalPaymentId: string;
    provider: string;
    initialStatus?: "preauth_pending" | "preauth_held";
    nowIso?: string;
  }): BookingSettlementRecord | null {
    const now = normalizeIso(input.nowIso ?? new Date().toISOString());
    const st: PaymentSettlementStatus = input.initialStatus ?? "preauth_pending";
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as SettlementRow | undefined;
      if (!existing || existing.ride_status !== "CONFIRMED") return null;
      if (existing.payment_status === "captured" || existing.payment_status === "voided") {
        return rowToSettlement(existing);
      }
      this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = ?,
               external_payment_id = ?,
               external_payment_provider = ?,
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(st, input.externalPaymentId, input.provider, now, input.driverId, input.bookingId);
      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as unknown as SettlementRow;
      return rowToSettlement(updated);
    });
  }

  recordByokPreAuthHeld(input: {
    driverId: string;
    bookingId: string;
    externalPaymentId: string;
    provider: string;
    nowIso?: string;
  }): BookingSettlementRecord | null {
    const now = normalizeIso(input.nowIso ?? new Date().toISOString());
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as SettlementRow | undefined;
      if (!existing || existing.ride_status !== "CONFIRMED") return null;
      // Strict method guard: BYOK webhook can ONLY transition card_preauth_byok bookings!
      if (existing.payment_method !== "card_preauth_byok") return null;
      if (existing.payment_status === "preauth_held") {
        return existing.external_payment_id === input.externalPaymentId
          ? rowToSettlement(existing)
          : null;
      }
      if (existing.payment_status !== "preauth_pending") {
        return null;
      }
      // Enforce provider binding if already recorded at checkout creation
      if (
        existing.external_payment_provider &&
        existing.external_payment_provider !== input.provider
      ) {
        return null;
      }
      // Enforce externalPaymentId binding: once bound to a Stripe PaymentIntent (pi_*), never allow substituting another ID!
      if (
        existing.external_payment_id &&
        existing.external_payment_id !== input.externalPaymentId
      ) {
        const allowUpgradeFromSession =
          (input.provider === "stripe" && existing.external_payment_id.startsWith("cs_")) ||
          input.provider === "mercadopago";
        if (!allowUpgradeFromSession) {
          return null;
        }
      }
      // Prevent replaying the same externalPaymentId on a different booking
      const conflict = this.db
        .prepare(
          `SELECT booking_id FROM booking_settlements
           WHERE external_payment_id = ? AND booking_id != ?`,
        )
        .get(input.externalPaymentId, input.bookingId) as { booking_id: string } | undefined;
      if (conflict) return null;

      this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = 'preauth_held',
               external_payment_id = ?,
               external_payment_provider = ?,
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ? AND payment_status = 'preauth_pending'`,
        )
        .run(input.externalPaymentId, input.provider, now, input.driverId, input.bookingId);
      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as unknown as SettlementRow;
      return rowToSettlement(updated);
    });
  }

  claimByokPreAuthForCapture(
    driverId: string,
    bookingId: string,
    nowIso: string = new Date().toISOString(),
  ):
    | {
        ok: true;
        externalPaymentId: string;
        provider: string;
        grossFareCents: number;
        settlement: BookingSettlementRecord;
      }
    | { ok: false; reason: string } {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as SettlementRow | undefined;
      if (!existing) return { ok: false, reason: "Reserva não encontrada." };
      if (existing.ride_status === "CANCELLED") {
        return { ok: false, reason: "Captura bloqueada: reserva já foi cancelada." };
      }
      if (existing.payment_method !== "card_preauth_byok") {
        return { ok: false, reason: "Reserva não utiliza pré-autorização BYOK." };
      }
      if (existing.payment_status !== "preauth_held" || !existing.external_payment_id) {
        return {
          ok: false,
          reason: `Captura não aplicável para status atual '${existing.payment_status}'.`,
        };
      }
      // Atomic mutual-exclusion lock: transition preauth_held -> capturing BEFORE awaiting external PSP HTTP!
      const upd = this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = 'capturing',
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ? AND payment_status = 'preauth_held'`,
        )
        .run(now, driverId, bookingId);
      if (Number(upd.changes ?? 0) !== 1) {
        return { ok: false, reason: "Captura já está em andamento ou foi alterada concorrentemente." };
      }
      const locked = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as unknown as SettlementRow;
      return {
        ok: true,
        externalPaymentId: existing.external_payment_id,
        provider: existing.external_payment_provider ?? "stripe",
        grossFareCents: existing.gross_fare_cents,
        settlement: rowToSettlement(locked),
      };
    });
  }

  releaseByokCaptureToHeld(
    driverId: string,
    bookingId: string,
    nowIso: string = new Date().toISOString(),
  ): boolean {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      const upd = this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = 'preauth_held',
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ? AND payment_status = 'capturing'`,
        )
        .run(now, driverId, bookingId);
      return Number(upd.changes ?? 0) === 1;
    });
  }

  completeByokPreAuthTransition(input: {
    driverId: string;
    bookingId: string;
    status: "captured" | "voided" | "refund_pending" | "refunded";
    retainedCents?: number;
    refundedCents?: number;
    note?: string;
    nowIso?: string;
  }): BookingSettlementRecord | null {
    const now = normalizeIso(input.nowIso ?? new Date().toISOString());
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as SettlementRow | undefined;
      if (!existing) return null;
      // Single-terminal invariants: never flip captured <-> voided, never un-refund, never refund completed ride!
      if (
        (existing.payment_status === "captured" && input.status === "voided") ||
        (existing.payment_status === "voided" && input.status === "captured") ||
        (existing.payment_status === "refunded" && input.status !== "refunded") ||
        (existing.ride_status === "COMPLETED" &&
          (input.status === "voided" || input.status === "refunded" || input.status === "refund_pending"))
      ) {
        return null;
      }
      const nextRefunded =
        input.refundedCents !== undefined
          ? input.refundedCents
          : input.status === "voided" || input.status === "refunded"
            ? existing.gross_fare_cents
            : existing.refunded_cents;
      this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = ?,
               refunded_cents = ?,
               refund_note = COALESCE(?, refund_note),
               payment_confirmed_by_driver_at_iso = CASE WHEN ? = 'captured' THEN COALESCE(payment_confirmed_by_driver_at_iso, ?) ELSE payment_confirmed_by_driver_at_iso END,
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(
          input.status,
          nextRefunded,
          input.note ?? null,
          input.status,
          now,
          now,
          input.driverId,
          input.bookingId,
        );
      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as unknown as SettlementRow;
      return rowToSettlement(updated);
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
    driverHeadingDeg?: number;
    arrivedPickupAtIso?: string;
    boardingPinHash?: string;
    boardingPinEnc?: string;
    boardingPinVerifiedAtIso?: string;
    shareTokenHash?: string;
    shareTokenEnc?: string;
    passengerNotes?: string;
    passengerContactEnc?: string;
    updatedAtIso?: string;
  }): BookingLiveTrackingRecord {
    const now = normalizeIso(input.updatedAtIso ?? new Date().toISOString());
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_live_tracking WHERE booking_id = ? AND driver_id = ?`)
        .get(input.bookingId, input.driverId) as unknown as TrackingRow | undefined;

      const driverBoardingAt = input.liveStatus === "IN_PROGRESS" ? now : null;
      const arrivedAt =
        input.arrivedPickupAtIso ?? (input.liveStatus === "ARRIVED_PICKUP" ? now : null);
      if (!existing) {
        this.db
          .prepare(
            `INSERT INTO booking_live_tracking (
              booking_id, driver_id, live_status,
              pickup_lat, pickup_lng, pickup_label,
              dropoff_lat, dropoff_lng, dropoff_label,
              driver_lat, driver_lng, driver_speed_kmh, driver_heading_deg,
              arrived_pickup_at_iso, boarding_pin_hash, boarding_pin_enc, boarding_pin_verified_at_iso,
              share_token_hash, share_token_enc, passenger_notes, passenger_contact_enc,
              driver_boarding_confirmed_at_iso, updated_at_iso
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
            input.driverHeadingDeg ?? null,
            arrivedAt,
            input.boardingPinHash ?? null,
            input.boardingPinEnc ?? null,
            input.boardingPinVerifiedAtIso ?? null,
            input.shareTokenHash ?? null,
            input.shareTokenEnc ?? null,
            input.passengerNotes ?? null,
            input.passengerContactEnc ?? null,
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
                 driver_heading_deg = COALESCE(?, driver_heading_deg),
                 arrived_pickup_at_iso = COALESCE(arrived_pickup_at_iso, ?),
                 boarding_pin_hash = COALESCE(boarding_pin_hash, ?),
                 boarding_pin_enc = COALESCE(boarding_pin_enc, ?),
                 boarding_pin_verified_at_iso = COALESCE(boarding_pin_verified_at_iso, ?),
                 share_token_hash = COALESCE(share_token_hash, ?),
                 share_token_enc = COALESCE(share_token_enc, ?),
                 passenger_notes = COALESCE(?, passenger_notes),
                 passenger_contact_enc = COALESCE(?, passenger_contact_enc),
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
            input.driverHeadingDeg ?? null,
            arrivedAt,
            input.boardingPinHash ?? null,
            input.boardingPinEnc ?? null,
            input.boardingPinVerifiedAtIso ?? null,
            input.shareTokenHash ?? null,
            input.shareTokenEnc ?? null,
            input.passengerNotes ?? null,
            input.passengerContactEnc ?? null,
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
      if (
        !slot ||
        slot.status === "CANCELLED" ||
        slot.status === "EXPIRED" ||
        slot.status === "COMPLETED"
      ) {
        return null;
      }
      const settlement = this.db
        .prepare(`SELECT ride_status FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as { ride_status?: string } | undefined;
      if (settlement?.ride_status === "COMPLETED" || settlement?.ride_status === "CANCELLED") {
        return null;
      }
      const existing = this.db
        .prepare(`SELECT * FROM booking_live_tracking WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as unknown as TrackingRow | undefined;
      if (existing?.live_status === "COMPLETED" || existing?.live_status === "CANCELLED") {
        return null;
      }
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

      // Mutual exclusion with in-flight BYOK card capture (prevents capture/void race!)
      if (settlement.payment_status === "capturing") {
        return {
          ok: false,
          code: "RIDE_ALREADY_STARTED",
          reason:
            "Captura de pré-autorização em andamento no gateway do motorista. Aguarde a conclusão antes de cancelar.",
        };
      }

      const driverEnRoute =
        liveTrack?.live_status === "EN_ROUTE_PICKUP" ||
        liveTrack?.live_status === "ARRIVED_PICKUP";

      const evaluation = calculateCancellationRefund({
        actor: input.actor,
        fareCents: settlement.gross_fare_cents,
        bookedAtIso: settlement.booked_at_iso,
        scheduledAtIso: slot.start_at_iso,
        estimatedEndAtIso: slot.end_at_iso,
        cancelledAtIso: now,
        rideStatus: effectiveRideStatus,
        driverEnRoute,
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
      const wasByokPreAuthHeld =
        settlement.payment_status === "preauth_held" && Boolean(settlement.external_payment_id);
      const wasByokPreAuthPending =
        settlement.payment_status === "preauth_pending" && Boolean(settlement.external_payment_id);
      const needsByokPreAuthRelease = wasByokPreAuthHeld || wasByokPreAuthPending;
      // Passenger protection: if driver cancels AFTER BYOK capture (e.g. mid-ride early stop), refund passenger automatically!
      const needsByokCapturedRefund =
        input.actor === "driver" &&
        settlement.payment_method === "card_preauth_byok" &&
        settlement.payment_status === "captured" &&
        Boolean(settlement.external_payment_id) &&
        evaluation.refundCents > 0;
      // SEC-A4: Official BCB Pix v2 refund id MUST match ^[a-zA-Z0-9]{1,35}$ (no underscores!)
      const refundId =
        needsPixApiRefund || needsByokCapturedRefund
          ? `RF${crypto.createHash("sha256").update(input.bookingId).digest("hex").slice(0, 20).toUpperCase()}`
          : null;
      const nextPaymentStatus: PaymentSettlementStatus =
        needsPixApiRefund || needsByokCapturedRefund
          ? "refunding"
          : settlement.payment_status;

      const effectiveRefundCents =
        needsPixApiRefund || needsByokCapturedRefund
          ? evaluation.refundCents
          : wasByokPreAuthHeld
            ? evaluation.refundCents
            : 0;
      const effectiveRetainedCents =
        needsPixApiRefund || needsByokCapturedRefund
          ? evaluation.retainedCents
          : wasByokPreAuthHeld
            ? evaluation.retainedCents
            : 0;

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
          effectiveRefundCents,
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
           SET live_status = 'CANCELLED', passenger_contact_enc = NULL, updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(now, input.driverId, input.bookingId);

      return {
        ok: true,
        needsPixApiRefund,
        needsByokPreAuthRelease,
        needsByokCapturedRefund,
        externalPaymentId: updated.external_payment_id ?? undefined,
        externalPaymentProvider: updated.external_payment_provider ?? undefined,
        endToEndId: updated.e2eid ?? undefined,
        refundId: refundId ?? undefined,
        refundCents: effectiveRefundCents,
        retainedCents: effectiveRetainedCents,
        refundPercent: evaluation.refundPercent,
        explanation:
          needsPixApiRefund || needsByokPreAuthRelease || needsByokCapturedRefund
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
   * for a driver when deleting their account.
   */
  purgeLiveTrackingByDriver(driverId: string): number {
    return this.withImmediateTx(() => {
      const res = this.db
        .prepare(`DELETE FROM booking_live_tracking WHERE driver_id = ?`)
        .run(driverId);
      return Number(res.changes ?? 0);
    });
  }

  /**
   * LGPD Art. 18 driver ledger erasure: removes consumed payment mandates and schedule slots
   * for the deleted driver, and irreversibly anonymizes `driver_id` + scrubs free-text notes,
   * cancel tokens, and handoff references across `booking_settlements`.
   */
  purgeDriverLedgerData(
    driverId: string,
    nowIso: string = new Date().toISOString(),
  ): {
    anonymizedSettlements: number;
    deletedSlots: number;
    purgedMandates: number;
    clearedHandoffRefs: number;
  } {
    const now = normalizeIso(nowIso);
    const anonDriverId = `anon_drv_${crypto.randomBytes(8).toString("hex")}`;
    return this.withImmediateTx(() => {
      const mandatesRes = this.db
        .prepare(
          `DELETE FROM consumed_mandates
           WHERE idempotency_key IN (
             SELECT idempotency_key FROM schedule_slots
             WHERE driver_id = ? AND idempotency_key IS NOT NULL
           )`,
        )
        .run(driverId);

      const slotsRes = this.db
        .prepare(`DELETE FROM schedule_slots WHERE driver_id = ?`)
        .run(driverId);

      const settlementsRes = this.db
        .prepare(
          `UPDATE booking_settlements
           SET driver_id = ?,
               cancel_token_hash = NULL,
               cancel_reason = NULL,
               refund_note = NULL,
               payment_confirmed_note = NULL,
               via_handoff_from_driver_id = NULL,
               updated_at_iso = ?
           WHERE driver_id = ?`,
        )
        .run(anonDriverId, now, driverId);

      const handoffRes = this.db
        .prepare(
          `UPDATE booking_settlements
           SET via_handoff_from_driver_id = NULL,
               updated_at_iso = ?
           WHERE via_handoff_from_driver_id = ?`,
        )
        .run(now, driverId);

      return {
        anonymizedSettlements: Number(settlementsRes.changes ?? 0),
        deletedSlots: Number(slotsRes.changes ?? 0),
        purgedMandates: Number(mandatesRes.changes ?? 0),
        clearedHandoffRefs: Number(handoffRes.changes ?? 0),
      };
    });
  }

  /**
   * LGPD Art. 18 passenger ledger erasure: scrubs encrypted contacts, notes, PINs, share tokens,
   * and non-SOS address labels from `booking_live_tracking`, removes linked `consumed_mandates`,
   * and irreversibly anonymizes `passenger_id` + notes/tokens across `schedule_slots` and
   * `booking_settlements` (preserving slot cancellation status for the counterpart driver).
   */
  purgePassengerLedgerData(
    passengerId: string,
    nowIso: string = new Date().toISOString(),
  ): {
    scrubbedTrackingRows: number;
    anonymizedSettlements: number;
    anonymizedSlots: number;
    purgedMandates: number;
  } {
    const now = normalizeIso(nowIso);
    const anonPassengerId = `anon_pax_${crypto.randomBytes(8).toString("hex")}`;
    return this.withImmediateTx(() => {
      const trackingRes = this.db
        .prepare(
          `UPDATE booking_live_tracking
           SET passenger_contact_enc = NULL,
               passenger_notes = NULL,
               boarding_pin_enc = NULL,
               boarding_pin_hash = NULL,
               share_token_enc = NULL,
               share_token_hash = NULL,
               pickup_label = CASE WHEN sos_triggered_at_iso IS NULL THEN NULL ELSE pickup_label END,
               dropoff_label = CASE WHEN sos_triggered_at_iso IS NULL THEN NULL ELSE dropoff_label END,
               updated_at_iso = ?
           WHERE booking_id IN (
             SELECT booking_id FROM booking_settlements WHERE passenger_id = ?
             UNION
             SELECT booking_id FROM schedule_slots WHERE passenger_id = ? AND booking_id IS NOT NULL
           )`,
        )
        .run(now, passengerId, passengerId);

      const mandatesRes = this.db
        .prepare(
          `DELETE FROM consumed_mandates
           WHERE idempotency_key IN (
             SELECT idempotency_key FROM schedule_slots
             WHERE passenger_id = ? AND idempotency_key IS NOT NULL
           )`,
        )
        .run(passengerId);

      const slotsRes = this.db
        .prepare(
          `UPDATE schedule_slots
           SET passenger_id = ?,
               idempotency_key = NULL,
               updated_at_iso = ?
           WHERE passenger_id = ?`,
        )
        .run(anonPassengerId, now, passengerId);

      const settlementsRes = this.db
        .prepare(
          `UPDATE booking_settlements
           SET passenger_id = ?,
               cancel_token_hash = NULL,
               cancel_reason = NULL,
               refund_note = NULL,
               payment_confirmed_note = NULL,
               updated_at_iso = ?
           WHERE passenger_id = ?`,
        )
        .run(anonPassengerId, now, passengerId);

      return {
        scrubbedTrackingRows: Number(trackingRes.changes ?? 0),
        anonymizedSettlements: Number(settlementsRes.changes ?? 0),
        anonymizedSlots: Number(slotsRes.changes ?? 0),
        purgedMandates: Number(mandatesRes.changes ?? 0),
      };
    });
  }

  listPassengerSettlements(passengerId: string, limit = 100): BookingSettlementRecord[] {
    const clamped = Math.max(1, Math.min(500, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT * FROM booking_settlements
         WHERE passenger_id = ?
         ORDER BY booked_at_iso DESC
         LIMIT ?`,
      )
      .all(passengerId, clamped) as unknown as SettlementRow[];
    return rows.map(rowToSettlement);
  }

  countPassengerBookings(passengerId: string): PassengerBookingCountSummary {
    const row = this.db
      .prepare(
        `SELECT
           COUNT(*) AS total_bookings,
           SUM(CASE WHEN ride_status = 'COMPLETED' THEN 1 ELSE 0 END) AS completed_rides,
           SUM(CASE WHEN ride_status = 'CANCELLED' THEN 1 ELSE 0 END) AS cancelled_rides,
           SUM(CASE WHEN ride_status = 'CONFIRMED' THEN 1 ELSE 0 END) AS active_bookings
         FROM booking_settlements
         WHERE passenger_id = ?`,
      )
      .get(passengerId) as
      | {
          total_bookings: number | null;
          completed_rides: number | null;
          cancelled_rides: number | null;
          active_bookings: number | null;
        }
      | undefined;
    return {
      totalBookings: Number(row?.total_bookings ?? 0),
      completedRides: Number(row?.completed_rides ?? 0),
      cancelledRides: Number(row?.cancelled_rides ?? 0),
      activeBookings: Number(row?.active_bookings ?? 0),
    };
  }

  hasActiveInProgressRideForPassenger(passengerId: string): boolean {
    const row = this.db
      .prepare(
        `SELECT 1 AS hit
         FROM booking_settlements s
         JOIN booking_live_tracking t
           ON t.booking_id = s.booking_id AND t.driver_id = s.driver_id
         WHERE s.passenger_id = ?
           AND s.ride_status = 'CONFIRMED'
           AND t.live_status IN ('EN_ROUTE_PICKUP', 'ARRIVED_PICKUP', 'IN_PROGRESS')
         LIMIT 1`,
      )
      .get(passengerId);
    return Boolean(row);
  }

  /**
   * RT-P2-6: Atomic BEGIN IMMEDIATE claim transitioning `refund_pending -> refunding`
   * BEFORE awaiting any bank PSP HTTP call so concurrent retry-refund requests cannot race.
   */
  claimRefundRetry(
    driverId: string,
    bookingId: string,
    nowIso: string = new Date().toISOString(),
  ): BookingSettlementRecord | null {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as SettlementRow | undefined;
      if (!existing) return null;
      if (existing.ride_status === "COMPLETED") return null;
      if (
        existing.payment_status !== "refund_pending" ||
        !existing.e2eid ||
        !existing.refund_id ||
        existing.refunded_cents <= 0
      ) {
        return null;
      }

      const upd = this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = 'refunding',
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ? AND payment_status = 'refund_pending'`,
        )
        .run(now, driverId, bookingId);
      if (Number(upd.changes ?? 0) !== 1) return null;

      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as unknown as SettlementRow;
      return rowToSettlement(updated);
    });
  }

  /** Reverts a claimed `refunding` settlement back to `refund_pending` when the bank PSP fails. */
  releaseRefundRetryToPending(
    driverId: string,
    bookingId: string,
    nowIso: string = new Date().toISOString(),
  ): boolean {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      const upd = this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = 'refund_pending',
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ? AND payment_status = 'refunding'`,
        )
        .run(now, driverId, bookingId);
      return Number(upd.changes ?? 0) === 1;
    });
  }

  /** Atomic BEGIN IMMEDIATE claim for retrying a pending BYOK card void/refund (`refund_pending -> refunding`). */
  claimByokRefundRetry(
    driverId: string,
    bookingId: string,
    nowIso: string = new Date().toISOString(),
  ): BookingSettlementRecord | null {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as SettlementRow | undefined;
      if (!existing) return null;
      if (existing.ride_status === "COMPLETED") return null;
      if (
        existing.payment_method !== "card_preauth_byok" ||
        existing.payment_status !== "refund_pending" ||
        !existing.external_payment_id
      ) {
        return null;
      }

      const upd = this.db
        .prepare(
          `UPDATE booking_settlements
           SET payment_status = 'refunding',
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ? AND payment_status = 'refund_pending'`,
        )
        .run(now, driverId, bookingId);
      if (Number(upd.changes ?? 0) !== 1) return null;

      const updated = this.db
        .prepare(`SELECT * FROM booking_settlements WHERE driver_id = ? AND booking_id = ?`)
        .get(driverId, bookingId) as unknown as SettlementRow;
      return rowToSettlement(updated);
    });
  }

  recordFailedBoardingPinAttempt(input: {
    driverId: string;
    bookingId: string;
    nowIso?: string;
    maxAttempts?: number;
    maxLifetimeAttempts?: number;
    lockMinutes?: number;
  }): {
    failedAttempts: number;
    totalFailedAttempts: number;
    lockedUntilIso?: string;
    locked: boolean;
    permanentlyLocked: boolean;
    justTriggeredLockout: boolean;
  } | null {
    const now = normalizeIso(input.nowIso ?? new Date().toISOString());
    const nowMs = Date.parse(now);
    const maxAttempts = Math.max(1, Math.min(20, Math.floor(input.maxAttempts ?? 5)));
    const maxLifetime = Math.max(
      maxAttempts,
      Math.min(50, Math.floor(input.maxLifetimeAttempts ?? 15)),
    );
    const baseLockMinutes = Math.max(1, Math.min(120, Math.floor(input.lockMinutes ?? 15)));
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(
          `SELECT boarding_pin_failed_attempts, boarding_pin_total_failed_attempts, boarding_pin_locked_until_iso
           FROM booking_live_tracking
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .get(input.driverId, input.bookingId) as
        | {
            boarding_pin_failed_attempts: number | null;
            boarding_pin_total_failed_attempts: number | null;
            boarding_pin_locked_until_iso: string | null;
          }
        | undefined;
      if (!existing) return null;

      const prevLockMs = existing.boarding_pin_locked_until_iso
        ? Date.parse(existing.boarding_pin_locked_until_iso)
        : 0;
      const prevCount =
        Number.isFinite(prevLockMs) && prevLockMs > 0 && prevLockMs <= nowMs
          ? 0
          : Number(existing.boarding_pin_failed_attempts ?? 0);
      const prevTotal = Number(existing.boarding_pin_total_failed_attempts ?? 0);
      const nextCount = prevCount + 1;
      const nextTotal = prevTotal + 1;

      // RT-P2-1: Monotonic lifetime cap (15 total) + exponential lockout backoff (15m -> 60m -> permanent lock)
      const permanentlyLocked = nextTotal >= maxLifetime;
      const shouldLock = permanentlyLocked || nextCount >= maxAttempts;
      let lockedUntilIso: string | undefined;
      if (permanentlyLocked) {
        lockedUntilIso = "9999-12-31T23:59:59.999Z";
      } else if (shouldLock) {
        const lockoutTier = Math.max(1, Math.floor(nextTotal / maxAttempts));
        const backoffMinutes = lockoutTier >= 2 ? Math.min(240, baseLockMinutes * 4) : baseLockMinutes;
        lockedUntilIso = new Date(nowMs + backoffMinutes * 60_000).toISOString();
      }

      this.db
        .prepare(
          `UPDATE booking_live_tracking
           SET boarding_pin_failed_attempts = ?,
               boarding_pin_total_failed_attempts = ?,
               boarding_pin_locked_until_iso = ?,
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(nextCount, nextTotal, lockedUntilIso ?? null, now, input.driverId, input.bookingId);

      return {
        failedAttempts: nextCount,
        totalFailedAttempts: nextTotal,
        lockedUntilIso,
        locked: shouldLock,
        permanentlyLocked,
        justTriggeredLockout: shouldLock,
      };
    });
  }

  resetBoardingPinAttempts(
    driverId: string,
    bookingId: string,
    nowIso: string = new Date().toISOString(),
  ): void {
    const now = normalizeIso(nowIso);
    this.withImmediateTx(() => {
      this.db
        .prepare(
          `UPDATE booking_live_tracking
           SET boarding_pin_failed_attempts = 0,
               boarding_pin_locked_until_iso = NULL,
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(now, driverId, bookingId);
    });
  }

  recordSosAlert(input: {
    driverId: string;
    bookingId: string;
    triggeredBy: "passenger" | "driver";
    lat?: number;
    lng?: number;
    nowIso?: string;
  }): BookingLiveTrackingRecord | null {
    const now = normalizeIso(input.nowIso ?? new Date().toISOString());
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
           SET sos_triggered_at_iso = COALESCE(sos_triggered_at_iso, ?),
               sos_triggered_by = COALESCE(sos_triggered_by, ?),
               sos_lat = COALESCE(?, sos_lat),
               sos_lng = COALESCE(?, sos_lng),
               updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .run(now, input.triggeredBy, lat ?? null, lng ?? null, now, input.driverId, input.bookingId);
      const saved = this.db
        .prepare(`SELECT * FROM booking_live_tracking WHERE driver_id = ? AND booking_id = ?`)
        .get(input.driverId, input.bookingId) as unknown as TrackingRow | undefined;
      return saved ? rowToTracking(saved) : null;
    });
  }

  findBookingTrackingByShareTokenHash(
    shareTokenHash: string,
  ): BookingLiveTrackingRecord | undefined {
    const clean = shareTokenHash.trim();
    if (!clean) return undefined;
    const row = this.db
      .prepare(`SELECT * FROM booking_live_tracking WHERE share_token_hash = ? LIMIT 1`)
      .get(clean) as unknown as TrackingRow | undefined;
    return row ? rowToTracking(row) : undefined;
  }

  listActiveConfirmedOrRunningBookings(): Array<{
    slot: ScheduledSlot;
    settlement?: BookingSettlementRecord;
    tracking?: BookingLiveTrackingRecord;
  }> {
    const slots = this.db
      .prepare(
        `SELECT slot_id, driver_id, passenger_id, quote_id, request_id, status,
                start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
                idempotency_key, booking_id
         FROM schedule_slots
         WHERE status = 'CONFIRMED' AND booking_id IS NOT NULL AND passenger_id NOT LIKE 'manual:%'
         ORDER BY start_at_iso ASC
         LIMIT 500`,
      )
      .all() as unknown as SlotRow[];

    return slots.map((s) => {
      const slot = rowToSlot(s);
      const settlement = slot.bookingId
        ? this.getBookingSettlement(slot.driverId, slot.bookingId)
        : undefined;
      const tracking = slot.bookingId
        ? this.getBookingTracking(slot.driverId, slot.bookingId)
        : undefined;
      return { slot, settlement, tracking };
    });
  }

  appendRouteBreadcrumb(input: {
    bookingId: string;
    driverId: string;
    passengerId?: string;
    lat: number;
    lng: number;
    speedKmh?: number;
    headingDeg?: number;
    recordedAtIso?: string;
  }): BookingRouteBreadcrumbRecord | null {
    if (!Number.isFinite(input.lat) || !Number.isFinite(input.lng)) return null;
    const now = normalizeIso(input.recordedAtIso ?? new Date().toISOString());
    return this.withImmediateTx(() => {
      const last = this.db
        .prepare(
          `SELECT * FROM booking_route_breadcrumbs
           WHERE driver_id = ? AND booking_id = ?
           ORDER BY id DESC LIMIT 1`,
        )
        .get(input.driverId, input.bookingId) as BreadcrumbRow | undefined;

      if (last) {
        const dtMs = Date.parse(now) - Date.parse(last.recorded_at_iso);
        const distM = haversineMeters(last.lat, last.lng, input.lat, input.lng);
        if (dtMs < 15_000 && distM < 40) {
          return null;
        }
      }

      const countRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM booking_route_breadcrumbs
           WHERE driver_id = ? AND booking_id = ?`,
        )
        .get(input.driverId, input.bookingId) as { cnt: number };
      if (Number(countRow?.cnt ?? 0) >= 300) {
        return null;
      }

      const res = this.db
        .prepare(
          `INSERT INTO booking_route_breadcrumbs (
            booking_id, driver_id, passenger_id, lat, lng, speed_kmh, heading_deg, recorded_at_iso
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          input.bookingId,
          input.driverId,
          input.passengerId ?? null,
          input.lat,
          input.lng,
          Number.isFinite(input.speedKmh) ? input.speedKmh! : null,
          Number.isFinite(input.headingDeg) ? input.headingDeg! : null,
          now,
        );

      const inserted = this.db
        .prepare(`SELECT * FROM booking_route_breadcrumbs WHERE id = ?`)
        .get(Number(res.lastInsertRowid)) as BreadcrumbRow | undefined;
      return inserted ? rowToBreadcrumb(inserted) : null;
    });
  }

  listRouteBreadcrumbs(
    driverId: string,
    bookingId: string,
    limit = 100,
  ): BookingRouteBreadcrumbRecord[] {
    const clamped = Math.max(1, Math.min(300, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT * FROM (
           SELECT * FROM booking_route_breadcrumbs
           WHERE driver_id = ? AND booking_id = ?
           ORDER BY id DESC
           LIMIT ?
         ) ORDER BY id ASC`,
      )
      .all(driverId, bookingId, clamped) as unknown as BreadcrumbRow[];
    return rows.map(rowToBreadcrumb);
  }

  purgeRouteBreadcrumbsByDriver(driverId: string): number {
    return this.withImmediateTx(() => {
      const res = this.db
        .prepare(`DELETE FROM booking_route_breadcrumbs WHERE driver_id = ?`)
        .run(driverId);
      return Number(res.changes ?? 0);
    });
  }

  purgeRouteBreadcrumbsByPassenger(passengerId: string): number {
    return this.withImmediateTx(() => {
      const res = this.db
        .prepare(`DELETE FROM booking_route_breadcrumbs WHERE passenger_id = ?`)
        .run(passengerId);
      return Number(res.changes ?? 0);
    });
  }

  createSafetyRecording(input: {
    recordingId: string;
    bookingId: string;
    driverId: string;
    passengerId: string;
    recordedByRole: SafetyRecordingRole;
    mediaKind: SafetyRecordingMediaKind;
    mimeType: string;
    storageMode: SafetyRecordingStorageMode;
    status?: SafetyRecordingStatus;
    startedAtIso?: string;
    expiresAtIso?: string;
  }): BookingSafetyRecordingRecord {
    const now = normalizeIso(input.startedAtIso ?? new Date().toISOString());
    const status: SafetyRecordingStatus = input.status ?? "RECORDING";
    return this.withImmediateTx(() => {
      this.db
        .prepare(
          `INSERT INTO booking_safety_recordings (
            recording_id, booking_id, driver_id, passenger_id,
            recorded_by_role, media_kind, mime_type, storage_mode, status,
            duration_sec, byte_size, chunk_count,
            manifest_sha256, vault_file_id, drive_file_id, drive_web_url,
            legal_hold, started_at_iso, ended_at_iso, expires_at_iso, purged_at_iso,
            created_at_iso, updated_at_iso
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, NULL, NULL, NULL, NULL, 0, ?, NULL, ?, NULL, ?, ?)`,
        )
        .run(
          input.recordingId,
          input.bookingId,
          input.driverId,
          input.passengerId,
          input.recordedByRole,
          input.mediaKind,
          input.mimeType.slice(0, 80),
          input.storageMode,
          status,
          now,
          input.expiresAtIso ? normalizeIso(input.expiresAtIso) : null,
          now,
          now,
        );
      const saved = this.db
        .prepare(`SELECT * FROM booking_safety_recordings WHERE recording_id = ?`)
        .get(input.recordingId) as unknown as SafetyRecordingRow;
      return rowToSafetyRecording(saved);
    });
  }

  updateSafetyRecording(input: {
    recordingId: string;
    mimeType?: string;
    status?: SafetyRecordingStatus;
    storageMode?: SafetyRecordingStorageMode;
    durationSec?: number;
    byteSize?: number;
    chunkCount?: number;
    manifestSha256?: string;
    vaultFileId?: string | null;
    driveFileId?: string | null;
    driveWebUrl?: string | null;
    legalHold?: boolean;
    endedAtIso?: string;
    expiresAtIso?: string;
    purgedAtIso?: string;
    adminReleaseLegalHold?: boolean;
    nowIso?: string;
  }): BookingSafetyRecordingRecord | null {
    const now = normalizeIso(input.nowIso ?? new Date().toISOString());
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM booking_safety_recordings WHERE recording_id = ?`)
        .get(input.recordingId) as unknown as SafetyRecordingRow | undefined;
      if (!existing) return null;

      // RT-P1-2: Enforce forensic immutability at the database layer when legal_hold is active.
      if (existing.legal_hold === 1 && !input.adminReleaseLegalHold) {
        if (input.status === "PURGED") {
          throw new Error("LEGAL_HOLD_IMMUTABLE: cannot purge a recording under active legal hold.");
        }
        if (
          existing.vault_file_id &&
          input.vaultFileId !== undefined &&
          input.vaultFileId !== existing.vault_file_id
        ) {
          throw new Error(
            "LEGAL_HOLD_IMMUTABLE: cannot replace or clear vault_file_id under active legal hold.",
          );
        }
        if (
          existing.manifest_sha256 &&
          input.manifestSha256 !== undefined &&
          input.manifestSha256 !== existing.manifest_sha256
        ) {
          throw new Error(
            "LEGAL_HOLD_IMMUTABLE: cannot overwrite manifest_sha256 under active legal hold.",
          );
        }
      }

      const nextVaultId =
        input.vaultFileId === undefined ? existing.vault_file_id : input.vaultFileId;
      const nextDriveId =
        input.driveFileId === undefined ? existing.drive_file_id : input.driveFileId;
      const nextDriveUrl =
        input.driveWebUrl === undefined ? existing.drive_web_url : input.driveWebUrl;
      const nextLegalHold =
        input.legalHold === undefined ? existing.legal_hold : input.legalHold ? 1 : 0;
      const nextMimeType =
        typeof input.mimeType === "string" && input.mimeType.trim().length > 0
          ? input.mimeType.trim().slice(0, 80)
          : existing.mime_type;

      this.db
        .prepare(
          `UPDATE booking_safety_recordings
           SET mime_type = ?,
               status = ?,
               storage_mode = ?,
               duration_sec = ?,
               byte_size = ?,
               chunk_count = ?,
               manifest_sha256 = ?,
               vault_file_id = ?,
               drive_file_id = ?,
               drive_web_url = ?,
               legal_hold = ?,
               ended_at_iso = ?,
               expires_at_iso = ?,
               purged_at_iso = ?,
               updated_at_iso = ?
           WHERE recording_id = ?`,
        )
        .run(
          nextMimeType,
          input.status ?? existing.status,
          input.storageMode ?? existing.storage_mode,
          input.durationSec ?? existing.duration_sec,
          input.byteSize ?? existing.byte_size,
          input.chunkCount ?? existing.chunk_count,
          input.manifestSha256 ?? existing.manifest_sha256,
          nextVaultId,
          nextDriveId,
          nextDriveUrl,
          nextLegalHold,
          input.endedAtIso ? normalizeIso(input.endedAtIso) : existing.ended_at_iso,
          input.expiresAtIso ? normalizeIso(input.expiresAtIso) : existing.expires_at_iso,
          input.purgedAtIso ? normalizeIso(input.purgedAtIso) : existing.purged_at_iso,
          now,
          input.recordingId,
        );
      const saved = this.db
        .prepare(`SELECT * FROM booking_safety_recordings WHERE recording_id = ?`)
        .get(input.recordingId) as unknown as SafetyRecordingRow;
      return rowToSafetyRecording(saved);
    });
  }

  getSafetyRecording(recordingId: string): BookingSafetyRecordingRecord | undefined {
    const row = this.db
      .prepare(`SELECT * FROM booking_safety_recordings WHERE recording_id = ?`)
      .get(recordingId) as unknown as SafetyRecordingRow | undefined;
    return row ? rowToSafetyRecording(row) : undefined;
  }

  listSafetyRecordingsForBooking(
    driverId: string,
    bookingId: string,
  ): BookingSafetyRecordingRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM booking_safety_recordings
         WHERE driver_id = ? AND booking_id = ?
         ORDER BY started_at_iso DESC`,
      )
      .all(driverId, bookingId) as unknown as SafetyRecordingRow[];
    return rows.map(rowToSafetyRecording);
  }

  listSafetyRecordingsByPassenger(
    passengerId: string,
    limit = 100,
  ): BookingSafetyRecordingRecord[] {
    const clamped = Math.max(1, Math.min(500, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT * FROM booking_safety_recordings
         WHERE passenger_id = ? AND recorded_by_role = 'passenger'
         ORDER BY started_at_iso DESC
         LIMIT ?`,
      )
      .all(passengerId, clamped) as unknown as SafetyRecordingRow[];
    return rows.map(rowToSafetyRecording);
  }

  listSafetyRecordingsByDriver(
    driverId: string,
    limit = 100,
  ): BookingSafetyRecordingRecord[] {
    const clamped = Math.max(1, Math.min(500, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT * FROM booking_safety_recordings
         WHERE driver_id = ? AND recorded_by_role = 'driver'
         ORDER BY started_at_iso DESC
         LIMIT ?`,
      )
      .all(driverId, clamped) as unknown as SafetyRecordingRow[];
    return rows.map(rowToSafetyRecording);
  }

  setLegalHoldOnBookingRecordings(
    driverId: string,
    bookingId: string,
    nowIso: string = new Date().toISOString(),
  ): number {
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      const res = this.db
        .prepare(
          `UPDATE booking_safety_recordings
           SET legal_hold = 1, updated_at_iso = ?
           WHERE driver_id = ? AND booking_id = ? AND status != 'PURGED'`,
        )
        .run(now, driverId, bookingId);
      return Number(res.changes ?? 0);
    });
  }

  releaseLegalHoldOnSafetyRecording(
    recordingId: string,
    nowIso: string = new Date().toISOString(),
  ): BookingSafetyRecordingRecord | null {
    return this.updateSafetyRecording({
      recordingId,
      legalHold: false,
      adminReleaseLegalHold: true,
      nowIso,
    });
  }

  sumSafetyRecordingBytesSince(
    role: SafetyRecordingRole,
    actorId: string,
    sinceIso: string,
  ): number {
    const since = normalizeIso(sinceIso);
    const col = role === "passenger" ? "passenger_id" : "driver_id";
    const row = this.db
      .prepare(
        `SELECT COALESCE(SUM(byte_size), 0) AS total_bytes
         FROM booking_safety_recordings
         WHERE recorded_by_role = ?
           AND ${col} = ?
           AND vault_file_id IS NOT NULL
           AND updated_at_iso >= ?`,
      )
      .get(role, actorId, since) as { total_bytes?: number } | undefined;
    return Number(row?.total_bytes ?? 0);
  }

  listLegalHoldVaultFileIds(): Set<string> {
    const rows = this.db
      .prepare(
        `SELECT vault_file_id FROM booking_safety_recordings
         WHERE legal_hold = 1 AND vault_file_id IS NOT NULL`,
      )
      .all() as Array<{ vault_file_id: string }>;
    return new Set(rows.map((r) => r.vault_file_id));
  }

  reconcilePurgedSafetyVaultFiles(
    vaultFileIds: string[],
    nowIso: string = new Date().toISOString(),
  ): number {
    if (vaultFileIds.length === 0) return 0;
    const now = normalizeIso(nowIso);
    return this.withImmediateTx(() => {
      let count = 0;
      const stmt = this.db.prepare(
        `UPDATE booking_safety_recordings
         SET status = CASE WHEN drive_file_id IS NOT NULL THEN 'UPLOADED_DRIVE' ELSE 'PURGED' END,
             vault_file_id = NULL,
             purged_at_iso = CASE WHEN drive_file_id IS NOT NULL THEN purged_at_iso ELSE ? END,
             updated_at_iso = ?
         WHERE vault_file_id = ? AND legal_hold = 0`,
      );
      for (const fileId of vaultFileIds) {
        const res = stmt.run(now, now, fileId);
        count += Number(res.changes ?? 0);
      }
      return count;
    });
  }

  purgeSafetyRecordingsByPassenger(passengerId: string): {
    deletedRows: number;
    vaultFileIds: string[];
  } {
    return this.withImmediateTx(() => {
      const rows = this.db
        .prepare(
          `SELECT vault_file_id FROM booking_safety_recordings
           WHERE passenger_id = ? AND recorded_by_role = 'passenger' AND legal_hold = 0 AND vault_file_id IS NOT NULL`,
        )
        .all(passengerId) as Array<{ vault_file_id: string }>;
      const res = this.db
        .prepare(
          `DELETE FROM booking_safety_recordings
           WHERE passenger_id = ? AND recorded_by_role = 'passenger' AND legal_hold = 0`,
        )
        .run(passengerId);
      return {
        deletedRows: Number(res.changes ?? 0),
        vaultFileIds: rows.map((r) => r.vault_file_id),
      };
    });
  }

  purgeSafetyRecordingsByDriver(driverId: string): {
    deletedRows: number;
    vaultFileIds: string[];
  } {
    return this.withImmediateTx(() => {
      const rows = this.db
        .prepare(
          `SELECT vault_file_id FROM booking_safety_recordings
           WHERE driver_id = ? AND recorded_by_role = 'driver' AND legal_hold = 0 AND vault_file_id IS NOT NULL`,
        )
        .all(driverId) as Array<{ vault_file_id: string }>;
      const res = this.db
        .prepare(
          `DELETE FROM booking_safety_recordings
           WHERE driver_id = ? AND recorded_by_role = 'driver' AND legal_hold = 0`,
        )
        .run(driverId);
      return {
        deletedRows: Number(res.changes ?? 0),
        vaultFileIds: rows.map((r) => r.vault_file_id),
      };
    });
  }

  /**
   * P3 (LGPD GPS breadcrumb retention): Purges stale route breadcrumbs older than
   * `guestMaxAgeDays` (default 30d) for anonymous `guest_*` bookings and `defaultMaxAgeDays` (default 90d) overall.
   */
  purgeOldRouteBreadcrumbs(
    nowMs: number = Date.now(),
    guestMaxAgeDays = 30,
    defaultMaxAgeDays = 90,
  ): number {
    const guestCutoffIso = new Date(nowMs - Math.max(1, guestMaxAgeDays) * 86_400_000).toISOString();
    const generalCutoffIso = new Date(nowMs - Math.max(1, defaultMaxAgeDays) * 86_400_000).toISOString();
    return this.withImmediateTx(() => {
      const r1 = this.db
        .prepare(
          `DELETE FROM booking_route_breadcrumbs
           WHERE (passenger_id IS NULL OR passenger_id LIKE 'guest_%')
             AND recorded_at_iso < ?`,
        )
        .run(guestCutoffIso);
      const r2 = this.db
        .prepare(
          `DELETE FROM booking_route_breadcrumbs
           WHERE recorded_at_iso < ?`,
        )
        .run(generalCutoffIso);
      return Number(r1.changes ?? 0) + Number(r2.changes ?? 0);
    });
  }

  close(): void {
    this.db.close();
  }
}
