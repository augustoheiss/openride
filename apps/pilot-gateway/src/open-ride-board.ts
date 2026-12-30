import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  matchesServiceRoleFilter,
  type ServiceRole,
  type VehicleClass,
} from "@openride/protocol";
import { sanitizeVehicleFeatures, type VehicleFeatureCode } from "./vehicle-catalog.js";

export type OpenRideRequestStatus = "OPEN" | "CLAIMED" | "DECLINED" | "CANCELLED" | "EXPIRED";

export type OpenRideVisibility = "open" | "direct_only" | "trusted_network";

export type OpenRideDispatchPhase =
  | "dispatching"
  | "priority_window"
  | "awaiting_drivers"
  | "no_drivers_nearby"
  | "matched"
  | "declined"
  | "cancelled"
  | "expired";

export interface OpenRideDispatchSummary {
  phase: OpenRideDispatchPhase;
  eligibleDriversCount: number;
  notifiedDriversCount: number;
  declinedDriversCount: number;
  awaitingDriversCount: number;
  priorityWindowActive: boolean;
  priorityUntilIso?: string;
  dispatchedAtIso?: string;
}

export type AlertDeliveryChannel = "whatsapp" | "email" | "live_central";

export type OpenRideAlertAnchorSource =
  | "active_ride_dropoff"
  | "live_gps"
  | "custom_center"
  | "base_location";

export interface OpenRideAlertLogEntry {
  requestId: string;
  driverId: string;
  channel: AlertDeliveryChannel;
  anchorSource: OpenRideAlertAnchorSource;
  distanceKm: number;
  provider: string;
  deliveryStatus: "pending" | "sent" | "failed" | "skipped_disabled";
  externalId?: string;
  errorMessage?: string;
  sentAtIso: string;
}

export interface OpenRidePoint {
  lat: number;
  lng: number;
  zoneLabel: string;
}

export interface OpenRideRequestPublic {
  requestId: string;
  passengerId: string;
  passengerName: string;
  hasContact: boolean;
  pickup: OpenRidePoint;
  dropoff: OpenRidePoint;
  estimatedDistanceKm: number;
  estimatedDurationMin: number;
  scheduledAtIso: string;
  estimatedEndAtIso: string;
  minPriceCents: number;
  maxPriceCents: number;
  notes?: string;
  visibility?: OpenRideVisibility;
  targetDriverId?: string;
  targetDriverDisplayName?: string;
  referenceDriverId?: string;
  allowedDriverIds?: string[];
  priorityUntilIso?: string;
  preferredVehicleClass?: VehicleClass;
  preferredVehicleModel?: string;
  preferredFeatures?: VehicleFeatureCode[];
  allowOtherVehiclesInRadius?: boolean;
  serviceRole?: ServiceRole;
  rolePayload?: Record<string, unknown>;
  passengerRequestedRidesCount?: number;
  declinedReason?: string;
  status: OpenRideRequestStatus;
  claimedByDriverId?: string;
  claimedByDisplayName?: string;
  claimedFareCents?: number;
  bookingId?: string;
  dispatchSummary?: OpenRideDispatchSummary;
  createdAtIso: string;
  expiresAtIso: string;
  updatedAtIso: string;
}

export interface CreateOpenRideRequestInput {
  passengerId: string;
  passengerName: string;
  passengerContact?: string;
  pickup: OpenRidePoint;
  dropoff: OpenRidePoint;
  estimatedDistanceKm: number;
  estimatedDurationMin: number;
  scheduledAtIso: string;
  estimatedEndAtIso: string;
  minPriceCents: number;
  maxPriceCents: number;
  notes?: string;
  visibility?: OpenRideVisibility;
  targetDriverId?: string;
  targetDriverDisplayName?: string;
  referenceDriverId?: string;
  allowedDriverIds?: string[];
  priorityWindowSeconds?: number;
  preferredVehicleClass?: VehicleClass;
  preferredVehicleModel?: string;
  preferredFeatures?: VehicleFeatureCode[];
  allowOtherVehiclesInRadius?: boolean;
  serviceRole?: ServiceRole;
  rolePayload?: Record<string, unknown>;
  passengerRequestedRidesCount?: number;
}

export type CreateOpenRideRequestResult =
  | { ok: true; request: OpenRideRequestPublic; passengerToken: string }
  | { ok: false; code: "INVALID_RANGE" | "TOO_MANY_OPEN_REQUESTS"; reason: string };

export type BeginOpenClaimResult =
  | { ok: true; request: OpenRideRequestPublic; passengerContact?: string }
  | {
      ok: false;
      code:
        | "NOT_FOUND"
        | "ALREADY_CLOSED"
        | "PRICE_OUT_OF_RANGE"
        | "FORBIDDEN_DIRECT_TARGET"
        | "ROLE_MISMATCH";
      reason: string;
    };

export type DeclineDirectRequestResult =
  | { ok: true; request: OpenRideRequestPublic }
  | {
      ok: false;
      code: "NOT_FOUND" | "FORBIDDEN_DIRECT_TARGET" | "ALREADY_CLOSED";
      reason: string;
    };

export type HandoffOpenRequestResult =
  | { ok: true; request: OpenRideRequestPublic }
  | {
      ok: false;
      code: "NOT_FOUND" | "FORBIDDEN_DIRECT_TARGET" | "ALREADY_CLOSED" | "SAME_DRIVER";
      reason: string;
    };

export type PromoteOpenRequestResult =
  | { ok: true; request: OpenRideRequestPublic }
  | {
      ok: false;
      code:
        | "NOT_FOUND"
        | "UNAUTHORIZED"
        | "ALREADY_OPEN"
        | "ALREADY_CLOSED"
        | "TOO_MANY_OPEN_REQUESTS";
      reason: string;
    };

export type CancelOpenRequestResult =
  | { ok: true; request: OpenRideRequestPublic }
  | {
      ok: false;
      code: "NOT_FOUND" | "UNAUTHORIZED" | "ALREADY_CLOSED";
      reason: string;
    };

interface OpenRequestRow {
  request_id: string;
  passenger_id: string;
  passenger_name: string;
  passenger_contact_enc: string | null;
  passenger_token_hash: string;
  pickup_lat: number;
  pickup_lng: number;
  pickup_label: string;
  dropoff_lat: number;
  dropoff_lng: number;
  dropoff_label: string;
  estimated_distance_km: number;
  estimated_duration_min: number;
  scheduled_at_iso: string;
  estimated_end_at_iso: string;
  min_price_cents: number;
  max_price_cents: number;
  notes: string | null;
  visibility: OpenRideVisibility | null;
  target_driver_id: string | null;
  target_driver_display_name: string | null;
  reference_driver_id: string | null;
  allowed_driver_ids_json: string | null;
  priority_until_iso: string | null;
  preferred_vehicle_class: VehicleClass | null;
  preferred_vehicle_model: string | null;
  preferred_features_json: string | null;
  allow_other_vehicles_in_radius: number | null;
  service_role: string | null;
  role_payload_json: string | null;
  passenger_requested_rides_count: number | null;
  declined_reason: string | null;
  status: OpenRideRequestStatus;
  claimed_by_driver_id: string | null;
  claimed_by_display_name: string | null;
  claimed_fare_cents: number | null;
  booking_id: string | null;
  claimed_payload_json: string | null;
  eligible_drivers_count?: number | null;
  notified_drivers_count?: number | null;
  dispatched_at_iso?: string | null;
  created_at_iso: string;
  expires_at_iso: string;
  updated_at_iso: string;
}

const ENC_PREFIX = "enc:v1:";
const MIN_OPEN_PRICE_CENTS = 500;
const MAX_OPEN_PRICE_CENTS = 500_000;
const MAX_OPEN_REQUESTS_PER_PASSENGER = 3;

function hashToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

function tokenMatchesHash(rawToken: string, storedHashHex: string): boolean {
  if (!rawToken) return false;
  const candidate = Buffer.from(hashToken(rawToken), "hex");
  const expected = Buffer.from(storedHashHex, "hex");
  if (candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

function deriveContactKey(secret: string): Buffer {
  return crypto.createHash("sha256").update(secret).digest();
}

function encryptContact(plain: string, key: Buffer): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plain, "utf-8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENC_PREFIX}${iv.toString("base64url")}:${tag.toString("base64url")}:${encrypted.toString("base64url")}`;
}

function decryptContact(stored: string | null, key: Buffer): string | undefined {
  if (!stored) return undefined;
  if (!stored.startsWith(ENC_PREFIX)) return stored;
  const parts = stored.slice(ENC_PREFIX.length).split(":");
  if (parts.length !== 3) return undefined;
  try {
    const iv = Buffer.from(parts[0]!, "base64url");
    const tag = Buffer.from(parts[1]!, "base64url");
    const ciphertext = Buffer.from(parts[2]!, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf-8");
  } catch {
    return undefined;
  }
}

function parseAllowedDriverIds(json: string | null | undefined): string[] | undefined {
  if (!json) return undefined;
  try {
    const parsed = JSON.parse(json);
    if (!Array.isArray(parsed)) return undefined;
    const clean = parsed.map((x) => String(x ?? "").trim()).filter(Boolean);
    return clean.length > 0 ? [...new Set(clean)] : undefined;
  } catch {
    return undefined;
  }
}

function parsePreferredFeatures(json: string | null | undefined): VehicleFeatureCode[] | undefined {
  if (!json) return undefined;
  try {
    const clean = sanitizeVehicleFeatures(JSON.parse(json));
    return clean.length > 0 ? clean : undefined;
  } catch {
    return undefined;
  }
}

function rowToPublic(row: OpenRequestRow): OpenRideRequestPublic {
  const visibility: OpenRideVisibility =
    row.visibility === "direct_only" || row.visibility === "trusted_network"
      ? row.visibility
      : "open";
  const allowedDriverIds = parseAllowedDriverIds(row.allowed_driver_ids_json);
  const preferredFeatures = parsePreferredFeatures(row.preferred_features_json);
  return {
    requestId: row.request_id,
    passengerId: row.passenger_id,
    passengerName: row.passenger_name,
    hasContact: Boolean(row.passenger_contact_enc),
    pickup: {
      lat: row.pickup_lat,
      lng: row.pickup_lng,
      zoneLabel: row.pickup_label,
    },
    dropoff: {
      lat: row.dropoff_lat,
      lng: row.dropoff_lng,
      zoneLabel: row.dropoff_label,
    },
    estimatedDistanceKm: row.estimated_distance_km,
    estimatedDurationMin: row.estimated_duration_min,
    scheduledAtIso: row.scheduled_at_iso,
    estimatedEndAtIso: row.estimated_end_at_iso,
    minPriceCents: row.min_price_cents,
    maxPriceCents: row.max_price_cents,
    notes: row.notes ?? undefined,
    visibility,
    targetDriverId: row.target_driver_id ?? undefined,
    targetDriverDisplayName: row.target_driver_display_name ?? undefined,
    referenceDriverId: row.reference_driver_id ?? undefined,
    allowedDriverIds,
    priorityUntilIso: row.priority_until_iso ?? undefined,
    preferredVehicleClass: row.preferred_vehicle_class ?? undefined,
    preferredVehicleModel: row.preferred_vehicle_model ?? undefined,
    preferredFeatures,
    allowOtherVehiclesInRadius:
      row.allow_other_vehicles_in_radius === null || row.allow_other_vehicles_in_radius === undefined
        ? true
        : row.allow_other_vehicles_in_radius !== 0,
    serviceRole: (row.service_role || "mobility.passenger.private") as ServiceRole,
    rolePayload: (() => {
      if (!row.role_payload_json) return undefined;
      try {
        const parsed = JSON.parse(row.role_payload_json);
        return parsed && typeof parsed === "object" && !Array.isArray(parsed)
          ? (parsed as Record<string, unknown>)
          : undefined;
      } catch {
        return undefined;
      }
    })(),
    passengerRequestedRidesCount: Number(row.passenger_requested_rides_count ?? 0),
    declinedReason: row.declined_reason ?? undefined,
    status: row.status,
    claimedByDriverId: row.claimed_by_driver_id ?? undefined,
    claimedByDisplayName: row.claimed_by_display_name ?? undefined,
    claimedFareCents: row.claimed_fare_cents ?? undefined,
    bookingId: row.booking_id ?? undefined,
    dispatchSummary: buildDefaultDispatchSummaryFromRow(row),
    createdAtIso: row.created_at_iso,
    expiresAtIso: row.expires_at_iso,
    updatedAtIso: row.updated_at_iso,
  };
}

function buildDefaultDispatchSummaryFromRow(
  row: OpenRequestRow,
  declinedDriversCount = 0,
  nowMs: number = Date.now(),
): OpenRideDispatchSummary {
  const eligible = Math.max(0, Number(row.eligible_drivers_count ?? 0));
  const notified = Math.max(0, Number(row.notified_drivers_count ?? 0));
  const dispatchedAtIso = row.dispatched_at_iso ?? undefined;
  const priorityUntilIso = row.priority_until_iso ?? undefined;
  const priorityWindowActive =
    row.status === "OPEN" &&
    Boolean(priorityUntilIso) &&
    Number.isFinite(Date.parse(priorityUntilIso!)) &&
    Date.parse(priorityUntilIso!) > nowMs;

  if (row.status === "CLAIMED") {
    return {
      phase: "matched",
      eligibleDriversCount: Math.max(eligible, 1),
      notifiedDriversCount: Math.max(notified, 1),
      declinedDriversCount,
      awaitingDriversCount: 0,
      priorityWindowActive: false,
      priorityUntilIso,
      dispatchedAtIso,
    };
  }
  if (row.status === "DECLINED") {
    return {
      phase: "declined",
      eligibleDriversCount: Math.max(eligible, 1),
      notifiedDriversCount: Math.max(notified, 1),
      declinedDriversCount: Math.max(declinedDriversCount, 1),
      awaitingDriversCount: 0,
      priorityWindowActive: false,
      priorityUntilIso,
      dispatchedAtIso,
    };
  }
  if (row.status === "CANCELLED") {
    return {
      phase: "cancelled",
      eligibleDriversCount: eligible,
      notifiedDriversCount: notified,
      declinedDriversCount,
      awaitingDriversCount: 0,
      priorityWindowActive: false,
      priorityUntilIso,
      dispatchedAtIso,
    };
  }
  if (row.status === "EXPIRED") {
    return {
      phase: "expired",
      eligibleDriversCount: eligible,
      notifiedDriversCount: notified,
      declinedDriversCount,
      awaitingDriversCount: 0,
      priorityWindowActive: false,
      priorityUntilIso,
      dispatchedAtIso,
    };
  }

  const isDirectOnly = row.visibility === "direct_only" && Boolean(row.target_driver_id);
  const basePool = isDirectOnly ? 1 : priorityWindowActive && row.target_driver_id ? 1 : Math.max(eligible, notified);
  const awaiting = isDirectOnly ? 1 : Math.max(0, basePool - declinedDriversCount);
  const phase: OpenRideDispatchSummary["phase"] = priorityWindowActive
    ? "priority_window"
    : !dispatchedAtIso && basePool > 0
      ? "dispatching"
      : awaiting > 0
        ? "awaiting_drivers"
        : !dispatchedAtIso
          ? "dispatching"
          : "no_drivers_nearby";

  return {
    phase,
    eligibleDriversCount: isDirectOnly ? 1 : eligible,
    notifiedDriversCount: notified,
    declinedDriversCount,
    awaitingDriversCount: awaiting,
    priorityWindowActive,
    priorityUntilIso,
    dispatchedAtIso,
  };
}

export class OpenRideBoardService {
  private readonly db: DatabaseSync;
  private readonly contactKey: Buffer;

  constructor(dbFilePath: string, contactEncryptionSecret: string) {
    fs.mkdirSync(path.dirname(dbFilePath), { recursive: true });
    this.db = new DatabaseSync(dbFilePath);
    this.contactKey = deriveContactKey(contactEncryptionSecret);

    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS open_ride_requests (
        request_id TEXT PRIMARY KEY,
        passenger_id TEXT NOT NULL,
        passenger_name TEXT NOT NULL,
        passenger_contact_enc TEXT,
        passenger_token_hash TEXT NOT NULL,
        pickup_lat REAL NOT NULL,
        pickup_lng REAL NOT NULL,
        pickup_label TEXT NOT NULL,
        dropoff_lat REAL NOT NULL,
        dropoff_lng REAL NOT NULL,
        dropoff_label TEXT NOT NULL,
        estimated_distance_km REAL NOT NULL,
        estimated_duration_min INTEGER NOT NULL,
        scheduled_at_iso TEXT NOT NULL,
        estimated_end_at_iso TEXT NOT NULL,
        min_price_cents INTEGER NOT NULL,
        max_price_cents INTEGER NOT NULL,
        notes TEXT,
        visibility TEXT NOT NULL DEFAULT 'open' CHECK(visibility IN ('open', 'direct_only', 'trusted_network')),
        target_driver_id TEXT,
        target_driver_display_name TEXT,
        reference_driver_id TEXT,
        allowed_driver_ids_json TEXT,
        priority_until_iso TEXT,
        preferred_vehicle_class TEXT,
        preferred_vehicle_model TEXT,
        preferred_features_json TEXT,
        allow_other_vehicles_in_radius INTEGER NOT NULL DEFAULT 1,
        passenger_requested_rides_count INTEGER NOT NULL DEFAULT 0,
        declined_reason TEXT,
        status TEXT NOT NULL CHECK(status IN ('OPEN', 'CLAIMED', 'DECLINED', 'CANCELLED', 'EXPIRED')),
        claimed_by_driver_id TEXT,
        claimed_by_display_name TEXT,
        claimed_fare_cents INTEGER,
        booking_id TEXT,
        claimed_payload_json TEXT,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_open_requests_status_exp
        ON open_ride_requests (status, expires_at_iso);
      CREATE INDEX IF NOT EXISTS idx_open_requests_passenger
        ON open_ride_requests (passenger_id, status);
      CREATE INDEX IF NOT EXISTS idx_open_requests_driver_booking
        ON open_ride_requests (claimed_by_driver_id, booking_id);

      CREATE TABLE IF NOT EXISTS open_request_alert_log (
        request_id TEXT NOT NULL,
        driver_id TEXT NOT NULL,
        channel TEXT NOT NULL DEFAULT 'whatsapp',
        anchor_source TEXT NOT NULL,
        distance_km REAL NOT NULL,
        provider TEXT NOT NULL,
        delivery_status TEXT NOT NULL,
        external_id TEXT,
        error_message TEXT,
        sent_at_iso TEXT NOT NULL,
        PRIMARY KEY (request_id, driver_id, channel)
      );

      CREATE INDEX IF NOT EXISTS idx_open_alert_log_driver_sent
        ON open_request_alert_log (driver_id, sent_at_iso);
    `);

    // Wave 9.2 + Wave 10 idempotent migration: upgrade pre-Wave-10 open_ride_requests to support
    // direct_only + trusted_network + DECLINED + referenced quote + vehicle preferences
    const reqTableSql = this.db
      .prepare(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'open_ride_requests'`)
      .get() as { sql?: string } | undefined;
    const reqCols = this.db
      .prepare(`PRAGMA table_info(open_ride_requests)`)
      .all() as Array<{ name: string }>;
    const reqColNames = new Set(reqCols.map((c) => c.name));
    if (
      (reqTableSql?.sql &&
        (!reqTableSql.sql.includes("'DECLINED'") || !reqTableSql.sql.includes("'trusted_network'"))) ||
      !reqColNames.has("target_driver_id") ||
      !reqColNames.has("allowed_driver_ids_json")
    ) {
      const hasV9Cols = reqColNames.has("target_driver_id");
      const hasV10Cols = reqColNames.has("allowed_driver_ids_json");
      this.withImmediateTx(() => {
        this.db.exec(`
          CREATE TABLE open_ride_requests_v10 (
            request_id TEXT PRIMARY KEY,
            passenger_id TEXT NOT NULL,
            passenger_name TEXT NOT NULL,
            passenger_contact_enc TEXT,
            passenger_token_hash TEXT NOT NULL,
            pickup_lat REAL NOT NULL,
            pickup_lng REAL NOT NULL,
            pickup_label TEXT NOT NULL,
            dropoff_lat REAL NOT NULL,
            dropoff_lng REAL NOT NULL,
            dropoff_label TEXT NOT NULL,
            estimated_distance_km REAL NOT NULL,
            estimated_duration_min INTEGER NOT NULL,
            scheduled_at_iso TEXT NOT NULL,
            estimated_end_at_iso TEXT NOT NULL,
            min_price_cents INTEGER NOT NULL,
            max_price_cents INTEGER NOT NULL,
            notes TEXT,
            visibility TEXT NOT NULL DEFAULT 'open' CHECK(visibility IN ('open', 'direct_only', 'trusted_network')),
            target_driver_id TEXT,
            target_driver_display_name TEXT,
            reference_driver_id TEXT,
            allowed_driver_ids_json TEXT,
            priority_until_iso TEXT,
            preferred_vehicle_class TEXT,
            preferred_vehicle_model TEXT,
            preferred_features_json TEXT,
            allow_other_vehicles_in_radius INTEGER NOT NULL DEFAULT 1,
            passenger_requested_rides_count INTEGER NOT NULL DEFAULT 0,
            declined_reason TEXT,
            status TEXT NOT NULL CHECK(status IN ('OPEN', 'CLAIMED', 'DECLINED', 'CANCELLED', 'EXPIRED')),
            claimed_by_driver_id TEXT,
            claimed_by_display_name TEXT,
            claimed_fare_cents INTEGER,
            booking_id TEXT,
            claimed_payload_json TEXT,
            created_at_iso TEXT NOT NULL,
            expires_at_iso TEXT NOT NULL,
            updated_at_iso TEXT NOT NULL
          );
          INSERT INTO open_ride_requests_v10 (
            request_id, passenger_id, passenger_name, passenger_contact_enc, passenger_token_hash,
            pickup_lat, pickup_lng, pickup_label, dropoff_lat, dropoff_lng, dropoff_label,
            estimated_distance_km, estimated_duration_min, scheduled_at_iso, estimated_end_at_iso,
            min_price_cents, max_price_cents, notes, visibility, target_driver_id,
            target_driver_display_name, reference_driver_id, allowed_driver_ids_json, priority_until_iso,
            preferred_vehicle_class, preferred_vehicle_model, preferred_features_json,
            allow_other_vehicles_in_radius, passenger_requested_rides_count, declined_reason, status,
            claimed_by_driver_id, claimed_by_display_name, claimed_fare_cents, booking_id,
            claimed_payload_json, created_at_iso, expires_at_iso, updated_at_iso
          )
          SELECT
            request_id, passenger_id, passenger_name, passenger_contact_enc, passenger_token_hash,
            pickup_lat, pickup_lng, pickup_label, dropoff_lat, dropoff_lng, dropoff_label,
            estimated_distance_km, estimated_duration_min, scheduled_at_iso, estimated_end_at_iso,
            min_price_cents, max_price_cents, notes,
            ${hasV9Cols ? "visibility" : "'open'"},
            ${hasV9Cols ? "target_driver_id" : "NULL"},
            ${hasV9Cols ? "target_driver_display_name" : "NULL"},
            ${hasV10Cols ? "reference_driver_id" : "NULL"},
            ${hasV10Cols ? "allowed_driver_ids_json" : "NULL"},
            ${hasV10Cols ? "priority_until_iso" : "NULL"},
            ${hasV10Cols ? "preferred_vehicle_class" : "NULL"},
            ${hasV10Cols ? "preferred_vehicle_model" : "NULL"},
            ${hasV10Cols ? "preferred_features_json" : "NULL"},
            ${hasV10Cols ? "allow_other_vehicles_in_radius" : "1"},
            ${hasV10Cols ? "passenger_requested_rides_count" : "0"},
            ${hasV9Cols ? "declined_reason" : "NULL"},
            status,
            claimed_by_driver_id, claimed_by_display_name, claimed_fare_cents, booking_id,
            claimed_payload_json, created_at_iso, expires_at_iso, updated_at_iso
          FROM open_ride_requests;
          DROP TABLE open_ride_requests;
          ALTER TABLE open_ride_requests_v10 RENAME TO open_ride_requests;
          CREATE INDEX IF NOT EXISTS idx_open_requests_status_exp
            ON open_ride_requests (status, expires_at_iso);
          CREATE INDEX IF NOT EXISTS idx_open_requests_passenger
            ON open_ride_requests (passenger_id, status);
          CREATE INDEX IF NOT EXISTS idx_open_requests_driver_booking
            ON open_ride_requests (claimed_by_driver_id, booking_id);
        `);
      });
    }

    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_open_requests_target_driver
        ON open_ride_requests (target_driver_id, status);
    `);

    const alertLogCols = this.db
      .prepare(`PRAGMA table_info(open_request_alert_log)`)
      .all() as Array<{ name: string }>;
    if (!alertLogCols.some((c) => c.name === "channel")) {
      this.withImmediateTx(() => {
        this.db.exec(`
          ALTER TABLE open_request_alert_log RENAME TO open_request_alert_log_v1;
          CREATE TABLE open_request_alert_log (
            request_id TEXT NOT NULL,
            driver_id TEXT NOT NULL,
            channel TEXT NOT NULL DEFAULT 'whatsapp',
            anchor_source TEXT NOT NULL,
            distance_km REAL NOT NULL,
            provider TEXT NOT NULL,
            delivery_status TEXT NOT NULL,
            external_id TEXT,
            error_message TEXT,
            sent_at_iso TEXT NOT NULL,
            PRIMARY KEY (request_id, driver_id, channel)
          );
          INSERT INTO open_request_alert_log (
            request_id, driver_id, channel, anchor_source, distance_km, provider,
            delivery_status, external_id, error_message, sent_at_iso
          )
          SELECT
            request_id, driver_id, 'whatsapp', anchor_source, distance_km, provider,
            delivery_status, external_id, error_message, sent_at_iso
          FROM open_request_alert_log_v1;
          DROP TABLE open_request_alert_log_v1;
          CREATE INDEX IF NOT EXISTS idx_open_alert_log_driver_sent
            ON open_request_alert_log (driver_id, sent_at_iso);
        `);
      });
    }

    // Wave 16B idempotent migration: add service_role & role_payload_json to open_ride_requests
    const latestCols = this.db
      .prepare(`PRAGMA table_info(open_ride_requests)`)
      .all() as Array<{ name: string }>;
    const latestColNames = new Set(latestCols.map((c) => c.name));
    if (!latestColNames.has("service_role")) {
      this.db.exec(
        `ALTER TABLE open_ride_requests ADD COLUMN service_role TEXT NOT NULL DEFAULT 'mobility.passenger.private';`,
      );
    }
    if (!latestColNames.has("role_payload_json")) {
      this.db.exec(`ALTER TABLE open_ride_requests ADD COLUMN role_payload_json TEXT;`);
    }
    if (!latestColNames.has("eligible_drivers_count")) {
      this.db.exec(
        `ALTER TABLE open_ride_requests ADD COLUMN eligible_drivers_count INTEGER NOT NULL DEFAULT 0;`,
      );
    }
    if (!latestColNames.has("notified_drivers_count")) {
      this.db.exec(
        `ALTER TABLE open_ride_requests ADD COLUMN notified_drivers_count INTEGER NOT NULL DEFAULT 0;`,
      );
    }
    if (!latestColNames.has("dispatched_at_iso")) {
      this.db.exec(`ALTER TABLE open_ride_requests ADD COLUMN dispatched_at_iso TEXT;`);
    }
    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_open_requests_service_role ON open_ride_requests (service_role, status);

      CREATE TABLE IF NOT EXISTS open_request_driver_responses (
        request_id TEXT NOT NULL,
        driver_id TEXT NOT NULL,
        response TEXT NOT NULL CHECK(response IN ('declined')),
        reason TEXT,
        responded_at_iso TEXT NOT NULL,
        PRIMARY KEY (request_id, driver_id)
      );

      CREATE INDEX IF NOT EXISTS idx_open_req_responses_driver
        ON open_request_driver_responses (driver_id, request_id);
    `);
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
        // SQLite may have already rolled back
      }
      throw err;
    }
  }

  private expireStale(nowIso: string): void {
    this.db
      .prepare(
        `UPDATE open_ride_requests
         SET status = 'EXPIRED', updated_at_iso = ?
         WHERE status IN ('OPEN', 'DECLINED') AND expires_at_iso <= ?`,
      )
      .run(nowIso, nowIso);
    // Reap orphaned half-claims (process crashed or settlement threw between beginClaim and finalizeClaim)
    const staleClaimCutoffIso = new Date(Date.parse(nowIso) - 60_000).toISOString();
    this.db
      .prepare(
        `UPDATE open_ride_requests
         SET status = 'OPEN',
             claimed_by_driver_id = NULL,
             claimed_by_display_name = NULL,
             claimed_fare_cents = NULL,
             booking_id = NULL,
             claimed_payload_json = NULL,
             updated_at_iso = ?
         WHERE status = 'CLAIMED'
           AND booking_id IS NULL
           AND updated_at_iso <= ?`,
      )
      .run(nowIso, staleClaimCutoffIso);
  }

  createRequest(
    input: CreateOpenRideRequestInput,
    nowIso: string = new Date().toISOString(),
  ): CreateOpenRideRequestResult {
    const now = new Date(nowIso).toISOString();
    const nowMs = Date.parse(now);
    const scheduledMs = Date.parse(input.scheduledAtIso);

    if (
      !Number.isSafeInteger(input.minPriceCents) ||
      !Number.isSafeInteger(input.maxPriceCents) ||
      input.minPriceCents < MIN_OPEN_PRICE_CENTS ||
      input.maxPriceCents < input.minPriceCents ||
      input.maxPriceCents > MAX_OPEN_PRICE_CENTS
    ) {
      return {
        ok: false,
        code: "INVALID_RANGE",
        reason: "Informe uma faixa de preço válida (mínimo R$ 5,00, máximo >= mínimo e até R$ 5.000,00).",
      };
    }

    const scheduledIso = new Date(scheduledMs).toISOString();
    const estimatedEndIso = new Date(input.estimatedEndAtIso).toISOString();
    const minExpMs = nowMs + 30 * 60_000;
    const schedExpMs = scheduledMs + 15 * 60_000;
    const maxExpMs = nowMs + 7 * 24 * 3_600_000;
    const expiresAtIso = new Date(Math.min(maxExpMs, Math.max(minExpMs, schedExpMs))).toISOString();

    const cleanContact = input.passengerContact?.trim() || undefined;
    const contactEnc = cleanContact ? encryptContact(cleanContact, this.contactKey) : null;
    const cleanNotes = input.notes?.trim() || null;

    const requestId = `orq_${crypto.randomBytes(6).toString("hex")}`;
    const passengerToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashToken(passengerToken);

    return this.withImmediateTx<CreateOpenRideRequestResult>(() => {
      this.expireStale(now);

      const activeRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM open_ride_requests
           WHERE passenger_id = ? AND status = 'OPEN'`,
        )
        .get(input.passengerId) as { cnt: number };

      if (activeRow.cnt >= MAX_OPEN_REQUESTS_PER_PASSENGER) {
        return {
          ok: false,
          code: "TOO_MANY_OPEN_REQUESTS",
          reason: `Limite de ${MAX_OPEN_REQUESTS_PER_PASSENGER} pedidos abertos simultâneos atingido. Cancele um pedido antes de abrir outro.`,
        };
      }

      const rawTargetDriverId = input.targetDriverId?.trim() || null;
      const cleanAllowed = Array.isArray(input.allowedDriverIds)
        ? [...new Set(input.allowedDriverIds.map((x) => x.trim()).filter(Boolean))]
        : [];
      if (rawTargetDriverId && input.visibility === "trusted_network" && !cleanAllowed.includes(rawTargetDriverId)) {
        cleanAllowed.unshift(rawTargetDriverId);
      }

      const visibility: OpenRideVisibility =
        input.visibility === "direct_only" && rawTargetDriverId
          ? "direct_only"
          : input.visibility === "trusted_network" && cleanAllowed.length > 0
            ? "trusted_network"
            : "open";
      const targetDriverId =
        visibility === "direct_only" || rawTargetDriverId ? rawTargetDriverId : null;
      const targetDriverDisplayName =
        targetDriverId ? input.targetDriverDisplayName?.trim() || null : null;
      const referenceDriverId = input.referenceDriverId?.trim() || (targetDriverId ?? null);
      const allowedDriverIdsJson =
        visibility === "trusted_network" ? JSON.stringify(cleanAllowed) : null;
      const prioritySec =
        visibility !== "direct_only" &&
        targetDriverId &&
        typeof input.priorityWindowSeconds === "number" &&
        input.priorityWindowSeconds > 0
          ? Math.min(600, Math.round(input.priorityWindowSeconds))
          : 0;
      const priorityUntilIso =
        prioritySec > 0 ? new Date(nowMs + prioritySec * 1000).toISOString() : null;
      const cleanPrefClass = input.preferredVehicleClass ?? null;
      const cleanPrefModel = input.preferredVehicleModel?.trim().slice(0, 60) || null;
      const cleanPrefFeatures = sanitizeVehicleFeatures(input.preferredFeatures);
      const cleanPrefFeaturesJson =
        cleanPrefFeatures.length > 0 ? JSON.stringify(cleanPrefFeatures) : null;
      const allowOtherInRadius = input.allowOtherVehiclesInRadius === false ? 0 : 1;
      const serviceRole: ServiceRole = input.serviceRole ?? "mobility.passenger.private";
      const rolePayloadJson =
        input.rolePayload && Object.keys(input.rolePayload).length > 0
          ? JSON.stringify(input.rolePayload)
          : null;

      const prevCountRow = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM open_ride_requests WHERE passenger_id = ?`)
        .get(input.passengerId) as { cnt: number } | undefined;
      const requestedRidesCount = Math.max(
        Number(prevCountRow?.cnt ?? 0) + 1,
        Number(input.passengerRequestedRidesCount ?? 0),
      );

      this.db
        .prepare(
          `INSERT INTO open_ride_requests (
            request_id, passenger_id, passenger_name, passenger_contact_enc, passenger_token_hash,
            pickup_lat, pickup_lng, pickup_label, dropoff_lat, dropoff_lng, dropoff_label,
            estimated_distance_km, estimated_duration_min, scheduled_at_iso, estimated_end_at_iso,
            min_price_cents, max_price_cents, notes, visibility, target_driver_id,
            target_driver_display_name, reference_driver_id, allowed_driver_ids_json, priority_until_iso,
            preferred_vehicle_class, preferred_vehicle_model, preferred_features_json,
            allow_other_vehicles_in_radius, service_role, role_payload_json, passenger_requested_rides_count,
            declined_reason, status,
            claimed_by_driver_id, claimed_by_display_name, claimed_fare_cents, booking_id, claimed_payload_json,
            created_at_iso, expires_at_iso, updated_at_iso
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'OPEN', NULL, NULL, NULL, NULL, NULL, ?, ?, ?)`,
        )
        .run(
          requestId,
          input.passengerId,
          input.passengerName.trim(),
          contactEnc,
          tokenHash,
          input.pickup.lat,
          input.pickup.lng,
          input.pickup.zoneLabel.trim().slice(0, 120),
          input.dropoff.lat,
          input.dropoff.lng,
          input.dropoff.zoneLabel.trim().slice(0, 120),
          input.estimatedDistanceKm,
          input.estimatedDurationMin,
          scheduledIso,
          estimatedEndIso,
          input.minPriceCents,
          input.maxPriceCents,
          cleanNotes,
          visibility,
          targetDriverId,
          targetDriverDisplayName,
          referenceDriverId,
          allowedDriverIdsJson,
          priorityUntilIso,
          cleanPrefClass,
          cleanPrefModel,
          cleanPrefFeaturesJson,
          allowOtherInRadius,
          serviceRole,
          rolePayloadJson,
          requestedRidesCount,
          now,
          expiresAtIso,
          now,
        );

      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as unknown as OpenRequestRow;

      return {
        ok: true,
        request: rowToPublic(row),
        passengerToken,
      };
    });
  }

  countRequestsByPassenger(passengerId: string): number {
    const row = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM open_ride_requests WHERE passenger_id = ?`)
      .get(passengerId) as { cnt: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  listOpenRequests(nowIso: string = new Date().toISOString()): OpenRideRequestPublic[] {
    const now = new Date(nowIso).toISOString();
    return this.withImmediateTx(() => {
      this.expireStale(now);
      const rows = this.db
        .prepare(
          `SELECT * FROM open_ride_requests
           WHERE status = 'OPEN'
             AND visibility = 'open'
             AND (priority_until_iso IS NULL OR priority_until_iso <= ?)
           ORDER BY created_at_iso DESC
           LIMIT 100`,
        )
        .all(now) as unknown as OpenRequestRow[];
      return rows.map(rowToPublic);
    });
  }

  /**
   * Lists open board requests PLUS trusted_network & direct_only proposals eligible for `driverId`.
   * Respects priority_until_iso windows so invited driver gets exclusive first-dibs before peers/open board.
   */
  listOpenRequestsForDriver(
    driverId: string,
    nowIso: string = new Date().toISOString(),
    driverRoles?: ReadonlyArray<string>,
  ): OpenRideRequestPublic[] {
    const now = new Date(nowIso).toISOString();
    return this.withImmediateTx(() => {
      this.expireStale(now);
      const rows = this.db
        .prepare(
          `SELECT * FROM open_ride_requests
           WHERE status = 'OPEN'
           ORDER BY created_at_iso DESC
           LIMIT 200`,
        )
        .all() as unknown as OpenRequestRow[];

      const declinedRows = this.db
        .prepare(`SELECT request_id FROM open_request_driver_responses WHERE driver_id = ?`)
        .all(driverId) as Array<{ request_id: string }>;
      const declinedRequestIds = new Set(declinedRows.map((r) => r.request_id));

      const visible: OpenRideRequestPublic[] = [];
      for (const row of rows) {
        if (declinedRequestIds.has(row.request_id)) continue;
        const pub = rowToPublic(row);
        if (driverRoles && driverRoles.length > 0) {
          const reqRole = pub.serviceRole ?? "mobility.passenger.private";
          if (!matchesServiceRoleFilter(driverRoles, reqRole)) {
            continue;
          }
        }
        const inPriorityForOther =
          Boolean(pub.priorityUntilIso && pub.priorityUntilIso > now) &&
          Boolean(pub.targetDriverId) &&
          pub.targetDriverId !== driverId;
        if (inPriorityForOther) continue;

        if (pub.visibility === "direct_only") {
          if (pub.targetDriverId === driverId) visible.push(pub);
        } else if (pub.visibility === "trusted_network") {
          const allowed = pub.allowedDriverIds ?? [];
          if (allowed.includes(driverId) || pub.targetDriverId === driverId) {
            visible.push(pub);
          }
        } else {
          visible.push(pub);
        }
      }

      visible.sort((a, b) => {
        const rank = (v?: OpenRideVisibility) =>
          v === "direct_only" ? 0 : v === "trusted_network" ? 1 : 2;
        const rDiff = rank(a.visibility) - rank(b.visibility);
        if (rDiff !== 0) return rDiff;
        return Date.parse(b.createdAtIso) - Date.parse(a.createdAtIso);
      });
      return visible.slice(0, 100);
    });
  }

  getRequestForPassenger(
    requestId: string,
    passengerToken: string,
    nowIso: string = new Date().toISOString(),
    authenticatedPassengerId?: string,
  ):
    | null
    | { authorized: false }
    | { authorized: true; request: OpenRideRequestPublic; confirmedBooking?: unknown } {
    const now = new Date(nowIso).toISOString();
    return this.withImmediateTx(() => {
      this.expireStale(now);
      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as OpenRequestRow | undefined;
      if (!row) return null;
      const isOwnerBySession =
        Boolean(authenticatedPassengerId) && row.passenger_id === authenticatedPassengerId;
      if (!isOwnerBySession && !tokenMatchesHash(passengerToken, row.passenger_token_hash)) {
        return { authorized: false as const };
      }
      let confirmedBooking: unknown;
      if (row.status === "CLAIMED" && row.claimed_payload_json) {
        try {
          confirmedBooking = JSON.parse(row.claimed_payload_json);
        } catch {
          confirmedBooking = undefined;
        }
      }
      const declinedCntRow = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM open_request_driver_responses WHERE request_id = ?`)
        .get(requestId) as { cnt: number } | undefined;
      const pub = rowToPublic(row);
      pub.dispatchSummary = buildDefaultDispatchSummaryFromRow(
        row,
        Number(declinedCntRow?.cnt ?? 0),
        Date.parse(now),
      );
      return {
        authorized: true as const,
        request: pub,
        confirmedBooking,
      };
    });
  }

  cancelByPassenger(
    requestId: string,
    passengerToken: string,
    nowIso: string = new Date().toISOString(),
    authenticatedPassengerId?: string,
  ): CancelOpenRequestResult {
    const now = new Date(nowIso).toISOString();
    return this.withImmediateTx<CancelOpenRequestResult>(() => {
      this.expireStale(now);
      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as OpenRequestRow | undefined;
      if (!row) {
        return { ok: false, code: "NOT_FOUND", reason: "Pedido aberto não encontrado." };
      }
      const isOwnerBySession =
        Boolean(authenticatedPassengerId) && row.passenger_id === authenticatedPassengerId;
      if (!isOwnerBySession && !tokenMatchesHash(passengerToken, row.passenger_token_hash)) {
        return { ok: false, code: "UNAUTHORIZED", reason: "Token de acompanhamento inválido." };
      }
      if (row.status !== "OPEN" && row.status !== "DECLINED") {
        return {
          ok: false,
          code: "ALREADY_CLOSED",
          reason:
            row.status === "CLAIMED"
              ? "Este pedido já foi aceito por um motorista. Use o cancelamento da corrida confirmada."
              : `Este pedido não está mais aberto (${row.status}).`,
        };
      }

      this.db
        .prepare(
          `UPDATE open_ride_requests
           SET status = 'CANCELLED', updated_at_iso = ?
           WHERE request_id = ? AND status IN ('OPEN', 'DECLINED')`,
        )
        .run(now, requestId);

      const updated = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as unknown as OpenRequestRow;
      return { ok: true, request: rowToPublic(updated) };
    });
  }

  getRequestPassengerId(requestId: string): string | null {
    const row = this.db
      .prepare(`SELECT passenger_id FROM open_ride_requests WHERE request_id = ?`)
      .get(requestId) as { passenger_id?: string } | undefined;
    return row?.passenger_id ?? null;
  }

  beginClaim(
    requestId: string,
    driverId: string,
    acceptedFareCents: number,
    nowIso: string = new Date().toISOString(),
    driverRoles?: ReadonlyArray<string>,
  ): BeginOpenClaimResult {
    const now = new Date(nowIso).toISOString();
    return this.withImmediateTx<BeginOpenClaimResult>(() => {
      this.expireStale(now);
      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as OpenRequestRow | undefined;
      if (!row) {
        return { ok: false, code: "NOT_FOUND", reason: "Pedido aberto não encontrado." };
      }
      if (driverRoles && driverRoles.length > 0) {
        const reqRole = row.service_role || "mobility.passenger.private";
        if (!matchesServiceRoleFilter(driverRoles, reqRole)) {
          return {
            ok: false,
            code: "ROLE_MISMATCH",
            reason: `Seu agente não está habilitado para aceitar pedidos da categoria '${reqRole}'.`,
          };
        }
      }
      if (row.visibility === "direct_only" && row.target_driver_id && row.target_driver_id !== driverId) {
        return {
          ok: false,
          code: "FORBIDDEN_DIRECT_TARGET",
          reason: "Esta proposta é exclusiva para outro motorista escolhido pelo passageiro.",
        };
      }
      if (row.visibility === "trusted_network") {
        const allowed = parseAllowedDriverIds(row.allowed_driver_ids_json) ?? [];
        if (!allowed.includes(driverId) && row.target_driver_id !== driverId) {
          return {
            ok: false,
            code: "FORBIDDEN_DIRECT_TARGET",
            reason: "Este pedido está restrito ao motorista convidado e à rede de indicação dele.",
          };
        }
      }
      if (
        row.priority_until_iso &&
        row.priority_until_iso > now &&
        row.target_driver_id &&
        row.target_driver_id !== driverId
      ) {
        return {
          ok: false,
          code: "FORBIDDEN_DIRECT_TARGET",
          reason:
            "Este pedido ainda está na janela de prioridade exclusiva do motorista convidado pelo passageiro.",
        };
      }
      if (row.status !== "OPEN") {
        return {
          ok: false,
          code: "ALREADY_CLOSED",
          reason:
            row.status === "CLAIMED"
              ? "Outro motorista já aceitou esta corrida."
              : `Este pedido não está mais disponível (${row.status}).`,
        };
      }
      if (
        !Number.isSafeInteger(acceptedFareCents) ||
        acceptedFareCents < row.min_price_cents ||
        acceptedFareCents > row.max_price_cents
      ) {
        return {
          ok: false,
          code: "PRICE_OUT_OF_RANGE",
          reason: `O valor aceito deve estar entre R$ ${(row.min_price_cents / 100).toFixed(2)} e R$ ${(row.max_price_cents / 100).toFixed(2)}.`,
        };
      }

      const upd = this.db
        .prepare(
          `UPDATE open_ride_requests
           SET status = 'CLAIMED',
               claimed_by_driver_id = ?,
               claimed_fare_cents = ?,
               updated_at_iso = ?
           WHERE request_id = ? AND status = 'OPEN'`,
        )
        .run(driverId, acceptedFareCents, now, requestId);

      if (Number(upd.changes) === 0) {
        return {
          ok: false,
          code: "ALREADY_CLOSED",
          reason: "Outro motorista já aceitou esta corrida.",
        };
      }

      const claimed = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as unknown as OpenRequestRow;

      return {
        ok: true,
        request: rowToPublic(claimed),
        passengerContact: decryptContact(claimed.passenger_contact_enc, this.contactKey),
      };
    });
  }

  declineDirectRequest(
    requestId: string,
    driverId: string,
    reason?: string,
    nowIso: string = new Date().toISOString(),
  ): DeclineDirectRequestResult {
    const now = new Date(nowIso).toISOString();
    const cleanReason = reason?.trim().slice(0, 200) || "Motorista indisponível para esta proposta no momento.";
    return this.withImmediateTx<DeclineDirectRequestResult>(() => {
      this.expireStale(now);
      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as OpenRequestRow | undefined;
      if (!row) {
        return { ok: false, code: "NOT_FOUND", reason: "Proposta direta não encontrada." };
      }
      if (row.visibility !== "direct_only" || row.target_driver_id !== driverId) {
        return {
          ok: false,
          code: "FORBIDDEN_DIRECT_TARGET",
          reason: "Apenas o motorista destinatário pode recusar uma proposta direta exclusiva.",
        };
      }
      if (row.status !== "OPEN") {
        return {
          ok: false,
          code: "ALREADY_CLOSED",
          reason: `Esta proposta não está mais aberta (${row.status}).`,
        };
      }

      this.db
        .prepare(
          `UPDATE open_ride_requests
           SET status = 'DECLINED',
               declined_reason = ?,
               updated_at_iso = ?
           WHERE request_id = ? AND status = 'OPEN' AND target_driver_id = ?`,
        )
        .run(cleanReason, now, requestId, driverId);

      const updated = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as unknown as OpenRequestRow;
      return { ok: true, request: rowToPublic(updated) };
    });
  }

  promoteToOpenBoard(
    requestId: string,
    passengerToken: string,
    nowIso: string = new Date().toISOString(),
    authenticatedPassengerId?: string,
  ): PromoteOpenRequestResult {
    const now = new Date(nowIso).toISOString();
    const nowMs = Date.parse(now);
    return this.withImmediateTx<PromoteOpenRequestResult>(() => {
      this.expireStale(now);
      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as OpenRequestRow | undefined;
      if (!row) {
        return { ok: false, code: "NOT_FOUND", reason: "Proposta não encontrada." };
      }
      const isOwnerBySession =
        Boolean(authenticatedPassengerId) && row.passenger_id === authenticatedPassengerId;
      if (!isOwnerBySession && !tokenMatchesHash(passengerToken, row.passenger_token_hash)) {
        return { ok: false, code: "UNAUTHORIZED", reason: "Token de acompanhamento inválido." };
      }
      if (row.visibility === "open" && row.status === "OPEN") {
        return {
          ok: false,
          code: "ALREADY_OPEN",
          reason: "Este pedido já está aberto para motoristas verificados da região.",
        };
      }
      if (row.status !== "OPEN" && row.status !== "DECLINED") {
        return {
          ok: false,
          code: "ALREADY_CLOSED",
          reason: `Este pedido não pode ser reaberto (${row.status}).`,
        };
      }
      const schedMs = Date.parse(row.scheduled_at_iso);
      if (!Number.isFinite(schedMs) || schedMs < nowMs - 10 * 60_000) {
        return {
          ok: false,
          code: "ALREADY_CLOSED",
          reason: "O horário agendado desta proposta já passou e não pode ser reaberto no mural.",
        };
      }

      // Wave-29: Re-enforce MAX_OPEN_REQUESTS_PER_PASSENGER when transitioning DECLINED -> OPEN
      if (row.status !== "OPEN") {
        const activeRow = this.db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM open_ride_requests
             WHERE passenger_id = ? AND status = 'OPEN' AND expires_at_iso > ?`,
          )
          .get(row.passenger_id, now) as { cnt: number };
        if (activeRow.cnt >= MAX_OPEN_REQUESTS_PER_PASSENGER) {
          return {
            ok: false,
            code: "TOO_MANY_OPEN_REQUESTS",
            reason: `Limite de ${MAX_OPEN_REQUESTS_PER_PASSENGER} pedidos abertos simultâneos atingido. Cancele um pedido ativo antes de reabrir outro no mural.`,
          };
        }
      }

      const currentExpMs = Date.parse(row.expires_at_iso);
      const nextExpIso = new Date(Math.max(currentExpMs, nowMs + 30 * 60_000)).toISOString();

      this.db
        .prepare(
          `UPDATE open_ride_requests
           SET visibility = 'open',
               target_driver_id = NULL,
               target_driver_display_name = NULL,
               allowed_driver_ids_json = NULL,
               priority_until_iso = NULL,
               declined_reason = NULL,
               eligible_drivers_count = 0,
               notified_drivers_count = 0,
               dispatched_at_iso = NULL,
               status = 'OPEN',
               expires_at_iso = ?,
               updated_at_iso = ?
           WHERE request_id = ?`,
        )
        .run(nextExpIso, now, requestId);

      this.db
        .prepare(`DELETE FROM open_request_driver_responses WHERE request_id = ?`)
        .run(requestId);

      const updated = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as unknown as OpenRequestRow;
      return { ok: true, request: rowToPublic(updated) };
    });
  }

  updateDispatchMetrics(
    requestId: string,
    input: {
      eligibleDriversCount?: number;
      notifiedDriversCount?: number;
      dispatchedAtIso?: string;
      nowIso?: string;
    },
  ): OpenRideRequestPublic | null {
    const now = new Date(input.nowIso ?? new Date().toISOString()).toISOString();
    return this.withImmediateTx(() => {
      const existing = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as OpenRequestRow | undefined;
      if (!existing) return null;
      const nextEligible =
        input.eligibleDriversCount !== undefined
          ? Math.max(0, Math.floor(input.eligibleDriversCount))
          : Number(existing.eligible_drivers_count ?? 0);
      const nextNotified =
        input.notifiedDriversCount !== undefined
          ? Math.max(0, Math.floor(input.notifiedDriversCount))
          : Number(existing.notified_drivers_count ?? 0);
      const nextDispatchedAt = input.dispatchedAtIso ?? existing.dispatched_at_iso ?? null;

      this.db
        .prepare(
          `UPDATE open_ride_requests
           SET eligible_drivers_count = ?,
               notified_drivers_count = ?,
               dispatched_at_iso = ?
           WHERE request_id = ?`,
        )
        .run(nextEligible, nextNotified, nextDispatchedAt, requestId);

      const updated = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as unknown as OpenRequestRow;
      const declinedCntRow = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM open_request_driver_responses WHERE request_id = ?`)
        .get(requestId) as { cnt: number } | undefined;
      const pub = rowToPublic(updated);
      pub.dispatchSummary = buildDefaultDispatchSummaryFromRow(
        updated,
        Number(declinedCntRow?.cnt ?? 0),
        Date.parse(now),
      );
      return pub;
    });
  }

  recordDriverDeclineForOpenRequest(
    requestId: string,
    driverId: string,
    reason?: string,
    nowIso: string = new Date().toISOString(),
  ):
    | { ok: true; request: OpenRideRequestPublic; alreadyDeclined: boolean }
    | { ok: false; code: "NOT_FOUND" | "FORBIDDEN_DIRECT_TARGET" | "ALREADY_CLOSED"; reason: string } {
    const now = new Date(nowIso).toISOString();
    const cleanReason = reason?.trim().slice(0, 200) || "Motorista indisponível no momento.";
    return this.withImmediateTx(() => {
      this.expireStale(now);
      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as OpenRequestRow | undefined;
      if (!row) {
        return { ok: false, code: "NOT_FOUND", reason: "Pedido não encontrado." };
      }
      if (row.status !== "OPEN") {
        return {
          ok: false,
          code: "ALREADY_CLOSED",
          reason: `Este pedido não está mais aberto (${row.status}).`,
        };
      }
      if (row.visibility === "direct_only") {
        if (row.target_driver_id !== driverId) {
          return {
            ok: false,
            code: "FORBIDDEN_DIRECT_TARGET",
            reason: "Apenas o motorista destinatário pode recusar uma proposta direta exclusiva.",
          };
        }
        this.db
          .prepare(
            `UPDATE open_ride_requests
             SET status = 'DECLINED',
                 declined_reason = ?,
                 updated_at_iso = ?
             WHERE request_id = ? AND status = 'OPEN' AND target_driver_id = ?`,
          )
          .run(cleanReason, now, requestId, driverId);
        const updated = this.db
          .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
          .get(requestId) as unknown as OpenRequestRow;
        const pub = rowToPublic(updated);
        pub.dispatchSummary = buildDefaultDispatchSummaryFromRow(updated, 1, Date.parse(now));
        return { ok: true, request: pub, alreadyDeclined: false };
      }
      if (row.visibility === "trusted_network") {
        const allowed = parseAllowedDriverIds(row.allowed_driver_ids_json) ?? [];
        if (!allowed.includes(driverId) && row.target_driver_id !== driverId) {
          return {
            ok: false,
            code: "FORBIDDEN_DIRECT_TARGET",
            reason: "Este pedido está restrito ao motorista convidado e à rede de indicação dele.",
          };
        }
      }

      const ins = this.db
        .prepare(
          `INSERT OR IGNORE INTO open_request_driver_responses (
             request_id, driver_id, response, reason, responded_at_iso
           ) VALUES (?, ?, 'declined', ?, ?)`,
        )
        .run(requestId, driverId, cleanReason, now);
      const alreadyDeclined = Number(ins.changes ?? 0) === 0;
      const declinedCntRow = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM open_request_driver_responses WHERE request_id = ?`)
        .get(requestId) as { cnt: number } | undefined;
      const pub = rowToPublic(row);
      pub.dispatchSummary = buildDefaultDispatchSummaryFromRow(
        row,
        Number(declinedCntRow?.cnt ?? 0),
        Date.parse(now),
      );
      return { ok: true, request: pub, alreadyDeclined };
    });
  }

  listDeclinedDriverIdsForRequest(requestId: string): Set<string> {
    const rows = this.db
      .prepare(`SELECT driver_id FROM open_request_driver_responses WHERE request_id = ?`)
      .all(requestId) as Array<{ driver_id: string }>;
    return new Set(rows.map((r) => r.driver_id));
  }

  /**
   * LGPD-safe read-only snapshot of an OPEN request accessible to a specific driver.
   * NEVER exposes passengerContact (contact is only released after atomic claim/accept).
   */
  getOpenRequestSnapshotForDriver(
    requestId: string,
    driverId: string,
    nowIso: string = new Date().toISOString(),
  ): OpenRideRequestPublic | null {
    const now = new Date(nowIso).toISOString();
    return this.withImmediateTx(() => {
      this.expireStale(now);
      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as OpenRequestRow | undefined;
      if (!row || row.status !== "OPEN") return null;

      const declined = this.db
        .prepare(
          `SELECT 1 AS ok FROM open_request_driver_responses WHERE request_id = ? AND driver_id = ? LIMIT 1`,
        )
        .get(requestId, driverId) as { ok?: number } | undefined;
      if (declined?.ok) return null;

      const pub = rowToPublic(row);
      const inPriorityForOther =
        Boolean(pub.priorityUntilIso && pub.priorityUntilIso > now) &&
        Boolean(pub.targetDriverId) &&
        pub.targetDriverId !== driverId;
      if (inPriorityForOther) return null;

      if (pub.visibility === "direct_only" && pub.targetDriverId !== driverId) {
        return null;
      }
      if (pub.visibility === "trusted_network") {
        const allowed = pub.allowedDriverIds ?? [];
        if (!allowed.includes(driverId) && pub.targetDriverId !== driverId) {
          return null;
        }
      }
      return pub;
    });
  }

  /**
   * Atomically hands off an OPEN request from one driver to another OpenRide partner.
   * - For direct_only: transfers exclusive target ownership to targetDriverId.
   * - For trusted_network: grants targetDriverId access in allowed_driver_ids_json + targets them.
   * - For open: highlights/targets targetDriverId while keeping board visibility intact.
   * Removes the request from fromDriverId's board via open_request_driver_responses.
   */
  handoffOpenRequestToDriver(input: {
    requestId: string;
    fromDriverId: string;
    targetDriverId: string;
    targetDriverDisplayName: string;
    nowIso?: string;
  }): HandoffOpenRequestResult {
    const now = new Date(input.nowIso ?? new Date().toISOString()).toISOString();
    if (input.fromDriverId === input.targetDriverId) {
      return {
        ok: false,
        code: "SAME_DRIVER",
        reason: "Não é possível repassar um pedido para a sua própria conta.",
      };
    }

    return this.withImmediateTx<HandoffOpenRequestResult>(() => {
      this.expireStale(now);
      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(input.requestId) as OpenRequestRow | undefined;
      if (!row) {
        return { ok: false, code: "NOT_FOUND", reason: "Pedido aberto não encontrado." };
      }
      if (row.status !== "OPEN") {
        return {
          ok: false,
          code: "ALREADY_CLOSED",
          reason: `Este pedido não está mais aberto (${row.status}).`,
        };
      }

      const existingAllowed = parseAllowedDriverIds(row.allowed_driver_ids_json) ?? [];
      if (row.visibility === "direct_only" && row.target_driver_id !== input.fromDriverId) {
        return {
          ok: false,
          code: "FORBIDDEN_DIRECT_TARGET",
          reason: "Apenas o motorista destinatário pode repassar uma proposta direta exclusiva.",
        };
      }
      if (
        row.visibility === "trusted_network" &&
        !existingAllowed.includes(input.fromDriverId) &&
        row.target_driver_id !== input.fromDriverId
      ) {
        return {
          ok: false,
          code: "FORBIDDEN_DIRECT_TARGET",
          reason: "Este pedido está restrito ao motorista convidado e à rede de indicação dele.",
        };
      }

      const nextAllowed =
        row.visibility === "direct_only"
          ? [input.targetDriverId]
          : Array.from(new Set([...existingAllowed, input.targetDriverId]));
      const cleanTargetName = input.targetDriverDisplayName.trim().slice(0, 80) || input.targetDriverId;

      this.db
        .prepare(
          `UPDATE open_ride_requests
           SET target_driver_id = ?,
               target_driver_display_name = ?,
               allowed_driver_ids_json = ?,
               priority_until_iso = NULL,
               updated_at_iso = ?
           WHERE request_id = ? AND status = 'OPEN'`,
        )
        .run(
          input.targetDriverId,
          cleanTargetName,
          JSON.stringify(nextAllowed),
          now,
          input.requestId,
        );

      // Clear any previous decline for the target partner so the request appears on their board immediately
      this.db
        .prepare(
          `DELETE FROM open_request_driver_responses WHERE request_id = ? AND driver_id = ?`,
        )
        .run(input.requestId, input.targetDriverId);

      // Mark handed-off request off the sender's board (uses 'declined' to keep strict backward-compat with existing CHECK constraint)
      this.db
        .prepare(
          `INSERT OR REPLACE INTO open_request_driver_responses (
             request_id, driver_id, response, reason, responded_at_iso
           ) VALUES (?, ?, 'declined', ?, ?)`,
        )
        .run(
          input.requestId,
          input.fromDriverId,
          `Repassado manualmente para ${cleanTargetName}`,
          now,
        );

      const updated = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(input.requestId) as unknown as OpenRequestRow;
      const declinedCntRow = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM open_request_driver_responses WHERE request_id = ?`)
        .get(input.requestId) as { cnt: number } | undefined;
      const pub = rowToPublic(updated);
      pub.dispatchSummary = buildDefaultDispatchSummaryFromRow(
        updated,
        Number(declinedCntRow?.cnt ?? 0),
        Date.parse(now),
      );
      return { ok: true, request: pub };
    });
  }

  revertClaim(
    requestId: string,
    driverId: string,
    nowIso: string = new Date().toISOString(),
  ): boolean {
    const now = new Date(nowIso).toISOString();
    return this.withImmediateTx(() => {
      const upd = this.db
        .prepare(
          `UPDATE open_ride_requests
           SET status = 'OPEN',
               claimed_by_driver_id = NULL,
               claimed_by_display_name = NULL,
               claimed_fare_cents = NULL,
               booking_id = NULL,
               claimed_payload_json = NULL,
               updated_at_iso = ?
           WHERE request_id = ?
             AND status = 'CLAIMED'
             AND claimed_by_driver_id = ?
             AND booking_id IS NULL`,
        )
        .run(now, requestId, driverId);
      return Number(upd.changes) > 0;
    });
  }

  finalizeClaim(
    requestId: string,
    driverId: string,
    input: {
      bookingId: string;
      driverDisplayName: string;
      confirmedBookingPayload: unknown;
      nowIso?: string;
    },
  ): OpenRideRequestPublic | null {
    const now = new Date(input.nowIso ?? new Date().toISOString()).toISOString();
    return this.withImmediateTx(() => {
      const upd = this.db
        .prepare(
          `UPDATE open_ride_requests
           SET booking_id = ?,
               claimed_by_display_name = ?,
               claimed_payload_json = ?,
               updated_at_iso = ?
           WHERE request_id = ?
             AND status = 'CLAIMED'
             AND claimed_by_driver_id = ?`,
        )
        .run(
          input.bookingId,
          input.driverDisplayName,
          JSON.stringify(input.confirmedBookingPayload),
          now,
          requestId,
          driverId,
        );
      if (Number(upd.changes) === 0) return null;
      const row = this.db
        .prepare(`SELECT * FROM open_ride_requests WHERE request_id = ?`)
        .get(requestId) as unknown as OpenRequestRow;
      return rowToPublic(row);
    });
  }

  getClaimedContactsForDriver(
    driverId: string,
    activeBookingIds: string[],
  ): Record<string, string> {
    if (activeBookingIds.length === 0) return {};
    const activeSet = new Set(activeBookingIds);
    const rows = this.db
      .prepare(
        `SELECT booking_id, passenger_contact_enc
         FROM open_ride_requests
         WHERE status = 'CLAIMED'
           AND claimed_by_driver_id = ?
           AND booking_id IS NOT NULL
           AND passenger_contact_enc IS NOT NULL`,
      )
      .all(driverId) as Array<{ booking_id: string; passenger_contact_enc: string }>;

    const result: Record<string, string> = {};
    for (const row of rows) {
      if (!activeSet.has(row.booking_id)) continue;
      const contact = decryptContact(row.passenger_contact_enc, this.contactKey);
      if (contact) {
        result[row.booking_id] = contact;
      }
    }
    return result;
  }

  tryReserveAlertDispatch(input: {
    requestId: string;
    driverId: string;
    channel?: AlertDeliveryChannel;
    anchorSource: OpenRideAlertAnchorSource;
    distanceKm: number;
    provider: string;
    nowIso?: string;
  }): boolean {
    const channel: AlertDeliveryChannel = input.channel ?? "whatsapp";
    const sentAtIso = input.nowIso ?? new Date().toISOString();
    const stalePendingIso = new Date(Date.parse(sentAtIso) - 120_000).toISOString();
    const res = this.db
      .prepare(
        `INSERT INTO open_request_alert_log (
           request_id, driver_id, channel, anchor_source, distance_km, provider, delivery_status, sent_at_iso
         ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
         ON CONFLICT(request_id, driver_id, channel) DO UPDATE SET
           anchor_source = excluded.anchor_source,
           distance_km = excluded.distance_km,
           provider = excluded.provider,
           delivery_status = 'pending',
           external_id = NULL,
           error_message = NULL,
           sent_at_iso = excluded.sent_at_iso
         WHERE delivery_status IN ('failed', 'skipped_disabled')
            OR (delivery_status = 'pending' AND sent_at_iso <= ?)`,
      )
      .run(
        input.requestId,
        input.driverId,
        channel,
        input.anchorSource,
        input.distanceKm,
        input.provider,
        sentAtIso,
        stalePendingIso,
      );
    return Number(res.changes) > 0;
  }

  finalizeAlertDispatch(input: {
    requestId: string;
    driverId: string;
    channel?: AlertDeliveryChannel;
    deliveryStatus: "sent" | "failed" | "skipped_disabled";
    externalId?: string;
    errorMessage?: string;
    nowIso?: string;
  }): void {
    const channel: AlertDeliveryChannel = input.channel ?? "whatsapp";
    const safeError =
      input.errorMessage !== undefined && input.errorMessage !== null
        ? String(input.errorMessage).slice(0, 240)
        : null;
    this.db
      .prepare(
        `UPDATE open_request_alert_log
         SET delivery_status = ?, external_id = ?, error_message = ?, sent_at_iso = ?
         WHERE request_id = ? AND driver_id = ? AND channel = ?`,
      )
      .run(
        input.deliveryStatus,
        input.externalId ?? null,
        safeError,
        input.nowIso ?? new Date().toISOString(),
        input.requestId,
        input.driverId,
        channel,
      );
  }

  getLastAlertSentMs(driverId: string): number | null {
    const row = this.db
      .prepare(
        `SELECT sent_at_iso FROM open_request_alert_log
         WHERE driver_id = ?
           AND channel IN ('whatsapp', 'email')
           AND delivery_status IN ('pending', 'sent')
         ORDER BY sent_at_iso DESC LIMIT 1`,
      )
      .get(driverId) as { sent_at_iso: string } | undefined;
    if (!row) return null;
    const ms = Date.parse(row.sent_at_iso);
    return Number.isFinite(ms) ? ms : null;
  }

  listNotifiedRequestIdsForDriver(
    driverId: string,
    channel: AlertDeliveryChannel,
  ): Set<string> {
    const rows = this.db
      .prepare(
        `SELECT request_id FROM open_request_alert_log
         WHERE driver_id = ? AND channel = ? AND delivery_status IN ('pending', 'sent')`,
      )
      .all(driverId, channel) as Array<{ request_id: string }>;
    return new Set(rows.map((r) => r.request_id));
  }

  listAlertsForRequest(requestId: string): OpenRideAlertLogEntry[] {
    const rows = this.db
      .prepare(
        `SELECT request_id, driver_id, channel, anchor_source, distance_km, provider,
                delivery_status, external_id, error_message, sent_at_iso
         FROM open_request_alert_log
         WHERE request_id = ?
         ORDER BY distance_km ASC, channel ASC`,
      )
      .all(requestId) as Array<{
      request_id: string;
      driver_id: string;
      channel: AlertDeliveryChannel;
      anchor_source: OpenRideAlertAnchorSource;
      distance_km: number;
      provider: string;
      delivery_status: "pending" | "sent" | "failed" | "skipped_disabled";
      external_id: string | null;
      error_message: string | null;
      sent_at_iso: string;
    }>;

    return rows.map((r) => ({
      requestId: r.request_id,
      driverId: r.driver_id,
      channel: r.channel,
      anchorSource: r.anchor_source,
      distanceKm: r.distance_km,
      provider: r.provider,
      deliveryStatus: r.delivery_status,
      externalId: r.external_id ?? undefined,
      errorMessage: r.error_message ?? undefined,
      sentAtIso: r.sent_at_iso,
    }));
  }

  listAlertsForDriver(driverId: string, limit = 200): OpenRideAlertLogEntry[] {
    const clamped = Math.max(1, Math.min(500, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT request_id, driver_id, channel, anchor_source, distance_km, provider,
                delivery_status, external_id, error_message, sent_at_iso
         FROM open_request_alert_log
         WHERE driver_id = ?
         ORDER BY sent_at_iso DESC
         LIMIT ?`,
      )
      .all(driverId, clamped) as Array<{
      request_id: string;
      driver_id: string;
      channel: AlertDeliveryChannel;
      anchor_source: OpenRideAlertAnchorSource;
      distance_km: number;
      provider: string;
      delivery_status: "pending" | "sent" | "failed" | "skipped_disabled";
      external_id: string | null;
      error_message: string | null;
      sent_at_iso: string;
    }>;
    return rows.map((r) => ({
      requestId: r.request_id,
      driverId: r.driver_id,
      channel: r.channel,
      anchorSource: r.anchor_source,
      distanceKm: r.distance_km,
      provider: r.provider,
      deliveryStatus: r.delivery_status,
      externalId: r.external_id ?? undefined,
      errorMessage: r.error_message ?? undefined,
      sentAtIso: r.sent_at_iso,
    }));
  }

  listRequestsByPassenger(passengerId: string, limit = 200): OpenRideRequestPublic[] {
    const clamped = Math.max(1, Math.min(500, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT * FROM open_ride_requests
         WHERE passenger_id = ?
         ORDER BY created_at_iso DESC
         LIMIT ?`,
      )
      .all(passengerId, clamped) as unknown as OpenRequestRow[];
    return rows.map((r) => rowToPublic(r));
  }

  /**
   * Returns the server-recorded passenger name for a claimed booking (used by chat/nudge
   * without trusting client-supplied sender labels).
   */
  getPassengerNameByBooking(driverId: string, bookingId: string): string | undefined {
    const row = this.db
      .prepare(
        `SELECT passenger_name FROM open_ride_requests
         WHERE claimed_by_driver_id = ? AND booking_id = ?
         LIMIT 1`,
      )
      .get(driverId, bookingId) as { passenger_name?: string } | undefined;
    const name = row?.passenger_name?.trim();
    return name ? name : undefined;
  }

  /**
   * LGPD Art. 18 erasure for a driver: purges open_request_alert_log rows and anonymizes
   * driver display name references inside historical open_ride_requests.
   */
  purgeDriverData(driverId: string): { deletedAlertLogs: number; anonymizedRequests: number } {
    return this.withImmediateTx(() => {
      const a = this.db
        .prepare(`DELETE FROM open_request_alert_log WHERE driver_id = ?`)
        .run(driverId);
      this.db
        .prepare(`DELETE FROM open_request_driver_responses WHERE driver_id = ?`)
        .run(driverId);
      const r1 = this.db
        .prepare(
          `UPDATE open_ride_requests
           SET claimed_by_display_name = 'Motorista removido (LGPD)'
           WHERE claimed_by_driver_id = ? AND claimed_by_display_name IS NOT NULL`,
        )
        .run(driverId);
      const r2 = this.db
        .prepare(
          `UPDATE open_ride_requests
           SET target_driver_display_name = 'Motorista removido (LGPD)'
           WHERE target_driver_id = ? AND target_driver_display_name IS NOT NULL`,
        )
        .run(driverId);
      return {
        deletedAlertLogs: Number(a.changes ?? 0),
        anonymizedRequests: Number(r1.changes ?? 0) + Number(r2.changes ?? 0),
      };
    });
  }

  /**
   * LGPD Art. 18 erasure for a passenger: scrubs encrypted phone contact, name, notes,
   * cancels open requests and returns affected count + related (driverId, bookingId) pairs.
   */
  purgePassengerData(
    passengerId: string,
    nowIso: string = new Date().toISOString(),
  ): { purgedRequests: number; relatedBookings: Array<{ driverId: string; bookingId: string }> } {
    return this.withImmediateTx(() => {
      const bookingRows = this.db
        .prepare(
          `SELECT claimed_by_driver_id, booking_id FROM open_ride_requests
           WHERE passenger_id = ? AND claimed_by_driver_id IS NOT NULL AND booking_id IS NOT NULL`,
        )
        .all(passengerId) as Array<{ claimed_by_driver_id: string; booking_id: string }>;

      const upd = this.db
        .prepare(
          `UPDATE open_ride_requests
           SET passenger_name = 'Passageiro removido (LGPD)',
               passenger_contact_enc = NULL,
               notes = NULL,
               claimed_payload_json = NULL,
               status = CASE WHEN status = 'OPEN' THEN 'CANCELLED' ELSE status END,
               updated_at_iso = ?
           WHERE passenger_id = ?`,
        )
        .run(nowIso, passengerId);

      return {
        purgedRequests: Number(upd.changes ?? 0),
        relatedBookings: bookingRows.map((r) => ({
          driverId: r.claimed_by_driver_id,
          bookingId: r.booking_id,
        })),
      };
    });
  }

  close(): void {
    this.db.close();
  }
}
