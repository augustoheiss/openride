import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export type LegacySchemaVersion = "v0.7" | "v0.8";

export const LEGACY_DRIVER_ID = "drv-legacy-sp-001";
export const LEGACY_OPEN_REQUEST_ID = "or_legacy_upgrade_001";
export const LEGACY_BOOKING_ID = "bk_legacy_upgrade_001";

export interface SeedLegacySnapshotOptions {
  dataDir: string;
  version: LegacySchemaVersion;
  now?: Date;
}

export interface SeedLegacySnapshotResult {
  version: LegacySchemaVersion;
  dataDir: string;
  driverId: string;
  openRequestId: string;
  bookingId: string;
  createdFiles: string[];
}

/**
 * Generates an authentic, strictly synthetic production-like SQLite + Policy snapshot
 * matching older OpenRide releases (`v0.7` or `v0.8`), used by:
 * 1. `tests/security/sqlite-upgrade-matrix.test.ts` (permanent Vitest migration contract)
 * 2. `.github/workflows/deploy.yml` (real Docker container boot & upgrade smoke test)
 *
 * Every schema below reflects the exact historical DDL shipped to production so any
 * future migration ordering bug or breaking column change fails BEFORE reaching VPS.
 */
export function seedLegacySnapshot(options: SeedLegacySnapshotOptions): SeedLegacySnapshotResult {
  const { dataDir, version } = options;
  const now = options.now ?? new Date();
  const dbDir = path.join(dataDir, "db");
  const policiesDir = path.join(dataDir, "policies");
  fs.mkdirSync(dbDir, { recursive: true });
  fs.mkdirSync(policiesDir, { recursive: true });

  const nowIso = now.toISOString();
  const futureStartIso = new Date(now.getTime() + 2 * 3600_000).toISOString();
  const futureEndIso = new Date(now.getTime() + 3 * 3600_000).toISOString();
  const futureExpIso = new Date(now.getTime() + 6 * 3600_000).toISOString();
  const cnhExpiryIso = new Date(now.getTime() + 365 * 24 * 3600_000).toISOString();
  const createdFiles: string[] = [];

  // -------------------------------------------------------------------------
  // 1. db/auth.sqlite (v0.7 lacks terms + email alert cols + public_slug + cloud sync;
  //                    v0.8 has terms + email alert cols, lacks public_slug + cloud sync)
  // -------------------------------------------------------------------------
  const authPath = path.join(dbDir, "auth.sqlite");
  const authDb = new DatabaseSync(authPath);
  try {
    if (version === "v0.7") {
      authDb.exec(`
        CREATE TABLE driver_accounts (
          driver_id TEXT PRIMARY KEY,
          email TEXT NOT NULL UNIQUE,
          password_salt TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          display_name TEXT NOT NULL,
          city TEXT NOT NULL,
          pix_key TEXT,
          created_at_iso TEXT NOT NULL
        );

        CREATE TABLE driver_alert_prefs (
          driver_id TEXT PRIMARY KEY,
          whatsapp_e164_enc TEXT,
          whatsapp_alerts_enabled INTEGER NOT NULL DEFAULT 0,
          alert_radius_km REAL NOT NULL DEFAULT 10,
          alert_from_base_when_offline INTEGER NOT NULL DEFAULT 1,
          min_alert_cooldown_sec INTEGER NOT NULL DEFAULT 60,
          updated_at_iso TEXT NOT NULL,
          FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
        );
      `);
      authDb
        .prepare(
          `INSERT INTO driver_accounts (
             driver_id, email, password_salt, password_hash, display_name, city, pix_key, created_at_iso
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          LEGACY_DRIVER_ID,
          "legacy-v07@example.com",
          "00112233445566778899aabbccddeeff",
          "00".repeat(64),
          "Motorista Legado SP",
          "São Paulo",
          "legacy-pix@openride.dev",
          nowIso,
        );
      authDb
        .prepare(
          `INSERT INTO driver_alert_prefs (
             driver_id, whatsapp_e164_enc, whatsapp_alerts_enabled, alert_radius_km,
             alert_from_base_when_offline, min_alert_cooldown_sec, updated_at_iso
           ) VALUES (?, NULL, 0, 12, 1, 60, ?)`,
        )
        .run(LEGACY_DRIVER_ID, nowIso);
    } else {
      authDb.exec(`
        CREATE TABLE driver_accounts (
          driver_id TEXT PRIMARY KEY,
          email TEXT NOT NULL UNIQUE,
          password_salt TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          display_name TEXT NOT NULL,
          city TEXT NOT NULL,
          pix_key TEXT,
          created_at_iso TEXT NOT NULL,
          terms_version TEXT,
          terms_accepted_at_iso TEXT
        );

        CREATE TABLE driver_alert_prefs (
          driver_id TEXT PRIMARY KEY,
          whatsapp_e164_enc TEXT,
          whatsapp_alerts_enabled INTEGER NOT NULL DEFAULT 0,
          alert_email_enc TEXT,
          email_alerts_enabled INTEGER NOT NULL DEFAULT 0,
          alert_radius_km REAL NOT NULL DEFAULT 10,
          alert_from_base_when_offline INTEGER NOT NULL DEFAULT 1,
          min_alert_cooldown_sec INTEGER NOT NULL DEFAULT 60,
          updated_at_iso TEXT NOT NULL,
          FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
        );
      `);
      authDb
        .prepare(
          `INSERT INTO driver_accounts (
             driver_id, email, password_salt, password_hash, display_name, city, pix_key,
             created_at_iso, terms_version, terms_accepted_at_iso
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          LEGACY_DRIVER_ID,
          "legacy-v08@example.com",
          "00112233445566778899aabbccddeeff",
          "00".repeat(64),
          "Motorista Legado SP",
          "São Paulo",
          "legacy-pix@openride.dev",
          nowIso,
          "2026-12-15-v1",
          nowIso,
        );
      authDb
        .prepare(
          `INSERT INTO driver_alert_prefs (
             driver_id, whatsapp_e164_enc, whatsapp_alerts_enabled, alert_email_enc,
             email_alerts_enabled, alert_radius_km, alert_from_base_when_offline,
             min_alert_cooldown_sec, updated_at_iso
           ) VALUES (?, NULL, 0, NULL, 0, 15, 1, 60, ?)`,
        )
        .run(LEGACY_DRIVER_ID, nowIso);
    }

    // Approved KYC verification record so gateway boots the live driver agent on startup!
    authDb.exec(`
      CREATE TABLE driver_verifications (
        driver_id TEXT PRIMARY KEY,
        status TEXT NOT NULL CHECK (status IN ('PENDING_DOCUMENTS', 'UNDER_REVIEW', 'APPROVED', 'REJECTED', 'SUSPENDED')),
        ear_confirmed INTEGER NOT NULL DEFAULT 0,
        app_insurance_confirmed INTEGER NOT NULL DEFAULT 0,
        cnh_category TEXT,
        cnh_expires_at_iso TEXT,
        verification_method TEXT,
        reviewer_note TEXT,
        submitted_at_iso TEXT,
        reviewed_at_iso TEXT,
        docs_purged_at_iso TEXT,
        updated_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );
    `);
    authDb
      .prepare(
        `INSERT INTO driver_verifications (
           driver_id, status, ear_confirmed, app_insurance_confirmed, cnh_category,
           cnh_expires_at_iso, verification_method, reviewer_note, submitted_at_iso,
           reviewed_at_iso, docs_purged_at_iso, updated_at_iso
         ) VALUES (?, 'APPROVED', 1, 1, 'B', ?, 'cdt_vio_qr', 'Seed legado sintético', ?, ?, ?, ?)`,
      )
      .run(LEGACY_DRIVER_ID, cnhExpiryIso, nowIso, nowIso, nowIso, nowIso);
  } finally {
    authDb.close();
  }
  createdFiles.push(authPath);

  // -------------------------------------------------------------------------
  // 2. db/open-requests.sqlite (pre-Wave-9 open_ride_requests without visibility/target_driver_id/DECLINED;
  //                             v0.7 also lacks `channel` in open_request_alert_log)
  // -------------------------------------------------------------------------
  const openReqPath = path.join(dbDir, "open-requests.sqlite");
  const openReqDb = new DatabaseSync(openReqPath);
  try {
    openReqDb.exec(`
      CREATE TABLE open_ride_requests (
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
        status TEXT NOT NULL CHECK(status IN ('OPEN', 'CLAIMED', 'CANCELLED', 'EXPIRED')),
        claimed_by_driver_id TEXT,
        claimed_by_display_name TEXT,
        claimed_fare_cents INTEGER,
        booking_id TEXT,
        claimed_payload_json TEXT,
        created_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
      );

      CREATE INDEX idx_open_requests_status_exp
        ON open_ride_requests (status, expires_at_iso);
      CREATE INDEX idx_open_requests_passenger
        ON open_ride_requests (passenger_id, status);
      CREATE INDEX idx_open_requests_driver_booking
        ON open_ride_requests (claimed_by_driver_id, booking_id);
    `);

    openReqDb
      .prepare(
        `INSERT INTO open_ride_requests (
           request_id, passenger_id, passenger_name, passenger_contact_enc, passenger_token_hash,
           pickup_lat, pickup_lng, pickup_label, dropoff_lat, dropoff_lng, dropoff_label,
           estimated_distance_km, estimated_duration_min, scheduled_at_iso, estimated_end_at_iso,
           min_price_cents, max_price_cents, notes, status,
           claimed_by_driver_id, claimed_by_display_name, claimed_fare_cents, booking_id,
           claimed_payload_json, created_at_iso, expires_at_iso, updated_at_iso
         ) VALUES (?, ?, ?, NULL, ?, -23.5614, -46.6559, 'Av. Paulista', -23.6261, -46.6564, 'Congonhas',
                   9.5, 22, ?, ?, 3500, 5200, 'Seed legado sintético', 'OPEN',
                   NULL, NULL, NULL, NULL, NULL, ?, ?, ?)`,
      )
      .run(
        LEGACY_OPEN_REQUEST_ID,
        "pax_legacy_sp",
        `Passageiro Legado ${version}`,
        "ab".repeat(32),
        futureStartIso,
        futureEndIso,
        nowIso,
        futureExpIso,
        nowIso,
      );

    if (version === "v0.7") {
      openReqDb.exec(`
        CREATE TABLE open_request_alert_log (
          request_id TEXT NOT NULL,
          driver_id TEXT NOT NULL,
          anchor_source TEXT NOT NULL,
          distance_km REAL NOT NULL,
          provider TEXT NOT NULL,
          delivery_status TEXT NOT NULL,
          external_id TEXT,
          error_message TEXT,
          sent_at_iso TEXT NOT NULL,
          PRIMARY KEY (request_id, driver_id)
        );
      `);
      openReqDb
        .prepare(
          `INSERT INTO open_request_alert_log (
             request_id, driver_id, anchor_source, distance_km, provider,
             delivery_status, external_id, error_message, sent_at_iso
           ) VALUES (?, ?, 'base_location', 2.4, 'evolution_api', 'sent', 'ext_legacy_1', NULL, ?)`,
        )
        .run(LEGACY_OPEN_REQUEST_ID, LEGACY_DRIVER_ID, nowIso);
    } else {
      openReqDb.exec(`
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
        CREATE INDEX idx_open_alert_log_driver_sent
          ON open_request_alert_log (driver_id, sent_at_iso);
      `);
      openReqDb
        .prepare(
          `INSERT INTO open_request_alert_log (
             request_id, driver_id, channel, anchor_source, distance_km, provider,
             delivery_status, external_id, error_message, sent_at_iso
           ) VALUES (?, ?, 'email', 'base_location', 2.4, 'resend', 'sent', 'ext_legacy_2', NULL, ?)`,
        )
        .run(LEGACY_OPEN_REQUEST_ID, LEGACY_DRIVER_ID, nowIso);
    }
  } finally {
    openReqDb.close();
  }
  createdFiles.push(openReqPath);

  // -------------------------------------------------------------------------
  // 3. db/<driverId>.sqlite (pre-Wave-9 schedule_slots without 'COMPLETED' &
  //                          booking_settlements without Wave-9 economics columns)
  // -------------------------------------------------------------------------
  const driverDbPath = path.join(dbDir, `${LEGACY_DRIVER_ID}.sqlite`);
  const driverDb = new DatabaseSync(driverDbPath);
  try {
    driverDb.exec(`
      CREATE TABLE schedule_slots (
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

      CREATE TABLE booking_settlements (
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
        completed_at_iso TEXT,
        cancel_token_hash TEXT,
        booked_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
      );
    `);

    driverDb
      .prepare(
        `INSERT INTO schedule_slots (
           slot_id, driver_id, passenger_id, quote_id, request_id, status,
           start_at_iso, end_at_iso, fare_cents, hold_expires_at_iso,
           idempotency_key, booking_id, created_at_iso, updated_at_iso
         ) VALUES (?, ?, ?, ?, ?, 'CONFIRMED', ?, ?, 4800, NULL, ?, ?, ?, ?)`,
      )
      .run(
        "slot_legacy_001",
        LEGACY_DRIVER_ID,
        "pax_legacy_booked",
        "q_legacy_001",
        "req_legacy_001",
        futureStartIso,
        futureEndIso,
        "idem_legacy_001",
        LEGACY_BOOKING_ID,
        nowIso,
        nowIso,
      );

    driverDb
      .prepare(
        `INSERT INTO booking_settlements (
           booking_id, driver_id, passenger_id, ride_status, payment_method, payment_status,
           reference_code, gross_fare_cents, e2eid, refund_id, refunded_cents, refund_note,
           cancelled_by, cancel_reason, cancelled_at_iso, completed_at_iso, cancel_token_hash,
           booked_at_iso, updated_at_iso
         ) VALUES (?, ?, ?, 'CONFIRMED', 'pix_on_pickup', 'PAY_ON_PICKUP',
                   'ORLEGACY1', 4800, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, ?, ?)`,
      )
      .run(LEGACY_BOOKING_ID, LEGACY_DRIVER_ID, "pax_legacy_booked", nowIso, nowIso);
  } finally {
    driverDb.close();
  }
  createdFiles.push(driverDbPath);

  // -------------------------------------------------------------------------
  // 4. db/directory.sqlite (v0.7/v0.8 federated_agents schema)
  // -------------------------------------------------------------------------
  const dirPath = path.join(dbDir, "directory.sqlite");
  const dirDb = new DatabaseSync(dirPath);
  try {
    dirDb.exec(`
      CREATE TABLE federated_agents (
        driver_id TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        url TEXT NOT NULL,
        city TEXT NOT NULL,
        state TEXT NOT NULL,
        coverage_zones_json TEXT NOT NULL,
        h3_cells_json TEXT NOT NULL,
        vehicle_class TEXT NOT NULL,
        accepts_scheduled INTEGER NOT NULL,
        supports_handoff INTEGER NOT NULL,
        compliance_json TEXT NOT NULL,
        source_directory TEXT NOT NULL,
        registered_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL
      );
      CREATE INDEX idx_directory_expiry ON federated_agents (expires_at_iso);
    `);
  } finally {
    dirDb.close();
  }
  createdFiles.push(dirPath);

  // -------------------------------------------------------------------------
  // 5. policies/<driverId>.json (valid São Paulo capital policy for live boot)
  // -------------------------------------------------------------------------
  const policyPath = path.join(policiesDir, `${LEGACY_DRIVER_ID}.json`);
  const legacyPolicy = {
    driverId: LEGACY_DRIVER_ID,
    displayName: "Motorista Legado SP",
    vehicleClass: "sedan",
    serviceArea: {
      city: "São Paulo",
      state: "SP",
      coverageZones: ["Paulista", "Pinheiros", "Congonhas"],
    },
    baseLocation: { lat: -23.5614, lng: -46.6559 },
    baseFareCents: 1000,
    pricePerKmCents: 350,
    pricePerMinCents: 50,
    minFareCents: 2500,
    operatingCostPerKmCents: 110,
    minNetPerKmCents: 180,
    extraWaitPerMinCents: 100,
    maxDeadheadKm: 15,
    quoteTtlSeconds: 180,
    holdTtlSeconds: 180,
    maxActiveHoldsPerPassenger: 1,
    avoidZones: [],
    workingHours: [],
    trustedPeers: [],
    handoff: {
      enabled: true,
      maxHops: 2,
      timeoutMs: 3000,
      maxFanOut: 3,
    },
    compliance: {
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      verificationLevel: "kyc_verified",
    },
    defaultPaymentMode: "pix_on_pickup",
    cancellationPolicy: {
      freeGraceMinutesAfterBooking: 5,
      freeCancelMinHoursBeforePickup: 1,
      latePassengerRefundPercent: 80,
      driverCancelRefundPercent: 100,
    },
  };
  fs.writeFileSync(policyPath, `${JSON.stringify(legacyPolicy, null, 2)}\n`, "utf-8");
  createdFiles.push(policyPath);

  return {
    version,
    dataDir,
    driverId: LEGACY_DRIVER_ID,
    openRequestId: LEGACY_OPEN_REQUEST_ID,
    bookingId: LEGACY_BOOKING_ID,
    createdFiles,
  };
}

// CLI entrypoint: `npx tsx scripts/seed-legacy-db.ts --version=v0.8 --data-dir=/tmp/openride-ci/pilot-real`
function isCliEntry(): boolean {
  const invoked = process.argv[1];
  if (!invoked) return false;
  return path.resolve(invoked).endsWith(path.join("scripts", "seed-legacy-db.ts"));
}

if (isCliEntry()) {
  const args = process.argv.slice(2);
  let version: LegacySchemaVersion = "v0.8";
  let dataDir = "";

  for (const arg of args) {
    if (arg.startsWith("--version=")) {
      const val = arg.slice("--version=".length);
      if (val !== "v0.7" && val !== "v0.8") {
        console.error(`Versão inválida '${val}'. Use --version=v0.7 ou --version=v0.8.`);
        process.exit(1);
      }
      version = val;
    } else if (arg.startsWith("--data-dir=")) {
      dataDir = path.resolve(arg.slice("--data-dir=".length));
    }
  }

  if (!dataDir) {
    console.error("Uso: npx tsx scripts/seed-legacy-db.ts --version=v0.8 --data-dir=<diretorio>");
    process.exit(1);
  }

  const res = seedLegacySnapshot({ dataDir, version });
  console.log(
    JSON.stringify({
      ok: true,
      version: res.version,
      dataDir: res.dataDir,
      driverId: res.driverId,
      files: res.createdFiles.length,
    }),
  );
}
