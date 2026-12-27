import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";
import { backupSqliteDatabases } from "../../scripts/backup-sqlite.js";
import {
  LEGACY_BOOKING_ID,
  LEGACY_DRIVER_ID,
  LEGACY_OPEN_REQUEST_ID,
  seedLegacySnapshot,
  type LegacySchemaVersion,
} from "../../scripts/seed-legacy-db.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

function createTmpDir(tag: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `openride-upgrade-${tag}-`));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Matriz Permanente de Migração SQLite (v0.7 & v0.8 -> Atual)", () => {
  for (const legacyVersion of ["v0.7", "v0.8"] as LegacySchemaVersion[]) {
    it(`upgrades full ${legacyVersion} production data directory cleanly, boots live approved driver, preserves rows, and passes VACUUM INTO backup`, async () => {
      const dataDir = createTmpDir(legacyVersion);
      seedLegacySnapshot({ dataDir, version: legacyVersion });

      const gw = await startPilotGateway({
        mode: "real",
        requireKyc: true,
        reviewerPassword: "strong-upgrade-test-reviewer-pass!",
        networkSecret: "strong-upgrade-test-network-secret-32-chars!",
        pixWebhookSecret: "strong-upgrade-test-pix-webhook-secret-32c!",
        kycVaultKey: "strong-upgrade-test-kyc-vault-key-32-chars!",
        port: 0,
        dataDir,
        geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      });
      gateways.push(gw);

      // 1. Core HTTP health + public endpoints MUST respond 200 OK
      for (const route of [
        "/",
        "/api/telemetry/snapshot",
        "/api/public/config",
        "/.well-known/agent-card.json",
        "/termos",
        "/sw.js",
        "/favicon.ico",
      ]) {
        const res = await fetch(`${gw.url}${route}`);
        expect(res.status, `GET ${route} after ${legacyVersion} upgrade`).toBe(200);
      }

      // 2. Legacy v0.7/v0.8 driver has no vehicle plate/model/color -> MUST stay gated (pending_vehicle) until updated!
      const drvResBefore = await fetch(`${gw.url}/api/public/drivers`);
      expect(drvResBefore.status).toBe(200);
      const drvJsonBefore = (await drvResBefore.json()) as {
        mode: string;
        drivers: Array<{ driverId: string; displayName: string }>;
        landmarks: unknown[];
      };
      expect(drvJsonBefore.mode).toBe("real");
      expect(drvJsonBefore.landmarks).toEqual([]);
      expect(drvJsonBefore.drivers.some((d) => d.driverId === LEGACY_DRIVER_ID)).toBe(false);

      const legacyStatusRes = await fetch(`${gw.url}/api/public/drivers/${LEGACY_DRIVER_ID}/status`);
      expect(legacyStatusRes.status).toBe(200);
      const legacyStatusJson = (await legacyStatusRes.json()) as { status: string; driverId: string };
      expect(legacyStatusJson.status).toBe("pending_vehicle");

      // Once legacy driver registers mandatory vehicle info (model/color/plate), it activates immediately!
      const legacySession = gw.auth.createSession(LEGACY_DRIVER_ID, true);
      const vehSaveRes = await fetch(`${gw.url}/api/me/vehicle`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Cookie: `openride_session=${encodeURIComponent(legacySession.rawToken)}`,
        },
        body: JSON.stringify({
          model: "Toyota Corolla",
          color: "Prata",
          plate: "ABC1D23",
        }),
      });
      expect(vehSaveRes.status).toBe(200);
      const vehSaveJson = (await vehSaveRes.json()) as { agentActive: boolean };
      expect(vehSaveJson.agentActive).toBe(true);

      const drvRes = await fetch(`${gw.url}/api/public/drivers`);
      expect(drvRes.status).toBe(200);
      const drvJson = (await drvRes.json()) as {
        mode: string;
        drivers: Array<{ driverId: string; displayName: string }>;
        landmarks: unknown[];
      };
      expect(drvJson.drivers.some((d) => d.driverId === LEGACY_DRIVER_ID)).toBe(true);

      // 3. auth.sqlite migration checks: public_slug index, terms/cloud columns & preserved account
      const authDb = new DatabaseSync(path.join(dataDir, "db", "auth.sqlite"), { readOnly: true });
      try {
        const acc = authDb
          .prepare(
            `SELECT display_name, finance_cloud_sync_enabled, public_slug
             FROM driver_accounts WHERE driver_id = ?`,
          )
          .get(LEGACY_DRIVER_ID) as
          | {
              display_name: string;
              finance_cloud_sync_enabled: number;
              public_slug: string | null;
            }
          | undefined;
        expect(acc?.display_name).toBe("Motorista Legado SP");
        expect(acc?.finance_cloud_sync_enabled).toBe(0);
        expect(acc?.public_slug).toBeNull();

        const slugIdx = authDb
          .prepare(
            `SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_driver_accounts_public_slug'`,
          )
          .get() as { name?: string } | undefined;
        expect(slugIdx?.name).toBe("idx_driver_accounts_public_slug");

        const alertCols = (
          authDb.prepare(`PRAGMA table_info(driver_alert_prefs)`).all() as Array<{ name: string }>
        ).map((c) => c.name);
        expect(alertCols).toContain("alert_email_enc");
        expect(alertCols).toContain("email_alerts_enabled");
      } finally {
        authDb.close();
      }

      // 4. open-requests.sqlite migration checks: target_driver_id index, channel column & preserved row
      const openDb = new DatabaseSync(path.join(dataDir, "db", "open-requests.sqlite"), {
        readOnly: true,
      });
      try {
        const req = openDb
          .prepare(
            `SELECT passenger_name, visibility, status, target_driver_id
             FROM open_ride_requests WHERE request_id = ?`,
          )
          .get(LEGACY_OPEN_REQUEST_ID) as
          | {
              passenger_name: string;
              visibility: string;
              status: string;
              target_driver_id: string | null;
            }
          | undefined;
        expect(req?.passenger_name).toBe(`Passageiro Legado ${legacyVersion}`);
        expect(req?.visibility).toBe("open");
        expect(req?.status).toBe("OPEN");
        expect(req?.target_driver_id).toBeNull();

        const targetIdx = openDb
          .prepare(
            `SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_open_requests_target_driver'`,
          )
          .get() as { name?: string } | undefined;
        expect(targetIdx?.name).toBe("idx_open_requests_target_driver");

        const logRow = openDb
          .prepare(`SELECT channel FROM open_request_alert_log WHERE request_id = ?`)
          .get(LEGACY_OPEN_REQUEST_ID) as { channel?: string } | undefined;
        expect(logRow?.channel).toBe(legacyVersion === "v0.7" ? "whatsapp" : "email");
      } finally {
        openDb.close();
      }

      // 5. Driver ledger migration checks: schedule_slots supports COMPLETED + booking_settlements has Wave-9 cols
      const liveSrv = gw.drivers.get(LEGACY_DRIVER_ID)!;
      expect(liveSrv).toBeDefined();
      const completed = liveSrv.ledger.markBookingCompleted(
        LEGACY_DRIVER_ID,
        LEGACY_BOOKING_ID,
        new Date().toISOString(),
      );
      expect(completed.ok).toBe(true);
      expect(liveSrv.ledger.getBookingById(LEGACY_DRIVER_ID, LEGACY_BOOKING_ID)?.status).toBe(
        "COMPLETED",
      );

      const drvDb = new DatabaseSync(path.join(dataDir, "db", `${LEGACY_DRIVER_ID}.sqlite`), {
        readOnly: true,
      });
      try {
        const settlementCols = (
          drvDb.prepare(`PRAGMA table_info(booking_settlements)`).all() as Array<{ name: string }>
        ).map((c) => c.name);
        for (const col of [
          "started_at_iso",
          "trip_km",
          "deadhead_km",
          "estimated_duration_min",
          "actual_duration_min",
          "operating_cost_cents",
          "referral_credit_cents",
          "via_handoff_from_driver_id",
        ]) {
          expect(settlementCols).toContain(col);
        }
      } finally {
        drvDb.close();
      }

      // 6. Online atomic VACUUM INTO backup MUST succeed with integrity_check === 'ok' on every migrated DB
      const backup = backupSqliteDatabases({ dataDir });
      expect(backup.backedUpFiles.length).toBeGreaterThanOrEqual(4);
      expect(backup.backedUpFiles.every((f) => f.integrityOk)).toBe(true);
      expect(backup.backedUpPolicies.length).toBe(1);
    });
  }
});
