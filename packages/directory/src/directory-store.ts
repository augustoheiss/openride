import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  normalizeZone,
  type ComplianceDeclaration,
  type VehicleClass,
} from "@openride/protocol";

export interface DirectoryAgentRecord {
  driverId: string;
  displayName: string;
  url: string;
  city: string;
  state: string;
  coverageZones: string[];
  h3Cells: string[];
  vehicleClass: VehicleClass;
  acceptsScheduled: boolean;
  supportsHandoff: boolean;
  compliance: ComplianceDeclaration;
  sourceDirectory: string;
  registeredAtIso: string;
  expiresAtIso: string;
}

export interface DirectoryStoreQuery {
  city?: string;
  state?: string;
  zone?: string;
  vehicleClass?: VehicleClass;
  supportsHandoff?: boolean;
  h3SearchCells?: ReadonlySet<string>;
}

interface RawRow {
  driver_id: string;
  display_name: string;
  url: string;
  city: string;
  state: string;
  coverage_zones_json: string;
  h3_cells_json: string;
  vehicle_class: VehicleClass;
  accepts_scheduled: number;
  supports_handoff: number;
  compliance_json: string;
  source_directory: string;
  registered_at_iso: string;
  expires_at_iso: string;
}

function rowToRecord(row: RawRow): DirectoryAgentRecord {
  return {
    driverId: row.driver_id,
    displayName: row.display_name,
    url: row.url,
    city: row.city,
    state: row.state,
    coverageZones: JSON.parse(row.coverage_zones_json) as string[],
    h3Cells: JSON.parse(row.h3_cells_json) as string[],
    vehicleClass: row.vehicle_class,
    acceptsScheduled: Boolean(row.accepts_scheduled),
    supportsHandoff: Boolean(row.supports_handoff),
    compliance: JSON.parse(row.compliance_json) as ComplianceDeclaration,
    sourceDirectory: row.source_directory,
    registeredAtIso: row.registered_at_iso,
    expiresAtIso: row.expires_at_iso,
  };
}

export class SqliteDirectoryStore {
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
      CREATE TABLE IF NOT EXISTS federated_agents (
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

      CREATE INDEX IF NOT EXISTS idx_directory_expiry ON federated_agents (expires_at_iso);
    `);
  }

  get(driverId: string): DirectoryAgentRecord | undefined {
    const row = this.db
      .prepare(`SELECT * FROM federated_agents WHERE driver_id = ?`)
      .get(driverId) as unknown as RawRow | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  upsert(record: DirectoryAgentRecord): void {
    this.db
      .prepare(
        `INSERT INTO federated_agents (
          driver_id, display_name, url, city, state, coverage_zones_json,
          h3_cells_json, vehicle_class, accepts_scheduled, supports_handoff,
          compliance_json, source_directory, registered_at_iso, expires_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(driver_id) DO UPDATE SET
          display_name = excluded.display_name,
          url = excluded.url,
          city = excluded.city,
          state = excluded.state,
          coverage_zones_json = excluded.coverage_zones_json,
          h3_cells_json = excluded.h3_cells_json,
          vehicle_class = excluded.vehicle_class,
          accepts_scheduled = excluded.accepts_scheduled,
          supports_handoff = excluded.supports_handoff,
          compliance_json = excluded.compliance_json,
          source_directory = excluded.source_directory,
          registered_at_iso = excluded.registered_at_iso,
          expires_at_iso = excluded.expires_at_iso`,
      )
      .run(
        record.driverId,
        record.displayName,
        record.url,
        record.city,
        record.state,
        JSON.stringify(record.coverageZones),
        JSON.stringify(record.h3Cells),
        record.vehicleClass,
        record.acceptsScheduled ? 1 : 0,
        record.supportsHandoff ? 1 : 0,
        JSON.stringify(record.compliance),
        record.sourceDirectory,
        record.registeredAtIso,
        record.expiresAtIso,
      );
  }

  pruneExpired(nowIso: string = new Date().toISOString()): number {
    const res = this.db
      .prepare(`DELETE FROM federated_agents WHERE expires_at_iso <= ?`)
      .run(nowIso);
    return Number(res.changes);
  }

  query(filter: DirectoryStoreQuery = {}, nowIso: string = new Date().toISOString()): DirectoryAgentRecord[] {
    const rows = this.db
      .prepare(`SELECT * FROM federated_agents WHERE expires_at_iso > ? ORDER BY driver_id ASC`)
      .all(nowIso) as unknown as RawRow[];

    const records = rows.map(rowToRecord);
    const wantedCity = filter.city ? normalizeZone(filter.city) : undefined;
    const wantedState = filter.state ? filter.state.trim().toUpperCase() : undefined;
    const wantedZone = filter.zone ? normalizeZone(filter.zone) : undefined;

    return records.filter((rec) => {
      if (wantedCity && normalizeZone(rec.city) !== wantedCity) return false;
      if (wantedState && rec.state.toUpperCase() !== wantedState) return false;
      if (wantedZone && !rec.coverageZones.some((z) => normalizeZone(z) === wantedZone)) {
        return false;
      }
      if (filter.vehicleClass && rec.vehicleClass !== filter.vehicleClass) return false;
      if (filter.supportsHandoff !== undefined && rec.supportsHandoff !== filter.supportsHandoff) {
        return false;
      }
      if (filter.h3SearchCells && filter.h3SearchCells.size > 0) {
        const hit = rec.h3Cells.some((cell) => filter.h3SearchCells!.has(cell));
        if (!hit) return false;
      }
      return true;
    });
  }

  remove(driverId: string): boolean {
    const res = this.db.prepare(`DELETE FROM federated_agents WHERE driver_id = ?`).run(driverId);
    return Number(res.changes) > 0;
  }

  close(): void {
    this.db.close();
  }
}
