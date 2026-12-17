import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { cellToBoundary, cellToLatLng, gridDisk, latLngToCell } from "h3-js";
import { GeoPointSchema, VehicleClassSchema, type GeoPoint } from "@openride/protocol";
import { z } from "zod";
import {
  CURITIBA_DEFAULT_CORRIDORS,
  CorridorDefinitionSchema,
  type CorridorDefinition,
} from "./corridors.js";
import { matchPointToCorridor } from "./geometry.js";

export const H3_DEFAULT_RESOLUTION = 9;

export function snapToH3Center(
  lat: number,
  lng: number,
  resolution: number = H3_DEFAULT_RESOLUTION,
): { lat: number; lng: number; h3Cell: string } {
  const h3Cell = latLngToCell(lat, lng, resolution);
  const [centerLat, centerLng] = cellToLatLng(h3Cell);
  return { lat: centerLat, lng: centerLng, h3Cell };
}

export const VehiclePingSchema = GeoPointSchema.extend({
  /** Rotating anonymous session ID — never CPF, plate, or permanent civil identity */
  ephemeralId: z.string().min(3).max(64),
  speedKmh: z.number().min(0).max(160),
  headingDeg: z.number().min(0).max(360).default(0),
  status: z.enum(["available", "on_trip"]).default("available"),
  vehicleClass: VehicleClassSchema.default("sedan"),
  /** Optional public booking alias if driver opts in to appear bookable on map */
  bookableDriverId: z.string().min(2).max(64).optional(),
});
export type VehiclePing = z.infer<typeof VehiclePingSchema>;

export interface ActiveVehicleView {
  ephemeralId: string;
  lat: number;
  lng: number;
  speedKmh: number;
  headingDeg: number;
  status: "available" | "on_trip";
  vehicleClass: "sedan" | "suv" | "executive" | "van";
  h3Cell: string;
  corridorId: string | null;
  corridorName: string | null;
  direction: "forward" | "reverse" | null;
  directionLabel: string | null;
  bookableDriverId?: string;
  updatedAtIso: string;
}

export interface CorridorTelemetrySummary {
  id: string;
  name: string;
  city: string;
  state: string;
  waypoints: GeoPoint[];
  freeFlowSpeedKmh: number;
  activeNow: number;
  availableNow: number;
  onTripNow: number;
  forwardNow: number;
  reverseNow: number;
  passedToday: number;
  avgSpeedKmh: number;
  congestionLevel: "fluido" | "moderado" | "lento";
  demandLastHour: number;
}

export interface H3CellTelemetrySummary {
  cellId: string;
  boundary: Array<[number, number]>;
  activeVehicles: number;
  availableVehicles: number;
  quoteDemandLastHour: number;
  demandSupplyRatio: number;
}

export interface PointRoadIntelligence {
  h3Cell: string;
  dayKey: string;
  radiusRings: number;
  approxRadiusMeters: number;
  nearbyVehiclesInH3Disk: number;
  availableVehiclesInH3Disk: number;
  onTripVehiclesInH3Disk: number;
  passedTodayInH3Disk: number;
  avgSpeedKmhInH3Disk: number | null;
  demandLastHourInH3Disk: number;
  trafficLevel: "sem_dados" | "fluido" | "moderado" | "lento";
  corridor: CorridorTelemetrySummary | null;
  directionLabel: string | null;
}

export interface TelemetrySnapshot {
  generatedAtIso: string;
  dayKey: string;
  h3Resolution: number;
  totals: {
    activeVehicles: number;
    availableVehicles: number;
    onTripVehicles: number;
    totalPassesToday: number;
    activeCorridors: number;
    quoteDemandLastHour: number;
  };
  corridors: CorridorTelemetrySummary[];
  h3Cells: H3CellTelemetrySummary[];
  activeVehicles: ActiveVehicleView[];
}

export interface TelemetryEngineOptions {
  dbPath?: string;
  corridors?: readonly CorridorDefinition[];
  /** Active vehicle ping TTL in RAM (default 60_000 ms). Raw pings are never persisted to disk. */
  pingTtlMs?: number;
  /** Deduplication window per (corridor, ephemeralId) so stopped cars aren't double-counted (default 10 min) */
  passDedupWindowMs?: number;
  h3Resolution?: number;
  /** Cap on simultaneous active vehicle pings retained in RAM (default 2000) */
  maxActivePings?: number;
}

function getBrtDayKey(nowMs: number): string {
  // BRT = UTC-3
  const brt = new Date(nowMs - 3 * 3600_000);
  return brt.toISOString().slice(0, 10);
}

function getUtcHourKey(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 13);
}

interface ActivePingRecord {
  view: ActiveVehicleView;
  expiresAtMs: number;
}

export class TelemetryEngine {
  private readonly db: DatabaseSync;
  private readonly corridors: readonly CorridorDefinition[];
  private readonly pingTtlMs: number;
  private readonly passDedupWindowMs: number;
  private readonly h3Resolution: number;
  private readonly maxActivePings: number;
  private readonly activePings = new Map<string, ActivePingRecord>();
  private readonly cellBoundaryCache = new Map<string, Array<[number, number]>>();
  private static readonly MAX_CELL_BOUNDARY_CACHE = 4000;

  private lastPrunedDayKey = "";

  constructor(options: TelemetryEngineOptions = {}) {
    const dbPath = options.dbPath ?? ":memory:";
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec("PRAGMA busy_timeout = 5000;");

    this.corridors = (options.corridors ?? CURITIBA_DEFAULT_CORRIDORS).map((c) =>
      CorridorDefinitionSchema.parse(c),
    );
    this.pingTtlMs = options.pingTtlMs ?? 60_000;
    this.passDedupWindowMs = options.passDedupWindowMs ?? 10 * 60_000;
    this.h3Resolution = options.h3Resolution ?? H3_DEFAULT_RESOLUTION;
    this.maxActivePings = options.maxActivePings ?? 2000;

    this.initSchema();
    this.pruneOldDailyStats(30);
  }

  /**
   * Keeps aggregated telemetry SQLite bounded on long-running deployments (default 30 days).
   */
  pruneOldDailyStats(retentionDays = 30, nowMs: number = Date.now()): {
    cutoffDayKey: string;
    deletedRows: number;
  } {
    const days = Math.max(1, Math.min(365, Math.round(retentionDays)));
    const cutoffDayKey = getBrtDayKey(nowMs - days * 86_400_000);
    const cutoffHourKey = getUtcHourKey(nowMs - days * 86_400_000);
    let deletedRows = 0;
    deletedRows += Number(
      this.db.prepare(`DELETE FROM corridor_daily_stats WHERE day_key < ?`).run(cutoffDayKey)
        .changes,
    );
    deletedRows += Number(
      this.db.prepare(`DELETE FROM corridor_passes_dedup WHERE day_key < ?`).run(cutoffDayKey)
        .changes,
    );
    deletedRows += Number(
      this.db.prepare(`DELETE FROM h3_daily_stats WHERE day_key < ?`).run(cutoffDayKey).changes,
    );
    deletedRows += Number(
      this.db.prepare(`DELETE FROM h3_passes_dedup WHERE day_key < ?`).run(cutoffDayKey).changes,
    );
    deletedRows += Number(
      this.db.prepare(`DELETE FROM h3_hourly_demand WHERE hour_key < ?`).run(cutoffHourKey).changes,
    );
    this.lastPrunedDayKey = getBrtDayKey(nowMs);
    return { cutoffDayKey, deletedRows };
  }

  private initSchema(): void {
    // LGPD Privacy-by-Design: persist ONLY aggregated corridor & H3 counters, never raw GPS trails.
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS corridor_daily_stats (
        day_key TEXT NOT NULL,
        corridor_id TEXT NOT NULL,
        passed_count INTEGER NOT NULL DEFAULT 0,
        speed_sum REAL NOT NULL DEFAULT 0,
        speed_samples INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day_key, corridor_id)
      );

      CREATE TABLE IF NOT EXISTS corridor_passes_dedup (
        day_key TEXT NOT NULL,
        corridor_id TEXT NOT NULL,
        ephemeral_id TEXT NOT NULL,
        last_counted_ms INTEGER NOT NULL,
        PRIMARY KEY (day_key, corridor_id, ephemeral_id)
      );

      CREATE TABLE IF NOT EXISTS h3_hourly_demand (
        hour_key TEXT NOT NULL,
        h3_cell TEXT NOT NULL,
        corridor_id TEXT,
        quote_count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (hour_key, h3_cell)
      );

      CREATE TABLE IF NOT EXISTS h3_daily_stats (
        day_key TEXT NOT NULL,
        h3_cell TEXT NOT NULL,
        passed_count INTEGER NOT NULL DEFAULT 0,
        speed_sum REAL NOT NULL DEFAULT 0,
        speed_samples INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day_key, h3_cell)
      );

      CREATE TABLE IF NOT EXISTS h3_passes_dedup (
        day_key TEXT NOT NULL,
        h3_cell TEXT NOT NULL,
        ephemeral_id TEXT NOT NULL,
        last_counted_ms INTEGER NOT NULL,
        PRIMARY KEY (day_key, h3_cell, ephemeral_id)
      );
    `);
  }

  private pruneExpired(nowMs: number): void {
    for (const [id, rec] of this.activePings.entries()) {
      if (rec.expiresAtMs <= nowMs) {
        this.activePings.delete(id);
      }
    }
  }

  ingestPing(rawPing: unknown, nowMs: number = Date.now()): ActiveVehicleView {
    const ping = VehiclePingSchema.parse(rawPing);
    this.pruneExpired(nowMs);
    const todayKey = getBrtDayKey(nowMs);
    if (todayKey !== this.lastPrunedDayKey) {
      this.pruneOldDailyStats(30, nowMs);
    }
    if (!this.activePings.has(ping.ephemeralId) && this.activePings.size >= this.maxActivePings) {
      throw new Error(`Telemetry active ping capacity exceeded (${this.maxActivePings})`);
    }

    const h3Cell = latLngToCell(ping.lat, ping.lng, this.h3Resolution);
    const match = matchPointToCorridor(
      { lat: ping.lat, lng: ping.lng },
      ping.headingDeg,
      this.corridors,
    );

    const view: ActiveVehicleView = {
      ephemeralId: ping.ephemeralId,
      lat: ping.lat,
      lng: ping.lng,
      speedKmh: Number(ping.speedKmh.toFixed(1)),
      headingDeg: Math.round(ping.headingDeg),
      status: ping.status,
      vehicleClass: ping.vehicleClass,
      h3Cell,
      corridorId: match?.corridor.id ?? null,
      corridorName: match?.corridor.name ?? null,
      direction: match?.direction ?? null,
      directionLabel: match?.directionLabel ?? null,
      bookableDriverId: ping.bookableDriverId,
      updatedAtIso: new Date(nowMs).toISOString(),
    };

    this.activePings.set(ping.ephemeralId, {
      view,
      expiresAtMs: nowMs + this.pingTtlMs,
    });

    const dayKey = getBrtDayKey(nowMs);
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const h3Dedup = this.db
        .prepare(
          `SELECT last_counted_ms FROM h3_passes_dedup
           WHERE day_key = ? AND h3_cell = ? AND ephemeral_id = ?`,
        )
        .get(dayKey, h3Cell, ping.ephemeralId) as { last_counted_ms: number } | undefined;

      const shouldIncrementH3Pass =
        !h3Dedup || nowMs - h3Dedup.last_counted_ms >= this.passDedupWindowMs;

      if (shouldIncrementH3Pass) {
        this.db
          .prepare(
            `INSERT INTO h3_passes_dedup (day_key, h3_cell, ephemeral_id, last_counted_ms)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(day_key, h3_cell, ephemeral_id)
             DO UPDATE SET last_counted_ms = excluded.last_counted_ms`,
          )
          .run(dayKey, h3Cell, ping.ephemeralId, nowMs);
      }

      this.db
        .prepare(
          `INSERT INTO h3_daily_stats (day_key, h3_cell, passed_count, speed_sum, speed_samples)
           VALUES (?, ?, ?, ?, 1)
           ON CONFLICT(day_key, h3_cell)
           DO UPDATE SET
             passed_count = passed_count + ?,
             speed_sum = speed_sum + excluded.speed_sum,
             speed_samples = speed_samples + 1`,
        )
        .run(dayKey, h3Cell, shouldIncrementH3Pass ? 1 : 0, ping.speedKmh, shouldIncrementH3Pass ? 1 : 0);

      if (match) {
        const corridorId = match.corridor.id;

        const dedup = this.db
          .prepare(
            `SELECT last_counted_ms FROM corridor_passes_dedup
             WHERE day_key = ? AND corridor_id = ? AND ephemeral_id = ?`,
          )
          .get(dayKey, corridorId, ping.ephemeralId) as { last_counted_ms: number } | undefined;

        const shouldIncrementPass =
          !dedup || nowMs - dedup.last_counted_ms >= this.passDedupWindowMs;

        if (shouldIncrementPass) {
          this.db
            .prepare(
              `INSERT INTO corridor_passes_dedup (day_key, corridor_id, ephemeral_id, last_counted_ms)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(day_key, corridor_id, ephemeral_id)
               DO UPDATE SET last_counted_ms = excluded.last_counted_ms`,
            )
            .run(dayKey, corridorId, ping.ephemeralId, nowMs);
        }

        this.db
          .prepare(
            `INSERT INTO corridor_daily_stats (day_key, corridor_id, passed_count, speed_sum, speed_samples)
             VALUES (?, ?, ?, ?, 1)
             ON CONFLICT(day_key, corridor_id)
             DO UPDATE SET
               passed_count = passed_count + ?,
               speed_sum = speed_sum + excluded.speed_sum,
               speed_samples = speed_samples + 1`,
          )
          .run(dayKey, corridorId, shouldIncrementPass ? 1 : 0, ping.speedKmh, shouldIncrementPass ? 1 : 0);
      }

      this.db.exec("COMMIT;");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {
        // Ignore if transaction was never opened (e.g. SQLITE_BUSY during backup)
      }
      throw err;
    }

    return view;
  }

  recordQuoteDemand(point: GeoPoint, nowMs: number = Date.now()): { h3Cell: string; corridorId: string | null } {
    const valid = GeoPointSchema.parse(point);
    const h3Cell = latLngToCell(valid.lat, valid.lng, this.h3Resolution);
    const hourKey = getUtcHourKey(nowMs);
    const match = matchPointToCorridor(valid, undefined, this.corridors);
    const corridorId = match?.corridor.id ?? null;

    this.db
      .prepare(
        `INSERT INTO h3_hourly_demand (hour_key, h3_cell, corridor_id, quote_count)
         VALUES (?, ?, ?, 1)
         ON CONFLICT(hour_key, h3_cell)
         DO UPDATE SET quote_count = quote_count + 1`,
      )
      .run(hourKey, h3Cell, corridorId);

    return { h3Cell, corridorId };
  }

  /**
   * Seeds realistic anonymous daily corridor totals on first boot if today's counters are empty.
   */
  seedBaselinePassesIfEmpty(nowMs: number = Date.now()): void {
    const dayKey = getBrtDayKey(nowMs);
    const existing = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM corridor_daily_stats WHERE day_key = ?`)
      .get(dayKey) as { cnt: number };

    if (existing.cnt > 0) return;

    const baseline: Record<string, { passes: number; speed: number }> = {
      "av-das-torres-aeroporto": { passes: 42, speed: 51 },
      "av-batel": { passes: 29, speed: 31 },
      "av-sete-setembro": { passes: 34, speed: 26 },
      "linha-verde-br476": { passes: 58, speed: 62 },
      "av-candido-abreu": { passes: 21, speed: 37 },
    };

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const stmt = this.db.prepare(
        `INSERT OR IGNORE INTO corridor_daily_stats (day_key, corridor_id, passed_count, speed_sum, speed_samples)
         VALUES (?, ?, ?, ?, ?)`,
      );
      for (const c of this.corridors) {
        const b = baseline[c.id] ?? { passes: 15, speed: c.freeFlowSpeedKmh * 0.8 };
        stmt.run(dayKey, c.id, b.passes, b.speed * 10, 10);
      }
      this.db.exec("COMMIT;");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {
        // Ignore if transaction was never opened
      }
      throw err;
    }
  }

  private getCachedCellBoundary(cellId: string): Array<[number, number]> {
    const cached = this.cellBoundaryCache.get(cellId);
    if (cached) return cached;
    const boundary = cellToBoundary(cellId).map(([lat, lng]) => [lat, lng] as [number, number]);
    if (this.cellBoundaryCache.size >= TelemetryEngine.MAX_CELL_BOUNDARY_CACHE) {
      const oldest = this.cellBoundaryCache.keys().next().value;
      if (oldest !== undefined) this.cellBoundaryCache.delete(oldest);
    }
    this.cellBoundaryCache.set(cellId, boundary);
    return boundary;
  }

  getSnapshot(nowMs: number = Date.now()): TelemetrySnapshot {
    this.pruneExpired(nowMs);
    const dayKey = getBrtDayKey(nowMs);
    const hourKey = getUtcHourKey(nowMs);

    const activeVehicles: ActiveVehicleView[] = [];
    const vehiclesByCorridor = new Map<
      string,
      { total: number; available: number; forward: number; speedSum: number }
    >();
    const vehiclesByCell = new Map<string, { total: number; available: number }>();
    let availableVehicles = 0;

    // Single O(N) pass over active vehicles instead of O(|corridors|*N + |cells|*N)
    for (const rec of this.activePings.values()) {
      const v = rec.view;
      activeVehicles.push(v);
      const isAvail = v.status === "available";
      if (isAvail) availableVehicles += 1;

      if (v.corridorId) {
        let cb = vehiclesByCorridor.get(v.corridorId);
        if (!cb) {
          cb = { total: 0, available: 0, forward: 0, speedSum: 0 };
          vehiclesByCorridor.set(v.corridorId, cb);
        }
        cb.total += 1;
        if (isAvail) cb.available += 1;
        if (v.direction === "forward") cb.forward += 1;
        cb.speedSum += v.speedKmh;
      }

      let cellBucket = vehiclesByCell.get(v.h3Cell);
      if (!cellBucket) {
        cellBucket = { total: 0, available: 0 };
        vehiclesByCell.set(v.h3Cell, cellBucket);
      }
      cellBucket.total += 1;
      if (isAvail) cellBucket.available += 1;
    }

    const dailyRows = this.db
      .prepare(
        `SELECT corridor_id, passed_count, speed_sum, speed_samples
         FROM corridor_daily_stats
         WHERE day_key = ?`,
      )
      .all(dayKey) as Array<{
      corridor_id: string;
      passed_count: number;
      speed_sum: number;
      speed_samples: number;
    }>;
    const dailyByCorridor = new Map(dailyRows.map((r) => [r.corridor_id, r]));

    const demandRows = this.db
      .prepare(
        `SELECT h3_cell, corridor_id, quote_count
         FROM h3_hourly_demand
         WHERE hour_key = ?`,
      )
      .all(hourKey) as Array<{ h3_cell: string; corridor_id: string | null; quote_count: number }>;

    const demandByCell = new Map<string, number>();
    const demandByCorridor = new Map<string, number>();
    let totalDemandLastHour = 0;

    for (const row of demandRows) {
      demandByCell.set(row.h3_cell, row.quote_count);
      totalDemandLastHour += row.quote_count;
      if (row.corridor_id) {
        demandByCorridor.set(
          row.corridor_id,
          (demandByCorridor.get(row.corridor_id) ?? 0) + row.quote_count,
        );
      }
    }

    const corridors: CorridorTelemetrySummary[] = this.corridors.map((c) => {
      const bucket = vehiclesByCorridor.get(c.id);
      const activeNow = bucket?.total ?? 0;
      const availableNow = bucket?.available ?? 0;
      const onTripNow = activeNow - availableNow;
      const forwardNow = bucket?.forward ?? 0;
      const reverseNow = activeNow - forwardNow;

      const daily = dailyByCorridor.get(c.id);
      const passedToday = daily?.passed_count ?? 0;

      let avgSpeedKmh = c.freeFlowSpeedKmh;
      if (activeNow > 0 && bucket) {
        avgSpeedKmh = bucket.speedSum / activeNow;
      } else if (daily && daily.speed_samples > 0) {
        avgSpeedKmh = daily.speed_sum / daily.speed_samples;
      }
      avgSpeedKmh = Number(avgSpeedKmh.toFixed(1));

      const ratio = avgSpeedKmh / c.freeFlowSpeedKmh;
      const congestionLevel: "fluido" | "moderado" | "lento" =
        ratio >= 0.72 ? "fluido" : ratio >= 0.45 ? "moderado" : "lento";

      return {
        id: c.id,
        name: c.name,
        city: c.city,
        state: c.state,
        waypoints: c.waypoints,
        freeFlowSpeedKmh: c.freeFlowSpeedKmh,
        activeNow,
        availableNow,
        onTripNow,
        forwardNow,
        reverseNow,
        passedToday,
        avgSpeedKmh,
        congestionLevel,
        demandLastHour: demandByCorridor.get(c.id) ?? 0,
      };
    });

    // Aggregate H3 cells across all active vehicles & recent quote demand in O(|cells|)
    const allCells = new Set<string>([...vehiclesByCell.keys(), ...demandByCell.keys()]);

    const h3Cells: H3CellTelemetrySummary[] = [...allCells].map((cellId) => {
      const cellBucket = vehiclesByCell.get(cellId);
      const activeInCell = cellBucket?.total ?? 0;
      const availableInCell = cellBucket?.available ?? 0;
      const quoteDemand = demandByCell.get(cellId) ?? 0;
      const boundary = this.getCachedCellBoundary(cellId);
      const demandSupplyRatio =
        availableInCell > 0
          ? Number((quoteDemand / availableInCell).toFixed(2))
          : quoteDemand;

      return {
        cellId,
        boundary,
        activeVehicles: activeInCell,
        availableVehicles: availableInCell,
        quoteDemandLastHour: quoteDemand,
        demandSupplyRatio,
      };
    });

    const totalPassesToday =
      this.corridors.length > 0
        ? corridors.reduce((sum, c) => sum + c.passedToday, 0)
        : Number(
            (
              this.db
                .prepare(`SELECT COALESCE(SUM(passed_count), 0) AS total FROM h3_daily_stats WHERE day_key = ?`)
                .get(dayKey) as { total: number } | undefined
            )?.total ?? 0,
          );

    return {
      generatedAtIso: new Date(nowMs).toISOString(),
      dayKey,
      h3Resolution: this.h3Resolution,
      totals: {
        activeVehicles: activeVehicles.length,
        availableVehicles,
        onTripVehicles: activeVehicles.length - availableVehicles,
        totalPassesToday,
        activeCorridors: corridors.filter((c) => c.activeNow > 0).length,
        quoteDemandLastHour: totalDemandLastHour,
      },
      corridors,
      h3Cells,
      activeVehicles,
    };
  }

  queryPointIntelligence(
    point: GeoPoint,
    headingDeg?: number,
    radiusRings = 2,
    nowMs: number = Date.now(),
  ): PointRoadIntelligence {
    const snap = this.getSnapshot(nowMs);
    const h3Cell = latLngToCell(point.lat, point.lng, this.h3Resolution);
    const rings = Math.max(1, Math.min(5, Math.round(radiusRings)));
    const diskCells = gridDisk(h3Cell, rings);
    const disk = new Set(diskCells);

    const nearbyVehicles = snap.activeVehicles.filter((v) => disk.has(v.h3Cell));
    const nearbyVehiclesInH3Disk = nearbyVehicles.length;
    const availableVehiclesInH3Disk = nearbyVehicles.filter((v) => v.status === "available").length;
    const onTripVehiclesInH3Disk = nearbyVehiclesInH3Disk - availableVehiclesInH3Disk;

    const placeholders = diskCells.map(() => "?").join(", ");
    const statsRow = this.db
      .prepare(
        `SELECT
           COALESCE(SUM(passed_count), 0) AS passed_total,
           COALESCE(SUM(speed_sum), 0) AS speed_sum,
           COALESCE(SUM(speed_samples), 0) AS speed_samples
         FROM h3_daily_stats
         WHERE day_key = ? AND h3_cell IN (${placeholders})`,
      )
      .get(snap.dayKey, ...diskCells) as
      | { passed_total: number; speed_sum: number; speed_samples: number }
      | undefined;

    const passedTodayInH3Disk = Number(statsRow?.passed_total ?? 0);
    const speedSum = Number(statsRow?.speed_sum ?? 0);
    const speedSamples = Number(statsRow?.speed_samples ?? 0);

    let avgSpeedKmhInH3Disk: number | null = null;
    if (nearbyVehiclesInH3Disk > 0) {
      avgSpeedKmhInH3Disk = Number(
        (nearbyVehicles.reduce((acc, v) => acc + v.speedKmh, 0) / nearbyVehiclesInH3Disk).toFixed(1),
      );
    } else if (speedSamples > 0) {
      avgSpeedKmhInH3Disk = Number((speedSum / speedSamples).toFixed(1));
    }

    const demandLastHourInH3Disk = snap.h3Cells.reduce(
      (sum, cell) => (disk.has(cell.cellId) ? sum + cell.quoteDemandLastHour : sum),
      0,
    );

    const trafficLevel: "sem_dados" | "fluido" | "moderado" | "lento" =
      avgSpeedKmhInH3Disk === null || (nearbyVehiclesInH3Disk === 0 && passedTodayInH3Disk === 0)
        ? "sem_dados"
        : avgSpeedKmhInH3Disk >= 38
          ? "fluido"
          : avgSpeedKmhInH3Disk >= 22
            ? "moderado"
            : "lento";

    // H3 Res-9 cell center-to-center distance is ~348m; ring span approx = rings * 350m
    const approxRadiusMeters = rings * 350;

    const match = matchPointToCorridor(point, headingDeg, this.corridors);
    const corridor = match ? (snap.corridors.find((c) => c.id === match.corridor.id) ?? null) : null;

    return {
      h3Cell,
      dayKey: snap.dayKey,
      radiusRings: rings,
      approxRadiusMeters,
      nearbyVehiclesInH3Disk,
      availableVehiclesInH3Disk,
      onTripVehiclesInH3Disk,
      passedTodayInH3Disk,
      avgSpeedKmhInH3Disk,
      demandLastHourInH3Disk,
      trafficLevel,
      corridor,
      directionLabel: match?.directionLabel ?? null,
    };
  }

  removeVehicle(ephemeralId: string): boolean {
    return this.activePings.delete(ephemeralId);
  }

  getCorridors(): readonly CorridorDefinition[] {
    return this.corridors;
  }

  close(): void {
    this.db.close();
  }
}
