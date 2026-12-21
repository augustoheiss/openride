import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import {
  CARPOOL_MAX_DAILY_ROUTES_PER_DRIVER,
  computeCarpoolSegmentSeatCents,
  evaluateCarpoolCostCap,
  normalizeZone,
  type CarpoolRoutePublishInput,
  type CarpoolWaypoint,
} from "@openride/protocol";
import { computeCorridorH3Cells, computePointH3Disk } from "@openride/directory";
import { formatSaoPauloDateYmd } from "./gateway-helpers.js";

export type CarpoolRouteStatus = "OPEN" | "FULL" | "CANCELLED" | "COMPLETED";

export interface CarpoolRouteRecord {
  routeId: string;
  driverId: string;
  driverDisplayName: string;
  originCity: string;
  originState: string;
  destinationCity: string;
  destinationState: string;
  departureAtIso: string;
  departureDay: string;
  estimatedDistanceKm: number;
  estimatedDurationMin: number;
  estimatedTollsCents: number;
  costSharePerSeatCents: number;
  maxAllowedSeatCents: number;
  seatsTotal: number;
  seatsAvailable: number;
  waypoints: CarpoolWaypoint[];
  corridorH3: string[];
  notes?: string;
  status: CarpoolRouteStatus;
  createdAtIso: string;
  updatedAtIso: string;
}

export interface CarpoolSeatBookingRecord {
  bookingId: string;
  routeId: string;
  driverId: string;
  passengerId: string;
  passengerName: string;
  seatsReserved: number;
  pickupPointId: string;
  pickupLabel: string;
  dropoffPointId: string;
  dropoffLabel: string;
  totalCostShareCents: number;
  platformFeeCents: 0;
  idempotencyKey: string;
  pixPayload?: string;
  status: "CONFIRMED" | "CANCELLED";
  createdAtIso: string;
}

export interface SearchCarpoolRoutesFilter {
  originCity?: string;
  destinationCity?: string;
  originLat?: number;
  originLng?: number;
  destLat?: number;
  destLng?: number;
  corridorRadiusRings?: number;
  minSeats?: number;
  date?: string;
  nowIso?: string;
}

export const CARPOOL_MAX_ACTIVE_FUTURE_ROUTES_PER_DRIVER = 10;
export const CARPOOL_MAX_HORIZON_DAYS = 60;

export type PublishCarpoolRouteResult =
  | { ok: true; route: CarpoolRouteRecord }
  | {
      ok: false;
      code:
        | "CARPOOL_COST_CAP_EXCEEDED"
        | "CARPOOL_DAILY_CAP_EXCEEDED"
        | "CARPOOL_ACTIVE_LIMIT_EXCEEDED"
        | "CARPOOL_HORIZON_EXCEEDED"
        | "INVALID_ACTION";
      reason: string;
      maxAllowedSeatCents?: number;
    };

export type ReserveCarpoolSeatsResult =
  | { ok: true; booking: CarpoolSeatBookingRecord; route: CarpoolRouteRecord; idempotentReplay: boolean }
  | {
      ok: false;
      code: "NOT_FOUND" | "ROUTE_CLOSED" | "SEATS_EXHAUSTED" | "INVALID_WAYPOINT";
      reason: string;
    };

interface RawRouteRow {
  route_id: string;
  driver_id: string;
  driver_display_name: string;
  origin_city: string;
  origin_state: string;
  destination_city: string;
  destination_state: string;
  departure_at_iso: string;
  departure_day: string;
  estimated_distance_km: number;
  estimated_duration_min: number;
  estimated_tolls_cents: number;
  cost_share_per_seat_cents: number;
  max_allowed_seat_cents: number;
  seats_total: number;
  seats_available: number;
  waypoints_json: string;
  corridor_h3_json: string;
  notes: string | null;
  status: CarpoolRouteStatus;
  created_at_iso: string;
  updated_at_iso: string;
}

interface RawBookingRow {
  booking_id: string;
  route_id: string;
  driver_id: string;
  passenger_id: string;
  passenger_name: string;
  seats_reserved: number;
  pickup_point_id: string;
  pickup_label: string;
  dropoff_point_id: string;
  dropoff_label: string;
  total_cost_share_cents: number;
  idempotency_key: string;
  pix_payload: string | null;
  status: "CONFIRMED" | "CANCELLED";
  created_at_iso: string;
}

function rowToRoute(row: RawRouteRow): CarpoolRouteRecord {
  return {
    routeId: row.route_id,
    driverId: row.driver_id,
    driverDisplayName: row.driver_display_name,
    originCity: row.origin_city,
    originState: row.origin_state,
    destinationCity: row.destination_city,
    destinationState: row.destination_state,
    departureAtIso: row.departure_at_iso,
    departureDay: row.departure_day,
    estimatedDistanceKm: row.estimated_distance_km,
    estimatedDurationMin: row.estimated_duration_min,
    estimatedTollsCents: row.estimated_tolls_cents,
    costSharePerSeatCents: row.cost_share_per_seat_cents,
    maxAllowedSeatCents: row.max_allowed_seat_cents,
    seatsTotal: row.seats_total,
    seatsAvailable: row.seats_available,
    waypoints: JSON.parse(row.waypoints_json) as CarpoolWaypoint[],
    corridorH3: JSON.parse(row.corridor_h3_json) as string[],
    notes: row.notes ?? undefined,
    status: row.status,
    createdAtIso: row.created_at_iso,
    updatedAtIso: row.updated_at_iso,
  };
}

function rowToBooking(row: RawBookingRow): CarpoolSeatBookingRecord {
  return {
    bookingId: row.booking_id,
    routeId: row.route_id,
    driverId: row.driver_id,
    passengerId: row.passenger_id,
    passengerName: row.passenger_name,
    seatsReserved: row.seats_reserved,
    pickupPointId: row.pickup_point_id,
    pickupLabel: row.pickup_label,
    dropoffPointId: row.dropoff_point_id,
    dropoffLabel: row.dropoff_label,
    totalCostShareCents: row.total_cost_share_cents,
    platformFeeCents: 0,
    idempotencyKey: row.idempotency_key,
    pixPayload: row.pix_payload ?? undefined,
    status: row.status,
    createdAtIso: row.created_at_iso,
  };
}

/**
 * Wave 16C — Atomic SQLite Carpool Store (shared on `drivers-ledger.sqlite`, 0 extra FDs).
 * Enforces non-profit cost-share cap, daily route frequency cap, H3 corridor search,
 * driver-chosen fixed meeting points, and `BEGIN IMMEDIATE` atomic seat inventory locks.
 */
export class SqliteCarpoolStore {
  constructor(private readonly db: DatabaseSync) {
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS carpool_routes (
        route_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        driver_display_name TEXT NOT NULL,
        origin_city TEXT NOT NULL,
        origin_state TEXT NOT NULL,
        destination_city TEXT NOT NULL,
        destination_state TEXT NOT NULL,
        departure_at_iso TEXT NOT NULL,
        departure_day TEXT NOT NULL,
        estimated_distance_km REAL NOT NULL,
        estimated_duration_min INTEGER NOT NULL,
        estimated_tolls_cents INTEGER NOT NULL DEFAULT 0,
        cost_share_per_seat_cents INTEGER NOT NULL,
        max_allowed_seat_cents INTEGER NOT NULL,
        seats_total INTEGER NOT NULL,
        seats_available INTEGER NOT NULL,
        waypoints_json TEXT NOT NULL,
        corridor_h3_json TEXT NOT NULL,
        notes TEXT,
        status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'FULL', 'CANCELLED', 'COMPLETED')),
        created_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_carpool_routes_driver_day
        ON carpool_routes (driver_id, departure_day, status);
      CREATE INDEX IF NOT EXISTS idx_carpool_routes_status_dep
        ON carpool_routes (status, departure_at_iso);

      CREATE TABLE IF NOT EXISTS carpool_seat_bookings (
        booking_id TEXT PRIMARY KEY,
        route_id TEXT NOT NULL,
        driver_id TEXT NOT NULL,
        passenger_id TEXT NOT NULL,
        passenger_name TEXT NOT NULL,
        seats_reserved INTEGER NOT NULL,
        pickup_point_id TEXT NOT NULL,
        pickup_label TEXT NOT NULL,
        dropoff_point_id TEXT NOT NULL,
        dropoff_label TEXT NOT NULL,
        total_cost_share_cents INTEGER NOT NULL,
        idempotency_key TEXT NOT NULL,
        pix_payload TEXT,
        status TEXT NOT NULL DEFAULT 'CONFIRMED' CHECK(status IN ('CONFIRMED', 'CANCELLED')),
        created_at_iso TEXT NOT NULL,
        UNIQUE(route_id, idempotency_key)
      );

      CREATE INDEX IF NOT EXISTS idx_carpool_bookings_route
        ON carpool_seat_bookings (route_id, status);
    `);
  }

  private withImmediateTx<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const res = fn();
      this.db.exec("COMMIT;");
      return res;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  publishRoute(
    driverId: string,
    driverDisplayName: string,
    input: CarpoolRoutePublishInput,
    nowIso: string = new Date().toISOString(),
  ): PublishCarpoolRouteResult {
    const capEval = evaluateCarpoolCostCap(input);
    if (!capEval.approved) {
      const first = capEval.violations[0]!;
      return {
        ok: false,
        code:
          first.code === "CARPOOL_COST_CAP_EXCEEDED"
            ? "CARPOOL_COST_CAP_EXCEEDED"
            : "INVALID_ACTION",
        reason: first.reason,
        maxAllowedSeatCents: capEval.maxAllowedSeatCents,
      };
    }

    const departureIso = new Date(input.departureAtIso).toISOString();
    const maxHorizonMs = Date.parse(nowIso) + CARPOOL_MAX_HORIZON_DAYS * 86_400_000;
    if (Date.parse(departureIso) > maxHorizonMs) {
      return {
        ok: false,
        code: "CARPOOL_HORIZON_EXCEEDED",
        reason: `Caronas solidárias só podem ser publicadas com até ${CARPOOL_MAX_HORIZON_DAYS} dias de antecedência.`,
      };
    }
    // Use Brazil civil timezone (America/Sao_Paulo) so the 2 routes/day legal cap cannot be bypassed after 21:00 BRT
    const departureDay = formatSaoPauloDateYmd(departureIso);
    const corridorH3 = computeCorridorH3Cells(
      input.waypoints.map((w) => ({ lat: w.lat, lng: w.lng })),
    );

    return this.withImmediateTx<PublishCarpoolRouteResult>(() => {
      const dailyRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM carpool_routes
           WHERE driver_id = ? AND departure_day = ? AND status IN ('OPEN', 'FULL', 'COMPLETED')`,
        )
        .get(driverId, departureDay) as { cnt: number } | undefined;

      if (Number(dailyRow?.cnt ?? 0) >= CARPOOL_MAX_DAILY_ROUTES_PER_DRIVER) {
        return {
          ok: false,
          code: "CARPOOL_DAILY_CAP_EXCEEDED",
          reason: `Limite legal atingido: carona solidária permite no máximo ${CARPOOL_MAX_DAILY_ROUTES_PER_DRIVER} viagens publicadas por dia (${departureDay}) para evitar caracterização de transporte comercial sem EAR.`,
        };
      }

      const activeFutureRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM carpool_routes
           WHERE driver_id = ? AND status IN ('OPEN', 'FULL') AND departure_at_iso > ?`,
        )
        .get(driverId, nowIso) as { cnt: number } | undefined;
      if (Number(activeFutureRow?.cnt ?? 0) >= CARPOOL_MAX_ACTIVE_FUTURE_ROUTES_PER_DRIVER) {
        return {
          ok: false,
          code: "CARPOOL_ACTIVE_LIMIT_EXCEEDED",
          reason: `Limite de ${CARPOOL_MAX_ACTIVE_FUTURE_ROUTES_PER_DRIVER} rotas futuras de carona ativas simultaneamente atingido. Cancele ou conclua uma rota antes de publicar outra.`,
        };
      }

      const routeId = `cpr_${crypto.randomBytes(8).toString("hex")}`;
      this.db
        .prepare(
          `INSERT INTO carpool_routes (
            route_id, driver_id, driver_display_name, origin_city, origin_state,
            destination_city, destination_state, departure_at_iso, departure_day,
            estimated_distance_km, estimated_duration_min, estimated_tolls_cents,
            cost_share_per_seat_cents, max_allowed_seat_cents, seats_total, seats_available,
            waypoints_json, corridor_h3_json, notes, status, created_at_iso, updated_at_iso
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)`,
        )
        .run(
          routeId,
          driverId,
          driverDisplayName,
          input.originCity.trim(),
          input.originState.trim().toUpperCase(),
          input.destinationCity.trim(),
          input.destinationState.trim().toUpperCase(),
          departureIso,
          departureDay,
          input.estimatedDistanceKm,
          input.estimatedDurationMin,
          input.estimatedTollsCents,
          input.costSharePerSeatCents,
          capEval.maxAllowedSeatCents,
          input.seatsTotal,
          input.seatsTotal,
          JSON.stringify(input.waypoints),
          JSON.stringify(corridorH3),
          input.notes?.trim() ?? null,
          nowIso,
          nowIso,
        );

      const created = this.db
        .prepare(`SELECT * FROM carpool_routes WHERE route_id = ?`)
        .get(routeId) as unknown as RawRouteRow;

      return { ok: true, route: rowToRoute(created) };
    });
  }

  getRoute(routeId: string): CarpoolRouteRecord | null {
    const row = this.db
      .prepare(`SELECT * FROM carpool_routes WHERE route_id = ?`)
      .get(routeId) as unknown as RawRouteRow | undefined;
    return row ? rowToRoute(row) : null;
  }

  listByDriver(driverId: string): Array<CarpoolRouteRecord & { bookings: CarpoolSeatBookingRecord[] }> {
    const routes = (
      this.db
        .prepare(`SELECT * FROM carpool_routes WHERE driver_id = ? ORDER BY departure_at_iso DESC LIMIT 100`)
        .all(driverId) as unknown as RawRouteRow[]
    ).map(rowToRoute);

    return routes.map((route) => {
      const bookings = (
        this.db
          .prepare(`SELECT * FROM carpool_seat_bookings WHERE route_id = ? ORDER BY created_at_iso ASC`)
          .all(route.routeId) as unknown as RawBookingRow[]
      ).map(rowToBooking);
      return { ...route, bookings };
    });
  }

  cancelRouteWithAffectedBookings(
    routeId: string,
    driverId: string,
    nowIso: string = new Date().toISOString(),
  ): {
    cancelled: boolean;
    route?: CarpoolRouteRecord;
    affectedBookings: CarpoolSeatBookingRecord[];
  } {
    return this.withImmediateTx(() => {
      const routeRow = this.db
        .prepare(
          `SELECT * FROM carpool_routes
           WHERE route_id = ? AND driver_id = ? AND status IN ('OPEN', 'FULL')`,
        )
        .get(routeId, driverId) as unknown as RawRouteRow | undefined;
      if (!routeRow) {
        return { cancelled: false, affectedBookings: [] };
      }

      const affectedBookings = (
        this.db
          .prepare(
            `SELECT * FROM carpool_seat_bookings
             WHERE route_id = ? AND driver_id = ? AND status = 'CONFIRMED'`,
          )
          .all(routeId, driverId) as unknown as RawBookingRow[]
      ).map(rowToBooking);

      this.db
        .prepare(
          `UPDATE carpool_routes
           SET status = 'CANCELLED', updated_at_iso = ?
           WHERE route_id = ? AND driver_id = ? AND status IN ('OPEN', 'FULL')`,
        )
        .run(nowIso, routeId, driverId);
      this.db
        .prepare(
          `UPDATE carpool_seat_bookings
           SET status = 'CANCELLED'
           WHERE route_id = ? AND driver_id = ? AND status = 'CONFIRMED'`,
        )
        .run(routeId, driverId);

      return {
        cancelled: true,
        route: rowToRoute({ ...routeRow, status: "CANCELLED", updated_at_iso: nowIso }),
        affectedBookings,
      };
    });
  }

  cancelRoute(routeId: string, driverId: string, nowIso: string = new Date().toISOString()): boolean {
    return this.cancelRouteWithAffectedBookings(routeId, driverId, nowIso).cancelled;
  }

  searchRoutes(filter: SearchCarpoolRoutesFilter = {}): CarpoolRouteRecord[] {
    const nowIso = filter.nowIso ?? new Date().toISOString();
    const minSeats = Math.max(1, Math.min(6, filter.minSeats ?? 1));
    const rows = (
      this.db
        .prepare(
          `SELECT * FROM carpool_routes
           WHERE status = 'OPEN' AND seats_available >= ? AND departure_at_iso > ?
           ORDER BY departure_at_iso ASC
           LIMIT 150`,
        )
        .all(minSeats, nowIso) as unknown as RawRouteRow[]
    ).map(rowToRoute);

    const wantedOrigin = filter.originCity ? normalizeZone(filter.originCity) : undefined;
    const wantedDest = filter.destinationCity ? normalizeZone(filter.destinationCity) : undefined;
    const originDisk =
      filter.originLat !== undefined && filter.originLng !== undefined
        ? computePointH3Disk(filter.originLat, filter.originLng, filter.corridorRadiusRings ?? 2)
        : undefined;
    const destDisk =
      filter.destLat !== undefined && filter.destLng !== undefined
        ? computePointH3Disk(filter.destLat, filter.destLng, filter.corridorRadiusRings ?? 2)
        : undefined;

    return rows.filter((route) => {
      if (filter.date && route.departureDay !== filter.date) return false;
      if (wantedOrigin && !normalizeZone(route.originCity).includes(wantedOrigin)) return false;
      if (wantedDest && !normalizeZone(route.destinationCity).includes(wantedDest)) return false;
      if (originDisk && !route.corridorH3.some((c) => originDisk.has(c))) return false;
      if (destDisk && !route.corridorH3.some((c) => destDisk.has(c))) return false;
      return true;
    });
  }

  reserveSeats(input: {
    routeId: string;
    passengerId: string;
    passengerName: string;
    seatsRequested: number;
    pickupPointId: string;
    dropoffPointId: string;
    idempotencyKey: string;
    pixPayloadBuilder?: (amountCents: number, bookingId: string) => string | undefined;
    nowIso?: string;
  }): ReserveCarpoolSeatsResult {
    const nowIso = input.nowIso ?? new Date().toISOString();
    const seats = Math.floor(input.seatsRequested);
    if (!Number.isSafeInteger(seats) || seats < 1 || seats > 6) {
      return {
        ok: false,
        code: "INVALID_WAYPOINT",
        reason: "Informe entre 1 e 6 vagas para reserva.",
      };
    }

    return this.withImmediateTx<ReserveCarpoolSeatsResult>(() => {
      const existing = this.db
        .prepare(
          `SELECT * FROM carpool_seat_bookings
           WHERE route_id = ? AND idempotency_key = ?`,
        )
        .get(input.routeId, input.idempotencyKey) as unknown as RawBookingRow | undefined;
      if (existing) {
        // Prevent cross-account booking leakage when an attacker guesses another passenger's idempotencyKey
        if (existing.passenger_id !== input.passengerId) {
          return {
            ok: false,
            code: "INVALID_WAYPOINT",
            reason: "Chave de idempotência já utilizada por outro passageiro. Gere uma nova chave.",
          };
        }
        const routeRow = this.db
          .prepare(`SELECT * FROM carpool_routes WHERE route_id = ?`)
          .get(input.routeId) as unknown as RawRouteRow;
        return {
          ok: true,
          booking: rowToBooking(existing),
          route: rowToRoute(routeRow),
          idempotentReplay: true,
        };
      }

      const routeRow = this.db
        .prepare(`SELECT * FROM carpool_routes WHERE route_id = ?`)
        .get(input.routeId) as unknown as RawRouteRow | undefined;
      if (!routeRow) {
        return { ok: false, code: "NOT_FOUND", reason: "Rota de carona não encontrada." };
      }

      const route = rowToRoute(routeRow);
      if (route.status !== "OPEN") {
        return {
          ok: false,
          code: route.status === "FULL" ? "SEATS_EXHAUSTED" : "ROUTE_CLOSED",
          reason:
            route.status === "FULL"
              ? "Todas as vagas desta carona já foram preenchidas."
              : `Esta carona não está mais aberta (${route.status}).`,
        };
      }
      if (Date.parse(route.departureAtIso) <= Date.parse(nowIso)) {
        return {
          ok: false,
          code: "ROUTE_CLOSED",
          reason: "Esta carona já atingiu o horário de saída e não aceita novas reservas.",
        };
      }

      // P3 / Wave-29 anti-griefing: cap simultaneous active future carpool reservations per passenger (max 5, including IP-scoped guests)
      const activeCountRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM carpool_seat_bookings b
           JOIN carpool_routes r ON r.route_id = b.route_id
           WHERE b.passenger_id = ? AND b.status = 'CONFIRMED'
             AND r.status IN ('OPEN', 'FULL') AND r.departure_at_iso > ?`,
        )
        .get(input.passengerId, nowIso) as { cnt: number } | undefined;
      if (Number(activeCountRow?.cnt ?? 0) >= 5) {
        return {
          ok: false,
          code: "SEATS_EXHAUSTED",
          reason:
            "Limite de 5 reservas ativas simultâneas de carona atingido. Cancele uma reserva anterior antes de reservar outra.",
        };
      }

      const pickupIdx = route.waypoints.findIndex(
        (w) => w.pointId === input.pickupPointId && (w.kind === "pickup" || w.kind === "both"),
      );
      const dropoffIdx = route.waypoints.findIndex(
        (w) => w.pointId === input.dropoffPointId && (w.kind === "dropoff" || w.kind === "both"),
      );
      if (pickupIdx < 0 || dropoffIdx < 0 || pickupIdx >= dropoffIdx) {
        return {
          ok: false,
          code: "INVALID_WAYPOINT",
          reason:
            "Escolha um ponto de embarque e um ponto de desembarque válidos pré-definidos pelo condutor (na ordem do trajeto).",
        };
      }

      const upd = this.db
        .prepare(
          `UPDATE carpool_routes
           SET seats_available = seats_available - ?,
               status = CASE WHEN seats_available - ? = 0 THEN 'FULL' ELSE 'OPEN' END,
               updated_at_iso = ?
           WHERE route_id = ? AND status = 'OPEN' AND seats_available >= ?`,
        )
        .run(seats, seats, nowIso, input.routeId, seats);

      if (Number(upd.changes ?? 0) === 0) {
        return {
          ok: false,
          code: "SEATS_EXHAUSTED",
          reason: "Vagas insuficientes disponíveis nesta carona.",
        };
      }

      const bookingId = `cpb_${crypto.randomBytes(8).toString("hex")}`;
      // RT-P2-2: Cap passenger seat cost-share proportionally to their actual pickup->dropoff segment
      const perSeatCents = computeCarpoolSegmentSeatCents({
        waypoints: route.waypoints,
        pickupIdx,
        dropoffIdx,
        fullRouteSeatCents: route.costSharePerSeatCents,
      });
      const totalCostShareCents = perSeatCents * seats;
      const pixPayload = input.pixPayloadBuilder?.(totalCostShareCents, bookingId);
      const pickupPt = route.waypoints[pickupIdx]!;
      const dropoffPt = route.waypoints[dropoffIdx]!;

      this.db
        .prepare(
          `INSERT INTO carpool_seat_bookings (
            booking_id, route_id, driver_id, passenger_id, passenger_name, seats_reserved,
            pickup_point_id, pickup_label, dropoff_point_id, dropoff_label,
            total_cost_share_cents, idempotency_key, pix_payload, status, created_at_iso
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CONFIRMED', ?)`,
        )
        .run(
          bookingId,
          input.routeId,
          route.driverId,
          input.passengerId,
          input.passengerName.trim().slice(0, 80),
          seats,
          pickupPt.pointId,
          pickupPt.label,
          dropoffPt.pointId,
          dropoffPt.label,
          totalCostShareCents,
          input.idempotencyKey,
          pixPayload ?? null,
          nowIso,
        );

      const updatedRoute = this.db
        .prepare(`SELECT * FROM carpool_routes WHERE route_id = ?`)
        .get(input.routeId) as unknown as RawRouteRow;
      const createdBooking = this.db
        .prepare(`SELECT * FROM carpool_seat_bookings WHERE booking_id = ?`)
        .get(bookingId) as unknown as RawBookingRow;

      return {
        ok: true,
        booking: rowToBooking(createdBooking),
        route: rowToRoute(updatedRoute),
        idempotentReplay: false,
      };
    });
  }

  listByPassenger(passengerId: string): CarpoolSeatBookingRecord[] {
    return (
      this.db
        .prepare(
          `SELECT * FROM carpool_seat_bookings WHERE passenger_id = ? ORDER BY created_at_iso DESC LIMIT 200`,
        )
        .all(passengerId) as unknown as RawBookingRow[]
    ).map(rowToBooking);
  }

  /** P3: Atomic passenger carpool seat cancellation restoring available seats on future routes */
  cancelSeatBooking(
    bookingId: string,
    passengerId: string,
    nowIso: string = new Date().toISOString(),
  ):
    | { ok: true; booking: CarpoolSeatBookingRecord; route: CarpoolRouteRecord }
    | { ok: false; code: "NOT_FOUND" | "ALREADY_CANCELLED" | "ROUTE_CLOSED"; reason: string } {
    return this.withImmediateTx(() => {
      const bk = this.db
        .prepare(`SELECT * FROM carpool_seat_bookings WHERE booking_id = ? AND passenger_id = ?`)
        .get(bookingId, passengerId) as unknown as RawBookingRow | undefined;
      if (!bk) {
        return { ok: false, code: "NOT_FOUND", reason: "Reserva de carona não encontrada." };
      }
      if (bk.status === "CANCELLED") {
        return { ok: false, code: "ALREADY_CANCELLED", reason: "Esta reserva já foi cancelada." };
      }
      const rt = this.db
        .prepare(`SELECT * FROM carpool_routes WHERE route_id = ?`)
        .get(bk.route_id) as unknown as RawRouteRow | undefined;
      if (!rt) {
        return { ok: false, code: "NOT_FOUND", reason: "Rota da carona não encontrada." };
      }
      if (Date.parse(rt.departure_at_iso) <= Date.parse(nowIso)) {
        return {
          ok: false,
          code: "ROUTE_CLOSED",
          reason: "Não é possível cancelar a reserva após o horário de saída da carona.",
        };
      }
      this.db
        .prepare(`UPDATE carpool_seat_bookings SET status = 'CANCELLED' WHERE booking_id = ?`)
        .run(bookingId);
      if (rt.status === "OPEN" || rt.status === "FULL") {
        this.db
          .prepare(
            `UPDATE carpool_routes
             SET seats_available = MIN(seats_total, seats_available + ?),
                 status = 'OPEN',
                 updated_at_iso = ?
             WHERE route_id = ?`,
          )
          .run(bk.seats_reserved, nowIso, bk.route_id);
      }
      const updatedBk = this.db
        .prepare(`SELECT * FROM carpool_seat_bookings WHERE booking_id = ?`)
        .get(bookingId) as unknown as RawBookingRow;
      const updatedRt = this.db
        .prepare(`SELECT * FROM carpool_routes WHERE route_id = ?`)
        .get(bk.route_id) as unknown as RawRouteRow;
      return {
        ok: true,
        booking: rowToBooking(updatedBk),
        route: rowToRoute(updatedRt),
      };
    });
  }

  /** LGPD Art. 18 cleanup: purge passenger's personal carpool seat bookings & restore open seats on future routes */
  purgePassengerBookings(passengerId: string, nowIso: string = new Date().toISOString()): number {
    return this.withImmediateTx<number>(() => {
      const activeBookings = this.db
        .prepare(
          `SELECT b.route_id, b.seats_reserved, r.status, r.departure_at_iso, r.seats_total
           FROM carpool_seat_bookings b
           JOIN carpool_routes r ON r.route_id = b.route_id
           WHERE b.passenger_id = ? AND b.status = 'CONFIRMED'`,
        )
        .all(passengerId) as Array<{
        route_id: string;
        seats_reserved: number;
        status: string;
        departure_at_iso: string;
        seats_total: number;
      }>;
      for (const bk of activeBookings) {
        if ((bk.status === "OPEN" || bk.status === "FULL") && Date.parse(bk.departure_at_iso) > Date.parse(nowIso)) {
          this.db
            .prepare(
              `UPDATE carpool_routes
               SET seats_available = MIN(seats_total, seats_available + ?),
                   status = 'OPEN',
                   updated_at_iso = ?
               WHERE route_id = ?`,
            )
            .run(bk.seats_reserved, nowIso, bk.route_id);
        }
      }
      const res = this.db
        .prepare(`DELETE FROM carpool_seat_bookings WHERE passenger_id = ?`)
        .run(passengerId);
      return Number(res.changes ?? 0);
    });
  }

  /** LGPD Art. 18 cleanup: cancel active routes and purge BOTH carpool_routes AND carpool_seat_bookings for the driver */
  purgeDriverRoutes(driverId: string): number {
    return this.withImmediateTx<number>(() => {
      const bkRes = this.db
        .prepare(`DELETE FROM carpool_seat_bookings WHERE driver_id = ?`)
        .run(driverId);
      const rtRes = this.db
        .prepare(`DELETE FROM carpool_routes WHERE driver_id = ?`)
        .run(driverId);
      return Number(rtRes.changes ?? 0) + Number(bkRes.changes ?? 0);
    });
  }
}
