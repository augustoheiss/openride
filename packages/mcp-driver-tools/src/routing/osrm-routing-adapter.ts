import type { GeoPoint, RouteEstimate, RoutingPort } from "@openride/protocol";
import { HaversineRouteEstimator } from "./haversine-estimator.js";

export interface OsrmRoutingAdapterOptions {
  /** Base URL of an OSRM HTTP server (e.g. http://127.0.0.1:5000). Empty disables remote calls. */
  baseUrl?: string;
  /** Hard timeout per routing request before falling back to Haversine (default 1500 ms) */
  timeoutMs?: number;
  /** Number of consecutive failures before opening circuit breaker (default 3) */
  failureThreshold?: number;
  /** Cooldown before retrying OSRM after circuit opens (default 60_000 ms) */
  cooldownMs?: number;
  fetchImpl?: typeof fetch;
}

interface OsrmRouteResponse {
  code?: string;
  routes?: Array<{
    distance?: number;
    duration?: number;
  }>;
}

/**
 * Production-ready OSRM road-routing adapter implementing RoutingPort with strict timeout,
 * circuit breaker, and transparent fallback to HaversineRouteEstimator so quotes never stall.
 */
export class OsrmRoutingAdapter implements RoutingPort {
  private readonly baseUrl?: string;
  private readonly timeoutMs: number;
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly fallback = new HaversineRouteEstimator();

  private consecutiveFailures = 0;
  private circuitOpenUntilMs = 0;

  constructor(options: OsrmRoutingAdapterOptions = {}) {
    this.baseUrl = options.baseUrl?.replace(/\/+$/, "") || undefined;
    this.timeoutMs = options.timeoutMs ?? 1500;
    this.failureThreshold = options.failureThreshold ?? 3;
    this.cooldownMs = options.cooldownMs ?? 60_000;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  isCircuitOpen(nowMs: number = Date.now()): boolean {
    return this.circuitOpenUntilMs > nowMs;
  }

  private async queryLeg(from: GeoPoint, to: GeoPoint): Promise<{ km: number; minutes: number }> {
    const url = `${this.baseUrl}/route/v1/driving/${from.lng},${from.lat};${to.lng},${to.lat}?overview=false`;
    const res = await this.fetchImpl(url, {
      method: "GET",
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!res.ok) {
      throw new Error(`OSRM HTTP ${res.status}`);
    }

    const body = (await res.json()) as OsrmRouteResponse;
    const first = body.routes?.[0];
    if (body.code !== "Ok" || typeof first?.distance !== "number" || typeof first?.duration !== "number") {
      throw new Error("OSRM returned invalid route payload");
    }

    return {
      km: Number(Math.max(0.1, first.distance / 1000).toFixed(2)),
      minutes: Math.max(1, Math.ceil(first.duration / 60)),
    };
  }

  async estimateRoute(input: {
    driverBase: GeoPoint;
    pickup: GeoPoint;
    dropoff: GeoPoint;
    scheduledAtIso: string;
  }): Promise<RouteEstimate> {
    const nowMs = Date.now();
    if (!this.baseUrl || this.isCircuitOpen(nowMs)) {
      const fb = await this.fallback.estimateRoute(input);
      return {
        ...fb,
        provider: this.baseUrl ? "haversine-fallback-circuit-open" : fb.provider,
      };
    }

    try {
      const [trip, deadhead] = await Promise.all([
        this.queryLeg(input.pickup, input.dropoff),
        this.queryLeg(input.driverBase, input.pickup),
      ]);

      this.consecutiveFailures = 0;
      this.circuitOpenUntilMs = 0;

      return {
        tripKm: Math.max(0.5, trip.km),
        tripMinutes: Math.max(5, trip.minutes),
        deadheadKm: Math.max(0, deadhead.km),
        deadheadMinutes: deadhead.km === 0 ? 0 : Math.max(2, deadhead.minutes),
        provider: "osrm-http",
      };
    } catch {
      this.consecutiveFailures += 1;
      if (this.consecutiveFailures >= this.failureThreshold) {
        this.circuitOpenUntilMs = Date.now() + this.cooldownMs;
      }
      const fb = await this.fallback.estimateRoute(input);
      return {
        ...fb,
        provider: "haversine-fallback",
      };
    }
  }
}
