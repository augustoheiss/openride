import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { OsrmRoutingAdapter } from "@openride/mcp-driver-tools";

const servers: http.Server[] = [];

afterEach(async () => {
  while (servers.length > 0) {
    const srv = servers.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

async function startMockOsrm(
  handler: http.RequestListener,
): Promise<{ url: string; server: http.Server }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  servers.push(server);
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}`, server };
}

const sampleInput = {
  driverBase: { lat: -25.4284, lng: -49.2733 },
  pickup: { lat: -25.432, lng: -49.271 },
  dropoff: { lat: -25.5317, lng: -49.1758 },
  scheduledAtIso: "2026-12-14T14:00:00Z",
};

describe("OsrmRoutingAdapter (Real Road Routing + Fail-Safe Haversine Fallback)", () => {
  it("parses real distance and duration from an OSRM HTTP server", async () => {
    const mock = await startMockOsrm((req, res) => {
      res.setHeader("Content-Type", "application/json");
      const isTrip = req.url?.includes("-49.1758");
      res.end(
        JSON.stringify({
          code: "Ok",
          routes: [
            {
              distance: isTrip ? 21_450 : 1_800,
              duration: isTrip ? 1_620 : 240,
            },
          ],
        }),
      );
    });

    const adapter = new OsrmRoutingAdapter({ baseUrl: mock.url, timeoutMs: 1000 });
    const route = await adapter.estimateRoute(sampleInput);

    expect(route.provider).toBe("osrm-http");
    expect(route.tripKm).toBe(21.45);
    expect(route.tripMinutes).toBe(27);
    expect(route.deadheadKm).toBe(1.8);
    expect(route.deadheadMinutes).toBe(4);
  });

  it("falls back transparently to Haversine on HTTP 500 and opens circuit breaker after 3 failures", async () => {
    let calls = 0;
    const mock = await startMockOsrm((_req, res) => {
      calls += 1;
      res.statusCode = 500;
      res.end("server error");
    });

    const adapter = new OsrmRoutingAdapter({
      baseUrl: mock.url,
      timeoutMs: 500,
      failureThreshold: 3,
      cooldownMs: 30_000,
    });

    for (let i = 0; i < 3; i++) {
      const r = await adapter.estimateRoute(sampleInput);
      expect(r.provider).toBe("haversine-fallback");
      expect(r.tripKm).toBeGreaterThan(10);
    }

    expect(adapter.isCircuitOpen()).toBe(true);
    const callsBeforeOpen = calls;

    const fourth = await adapter.estimateRoute(sampleInput);
    expect(fourth.provider).toBe("haversine-fallback-circuit-open");
    // Must not hit upstream OSRM while circuit is open
    expect(calls).toBe(callsBeforeOpen);
  });

  it("aborts slow OSRM servers at timeoutMs and returns Haversine fallback promptly", async () => {
    const slowMock = await startMockOsrm((_req, _res) => {
      // intentionally hang
    });

    const adapter = new OsrmRoutingAdapter({ baseUrl: slowMock.url, timeoutMs: 250 });
    const started = Date.now();
    const route = await adapter.estimateRoute(sampleInput);
    const elapsed = Date.now() - started;

    expect(route.provider).toBe("haversine-fallback");
    expect(elapsed).toBeLessThan(1200);
  });
});
