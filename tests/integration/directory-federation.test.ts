import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { DriverPolicySchema } from "@openride/protocol";
import { startDriverAgentServer, type RunningDriverAgentServer } from "@openride/agents";
import { FederatedDirectoryService, SsrfBlockedError } from "@openride/directory";

const driverServers: RunningDriverAgentServer[] = [];
const httpServers: http.Server[] = [];
const directories: FederatedDirectoryService[] = [];

afterEach(async () => {
  while (driverServers.length > 0) {
    await driverServers.pop()?.close();
  }
  while (httpServers.length > 0) {
    const srv = httpServers.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
  while (directories.length > 0) {
    directories.pop()?.close();
  }
});

function makePolicy(driverId: string, displayName: string, zones: string[], vehicleClass: "sedan" | "suv") {
  return DriverPolicySchema.parse({
    driverId,
    displayName,
    vehicleClass,
    serviceArea: { city: "Curitiba", state: "PR", coverageZones: zones },
    baseLocation: { lat: -25.432, lng: -49.271 },
    baseFareCents: 1000,
    pricePerKmCents: 350,
    pricePerMinCents: 50,
    minFareCents: 3500,
    operatingCostPerKmCents: 110,
    minNetPerKmCents: 200,
    maxDeadheadKm: 15,
    handoff: { enabled: true, maxHops: 2, timeoutMs: 2500, maxFanOut: 3 },
    compliance: {
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      verificationLevel: "network_vouched",
    },
  });
}

describe("Onda 3 Fatia 3.1 — @openride/directory (Federated A2A Discovery + Anti-SSRF + H3)", () => {
  it("blocks cloud metadata SSRF URLs even when allowLoopback is true", async () => {
    const dir = new FederatedDirectoryService({ nodeId: "dir-local", allowLoopback: true });
    directories.push(dir);

    await expect(
      dir.registerAgent({ url: "http://169.254.169.254/latest/meta-data" }),
    ).rejects.toThrowError(SsrfBlockedError);

    await expect(
      dir.registerAgent({ url: "http://metadata.google.internal/computeMetadata/v1/" }),
    ).rejects.toThrowError(SsrfBlockedError);

    const strictDir = new FederatedDirectoryService({ nodeId: "dir-prod", allowLoopback: false });
    directories.push(strictDir);
    await expect(strictDir.registerAgent({ url: "http://127.0.0.1:4100" })).rejects.toThrowError(
      SsrfBlockedError,
    );
  });

  it("verifies live AgentCards on registration, supports H3 spatial discovery, expires stale heartbeats, and syncs across federated nodes", async () => {
    const drvBeta = await startDriverAgentServer({
      policy: makePolicy("driver-beta", "Beta Executivo", ["Centro", "Batel"], "sedan"),
      port: 0,
    });
    const drvGamma = await startDriverAgentServer({
      policy: makePolicy("driver-gamma", "Gamma SUV", ["Ecoville", "Aeroporto"], "suv"),
      port: 0,
    });
    driverServers.push(drvBeta, drvGamma);

    // Directory Node A registers both live A2A servers
    const dirA = new FederatedDirectoryService({ nodeId: "dir-node-a", allowLoopback: true });
    directories.push(dirA);

    const t0 = Date.now();
    await dirA.registerAgent({
      url: drvBeta.url,
      baseLocation: { lat: -25.432, lng: -49.271 }, // Centro
      ttlSeconds: 60,
      nowMs: t0,
    });
    await dirA.registerAgent({
      url: drvGamma.url,
      baseLocation: { lat: -25.5317, lng: -49.1758 }, // Aeroporto (~14 km away)
      ttlSeconds: 60,
      nowMs: t0,
    });

    // Spatial H3 query near Centro returns Beta but NOT distant Gamma!
    const nearCentro = dirA.discover({
      lat: -25.433,
      lng: -49.272,
      radiusRings: 3,
      nowMs: t0 + 1000,
    });
    expect(nearCentro.map((a) => a.driverId)).toEqual(["driver-beta"]);

    // Filter by vehicleClass=suv returns Gamma
    const suvs = dirA.discover({ city: "Curitiba", vehicleClass: "suv", nowMs: t0 + 1000 });
    expect(suvs.map((a) => a.driverId)).toEqual(["driver-gamma"]);

    // Expose Directory Node A over HTTP and sync into independent Directory Node B!
    const nodeAServer = http.createServer((req, res) => {
      if (req.url?.startsWith("/api/directory/discover")) {
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ agents: dirA.discover({ nowMs: t0 + 2000 }) }));
        return;
      }
      res.statusCode = 404;
      res.end();
    });
    await new Promise<void>((resolve) => nodeAServer.listen(0, "127.0.0.1", () => resolve()));
    httpServers.push(nodeAServer);
    const { port } = nodeAServer.address() as AddressInfo;

    const dirB = new FederatedDirectoryService({ nodeId: "dir-node-b", allowLoopback: true });
    directories.push(dirB);

    const synced = await dirB.syncFromPeerDirectory(`http://127.0.0.1:${port}`, t0 + 2000);
    expect(synced.syncedCount).toBe(2);
    expect(dirB.discover({ city: "Curitiba", nowMs: t0 + 3000 })).toHaveLength(2);

    // After heartbeat TTL expires (61s later), stale agents vanish automatically
    expect(dirA.discover({ city: "Curitiba", nowMs: t0 + 61_000 })).toHaveLength(0);
    expect(dirB.discover({ city: "Curitiba", nowMs: t0 + 61_000 })).toHaveLength(0);
  });
});
