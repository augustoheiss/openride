import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { DriverPolicySchema, HmacJwtPeerAuth } from "@openride/protocol";
import { SqliteScheduleLedger } from "@openride/mcp-driver-tools";
import {
  OpenAiCompatibleLlmAdapter,
  PassengerAgentClient,
  loadDriverPolicyFromFile,
  saveDriverPolicyAtomic,
  startDriverAgentServer,
  type RunningDriverAgentServer,
} from "@openride/agents";

const servers: RunningDriverAgentServer[] = [];
const rawHttpServers: http.Server[] = [];
const tempDirs: string[] = [];

afterEach(async () => {
  while (servers.length > 0) {
    await servers.pop()?.close();
  }
  while (rawHttpServers.length > 0) {
    const srv = rawHttpServers.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function makePolicy(driverId: string, displayName: string, timeoutMs = 450) {
  return DriverPolicySchema.parse({
    driverId,
    displayName,
    vehicleClass: "sedan",
    serviceArea: {
      city: "Curitiba",
      state: "PR",
      coverageZones: ["Centro", "Batel", "Aeroporto Afonso Pena"],
    },
    baseLocation: { lat: -25.4284, lng: -49.2733 },
    baseFareCents: 1000,
    pricePerKmCents: 340,
    pricePerMinCents: 50,
    minFareCents: 3500,
    operatingCostPerKmCents: 110,
    minNetPerKmCents: 200,
    maxDeadheadKm: 15,
    handoff: { enabled: true, maxHops: 2, timeoutMs, maxFanOut: 5 },
    compliance: {
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      verificationLevel: "network_vouched",
    },
  });
}

async function startHangingServer(): Promise<{ url: string; server: http.Server }> {
  const server = http.createServer((_req, _res) => {
    // Intentionally never responds to simulate hung network peer
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  rawHttpServers.push(server);
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}`, server };
}

describe("Onda 2 Fatia 2.0 — Resilience, Circuit Breaker, Disk SQLite & Atomic Policy", () => {
  it("completes parallel handoff with healthy peer even when sibling peers are offline or hanging past timeoutMs", async () => {
    const peerAuth = new HmacJwtPeerAuth("resilience-secret-key-minimum-32-chars", [
      "driver-alfa",
      "driver-healthy",
      "driver-dead",
      "driver-slow",
    ]);

    const healthy = await startDriverAgentServer({
      policy: makePolicy("driver-healthy", "Colega Saudável"),
      port: 0,
      peerAuth,
    });
    servers.push(healthy);

    const hanging = await startHangingServer();

    const alfaPolicy = makePolicy("driver-alfa", "Alfa Titular", 400);
    alfaPolicy.trustedPeers = [
      {
        agentId: "driver-dead",
        displayName: "Colega Offline",
        url: "http://127.0.0.1:1", // guaranteed connection refused
        referralCreditCents: 300,
      },
      {
        agentId: "driver-slow",
        displayName: "Colega Travado",
        url: hanging.url,
        referralCreditCents: 300,
      },
      {
        agentId: "driver-healthy",
        displayName: "Colega Saudável",
        url: healthy.url,
        referralCreditCents: 300,
      },
    ];

    const alfa = await startDriverAgentServer({
      policy: alfaPolicy,
      port: 0,
      peerAuth,
    });
    servers.push(alfa);

    // Block Alfa's 11:00..12:00 slot manually
    const blocked = alfa.ledger.blockSlot({
      driverId: "driver-alfa",
      startAtIso: "2026-12-14T11:00:00Z",
      endAtIso: "2026-12-14T12:00:00Z",
      reason: "almoco",
    });
    expect(blocked.ok).toBe(true);

    const passenger = new PassengerAgentClient();
    const startedAt = Date.now();
    const res = await passenger.requestQuote(alfa.url, {
      kind: "openride.quote_request",
      requestId: "req-resilience-1",
      passengerId: "pax-1",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
      scheduledAtIso: "2026-12-14T11:15:00Z",
      passengersCount: 1,
      allowHandoff: true,
    });
    const elapsedMs = Date.now() - startedAt;

    expect(res.response.kind).toBe("openride.quote_offer");
    if (res.response.kind === "openride.quote_offer") {
      expect(res.response.providerDriverId).toBe("driver-healthy");
      expect(res.response.viaHandoffFromDriverId).toBe("driver-alfa");
    }
    // Must stay bounded around timeoutMs (400ms), never hang indefinitely
    expect(elapsedMs).toBeLessThan(2000);

    // Circuit breaker opens after 3 consecutive failures on dead peer
    for (let i = 0; i < 2; i++) {
      await alfa.handoffCoordinator.delegateToPeers({
        kind: "openride.quote_request",
        requestId: `req-cb-${i}`,
        passengerId: "pax-cb",
        pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
        dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
        scheduledAtIso: "2026-12-14T11:15:00Z",
        passengersCount: 1,
        allowHandoff: true,
      });
    }

    expect(alfa.handoffCoordinator.getCircuitStatus("driver-dead").open).toBe(true);
    const fourth = await alfa.handoffCoordinator.delegateToPeers({
      kind: "openride.quote_request",
      requestId: "req-cb-4",
      passengerId: "pax-cb",
      pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
      dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
      scheduledAtIso: "2026-12-14T11:15:00Z",
      passengersCount: 1,
      allowHandoff: true,
    });
    expect(fourth.skippedPeers).toContain("driver-dead");
    expect(fourth.attemptedPeers).not.toContain("driver-dead");
  });

  it("persists confirmed bookings, manual blocks, and webhook deduplication in real SQLite file on disk", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-sqlite-"));
    tempDirs.push(tmpDir);
    const dbPath = path.join(tmpDir, "driver-alfa.sqlite");

    const ledger1 = new SqliteScheduleLedger(dbPath);
    const confirmed = ledger1.confirmSlot({
      driverId: "driver-alfa",
      passengerId: "pax-disk",
      quoteId: "q-disk-1",
      requestId: "req-disk-1",
      idempotencyKey: "idem-disk-1",
      startAtIso: "2026-12-15T10:00:00Z",
      endAtIso: "2026-12-15T11:00:00Z",
      fareCents: 7500,
      bookingId: "bk-disk-1",
    });
    expect(confirmed.ok).toBe(true);
    expect(ledger1.tryMarkWebhookProcessed("wamid.abc123")).toBe(true);
    expect(ledger1.tryMarkWebhookProcessed("wamid.abc123")).toBe(false);
    ledger1.close();

    // Reopen fresh connection from disk and verify durability
    const ledger2 = new SqliteScheduleLedger(dbPath);
    try {
      const slots = ledger2.listActiveSlots("driver-alfa");
      expect(slots).toHaveLength(1);
      expect(slots[0]?.bookingId).toBe("bk-disk-1");
      expect(ledger2.isAvailable("driver-alfa", "2026-12-15T10:30:00Z", "2026-12-15T11:30:00Z")).toBe(false);
      expect(ledger2.tryMarkWebhookProcessed("wamid.abc123")).toBe(false);
    } finally {
      ledger2.close();
    }
  });

  it("writes DriverPolicy atomically and rejects invalid updates without corrupting disk file", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-policy-"));
    tempDirs.push(tmpDir);
    const policyPath = path.join(tmpDir, "driver-alfa.json");

    const valid = makePolicy("driver-alfa", "Alfa Original");
    saveDriverPolicyAtomic(policyPath, valid);

    expect(() =>
      saveDriverPolicyAtomic(policyPath, { ...valid, minFareCents: -500 }),
    ).toThrow();

    const reloaded = loadDriverPolicyFromFile(policyPath);
    expect(reloaded.displayName).toBe("Alfa Original");
    expect(reloaded.minFareCents).toBe(3500);
  });

  it("degrades OpenAiCompatibleLlmAdapter gracefully to deterministic mode on upstream 500 error", async () => {
    const failingLlmServer = http.createServer((_req, res) => {
      res.statusCode = 500;
      res.end("upstream error");
    });
    await new Promise<void>((resolve) => failingLlmServer.listen(0, "127.0.0.1", () => resolve()));
    rawHttpServers.push(failingLlmServer);
    const { port } = failingLlmServer.address() as AddressInfo;

    const adapter = new OpenAiCompatibleLlmAdapter({
      baseUrl: `http://127.0.0.1:${port}/v1`,
      apiKey: "synthetic-test-key",
      model: "test-model",
      timeoutMs: 500,
    });

    const policy = makePolicy("driver-llm-fallback", "Motorista Fallback");
    const proposal = await adapter.evaluateException({
      policy,
      originalRequest: {
        kind: "openride.quote_request",
        requestId: "req-fb",
        passengerId: "pax-fb",
        pickup: { lat: -25.43, lng: -49.27, zoneLabel: "Centro" },
        dropoff: { lat: -25.53, lng: -49.17, zoneLabel: "Aeroporto Afonso Pena" },
        scheduledAtIso: "2026-12-14T14:00:00Z",
        passengersCount: 1,
        allowHandoff: false,
      },
      currentOffer: {
        kind: "openride.quote_offer",
        quoteId: "q-fb",
        requestId: "req-fb",
        providerDriverId: policy.driverId,
        providerDisplayName: policy.displayName,
        providerUrl: "http://127.0.0.1:4000",
        handoffChain: [policy.driverId],
        referralCreditCents: 0,
        fareCents: 8500,
        fareBrl: 85,
        estimatedDistanceKm: 18,
        estimatedDurationMin: 25,
        deadheadKm: 1,
        scheduledAtIso: "2026-12-14T14:00:00Z",
        estimatedEndAtIso: "2026-12-14T14:40:00Z",
        expiresAtIso: "2026-12-14T14:10:00Z",
        policyAudit: { deterministic: true, llmInvoked: false, llmTokensUsed: 0, guardPassed: true },
      },
      counterOffer: {
        kind: "openride.counter_offer",
        quoteId: "q-fb",
        passengerId: "pax-fb",
        proposedFareCents: 8000,
        extraWaitMinutes: 0,
        notes: "Aceita R$ 80?",
      },
      route: { tripKm: 18, tripMinutes: 25, deadheadKm: 1, deadheadMinutes: 5, provider: "test" },
    });

    expect(proposal.llmInvoked).toBe(false);
    expect(proposal.tokensUsed).toBe(0);
    expect(proposal.decision).toBe("accept_proposed");
    expect(proposal.proposedFareCents).toBe(8000);
  });
});
