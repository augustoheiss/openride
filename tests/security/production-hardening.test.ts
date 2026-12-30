import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";
import { backupSqliteDatabases } from "../../scripts/backup-sqlite.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()?.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function createTmpDataDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-o4-hardening-"));
  tempDirs.push(dir);
  return dir;
}

function cookiePair(setCookie: string | null): string {
  if (!setCookie) throw new Error("Missing Set-Cookie");
  return setCookie.split(";")[0]!.trim();
}

describe("Onda 4 — Travinhas de Produção: Rate-Limit 429, Colegas Handoff no Painel (Anti-SSRF) & Backup Atômico VACUUM INTO", () => {
  it("enforces brute-force login rate limit (429 after 5 failed attempts + Retry-After) without blocking other accounts", async () => {
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir: createTmpDataDir(),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      loginRateLimitMax: 5,
      loginRateLimitWindowMs: 60_000,
    });
    gateways.push(gw);

    await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Driver Alpha SP",
        email: "alpha-rl@example.com",
        password: "CorrectPassword#2026",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });

    for (let i = 0; i < 5; i++) {
      const fail = await fetch(`${gw.url}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "alpha-rl@example.com", password: "WrongPassword" }),
      });
      expect(fail.status).toBe(401);
    }

    // 6th attempt must be blocked with 429 Too Many Requests + Retry-After header
    const blocked = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "alpha-rl@example.com", password: "CorrectPassword#2026" }),
    });
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);

    // Another driver email is unaffected
    const otherRes = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "other-driver@example.com", password: "WrongPassword" }),
    });
    expect(otherRes.status).toBe(401);
  });

  it("manages trusted handoff peers from /api/me/peers, blocks SSRF & self-handoff, and executes live A2A handoff", async () => {
    const dataDir = createTmpDataDir();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    const regAlpha = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Driver Alpha SP",
        email: "alpha-peer@example.com",
        password: "SyntheticPassword#2026",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    const cookieAlpha = cookiePair(regAlpha.headers.get("set-cookie"));
    const alphaId = ((await regAlpha.json()) as { driver: { driverId: string } }).driver.driverId;

    const regBeta = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Driver Beta SP",
        email: "beta-peer@example.com",
        password: "SyntheticPassword#2026",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5667, lng: -46.7019 },
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    const betaId = ((await regBeta.json()) as { driver: { driverId: string } }).driver.driverId;

    // 1. SSRF attempt (cloud metadata IP) must return 403
    const ssrfRes = await fetch(`${gw.url}/api/me/peers`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieAlpha },
      body: JSON.stringify({ url: "http://169.254.169.254/latest/meta-data" }),
    });
    expect(ssrfRes.status).toBe(403);

    // 2. Self-handoff attempt must return 400
    const selfRes = await fetch(`${gw.url}/api/me/peers`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieAlpha },
      body: JSON.stringify({ driverId: alphaId }),
    });
    expect(selfRes.status).toBe(400);

    // 3. Add Beta as trusted peer via UI API -> 201
    const addPeer = await fetch(`${gw.url}/api/me/peers`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieAlpha },
      body: JSON.stringify({ driverId: betaId, referralCreditCents: 400 }),
    });
    expect(addPeer.status).toBe(201);

    // 4. Block Alpha's schedule on a future 1h window, then request quote on Alpha -> live A2A handoff to Beta!
    const blockStartMs = Date.now() + 48 * 3_600_000;
    const blockStartIso = new Date(blockStartMs).toISOString();
    const blockEndIso = new Date(blockStartMs + 60 * 60_000).toISOString();
    const quoteScheduledIso = new Date(blockStartMs + 15 * 60_000).toISOString();
    const blk = await fetch(`${gw.url}/api/me/block`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieAlpha },
      body: JSON.stringify({
        startAtIso: blockStartIso,
        endAtIso: blockEndIso,
        reason: "busy_test",
      }),
    });
    expect(blk.status).toBe(200);

    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: alphaId,
        passengerId: "pax-handoff-ui",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista, São Paulo" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto de Congonhas (CGH)" },
        scheduledAtIso: quoteScheduledIso,
        allowHandoff: true,
      }),
    });
    expect(quoteRes.status).toBe(200);
    const quoteJson = (await quoteRes.json()) as {
      response: { kind: string; providerDriverId: string; handoffChain: string[] };
    };
    expect(quoteJson.response.kind).toBe("openride.quote_offer");
    expect(quoteJson.response.providerDriverId).toBe(betaId);
    expect(quoteJson.response.handoffChain).toEqual([alphaId, betaId]);

    // 5. Remove Beta peer cleanly
    const delPeer = await fetch(`${gw.url}/api/me/peers/${betaId}`, {
      method: "DELETE",
      headers: { Cookie: cookieAlpha },
    });
    expect(delPeer.status).toBe(200);
    const delJson = (await delPeer.json()) as { trustedPeers: unknown[] };
    expect(delJson.trustedPeers).toHaveLength(0);

    // 6. Online atomic SQLite backup via VACUUM INTO while gateway is running + retention pruning!
    const staleBackupDir = path.join(dataDir, "backups", "2025-01-01");
    fs.mkdirSync(staleBackupDir, { recursive: true });

    const backupRes = backupSqliteDatabases({
      dataDir,
      retentionDays: 14,
      now: new Date("2026-12-14T12:00:00Z"),
    });
    expect(backupRes.backedUpFiles.length).toBeGreaterThanOrEqual(4); // auth, directory, telemetry, gateway-webhooks, driver DBs
    for (const file of backupRes.backedUpFiles) {
      expect(file.integrityOk).toBe(true);
      expect(fs.existsSync(file.target)).toBe(true);
    }
    expect(fs.existsSync(staleBackupDir)).toBe(false);
    expect(backupRes.prunedDirectories).toContain(staleBackupDir);
  });
});
