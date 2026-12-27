import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { DriverPolicySchema, isWithinWorkingHours } from "@openride/protocol";
import { assertSafeAgentUrl, SsrfBlockedError } from "@openride/directory";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import { parseNaturalRideIntent } from "../../apps/pilot-gateway/src/intent-parser.js";
import {
  startPilotGateway,
  validateRealModeSecrets,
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w65-"));
  tempDirs.push(dir);
  return dir;
}

function extractCookie(setCookie: string | null, name = "openride_session"): string {
  if (!setCookie) throw new Error(`Missing Set-Cookie for ${name}`);
  return setCookie.split(";")[0]!.trim();
}

describe("Onda 6.5 — Production Hardening Regression Suite (P0 + P1 + P2)", () => {
  it("validates real-mode secrets fail-fast, fixes SSRF guard (fc*/IPv6-mapped), BRT workingHours and intent-parser dates", () => {
    expect(() =>
      validateRealModeSecrets({
        networkSecret: "dev-only-change-in-pilot-minimum-32-chars",
        pixWebhookSecret: "short",
        reviewerPassword: "openride-reviewer-dev-password",
        kycVaultKey: "change-me-strong-kyc-vault-secret-min-32-chars",
      }),
    ).toThrowError(/Configuração insegura/);

    expect(() =>
      validateRealModeSecrets({
        networkSecret: "a".repeat(32),
        pixWebhookSecret: "b".repeat(32),
        reviewerPassword: "StrongReviewer!2026",
        kycVaultKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      }),
    ).not.toThrow();

    // Public domains starting with "fc"/"fd" MUST NOT be falsely blocked
    expect(assertSafeAgentUrl("https://fc-drivers.example.com").hostname).toBe(
      "fc-drivers.example.com",
    );
    expect(assertSafeAgentUrl("https://fd-coop.openride.dev").hostname).toBe(
      "fd-coop.openride.dev",
    );

    // IPv4-mapped IPv6 bypasses MUST be blocked
    expect(() =>
      assertSafeAgentUrl("http://[::ffff:169.254.169.254]/latest/meta-data/"),
    ).toThrowError(SsrfBlockedError);
    expect(() => assertSafeAgentUrl("http://[::ffff:127.0.0.1]:4100/")).toThrowError(
      SsrfBlockedError,
    );
    expect(() => assertSafeAgentUrl("http://[::ffff:10.0.0.1]/")).toThrowError(SsrfBlockedError);
    expect(() => assertSafeAgentUrl("http://100.64.0.1/")).toThrowError(SsrfBlockedError);

    // BRT (-03:00) night shift workingHours
    const brPolicy = DriverPolicySchema.parse({
      driverId: "drv-br-tz",
      displayName: "Driver SP TZ",
      vehicleClass: "sedan",
      serviceArea: { city: "São Paulo", state: "SP", coverageZones: ["Paulista"] },
      baseLocation: { lat: -23.5614, lng: -46.6559 },
      baseFareCents: 1000,
      pricePerKmCents: 350,
      pricePerMinCents: 50,
      minFareCents: 3000,
      operatingCostPerKmCents: 110,
      minNetPerKmCents: 190,
      maxDeadheadKm: 20,
      timezone: "America/Sao_Paulo",
      workingHours: [{ dayOfWeek: 1, startHour: 6, endHour: 23 }], // Monday 06:00-23:00 BRT
      handoff: { enabled: true, maxHops: 2, timeoutMs: 3000, maxFanOut: 3 },
      compliance: {
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        verificationLevel: "kyc_verified",
      },
    });
    // Monday 22:00 BRT == Tuesday 01:00 UTC -> MUST be allowed!
    expect(isWithinWorkingHours("2026-12-14T22:00:00-03:00", brPolicy)).toBe(true);
    expect(isWithinWorkingHours("2026-12-15T01:00:00Z", brPolicy)).toBe(true);
    // Monday 23:30 BRT -> outside 06..23
    expect(isWithinWorkingHours("2026-12-14T23:30:00-03:00", brPolicy)).toBe(false);

    // Without timezone, explicit offset -03:00 MUST still be respected
    const noTzPolicy = DriverPolicySchema.parse({ ...brPolicy, timezone: undefined });
    expect(isWithinWorkingHours("2026-12-14T22:00:00-03:00", noTzPolicy)).toBe(true);

    // intent-parser at 22:00 BRT (2026-12-15T01:00:00Z): "amanhã às 08h15" == 2026-12-15 08:15 BRT (11:15 UTC)
    const parsed = parseNaturalRideIntent(
      "Preciso ir do Centro pro Aeroporto amanhã às 08h15",
      "2026-12-15T01:00:00Z",
    );
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.scheduledAtIso).toBe("2026-12-15T11:15:00.000Z");
    }
  });

  it("blocks all reproduced real-mode security/integrity bugs end-to-end", async () => {
    const dataDir = createTmpDataDir();
    let fakeNow = new Date("2026-12-14T20:00:00Z");
    const strongSecret = "s".repeat(36);
    const strongWebhook = "w".repeat(36);
    const strongReviewer = "StrongRevPass!2026";
    const strongVaultKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      strictProductionSecrets: true,
      port: 0,
      dataDir,
      now: () => fakeNow,
      networkSecret: strongSecret,
      pixWebhookSecret: strongWebhook,
      reviewerPassword: strongReviewer,
      kycVaultKey: strongVaultKey,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      directoryRefreshIntervalMs: 150,
    });
    gateways.push(gw);

    // Security headers check
    const cfgRes = await fetch(`${gw.url}/api/public/config`);
    expect(cfgRes.headers.get("x-powered-by")).toBeNull();
    expect(cfgRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(cfgRes.headers.get("x-frame-options")).toBe("DENY");

    // Malformed percent-encoded cookie -> 401 (never 500 URIError!)
    const badCookieRes = await fetch(`${gw.url}/api/auth/me`, {
      headers: { Cookie: "openride_session=%E0%A4%A" },
    });
    expect(badCookieRes.status).toBe(401);

    // Register real driver
    const regRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "hardened@example.com",
        password: "StrongDriverPassword!2026",
        displayName: "Driver Hardened SP",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "hardened-pix@openride.dev",
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regRes.status).toBe(201);
    const driverCookie = extractCookie(regRes.headers.get("set-cookie"));
    const driverId = ((await regRes.json()) as { driver: { driverId: string } }).driver.driverId;
    const drvSrv = gw.drivers.get(driverId)!;

    // API Pix token stored encrypted (never plaintext) in auth.sqlite
    const plainBankToken = "SUPER_SECRET_PIX_API_TOKEN_987654";
    const savePixRes = await fetch(`${gw.url}/api/me/pix`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({
        pixKey: "hardened-pix@openride.dev",
        pixApiProvider: "efi",
        apiBaseUrl: "https://pix.api.example.com",
        apiToken: plainBankToken,
      }),
    });
    expect(savePixRes.status).toBe(200);
    const authDb = new DatabaseSync(path.join(dataDir, "db", "auth.sqlite"), { readOnly: true });
    try {
      const row = authDb
        .prepare(`SELECT api_token FROM driver_pix_api_configs WHERE driver_id = ?`)
        .get(driverId) as { api_token: string };
      expect(row.api_token).toMatch(/^enc:v2:/);
      expect(row.api_token).not.toContain(plainBankToken);
    } finally {
      authDb.close();
    }
    expect(gw.auth.getPixApiConfig(driverId)?.apiToken).toBe(plainBankToken);
    // Reset back to no external API to verify real-mode no-simulator-fallback rule
    gw.auth.updatePixApiConfig(driverId, { provider: "bcb_simulator" });

    // Spoofed X-Forwarded-For MUST NOT bypass 429 login rate-limiter
    let saw429 = false;
    for (let i = 0; i < 6; i++) {
      const r = await fetch(`${gw.url}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Forwarded-For": `203.0.113.${i + 10}` },
        body: JSON.stringify({ email: "hardened@example.com", password: "wrong-password" }),
      });
      if (r.status === 429) saw429 = true;
    }
    expect(saw429).toBe(true);

    // Policy whitelist: cannot inject SSRF trustedPeers or overwrite compliance; AgentCard updates immediately!
    const policyPut = await fetch(`${gw.url}/api/me/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({
        displayName: "Driver Renamed SP",
        trustedPeers: [
          {
            agentId: "evil-ssrf",
            displayName: "Evil",
            url: "http://169.254.169.254/latest/meta-data",
            referralCreditCents: 0,
          },
        ],
        compliance: {
          hasEarDeclaration: false,
          hasAppInsuranceDeclaration: false,
          verificationLevel: "kyc_verified",
        },
      }),
    });
    expect(policyPut.status).toBe(200);
    expect(drvSrv.policy.trustedPeers).toHaveLength(0);
    expect(drvSrv.policy.compliance.verificationLevel).toBe("self_declared");
    const liveCard = (await (await fetch(`${drvSrv.url}/.well-known/agent-card.json`)).json()) as {
      name: string;
    };
    expect(liveCard.name).toContain("Driver Renamed SP");

    // Directory register & sync require reviewer auth in real mode
    const dirRegUnauth = await fetch(`${gw.url}/api/directory/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: drvSrv.url }),
    });
    expect(dirRegUnauth.status).toBe(401);

    const dirSyncUnauth = await fetch(`${gw.url}/api/directory/sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ peerDirectoryUrl: "https://peer.example.com" }),
    });
    expect(dirSyncUnauth.status).toBe(401);

    // Public confirm rejects uncached client-supplied offer.providerUrl (SSRF) in real mode
    const ssrfConfirm = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: "q_nonexistent",
        passengerId: "pax_ssrf",
        offer: {
          kind: "openride.quote_offer",
          quoteId: "q_nonexistent",
          requestId: "req_ssrf",
          providerDriverId: driverId,
          providerDisplayName: "Fake",
          providerUrl: `${gw.url}/api/public/config`,
          handoffChain: [driverId],
          referralCreditCents: 0,
          fareCents: 3000,
          fareBrl: 30,
          estimatedDistanceKm: 5,
          estimatedDurationMin: 10,
          deadheadKm: 1,
          scheduledAtIso: "2026-12-20T14:00:00Z",
          estimatedEndAtIso: "2026-12-20T14:30:00Z",
          expiresAtIso: "2026-12-20T15:00:00Z",
          policyAudit: { deterministic: true, llmInvoked: false, llmTokensUsed: 0, guardPassed: true },
        },
      }),
    });
    expect(ssrfConfirm.status).toBe(404);

    // Real-mode prepaid booking cancellation without external bank API -> refund_pending (NEVER fake refunded!)
    const q1 = (await (
      await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          driverId,
          passengerId: "pax_real_prepaid",
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista" },
          dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
          scheduledAtIso: "2026-12-15T14:00:00Z",
        }),
      })
    ).json()) as { guestPassengerId?: string; response: { quoteId: string } };

    const c1 = (await (
      await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          quoteId: q1.response.quoteId,
          passengerId: q1.guestPassengerId,
          idempotencyKey: "idem-w65-prepaid-1",
          paymentMethod: "pix_api_prepaid",
        }),
      })
    ).json()) as {
      response: { bookingId: string; fareCents: number };
      passengerCancelToken: string;
    };

    // Idempotent confirm replay MUST return the exact same valid passengerCancelToken!
    const c1Replay = (await (
      await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          quoteId: q1.response.quoteId,
          passengerId: q1.guestPassengerId,
          idempotencyKey: "idem-w65-prepaid-1",
          paymentMethod: "pix_api_prepaid",
        }),
      })
    ).json()) as { passengerCancelToken: string };
    expect(c1Replay.passengerCancelToken).toBe(c1.passengerCancelToken);
    const replayStatus = await fetch(
      `${gw.url}/api/public/booking-status/${driverId}/${c1.response.bookingId}?token=${encodeURIComponent(c1Replay.passengerCancelToken)}`,
    );
    expect(replayStatus.status).toBe(200);

    await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-openride-pix-secret": strongWebhook },
      body: JSON.stringify({
        driverId,
        bookingId: c1.response.bookingId,
        endToEndId: "E123456782026121420000000000001",
        paidAmountCents: c1.response.fareCents,
      }),
    });

    // Advance server clock past start time and attempt forged cancelledAtIso -> MUST return 409!
    fakeNow = new Date("2026-12-15T14:05:00Z");
    const forgedCancel = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bookingId: c1.response.bookingId,
        driverId,
        cancelToken: c1.passengerCancelToken,
        cancelledAtIso: "2026-12-15T10:00:00Z",
      }),
    });
    expect(forgedCancel.status).toBe(409);

    // Driver cancels -> refund MUST stay refund_pending (never fake simulator refunded in real mode!)
    const drvCancel = (await (
      await fetch(`${gw.url}/api/me/bookings/${c1.response.bookingId}/cancel`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({ reason: "maintenance" }),
      })
    ).json()) as { response: { paymentStatus: string } };
    expect(drvCancel.response.paymentStatus).toBe("refund_pending");
    expect(gw.paymentAdapter.simulator.refundCallsCount).toBe(0);

    // Second ride: on_trip GPS privacy + /location blocked after COMPLETED
    const q2 = (await (
      await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          driverId,
          passengerId: "pax_gps_priv",
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av Paulista" },
          dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
          scheduledAtIso: "2026-12-16T14:00:00Z",
        }),
      })
    ).json()) as { guestPassengerId?: string; response: { quoteId: string } };
    const c2 = (await (
      await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          quoteId: q2.response.quoteId,
          passengerId: q2.guestPassengerId,
          idempotencyKey: "idem-w65-gps-2",
        }),
      })
    ).json()) as { response: { bookingId: string }; passengerCancelToken: string };

    await fetch(`${gw.url}/api/me/bookings/${c2.response.bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ status: "IN_PROGRESS" }),
    });
    const exactLat = -23.57321;
    const exactLng = -46.65123;
    await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ lat: exactLat, lng: exactLng, speedKmh: 38 }),
    });

    const pubSnap = (await (await fetch(`${gw.url}/api/telemetry/snapshot`)).json()) as {
      activeVehicles: Array<{
        bookableDriverId?: string;
        status: string;
        lat: number;
        lng: number;
      }>;
    };
    expect(pubSnap.activeVehicles).toHaveLength(1);
    expect(pubSnap.activeVehicles[0]!.status).toBe("on_trip");
    expect(pubSnap.activeVehicles[0]!.bookableDriverId).toBeUndefined();
    expect(pubSnap.activeVehicles[0]!.lat).not.toBe(exactLat);

    // Private passenger stream still receives exact coordinates
    const privTrack = (await (
      await fetch(
        `${gw.url}/api/public/booking-status/${driverId}/${c2.response.bookingId}?token=${encodeURIComponent(c2.passengerCancelToken)}`,
      )
    ).json()) as { driverPosition: { lat: number; lng: number } };
    expect(privTrack.driverPosition.lat).toBeCloseTo(exactLat, 5);
    expect(privTrack.driverPosition.lng).toBeCloseTo(exactLng, 5);

    // Complete ride -> /location MUST return 409 (never reopen to IN_PROGRESS!)
    const done = await fetch(`${gw.url}/api/me/bookings/${c2.response.bookingId}/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({}),
    });
    expect(done.status).toBe(200);
    const reopenAttempt = await fetch(
      `${gw.url}/api/me/bookings/${c2.response.bookingId}/location`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({ lat: -23.6, lng: -46.6, speedKmh: 40 }),
      },
    );
    expect(reopenAttempt.status).toBe(409);

    // Going offline removes anonymized on_trip ephemeral ping completely
    const off = (await (
      await fetch(`${gw.url}/api/me/gps/offline`, {
        method: "POST",
        headers: { Cookie: driverCookie },
      })
    ).json()) as { removed: boolean };
    expect(off.removed).toBe(true);
    const snapAfterOff = (await (await fetch(`${gw.url}/api/telemetry/snapshot`)).json()) as {
      totals: { activeVehicles: number };
    };
    expect(snapAfterOff.totals.activeVehicles).toBe(0);

    // Manual block & DELETE /api/me/block/:slotId
    const blkRes = (await (
      await fetch(`${gw.url}/api/me/block`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({
          startAtIso: "2026-12-21T15:00:00Z",
          endAtIso: "2026-12-21T16:00:00Z",
          reason: "almoco",
        }),
      })
    ).json()) as { ok: boolean; slot: { slotId: string } };
    expect(blkRes.ok).toBe(true);
    const delBlk = await fetch(`${gw.url}/api/me/block/${blkRes.slot.slotId}`, {
      method: "DELETE",
      headers: { Cookie: driverCookie },
    });
    expect(delBlk.status).toBe(200);

    // Directory heartbeat keeps agent alive past initial interval
    await new Promise((r) => setTimeout(r, 260));
    expect(gw.directory.discover().length).toBeGreaterThanOrEqual(1);

    // Backup includes policies/*.json and excludes kyc-vault/
    const bak = backupSqliteDatabases({ dataDir, now: new Date("2026-12-14T20:00:00Z") });
    expect(bak.backedUpPolicies.length).toBeGreaterThanOrEqual(1);
    expect(bak.backedUpPolicies.every((p) => p.endsWith(".json"))).toBe(true);
    expect(fs.existsSync(path.join(bak.snapshotDir, "kyc-vault"))).toBe(false);
  });
});
