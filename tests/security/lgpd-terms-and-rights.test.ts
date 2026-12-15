import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import {
  CURRENT_TERMS_VERSION,
  DriverAuthService,
} from "../../apps/pilot-gateway/src/driver-auth.js";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-lgpd-rights-"));
  tmpDirs.push(dir);
  return dir;
}

function extractCookie(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

// Minimal valid 1x1 PNG buffer for KYC vault upload test
const TINY_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=";

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Onda 8.2 — Termos de Uso, Política LGPD (/termos & /privacidade) & Direitos Art. 18", () => {
  it("migrates legacy driver_accounts without terms columns and preserves existing rows", () => {
    const dir = createTempDir();
    const dbPath = path.join(dir, "auth.sqlite");
    const raw = new DatabaseSync(dbPath);
    raw.exec(`
      CREATE TABLE driver_accounts (
        driver_id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        password_salt TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        display_name TEXT NOT NULL,
        city TEXT NOT NULL,
        pix_key TEXT,
        created_at_iso TEXT NOT NULL
      );
      INSERT INTO driver_accounts VALUES (
        'drv_old_terms', 'old-driver@example.com', 'salt', 'hash', 'Old Driver', 'São Paulo', NULL, '2026-12-01T00:00:00Z'
      );
    `);
    raw.close();

    const auth = new DriverAuthService(dbPath, "test-secret-key-32-chars-minimum!");
    try {
      const rec = auth.getAccountPrivacyRecord("drv_old_terms");
      expect(rec).toBeDefined();
      expect(rec?.email).toBe("old-driver@example.com");
      expect(rec?.termsVersion).toBeUndefined();
      expect(rec?.termsAcceptedAtIso).toBeUndefined();
    } finally {
      auth.close();
    }
  });

  it("serves /termos and /privacidade, persists versioned terms consent, exports LGPD JSON cleanly, and executes deterministic account erasure", async () => {
    const dataDir = createTempDir();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      reviewerPassword: "strong-lgpd-reviewer-pass",
      pixWebhookSecret: "strong-lgpd-pix-webhook-secret-32c!",
      legalOperatorName: "OpenRide Test Operator",
      legalContactEmail: "privacidade@openride.dev",
      legalForum: "Comarca de São Paulo/SP (salvo CDC Art. 101, I).",
      port: 0,
      dataDir,
      supportPix: null,
    });
    gateways.push(gw);

    // 1. Legal pages & public config
    for (const route of ["/termos", "/privacidade"]) {
      const res = await fetch(`${gw.url}${route}`);
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).toContain("Termos e Condições de Uso");
      expect(html).toContain("Lei nº 13.709/2018");
      expect(html).toContain("id=\"privacidade\"");
      expect(html).toContain("id=\"mapa-dados\"");
      expect(html).toContain("id=\"direitos-lgpd\"");
    }

    const cfgRes = await fetch(`${gw.url}/api/public/config`);
    expect(cfgRes.status).toBe(200);
    const cfg = (await cfgRes.json()) as {
      termsVersion: string;
      legalOperatorName: string;
      legalContactEmail: string;
      legalForum: string;
    };
    expect(cfg.termsVersion).toBe(CURRENT_TERMS_VERSION);
    expect(cfg.legalOperatorName).toBe("OpenRide Test Operator");
    expect(cfg.legalContactEmail).toBe("privacidade@openride.dev");
    expect(cfg.legalForum).toContain("São Paulo");

    // 2. Unauthenticated privacy export must fail 401
    expect((await fetch(`${gw.url}/api/me/privacy/export`)).status).toBe(401);
    expect((await fetch(`${gw.url}/api/me/account`, { method: "DELETE" })).status).toBe(401);

    // 3. Register driver with explicit Terms acceptance
    const regRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "lgpd-driver@example.com",
        password: "PasswordSegura123!",
        displayName: "Driver LGPD",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pricePerKmCents: 350,
        minFareCents: 2500,
        operatingCostPerKmCents: 110,
        minNetPerKmCents: 180,
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        termsAccepted: true,
        termsVersion: CURRENT_TERMS_VERSION,
      }),
    });
    expect(regRes.status).toBe(201);
    const cookie = extractCookie(regRes.headers.get("set-cookie"));
    const regJson = (await regRes.json()) as { driver: { driverId: string } };
    const driverId = regJson.driver.driverId;

    // 4. Upload a KYC document into encrypted vault so we verify deletion purges it from disk!
    const uploadRes = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        kind: "cnh_ear",
        mimeType: "image/png",
        dataBase64: TINY_PNG_BASE64,
      }),
    });
    expect(uploadRes.status).toBe(201);
    const uploadJson = (await uploadRes.json()) as { doc: { docId: string } };
    const vaultFilePath = path.join(dataDir, "kyc-vault", `${uploadJson.doc.docId}.enc`);
    expect(fs.existsSync(vaultFilePath)).toBe(true);

    const crlvInitRes = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        kind: "vehicle_crlv",
        mimeType: "image/png",
        dataBase64: TINY_PNG_BASE64,
      }),
    });
    expect(crlvInitRes.status).toBe(201);

    // 5. LGPD Art. 18 export includes versioned consent & excludes password secrets
    const exportRes = await fetch(`${gw.url}/api/me/privacy/export?download=1`, {
      headers: { Cookie: cookie },
    });
    expect(exportRes.status).toBe(200);
    expect(exportRes.headers.get("cache-control")).toBe("no-store");
    expect(exportRes.headers.get("content-disposition")).toContain(`openride-lgpd-export-${driverId}.json`);
    const exportRaw = await exportRes.text();
    expect(exportRaw).not.toContain("password_hash");
    expect(exportRaw).not.toContain("password_salt");
    expect(exportRaw).not.toContain("PasswordSegura123!");
    const exportJson = JSON.parse(exportRaw) as {
      account: { driverId: string; termsVersion: string; termsAcceptedAtIso: string };
      verificationDocuments: Array<{ docId: string }>;
    };
    expect(exportJson.account.driverId).toBe(driverId);
    expect(exportJson.account.termsVersion).toBe(CURRENT_TERMS_VERSION);
    expect(exportJson.account.termsAcceptedAtIso).toBeTruthy();
    expect(exportJson.verificationDocuments.length).toBe(2);

    // 6. Approve driver, push live GPS, accept an open ride, mark IN_PROGRESS
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-lgpd-reviewer-pass" }),
    });
    const revCookie = extractCookie(revLogin.headers.get("set-cookie"));
    const appRes = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: revCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        crlvConfirmed: true,
        appInsuranceConfirmed: true,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      }),
    });
    expect(appRes.status).toBe(200);

    // Re-upload an extra optional CRLV file so vault purge on DELETE /api/me/account is also verified on disk
    const crlvRes = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        kind: "vehicle_crlv",
        mimeType: "image/png",
        dataBase64: TINY_PNG_BASE64,
      }),
    });
    expect(crlvRes.status).toBe(201);
    const crlvDocId = ((await crlvRes.json()) as { doc: { docId: string } }).doc.docId;
    const crlvVaultPath = path.join(dataDir, "kyc-vault", `${crlvDocId}.enc`);
    expect(fs.existsSync(crlvVaultPath)).toBe(true);

    // Push live GPS online
    const gpsRes = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ lat: -23.5614, lng: -46.6559, speedKmh: 20, status: "AVAILABLE" }),
    });
    expect(gpsRes.status).toBe(200);

    // Create & accept an open ride, mark IN_PROGRESS -> delete must return 409!
    const openRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_lgpd_1",
        passengerName: "Passageiro LGPD",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: new Date(Date.now() + 20 * 60_000).toISOString(),
        minPriceCents: 4000,
        maxPriceCents: 7000,
      }),
    });
    expect(openRes.status).toBe(201);
    const reqId = ((await openRes.json()) as { request: { requestId: string } }).request.requestId;

    const accRes = await fetch(`${gw.url}/api/me/open-requests/${reqId}/accept`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ acceptedFareCents: 6000 }),
    });
    expect(accRes.status).toBe(200);
    const bookingId = ((await accRes.json()) as { bookingId: string }).bookingId;

    const startRes = await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ status: "IN_PROGRESS" }),
    });
    expect(startRes.status).toBe(200);

    // 7. Wrong password -> 403
    const badPw = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ password: "WrongPassword123!" }),
    });
    expect(badPw.status).toBe(403);

    // 8. Active IN_PROGRESS ride -> 409
    const activeConflict = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ password: "PasswordSegura123!" }),
    });
    expect(activeConflict.status).toBe(409);

    // Complete ride, then delete account -> 200 with zero-PII SHA-256 receipt!
    const doneRes = await fetch(`${gw.url}/api/me/bookings/${bookingId}/complete`, {
      method: "POST",
      headers: { Cookie: cookie },
    });
    expect(doneRes.status).toBe(200);

    const policyFile = path.join(dataDir, "policies", `${driverId}.json`);
    expect(fs.existsSync(policyFile)).toBe(true);

    const delRes = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ password: "PasswordSegura123!" }),
    });
    expect(delRes.status).toBe(200);
    const delJson = (await delRes.json()) as {
      ok: boolean;
      erasureReceipt: {
        erasureId: string;
        subjectHash: string;
        purgedVaultDocs: number;
        verifiedZeroAccount: boolean;
      };
    };
    expect(delJson.ok).toBe(true);
    expect(delJson.erasureReceipt.verifiedZeroAccount).toBe(true);
    expect(delJson.erasureReceipt.purgedVaultDocs).toBe(1);
    expect(delJson.erasureReceipt.subjectHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(delJson)).not.toContain("lgpd-driver@example.com");

    // Postcondition assertions across every store!
    expect(fs.existsSync(crlvVaultPath)).toBe(false);
    expect(fs.existsSync(policyFile)).toBe(false);
    expect((await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: cookie } })).status).toBe(401);

    const discText = await (await fetch(`${gw.url}/api/directory/discover`)).text();
    expect(discText).not.toContain(driverId);

    const snap = (await (await fetch(`${gw.url}/api/telemetry/snapshot`)).json()) as {
      activeVehicles: Array<{ ephemeralId?: string; bookableDriverId?: string }>;
    };
    expect(Array.isArray(snap.activeVehicles)).toBe(true);
    expect(
      snap.activeVehicles.some(
        (v) =>
          (v.ephemeralId && v.ephemeralId.includes(driverId)) ||
          v.bookableDriverId === driverId,
      ),
    ).toBe(false);
  });
});
