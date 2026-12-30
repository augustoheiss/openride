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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-o5-kyc-"));
  tempDirs.push(dir);
  return dir;
}

function cookiePair(setCookie: string | null): string {
  if (!setCookie) throw new Error("Missing Set-Cookie");
  return setCookie.split(";")[0]!.trim();
}

describe("Onda 5 — Gate CNH + EAR, Cofre AES-256-GCM, Expurgo LGPD, Convite Fechado & Expiração Automática", () => {
  it("enforces invite code, blocks unverified drivers, encrypts CNH in vault, purges on approval and suspends on CNH expiry", async () => {
    const dataDir = createTmpDataDir();
    const gw = await startPilotGateway({
      mode: "real", // Secure by Default: requireKyc === true!
      port: 0,
      dataDir,
      inviteCode: "PILOTO-CONVITE-2026",
      reviewerPassword: "ReviewerStrongPassword#2026",
      kycVaultKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    expect(gw.requireKyc).toBe(true);

    // 1. Public config reports requireKyc + inviteCodeRequired
    const cfg = (await (await fetch(`${gw.url}/api/public/config`)).json()) as {
      requireKyc: boolean;
      inviteCodeRequired: boolean;
    };
    expect(cfg.requireKyc).toBe(true);
    expect(cfg.inviteCodeRequired).toBe(true);

    // 2. Registration without valid invite code is rejected with 403
    const noInvite = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Driver Uninvited SP",
        email: "uninvited@example.com",
        password: "SyntheticPassword#2026",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(noInvite.status).toBe(403);

    // 3. Registration WITH valid invite code succeeds -> starts PENDING_DOCUMENTS (NOT published!)
    const regOk = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        inviteCode: "PILOTO-CONVITE-2026",
        displayName: "Driver Alpha SP",
        email: "alpha-kyc@example.com",
        password: "SyntheticPassword#2026",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "pix-alpha-kyc@example.com",
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regOk.status).toBe(201);
    const driverCookie = cookiePair(regOk.headers.get("set-cookie"));
    const regJson = (await regOk.json()) as {
      agentActive: boolean;
      verificationStatus: string;
      driver: { driverId: string };
    };
    const driverId = regJson.driver.driverId;
    expect(regJson.agentActive).toBe(false);
    expect(regJson.verificationStatus).toBe("PENDING_DOCUMENTS");

    // 4. Unverified driver MUST NOT appear in public drivers or directory, and quote MUST fail with 403 DRIVER_NOT_VERIFIED
    const pubBefore = (await (await fetch(`${gw.url}/api/public/drivers`)).json()) as {
      drivers: unknown[];
    };
    expect(pubBefore.drivers).toHaveLength(0);

    const dirBefore = (await (await fetch(`${gw.url}/api/directory/discover`)).json()) as {
      agents: unknown[];
    };
    expect(dirBefore.agents).toHaveLength(0);

    const quoteBlocked = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        passengerId: "pax-test",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista, São Paulo" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto de Congonhas (CGH)" },
        scheduledAtIso: new Date(Date.now() + 48 * 3_600_000).toISOString(),
      }),
    });
    expect(quoteBlocked.status).toBe(403);
    expect(((await quoteBlocked.json()) as { code: string }).code).toBe("DRIVER_NOT_VERIFIED");

    // 5. Malicious SVG/HTML spoofed as CNH document MUST be rejected by magic-bytes check (415)
    const maliciousSvg = Buffer.from("<svg><script>alert(1)</script></svg>", "utf-8").toString("base64");
    const badUpload = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ kind: "cnh_ear", dataBase64: maliciousSvg }),
    });
    expect(badUpload.status).toBe(415);

    // 6. Valid synthetic PDF (%PDF-1.4) for CNH+EAR is encrypted with AES-256-GCM on disk (zero plaintext!),
    //    but stays PENDING_DOCUMENTS until vehicle_crlv is ALSO uploaded (strict dual-doc KYC gate!)
    const secretMarker = "SYNTHETIC_CNH_EAR_PAYLOAD_NEVER_PLAINTEXT_ON_DISK";
    const syntheticPdf = Buffer.from(`%PDF-1.4\n1 0 obj\n(${secretMarker})\nendobj\n%%EOF`, "utf-8");
    const okUpload = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ kind: "cnh_ear", dataBase64: syntheticPdf.toString("base64") }),
    });
    expect(okUpload.status).toBe(201);
    const upJson = (await okUpload.json()) as {
      doc: { docId: string; mimeType: string };
      verification: { status: string };
      missingRequiredKinds: string[];
      readyForReview: boolean;
    };
    expect(upJson.doc.mimeType).toBe("application/pdf");
    expect(upJson.verification.status).toBe("PENDING_DOCUMENTS");
    expect(upJson.missingRequiredKinds).toEqual(["vehicle_crlv"]);
    expect(upJson.readyForReview).toBe(false);

    // Verify encrypted blob on disk does NOT contain plaintext PDF content!
    const encFile = path.join(dataDir, "kyc-vault", `${upJson.doc.docId}.enc`);
    expect(fs.existsSync(encFile)).toBe(true);
    const rawOnDisk = fs.readFileSync(encFile).toString("utf-8");
    expect(rawOnDisk).not.toContain(secretMarker);
    expect(rawOnDisk).not.toContain("%PDF-1.4");

    // 6b. Upload mandatory CRLV-e -> NOW transitions to UNDER_REVIEW!
    const crlvMarker = "SYNTHETIC_CRLV_VEHICLE_DOC_NEVER_PLAINTEXT";
    const syntheticCrlvPdf = Buffer.from(`%PDF-1.4\n1 0 obj\n(${crlvMarker})\nendobj\n%%EOF`, "utf-8");
    const crlvUpload = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ kind: "vehicle_crlv", dataBase64: syntheticCrlvPdf.toString("base64") }),
    });
    expect(crlvUpload.status).toBe(201);
    const crlvJson = (await crlvUpload.json()) as {
      doc: { docId: string; mimeType: string };
      verification: { status: string };
      missingRequiredKinds: string[];
      readyForReview: boolean;
    };
    expect(crlvJson.verification.status).toBe("UNDER_REVIEW");
    expect(crlvJson.missingRequiredKinds).toEqual([]);
    expect(crlvJson.readyForReview).toBe(true);
    const crlvEncFile = path.join(dataDir, "kyc-vault", `${crlvJson.doc.docId}.enc`);
    expect(fs.existsSync(crlvEncFile)).toBe(true);
    expect(fs.readFileSync(crlvEncFile).toString("utf-8")).not.toContain(crlvMarker);

    // Verify SQLite backup does NOT copy kyc-vault documents!
    const backup = backupSqliteDatabases({ dataDir, now: new Date("2026-12-14T14:00:00Z") });
    expect(backup.backedUpFiles.every((f) => !f.target.includes("kyc-vault"))).toBe(true);

    // 7. Privilege separation: driver cookie CANNOT access /api/admin/* (401)!
    const selfApproveAttempt = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      }),
    });
    expect(selfApproveAttempt.status).toBe(401);

    // 8. Reviewer logs in with dedicated password -> isolated HttpOnly reviewer cookie
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "ReviewerStrongPassword#2026" }),
    });
    expect(revLogin.status).toBe(200);
    const revSetCookie = revLogin.headers.get("set-cookie");
    expect(revSetCookie).toContain("openride_reviewer_session=");
    expect(revSetCookie).toContain("HttpOnly");
    expect(revSetCookie).toContain("SameSite=Strict");
    const reviewerCookie = cookiePair(revSetCookie);

    // Reviewer can inspect decrypted PDF in memory (with Cache-Control: no-store & PDF-compatible CSP)
    const docPreview = await fetch(
      `${gw.url}/api/admin/verifications/${driverId}/docs/${upJson.doc.docId}`,
      { headers: { Cookie: reviewerCookie } },
    );
    expect(docPreview.status).toBe(200);
    expect(docPreview.headers.get("cache-control")).toContain("no-store");
    const docCsp = docPreview.headers.get("content-security-policy") ?? "";
    expect(docCsp).toContain("default-src 'none'");
    expect(docCsp).toContain("object-src 'self'");
    expect(docCsp).toContain("frame-ancestors 'none'");
    expect(docCsp).not.toBe("sandbox");
    expect(await docPreview.text()).toContain(secretMarker);

    // 9. Reviewer CANNOT approve without EAR confirmed (422), without CRLV confirmed (422), or with expired CNH date (422)
    const noEar = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: false,
        crlvConfirmed: true,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      }),
    });
    expect(noEar.status).toBe(422);

    const noCrlvConfirm = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        crlvConfirmed: false,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      }),
    });
    expect(noCrlvConfirm.status).toBe(422);

    const pastExpiry = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        crlvConfirmed: true,
        cnhCategory: "B",
        cnhExpiresAtIso: "2020-01-01T00:00:00Z",
      }),
    });
    expect(pastExpiry.status).toBe(422);

    // 10. Valid approval -> LGPD immediate purge of BOTH CNH + CRLV files from disk + A2A agent booted & published with kyc_verified!
    const approveRes = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        crlvConfirmed: true,
        crlvExerciseYear: 2026,
        appInsuranceConfirmed: true,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
        verificationMethod: "cdt_vio_manual",
        reviewerNote: "CNH Digital com EAR e CRLV-e conferidos via app Vio SERPRO.",
      }),
    });
    expect(approveRes.status).toBe(200);
    const appJson = (await approveRes.json()) as {
      agentActive: boolean;
      purgedDocumentsCount: number;
      verification: { status: string; crlvConfirmed: boolean; docsPurgedAtIso?: string };
    };
    expect(appJson.agentActive).toBe(true);
    expect(appJson.purgedDocumentsCount).toBe(2);
    expect(appJson.verification.status).toBe("APPROVED");
    expect(appJson.verification.crlvConfirmed).toBe(true);
    expect(appJson.verification.docsPurgedAtIso).toBeTruthy();

    // CRITICAL LGPD CHECK: encrypted CNH & CRLV blobs MUST BOTH be gone from disk!
    expect(fs.existsSync(encFile)).toBe(false);
    expect(fs.existsSync(crlvEncFile)).toBe(false);
    expect(gw.kycVault.exists(upJson.doc.docId)).toBe(false);
    expect(gw.kycVault.exists(crlvJson.doc.docId)).toBe(false);

    // Driver now appears in public drivers with verificationLevel === "kyc_verified" and accepts A2A quotes!
    const pubAfter = (await (await fetch(`${gw.url}/api/public/drivers`)).json()) as {
      drivers: Array<{ driverId: string; compliance: { verificationLevel: string } }>;
    };
    expect(pubAfter.drivers).toHaveLength(1);
    expect(pubAfter.drivers[0]?.compliance.verificationLevel).toBe("kyc_verified");

    const quoteOk = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        passengerId: "pax-verified-ok",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista, São Paulo" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto de Congonhas (CGH)" },
        scheduledAtIso: new Date(Date.now() + 48 * 3_600_000).toISOString(),
      }),
    });
    expect(quoteOk.status).toBe(200);

    // 11. AUTOMATIC CNH EXPIRY SUSPENSION: simulate CNH expired -> auto-suspended & blocked with 403 DRIVER_CNH_EXPIRED!
    gw.auth.decideVerification({
      driverId,
      status: "APPROVED",
      earConfirmed: true,
      appInsuranceConfirmed: true,
      cnhCategory: "B",
      cnhExpiresAtIso: "2020-01-01T00:00:00Z",
    });

    const quoteAfterExpiry = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        passengerId: "pax-after-expiry",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Avenida Paulista, São Paulo" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto de Congonhas (CGH)" },
        scheduledAtIso: new Date(Date.now() + 72 * 3_600_000).toISOString(),
      }),
    });
    expect(quoteAfterExpiry.status).toBe(403);
    expect(((await quoteAfterExpiry.json()) as { code: string }).code).toBe("DRIVER_CNH_EXPIRED");

    const pubAfterExpiry = (await (await fetch(`${gw.url}/api/public/drivers`)).json()) as {
      drivers: unknown[];
    };
    expect(pubAfterExpiry.drivers).toHaveLength(0);
  });
});
