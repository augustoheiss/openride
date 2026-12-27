import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  DriverPolicySchema,
  HmacJwtPeerAuth,
  generatePixBrCode,
  sanitizePixTxid,
} from "@openride/protocol";
import { assertSafeAgentUrl } from "@openride/directory";
import { BcbPixApiPaymentAdapter, assertSafePixApiBaseUrl } from "@openride/mcp-driver-tools";
import { exportFinanceCsv, parseFinanceCsvImport } from "@openride/finance-engine";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import type { EmailAlertNotifierPort, EmailAlertSendInput } from "../../apps/pilot-gateway/src/email-alerts.js";
import { formatBookingConfirmedDriverMessage } from "../../apps/pilot-gateway/src/dispatch-matcher.js";
import { parseNaturalRideIntentAsync } from "../../apps/pilot-gateway/src/intent-parser.js";
import { normalizeBrazilWhatsAppE164 } from "../../apps/pilot-gateway/src/whatsapp-alerts.js";
import { backupSqliteDatabases } from "../../scripts/backup-sqlite.js";

const tmpDirs: string[] = [];
const activeGateways: RunningPilotGateway[] = [];

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w95-"));
  tmpDirs.push(dir);
  return dir;
}

function cookiePair(setCookie: string | null): string {
  if (!setCookie) throw new Error("Missing Set-Cookie header");
  return setCookie.split(";")[0]!.trim();
}

async function waitFor<T>(fn: () => T | undefined, timeoutMs = 2500): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = fn();
    if (val !== undefined) return val;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error("Timed out waiting for async condition");
}

function createMemoryEmailNotifier(): EmailAlertNotifierPort & { sent: EmailAlertSendInput[] } {
  const sent: EmailAlertSendInput[] = [];
  return {
    providerName: "resend",
    sent,
    async sendEmailAlert(input) {
      sent.push(input);
      return { ok: true, provider: "resend", externalId: `msg_${sent.length}` };
    },
  };
}

const SYNTHETIC_PDF_B64 = Buffer.from(
  "%PDF-1.4\n1 0 obj\n(SYNTHETIC_W95_KYC_DOC)\nendobj\n%%EOF",
  "utf-8",
).toString("base64");

afterEach(async () => {
  while (activeGateways.length > 0) {
    await activeGateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 9.5 — Critical Audit Fixes (Dual-Doc KYC, Auth/Refund, SSRF, Alerts, Password Reset, CSV/Backup)", () => {
  it("enforces mandatory dual-doc KYC (CNH+EAR + CRLV-e), replaces old docs cleanly, sends reviewer/driver emails, protects vehicle plate, and suspends on CRLV expiry", async () => {
    const dataDir = createTmpDir();
    const emailNotifier = createMemoryEmailNotifier();
    let fakeNowMs = Date.parse("2026-12-15T12:00:00.000Z");

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir,
      reviewerPassword: "StrongReviewerW95#2026",
      networkSecret: "w95-network-secret-strong-minimum-32-chars",
      pixWebhookSecret: "w95-pix-webhook-secret-strong-min-32-chars",
      kycVaultKey: "w95-kyc-vault-key-strong-minimum-32-chars!",
      reviewerAlertEmail: "revisor-kyc@example.com",
      emailAlertNotifier: emailNotifier,
      publicBaseUrl: "https://pilot.example.com",
      now: () => new Date(fakeNowMs),
      startFleetSimulator: false,
    });
    activeGateways.push(gw);

    // Register driver with vehicle model, color, and license plate
    const reg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "dual-kyc@example.com",
        password: "StrongDriverPass#2026",
        displayName: "Motorista Dual Doc SP",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        vehicleModel: "Sedan Prata 2025",
        vehicleColor: "Prata",
        vehiclePlate: "SYN-1A23",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pixKey: "dual-kyc@example.com",
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: false,
        termsAccepted: true,
      }),
    });
    expect(reg.status).toBe(201);
    const driverCookie = cookiePair(reg.headers.get("set-cookie"));
    const { driver } = (await reg.json()) as { driver: { driverId: string } };
    const driverId = driver.driverId;

    // 1. Uploading ONLY CRLV-e must keep status PENDING_DOCUMENTS and block approval (422)
    const crlvUp = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ kind: "vehicle_crlv", dataBase64: SYNTHETIC_PDF_B64 }),
    });
    expect(crlvUp.status).toBe(201);
    const crlvUpJson = (await crlvUp.json()) as {
      doc: { docId: string };
      verification: { status: string };
      missingRequiredKinds: string[];
      readyForReview: boolean;
    };
    expect(crlvUpJson.verification.status).toBe("PENDING_DOCUMENTS");
    expect(crlvUpJson.missingRequiredKinds).toEqual(["cnh_ear"]);
    expect(crlvUpJson.readyForReview).toBe(false);

    // Reviewer receives immediate partial-upload email alert even when only 1 of 2 docs is uploaded!
    const partialRevEmail = await waitFor(() =>
      emailNotifier.sent.find(
        (m) => m.toEmail === "revisor-kyc@example.com" && m.subject.includes("Novo documento enviado"),
      ),
    );
    expect(partialRevEmail.text).toContain(driverId);
    expect(partialRevEmail.text).toContain("CNH + EAR");

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "StrongReviewerW95#2026" }),
    });
    const revCookie = cookiePair(revLogin.headers.get("set-cookie"));

    const blockMissingCnh = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: revCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        crlvConfirmed: true,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      }),
    });
    expect(blockMissingCnh.status).toBe(422);
    expect(((await blockMissingCnh.json()) as { code: string }).code).toBe("MISSING_REQUIRED_KYC_DOCS");

    // 2. Upload CNH+EAR -> NOW transitions to UNDER_REVIEW and notifies reviewer via email!
    const cnhUp1 = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ kind: "cnh_ear", dataBase64: SYNTHETIC_PDF_B64 }),
    });
    expect(cnhUp1.status).toBe(201);
    const cnhUp1Json = (await cnhUp1.json()) as {
      doc: { docId: string };
      verification: { status: string };
      missingRequiredKinds: string[];
      readyForReview: boolean;
    };
    expect(cnhUp1Json.verification.status).toBe("UNDER_REVIEW");
    expect(cnhUp1Json.missingRequiredKinds).toEqual([]);
    expect(cnhUp1Json.readyForReview).toBe(true);

    const revEmail = await waitFor(() =>
      emailNotifier.sent.find(
        (m) => m.toEmail === "revisor-kyc@example.com" && m.subject.includes("Documentação completa (2/2)"),
      ),
    );
    expect(revEmail.text).toContain(driverId);

    // 3. Re-uploading CNH+EAR replaces prior doc and purges previous encrypted blob from disk!
    const oldCnhFile = path.join(dataDir, "kyc-vault", `${cnhUp1Json.doc.docId}.enc`);
    expect(fs.existsSync(oldCnhFile)).toBe(true);
    const cnhUp2 = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ kind: "cnh_ear", dataBase64: SYNTHETIC_PDF_B64 }),
    });
    expect(cnhUp2.status).toBe(201);
    expect(fs.existsSync(oldCnhFile)).toBe(false);

    // 4. Approving without crlvConfirmed === true MUST fail with 422
    const noCrlvFlag = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: revCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        crlvConfirmed: false,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      }),
    });
    expect(noCrlvFlag.status).toBe(422);

    // 5. Valid approval (omitting appInsuranceConfirmed -> MUST default to false, NOT true!)
    const okApprove = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: revCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        crlvConfirmed: true,
        crlvExerciseYear: 2026,
        crlvExpiresAtIso: "2027-06-30T23:59:59Z",
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      }),
    });
    expect(okApprove.status).toBe(200);
    const okApproveJson = (await okApprove.json()) as {
      purgedDocumentsCount: number;
      verification: {
        crlvConfirmed: boolean;
        crlvExerciseYear: number;
        appInsuranceConfirmed: boolean;
      };
    };
    expect(okApproveJson.purgedDocumentsCount).toBe(2);
    expect(okApproveJson.verification.crlvConfirmed).toBe(true);
    expect(okApproveJson.verification.crlvExerciseYear).toBe(2026);
    expect(okApproveJson.verification.appInsuranceConfirmed).toBe(false);

    // Driver receives KYC approval email!
    const driverDecisionEmail = await waitFor(() =>
      emailNotifier.sent.find((m) => m.toEmail === "dual-kyc@example.com"),
    );
    expect(driverDecisionEmail.subject).toContain("Cadastro Aprovado");

    // 6. Vehicle plate MUST NEVER appear in public endpoints or AgentCard, ONLY in confirmed booking!
    const pubDriversRaw = await (await fetch(`${gw.url}/api/public/drivers`)).text();
    const dirRaw = await (await fetch(`${gw.url}/api/directory/discover`)).text();
    const cardRaw = await (await fetch(`${gw.url}/a2a/${driverId}/.well-known/agent-card.json`)).text();
    expect(pubDriversRaw).not.toContain("SYN1A23");
    expect(dirRaw).not.toContain("SYN1A23");
    expect(cardRaw).not.toContain("SYN1A23");

    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        passengerId: "pax_w95_veh",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2026-12-16T14:00:00Z",
      }),
    });
    const quoteJson = (await quoteRes.json()) as {
      guestPassengerId?: string;
      response: { quoteId: string };
    };
    const confirmRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: quoteJson.response.quoteId,
        passengerId: quoteJson.guestPassengerId,
      }),
    });
    expect(confirmRes.status).toBe(200);
    const confirmJson = (await confirmRes.json()) as {
      response: { bookingId: string };
      passengerCancelToken: string;
      driverVehicle?: { model?: string; color?: string; plate?: string };
    };
    expect(confirmJson.driverVehicle?.plate).toBe("SYN1A23");
    expect(confirmJson.driverVehicle?.model).toBe("Sedan Prata 2025");

    const statusRes = await fetch(
      `${gw.url}/api/public/booking-status/${driverId}/${confirmJson.response.bookingId}?token=${encodeURIComponent(confirmJson.passengerCancelToken)}`,
    );
    const statusJson = (await statusRes.json()) as { driverVehicle?: { plate?: string } };
    expect(statusJson.driverVehicle?.plate).toBe("SYN1A23");

    // 7. CRLV auto-expiry suspension (advance clock past 2027-06-30 -> DRIVER_CRLV_EXPIRED!)
    fakeNowMs = Date.parse("2027-07-02T10:00:00.000Z");
    const quoteAfterCrlvExp = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId,
        passengerId: "pax_w95_exp",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: "2027-07-03T14:00:00Z",
      }),
    });
    expect(quoteAfterCrlvExp.status).toBe(403);
    expect(((await quoteAfterCrlvExp.json()) as { code: string }).code).toBe("DRIVER_CRLV_EXPIRED");
  });

  it("blocks unauthenticated A2A driver cancellation forgery (C-1) and allows authenticated driver cancellation with Pix refund", async () => {
    const dataDir = createTmpDir();
    const networkSecret = "w95-c1-network-secret-strong-min-32-chars!";
    const gw = await startPilotGateway({
      mode: "demo",
      requireKyc: false,
      port: 0,
      dataDir,
      networkSecret,
      startFleetSimulator: false,
    });
    activeGateways.push(gw);

    const alfa = gw.drivers.get("driver-alfa")!;
    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: "driver-alfa",
        passengerId: "pax_c1_test",
        pickup: { lat: -25.4372, lng: -49.2699, zoneLabel: "Batel" },
        dropoff: { lat: -25.5317, lng: -49.1761, zoneLabel: "Aeroporto Afonso Pena" },
        scheduledAtIso: "2026-12-22T15:00:00Z",
      }),
    });
    const quoteJson = (await quoteRes.json()) as {
      guestPassengerId?: string;
      response: { quoteId: string; fareCents: number };
    };
    const confirmRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: quoteJson.response.quoteId,
        passengerId: quoteJson.guestPassengerId,
        paymentMethod: "pix_api_prepaid",
      }),
    });
    const confirmJson = (await confirmRes.json()) as { response: { bookingId: string; fareCents: number } };
    const bookingId = confirmJson.response.bookingId;

    // Mark prepaid Pix settled with official e2eid
    alfa.ledger.recordPixPaymentPaid({
      driverId: "driver-alfa",
      bookingId,
      endToEndId: "E123456782026121512000000000099",
      paidAmountCents: confirmJson.response.fareCents,
    });

    const sendA2aCancel = async (authHeader?: string) => {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
      };
      if (authHeader) headers.Authorization = authHeader;
      const res = await fetch(`${alfa.url}/a2a/jsonrpc`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "cancel-req-1",
          method: "SendMessage",
          params: {
            message: {
              messageId: crypto.randomUUID(),
              role: "ROLE_USER",
              parts: [
                {
                  data: {
                    kind: "openride.cancel_booking",
                    bookingId,
                    passengerId: "pax_c1_test",
                    actor: "driver",
                    reason: "forged_or_auth_cancel",
                  },
                },
              ],
            },
          },
        }),
      });
      return res.json() as Promise<Record<string, unknown>>;
    };

    // 1. Unauthenticated request MUST be rejected with UNAUTHORIZED_PEER!
    const forgedRaw = JSON.stringify(await sendA2aCancel());
    expect(forgedRaw).toContain("UNAUTHORIZED_PEER");
    expect(alfa.ledger.getBookingSettlement("driver-alfa", bookingId)?.rideStatus).toBe("CONFIRMED");

    // 2. Peer JWT signed for ANOTHER driver (driver-beta) MUST ALSO be rejected!
    const peerAuth = new HmacJwtPeerAuth(networkSecret);
    const betaToken = await peerAuth.issueToken("driver-beta", ["openride:handoff"]);
    const wrongDriverRaw = JSON.stringify(await sendA2aCancel(`Bearer ${betaToken}`));
    expect(wrongDriverRaw).toContain("UNAUTHORIZED_PEER");

    // 3. Authenticated JWT for driver-alfa itself succeeds AND refunds prepaid Pix!
    const alfaToken = await peerAuth.issueToken("driver-alfa", ["openride:handoff"]);
    const okRaw = JSON.stringify(await sendA2aCancel(`Bearer ${alfaToken}`));
    expect(okRaw).toContain("openride.cancellation_receipt");
    expect(okRaw).toContain("refunded");
    const after = alfa.ledger.getBookingSettlement("driver-alfa", bookingId);
    expect(after?.rideStatus).toBe("CANCELLED");
    expect(after?.paymentStatus).toBe("refunded");
  });

  it("blocks IPv4-mapped IPv6, NAT64, 6to4, and trailing-dot SSRF bypasses and validates Pix txid & BCB refund status", async () => {
    const ssrfUrls = [
      "https://[::ffff:169.254.169.254]/latest/meta-data/",
      "https://[::ffff:a9fe:a9fe]/latest/meta-data/",
      "https://[::ffff:127.0.0.1]/admin",
      "https://[64:ff9b::169.254.169.254]/",
      "https://[2002:a9fe:a9fe::1]/",
      "https://localhost./",
      "https://metadata.google.internal./",
    ];
    for (const bad of ssrfUrls) {
      expect(() => assertSafeAgentUrl(bad)).toThrow();
      await expect(assertSafePixApiBaseUrl(bad)).rejects.toThrow();
    }

    // Pix txid uniqueness for long booking/driver IDs (no truncation collision!)
    const tx1 = sanitizePixTxid("BK_drv-carlos-eduardo-silva-a1b2c3_1111aaaa");
    const tx2 = sanitizePixTxid("BK_drv-carlos-eduardo-silva-a1b2c3_2222bbbb");
    expect(tx1).not.toBe(tx2);
    expect(tx1.length).toBeLessThanOrEqual(25);
    expect(tx2.length).toBeLessThanOrEqual(25);
    expect(() =>
      generatePixBrCode({
        pixKey: "invalid\nkey",
        merchantName: "Driver",
        merchantCity: "Sao Paulo",
        amountCents: 1000,
        txid: tx1,
      }),
    ).toThrow();

    // BCB refund HTTP 200 with status=NAO_REALIZADO or EM_PROCESSAMENTO must NOT return ok:true!
    let mockStatus = "NAO_REALIZADO";
    const mockFetchImpl: typeof fetch = async () =>
      new Response(
        JSON.stringify({ id: "ref-01", status: mockStatus, motivo: "SALDO_INSUFICIENTE" }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );

    const adapter = new BcbPixApiPaymentAdapter(
      () => ({ pixKey: "pix@example.com", merchantName: "Driver", merchantCity: "SP" }),
      () => ({
        driverId: "drv-1",
        pixKey: "pix@example.com",
        merchantName: "Driver",
        merchantCity: "SP",
        provider: "generic_bcb",
        apiBaseUrl: "https://93.184.216.34",
        apiToken: "synthetic-token",
      }),
      { allowSimulatorFallback: false, fetchImpl: mockFetchImpl },
    );

    const rejected = await adapter.refundPixPayment({
      providerDriverId: "drv-1",
      bookingId: "bk-1",
      endToEndId: "E123456782026121512000000000001",
      refundId: "ref00001",
      amountCents: 3500,
      reason: "test",
    });
    expect(rejected.ok).toBe(false);

    mockStatus = "EM_PROCESSAMENTO";
    const processing = await adapter.refundPixPayment({
      providerDriverId: "drv-1",
      bookingId: "bk-1",
      endToEndId: "E123456782026121512000000000001",
      refundId: "ref00002",
      amountCents: 3500,
      reason: "test",
    });
    expect(processing.ok).toBe(false);
    if (!processing.ok) {
      expect(processing.code).toBe("PROVIDER_ERROR");
      expect(processing.reason).toContain("EM_PROCESSAMENTO");
    }

    mockStatus = "DEVOLVIDO";
    const okRes = await adapter.refundPixPayment({
      providerDriverId: "drv-1",
      bookingId: "bk-1",
      endToEndId: "E123456782026121512000000000001",
      refundId: "ref00003",
      amountCents: 3500,
      reason: "test",
    });
    expect(okRes.ok).toBe(true);
  });

  it("delivers direct_only alerts outside radius/offline, supports password change & forgot/reset, blocks /assets/*.html and XSS driverId", async () => {
    const dataDir = createTmpDir();
    const emailNotifier = createMemoryEmailNotifier();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      emailAlertNotifier: emailNotifier,
      publicBaseUrl: "https://pilot.example.com",
      startFleetSimulator: false,
    });
    activeGateways.push(gw);

    // 1. /assets/admin-kyc.html MUST return 404 (cannot bypass /admin/verificacao X-Robots-Tag)
    const assetsHtml = await fetch(`${gw.url}/assets/admin-kyc.html`);
    expect(assetsHtml.status).toBe(404);

    // 2. Malformed driverId with quotes/XSS is rejected by schema
    expect(() =>
      DriverPolicySchema.parse({
        driverId: "drv'onclick=alert(1)",
        displayName: "Bad",
        vehicleClass: "sedan",
        serviceArea: { city: "SP", state: "SP", coverageZones: ["SP"] },
        baseLocation: { lat: -23.56, lng: -46.65 },
        baseFareCents: 1000,
        pricePerKmCents: 350,
        pricePerMinCents: 50,
        minFareCents: 2500,
        operatingCostPerKmCents: 110,
        minNetPerKmCents: 180,
      }),
    ).toThrow();

    // 3. Register driver with tiny 1 km radius & alertFromBaseWhenOffline: false
    const reg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "direct-alert@example.com",
        password: "InitialPassword#2026",
        displayName: "Motorista Direct Alert",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(reg.status).toBe(201);
    const cookie1 = cookiePair(reg.headers.get("set-cookie"));
    const { driver } = (await reg.json()) as { driver: { driverId: string } };

    await fetch(`${gw.url}/api/me/alerts`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookie1 },
      body: JSON.stringify({
        emailAlertsEnabled: true,
        alertRadiusKm: 1,
        alertFromBaseWhenOffline: false,
      }),
    });

    // Direct-only proposal 20 km away (Guarulhos) MUST STILL trigger alert email!
    const propRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_far_direct",
        passengerName: "Passageiro Far Direct",
        pickup: { lat: -23.4356, lng: -46.4731, zoneLabel: "Aeroporto de Guarulhos" },
        dropoff: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        scheduledAtIso: new Date(Date.now() + 3600_000).toISOString(),
        minPriceCents: 9000,
        maxPriceCents: 12000,
        visibility: "direct_only",
        targetDriverId: driver.driverId,
      }),
    });
    expect(propRes.status).toBe(201);
    const directMail = await waitFor(() =>
      emailNotifier.sent.find((m) => m.toEmail === "direct-alert@example.com" && m.subject.includes("Proposta Direta")),
    );
    expect(directMail.text).toContain("Aeroporto de Guarulhos");

    // 4. Password change revokes old session cookie and issues new working cookie
    const chPw = await fetch(`${gw.url}/api/me/password`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie1 },
      body: JSON.stringify({
        currentPassword: "InitialPassword#2026",
        newPassword: "UpdatedPassword#2026",
      }),
    });
    expect(chPw.status).toBe(200);
    const cookie2 = cookiePair(chPw.headers.get("set-cookie"));
    expect((await fetch(`${gw.url}/api/auth/me`, { headers: { Cookie: cookie1 } })).status).toBe(401);
    expect((await fetch(`${gw.url}/api/auth/me`, { headers: { Cookie: cookie2 } })).status).toBe(200);

    // 5. Forgot + single-use Reset password flow
    const forgotRes = await fetch(`${gw.url}/api/auth/forgot-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "direct-alert@example.com" }),
    });
    expect(forgotRes.status).toBe(200);
    const resetMail = await waitFor(() =>
      emailNotifier.sent.find((m) => m.subject.includes("Redefinição de senha")),
    );
    const tokenMatch = /resetToken=([a-f0-9]+)/i.exec(resetMail.text);
    expect(tokenMatch?.[1]).toBeTruthy();
    const rawToken = tokenMatch![1]!;

    const resetOk = await fetch(`${gw.url}/api/auth/reset-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: rawToken, newPassword: "FinalResetPass#2026" }),
    });
    expect(resetOk.status).toBe(200);

    // Replay of same token MUST fail (400)
    const resetReplay = await fetch(`${gw.url}/api/auth/reset-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: rawToken, newPassword: "AnotherPass#2026" }),
    });
    expect(resetReplay.status).toBe(400);

    // Login with new password works!
    const loginNew = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "direct-alert@example.com", password: "FinalResetPass#2026" }),
    });
    expect(loginNew.status).toBe(200);
  });

  it("fixes CSV amount/multiline/dedup parsing, WhatsApp E.164 normalization, intent-parser city bias, confirmation time, and safe SQLite backup retention", async () => {
    // 1. CSV parsing: "1.000", "1,234.56", multiline description, and moeda_v3 round-trip sourceRef fallback to id
    const exported = exportFinanceCsv({
      format: "moeda_v3",
      driverId: "drv-csv-test",
      entries: [
        {
          entryId: "fin_manual_001",
          driverId: "drv-csv-test",
          entryType: "expense",
          category: "Manutenção",
          amountCents: 100000,
          date: "2026-12-10",
          description: "Troca de óleo\nFiltro de ar",
          source: "manual",
          createdAtIso: "2026-12-10T10:00:00Z",
          updatedAtIso: "2026-12-10T10:00:00Z",
        },
      ],
      goals: {
        driverId: "drv-csv-test",
        timezone: "America/Sao_Paulo",
        monthlyRevenueTargetCents: 600000,
        monthlySurvivalExpenseCents: 350000,
        dailyTargetCents: 25000,
        hourlyTargetCents: 6000,
        reserveTargetCents: 200000,
        workingDaysPerMonth: 22,
        updatedAtIso: "2026-12-10T10:00:00Z",
      },
      vehicle: {
        driverId: "drv-csv-test",
        label: "Sedan",
        purchasePriceCents: 8000000,
        vehicleAgeYears: 3,
        odometerKm: 40000,
        monthlyKm: 3500,
        fuelEfficiencyKmPerLiter: 11.5,
        fuelPriceCentsPerLiter: 619,
        annualInsuranceCents: 360000,
        annualIpvaLicensingCents: 240000,
        maintenanceBaseCentsPerKm: 18,
        tiresAndWashCentsPerKm: 10,
        annualDepreciationPct: 8,
        updatedAtIso: "2026-12-10T10:00:00Z",
      },
    });
    const roundTrip = parseFinanceCsvImport(exported.content);
    expect(roundTrip.entries).toHaveLength(1);
    expect(roundTrip.entries[0]?.sourceRef).toBe("fin_manual_001");
    expect(roundTrip.entries[0]?.description).toContain("Filtro de ar");

    const mixedCsv = [
      "Data;Tipo;Categoria;Valor_BRL;Descricao",
      "2026-12-11;expense;Seguro;1.000;Parcela inteira PT-BR",
      "2026-12-12;revenue;Particular;1,234.56;Valor formato US",
    ].join("\n");
    const parsedMixed = parseFinanceCsvImport(mixedCsv);
    expect(parsedMixed.entries[0]?.amountCents).toBe(100000);
    expect(parsedMixed.entries[1]?.amountCents).toBe(123456);

    // 2. WhatsApp E.164 normalization (international numbers aren't mangled with "55" + trunk 0 handled)
    expect(normalizeBrazilWhatsAppE164("+1 415 555 2671")).toBe("14155552671");
    expect(normalizeBrazilWhatsAppE164("011 99999-8888")).toBe("5511999998888");
    expect(normalizeBrazilWhatsAppE164("+55 (11) 99999-8888")).toBe("5511999998888");

    // 3. Intent parser does NOT hijack generic "Centro" / "Aeroporto" to Curitiba when defaultCity is unset!
    const fakeGeocoder = {
      async search(q: string) {
        if (q.toLowerCase().includes("centro")) {
          return [{ label: "Centro, São Paulo - SP", zoneLabel: "Centro, São Paulo", lat: -23.5505, lng: -46.6333, source: "nominatim-osm" as const }];
        }
        return [{ label: "Congonhas, São Paulo - SP", zoneLabel: "Congonhas, São Paulo", lat: -23.6261, lng: -46.6564, source: "nominatim-osm" as const }];
      },
    };
    const intent = await parseNaturalRideIntentAsync(
      "De Centro para Aeroporto hoje",
      fakeGeocoder,
      "2026-12-15T15:00:00Z",
    );
    expect(intent.ok).toBe(true);
    if (intent.ok) {
      expect(intent.pickup.lat).toBeCloseTo(-23.5505, 3);
      expect(Date.parse(intent.scheduledAtIso)).toBeGreaterThan(Date.parse("2026-12-15T15:00:00Z"));
    }

    // 4. Booking confirmation message includes formatted scheduled time
    const waMsg = formatBookingConfirmedDriverMessage({
      bookingId: "bk_time_check",
      passengerName: "Maria",
      fareCents: 4500,
      pickup: { lat: -23.56, lng: -46.65, zoneLabel: "Av. Paulista" },
      dropoff: { lat: -23.62, lng: -46.65, zoneLabel: "Congonhas" },
      scheduledAtIso: "2026-12-20T14:30:00.000Z",
      publicBaseUrl: "https://pilot.example.com",
    });
    expect(waMsg).toContain("Horário:");
    expect(waMsg).toContain("20/12");

    // 5. SQLite backup with retentionDays <= 0 preserves today's backup and verifies atomic .tmp rename
    const bkpDir = createTmpDir();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir: bkpDir,
      startFleetSimulator: false,
    });
    activeGateways.push(gw);

    const bkpRes = backupSqliteDatabases({
      dataDir: bkpDir,
      retentionDays: 0,
      now: new Date("2026-12-15T14:00:00Z"),
    });
    expect(bkpRes.backedUpFiles.length).toBeGreaterThan(0);
    for (const f of bkpRes.backedUpFiles) {
      expect(fs.existsSync(f.target)).toBe(true);
      expect(fs.existsSync(`${f.target}.tmp`)).toBe(false);
    }
  });
});
