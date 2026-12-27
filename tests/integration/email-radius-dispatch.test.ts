import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import { DriverAuthService } from "../../apps/pilot-gateway/src/driver-auth.js";
import { OpenRideBoardService } from "../../apps/pilot-gateway/src/open-ride-board.js";
import type {
  EmailAlertNotifierPort,
  EmailAlertSendInput,
  EmailAlertSendResult,
} from "../../apps/pilot-gateway/src/email-alerts.js";
import type {
  WhatsAppAlertNotifierPort,
  WhatsAppAlertSendInput,
  WhatsAppAlertSendResult,
} from "../../apps/pilot-gateway/src/whatsapp-alerts.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-email-dispatch-"));
  tmpDirs.push(dir);
  return dir;
}

function extractCookie(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

async function waitFor<T>(predicate: () => T | undefined, timeoutMs = 2000): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = predicate();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error("Timed out waiting for async alert dispatch");
}

class RecordingEmailNotifier implements EmailAlertNotifierPort {
  readonly providerName = "resend" as const;
  readonly sent: EmailAlertSendInput[] = [];

  async sendEmailAlert(input: EmailAlertSendInput): Promise<EmailAlertSendResult> {
    this.sent.push(input);
    return {
      ok: true,
      provider: "resend",
      externalId: `re.test.${this.sent.length}`,
    };
  }
}

class RecordingWhatsAppNotifier implements WhatsAppAlertNotifierPort {
  readonly providerName = "evolution_api" as const;
  readonly sent: WhatsAppAlertSendInput[] = [];

  async sendTextAlert(input: WhatsAppAlertSendInput): Promise<WhatsAppAlertSendResult> {
    this.sent.push(input);
    return {
      ok: true,
      provider: "evolution_api",
      externalId: `evo.test.${this.sent.length}`,
    };
  }
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Onda 8.1 — Alertas Automáticos por E-mail, Dual-Channel & Migração SQLite", () => {
  it("migrates legacy v1 driver_alert_prefs and open_request_alert_log tables without losing rows", () => {
    const dir = createTempDir();
    const authDbPath = path.join(dir, "auth.sqlite");
    const boardDbPath = path.join(dir, "open-requests.sqlite");

    // Seed legacy v1 schemas
    const rawAuth = new DatabaseSync(authDbPath);
    rawAuth.exec(`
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
      CREATE TABLE driver_alert_prefs (
        driver_id TEXT PRIMARY KEY,
        whatsapp_e164_enc TEXT,
        whatsapp_alerts_enabled INTEGER NOT NULL DEFAULT 0,
        alert_radius_km REAL NOT NULL DEFAULT 10,
        alert_from_base_when_offline INTEGER NOT NULL DEFAULT 1,
        min_alert_cooldown_sec INTEGER NOT NULL DEFAULT 60,
        updated_at_iso TEXT NOT NULL,
        FOREIGN KEY (driver_id) REFERENCES driver_accounts(driver_id) ON DELETE CASCADE
      );
      INSERT INTO driver_accounts VALUES ('drv_legacy', 'legacy@example.com', 's', 'h', 'Legacy Driver', 'SP', NULL, '2026-12-01T00:00:00Z');
      INSERT INTO driver_alert_prefs VALUES ('drv_legacy', '5511999990000', 1, 15, 1, 60, '2026-12-01T00:00:00Z');
    `);
    rawAuth.close();

    const rawBoard = new DatabaseSync(boardDbPath);
    rawBoard.exec(`
      CREATE TABLE open_request_alert_log (
        request_id TEXT NOT NULL,
        driver_id TEXT NOT NULL,
        anchor_source TEXT NOT NULL,
        distance_km REAL NOT NULL,
        provider TEXT NOT NULL,
        delivery_status TEXT NOT NULL,
        external_id TEXT,
        error_message TEXT,
        sent_at_iso TEXT NOT NULL,
        PRIMARY KEY (request_id, driver_id)
      );
      INSERT INTO open_request_alert_log VALUES ('orq_old', 'drv_legacy', 'base_location', 2.5, 'evolution_api', 'sent', 'ext_1', NULL, '2026-12-01T00:00:00Z');
    `);
    rawBoard.close();

    // Open with v2 services -> must migrate cleanly and preserve legacy data
    const auth = new DriverAuthService(authDbPath, "test-secret-key-32-chars-minimum!");
    const board = new OpenRideBoardService(boardDbPath, "test-secret-key-32-chars-minimum!");
    try {
      const prefs = auth.getDriverAlertPrefs("drv_legacy");
      expect(prefs.whatsappAlertsEnabled).toBe(true);
      expect(prefs.whatsappE164).toBe("5511999990000");
      expect(prefs.alertRadiusKm).toBe(15);
      expect(prefs.alertEmail).toBe("legacy@example.com");
      expect(prefs.emailAlertsEnabled).toBe(false);

      const oldLogs = board.listAlertsForRequest("orq_old");
      expect(oldLogs.length).toBe(1);
      expect(oldLogs[0]?.channel).toBe("whatsapp");
      expect(oldLogs[0]?.externalId).toBe("ext_1");

      // Now log an email alert for the SAME (request_id, driver_id) -> zero PK collision!
      const reservedEmail = board.tryReserveAlertDispatch({
        requestId: "orq_old",
        driverId: "drv_legacy",
        channel: "email",
        anchorSource: "base_location",
        distanceKm: 2.5,
        provider: "resend",
      });
      expect(reservedEmail).toBe(true);
      board.finalizeAlertDispatch({
        requestId: "orq_old",
        driverId: "drv_legacy",
        channel: "email",
        deliveryStatus: "sent",
        externalId: "re_old_1",
      });
      expect(board.listAlertsForRequest("orq_old").length).toBe(2);
    } finally {
      auth.close();
      board.close();
    }
  });

  it("dispatches email & WhatsApp dual-channel alerts, respects KYC/radius/LGPD, sends Maps links on accept & Pix confirm, chains dropoff, and rate-limits email test", async () => {
    const emailNotifier = new RecordingEmailNotifier();
    const waNotifier = new RecordingWhatsAppNotifier();

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      reviewerPassword: "strong-email-reviewer-pass",
      pixWebhookSecret: "strong-email-pix-webhook-secret-32c!",
      publicBaseUrl: "https://openride.example.com",
      emailAlertNotifier: emailNotifier,
      whatsappAlertNotifier: waNotifier,
      port: 0,
      dataDir: createTempDir(),
      supportPix: null,
    });
    gateways.push(gw);

    const registerDriver = async (input: {
      email: string;
      displayName: string;
      lat: number;
      lng: number;
      emailAlertsEnabled?: boolean;
    }) => {
      const res = await fetch(`${gw.url}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: input.email,
          password: "PasswordSegura123!",
          displayName: input.displayName,
          city: "São Paulo",
          state: "SP",
          vehicleClass: "sedan",
          baseLocation: { lat: input.lat, lng: input.lng },
          pricePerKmCents: 350,
          minFareCents: 2500,
          operatingCostPerKmCents: 110,
          minNetPerKmCents: 180,
          pixKey: "00000000-0000-4000-8000-000000000077",
          hasEarDeclaration: true,
          hasAppInsuranceDeclaration: true,
          emailAlertsEnabled: input.emailAlertsEnabled,
          termsAccepted: true,
          vehicleModel: "Toyota Corolla",
          vehicleColor: "Prata",
          vehiclePlate: "ABC1D23",
        }),
      });
      expect(res.status).toBe(201);
      const cookie = extractCookie(res.headers.get("set-cookie"));
      const body = (await res.json()) as { driver: { driverId: string } };
      return { driverId: body.driver.driverId, cookie };
    };

    const near = await registerDriver({
      email: "near-email@example.com",
      displayName: "Driver Near Email",
      lat: -23.5614,
      lng: -46.6559,
      emailAlertsEnabled: true,
    });
    const far = await registerDriver({
      email: "far-email@example.com",
      displayName: "Driver Far Email",
      lat: -23.4356,
      lng: -46.4731,
      emailAlertsEnabled: true,
    });
    const unverified = await registerDriver({
      email: "pending-email@example.com",
      displayName: "Driver Pending Email",
      lat: -23.5614,
      lng: -46.6559,
      emailAlertsEnabled: true,
    });

    // Enable WhatsApp too on `near` (dual-channel!) with custom alertEmail override test
    const updNear = await fetch(`${gw.url}/api/me/alerts`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: near.cookie },
      body: JSON.stringify({
        alertEmail: "near-alerts-vip@example.com",
        emailAlertsEnabled: true,
        whatsapp: "(11) 99111-7777",
        whatsappAlertsEnabled: true,
        alertRadiusKm: 10,
        alertFromBaseWhenOffline: true,
      }),
    });
    expect(updNear.status).toBe(200);
    const updJson = (await updNear.json()) as {
      emailProvider: string;
      whatsappProvider: string;
      prefs: { alertEmail: string; alertEmailMasked: string; emailAlertsEnabled: boolean };
    };
    expect(updJson.emailProvider).toBe("resend");
    expect(updJson.whatsappProvider).toBe("evolution_api");
    expect(updJson.prefs.alertEmail).toBe("near-alerts-vip@example.com");
    expect(updJson.prefs.alertEmailMasked).toBe("ne***@example.com");
    expect(updJson.prefs.emailAlertsEnabled).toBe(true);

    // Upload mandatory CNH+EAR & CRLV-e docs and approve near & far (leave unverified PENDING_DOCUMENTS!)
    const syntheticPdfB64 = Buffer.from("%PDF-1.4\n1 0 obj\n(EMAIL_DOC)\nendobj\n%%EOF", "utf-8").toString("base64");
    for (const drv of [near, far]) {
      for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
        const up = await fetch(`${gw.url}/api/me/verification/documents`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drv.cookie },
          body: JSON.stringify({ kind, dataBase64: syntheticPdfB64 }),
        });
        expect(up.status).toBe(201);
      }
    }
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-email-reviewer-pass" }),
    });
    const revCookie = extractCookie(revLogin.headers.get("set-cookie"));
    for (const id of [near.driverId, far.driverId]) {
      const appRes = await fetch(`${gw.url}/api/admin/verifications/${id}/decision`, {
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
    }
    // Wait for KYC approval emails to settle, then clear buffer before testing open-ride alerts
    await waitFor(() => (emailNotifier.sent.length >= 2 ? true : undefined));
    emailNotifier.sent.length = 0;

    // LGPD: driver email NEVER leaks in public directory
    const discText = await (await fetch(`${gw.url}/api/directory/discover`)).text();
    expect(discText).not.toContain("near-alerts-vip@example.com");
    expect(discText).not.toContain("near-email@example.com");

    // 1. Open ride request near Avenida Paulista
    const req1Res = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_em_1",
        passengerName: "Passageiro Email",
        passengerContact: "(11) 98888-1234",
        pickup: { lat: -23.562, lng: -46.655, zoneLabel: "Avenida Paulista" },
        dropoff: { lat: -23.4356, lng: -46.4731, zoneLabel: "Aeroporto de Guarulhos" },
        scheduledAtIso: new Date(Date.now() + 25 * 60_000).toISOString(),
        minPriceCents: 6000,
        maxPriceCents: 9500,
      }),
    });
    expect(req1Res.status).toBe(201);
    const req1 = (await req1Res.json()) as { request: { requestId: string } };

    // Both Email AND WhatsApp must arrive for `near` only (not `far`, not `unverified`)
    await waitFor(() => emailNotifier.sent.find((m) => m.toEmail === "near-alerts-vip@example.com"));
    await waitFor(() => waNotifier.sent.find((m) => m.toE164 === "5511991117777"));
    await new Promise((r) => setTimeout(r, 80));

    expect(emailNotifier.sent.length).toBe(1);
    expect(waNotifier.sent.length).toBe(1);
    const openEmail = emailNotifier.sent[0]!;
    expect(openEmail.text).toContain(req1.request.requestId);
    // LGPD: passenger phone must NEVER leak before accept!
    expect(openEmail.text).not.toContain("98888");
    expect(openEmail.html).not.toContain("98888");

    const req1Logs = gw.openRideBoard.listAlertsForRequest(req1.request.requestId);
    expect(req1Logs.filter((l) => l.driverId === near.driverId).map((l) => l.channel).sort()).toEqual([
      "email",
      "whatsapp",
    ]);

    // 2. Accept open ride -> confirmation email includes passenger contact + BOTH Google Maps links
    const acceptRes = await fetch(`${gw.url}/api/me/open-requests/${req1.request.requestId}/accept`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: near.cookie },
      body: JSON.stringify({ acceptedFareCents: 8500 }),
    });
    expect(acceptRes.status).toBe(200);
    const acceptJson = (await acceptRes.json()) as {
      bookingId: string;
      navigationLinks: { pickupNavigationUrl: string; fullRouteUrl: string };
    };

    const confirmEmail = await waitFor(() =>
      emailNotifier.sent.find((m) => m.subject.includes("Corrida Confirmada")),
    );
    expect(confirmEmail.toEmail).toBe("near-alerts-vip@example.com");
    expect(confirmEmail.text).toContain("(11) 98888-1234");
    expect(confirmEmail.text).toContain(acceptJson.navigationLinks.pickupNavigationUrl);
    expect(confirmEmail.text).toContain(acceptJson.navigationLinks.fullRouteUrl);

    // 3. Pix confirmation webhook -> Pix email includes BOTH Google Maps links
    const pixRes = await fetch(`${gw.url}/webhooks/pix`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-openride-pix-secret": "strong-email-pix-webhook-secret-32c!",
      },
      body: JSON.stringify({
        driverId: near.driverId,
        bookingId: acceptJson.bookingId,
        endToEndId: "E999999992026121512000000000099",
        paidAmountCents: 8500,
      }),
    });
    expect(pixRes.status).toBe(200);
    const pixEmail = await waitFor(() =>
      emailNotifier.sent.find((m) => m.subject.includes("Pix Confirmado")),
    );
    expect(pixEmail.text).toContain(acceptJson.navigationLinks.pickupNavigationUrl);
    expect(pixEmail.text).toContain(acceptJson.navigationLinks.fullRouteUrl);

    // 4. Chained dropoff dispatch via email
    const startRes = await fetch(`${gw.url}/api/me/bookings/${acceptJson.bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: near.cookie },
      body: JSON.stringify({ status: "IN_PROGRESS" }),
    });
    expect(startRes.status).toBe(200);

    gw.auth.upsertDriverAlertPrefs(near.driverId, {
      emailAlertsEnabled: true,
      whatsappAlertsEnabled: false,
      alertRadiusKm: 10,
      minAlertCooldownSec: 0,
    });

    const req2Res = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_em_2",
        passengerName: "Cliente GRU Email",
        pickup: { lat: -23.442, lng: -46.48, zoneLabel: "Região GRU" },
        dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Centro SP" },
        scheduledAtIso: new Date(Date.now() + 95 * 60_000).toISOString(),
        minPriceCents: 7000,
        maxPriceCents: 11000,
      }),
    });
    expect(req2Res.status).toBe(201);
    const req2 = (await req2Res.json()) as { request: { requestId: string } };
    const chainedEmail = await waitFor(() =>
      emailNotifier.sent.find((m) => m.text.includes(req2.request.requestId)),
    );
    expect(chainedEmail.text).toContain("ponto de entrega atual (Aeroporto de Guarulhos)");

    const req2Logs = gw.openRideBoard.listAlertsForRequest(req2.request.requestId);
    const emailLog = req2Logs.find((l) => l.driverId === near.driverId && l.channel === "email");
    expect(emailLog?.anchorSource).toBe("active_ride_dropoff");
    expect(emailLog?.deliveryStatus).toBe("sent");

    // 5. POST /api/me/alerts/test with { channel: "email" } succeeds 3x then rate-limits (429)
    for (let i = 0; i < 3; i++) {
      const testRes = await fetch(`${gw.url}/api/me/alerts/test`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: near.cookie },
        body: JSON.stringify({ channel: "email" }),
      });
      expect(testRes.status).toBe(200);
      const j = (await testRes.json()) as { channel: string; provider: string };
      expect(j.channel).toBe("email");
      expect(j.provider).toBe("resend");
    }
    const blockedTest = await fetch(`${gw.url}/api/me/alerts/test`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: near.cookie },
      body: JSON.stringify({ channel: "email" }),
    });
    expect(blockedTest.status).toBe(429);

    // Silence unused var lint
    expect(unverified.driverId).toBeTruthy();
  });
});
