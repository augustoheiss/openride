import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import type { EmailAlertSendInput } from "../../apps/pilot-gateway/src/email-alerts.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function extractCookies(res: Response): string {
  const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const raw = typeof getSetCookie === "function" ? getSetCookie.call(res.headers) : [];
  if (raw.length > 0) {
    return raw.map((c) => c.split(";")[0]!.trim()).filter(Boolean).join("; ");
  }
  const single = res.headers.get("set-cookie");
  return single ? single.split(";")[0]!.trim() : "";
}

function countRows(dbPath: string, sql: string, ...params: Array<string | number>): number {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const row = db.prepare(sql).get(...params) as { cnt: number } | undefined;
    return Number(row?.cnt ?? 0);
  } finally {
    db.close();
  }
}

async function registerVerifiedPassenger(
  gw: RunningPilotGateway,
  sentEmails: EmailAlertSendInput[],
  input: { email: string; displayName: string; password?: string },
): Promise<{ passengerId: string; cookie: string; password: string }> {
  const password = input.password ?? "PaxW32Secure!2026";
  const before = sentEmails.length;
  const reg = await fetch(`${gw.url}/api/passenger/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: input.email,
      displayName: input.displayName,
      password,
      termsAccepted: true,
    }),
  });
  expect(reg.status).toBe(201);
  const mail = sentEmails.slice(before).find((m) => m.toEmail === input.email);
  const match = mail?.text.match(/verify-email\?token=([A-Za-z0-9._%-]+)/);
  expect(match?.[1]).toBeTruthy();
  const token = decodeURIComponent(match![1]!);
  const ver = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  expect(ver.status).toBe(200);
  const json = (await ver.json()) as { passenger: { passengerId: string } };
  return {
    passengerId: json.passenger.passengerId,
    cookie: extractCookies(ver),
    password,
  };
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 32 — LGPD Art. 18 Total SQLite, Financial & Agent Private Key Erasure", () => {
  it("purges server financial SQLite data standalone without deleting account, then proves zero residual driver account, BYOK keys, finances, ledger PII & Ed25519 agent key after DELETE /api/me/account", async () => {
    const dataDir = makeTempDir("openride-w32-drv-");
    const sentEmails: EmailAlertSendInput[] = [];
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      supportPix: null,
      networkSecret: `w32-drv-net-${"a".repeat(24)}`,
      pixWebhookSecret: `w32-drv-pix-${"b".repeat(24)}`,
      reviewerPassword: "StrongReviewerW32!2026",
      kycVaultKey: `w32-drv-kyc-${"c".repeat(24)}`,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      emailAlertNotifier: {
        providerName: "smtp",
        sendEmailAlert: async (input) => {
          sentEmails.push(input);
          return { ok: true, provider: "smtp", externalId: `msg_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    // 1. Register driver & verify Ed25519 agent identity key exists in agent-identities.sqlite
    const driverPw = "DriverW32Pass!2026";
    const reg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-w32-lgpd@example.com",
        password: driverPw,
        displayName: "Motorista LGPD Total",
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
    const driverCookie = extractCookies(reg);
    const driverId = ((await reg.json()) as { driver: { driverId: string } }).driver.driverId;

    const authDbPath = path.join(dataDir, "db", "auth.sqlite");
    const agentDbPath = path.join(dataDir, "db", "agent-identities.sqlite");
    const ledgerDbPath = path.join(dataDir, "db", "drivers-ledger.sqlite");
    const chatDbPath = path.join(dataDir, "db", "chat.sqlite");

    expect(
      countRows(agentDbPath, `SELECT COUNT(*) AS cnt FROM agent_identities WHERE driver_id = ?`, driverId),
    ).toBe(1);

    // 2. Configure BYOK Stripe credentials (stored encrypted in auth.sqlite)
    const saveByok = await fetch(`${gw.url}/api/me/payment-gateway`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({
        provider: "stripe",
        enabled: true,
        secretKey: `sk_test_${"W".repeat(24)}`,
        webhookSecret: ["whsec", "w32", "lgpd", "test", "secret"].join("_"),
      }),
    });
    expect(saveByok.status).toBe(200);
    expect(
      countRows(
        authDbPath,
        `SELECT COUNT(*) AS cnt FROM driver_payment_gateways WHERE driver_id = ?`,
        driverId,
      ),
    ).toBe(1);

    // 3. Opt-in to Cloud Wallet and populate entries, shifts, goals & API keys in drivers-ledger.sqlite
    expect(
      (
        await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({ mode: "cloud_opt_in" }),
        })
      ).status,
    ).toBe(200);

    expect(
      (
        await fetch(`${gw.url}/api/me/wallet/entries`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({
            entryType: "expense",
            category: "Combustível",
            amountCents: 21500,
            date: "2026-12-26",
            description: "Posto Avenida Paulista",
          }),
        })
      ).status,
    ).toBe(201);

    expect(
      (
        await fetch(`${gw.url}/api/me/wallet/sessions`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({
            startedAtIso: "2026-12-26T08:00:00.000Z",
            endedAtIso: "2026-12-26T12:00:00.000Z",
            kmDriven: 95,
            notes: "Turno manhã centro",
          }),
        })
      ).status,
    ).toBe(201);

    expect(
      (
        await fetch(`${gw.url}/api/me/wallet/goals`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({
            dailyNetGoalCents: 35000,
            weeklyNetGoalCents: 180000,
            monthlyNetGoalCents: 720000,
          }),
        })
      ).status,
    ).toBe(200);

    expect(
      (
        await fetch(`${gw.url}/api/me/wallet/api-keys`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({ label: "Agente Moeda W32" }),
        })
      ).status,
    ).toBe(201);

    // Confirm rows exist in SQLite before standalone purge
    expect(
      countRows(ledgerDbPath, `SELECT COUNT(*) AS cnt FROM driver_finance_entries WHERE driver_id = ?`, driverId),
    ).toBeGreaterThanOrEqual(1);
    expect(
      countRows(ledgerDbPath, `SELECT COUNT(*) AS cnt FROM driver_work_sessions WHERE driver_id = ?`, driverId),
    ).toBeGreaterThanOrEqual(1);
    expect(
      countRows(ledgerDbPath, `SELECT COUNT(*) AS cnt FROM driver_finance_goals WHERE driver_id = ?`, driverId),
    ).toBe(1);
    expect(
      countRows(ledgerDbPath, `SELECT COUNT(*) AS cnt FROM driver_finance_api_keys WHERE driver_id = ?`, driverId),
    ).toBe(1);

    // 4. Standalone Server Finance Purge (keeps account & agent key active, wipes all 5 SQLite finance tables!)
    const purgeFinRes = await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ mode: "local_first", purgeServerData: true }),
    });
    expect(purgeFinRes.status).toBe(200);
    const purgeFinJson = (await purgeFinRes.json()) as {
      ok: boolean;
      mode: string;
      purgedRows: number;
      serverRecordCounts: { total: number };
    };
    expect(purgeFinJson.ok).toBe(true);
    expect(purgeFinJson.mode).toBe("local_first");
    expect(purgeFinJson.purgedRows).toBeGreaterThanOrEqual(4);
    expect(purgeFinJson.serverRecordCounts.total).toBe(0);

    for (const tbl of [
      "driver_finance_entries",
      "driver_work_sessions",
      "driver_finance_goals",
      "driver_vehicle_profiles",
      "driver_finance_api_keys",
    ]) {
      expect(countRows(ledgerDbPath, `SELECT COUNT(*) AS cnt FROM ${tbl} WHERE driver_id = ?`, driverId)).toBe(0);
    }
    // Account & agent private key MUST still exist after standalone financial purge
    expect(
      countRows(authDbPath, `SELECT COUNT(*) AS cnt FROM driver_accounts WHERE driver_id = ?`, driverId),
    ).toBe(1);
    expect(
      countRows(agentDbPath, `SELECT COUNT(*) AS cnt FROM agent_identities WHERE driver_id = ?`, driverId),
    ).toBe(1);

    // 5. Re-enable cloud finance + add entry + create 1 COMPLETED ride and 1 future CONFIRMED ride
    expect(
      (
        await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({ mode: "cloud_opt_in" }),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await fetch(`${gw.url}/api/me/wallet/entries`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({
            entryType: "expense",
            category: "Lavagem",
            amountCents: 6500,
            date: "2026-12-26",
          }),
        })
      ).status,
    ).toBe(201);

    const pax = await registerVerifiedPassenger(gw, sentEmails, {
      email: "pax-w32-for-drv@example.com",
      displayName: "Passageiro W32",
    });

    const bookRide = async (offsetHours: number) => {
      const q = await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({
          driverId,
          pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista 1000" },
          dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Praça da Sé" },
          scheduledAtIso: new Date(Date.now() + offsetHours * 3_600_000).toISOString(),
          passengersCount: 1,
        }),
      });
      expect(q.status).toBe(200);
      const quoteId = ((await q.json()) as { response: { quoteId: string } }).response.quoteId;
      const c = await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({
          quoteId,
          paymentMethod: "pix_on_pickup",
          passengerContact: "+55 11 97777-1111",
          notes: "Portão azul",
        }),
      });
      expect(c.status).toBe(200);
      return ((await c.json()) as { response: { bookingId: string } }).response.bookingId;
    };

    const completedBookingId = await bookRide(3);
    const futureBookingId = await bookRide(28);

    // Complete booking 1 + confirm payment with a driver note
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(completedBookingId)}/confirm-payment-received`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({ note: "Pix recebido conta pessoal banco XYZ" }),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(completedBookingId)}/complete`, {
          method: "POST",
          headers: { Cookie: driverCookie },
        })
      ).status,
    ).toBe(200);

    // Post chat message on future booking
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(futureBookingId)}/chat`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({ text: "Estou confirmado para amanhã!" }),
        })
      ).status,
    ).toBe(201);

    // 6. Full LGPD Account + Finances + Agent Private Key Deletion
    const delRes = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ password: driverPw }),
    });
    expect(delRes.status).toBe(200);
    const delJson = (await delRes.json()) as {
      ok: boolean;
      erasureReceipt: {
        cancelledFutureBookings: number;
        purgedFinanceRows: number;
        anonymizedSettlements: number;
        deletedScheduleSlots: number;
        purgedAgentPrivateKey: boolean;
        verifiedZeroAccount: boolean;
        verifiedZeroFinance: boolean;
        verifiedZeroAgentKey: boolean;
      };
    };
    expect(delJson.ok).toBe(true);
    expect(delJson.erasureReceipt.cancelledFutureBookings).toBe(1);
    expect(delJson.erasureReceipt.purgedFinanceRows).toBeGreaterThanOrEqual(1);
    expect(delJson.erasureReceipt.anonymizedSettlements).toBe(2);
    expect(delJson.erasureReceipt.deletedScheduleSlots).toBe(2);
    expect(delJson.erasureReceipt.purgedAgentPrivateKey).toBe(true);
    expect(delJson.erasureReceipt.verifiedZeroAccount).toBe(true);
    expect(delJson.erasureReceipt.verifiedZeroFinance).toBe(true);
    expect(delJson.erasureReceipt.verifiedZeroAgentKey).toBe(true);

    // 7. Direct SQLite verification across EVERY database on disk!
    for (const tbl of [
      "driver_accounts",
      "driver_sessions",
      "driver_payment_gateways",
      "driver_pix_api_configs",
      "driver_verifications",
      "driver_verification_docs",
      "driver_alert_prefs",
      "driver_trusted_devices",
      "driver_twofa_challenges",
    ]) {
      expect(countRows(authDbPath, `SELECT COUNT(*) AS cnt FROM ${tbl} WHERE driver_id = ?`, driverId)).toBe(0);
    }

    // agent-identities.sqlite: Ed25519 private key & driver attestation references completely purged!
    expect(
      countRows(agentDbPath, `SELECT COUNT(*) AS cnt FROM agent_identities WHERE driver_id = ?`, driverId),
    ).toBe(0);
    expect(
      countRows(agentDbPath, `SELECT COUNT(*) AS cnt FROM agent_attestations WHERE driver_id = ?`, driverId),
    ).toBe(0);

    // drivers-ledger.sqlite: 0 finance rows, 0 live tracking, 0 breadcrumbs, 0 schedule_slots, 0 raw driver_id in settlements!
    for (const tbl of [
      "driver_finance_entries",
      "driver_work_sessions",
      "driver_finance_goals",
      "driver_vehicle_profiles",
      "driver_finance_api_keys",
      "booking_live_tracking",
      "booking_route_breadcrumbs",
      "schedule_slots",
    ]) {
      expect(countRows(ledgerDbPath, `SELECT COUNT(*) AS cnt FROM ${tbl} WHERE driver_id = ?`, driverId)).toBe(0);
    }
    expect(
      countRows(ledgerDbPath, `SELECT COUNT(*) AS cnt FROM booking_settlements WHERE driver_id = ?`, driverId),
    ).toBe(0);

    // Check anonymized settlement rows directly: driver_id anonymized, future ride CANCELLED, notes/tokens NULL!
    const ledgerDb = new DatabaseSync(ledgerDbPath, { readOnly: true });
    try {
      const s1 = ledgerDb
        .prepare(
          `SELECT driver_id, ride_status, cancel_token_hash, cancel_reason, refund_note, payment_confirmed_note
           FROM booking_settlements WHERE booking_id = ?`,
        )
        .get(completedBookingId) as Record<string, unknown>;
      expect(String(s1.driver_id)).toMatch(/^anon_drv_[0-9a-f]{16}$/);
      expect(s1.ride_status).toBe("COMPLETED");
      expect(s1.cancel_token_hash).toBeNull();
      expect(s1.payment_confirmed_note).toBeNull();

      const s2 = ledgerDb
        .prepare(
          `SELECT driver_id, ride_status, cancel_token_hash, cancel_reason, refund_note, payment_confirmed_note
           FROM booking_settlements WHERE booking_id = ?`,
        )
        .get(futureBookingId) as Record<string, unknown>;
      expect(String(s2.driver_id)).toMatch(/^anon_drv_[0-9a-f]{16}$/);
      expect(s2.ride_status).toBe("CANCELLED");
      expect(s2.cancel_token_hash).toBeNull();
      expect(s2.cancel_reason).toBeNull();
    } finally {
      ledgerDb.close();
    }

    // chat.sqlite: 0 messages for deleted driver
    expect(
      countRows(chatDbPath, `SELECT COUNT(*) AS cnt FROM booking_chat_messages WHERE driver_id = ?`, driverId),
    ).toBe(0);

    // 8. Verify Driver Privacy UI exposes standalone SQLite finance wipe & strict CSP (zero inline onclick)
    const panelHtml = await (await fetch(`${gw.url}/meu-painel`)).text();
    expect(panelHtml).toContain('data-action="purgeServerFinanceOnly"');
    expect(panelHtml).toContain("did:key");
    expect(panelHtml).not.toMatch(/\bonclick\s*=/i);
  });

  it("scrubs passenger PII/secrets in booking_live_tracking and anonymizes settlements/slots on DELETE /api/passenger/account while preserving CANCELLED slot state", async () => {
    const dataDir = makeTempDir("openride-w32-pax-");
    const sentEmails: EmailAlertSendInput[] = [];
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      supportPix: null,
      networkSecret: `w32-pax-net-${"d".repeat(24)}`,
      pixWebhookSecret: `w32-pax-pix-${"e".repeat(24)}`,
      reviewerPassword: "StrongReviewerW32!2026",
      kycVaultKey: `w32-pax-kyc-${"f".repeat(24)}`,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      emailAlertNotifier: {
        providerName: "smtp",
        sendEmailAlert: async (input) => {
          sentEmails.push(input);
          return { ok: true, provider: "smtp", externalId: `msg_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    // 1. Register driver & verified passenger
    const drvReg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-w32-counterpart@example.com",
        password: "DriverW32Pass!2026",
        displayName: "Motorista Parceiro W32",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(drvReg.status).toBe(201);
    const driverId = ((await drvReg.json()) as { driver: { driverId: string } }).driver.driverId;

    const pax = await registerVerifiedPassenger(gw, sentEmails, {
      email: "pax-w32-erase@example.com",
      displayName: "Cliente LGPD W32",
    });

    // Issue a personal A2A bearer token for the passenger
    const tokRes = await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ label: "Agente Pessoal W32", scopes: ["openride:quote", "openride:book"] }),
    });
    expect(tokRes.status).toBe(201);

    // Book a future ride with sensitive contact + notes
    const q = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({
        driverId,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Rua Privada 123 Apto 42" },
        dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Consultório Médico Centro" },
        scheduledAtIso: new Date(Date.now() + 24 * 3_600_000).toISOString(),
        passengersCount: 1,
      }),
    });
    expect(q.status).toBe(200);
    const quoteId = ((await q.json()) as { response: { quoteId: string } }).response.quoteId;

    const c = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({
        quoteId,
        paymentMethod: "pix_on_pickup",
        passengerContact: "+55 11 98888-7777",
        notes: "Portaria lateral bloco C falar com Maria",
      }),
    });
    expect(c.status).toBe(200);
    const bookingId = ((await c.json()) as { response: { bookingId: string } }).response.bookingId;

    const authDbPath = path.join(dataDir, "db", "auth.sqlite");
    const ledgerDbPath = path.join(dataDir, "db", "drivers-ledger.sqlite");

    // Pre-check: booking_live_tracking DOES store encrypted contact, notes, PIN & share token before deletion
    const beforeDb = new DatabaseSync(ledgerDbPath, { readOnly: true });
    try {
      const preTrk = beforeDb
        .prepare(
          `SELECT passenger_contact_enc, passenger_notes, boarding_pin_enc, boarding_pin_hash,
                  share_token_enc, share_token_hash, pickup_label, dropoff_label
           FROM booking_live_tracking WHERE booking_id = ?`,
        )
        .get(bookingId) as Record<string, unknown>;
      expect(preTrk.passenger_contact_enc).toBeTruthy();
      expect(preTrk.passenger_notes).toBe("Portaria lateral bloco C falar com Maria");
      expect(preTrk.boarding_pin_enc).toBeTruthy();
      expect(preTrk.share_token_enc).toBeTruthy();
      expect(preTrk.pickup_label).toBe("Rua Privada 123 Apto 42");
    } finally {
      beforeDb.close();
    }

    // 2. Delete Passenger Account (LGPD Art. 18)
    const delRes = await fetch(`${gw.url}/api/passenger/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ password: pax.password }),
    });
    expect(delRes.status).toBe(200);
    const delJson = (await delRes.json()) as {
      ok: boolean;
      erasureReceipt: {
        cancelledFutureBookings: number;
        scrubbedTrackingRows: number;
        anonymizedSettlements: number;
        anonymizedSlots: number;
        purgedA2aTokens: number;
        verifiedZeroAccount: boolean;
      };
    };
    expect(delJson.ok).toBe(true);
    expect(delJson.erasureReceipt.cancelledFutureBookings).toBe(1);
    expect(delJson.erasureReceipt.scrubbedTrackingRows).toBe(1);
    expect(delJson.erasureReceipt.anonymizedSettlements).toBe(1);
    expect(delJson.erasureReceipt.anonymizedSlots).toBe(1);
    expect(delJson.erasureReceipt.purgedA2aTokens).toBe(1);
    expect(delJson.erasureReceipt.verifiedZeroAccount).toBe(true);

    // 3. Direct SQLite inspection on disk
    for (const tbl of ["passenger_accounts", "passenger_sessions", "passenger_a2a_tokens"]) {
      expect(
        countRows(authDbPath, `SELECT COUNT(*) AS cnt FROM ${tbl} WHERE passenger_id = ?`, pax.passengerId),
      ).toBe(0);
    }

    expect(
      countRows(ledgerDbPath, `SELECT COUNT(*) AS cnt FROM booking_settlements WHERE passenger_id = ?`, pax.passengerId),
    ).toBe(0);
    expect(
      countRows(ledgerDbPath, `SELECT COUNT(*) AS cnt FROM schedule_slots WHERE passenger_id = ?`, pax.passengerId),
    ).toBe(0);

    const afterDb = new DatabaseSync(ledgerDbPath, { readOnly: true });
    try {
      const trk = afterDb
        .prepare(
          `SELECT passenger_contact_enc, passenger_notes, boarding_pin_enc, boarding_pin_hash,
                  share_token_enc, share_token_hash, pickup_label, dropoff_label
           FROM booking_live_tracking WHERE booking_id = ?`,
        )
        .get(bookingId) as Record<string, unknown>;
      expect(trk.passenger_contact_enc).toBeNull();
      expect(trk.passenger_notes).toBeNull();
      expect(trk.boarding_pin_enc).toBeNull();
      expect(trk.boarding_pin_hash).toBeNull();
      expect(trk.share_token_enc).toBeNull();
      expect(trk.share_token_hash).toBeNull();
      expect(trk.pickup_label).toBeNull();
      expect(trk.dropoff_label).toBeNull();

      const settle = afterDb
        .prepare(
          `SELECT passenger_id, ride_status, cancel_token_hash, cancel_reason, refund_note, payment_confirmed_note
           FROM booking_settlements WHERE booking_id = ?`,
        )
        .get(bookingId) as Record<string, unknown>;
      expect(String(settle.passenger_id)).toMatch(/^anon_pax_[0-9a-f]{16}$/);
      expect(settle.ride_status).toBe("CANCELLED");
      expect(settle.cancel_token_hash).toBeNull();
      expect(settle.cancel_reason).toBeNull();

      const slot = afterDb
        .prepare(`SELECT passenger_id, status, idempotency_key FROM schedule_slots WHERE booking_id = ?`)
        .get(bookingId) as Record<string, unknown>;
      expect(String(slot.passenger_id)).toMatch(/^anon_pax_[0-9a-f]{16}$/);
      expect(slot.status).toBe("CANCELLED");
      expect(slot.idempotency_key).toBeNull();
    } finally {
      afterDb.close();
    }
  });
});
