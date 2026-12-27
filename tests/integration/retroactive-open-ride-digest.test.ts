import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import type {
  EmailAlertNotifierPort,
  EmailAlertSendInput,
  EmailAlertSendResult,
} from "../../apps/pilot-gateway/src/email-alerts.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-retro-digest-"));
  tmpDirs.push(dir);
  return dir;
}

function extractCookie(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

async function waitFor<T>(predicate: () => T | undefined, timeoutMs = 2500): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = predicate();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error("Timed out waiting for async digest dispatch");
}

class RecordingEmailNotifier implements EmailAlertNotifierPort {
  readonly providerName = "resend" as const;
  readonly sent: EmailAlertSendInput[] = [];

  async sendEmailAlert(input: EmailAlertSendInput): Promise<EmailAlertSendResult> {
    this.sent.push(input);
    return {
      ok: true,
      provider: "resend",
      externalId: `re.digest.${this.sent.length}`,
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

describe("Onda 8.3 — Digest Unificado por Raio & Aviso Retroativo de Viagens Abertas", () => {
  it("sends ONE combined digest email on KYC approval, on new rides alongside existing open ones, on radius expansion, and on moving GPS — with zero duplicate GPS spam and full LGPD safety", async () => {
    const emailNotifier = new RecordingEmailNotifier();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      reviewerPassword: "strong-digest-reviewer-pass",
      pixWebhookSecret: "strong-digest-pix-secret-32chars!!",
      publicBaseUrl: "https://openride.dev",
      emailAlertNotifier: emailNotifier,
      port: 0,
      dataDir: createTempDir(),
      supportPix: null,
    });
    gateways.push(gw);

    const publishOpenRide = async (input: {
      passengerId: string;
      passengerName: string;
      passengerContact?: string;
      lat: number;
      lng: number;
      pickupLabel: string;
      dropoffLabel: string;
    }) => {
      const res = await fetch(`${gw.url}/api/public/open-requests`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerId: input.passengerId,
          passengerName: input.passengerName,
          passengerContact: input.passengerContact,
          pickup: { lat: input.lat, lng: input.lng, zoneLabel: input.pickupLabel },
          dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: input.dropoffLabel },
          scheduledAtIso: new Date(Date.now() + 30 * 60_000).toISOString(),
          minPriceCents: 4500,
          maxPriceCents: 8500,
        }),
      });
      expect(res.status).toBe(201);
      return ((await res.json()) as { request: { requestId: string } }).request.requestId;
    };

    // 1. Cold start: 0 drivers exist when passengers publish rides!
    const rideA = await publishOpenRide({
      passengerId: "pax_dig_a",
      passengerName: "Passageiro A",
      passengerContact: "(11) 98765-4321",
      lat: -23.5614,
      lng: -46.6559,
      pickupLabel: "Av. Paulista",
      dropoffLabel: "Congonhas",
    });
    const rideB = await publishOpenRide({
      passengerId: "pax_dig_b",
      passengerName: "Passageiro B",
      lat: -23.5535,
      lng: -46.6615,
      pickupLabel: "Consolação",
      dropoffLabel: "Vila Olímpia",
    });
    const rideFar = await publishOpenRide({
      passengerId: "pax_dig_far",
      passengerName: "Passageiro GRU",
      lat: -23.4356,
      lng: -46.4731,
      pickupLabel: "Aeroporto Guarulhos",
      dropoffLabel: "Centro SP",
    });

    // 2. Register Driver 1 at Av. Paulista with email alerts enabled -> MUST receive 0 emails before approval!
    const reg1 = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv1-digest@example.com",
        password: "PasswordSegura123!",
        displayName: "Driver One Digest",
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
        emailAlertsEnabled: true,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(reg1.status).toBe(201);
    const d1Cookie = extractCookie(reg1.headers.get("set-cookie"));
    const d1Id = ((await reg1.json()) as { driver: { driverId: string } }).driver.driverId;

    await new Promise((r) => setTimeout(r, 80));
    expect(emailNotifier.sent.length).toBe(0);

    // 3. Upload mandatory CNH+EAR & CRLV-e docs, then reviewer approves Driver 1
    //    -> MUST send EXACTLY 1 combined digest email with Ride A + Ride B (NOT Ride Far!)
    const syntheticPdfB64 = Buffer.from("%PDF-1.4\n1 0 obj\n(DIGEST_DOC)\nendobj\n%%EOF", "utf-8").toString("base64");
    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      const up = await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: d1Cookie },
        body: JSON.stringify({ kind, dataBase64: syntheticPdfB64 }),
      });
      expect(up.status).toBe(201);
    }
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-digest-reviewer-pass" }),
    });
    const revCookie = extractCookie(revLogin.headers.get("set-cookie"));
    const approve1 = await fetch(`${gw.url}/api/admin/verifications/${d1Id}/decision`, {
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
    expect(approve1.status).toBe(200);

    const rideDigests = () => emailNotifier.sent.filter((m) => !m.subject.includes("Cadastro Aprovado"));
    const firstDigest = await waitFor(() => rideDigests()[0]);
    await new Promise((r) => setTimeout(r, 80));
    expect(rideDigests().length).toBe(1);
    expect(firstDigest.toEmail).toBe("drv1-digest@example.com");
    expect(firstDigest.subject).toContain("2 viagens avulsas");
    expect(firstDigest.text).toContain(rideA);
    expect(firstDigest.text).toContain(rideB);
    expect(firstDigest.text).not.toContain(rideFar);
    // LGPD: passenger phone MUST NEVER leak before accept!
    expect(firstDigest.text).not.toContain("98765");
    expect(firstDigest.html).not.toContain("98765");

    expect(gw.openRideBoard.listNotifiedRequestIdsForDriver(d1Id, "email").has(rideA)).toBe(true);
    expect(gw.openRideBoard.listNotifiedRequestIdsForDriver(d1Id, "email").has(rideB)).toBe(true);

    // 4. Disable cooldown and publish Ride C while A & B are STILL open -> 1 combined email listing A, B, AND C (NOVA on C!)
    gw.auth.upsertDriverAlertPrefs(d1Id, {
      emailAlertsEnabled: true,
      alertRadiusKm: 10,
      minAlertCooldownSec: 0,
    });
    const rideC = await publishOpenRide({
      passengerId: "pax_dig_c",
      passengerName: "Passageiro C",
      lat: -23.568,
      lng: -46.663,
      pickupLabel: "Jardins",
      dropoffLabel: "Pinheiros",
    });

    const secondDigest = await waitFor(() =>
      rideDigests().find((m, idx) => idx >= 1 && m.toEmail === "drv1-digest@example.com"),
    );
    expect(secondDigest.subject).toContain("3 viagens avulsas");
    expect(secondDigest.text).toContain(rideA);
    expect(secondDigest.text).toContain(rideB);
    expect(secondDigest.text).toContain(rideC);
    expect(secondDigest.text).toContain("[NOVA] Jardins");
    expect(secondDigest.text).not.toContain("[NOVA] Av. Paulista");

    // 5. Repeated GPS pings at Av. Paulista -> ZERO extra emails (anti-spam deduplication!)
    const beforeGpsCount = emailNotifier.sent.length;
    for (let i = 0; i < 2; i++) {
      const gpsRes = await fetch(`${gw.url}/api/me/gps`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: d1Cookie },
        body: JSON.stringify({ lat: -23.5614, lng: -46.6559, speedKmh: 0, status: "available" }),
      });
      expect(gpsRes.status).toBe(200);
    }
    await new Promise((r) => setTimeout(r, 100));
    expect(emailNotifier.sent.length).toBe(beforeGpsCount);

    // 6. Driver 1 moves GPS near Guarulhos -> Ride Far enters radius and triggers catch-up alert!
    const gpsGru = await fetch(`${gw.url}/api/me/gps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: d1Cookie },
      body: JSON.stringify({ lat: -23.436, lng: -46.475, speedKmh: 35, status: "available" }),
    });
    expect(gpsGru.status).toBe(200);
    const gruAlert = await waitFor(() =>
      emailNotifier.sent.find((m) => m.text.includes(rideFar)),
    );
    expect(gruAlert.toEmail).toBe("drv1-digest@example.com");

    // 7. Radius expansion catch-up: Ride Mid (~12.3 km from Paulista)
    const rideMid = await publishOpenRide({
      passengerId: "pax_dig_mid",
      passengerName: "Passageiro ABC",
      lat: -23.622,
      lng: -46.555,
      pickupLabel: "São Caetano",
      dropoffLabel: "Paulista",
    });

    const reg2 = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv2-digest@example.com",
        password: "PasswordSegura123!",
        displayName: "Driver Two Digest",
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
        emailAlertsEnabled: true,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(reg2.status).toBe(201);
    const d2Cookie = extractCookie(reg2.headers.get("set-cookie"));
    const d2Id = ((await reg2.json()) as { driver: { driverId: string } }).driver.driverId;

    // Shrink radius to 5 km before approval -> Ride Mid (~12.3 km) is outside
    const pref5 = await fetch(`${gw.url}/api/me/alerts`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: d2Cookie },
      body: JSON.stringify({ emailAlertsEnabled: true, alertRadiusKm: 5 }),
    });
    expect(pref5.status).toBe(200);

    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      const up2 = await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: d2Cookie },
        body: JSON.stringify({ kind, dataBase64: syntheticPdfB64 }),
      });
      expect(up2.status).toBe(201);
    }

    const approve2 = await fetch(`${gw.url}/api/admin/verifications/${d2Id}/decision`, {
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
    expect(approve2.status).toBe(200);

    const d2Initial = await waitFor(() =>
      rideDigests().find((m) => m.toEmail === "drv2-digest@example.com"),
    );
    expect(d2Initial.text).not.toContain(rideMid);

    // Expand radius to 15 km -> Driver 2 immediately gets catch-up digest including Ride Mid!
    const pref15 = await fetch(`${gw.url}/api/me/alerts`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: d2Cookie },
      body: JSON.stringify({ emailAlertsEnabled: true, alertRadiusKm: 15 }),
    });
    expect(pref15.status).toBe(200);

    const d2Expanded = await waitFor(() =>
      emailNotifier.sent.find(
        (m) => m.toEmail === "drv2-digest@example.com" && m.text.includes(rideMid),
      ),
    );
    expect(d2Expanded.text).toContain(rideA);
    expect(d2Expanded.text).toContain(rideMid);
    expect(d2Expanded.text).toContain("[NOVA] São Caetano");
  });
});
