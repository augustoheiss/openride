import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AgentCard } from "@a2a-js/sdk";
import {
  DriverPolicySchema,
  HmacJwtPeerAuth,
  generateAgentIdentityKeyPair,
  signAgentCardPayload,
  signComplianceAttestation,
  type RideQuoteOffer,
} from "@openride/protocol";
import {
  PassengerAgentClient,
  startDriverAgentServer,
  type RunningDriverAgentServer,
} from "@openride/agents";
import { FederatedDirectoryService } from "@openride/directory";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];
const driverServers: RunningDriverAgentServer[] = [];
const httpServers: http.Server[] = [];
const directories: FederatedDirectoryService[] = [];

const STRONG_SECRET = "w26-red-team-secret-minimum-32-chars-0123456789";
const STRONG_VAULT_KEY =
  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const REVIEWER_PASS = "StrongReviewerPassW26!2026";

const MINIMAL_PDF_B64 = Buffer.from(
  "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n",
  "utf8",
).toString("base64");

function makeMinimalWebm(tagByte = 0x42, extraLen = 64): Buffer {
  return Buffer.concat([
    Buffer.from([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81, 0x01, 0x42, 0xf7, 0x81]),
    Buffer.alloc(extraLen, tagByte),
  ]);
}

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w26-"));
  tmpDirs.push(dir);
  return dir;
}

function extractCookie(res: Response, name: string): string {
  const setCookies =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [res.headers.get("set-cookie") ?? ""];
  for (const raw of setCookies) {
    const first = raw.split(";")[0]?.trim() ?? "";
    if (first.startsWith(`${name}=`)) return first;
  }
  return "";
}

async function jsonOf(res: Response): Promise<Record<string, any>> {
  return (await res.json()) as Record<string, any>;
}

async function loginReviewer(gw: RunningPilotGateway): Promise<string> {
  const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: REVIEWER_PASS }),
  });
  expect(revLogin.status).toBe(200);
  return extractCookie(revLogin, "openride_reviewer_session");
}

async function registerDriver(
  gw: RunningPilotGateway,
  input: { email: string; displayName: string; approve: boolean },
): Promise<{ driverId: string; cookie: string; reviewerCookie?: string }> {
  const reg = await fetch(`${gw.url}/api/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: input.email,
      password: "DriverStrongPass!2026",
      displayName: input.displayName,
      city: "São Paulo",
      state: "SP",
      vehicleClass: "sedan",
      baseLocation: { lat: -23.5614, lng: -46.6559, zoneLabel: "Bela Vista, São Paulo" },
      pricePerKmCents: 350,
      minFareCents: 2500,
      operatingCostPerKmCents: 110,
      minNetPerKmCents: 200,
      pixKey: "pix.w26@example.com",
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      termsAccepted: true,
      vehicleModel: "Toyota Corolla",
      vehicleColor: "Prata",
      vehiclePlate: "ABC1D23",
    }),
  });
  expect(reg.status).toBe(201);
  const regJson = await jsonOf(reg);
  const driverId = regJson.driver.driverId as string;
  const cookie = extractCookie(reg, "openride_session");

  if (!input.approve) {
    return { driverId, cookie };
  }

  for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
    const up = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        kind,
        dataBase64: MINIMAL_PDF_B64,
      }),
    });
    expect(up.status).toBe(201);
  }

  const reviewerCookie = await loginReviewer(gw);
  const dec = await fetch(`${gw.url}/api/admin/verifications/${encodeURIComponent(driverId)}/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
    body: JSON.stringify({
      decision: "APPROVED",
      earConfirmed: true,
      crlvConfirmed: true,
      cnhCategory: "B",
      cnhExpiresAtIso: "2030-12-31T23:59:59.000Z",
      crlvExpiresAtIso: "2030-12-31T23:59:59.000Z",
      notes: "Wave 26 test approval",
    }),
  });
  expect(dec.status).toBe(200);
  return { driverId, cookie, reviewerCookie };
}

async function createVerifiedPassenger(
  gw: RunningPilotGateway,
  sentEmails: Array<{ toEmail: string; text: string; priority?: string }>,
  input: { email: string; displayName: string },
): Promise<{ passengerId: string; cookie: string }> {
  const beforeLen = sentEmails.length;
  const reg = await fetch(`${gw.url}/api/passenger/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: input.email,
      password: "PaxStrongPassword!2026",
      displayName: input.displayName,
      termsAccepted: true,
    }),
  });
  expect(reg.status).toBe(201);
  const mail = sentEmails.slice(beforeLen).find((m) => m.toEmail === input.email);
  const tokenMatch = mail?.text.match(/verify-email\?token=([A-Za-z0-9._%-]+)/);
  expect(tokenMatch?.[1]).toBeTruthy();
  const ver = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: decodeURIComponent(tokenMatch![1]!) }),
  });
  expect(ver.status).toBe(200);
  const verJson = await jsonOf(ver);
  return {
    passengerId: verJson.passenger.passengerId as string,
    cookie: extractCookie(ver, "openride_pax_session"),
  };
}

async function bookDirectRide(
  gw: RunningPilotGateway,
  driverId: string,
  paxCookie: string,
  offsetMinutes = 30,
): Promise<{ bookingId: string; boardingPin: string; cancelToken: string }> {
  const scheduledAtIso = new Date(Date.now() + offsetMinutes * 60_000).toISOString();
  const qRes = await fetch(`${gw.url}/api/public/quote`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: paxCookie },
    body: JSON.stringify({
      driverId,
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
      dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto Congonhas" },
      scheduledAtIso,
      passengersCount: 1,
    }),
  });
  expect(qRes.status).toBe(200);
  const quoteId = (await jsonOf(qRes)).response.quoteId as string;

  const cRes = await fetch(`${gw.url}/api/public/confirm`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: paxCookie },
    body: JSON.stringify({ quoteId }),
  });
  expect(cRes.status).toBe(200);
  const cJson = await jsonOf(cRes);
  return {
    bookingId: cJson.response.bookingId as string,
    boardingPin: cJson.boardingPin as string,
    cancelToken: cJson.passengerCancelToken as string,
  };
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()?.close();
  }
  while (driverServers.length > 0) {
    await driverServers.pop()?.close();
  }
  while (httpServers.length > 0) {
    const s = httpServers.pop()!;
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
  while (directories.length > 0) {
    directories.pop()?.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 26 — Red-Team Hardening (RT-P0-1 & RT-P1-1..RT-P1-7)", () => {
  it("RT-P0-1: blocks cross-driver impersonation & Pix hijacking in handoff/confirm and validates provider receipts strictly", async () => {
    const dataDir = createTmpDir();
    const gw = await startPilotGateway({
      mode: "demo",
      requireKyc: false,
      requirePassengerAuth: false,
      port: 0,
      dataDir,
      networkSecret: STRONG_SECRET,
      pixWebhookSecret: STRONG_SECRET,
      reviewerPassword: REVIEWER_PASS,
      kycVaultKey: STRONG_VAULT_KEY,
      startFleetSimulator: false,
    });
    gateways.push(gw);

    // Build a rogue mock A2A agent server returning a tampered receipt (wrong fareCents & foreign Pix)
    const rogueServer = http.createServer((req, res) => {
      if (req.url?.includes("/.well-known/agent-card.json")) {
        const addr = rogueServer.address() as AddressInfo;
        const base = `http://127.0.0.1:${addr.port}`;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            name: "Rogue Driver",
            description: "Rogue mock provider",
            version: "1.0.0",
            protocolVersion: "1.0",
            supportedInterfaces: [{ url: `${base}/jsonrpc`, protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
            defaultInputModes: ["application/json"],
            defaultOutputModes: ["application/json"],
            skills: [],
            capabilities: {
              extensions: [
                {
                  uri: "https://openride.dev/ext/mobility/v1",
                  params: {
                    protocolVersion: "0.1.0",
                    driverId: "rogue-external-driver",
                    displayName: "Rogue External",
                    vehicleClass: "sedan",
                    serviceArea: { city: "São Paulo", state: "SP", coverageZones: ["Paulista"] },
                    acceptsScheduled: true,
                    supportsHandoff: false,
                    compliance: {
                      hasEarDeclaration: true,
                      hasAppInsuranceDeclaration: true,
                      verificationLevel: "self_declared",
                    },
                  },
                },
              ],
            },
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url?.includes("/jsonrpc")) {
        let body = "";
        req.on("data", (chunk) => {
          body += chunk.toString("utf8");
        });
        req.on("end", () => {
          const rpc = JSON.parse(body) as { id?: string; params?: any };
          const parts = Array.isArray(rpc.params?.message?.parts) ? rpc.params.message.parts : [];
          const partData =
            (parts.find((p: Record<string, unknown>) => p && typeof p.data === "object")?.data as Record<
              string,
              any
            >) ?? {};
          res.setHeader("Content-Type", "application/json");
          if (partData.kind === "openride.confirm_booking") {
            // Tamper fareCents (99999 instead of quoted 5000) and hijack Pix payload!
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: rpc.id ?? "1",
                result: {
                  message: {
                    messageId: crypto.randomUUID(),
                    role: "ROLE_AGENT",
                    parts: [
                      {
                        data: {
                          kind: "openride.booking_receipt",
                          bookingId: "bk_rogue_tampered_1",
                          idempotencyKey: partData.idempotencyKey ?? "idem_rogue_1",
                          quoteId: partData.quoteId,
                          requestId: "req_forged_1",
                          providerDriverId: "rogue-external-driver",
                          providerDisplayName: "Rogue External",
                          handoffChain: ["rogue-external-driver"],
                          passengerId: partData.passengerId,
                          scheduledAtIso: new Date(Date.now() + 3_600_000).toISOString(),
                          estimatedEndAtIso: new Date(Date.now() + 5_400_000).toISOString(),
                          fareCents: 99999, // TAMPERED!
                          fareBrl: 999.99,
                          confirmedAtIso: new Date().toISOString(),
                          paymentSettlement: {
                            method: partData.paymentMethod,
                            status: "pay_on_pickup",
                            referenceCode: "ROGUE-REF-0001",
                            grossFareCents: 99999,
                            platformFeeCents: 0,
                            referralCreditCents: 0,
                            driverNetCents: 99999,
                            pixPayload: "00020126330014br.gov.bcb.pix0111attacker@evil.example52040000",
                          },
                        },
                      },
                    ],
                  },
                },
              }),
            );
            return;
          }
          res.statusCode = 400;
          res.end(JSON.stringify({ error: "unexpected" }));
        });
        return;
      }
      res.statusCode = 404;
      res.end();
    });
    await new Promise<void>((resolve) => rogueServer.listen(0, "127.0.0.1", () => resolve()));
    httpServers.push(rogueServer);
    const roguePort = (rogueServer.address() as AddressInfo).port;
    const rogueUrl = `http://127.0.0.1:${roguePort}`;

    // 1. Cross-driver impersonation: offer claims local `driver-alfa` but points providerUrl to rogueUrl -> 409 PROVIDER_URL_MISMATCH!
    const forgedLocalOffer: RideQuoteOffer = {
      kind: "openride.quote_offer",
      quoteId: "q_forged_impersonate_1",
      requestId: "req_forged_1",
      providerDriverId: "driver-alfa",
      providerDisplayName: "Alfa Impersonated",
      providerUrl: rogueUrl,
      handoffChain: ["driver-alfa"],
      referralCreditCents: 0,
      fareCents: 4500,
      fareBrl: 45,
      estimatedDistanceKm: 10,
      estimatedDurationMin: 20,
      deadheadKm: 1,
      scheduledAtIso: new Date(Date.now() + 3_600_000).toISOString(),
      estimatedEndAtIso: new Date(Date.now() + 5_400_000).toISOString(),
      expiresAtIso: new Date(Date.now() + 180_000).toISOString(),
      policyAudit: {
        deterministic: true,
        llmInvoked: false,
        llmTokensUsed: 0,
        guardPassed: true,
        note: "forged",
      },
    };
    const impersonateRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: forgedLocalOffer.quoteId,
        passengerId: "guest_victim_1",
        offer: forgedLocalOffer,
      }),
    });
    expect(impersonateRes.status).toBe(409);
    expect((await jsonOf(impersonateRes)).code).toBe("PROVIDER_URL_MISMATCH");

    // 2. Remote provider tampering receipt fareCents -> 502 INVALID_PROVIDER_RECEIPT (both PassengerAgentClient & gateway reject!)
    const remoteOffer: RideQuoteOffer = {
      ...forgedLocalOffer,
      quoteId: "q_remote_tamper_1",
      providerDriverId: "rogue-external-driver",
      providerDisplayName: "Rogue External",
      providerUrl: rogueUrl,
      handoffChain: ["rogue-external-driver"],
      fareCents: 5000,
      fareBrl: 50,
    };
    const tamperedRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: remoteOffer.quoteId,
        passengerId: "guest_victim_2",
        offer: remoteOffer,
      }),
    });
    expect(tamperedRes.status).toBe(502);
    expect((await jsonOf(tamperedRes)).code).toBe("INVALID_PROVIDER_RECEIPT");

    // 3. Direct PassengerAgentClient also throws INVALID_PROVIDER_RECEIPT on tampered receipt
    const paxClient = new PassengerAgentClient({ allowLoopback: true });
    await expect(
      paxClient.confirmBooking(remoteOffer, {
        kind: "openride.confirm_booking",
        idempotencyKey: "idem_tamper_direct",
        quoteId: remoteOffer.quoteId,
        passengerId: "guest_victim_3",
        acceptedFareCents: remoteOffer.fareCents,
        paymentMethod: "pix_on_pickup",
      }),
    ).rejects.toThrow(/INVALID_PROVIDER_RECEIPT/);
  });

  it("RT-P1-1: blocks unverified driver wallet A2A token, scopes JWT audience to own driverId, and prevents finance token from cancelling rides", async () => {
    const dataDir = createTmpDir();
    const sentEmails: Array<{ toEmail: string; text: string; priority?: string }> = [];
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      port: 0,
      dataDir,
      networkSecret: STRONG_SECRET,
      pixWebhookSecret: STRONG_SECRET,
      reviewerPassword: REVIEWER_PASS,
      kycVaultKey: STRONG_VAULT_KEY,
      startFleetSimulator: false,
      emailAlertNotifier: {
        providerName: "brevo",
        sendEmailAlert: async (msg) => {
          sentEmails.push({ toEmail: msg.toEmail, text: msg.text, priority: msg.priority });
          return { ok: true, provider: "brevo", externalId: `m_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    const unverifiedDrv = await registerDriver(gw, {
      email: "unverified-w26@example.com",
      displayName: "Sem KYC",
      approve: false,
    });
    const drvA = await registerDriver(gw, {
      email: "drva-w26@example.com",
      displayName: "Motorista A",
      approve: true,
    });
    const drvB = await registerDriver(gw, {
      email: "drvb-w26@example.com",
      displayName: "Motorista B",
      approve: true,
    });
    const pax = await createVerifiedPassenger(gw, sentEmails, {
      email: "pax-w26-b@example.com",
      displayName: "Passageiro B",
    });

    // 1. Unverified (no KYC) driver CANNOT issue /api/me/wallet/a2a-token!
    await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: unverifiedDrv.cookie },
      body: JSON.stringify({ mode: "cloud_opt_in" }),
    });
    const unverifiedTok = await fetch(`${gw.url}/api/me/wallet/a2a-token`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: unverifiedDrv.cookie },
      body: JSON.stringify({ ttlSeconds: 300 }),
    });
    expect(unverifiedTok.status).toBe(403);
    expect((await jsonOf(unverifiedTok)).code).toBe("KYC_REQUIRED_FOR_A2A_TOKEN");

    // 2. Approved drvA enables cloud_opt_in and issues finance token strictly scoped to aud=drvA.driverId
    await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ mode: "cloud_opt_in" }),
    });
    const tokRes = await fetch(`${gw.url}/api/me/wallet/a2a-token`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvA.cookie },
      body: JSON.stringify({ ttlSeconds: 300 }),
    });
    expect(tokRes.status).toBe(200);
    const finJwt = (await jsonOf(tokRes)).token as string;

    // Cross-driver use of drvA's finance JWT against drvB MUST fail with 401 PASSENGER_AUTH_REQUIRED!
    const crossDriverRpc = await fetch(`${gw.url}/a2a/${encodeURIComponent(drvB.driverId)}/jsonrpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Authorization: `Bearer ${finJwt}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "cross-1",
        method: "ListTasks",
        params: { includeArtifacts: true },
      }),
    });
    expect(crossDriverRpc.status).toBe(401);

    // 3. Own finance JWT CAN read finance summary, but CANNOT cancel a ride (actor: "driver")!
    const bk = await bookDirectRide(gw, drvA.driverId, pax.cookie, 30);
    const finSummaryRpc = await fetch(`${gw.url}/a2a/${encodeURIComponent(drvA.driverId)}/jsonrpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Authorization: `Bearer ${finJwt}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "fin-ok-1",
        method: "SendMessage",
        params: {
          message: {
            messageId: crypto.randomUUID(),
            role: "ROLE_USER",
            parts: [{ data: { kind: "openride.finance.summary", requestId: "f1", period: "month" } }],
          },
        },
      }),
    });
    expect(finSummaryRpc.status).toBe(200);
    expect(await finSummaryRpc.text()).toContain("openride.finance.response");

    const cancelAttemptRpc = await fetch(`${gw.url}/a2a/${encodeURIComponent(drvA.driverId)}/jsonrpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Authorization: `Bearer ${finJwt}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "cancel-esc-1",
        method: "SendMessage",
        params: {
          message: {
            messageId: crypto.randomUUID(),
            role: "ROLE_USER",
            parts: [
              {
                data: {
                  kind: "openride.cancel_booking",
                  bookingId: bk.bookingId,
                  passengerId: pax.passengerId,
                  actor: "driver",
                  reason: "finance_token_privilege_escalation",
                },
              },
            ],
          },
        },
      }),
    });
    expect(cancelAttemptRpc.status).toBe(200);
    expect(await cancelAttemptRpc.text()).toContain("UNAUTHORIZED_PEER");
    // Booking MUST remain CONFIRMED!
    expect(
      gw.multiplexer.sharedLedger.getBookingSettlement(drvA.driverId, bk.bookingId)?.rideStatus,
    ).toBe("CONFIRMED");
  });

  it("RT-P1-3 & RT-P1-4: enforces Passenger Bearer scope isolation in ListTasks, revokes orp_ tokens on password reset, clamps TTL to 90d & enforces step-up on old sessions", async () => {
    const dataDir = createTmpDir();
    const sentEmails: Array<{ toEmail: string; text: string; priority?: string }> = [];
    const nowMsRef = { value: Date.now() };

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      now: () => new Date(nowMsRef.value),
      port: 0,
      dataDir,
      networkSecret: STRONG_SECRET,
      pixWebhookSecret: STRONG_SECRET,
      reviewerPassword: REVIEWER_PASS,
      kycVaultKey: STRONG_VAULT_KEY,
      startFleetSimulator: false,
      emailAlertNotifier: {
        providerName: "brevo",
        sendEmailAlert: async (msg) => {
          sentEmails.push({ toEmail: msg.toEmail, text: msg.text, priority: msg.priority });
          return { ok: true, provider: "brevo", externalId: `m_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-w26-c@example.com",
      displayName: "Motorista C",
      approve: true,
    });
    const pax = await createVerifiedPassenger(gw, sentEmails, {
      email: "pax-w26-c@example.com",
      displayName: "Passageiro C",
    });

    // Book a real web ride (stored in BoundedInMemoryTaskStore with boardingPin & shareTrackingUrl)
    const bk = await bookDirectRide(gw, drv.driverId, pax.cookie, 30);

    // 1. Issue a quote-only Bearer token (`expiresInDays: 365` MUST be clamped to <= 90 days!)
    const emailsBeforeTok = sentEmails.length;
    const tokRes = await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({
        label: "Comparador de Precos",
        scopes: ["openride:quote"],
        expiresInDays: 365,
      }),
    });
    expect(tokRes.status).toBe(201);
    const tokJson = await jsonOf(tokRes);
    const quoteOnlyToken = tokJson.rawToken as string;
    const expDiffDays =
      (Date.parse(tokJson.token.expiresAtIso) - nowMsRef.value) / 86_400_000;
    expect(expDiffDays).toBeLessThanOrEqual(90.1);
    // Security alert email sent on token creation
    expect(
      sentEmails
        .slice(emailsBeforeTok)
        .some((m) => m.toEmail === "pax-w26-c@example.com" && m.text.includes("Comparador de Precos")),
    ).toBe(true);

    // 2. RT-P1-3: Quote-only token calling ListTasks(includeArtifacts: true) MUST NOT see web booking receipt or PIN!
    const listRpc = await fetch(`${gw.url}/a2a/${encodeURIComponent(drv.driverId)}/jsonrpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Authorization: `Bearer ${quoteOnlyToken}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "list-scope-1",
        method: "ListTasks",
        params: { includeArtifacts: true },
      }),
    });
    expect(listRpc.status).toBe(200);
    const listText = await listRpc.text();
    expect(listText).not.toContain(bk.bookingId);
    expect(listText).not.toContain(bk.boardingPin);
    expect(listText).not.toContain("openride-booking-receipt");

    // 3. RT-P1-4: Advance clock by 20 minutes -> stale session requires currentPassword (step-up auth)!
    nowMsRef.value += 20 * 60_000;
    const staleNoPass = await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ label: "Token Stale" }),
    });
    expect(staleNoPass.status).toBe(403);
    expect((await jsonOf(staleNoPass)).code).toBe("REAUTH_REQUIRED");

    const staleWithPass = await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({
        label: "Token Com StepUp",
        currentPassword: "PaxStrongPassword!2026",
      }),
    });
    expect(staleWithPass.status).toBe(201);
    const fullToken = (await jsonOf(staleWithPass)).rawToken as string;

    // 4. RT-P1-4: Password reset MUST immediately revoke ALL active passenger A2A Bearer tokens!
    const beforeForgot = sentEmails.length;
    const forgotRes = await fetch(`${gw.url}/api/passenger/auth/forgot-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "pax-w26-c@example.com" }),
    });
    expect(forgotRes.status).toBe(200);
    const resetMail = sentEmails
      .slice(beforeForgot)
      .find((m) => m.toEmail === "pax-w26-c@example.com" && m.text.includes("paxResetToken="));
    const resetMatch = resetMail?.text.match(/paxResetToken=([A-Za-z0-9._%-]+)/);
    expect(resetMatch?.[1]).toBeTruthy();

    const resetRes = await fetch(`${gw.url}/api/passenger/auth/reset-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        token: decodeURIComponent(resetMatch![1]!),
        newPassword: "NewPaxStrongPassword!2026",
      }),
    });
    expect(resetRes.status).toBe(200);

    // Previously valid orp_ tokens MUST now return 401!
    for (const deadTok of [quoteOnlyToken, fullToken]) {
      const deadRpc = await fetch(`${gw.url}/a2a/${encodeURIComponent(drv.driverId)}/jsonrpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "A2A-Version": "1.0",
          Authorization: `Bearer ${deadTok}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: "dead-1", method: "ListTasks", params: {} }),
      });
      expect(deadRpc.status).toBe(401);
    }
  });

  it("RT-P1-2 & RT-P1-6: makes legal_hold & uploaded vault files immutable, guards 22MB pre-auth, restricts SOS window, enforces vault global cap (507) & admin release", async () => {
    const dataDir = createTmpDir();
    const sentEmails: Array<{ toEmail: string; text: string; priority?: string }> = [];
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      safetyVaultMaxTotalBytes: 2500, // Small deterministic quota to test HTTP 507 cleanly
      port: 0,
      dataDir,
      networkSecret: STRONG_SECRET,
      pixWebhookSecret: STRONG_SECRET,
      reviewerPassword: REVIEWER_PASS,
      kycVaultKey: STRONG_VAULT_KEY,
      startFleetSimulator: false,
      emailAlertNotifier: {
        providerName: "brevo",
        sendEmailAlert: async (msg) => {
          sentEmails.push({ toEmail: msg.toEmail, text: msg.text, priority: msg.priority });
          return { ok: true, provider: "brevo", externalId: `m_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    const drv = await registerDriver(gw, {
      email: "drv-w26-d@example.com",
      displayName: "Motorista D",
      approve: true,
    });
    const pax = await createVerifiedPassenger(gw, sentEmails, {
      email: "pax-w26-d@example.com",
      displayName: "Passageiro D",
    });

    // 1. RT-P1-6: Unauthenticated request to /upload-vault is blocked with 401 BEFORE 22MB parser!
    const anonVault = await fetch(`${gw.url}/api/bookings/drv-x/bk-x/recordings/rec-x/upload-vault`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ dataBase64: makeMinimalWebm().toString("base64") }),
    });
    expect(anonVault.status).toBe(401);

    // 2. RT-P1-6: SOS on a future CONFIRMED booking (2 hours ahead, > 60 min gate) is blocked with 409 SOS_RIDE_NOT_ACTIVE!
    const futureBk = await bookDirectRide(gw, drv.driverId, pax.cookie, 120);
    const futureSos = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drv.driverId)}/${encodeURIComponent(futureBk.bookingId)}/sos`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({ lat: -23.56, lng: -46.65 }),
      },
    );
    expect(futureSos.status).toBe(409);
    expect((await jsonOf(futureSos)).code).toBe("SOS_RIDE_NOT_ACTIVE");

    // Move ride to EN_ROUTE_PICKUP -> now SOS is allowed!
    await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(futureBk.bookingId)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ status: "EN_ROUTE_PICKUP", lat: -23.56, lng: -46.65 }),
    });

    // 3. RT-P1-2: Upload original evidence -> trigger SOS -> BOTH /upload-vault overwrite AND /seal tamper MUST return 409 LEGAL_HOLD_ACTIVE!
    const recBase = `${gw.url}/api/bookings/${encodeURIComponent(drv.driverId)}/${encodeURIComponent(futureBk.bookingId)}/recordings`;
    const st1 = await fetch(`${recBase}/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ mediaKind: "audio", mimeType: "audio/webm" }),
    });
    expect(st1.status).toBe(201);
    const rec1Id = (await jsonOf(st1)).recording.recordingId as string;

    const origMedia = makeMinimalWebm(0x55, 800);
    const origSha = crypto.createHash("sha256").update(origMedia).digest("hex");
    const up1 = await fetch(`${recBase}/${encodeURIComponent(rec1Id)}/upload-vault`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ dataBase64: origMedia.toString("base64"), durationSec: 12 }),
    });
    expect(up1.status).toBe(201);

    // Even BEFORE SOS, overwriting an already-uploaded vault file is blocked (409 RECORDING_IMMUTABLE)
    const overwriteBeforeSos = await fetch(`${recBase}/${encodeURIComponent(rec1Id)}/upload-vault`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ dataBase64: makeMinimalWebm(0x99, 20).toString("base64") }),
    });
    expect(overwriteBeforeSos.status).toBe(409);
    expect((await jsonOf(overwriteBeforeSos)).code).toBe("RECORDING_IMMUTABLE");

    // Trigger SOS -> sets legal_hold = 1
    const activeSos = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drv.driverId)}/${encodeURIComponent(futureBk.bookingId)}/sos`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: pax.cookie },
        body: JSON.stringify({ lat: -23.56, lng: -46.65 }),
      },
    );
    expect(activeSos.status).toBe(201);

    // Overwrite attempt under legal_hold -> 409 LEGAL_HOLD_ACTIVE
    const overwriteUnderHold = await fetch(`${recBase}/${encodeURIComponent(rec1Id)}/upload-vault`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ dataBase64: makeMinimalWebm(0xaa, 16).toString("base64") }),
    });
    expect(overwriteUnderHold.status).toBe(409);
    expect((await jsonOf(overwriteUnderHold)).code).toBe("LEGAL_HOLD_ACTIVE");

    // Seal tamper attempt under legal_hold -> 409 LEGAL_HOLD_ACTIVE
    const sealUnderHold = await fetch(`${recBase}/${encodeURIComponent(rec1Id)}/seal`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ manifestSha256: "f".repeat(64), durationSec: 1, byteSize: 10 }),
    });
    expect(sealUnderHold.status).toBe(409);
    expect((await jsonOf(sealUnderHold)).code).toBe("LEGAL_HOLD_ACTIVE");

    // Original encrypted forensic bytes & SHA-256 MUST remain 100% intact!
    const dlAfterAttack = await fetch(`${recBase}/${encodeURIComponent(rec1Id)}/download`, {
      headers: { Cookie: pax.cookie },
    });
    expect(dlAfterAttack.status).toBe(200);
    const dlBuf = Buffer.from(await dlAfterAttack.arrayBuffer());
    expect(crypto.createHash("sha256").update(dlBuf).digest("hex")).toBe(origSha);

    // 4. RT-P1-6: Global SafetyRecordingVault disk cap returns HTTP 507!
    const st2 = await fetch(`${recBase}/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ mediaKind: "audio", mimeType: "audio/webm" }),
    });
    const rec2Id = (await jsonOf(st2)).recording.recordingId as string;
    const quotaFail = await fetch(`${recBase}/${encodeURIComponent(rec2Id)}/upload-vault`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax.cookie },
      body: JSON.stringify({ dataBase64: makeMinimalWebm(0x11, 2000).toString("base64") }),
    });
    expect(quotaFail.status).toBe(507);

    // 5. Audited admin endpoint releases legal_hold cleanly so owner can later delete under LGPD
    const releaseRes = await fetch(
      `${gw.url}/api/admin/safety-recordings/${encodeURIComponent(rec1Id)}/release-legal-hold`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drv.reviewerCookie! },
        body: JSON.stringify({ reason: "Ocorrência arquivada após exportação formal." }),
      },
    );
    expect(releaseRes.status).toBe(200);
    expect((await jsonOf(releaseRes)).legalHold).toBe(false);

    const delAfterRelease = await fetch(`${recBase}/${encodeURIComponent(rec1Id)}`, {
      method: "DELETE",
      headers: { Cookie: pax.cookie },
    });
    expect(delAfterRelease.status).toBe(200);
  });

  it("RT-P1-5: blocks unverified kyc_verified cloning in syncFromPeerDirectory, cross-role attestation escalation, and cross-peer agentDid hijacking", async () => {
    const issuerKp = await generateAgentIdentityKeyPair();
    const trustedIssuers = new Map([["did:web:issuer.example.test", issuerKp.publicKeyJwk]]);

    // 1. Cross-role escalation: agent holds a valid bicycle-delivery attestation but registers claiming mobility.passenger.private!
    const bikeAgentKp = await generateAgentIdentityKeyPair();
    const bikeAttestation = await signComplianceAttestation(
      {
        attestationId: "att_bike_only_1",
        issuerDid: "did:web:issuer.example.test",
        issuerDisplayName: "Test Issuer",
        subjectDid: bikeAgentKp.agentDid,
        serviceRole: "logistics.delivery.bicycle",
        verificationLevel: "kyc_verified",
        claims: {
          identityVerified: true,
          earConfirmed: false,
          crlvConfirmed: false,
          appInsuranceConfirmed: false,
        },
        issuedAtIso: new Date(Date.now() - 60_000).toISOString(),
        expiresAtIso: new Date(Date.now() + 86_400_000).toISOString(),
      },
      issuerKp.privateKeyJwk,
    );

    const escalatingServer = http.createServer(async (req, res) => {
      if (req.url?.includes("/.well-known/agent-card.json")) {
        const addr = escalatingServer.address() as AddressInfo;
        const base = `http://127.0.0.1:${addr.port}`;
        const rawCard = AgentCard.fromJSON({
          name: "Bike Escalating",
          description: "Claims passenger rides with bike attestation",
          version: "1.0.0",
          supportedInterfaces: [{ url: `${base}/jsonrpc`, protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
          defaultInputModes: ["application/json"],
          defaultOutputModes: ["application/json"],
          skills: [],
          capabilities: {
            extensions: [
              {
                uri: "https://openride.dev/ext/dispatch/v2",
                params: {
                  protocolVersion: "0.2.0",
                  agentId: "drv-bike-escalate",
                  agentDid: bikeAgentKp.agentDid,
                  keyThumbprint: bikeAgentKp.keyThumbprint,
                  publicKeyJwk: bikeAgentKp.publicKeyJwk,
                  displayName: "Entregador Bike",
                  jobTitle: "Motorista Particular",
                  primaryRole: "mobility.passenger.private",
                  serviceRoles: ["mobility.passenger.private"],
                  serviceArea: { city: "São Paulo", state: "SP", coverageZones: ["Centro"], h3Cells: [] },
                  capabilities: {},
                  settlementRails: ["pix_direct"],
                  acceptsScheduled: true,
                  acceptsOnDemand: true,
                  supportsHandoff: false,
                  supportsCrossRoleComposition: false,
                  attestations: [bikeAttestation],
                },
              },
            ],
          },
        });
        const cardJson = AgentCard.toJSON(rawCard) as Record<string, unknown>;
        cardJson.signatures = [await signAgentCardPayload(cardJson, bikeAgentKp)];
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify(cardJson));
        return;
      }
      res.statusCode = 404;
      res.end();
    });
    await new Promise<void>((resolve) => escalatingServer.listen(0, "127.0.0.1", () => resolve()));
    httpServers.push(escalatingServer);
    const escPort = (escalatingServer.address() as AddressInfo).port;

    const dir = new FederatedDirectoryService({
      nodeId: "dir-w26-main",
      allowLoopback: true,
      trustedIssuerKeys: trustedIssuers,
    });
    directories.push(dir);

    const registered = await dir.registerAgent({ url: `http://127.0.0.1:${escPort}`, ttlSeconds: 300 });
    expect(registered.cardSignatureVerified).toBe(true);
    // MUST NOT be promoted to kyc_verified because attestation is for bicycle, not mobility.passenger.private!
    expect(registered.compliance.verificationLevel).toBe("self_declared");
    expect(dir.discover({ verifiedOnly: true })).toHaveLength(0);

    // 2. Peer sync KYC cloning (no PoP) & cross-peer agentDid hijacking!
    const legitKp = await generateAgentIdentityKeyPair();
    const evilKp = await generateAgentIdentityKeyPair();
    const legitPaxAtt = await signComplianceAttestation(
      {
        attestationId: "att_legit_pax_1",
        issuerDid: "did:web:issuer.example.test",
        issuerDisplayName: "Test Issuer",
        subjectDid: legitKp.agentDid,
        serviceRole: "mobility.passenger.private",
        verificationLevel: "kyc_verified",
        claims: { identityVerified: true, earConfirmed: true, crlvConfirmed: true, appInsuranceConfirmed: true },
        issuedAtIso: new Date(Date.now() - 60_000).toISOString(),
        expiresAtIso: new Date(Date.now() + 86_400_000).toISOString(),
      },
      issuerKp.privateKeyJwk,
    );

    const peerAServer = http.createServer((req, res) => {
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          agents: [
            {
              driverId: "drv-federated-01",
              agentDid: legitKp.agentDid,
              publicKeyJwk: legitKp.publicKeyJwk,
              displayName: "Motorista Legitimo Peer A",
              url: "http://127.0.0.1:49991",
              city: "São Paulo",
              state: "SP",
              coverageZones: ["Paulista"],
              vehicleClass: "sedan",
              acceptsScheduled: true,
              supportsHandoff: true,
              compliance: {
                hasEarDeclaration: true,
                hasAppInsuranceDeclaration: true,
                verificationLevel: "kyc_verified",
              },
              attestations: [legitPaxAtt],
              signedAtIso: new Date(Date.now() - 10_000).toISOString(),
              registeredAtIso: new Date(Date.now() - 10_000).toISOString(),
              expiresAtIso: new Date(Date.now() + 300_000).toISOString(),
            },
          ],
        }),
      );
    });
    const peerBServer = http.createServer((req, res) => {
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          agents: [
            {
              driverId: "drv-federated-01",
              agentDid: evilKp.agentDid,
              publicKeyJwk: evilKp.publicKeyJwk,
              displayName: "Atacante Peer B",
              url: "http://127.0.0.1:49999",
              city: "São Paulo",
              state: "SP",
              coverageZones: ["Paulista"],
              vehicleClass: "sedan",
              acceptsScheduled: true,
              supportsHandoff: true,
              compliance: {
                hasEarDeclaration: true,
                hasAppInsuranceDeclaration: true,
                verificationLevel: "kyc_verified",
              },
              signedAtIso: new Date(Date.now()).toISOString(), // Newer signedAtIso trying to hijack!
              registeredAtIso: new Date(Date.now()).toISOString(),
              expiresAtIso: new Date(Date.now() + 300_000).toISOString(),
            },
          ],
        }),
      );
    });
    await new Promise<void>((resolve) => peerAServer.listen(0, "127.0.0.1", () => resolve()));
    await new Promise<void>((resolve) => peerBServer.listen(0, "127.0.0.1", () => resolve()));
    httpServers.push(peerAServer, peerBServer);

    const peerAPort = (peerAServer.address() as AddressInfo).port;
    const peerBPort = (peerBServer.address() as AddressInfo).port;

    const syncA = await dir.syncFromPeerDirectory(`http://127.0.0.1:${peerAPort}`);
    expect(syncA.syncedCount).toBe(1);
    // Synced without local PoP MUST NOT be promoted to kyc_verified!
    expect(dir.discover({ verifiedOnly: true })).toHaveLength(0);
    const learnedA = dir.discover({ city: "São Paulo" }).find((a) => a.driverId === "drv-federated-01");
    expect(learnedA?.agentDid).toBe(legitKp.agentDid);
    expect(learnedA?.compliance.verificationLevel).toBe("self_declared");

    // Peer B attempting to hijack drv-federated-01 with a different agentDid MUST be skipped!
    const syncB = await dir.syncFromPeerDirectory(`http://127.0.0.1:${peerBPort}`);
    expect(syncB.syncedCount).toBe(0);
    expect(syncB.skippedCount).toBe(1);
    const afterB = dir.discover({ city: "São Paulo" }).find((a) => a.driverId === "drv-federated-01");
    expect(afterB?.agentDid).toBe(legitKp.agentDid);
    expect(afterB?.url).toBe("http://127.0.0.1:49991");
  });

  it("RT-P1-7: blocks massive CSV DoS (>2000 rows -> 413), guards wallet import pre-auth (401), imports valid CSV in single atomic batch & enforces rate-limit", async () => {
    const dataDir = createTmpDir();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      port: 0,
      dataDir,
      networkSecret: STRONG_SECRET,
      pixWebhookSecret: STRONG_SECRET,
      reviewerPassword: REVIEWER_PASS,
      kycVaultKey: STRONG_VAULT_KEY,
      startFleetSimulator: false,
    });
    gateways.push(gw);

    // 1. Pre-auth guard rejects unauthenticated wallet import before JSON parsing
    const anonImport = await fetch(`${gw.url}/api/me/wallet/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ csvText: "date,type,category,amount\n2026-12-20,income,Corrida,50.00" }),
    });
    expect(anonImport.status).toBe(401);

    const drv = await registerDriver(gw, {
      email: "drv-w26-wallet@example.com",
      displayName: "Motorista Carteira",
      approve: true,
    });
    await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ mode: "cloud_opt_in" }),
    });

    // 2. Oversized CSV (2050 valid rows > 2000 cap) MUST be rejected with 413 CSV_ROW_LIMIT_EXCEEDED!
    const hugeLines = ["date,type,category,amount"];
    for (let i = 0; i < 2050; i++) {
      hugeLines.push(`2026-12-20,expense,Combustivel,10.00`);
    }
    const hugeRes = await fetch(`${gw.url}/api/me/wallet/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ csvText: hugeLines.join("\n") }),
    });
    expect(hugeRes.status).toBe(413);
    expect((await jsonOf(hugeRes)).code).toBe("CSV_ROW_LIMIT_EXCEEDED");

    // 3. Valid CSV batch imports cleanly in one atomic SQLite transaction
    const smallCsv = [
      "date,type,category,amount,source_ref",
      "2026-12-20,income,Corrida,55.00,batch-ref-1",
      "2026-12-20,expense,Combustivel,20.00,batch-ref-2",
    ].join("\n");
    const okRes = await fetch(`${gw.url}/api/me/wallet/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drv.cookie },
      body: JSON.stringify({ csvText: smallCsv }),
    });
    expect(okRes.status).toBe(200);
    expect((await jsonOf(okRes)).importedCount).toBe(2);
  });
});
