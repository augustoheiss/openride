import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { getResolution } from "h3-js";
import { afterEach, describe, expect, it } from "vitest";
import {
  verifyAgentCardSelfSignature,
  verifyComplianceAttestation,
  type Ed25519PublicKeyJwk,
} from "@openride/protocol";
import { PassengerAgentClient } from "@openride/agents";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w24-"));
  tmpDirs.push(dir);
  return dir;
}

function extractCookie(res: Response, cookieName: string): string {
  const setCookies =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [res.headers.get("set-cookie") ?? ""];
  for (const raw of setCookies) {
    const first = raw.split(";")[0]?.trim() ?? "";
    if (first.startsWith(`${cookieName}=`)) return first;
  }
  return "";
}

async function jsonOf(res: Response): Promise<any> {
  return (await res.json()) as any;
}

const MINIMAL_PDF_BASE64 = Buffer.from(
  "%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n",
  "utf8",
).toString("base64");

async function registerAndApproveDriver(
  gw: RunningPilotGateway,
  opts: { email: string; displayName: string; features?: string[]; plate?: string },
): Promise<{ driverId: string; driverCookie: string; reviewerCookie: string }> {
  const regRes = await fetch(`${gw.url}/api/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: opts.email,
      password: "DriverStrongPass!2026",
      displayName: opts.displayName,
      city: "São Paulo",
      state: "SP",
      vehicleClass: "suv",
      baseLocation: { lat: -23.5614, lng: -46.6559, zoneLabel: "Bela Vista, São Paulo" },
      pricePerKmCents: 380,
      minFareCents: 2500,
      operatingCostPerKmCents: 110,
      minNetPerKmCents: 210,
      hasEarDeclaration: true,
      hasAppInsuranceDeclaration: true,
      termsAccepted: true,
    }),
  });
  expect(regRes.status).toBe(201);
  const regJson = await jsonOf(regRes);
  const driverId = regJson.driver.driverId as string;
  const driverCookie = extractCookie(regRes, "openride_session");

  // Configure vehicle with plate (PII -> MUST NEVER appear in AgentCard/Directory!) + LGPD-safe features
  const vehRes = await fetch(`${gw.url}/api/me/vehicle`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", Cookie: driverCookie },
    body: JSON.stringify({
      model: "Toyota SW4",
      color: "Prata",
      year: 2024,
      plate: opts.plate ?? "ABC1D23",
      features: opts.features ?? ["pet_friendly", "big_trunk", "seven_seats"],
    }),
  });
  expect(vehRes.status).toBe(200);

  for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
    const upRes = await fetch(`${gw.url}/api/me/verification/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ kind, dataBase64: MINIMAL_PDF_BASE64 }),
    });
    expect(upRes.status).toBe(201);
  }

  const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: "strong-reviewer-secret-2026" }),
  });
  expect(revLogin.status).toBe(200);
  const reviewerCookie = extractCookie(revLogin, "openride_reviewer_session");

  const approveRes = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
    body: JSON.stringify({
      decision: "APPROVED",
      cnhCategory: "B",
      cnhExpiresAtIso: "2029-12-31T23:59:59Z",
      crlvExpiresAtIso: "2028-12-31T23:59:59Z",
      earConfirmed: true,
      crlvConfirmed: true,
      appInsuranceConfirmed: true,
      verificationMethod: "cdt_vio_manual",
    }),
  });
  expect(approveRes.status).toBe(200);

  return { driverId, driverCookie, reviewerCookie };
}

async function createVerifiedPassenger(
  gw: RunningPilotGateway,
  sentEmails: Array<{ toEmail: string; text: string }>,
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
  const verifyToken = decodeURIComponent(tokenMatch![1]!);
  const ver = await fetch(`${gw.url}/api/passenger/auth/verify-email`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: verifyToken }),
  });
  expect(ver.status).toBe(200);
  const verJson = await jsonOf(ver);
  return {
    passengerId: verJson.passenger.passengerId as string,
    cookie: extractCookie(ver, "openride_pax_session"),
  };
}

afterEach(async () => {
  while (gateways.length > 0) {
    const gw = gateways.pop()!;
    await gw.close();
  }
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Wave 24 — A2A v1.0 Discovery, Public URLs, H3 Res-7 LGPD, Attestation Backfill & Passenger A2A Bearer Auth", () => {
  it("serves A2A v1.0 Hub Root card, rewrites directory URLs, backfills Ed25519 attestations, enforces H3 res-7 & zero PII, and supports rich discovery filters", async () => {
    const dataDir = createTmpDir();
    const strongSecret = "w24-secret-minimum-32-chars-0123456789abcdef";

    const gw1 = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      publicBaseUrl: "https://openride.example.test",
      port: 0,
      dataDir,
      networkSecret: strongSecret,
      pixWebhookSecret: strongSecret,
      reviewerPassword: "strong-reviewer-secret-2026",
      kycVaultKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      startFleetSimulator: false,
    });
    gateways.push(gw1);

    const { driverId } = await registerAndApproveDriver(gw1, {
      email: "drv.backfill@example.com",
      displayName: "Carlos Executivo",
      plate: "XYZ9K88",
      features: ["pet_friendly", "big_trunk", "seven_seats"],
    });

    // Simulate pre-Wave-16A approved driver: wipe agent_attestations and reboot gateway on the same dataDir!
    await gw1.close();
    gateways.pop();
    const idDb = new DatabaseSync(path.join(dataDir, "db", "agent-identities.sqlite"));
    idDb.exec(`DELETE FROM agent_attestations;`);
    idDb.close();

    const gw2 = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      publicBaseUrl: "https://openride.example.test",
      port: 0,
      dataDir,
      networkSecret: strongSecret,
      pixWebhookSecret: strongSecret,
      reviewerPassword: "strong-reviewer-secret-2026",
      kycVaultKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      startFleetSimulator: false,
    });
    gateways.push(gw2);

    // 1. Hub Root /.well-known/agent-card.json is full A2A v1.0 compliant
    const rootCard = await jsonOf(await fetch(`${gw2.url}/.well-known/agent-card.json`));
    expect(rootCard.protocolVersion).toBe("1.0");
    expect(Array.isArray(rootCard.supportedInterfaces)).toBe(true);
    expect(rootCard.supportedInterfaces[0].url).toBe("https://openride.example.test/api/directory/discover");
    expect(rootCard.securitySchemes.passengerBearer).toBeTruthy();
    expect(rootCard.securitySchemes.peerBearer).toBeTruthy();
    expect(rootCard.skills.map((s: { id: string }) => s.id)).toEqual(
      expect.arrayContaining([
        "openride.discover_agents",
        "openride.verify_issuer",
        "openride.book_via_driver_agent",
      ]),
    );
    expect(rootCard.metadata.requirePassengerAuth).toBe(true);

    // 2. Driver AgentCard has backfilled Ed25519 attestation, res-7 H3 cells, rich LGPD-safe specs & passengerBearer security
    const issuerDoc = await jsonOf(await fetch(`${gw2.url}/.well-known/openride-issuer.json`));
    const cardRes = await fetch(`${gw2.url}/a2a/${encodeURIComponent(driverId)}/.well-known/agent-card.json`);
    expect(cardRes.status).toBe(200);
    const cardJson = await jsonOf(cardRes);
    const cardRaw = JSON.stringify(cardJson);

    // Zero PII & zero private floors in public AgentCard!
    expect(cardRaw).not.toContain("drv.backfill@example.com");
    expect(cardRaw).not.toContain("XYZ9K88");
    expect(cardRaw).not.toContain("Toyota SW4");
    expect(cardRaw).not.toContain("-23.5614");
    expect(cardRaw).not.toContain("2500");
    expect(cardRaw).not.toContain("operatingCostPerKmCents");

    const sigCheck = await verifyAgentCardSelfSignature(cardJson);
    expect(sigCheck.valid).toBe(true);

    const extV2 = cardJson.capabilities.extensions.find(
      (e: { uri: string }) => e.uri === "https://openride.dev/ext/dispatch/v2",
    );
    expect(extV2).toBeTruthy();
    expect(extV2.params.attestations.length).toBeGreaterThanOrEqual(1);
    const attVerified = await verifyComplianceAttestation(
      extV2.params.attestations[0],
      issuerDoc.publicKeyJwk as Ed25519PublicKeyJwk,
      { expectedSubjectDid: extV2.params.agentDid },
    );
    expect(attVerified.verified).toBe(true);
    expect(attVerified.payload.verificationLevel).toBe("kyc_verified");

    // LGPD H3 check: ALL cells MUST be resolution 7 (~1.22 km neighborhood), NEVER resolution 9 (~174 m home block)!
    expect(extV2.params.serviceArea.h3Cells.length).toBeGreaterThan(0);
    for (const cell of extV2.params.serviceArea.h3Cells as string[]) {
      expect(getResolution(cell)).toBe(7);
    }

    expect(extV2.params.availabilityStatus).toBe("scheduled_only");
    expect(extV2.params.vehicleSpecs).toMatchObject({
      vehicleClass: "suv",
      maxPassengers: 6,
      luggageCapacity: "large",
    });
    expect(extV2.params.vehicleSpecs.features).toEqual(
      expect.arrayContaining(["pet_friendly", "big_trunk", "seven_seats"]),
    );
    expect(extV2.params.paymentPolicy).toEqual({
      defaultMode: "pix_on_pickup",
      zeroPlatformFee: true,
      currency: "BRL",
    });
    expect(extV2.params.safetyCapabilities).toEqual(
      expect.arrayContaining(["boarding_pin_4d", "live_share_tracking", "bilateral_safety_recording", "audited_sos"]),
    );
    expect(cardJson.securitySchemes.passengerBearer).toBeTruthy();
    const rideStatusSkill = cardJson.skills.find((s: { id: string }) => s.id === "openride.ride_status");
    expect(rideStatusSkill).toBeTruthy();
    expect(rideStatusSkill.securityRequirements?.length).toBeGreaterThan(0);

    // 3. /api/directory/discover rewrites internal 127.0.0.1 URL to public HTTPS origin & supports rich filters!
    const discAll = await jsonOf(await fetch(`${gw2.url}/api/directory/discover?verifiedOnly=true`));
    expect(discAll.agents).toHaveLength(1);
    const listed = discAll.agents[0];
    expect(listed.url).toBe(`https://openride.example.test/a2a/${driverId}`);
    expect(listed.url).not.toContain("127.0.0.1");
    expect(listed.a2aCardUrl).toBe(`https://openride.example.test/a2a/${driverId}/.well-known/agent-card.json`);
    expect(listed.attestations.length).toBeGreaterThanOrEqual(1);
    for (const cell of listed.h3Cells as string[]) {
      expect(getResolution(cell)).toBe(7);
    }

    // Online filter excludes scheduled_only driver until driver goes online
    const discOnlineBefore = await jsonOf(await fetch(`${gw2.url}/api/directory/discover?onlineOnly=true`));
    expect(discOnlineBefore.agents).toHaveLength(0);

    // Driver logs in & activates online GPS -> immediately visible in ?onlineOnly=true + ?feature=pet_friendly + ?minPassengers=6!
    const drvLogin = await fetch(`${gw2.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "drv.backfill@example.com", password: "DriverStrongPass!2026" }),
    });
    const drvCookie2 = extractCookie(drvLogin, "openride_session");
    expect(
      (
        await fetch(`${gw2.url}/api/me/gps`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drvCookie2 },
          body: JSON.stringify({ lat: -23.562, lng: -46.656, speedKmh: 0 }),
        })
      ).status,
    ).toBe(200);

    const discFiltered = await jsonOf(
      await fetch(
        `${gw2.url}/api/directory/discover?onlineOnly=true&feature=pet_friendly&minPassengers=6&paymentMode=pix_on_pickup`,
      ),
    );
    expect(discFiltered.agents).toHaveLength(1);
    expect(discFiltered.agents[0].availabilityStatus).toBe("online_available");
    expect(discFiltered.agents[0].acceptsOnDemand).toBe(true);

    // Mismatched feature / paymentMode / minPassengers filters cleanly exclude driver
    const discNoMatch = await jsonOf(
      await fetch(`${gw2.url}/api/directory/discover?feature=armored`),
    );
    expect(discNoMatch.agents).toHaveLength(0);
  });

  it("enforces revocable Passenger A2A Bearer tokens (orp_...), blocks passengerId spoofing, returns PIN/shareUrl on A2A confirm, serves ride_status with SEC-P0-3, and purges on LGPD erasure", async () => {
    const dataDir = createTmpDir();
    const strongSecret = "w24-secret-minimum-32-chars-fedcba9876543210";
    const sentEmails: Array<{ toEmail: string; text: string }> = [];

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      port: 0,
      dataDir,
      networkSecret: strongSecret,
      pixWebhookSecret: strongSecret,
      reviewerPassword: "strong-reviewer-secret-2026",
      kycVaultKey: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      startFleetSimulator: false,
      emailAlertNotifier: {
        providerName: "resend",
        async sendEmailAlert(msg) {
          sentEmails.push({ toEmail: msg.toEmail, text: msg.text });
          return { ok: true, provider: "resend", providerMessageId: `mock_${sentEmails.length}` };
        },
      },
    });
    gateways.push(gw);

    const { driverId, driverCookie } = await registerAndApproveDriver(gw, {
      email: "drv.a2a@example.com",
      displayName: "Fernanda Particular",
    });

    const alice = await createVerifiedPassenger(gw, sentEmails, {
      email: "alice.a2a@example.com",
      displayName: "Alice Agente",
    });
    const bob = await createVerifiedPassenger(gw, sentEmails, {
      email: "bob.a2a@example.com",
      displayName: "Bob Outro",
    });

    const driverA2aBaseUrl = `${gw.url}/a2a/${encodeURIComponent(driverId)}`;

    // 1. Unauthenticated external A2A JSON-RPC call MUST be rejected with 401 PASSENGER_AUTH_REQUIRED
    const unauthRpc = await fetch(`${driverA2aBaseUrl}/jsonrpc`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: "1", method: "message/send", params: {} }),
    });
    expect(unauthRpc.status).toBe(401);

    // 2. Alice generates a revocable personal A2A Bearer token (`orp_...`)
    const tokRes = await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: alice.cookie },
      body: JSON.stringify({ label: "Assistente Gemini da Alice" }),
    });
    expect(tokRes.status).toBe(201);
    const tokJson = await jsonOf(tokRes);
    const aliceToken = tokJson.rawToken as string;
    const aliceTokenId = tokJson.token.tokenId as string;
    expect(aliceToken.startsWith("orp_")).toBe(true);

    // Listing tokens never leaks rawToken
    const listTok = await jsonOf(
      await fetch(`${gw.url}/api/passenger/a2a-tokens`, { headers: { Cookie: alice.cookie } }),
    );
    expect(listTok.tokens).toHaveLength(1);
    expect(JSON.stringify(listTok)).not.toContain(aliceToken);

    const bobTokJson = await jsonOf(
      await fetch(`${gw.url}/api/passenger/a2a-tokens`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: bob.cookie },
        body: JSON.stringify({ label: "Agente Bob" }),
      }),
    );
    const bobToken = bobTokJson.rawToken as string;

    const aliceClient = new PassengerAgentClient({ allowLoopback: true, bearerToken: aliceToken });
    const bobClient = new PassengerAgentClient({ allowLoopback: true, bearerToken: bobToken });

    const scheduledAtIso = new Date(Date.now() + 90 * 60_000).toISOString();

    // 3. Anti-spoofing: Alice's Bearer token CANNOT request quote pretending to be Bob!
    const spoofed = await aliceClient.requestQuote(driverA2aBaseUrl, {
      kind: "openride.quote_request",
      requestId: "req_spoof_01",
      passengerId: bob.passengerId,
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
      dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
      scheduledAtIso,
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(spoofed.response.kind).toBe("openride.rejection");
    if (spoofed.response.kind === "openride.rejection") {
      expect(spoofed.response.code).toBe("PASSENGER_SPOOFING_BLOCKED");
    }

    // 4. Legitimate A2A quote + confirm with Alice's token -> returns 4-digit boardingPin & shareTrackingUrl!
    const quoteRes = await aliceClient.requestQuote(driverA2aBaseUrl, {
      kind: "openride.quote_request",
      requestId: "req_alice_01",
      passengerId: alice.passengerId,
      pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
      dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
      scheduledAtIso,
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(quoteRes.response.kind).toBe("openride.quote_offer");
    if (quoteRes.response.kind !== "openride.quote_offer") throw new Error("Expected offer");

    const confirmRes = await aliceClient.confirmBooking(
      quoteRes.response,
      {
        kind: "openride.confirm_booking",
        idempotencyKey: "idem_alice_a2a_01",
        quoteId: quoteRes.response.quoteId,
        passengerId: alice.passengerId,
        acceptedFareCents: quoteRes.response.fareCents,
        paymentMethod: "pix_on_pickup",
      },
      { taskId: quoteRes.taskId, contextId: quoteRes.contextId },
    );
    expect(confirmRes.response.kind).toBe("openride.booking_receipt");
    if (confirmRes.response.kind !== "openride.booking_receipt") throw new Error("Expected receipt");
    expect(confirmRes.response.boardingPin).toMatch(/^\d{4}$/);
    expect(confirmRes.response.shareTrackingUrl).toContain("/track/");
    const bookingId = confirmRes.response.bookingId;

    // 5. A2A openride.ride_status: hides driverPosition while CONFIRMED (SEC-P0-3)
    const statusConfirmed = await aliceClient.queryRideStatus(driverA2aBaseUrl, {
      kind: "openride.ride_status",
      requestId: "st_01",
      bookingId,
      passengerId: alice.passengerId,
    });
    expect(statusConfirmed.response.kind).toBe("openride.ride_status_response");
    if (statusConfirmed.response.kind === "openride.ride_status_response") {
      expect(statusConfirmed.response.liveStatus).toBe("CONFIRMED");
      expect(statusConfirmed.response.boardingPin).toBe(confirmRes.response.boardingPin);
      expect(statusConfirmed.response.driverPosition).toBeUndefined();
    }

    // Bob CANNOT inspect Alice's booking status via A2A!
    const bobSnooping = await bobClient.queryRideStatus(driverA2aBaseUrl, {
      kind: "openride.ride_status",
      requestId: "st_bob_01",
      bookingId,
      passengerId: bob.passengerId,
    });
    expect(bobSnooping.response.kind).toBe("openride.rejection");
    if (bobSnooping.response.kind === "openride.rejection") {
      expect(bobSnooping.response.code).toBe("BOOKING_NOT_FOUND");
    }

    // Driver moves to EN_ROUTE_PICKUP + sends live GPS -> Alice's A2A agent now receives live driverPosition!
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({ status: "EN_ROUTE_PICKUP", lat: -23.565, lng: -46.652 }),
        })
      ).status,
    ).toBe(200);

    const statusEnRoute = await aliceClient.queryRideStatus(driverA2aBaseUrl, {
      kind: "openride.ride_status",
      requestId: "st_02",
      bookingId,
      passengerId: alice.passengerId,
    });
    expect(statusEnRoute.response.kind).toBe("openride.ride_status_response");
    if (statusEnRoute.response.kind === "openride.ride_status_response") {
      expect(statusEnRoute.response.liveStatus).toBe("EN_ROUTE_PICKUP");
      expect(statusEnRoute.response.driverPosition?.lat).toBeCloseTo(-23.565, 3);
    }

    // 6. Revoking Alice's token IMMEDIATELY blocks further A2A calls (401)!
    const revRes = await fetch(`${gw.url}/api/passenger/a2a-tokens/${aliceTokenId}`, {
      method: "DELETE",
      headers: { Cookie: alice.cookie },
    });
    expect(revRes.status).toBe(200);

    const afterRevoke = await fetch(`${driverA2aBaseUrl}/jsonrpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${aliceToken}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: "2", method: "message/send", params: {} }),
    });
    expect(afterRevoke.status).toBe(401);

    // 7. LGPD Art. 18 export includes sanitized tokens (zero rawToken) and deletion purges tokens cleanly
    // Cancel active EN_ROUTE_PICKUP ride before passenger account deletion (Wave-29 safety gate)
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${bookingId}/cancel`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({ reason: "ride_cancelled_before_lgpd_delete" }),
        })
      ).status,
    ).toBe(200);

    const expJson = await jsonOf(
      await fetch(`${gw.url}/api/passenger/privacy/export`, { headers: { Cookie: alice.cookie } }),
    );
    expect(Array.isArray(expJson.a2aTokens)).toBe(true);
    expect(expJson.a2aTokens).toHaveLength(1);
    expect(JSON.stringify(expJson)).not.toContain(aliceToken);

    const delRes = await fetch(`${gw.url}/api/passenger/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: alice.cookie },
      body: JSON.stringify({ password: "PaxStrongPassword!2026" }),
    });
    expect(delRes.status).toBe(200);
    const delJson = await jsonOf(delRes);
    expect(delJson.erasureReceipt.purgedA2aTokens).toBe(1);
    expect(delJson.erasureReceipt.verifiedZeroAccount).toBe(true);
  });
});
