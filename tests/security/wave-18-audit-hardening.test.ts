import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
  DriverPolicySchema,
  assertNoPiiInAgentCardMetadata,
  classifyIpAddress,
  createPinnedSafeFetch,
  generateAgentIdentityKeyPair,
  signAgentCardPayload,
  verifyAgentCardSelfSignature,
} from "@openride/protocol";
import { startDriverAgentServer, type RunningDriverAgentServer } from "@openride/agents";
import { FederatedDirectoryService } from "@openride/directory";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import { extractCdtPdfMetadata } from "../../apps/pilot-gateway/src/cdt-pdf-parser.js";
import { decryptBackupBundle } from "../../scripts/backup-offsite.js";

const FAKE_PNG_B64 = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
  0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x08, 0xd7, 0x63, 0xf8, 0xcf, 0xc0, 0x00,
  0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xdd, 0x8d, 0xb0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
  0x44, 0xae, 0x42, 0x60, 0x82,
]).toString("base64");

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

describe("Wave 18 — Audit Hardening (P0/P1 Security, Multi-Role Compliance, Zero-Trust Directory, SSRF, Carpool & LGPD)", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("P0-5 & P1-5 & P1-6: blocks nested Zero-PII bypass, IPv4-translated SSRF, signedAtIso tampering, HTTP 205 crash and Cat A CDT parsing", async () => {
    // 1. Nested `signatures` inside capabilities MUST NOT bypass Zero-PII guard
    const syntheticCpf = `${["123", "456", "789"].join(".")}-01`;
    expect(() =>
      assertNoPiiInAgentCardMetadata({
        displayName: "Agente Limpo",
        capabilities: {
          custom: {
            signatures: `Contato doc ${syntheticCpf} ou (11) 99888-7766`,
          },
        },
      }),
    ).toThrow(/PII detected/i);

    // 2. RFC 2765 IPv4-translated metadata IP MUST be classified as metadata (not public!)
    expect(classifyIpAddress("::ffff:0:169.254.169.254")).toBe("metadata");
    expect(classifyIpAddress("::ffff:0:127.0.0.1")).toBe("loopback");
    expect(classifyIpAddress("::ffff:0:10.0.0.5")).toBe("private");

    // 3. JWS signedAtIso is protected: mutating unprotected header.signedAtIso MUST fail verification
    const kp = await generateAgentIdentityKeyPair();
    const card: Record<string, unknown> = {
      name: "Card Teste",
      supportedInterfaces: [{ url: "https://agent.example.test/jsonrpc", protocolVersion: "1.0" }],
      signatures: [],
    };
    const sig = await signAgentCardPayload(card, kp, "2026-12-19T12:00:00.000Z");
    card.signatures = [
      {
        ...sig,
        header: { ...sig.header, signedAtIso: "2099-01-01T00:00:00.000Z" },
      },
    ];
    await expect(verifyAgentCardSelfSignature(card, kp.agentDid)).rejects.toThrow(/Invalid AgentCard signature/i);

    // 4. Peer returning HTTP 205 (null-body status) with body MUST NOT crash Node process
    const oddSrv = http.createServer((_req, res) => {
      res.writeHead(205, "Reset Content", { "Content-Type": "text/plain" });
      res.end("unexpected body");
    });
    await new Promise<void>((resolve) => oddSrv.listen(0, "127.0.0.1", () => resolve()));
    cleanups.push(() => new Promise<void>((resolve) => oddSrv.close(() => resolve())));
    const { port } = oddSrv.address() as AddressInfo;
    const pinnedFetch = createPinnedSafeFetch({ allowLoopback: true, timeoutMs: 3000 });
    const res205 = await pinnedFetch(`http://127.0.0.1:${port}/`);
    expect(res205.status).toBe(205);

    // 5. CDT PDF parser accepts Category A for motorcycle couriers and flags ICP marker as heuristic
    const syntheticCnhPdf = Buffer.from(
      "%PDF-1.4\n1 0 obj << >>\nstream\n(CAT. HAB.: A VALIDADE: 30/12/2029)\nendstream\n/Type /Sig /ByteRange [0 1 2 3] SERPRO\n%%EOF",
      "latin1",
    );
    const meta = extractCdtPdfMetadata(syntheticCnhPdf, "cnh_ear");
    expect(meta.cnhCategory).toBe("A");
    expect(meta.hasIcpSignature).toBe(true);
    expect(meta.icpMarkerHeuristicOnly).toBe(true);
  });

  it("P0-4: FederatedDirectoryService rejects self-declared kyc_verified and untrusted peer claims", async () => {
    const id = await generateAgentIdentityKeyPair();
    const policy = DriverPolicySchema.parse({
      driverId: "forged-kyc-driver",
      displayName: "Agente Remoto",
      vehicleClass: "sedan",
      serviceArea: { city: "São Paulo", state: "SP", coverageZones: ["Centro"] },
      baseLocation: { lat: -23.5505, lng: -46.6333 },
      baseFareCents: 1000,
      pricePerKmCents: 300,
      pricePerMinCents: 50,
      minFareCents: 2000,
      operatingCostPerKmCents: 100,
      minNetPerKmCents: 150,
      maxDeadheadKm: 15,
      handoff: { enabled: false, maxHops: 0, timeoutMs: 2000, maxFanOut: 1 },
      compliance: {
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        verificationLevel: "kyc_verified", // Self-declared by untrusted remote agent!
      },
    });
    const drv: RunningDriverAgentServer = await startDriverAgentServer({
      policy,
      port: 0,
      agentIdentity: id,
      attestations: ["forged-untrusted-jws-string-over-twenty-chars"],
    });
    cleanups.push(() => drv.close());

    const dir = new FederatedDirectoryService({ nodeId: "dir-zero-trust", allowLoopback: true });
    cleanups.push(async () => dir.close());

    const rec = await dir.registerAgent({ url: drv.url });
    expect(rec.cardSignatureVerified).toBe(true);
    // MUST NOT trust self-declared kyc_verified or forged attestation token!
    expect(rec.compliance.verificationLevel).toBe("self_declared");
    expect(rec.attestations).toBeUndefined();
  });

  it("P1-9: decryptBackupBundle blocks path traversal entries in ORBK1 bundles", () => {
    const secret = "a".repeat(64);
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const magic = Buffer.from("ORBK1", "ascii");
    const key = Buffer.from(
      crypto.hkdfSync("sha256", Buffer.from(secret, "hex"), salt, Buffer.from("openride-backup-v1"), 32),
    );
    const maliciousManifest = JSON.stringify({
      format: "openride-backup-v1",
      createdAtIso: "2026-12-19T00:00:00.000Z",
      files: [{ relativePath: "../../etc/evil.txt", dataBase64: Buffer.from("pwn").toString("base64") }],
    });
    const compressed = zlib.gzipSync(Buffer.from(maliciousManifest, "utf-8"));
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(magic);
    const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const bundle = Buffer.concat([magic, salt, iv, authTag, ciphertext]);

    expect(() => decryptBackupBundle(bundle, secret)).toThrow(/path traversal blocked/i);
  });

  it("P0-1, P0-2, P0-3, P0-5, P0-6, P1-1, P1-3 & P1-10: enforces multi-role compliance, bike/moto KYC, policy Zero-PII, carpool privacy/LGPD, CSRF Origin:null and OPENRIDE_ENABLED_ROLES", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w18-"));
    const reviewerPassword = "StrongReviewerPass!2026";
    let currentNowMs = Date.parse("2026-12-19T18:00:00.000Z");

    const gw: RunningPilotGateway = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir: tmpDir,
      reviewerPassword,
      networkSecret: "w18-network-secret-minimum-32-chars-secure",
      pixWebhookSecret: "w18-pix-webhook-secret-minimum-32-chars-ok",
      kycVaultKey: "w18-kyc-vault-key-minimum-32-chars-secure",
      startFleetSimulator: false,
      now: () => new Date(currentNowMs),
    });
    cleanups.push(async () => {
      await gw.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    // 1. CSRF MUST reject Origin: null on mutating routes
    const csrfNullRes = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "null" },
      body: JSON.stringify({ password: reviewerPassword }),
    });
    expect(csrfNullRes.status).toBe(403);

    // Login reviewer cleanly
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: reviewerPassword }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = extractCookie(revLogin, "openride_reviewer_session");

    // 2. P0-2: Registering primary=carpool + secondary=passenger.private WITHOUT EAR MUST be rejected
    const sneakedEarRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "sneak-ear@example.test",
        password: "StrongPassword!2026",
        displayName: "Sneak Multi",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        pricePerKmCents: 250,
        minFareCents: 1800,
        operatingCostPerKmCents: 90,
        minNetPerKmCents: 120,
        baseLocation: { lat: -23.5505, lng: -46.6333 },
        primaryRole: "mobility.carpool.cost_share",
        serviceRoles: ["mobility.carpool.cost_share", "mobility.passenger.private"],
        hasEarDeclaration: false,
        termsAccepted: true,
        termsVersion: "2026-12-19-v3",
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(sneakedEarRes.status).toBe(400);
    const sneakedBody = (await sneakedEarRes.json()) as { code: string };
    expect(sneakedBody.code).toBe("EAR_DECLARATION_REQUIRED");

    // 3. P0-3: Bicycle courier (cnhRequired=false, crlvRequired=false) can be approved WITHOUT dummy CNH/CRLV
    const bikeReg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "bike-courier@example.test",
        password: "StrongPassword!2026",
        displayName: "Bia Bike",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        pricePerKmCents: 200,
        minFareCents: 1000,
        operatingCostPerKmCents: 20,
        minNetPerKmCents: 100,
        baseLocation: { lat: -23.5505, lng: -46.6333 },
        primaryRole: "logistics.delivery.bicycle",
        hasEarDeclaration: false,
        termsAccepted: true,
        termsVersion: "2026-12-19-v3",
      }),
    });
    expect(bikeReg.status).toBe(201);
    const bikeData = (await bikeReg.json()) as { driver: { driverId: string } };
    const bikeCookie = extractCookie(bikeReg, "openride_session");

    const bikeApprove = await fetch(
      `${gw.url}/api/admin/verifications/${encodeURIComponent(bikeData.driver.driverId)}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({ decision: "APPROVED", earConfirmed: false, crlvConfirmed: false }),
      },
    );
    expect(bikeApprove.status).toBe(200);

    // 4. P0-2: Approved bike courier (NO CNH, NO CRLV) MUST BE BLOCKED from escalating to roadside.tow_truck!
    const bikeEscalate = await fetch(`${gw.url}/api/me/agent-profile`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: bikeCookie },
      body: JSON.stringify({
        primaryRole: "roadside.tow_truck",
        serviceRoles: ["roadside.tow_truck"],
      }),
    });
    expect(bikeEscalate.status).toBe(403);

    // 5. P0-5: PUT /api/me/policy MUST reject PII in displayName
    const piiPolicyRes = await fetch(`${gw.url}/api/me/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: bikeCookie },
      body: JSON.stringify({ displayName: "Bia 11 99888-7766" }),
    });
    expect(piiPolicyRes.status).toBe(422);

    // 6. P0-3: Moto delivery courier MUST be approvable with CNH Category "A"
    const motoReg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "moto-cat-a@example.test",
        password: "StrongPassword!2026",
        displayName: "Marcos Moto",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        pricePerKmCents: 220,
        minFareCents: 1200,
        operatingCostPerKmCents: 40,
        minNetPerKmCents: 100,
        baseLocation: { lat: -23.5505, lng: -46.6333 },
        primaryRole: "logistics.delivery.moto",
        hasEarDeclaration: false,
        termsAccepted: true,
        termsVersion: "2026-12-19-v3",
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(motoReg.status).toBe(201);
    const motoId = ((await motoReg.json()) as { driver: { driverId: string } }).driver.driverId;
    const motoCookie = extractCookie(motoReg, "openride_session");
    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      expect(
        (
          await fetch(`${gw.url}/api/me/verification/documents`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: motoCookie },
            body: JSON.stringify({ kind, dataBase64: FAKE_PNG_B64 }),
          })
        ).status,
      ).toBe(201);
    }
    const motoApprove = await fetch(
      `${gw.url}/api/admin/verifications/${encodeURIComponent(motoId)}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({
          decision: "APPROVED",
          cnhCategory: "A",
          cnhExpiresAtIso: "2029-12-31T23:59:59.000Z",
          earConfirmed: false,
          crlvConfirmed: true,
        }),
      },
    );
    expect(motoApprove.status).toBe(200);

    // 7. P0-1: End-to-end /api/public/quote respects corrected delivery rolePayload (`parcelWeightKg` > 15 -> rejected!)
    const overweightQuote = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: motoId,
        passengerId: "pax-w18",
        pickup: { lat: -23.5505, lng: -46.6333, zoneLabel: "Centro" },
        dropoff: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        scheduledAtIso: "2026-12-20T14:00:00.000Z",
        serviceRole: "logistics.delivery.moto",
        rolePayload: { parcelWeightKg: 45, requiresThermalBag: true, requiresColdChain: false },
      }),
    });
    const overweightBody = (await overweightQuote.json()) as { response?: { kind: string; code?: string } };
    expect(overweightBody.response?.kind).toBe("openride.rejection");
    expect(overweightBody.response?.code).toBe("CAPABILITY_MISMATCH");

    // 8. P1-1 & P1-3: Carpool idempotencyKey isolation, past-departure guard & full LGPD export/erasure
    const cpDriverReg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "carpool-driver@example.test",
        password: "StrongPassword!2026",
        displayName: "Clara Carona",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        pricePerKmCents: 200,
        minFareCents: 1500,
        operatingCostPerKmCents: 80,
        minNetPerKmCents: 80,
        baseLocation: { lat: -23.5505, lng: -46.6333 },
        primaryRole: "mobility.carpool.cost_share",
        hasEarDeclaration: false,
        termsAccepted: true,
        termsVersion: "2026-12-19-v3",
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(cpDriverReg.status).toBe(201);
    const cpDriverId = ((await cpDriverReg.json()) as { driver: { driverId: string } }).driver.driverId;
    const cpDriverCookie = extractCookie(cpDriverReg, "openride_session");
    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cpDriverCookie },
        body: JSON.stringify({ kind, dataBase64: FAKE_PNG_B64 }),
      });
    }
    expect(
      (
        await fetch(`${gw.url}/api/admin/verifications/${encodeURIComponent(cpDriverId)}/decision`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: revCookie },
          body: JSON.stringify({
            decision: "APPROVED",
            cnhCategory: "B",
            cnhExpiresAtIso: "2029-12-31T23:59:59.000Z",
            earConfirmed: false,
            crlvConfirmed: true,
          }),
        })
      ).status,
    ).toBe(200);

    const pubRouteRes = await fetch(`${gw.url}/api/me/carpool/routes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cpDriverCookie },
      body: JSON.stringify({
        originCity: "São Paulo",
        originState: "SP",
        destinationCity: "Campinas",
        destinationState: "SP",
        departureAtIso: "2026-12-19T20:00:00.000Z",
        estimatedDistanceKm: 100,
        estimatedDurationMin: 90,
        estimatedTollsCents: 2000,
        seatsTotal: 3,
        costSharePerSeatCents: 2000,
        fuelCentsPerKm: 95,
        waypoints: [
          { pointId: "pt-o", label: "Barra Funda", lat: -23.5255, lng: -46.6675, kind: "pickup", offsetMinutesFromDeparture: 0 },
          { pointId: "pt-d", label: "Rodoviária Campinas", lat: -22.9056, lng: -47.0608, kind: "dropoff", offsetMinutesFromDeparture: 90 },
        ],
      }),
    });
    expect(pubRouteRes.status).toBe(201);
    const routeId = ((await pubRouteRes.json()) as { route: { routeId: string } }).route.routeId;

    // Register & verify a passenger account, obtain session cookie, and reserve 1 seat with a predictable idempotencyKey
    const paxCreated = gw.auth.createPassengerAccount(
      {
        email: "pax-carpool@example.test",
        password: "PaxPassword!2026",
        displayName: "Paula Passageira",
        termsVersion: "2026-12-19-v3",
        termsAcceptedAtIso: new Date(currentNowMs).toISOString(),
        autoVerify: true,
      },
      currentNowMs,
    );
    expect(paxCreated.ok).toBe(true);
    if (!paxCreated.ok) throw new Error("failed to create passenger");
    const paxSession = gw.auth.createPassengerSession(paxCreated.passenger.passengerId, true, currentNowMs);
    const paxCookie = `openride_pax_session=${paxSession.rawToken}`;

    const res1 = await fetch(`${gw.url}/api/public/carpool/routes/${encodeURIComponent(routeId)}/reserve`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        passengerName: "Paula Passageira",
        seatsRequested: 1,
        pickupPointId: "pt-o",
        dropoffPointId: "pt-d",
        idempotencyKey: "predictable-key-001",
      }),
    });
    expect(res1.status).toBe(201);

    // Another user guessing `predictable-key-001` MUST NOT receive Paula's booking!
    const hijackRes = await fetch(`${gw.url}/api/public/carpool/routes/${encodeURIComponent(routeId)}/reserve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Atacante",
        seatsRequested: 1,
        pickupPointId: "pt-o",
        dropoffPointId: "pt-d",
        idempotencyKey: "predictable-key-001",
      }),
    });
    expect(hijackRes.status).toBe(400);

    // Passenger LGPD export includes carpoolBookings & account delete purges bookings + restores seats
    const paxExport = (await (
      await fetch(`${gw.url}/api/passenger/privacy/export`, { headers: { Cookie: paxCookie } })
    ).json()) as { carpoolBookings: unknown[] };
    expect(paxExport.carpoolBookings).toHaveLength(1);

    const paxDel = await fetch(`${gw.url}/api/passenger/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({ password: "PaxPassword!2026" }),
    });
    expect(paxDel.status).toBe(200);
    const paxDelBody = (await paxDel.json()) as { erasureReceipt: { purgedCarpoolBookings: number } };
    expect(paxDelBody.erasureReceipt.purgedCarpoolBookings).toBe(1);
    expect(gw.carpoolStore.getRoute(routeId)?.seatsAvailable).toBe(3);

    // Advance clock past departure time -> new reservation MUST be blocked!
    currentNowMs = Date.parse("2026-12-19T21:00:00.000Z");
    const lateRes = await fetch(`${gw.url}/api/public/carpool/routes/${encodeURIComponent(routeId)}/reserve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Atrasado",
        seatsRequested: 1,
        pickupPointId: "pt-o",
        dropoffPointId: "pt-d",
      }),
    });
    expect(lateRes.status).toBe(409);

    // Driver LGPD export includes carpoolRoutes & account delete purges routes
    const drvExport = (await (
      await fetch(`${gw.url}/api/me/privacy/export`, { headers: { Cookie: cpDriverCookie } })
    ).json()) as { carpoolRoutes: unknown[] };
    expect(drvExport.carpoolRoutes).toHaveLength(1);

    // 9. P0-6: OPENRIDE_ENABLED_ROLES rollout gate restricts disabled verticals
    const tmpDir2 = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w18-rollout-"));
    const gwRollout = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir: tmpDir2,
      reviewerPassword,
      networkSecret: "w18-rollout-network-secret-32-chars-ok",
      pixWebhookSecret: "w18-rollout-pix-secret-32-chars-secure",
      kycVaultKey: "w18-rollout-kyc-vault-key-32-chars-ok",
      enabledRoles: "mobility.passenger.private,roadside.tow_truck",
      startFleetSimulator: false,
    });
    cleanups.push(async () => {
      await gwRollout.close();
      fs.rmSync(tmpDir2, { recursive: true, force: true });
    });

    const rolesRes = (await (await fetch(`${gwRollout.url}/api/public/roles`)).json()) as {
      roles: Array<{ role: string }>;
    };
    expect(rolesRes.roles.map((r) => r.role)).toEqual([
      "mobility.passenger.private",
      "roadside.tow_truck",
    ]);

    const blockedCarpoolReg = await fetch(`${gwRollout.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "blocked-carpool@example.test",
        password: "StrongPassword!2026",
        displayName: "Blocked Carpool",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        pricePerKmCents: 200,
        minFareCents: 1500,
        operatingCostPerKmCents: 80,
        minNetPerKmCents: 80,
        baseLocation: { lat: -23.5505, lng: -46.6333 },
        primaryRole: "mobility.carpool.cost_share",
        hasEarDeclaration: false,
        termsAccepted: true,
        termsVersion: "2026-12-19-v3",
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(blockedCarpoolReg.status).toBe(403);
    const blockedBody = (await blockedCarpoolReg.json()) as { code: string };
    expect(blockedBody.code).toBe("ROLE_DISABLED_BY_ROLLOUT");
  });
});
