import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import { LiveNotificationService } from "../../apps/pilot-gateway/src/live-notifications.js";
import { MapsBudgetGovernor } from "../../apps/pilot-gateway/src/maps-guardrail.js";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import { generateTotpCode, generateTotpSecret } from "../../apps/pilot-gateway/src/totp.js";
import { DriverAvatarStore } from "../../apps/pilot-gateway/src/avatar-store.js";

const tempDirs: string[] = [];
const activeGateways: RunningPilotGateway[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function getSetCookies(res: Response): string[] {
  const anyHeaders = res.headers as unknown as { getSetCookie?: () => string[] };
  if (typeof anyHeaders.getSetCookie === "function") {
    return anyHeaders.getSetCookie();
  }
  const single = res.headers.get("set-cookie");
  return single ? [single] : [];
}

function extractCookieHeader(res: Response): string {
  return getSetCookies(res)
    .map((c) => c.split(";")[0]!.trim())
    .filter(Boolean)
    .join("; ");
}

function makeValidPushKeys(): { p256dh: string; auth: string } {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return {
    p256dh: ecdh.getPublicKey().toString("base64url"),
    auth: crypto.randomBytes(16).toString("base64url"),
  };
}

/**
 * Builds a minimal valid WebP container with a VP8X chunk (EXIF + XMP bits set),
 * an EXIF chunk containing a secret GPS payload, and a minimal VP8L payload chunk.
 */
function buildSyntheticWebpWithExifAndVp8x(secretMarker: string): Buffer {
  const vp8xPayload = Buffer.alloc(10);
  vp8xPayload[0] = 0x0c; // bit 3 (EXIF) + bit 2 (XMP)
  const vp8xChunk = Buffer.concat([
    Buffer.from("VP8X", "ascii"),
    Buffer.from([10, 0, 0, 0]),
    vp8xPayload,
  ]);

  const exifBody = Buffer.from(`Exif\0\0${secretMarker}`, "utf8");
  const exifLen = Buffer.alloc(4);
  exifLen.writeUInt32LE(exifBody.length, 0);
  const exifPad = exifBody.length % 2 === 1 ? Buffer.from([0x00]) : Buffer.alloc(0);
  const exifChunk = Buffer.concat([Buffer.from("EXIF", "ascii"), exifLen, exifBody, exifPad]);

  const vp8lBody = Buffer.from([0x2f, 0x00, 0x00, 0x00, 0x00, 0x00]);
  const vp8lLen = Buffer.alloc(4);
  vp8lLen.writeUInt32LE(vp8lBody.length, 0);
  const vp8lChunk = Buffer.concat([Buffer.from("VP8L", "ascii"), vp8lLen, vp8lBody]);

  const chunks = Buffer.concat([Buffer.from("WEBP", "ascii"), vp8xChunk, exifChunk, vp8lChunk]);
  const riffSize = Buffer.alloc(4);
  riffSize.writeUInt32LE(chunks.length, 0);
  return Buffer.concat([Buffer.from("RIFF", "ascii"), riffSize, chunks]);
}

afterEach(async () => {
  while (activeGateways.length > 0) {
    await activeGateways.pop()!.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 13.1 — Security Audit Regression Suite (Waves 10–13 Hardening)", () => {
  it("blocks Web Push SSRF (IPv4/IPv6/metadata/Docker/non-vendor), sets redirect=error, encrypts VAPID at rest, validates P-256 curve points, enforces per-owner caps & isolation", async () => {
    const dir = makeTempDir("openride-w131-push-");
    const dbPath = path.join(dir, "live-notifications.sqlite");
    const svc = new LiveNotificationService(dbPath, {
      vapidSubject: "mailto:ops@example.test",
      vapidEncryptionSecret: "strong-vapid-encryption-secret-32-chars!!",
    });

    try {
      const validKeys = makeValidPushKeys();

      // 1. SSRF & non-vendor host allowlist blocks
      const blockedEndpoints = [
        "http://fcm.googleapis.com/fcm/send/insecure",
        "https://[::1]/push",
        "https://127.0.0.2/push",
        "https://169.254.169.254/latest/meta-data/",
        "https://evolution-api/message",
        "https://attacker.example/exfil",
        "https://fcm.googleapis.com:8443/fcm/send/badport",
        `https://user:secret@${"fcm.googleapis.com"}/fcm/send/creds`,
      ];
      for (const endpoint of blockedEndpoints) {
        await expect(
          svc.savePushSubscription({
            ownerType: "driver",
            ownerId: "drv-ssrf",
            subscription: { endpoint, keys: validKeys },
          }),
        ).rejects.toThrow();
      }

      // 2. VAPID private key MUST be stored encrypted at rest (enc:v1:...)
      const rawDb = new DatabaseSync(dbPath);
      const vapidRow = rawDb
        .prepare(`SELECT private_key_pem FROM vapid_keys WHERE id = 1`)
        .get() as { private_key_pem: string };
      rawDb.close();
      expect(vapidRow.private_key_pem.startsWith("enc:v1:")).toBe(true);
      expect(vapidRow.private_key_pem).not.toContain("BEGIN PRIVATE KEY");

      // 3. Invalid P-256 point (65 bytes starting with 0x04, all zeroes) MUST be rejected
      const badPoint = Buffer.alloc(65, 0);
      badPoint[0] = 0x04;
      await expect(
        svc.savePushSubscription({
          ownerType: "driver",
          ownerId: "drv-bad-curve",
          subscription: {
            endpoint: "https://fcm.googleapis.com/fcm/send/bad-curve",
            keys: { p256dh: badPoint.toString("base64url"), auth: validKeys.auth },
          },
        }),
      ).rejects.toThrow(/P-256/i);
    } finally {
      svc.close();
    }

    // 4. Test-mode service: verify per-owner cap (5), cross-owner isolation, and redirect: "error"
    let capturedRedirectMode: string | undefined;
    const capDbPath = path.join(dir, "live-cap.sqlite");
    const capSvc = new LiveNotificationService(capDbPath, {
      allowInsecureEndpointsForTests: true,
      vapidEncryptionSecret: "strong-vapid-encryption-secret-32-chars!!",
      fetchImpl: async (_input, init) => {
        capturedRedirectMode = init?.redirect;
        return new Response("", { status: 201 });
      },
    });
    try {
      const k = makeValidPushKeys();
      // Same endpoint for 2 different owners must NOT clobber each other
      await capSvc.savePushSubscription({
        ownerType: "driver",
        ownerId: "drv-a",
        subscription: { endpoint: "https://push.example.test/shared", keys: k },
      });
      await capSvc.savePushSubscription({
        ownerType: "driver",
        ownerId: "drv-b",
        subscription: { endpoint: "https://push.example.test/shared", keys: k },
      });
      expect(capSvc.listPushSubscriptions("driver", "drv-a")).toHaveLength(1);
      expect(capSvc.listPushSubscriptions("driver", "drv-b")).toHaveLength(1);

      // Adding 6 more endpoints for drv-a caps at 5
      for (let i = 1; i <= 6; i++) {
        await capSvc.savePushSubscription({
          ownerType: "driver",
          ownerId: "drv-a",
          subscription: { endpoint: `https://push.example.test/sub-${i}`, keys: k },
        });
      }
      expect(capSvc.listPushSubscriptions("driver", "drv-a")).toHaveLength(5);

      const pubRes = await capSvc.publish({
        ownerType: "driver",
        ownerId: "drv-b",
        category: "system",
        title: "Teste Redirect",
        body: "Verificando redirect: error no fetch",
      });
      expect(pubRes.pushSent).toBe(1);
      expect(capturedRedirectMode).toBe("error");
    } finally {
      capSvc.close();
    }
  });

  it("hardens 2FA (password required, ignores client secretBase32, rejects overwrite, RFC 6238 anti-replay, 64-bit recovery codes, disable 429) & Google OAuth (Open Redirect, PKCE/nonce, single-use state, no unverified takeover)", async () => {
    const dataDir = makeTempDir("openride-w131-auth-");
    let fakeNowMs = Date.parse("2026-12-15T14:00:00.000Z");

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      startFleetSimulator: false,
      now: () => new Date(fakeNowMs),
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      googleOAuth: {
        clientId: "test-google-client-id.apps.googleusercontent.com",
        clientSecret: "test-google-client-secret-value",
      },
    });
    activeGateways.push(gw);

    // Register driver
    const regRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-sec@example.com",
        password: "StrongSecPass#13",
        displayName: "Motorista Blindado",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista, São Paulo" },
        pricePerKmCents: 350,
        minFareCents: 2000,
        operatingCostPerKmCents: 100,
        minNetPerKmCents: 180,
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regRes.status).toBe(201);
    const drvCookie = extractCookieHeader(regRes);
    const { driver } = (await regRes.json()) as { driver: { driverId: string } };

    // 1. 2FA setup without currentPassword -> 403
    const noPwSetup = await fetch(`${gw.url}/api/me/2fa/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ method: "totp" }),
    });
    expect(noPwSetup.status).toBe(403);

    // 2. 2FA setup with currentPassword -> 200
    const setupRes = await fetch(`${gw.url}/api/me/2fa/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ method: "totp", currentPassword: "StrongSecPass#13" }),
    });
    expect(setupRes.status).toBe(200);
    const setupData = (await setupRes.json()) as { secretBase32: string };

    // 3. Forged client secretBase32 MUST be ignored (server uses stored pending secret)
    const forgedSecret = generateTotpSecret();
    const forgedCode = generateTotpCode(forgedSecret, fakeNowMs);
    const forgedConfirm = await fetch(`${gw.url}/api/me/2fa/confirm-totp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({
        secretBase32: forgedSecret,
        code: forgedCode,
        currentPassword: "StrongSecPass#13",
      }),
    });
    expect(forgedConfirm.status).toBe(422);

    // 4. Confirm with real server secret -> 200 & 64-bit recovery codes (XXXX-XXXX-XXXX-XXXX)
    const enrollCode = generateTotpCode(setupData.secretBase32, fakeNowMs);
    const okConfirm = await fetch(`${gw.url}/api/me/2fa/confirm-totp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ code: enrollCode, currentPassword: "StrongSecPass#13" }),
    });
    expect(okConfirm.status).toBe(200);
    const okConfirmJson = (await okConfirm.json()) as { recoveryCodes: string[] };
    expect(okConfirmJson.recoveryCodes).toHaveLength(8);
    for (const rc of okConfirmJson.recoveryCodes) {
      expect(rc).toMatch(/^[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/);
    }

    // 5. Re-running /api/me/2fa/setup while 2FA is active MUST return 409
    const overwriteSetup = await fetch(`${gw.url}/api/me/2fa/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ method: "totp", currentPassword: "StrongSecPass#13" }),
    });
    expect(overwriteSetup.status).toBe(409);

    // 6. RFC 6238 anti-replay: reusing the exact same 30s step on login fails (401)
    const login1 = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "drv-sec@example.com", password: "StrongSecPass#13" }),
    });
    const ch1 = (await login1.json()) as { challengeId: string };
    const replaySameStep = await fetch(`${gw.url}/api/auth/login/2fa`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeId: ch1.challengeId, code: enrollCode }),
    });
    expect(replaySameStep.status).toBe(401);

    // Advance 35s -> next TOTP step succeeds ONCE, then second attempt at same step fails!
    fakeNowMs += 35_000;
    const step2Code = generateTotpCode(setupData.secretBase32, fakeNowMs);
    const login2 = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "drv-sec@example.com", password: "StrongSecPass#13" }),
    });
    const ch2 = (await login2.json()) as { challengeId: string };
    const okStep2 = await fetch(`${gw.url}/api/auth/login/2fa`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeId: ch2.challengeId, code: step2Code }),
    });
    expect(okStep2.status).toBe(200);

    const login3 = await fetch(`${gw.url}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "drv-sec@example.com", password: "StrongSecPass#13" }),
    });
    const ch3 = (await login3.json()) as { challengeId: string };
    const replayStep2 = await fetch(`${gw.url}/api/auth/login/2fa`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeId: ch3.challengeId, code: step2Code }),
    });
    expect(replayStep2.status).toBe(401);

    // 7. Rate-limit on /api/me/2fa/disable brute force (429 after 5 failed attempts)
    let gotDisable429 = false;
    for (let i = 0; i < 7; i++) {
      const r = await fetch(`${gw.url}/api/me/2fa/disable`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ currentPassword: "WrongPassword!" }),
      });
      if (r.status === 429) {
        gotDisable429 = true;
        break;
      }
    }
    expect(gotDisable429).toBe(true);

    // 8. Google OAuth Open Redirect sanitization + PKCE + OIDC nonce + single-use nonce consumption
    const oauthStart = await fetch(
      `${gw.url}/api/auth/google/start?role=passenger&next=${encodeURIComponent("/\\evil.example/phish")}`,
      { redirect: "manual" },
    );
    expect(oauthStart.status).toBe(302);
    const loc = oauthStart.headers.get("location") ?? "";
    const parsedLoc = new URL(loc);
    expect(parsedLoc.hostname).toBe("accounts.google.com");
    expect(parsedLoc.searchParams.get("code_challenge_method")).toBe("S256");
    expect((parsedLoc.searchParams.get("code_challenge") ?? "").length).toBeGreaterThan(20);
    expect((parsedLoc.searchParams.get("nonce") ?? "").length).toBeGreaterThan(10);

    // Inspect OAuth state cookie payload -> `next` MUST be sanitized to "/book", NEVER "/\evil.example/phish"
    const stateCookie = getSetCookies(oauthStart).find((c) => c.startsWith("openride_oauth_state="));
    expect(stateCookie).toBeTruthy();
    const stateVal = decodeURIComponent(stateCookie!.split("=")[1]!.split(";")[0]!);
    const statePayloadJson = JSON.parse(
      Buffer.from(stateVal.split(".")[0]!, "base64url").toString("utf8"),
    ) as { next: string; nonce: string };
    expect(statePayloadJson.next).toBe("/book");

    // Single-use nonce replay prevention
    const nonceExpIso = new Date(fakeNowMs + 600_000).toISOString();
    expect(gw.auth.consumeOAuthStateNonce(statePayloadJson.nonce, nonceExpIso, fakeNowMs)).toBe(true);
    expect(gw.auth.consumeOAuthStateNonce(statePayloadJson.nonce, nonceExpIso, fakeNowMs)).toBe(false);

    // Driver explicit-only Google link (NO email auto-link)
    expect(gw.auth.findDriverByGoogleSub("sub_unlinked")).toBeNull();
    expect(gw.auth.driverEmailExists("drv-sec@example.com")).toBe(true);
    expect(gw.auth.linkDriverGoogleSub(driver.driverId, "sub_linked_ok").ok).toBe(true);
    expect(gw.auth.findDriverByGoogleSub("sub_linked_ok")?.driverId).toBe(driver.driverId);

    // Pre-Account Takeover mitigation: unverified passenger password is WIPED when Google OAuth verifies email
    const preReg = gw.auth.createPassengerAccount({
      email: "victim-pax@example.com",
      password: "AttackerPreSetPassword#1",
      displayName: "PreRegistered",
    });
    expect(preReg.ok).toBe(true);
    if (!preReg.ok) throw new Error("unreachable");
    expect(preReg.passenger.emailVerified).toBe(false);

    const oauthPax = gw.auth.findOrCreatePassengerFromGoogle({
      sub: "google_sub_victim_1",
      email: "victim-pax@example.com",
      name: "Real Victim",
    });
    expect(oauthPax.emailVerified).toBe(true);
    // Attacker's pre-planted password MUST no longer work!
    expect(gw.auth.verifyPassengerPassword(oauthPax.passengerId, "AttackerPreSetPassword#1")).toBe(
      false,
    );
    expect(gw.auth.authenticatePassenger("victim-pax@example.com", "AttackerPreSetPassword#1")).toBeNull();
  });

  it("rejects malformed avatars, strips WebP VP8X EXIF/XMP flags, serves sandboxed scoped avatars, enforces confirm passenger auth & post-ride locks", async () => {
    const dir = makeTempDir("openride-w131-avatar-");

    // 1. DriverAvatarStore unit checks: truncated JPEG rejected, WebP VP8X flags cleared & EXIF stripped
    const store = new DriverAvatarStore(path.join(dir, "avatars"));
    const truncatedJpeg = Buffer.from([
      0xff, 0xd8, 0xff, 0xe1, 0x00, 0x50, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00, 0x01, 0x02,
    ]);
    expect(() => store.saveAvatar("drv-bad", truncatedJpeg)).toThrow();

    const webpWithExif = buildSyntheticWebpWithExifAndVp8x("GPS_SECRET_COORD_999");
    const savedWebp = store.saveAvatar("drv-webp", webpWithExif);
    expect(savedWebp.mimeType).toBe("image/webp");
    const readBack = store.readAvatar("drv-webp")!;
    expect(readBack.ext).toBe("webp");
    expect(readBack.buffer.toString("utf8")).not.toContain("GPS_SECRET_COORD_999");
    // Locate VP8X chunk and assert EXIF (0x08) and XMP (0x04) bits are cleared
    const vp8xIdx = readBack.buffer.indexOf(Buffer.from("VP8X", "ascii"));
    expect(vp8xIdx).toBeGreaterThan(0);
    const vp8xFlags = readBack.buffer[vp8xIdx + 8]!;
    expect(vp8xFlags & 0x0c).toBe(0);

    // 2. Gateway integration checks
    const gwDir = makeTempDir("openride-w131-gw-");
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      requirePassengerAuth: true,
      port: 0,
      dataDir: gwDir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    activeGateways.push(gw);

    // Invalid short driverId avatar returns 400 (NOT 500)
    const badAvatarReq = await fetch(`${gw.url}/api/public/drivers/a/avatar`);
    expect(badAvatarReq.status).toBe(400);

    // Register driver & upload WebP avatar
    const drvReg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "drv-av@example.com",
        password: "StrongPassword#13",
        displayName: "Motorista Avatar",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista, São Paulo" },
        pricePerKmCents: 350,
        minFareCents: 2000,
        operatingCostPerKmCents: 100,
        minNetPerKmCents: 180,
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    const drvCookie = extractCookieHeader(drvReg);
    const { driver } = (await drvReg.json()) as { driver: { driverId: string } };
    const drvId = driver.driverId;

    // Upload truncated JPEG via HTTP -> 400
    const badUpload = await fetch(`${gw.url}/api/me/avatar`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ dataBase64: truncatedJpeg.toString("base64") }),
    });
    expect(badUpload.status).toBe(400);

    // Upload valid WebP via HTTP -> 200
    const goodUpload = await fetch(`${gw.url}/api/me/avatar`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ dataBase64: webpWithExif.toString("base64") }),
    });
    expect(goodUpload.status).toBe(201);

    // Public avatar response has Content-Disposition + sandbox CSP when showAvatarPublicly is enabled
    await fetch(`${gw.url}/api/me/profile-privacy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ showAvatarPublicly: true }),
    });
    const pubAvatarRes = await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(drvId)}/avatar`);
    expect(pubAvatarRes.status).toBe(200);
    expect(pubAvatarRes.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(pubAvatarRes.headers.get("content-disposition")).toContain("inline; filename=");

    // Switch back to discreet avatar mode (requires booking token/scoped at)
    await fetch(`${gw.url}/api/me/profile-privacy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ showAvatarPublicly: false }),
    });

    // Register & verify 2 passengers to test requirePassengerAuth on /api/public/confirm
    const pax1Reg = gw.auth.createPassengerAccount({
      email: "pax1@example.com",
      password: "PaxPassword#1",
      displayName: "Passageiro Um",
      autoVerify: true,
    });
    if (!pax1Reg.ok) throw new Error("pax1 creation failed");
    const pax1Login = await fetch(`${gw.url}/api/passenger/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "pax1@example.com", password: "PaxPassword#1" }),
    });
    const pax1Cookie = extractCookieHeader(pax1Login);

    const pax2Reg = gw.auth.createPassengerAccount({
      email: "pax2@example.com",
      password: "PaxPassword#2",
      displayName: "Passageiro Dois",
      autoVerify: true,
    });
    if (!pax2Reg.ok) throw new Error("pax2 creation failed");
    const pax2Login = await fetch(`${gw.url}/api/passenger/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "pax2@example.com", password: "PaxPassword#2" }),
    });
    const pax2Cookie = extractCookieHeader(pax2Login);

    // Quote as pax1
    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax1Cookie },
      body: JSON.stringify({
        driverId: drvId,
        passengerId: pax1Reg.passenger.passengerId,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista, São Paulo" },
        dropoff: { lat: -23.5874, lng: -46.6576, zoneLabel: "Ibirapuera, São Paulo" },
        scheduledAtIso: new Date(Date.now() + 48 * 3600_000).toISOString(),
      }),
    });
    expect(quoteRes.status).toBe(200);
    const quoteJson = (await quoteRes.json()) as {
      response: { kind: string; quoteId: string; fareCents: number; providerDriverId: string };
    };
    expect(quoteJson.response.kind).toBe("openride.quote_offer");

    // Confirm WITHOUT passenger cookie -> 401
    const confirmNoAuth = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: quoteJson.response.quoteId,
        providerDriverId: drvId,
        passengerId: pax1Reg.passenger.passengerId,
        maxAmountCents: quoteJson.response.fareCents,
      }),
    });
    expect(confirmNoAuth.status).toBe(401);

    // Confirm with WRONG passenger cookie (pax2 trying to confirm pax1's quote) -> 403
    const confirmWrongPax = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax2Cookie },
      body: JSON.stringify({
        quoteId: quoteJson.response.quoteId,
        providerDriverId: drvId,
        passengerId: pax1Reg.passenger.passengerId,
        maxAmountCents: quoteJson.response.fareCents,
      }),
    });
    expect(confirmWrongPax.status).toBe(403);

    // Confirm with pax1 cookie -> 200
    const confirmOk = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: pax1Cookie },
      body: JSON.stringify({
        quoteId: quoteJson.response.quoteId,
        providerDriverId: drvId,
        passengerId: pax1Reg.passenger.passengerId,
        maxAmountCents: quoteJson.response.fareCents,
      }),
    });
    expect(confirmOk.status).toBe(200);
    const confirmData = (await confirmOk.json()) as {
      response: { bookingId: string };
      passengerCancelToken: string;
      driverAvatarUrl?: string;
    };
    const bookingId = confirmData.response.bookingId;
    const cancelToken = confirmData.passengerCancelToken;

    // driverAvatarUrl uses scoped ?at=... (NOT raw cancelToken!)
    expect(confirmData.driverAvatarUrl).toContain("at=");
    expect(confirmData.driverAvatarUrl).not.toContain(cancelToken);
    const scopedAvatarRes = await fetch(`${gw.url}${confirmData.driverAvatarUrl}`);
    expect(scopedAvatarRes.status).toBe(200);

    // Complete ride -> post-ride locks on nudge & push/subscribe return 409, and 3-char recommendation returns 400
    const completeRes = await fetch(`${gw.url}/api/me/bookings/${encodeURIComponent(bookingId)}/complete`, {
      method: "POST",
      headers: { Cookie: drvCookie },
    });
    expect(completeRes.status).toBe(200);

    const nudgeAfter = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drvId)}/${encodeURIComponent(bookingId)}/nudge`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cancelToken }),
      },
    );
    expect(nudgeAfter.status).toBe(409);

    const pushSubAfter = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drvId)}/${encodeURIComponent(bookingId)}/push/subscribe`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          cancelToken,
          subscription: { endpoint: "https://fcm.googleapis.com/fcm/send/post", keys: makeValidPushKeys() },
        }),
      },
    );
    expect(pushSubAfter.status).toBe(409);

    const shortRec = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drvId)}/${encodeURIComponent(bookingId)}/recommendation`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cancelToken, rating: 5, comment: "bom" }),
      },
    );
    expect(shortRec.status).toBe(400);
  });

  it("enforces complete LGPD Art. 18 for passengers & drivers, maps secret redaction/cap tightening, and static hardening in /termos, /sw.js, /central and deploy.yml", async () => {
    const dataDir = makeTempDir("openride-w131-lgpd-");
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      liveNotifications: { allowInsecureEndpointsForTests: true },
    });
    activeGateways.push(gw);

    // 1. Register passenger, create open request, export & delete LGPD Art. 18
    const paxReg = gw.auth.createPassengerAccount({
      email: "lgpd-pax@example.com",
      password: "PaxLgpdPassword#1",
      displayName: "Passageiro LGPD",
      autoVerify: true,
    });
    if (!paxReg.ok) throw new Error("lgpd pax creation failed");
    const paxLogin = await fetch(`${gw.url}/api/passenger/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "lgpd-pax@example.com", password: "PaxLgpdPassword#1" }),
    });
    const paxCookie = extractCookieHeader(paxLogin);

    const reqRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        passengerId: paxReg.passenger.passengerId,
        passengerName: "Passageiro LGPD",
        passengerContact: "(11) 98888-7777",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista, São Paulo" },
        dropoff: { lat: -23.5505, lng: -46.6333, zoneLabel: "Sé, São Paulo" },
        scheduledAtIso: new Date(Date.now() + 48 * 3600_000).toISOString(),
        minPriceCents: 3000,
        maxPriceCents: 4500,
      }),
    });
    expect(reqRes.status).toBe(201);

    const paxExportRes = await fetch(`${gw.url}/api/passenger/privacy/export`, {
      headers: { Cookie: paxCookie },
    });
    expect(paxExportRes.status).toBe(200);
    const paxExport = (await paxExportRes.json()) as {
      account: { email: string };
      openRideRequests: unknown[];
      chatMessages: unknown[];
      recommendations: unknown[];
    };
    expect(paxExport.account.email).toBe("lgpd-pax@example.com");
    expect(paxExport.openRideRequests).toHaveLength(1);
    expect(Array.isArray(paxExport.chatMessages)).toBe(true);
    expect(Array.isArray(paxExport.recommendations)).toBe(true);

    const paxDeleteRes = await fetch(`${gw.url}/api/passenger/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({ confirmText: "EXCLUIR", password: "PaxLgpdPassword#1" }),
    });
    expect(paxDeleteRes.status).toBe(200);
    const paxDeleteJson = (await paxDeleteRes.json()) as {
      ok: boolean;
      erasureReceipt: { subjectHash: string; verifiedZeroAccount: boolean; purgedRequests: number };
    };
    expect(paxDeleteJson.ok).toBe(true);
    expect(paxDeleteJson.erasureReceipt.subjectHash).toHaveLength(64);
    expect(paxDeleteJson.erasureReceipt.verifiedZeroAccount).toBe(true);
    expect(paxDeleteJson.erasureReceipt.purgedRequests).toBe(1);
    expect(gw.auth.getPassengerPrivacyRecord(paxReg.passenger.passengerId)).toBeUndefined();

    // 2. Register driver -> verify full LGPD export includes Wave 10-13 sections & delete clears trusted device cookie
    const drvReg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "lgpd-drv@example.com",
        password: "DrvLgpdPassword#1",
        displayName: "Motorista LGPD",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        baseLocation: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista, São Paulo" },
        pricePerKmCents: 350,
        minFareCents: 2000,
        operatingCostPerKmCents: 100,
        minNetPerKmCents: 180,
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    const drvCookie = extractCookieHeader(drvReg);
    const drvExportRes = await fetch(`${gw.url}/api/me/privacy/export`, {
      headers: { Cookie: drvCookie },
    });
    expect(drvExportRes.status).toBe(200);
    const drvExport = (await drvExportRes.json()) as Record<string, unknown>;
    expect(drvExport).toHaveProperty("profileAndSecurity");
    expect(drvExport).toHaveProperty("vehicle");
    expect(drvExport).toHaveProperty("alertDeliveryLogs");
    expect(drvExport).toHaveProperty("chatMessages");
    expect(drvExport).toHaveProperty("recommendations");
    expect(drvExport).toHaveProperty("webPushSubscriptions");
    expect(drvExport).toHaveProperty("centralActivityLogs");
    expect(drvExport).toHaveProperty("bookingLiveTrackings");

    const drvDeleteRes = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ password: "DrvLgpdPassword#1" }),
    });
    expect(drvDeleteRes.status).toBe(200);
    const delCookies = getSetCookies(drvDeleteRes).join("\n");
    expect(delCookies).toContain("openride_session=;");
    expect(delCookies).toContain("openride_trusted_device=;");

    // 3. MapsBudgetGovernor: secret redaction & existing DB emergency override + cap tightening
    const mapsDb = path.join(dataDir, "maps-audit.sqlite");
    const secretKey = "SUPER_SECRET_TOMTOM_TOKEN_987654";
    const gov1 = new MapsBudgetGovernor(mapsDb, {
      tomtom: { apiKey: secretKey, dailyCap: 1000, monthlyCap: 20000 },
      globalFreeOnlyMode: false,
    });
    gov1.recordProviderFailure("tomtom", {
      httpStatus: 403,
      errorText: `Forbidden for key ${secretKey} and encoded ${encodeURIComponent(secretKey)}`,
    });
    const snap1 = gov1.getDashboardSnapshot();
    const tt1 = snap1.providers.find((p) => p.provider === "tomtom")!;
    expect(tt1.lockedReason ?? "").not.toContain(secretKey);
    expect(JSON.stringify(snap1.recentEvents)).not.toContain(secretKey);
    gov1.close();

    // Re-open existing DB with emergency globalFreeOnlyMode=true & lower cap -> MUST apply!
    const gov2 = new MapsBudgetGovernor(mapsDb, {
      tomtom: { apiKey: secretKey, dailyCap: 200, monthlyCap: 5000 },
      globalFreeOnlyMode: true,
    });
    const snap2 = gov2.getDashboardSnapshot();
    expect(snap2.policy.globalFreeOnlyMode).toBe(true);
    const tt2 = snap2.providers.find((p) => p.provider === "tomtom")!;
    expect(tt2.dailyCap).toBe(200);
    expect(tt2.monthlyCap).toBe(5000);
    gov2.close();

    // 4. Static checks on /termos, /sw.js, /central, and deploy.yml
    const termosRes = await fetch(`${gw.url}/termos`);
    const termosHtml = await termosRes.text();
    expect(termosHtml).toContain("2026-12-30-v6");
    expect(termosHtml).toContain("30 de dezembro de 2026");
    expect(termosHtml).toContain("TomTom");
    expect(termosHtml).toContain("Geoapify");
    expect(termosHtml).toContain("LocationIQ");
    expect(termosHtml).toContain("Google OAuth 2.0");
    expect(termosHtml).toContain("DELETE /api/passenger/account");

    const swRes = await fetch(`${gw.url}/sw.js`);
    expect(swRes.headers.get("cache-control")).toContain("no-cache");
    const swText = await swRes.text();
    expect(swText).toContain("openride-shell-v0.20.0");
    expect(swText).toContain("sanitizeSwPath");

    const centralRes = await fetch(`${gw.url}/central`);
    const centralHtml = await centralRes.text();
    expect(centralHtml).toContain('src="/assets/pages/central.js"');
    expect(centralHtml).not.toContain("onclick=");
    const centralJsRes = await fetch(`${gw.url}/assets/pages/central.js`);
    expect(centralJsRes.status).toBe(200);
    const centralJs = await centralJsRes.text();
    expect(centralJs).toContain("sanitizeSafeUrl");

    const deployYml = fs.readFileSync(
      path.resolve(process.cwd(), ".github", "workflows", "deploy.yml"),
      "utf8",
    );
    expect(deployYml).toContain("bash scripts/ci-test-deploy-script.sh");
    expect(deployYml).toContain("chmod 600 apps/pilot-gateway/public/index.html");
    expect(deployYml).toContain("scripts/vps-deploy.sh");
    expect(deployYml).toContain("External HTTPS verification");
    expect(deployYml).toContain("- staging");
    expect(deployYml).toContain(
      "if: github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch')",
    );
    expect(deployYml).toContain("Guard production branch (main only)");
    expect(deployYml).not.toContain("--reviewer-password");

    const vpsDeploySh = fs.readFileSync(
      path.resolve(process.cwd(), "scripts", "vps-deploy.sh"),
      "utf8",
    );
    expect(vpsDeploySh).toContain("umask 022");
    expect(vpsDeploySh).toContain("chmod 600");
    expect(vpsDeploySh).toContain("deploy/.env.bak");
    expect(vpsDeploySh).toContain("chmod -R a+rX apps packages scripts");
    expect(vpsDeploySh).toContain("POST-DEPLOY");

    const dockerfile = fs.readFileSync(path.resolve(process.cwd(), "Dockerfile"), "utf8");
    expect(dockerfile).toContain("chmod -R a+rX /app/apps /app/packages /app/scripts");
  });
});
