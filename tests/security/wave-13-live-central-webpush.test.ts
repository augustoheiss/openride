import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import {
  buildVapidAuthorizationHeader,
  encryptWebPushPayloadAes128Gcm,
  generateVapidKeyPair,
} from "../../apps/pilot-gateway/src/live-notifications.js";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";

const tempDirs: string[] = [];
const activeGateways: RunningPilotGateway[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function extractCookies(res: Response): string {
  const setCookie = res.headers.getSetCookie?.() ?? [];
  return setCookie.map((c) => c.split(";")[0]).join("; ");
}

/**
 * Standard RFC 8291 (aes128gcm) browser-side decryptor to mathematically prove our
 * zero-dependency Web Push encryption is 100% spec-compliant.
 */
function decryptRfc8291Aes128Gcm(
  encryptedBody: Buffer,
  receiverEcdh: crypto.ECDH,
  authSecret: Buffer,
): string {
  const salt = encryptedBody.subarray(0, 16);
  const rs = encryptedBody.readUInt32BE(16);
  expect(rs).toBe(4096);
  const idLen = encryptedBody.readUInt8(20);
  expect(idLen).toBe(65);
  const asPublic = encryptedBody.subarray(21, 21 + idLen);
  const ciphertextAndTag = encryptedBody.subarray(21 + idLen);
  const authTag = ciphertextAndTag.subarray(ciphertextAndTag.length - 16);
  const ciphertext = ciphertextAndTag.subarray(0, ciphertextAndTag.length - 16);

  const uaPublic = receiverEcdh.getPublicKey();
  const ecdhSecret = receiverEcdh.computeSecret(asPublic);
  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\0", "utf8"), uaPublic, asPublic]);
  const ikm = Buffer.from(crypto.hkdfSync("sha256", ecdhSecret, authSecret, keyInfo, 32));
  const cek = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0", "utf8"), 16),
  );
  const nonce = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0", "utf8"), 12),
  );

  const decipher = crypto.createDecipheriv("aes-128-gcm", cek, nonce);
  decipher.setAuthTag(authTag);
  const padded = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  // Strip RFC 8188 final-record delimiter 0x02 (and any trailing zero padding)
  let end = padded.length - 1;
  while (end >= 0 && padded[end] === 0x00) end--;
  expect(padded[end]).toBe(0x02);
  return padded.subarray(0, end).toString("utf8");
}

afterEach(async () => {
  while (activeGateways.length > 0) {
    const gw = activeGateways.pop()!;
    await gw.close();
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Onda 13 — Central Ao Vivo (MSN), Web Push Nativo (RFC 8291/8292) & 👋 Chamar Atenção", () => {
  it("encrypts RFC 8291 aes128gcm payloads and signs RFC 8292 ES256 VAPID JWTs accurately", () => {
    const receiverEcdh = crypto.createECDH("prime256v1");
    receiverEcdh.generateKeys();
    const authSecret = crypto.randomBytes(16);

    const original = JSON.stringify({
      title: "👋 Passageiro chamou sua atenção!",
      body: "Estou na portaria 2 esperando",
      nudge: true,
    });
    const encrypted = encryptWebPushPayloadAes128Gcm({
      userPublicKeyB64Url: receiverEcdh.getPublicKey().toString("base64url"),
      userAuthB64Url: authSecret.toString("base64url"),
      payloadText: original,
    });

    const decrypted = decryptRfc8291Aes128Gcm(encrypted, receiverEcdh, authSecret);
    expect(decrypted).toBe(original);

    const vapid = generateVapidKeyPair("mailto:test@example.test");
    const { jwt, authorization } = buildVapidAuthorizationHeader({
      audience: "https://fcm.googleapis.com",
      subject: vapid.subject,
      publicKeyB64Url: vapid.publicKeyB64Url,
      privateKeyPem: vapid.privateKeyPem,
    });
    expect(authorization).toBe(`vapid t=${jwt}, k=${vapid.publicKeyB64Url}`);

    const [h, p, sigB64] = jwt.split(".");
    const pubKey = crypto.createPublicKey(vapid.privateKeyPem);
    const okSig = crypto.verify(
      "sha256",
      Buffer.from(`${h}.${p}`, "utf8"),
      { key: pubKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(sigB64!, "base64url"),
    );
    expect(okSig).toBe(true);
  });

  it("serves /central, mirrors open rides/chat/shift into live logs, sends encrypted Web Push + MSN nudges with 429 rate-limit, prunes 410 subs and purges on LGPD delete", async () => {
    const dataDir = makeTempDir("openride-wave13-central-");

    const driverEcdh = crypto.createECDH("prime256v1");
    driverEcdh.generateKeys();
    const driverAuthSecret = crypto.randomBytes(16);

    const paxEcdh = crypto.createECDH("prime256v1");
    paxEcdh.generateKeys();
    const paxAuthSecret = crypto.randomBytes(16);

    const deliveredPushes: Array<{
      endpoint: string;
      authorization: string;
      contentEncoding: string;
      payload: { title: string; body: string; nudge?: boolean; category?: string };
    }> = [];
    let return410ForDriver = false;

    const mockPushFetch: typeof fetch = async (input, init) => {
      const endpoint =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (return410ForDriver && endpoint.includes("/driver-sub")) {
        return new Response("Gone", { status: 410 });
      }
      const headers = new Headers(init?.headers);
      const rawBody = Buffer.from(init?.body as Uint8Array);
      const isDriver = endpoint.includes("/driver-sub");
      const jsonText = decryptRfc8291Aes128Gcm(
        rawBody,
        isDriver ? driverEcdh : paxEcdh,
        isDriver ? driverAuthSecret : paxAuthSecret,
      );
      deliveredPushes.push({
        endpoint,
        authorization: headers.get("authorization") ?? "",
        contentEncoding: headers.get("content-encoding") ?? "",
        payload: JSON.parse(jsonText),
      });
      return new Response("", { status: 201 });
    };

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      reviewerPassword: "strong-wave13-reviewer-pass",
      port: 0,
      dataDir,
      supportPix: null,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
      liveNotifications: {
        fetchImpl: mockPushFetch,
        allowInsecureEndpointsForTests: true,
      },
    });
    activeGateways.push(gw);

    // 1. /central page and /api/public/push/vapid-key are served cleanly
    const centralPageRes = await fetch(`${gw.url}/central`);
    expect(centralPageRes.status).toBe(200);
    const centralHtml = await centralPageRes.text();
    expect(centralHtml).toContain("Central Ao Vivo");

    const vapidRes = await fetch(`${gw.url}/api/public/push/vapid-key`);
    expect(vapidRes.status).toBe(200);
    const vapidJson = (await vapidRes.json()) as { enabled: boolean; publicKey: string };
    expect(vapidJson.enabled).toBe(true);
    expect(Buffer.from(vapidJson.publicKey, "base64url").length).toBe(65);

    // 2. Register, KYC-approve driver, subscribe Web Push, and go Online
    const regRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "msn-driver@example.test",
        password: "PasswordSegura123!",
        displayName: "Motorista MSN",
        city: "Curitiba",
        state: "PR",
        vehicleClass: "sedan",
        vehicleModel: "Toyota Corolla",
        vehicleYear: 2023,
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
        baseLocation: { lat: -25.432, lng: -49.271, zoneLabel: "Centro, Curitiba" },
        pricePerKmCents: 350,
        minFareCents: 2000,
        operatingCostPerKmCents: 100,
        minNetPerKmCents: 180,
        hasEarDeclaration: true,
        hasAppInsuranceDeclaration: true,
        termsAccepted: true,
      }),
    });
    expect(regRes.status).toBe(201);
    const driverCookie = extractCookies(regRes);
    const { driver } = (await regRes.json()) as { driver: { driverId: string } };
    const driverId = driver.driverId;

    const syntheticPdfB64 = Buffer.from("%PDF-1.4\n(W13_DOC)\n%%EOF", "utf-8").toString("base64");
    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      expect(
        (
          await fetch(`${gw.url}/api/me/verification/documents`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: driverCookie },
            body: JSON.stringify({ kind, dataBase64: syntheticPdfB64 }),
          })
        ).status,
      ).toBe(201);
    }

    const adminLoginRes = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-wave13-reviewer-pass" }),
    });
    const adminCookie = extractCookies(adminLoginRes);
    expect(
      (
        await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: adminCookie },
          body: JSON.stringify({
            decision: "APPROVED",
            earConfirmed: true,
            crlvConfirmed: true,
            cnhCategory: "B",
            cnhExpiresAtIso: "2028-12-31T00:00:00Z",
          }),
        })
      ).status,
    ).toBe(200);

    // Subscribe driver browser push
    const subDriverRes = await fetch(`${gw.url}/api/me/push/subscribe`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({
        subscription: {
          endpoint: "https://push.example.test/driver-sub",
          keys: {
            p256dh: driverEcdh.getPublicKey().toString("base64url"),
            auth: driverAuthSecret.toString("base64url"),
          },
        },
      }),
    });
    expect(subDriverRes.status).toBe(201);

    // Driver goes online -> persists online + writes status_online log in Central Ao Vivo!
    expect(
      (
        await fetch(`${gw.url}/api/me/gps`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: driverCookie },
          body: JSON.stringify({ lat: -25.432, lng: -49.271, speedKmh: 0 }),
        })
      ).status,
    ).toBe(200);

    // 3. Passenger creates an Open Ride in radius -> Driver gets Central Log + real encrypted Web Push!
    const openReqRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_msn_01",
        passengerName: "Cliente MSN",
        passengerContact: "(41) 99999-1234",
        pickup: { lat: -25.4422, lng: -49.2896, zoneLabel: "Batel, Curitiba" },
        dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
        scheduledAtIso: new Date(Date.now() + 48 * 3600_000).toISOString(),
        minPriceCents: 4500,
        maxPriceCents: 6000,
      }),
    });
    expect(openReqRes.status).toBe(201);
    const openReqJson = (await openReqRes.json()) as {
      request: { requestId: string };
      passengerToken: string;
    };

    // Wait briefly for fire-and-forget dispatchOpenRideAlerts
    await new Promise((r) => setTimeout(r, 150));

    const feedRes = await fetch(`${gw.url}/api/me/live-feed`, {
      headers: { Cookie: driverCookie },
    });
    expect(feedRes.status).toBe(200);
    const feedJson = (await feedRes.json()) as {
      onlineState: { online: boolean };
      pushSubscriptionsCount: number;
      logs: Array<{ category: string; title: string; body: string }>;
    };
    expect(feedJson.onlineState.online).toBe(true);
    expect(feedJson.pushSubscriptionsCount).toBe(1);
    expect(feedJson.logs.some((l) => l.category === "status_online")).toBe(true);
    expect(feedJson.logs.some((l) => l.category === "open_ride_radius")).toBe(true);
    expect(
      deliveredPushes.some(
        (p) =>
          p.endpoint.includes("/driver-sub") &&
          p.contentEncoding === "aes128gcm" &&
          p.authorization.startsWith("vapid t=") &&
          p.payload.category === "open_ride_radius",
      ),
    ).toBe(true);

    // 4. Driver accepts open ride -> Passenger subscribes Web Push & sends MSN Nudge -> Driver gets urgent Push + 429 anti-spam!
    const acceptRes = await fetch(
      `${gw.url}/api/me/open-requests/${openReqJson.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({ acceptedFareCents: 5500 }),
      },
    );
    expect(acceptRes.status).toBe(200);
    const acceptJson = (await acceptRes.json()) as { bookingId: string };
    const bookingId = acceptJson.bookingId;

    // Fetch passenger booking token via open-request status
    const statusReqJson = (await (
      await fetch(
        `${gw.url}/api/public/open-requests/${openReqJson.request.requestId}?token=${encodeURIComponent(openReqJson.passengerToken)}`,
      )
    ).json()) as { confirmedBooking?: { passengerCancelToken?: string } };
    const bookingToken = statusReqJson.confirmedBooking?.passengerCancelToken ?? "";
    expect(bookingToken.length).toBeGreaterThan(10);

    // Subscribe passenger Web Push for this booking
    expect(
      (
        await fetch(`${gw.url}/api/public/bookings/${driverId}/${bookingId}/push/subscribe`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            cancelToken: bookingToken,
            subscription: {
              endpoint: "https://push.example.test/pax-sub",
              keys: {
                p256dh: paxEcdh.getPublicKey().toString("base64url"),
                auth: paxAuthSecret.toString("base64url"),
              },
            },
          }),
        })
      ).status,
    ).toBe(201);

    // Passenger sends MSN Nudge to Driver
    const paxNudgeRes = await fetch(`${gw.url}/api/public/bookings/${driverId}/${bookingId}/nudge`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        cancelToken: bookingToken,
        senderLabel: "Cliente MSN",
        message: "estou no portão principal!",
      }),
    });
    expect(paxNudgeRes.status).toBe(200);
    const paxNudgeJson = (await paxNudgeRes.json()) as { pushSent: number };
    expect(paxNudgeJson.pushSent).toBe(1);
    expect(
      deliveredPushes.some(
        (p) => p.endpoint.includes("/driver-sub") && p.payload.nudge === true && p.payload.title.includes("Cliente MSN"),
      ),
    ).toBe(true);

    // Immediate 2nd nudge from Passenger MUST be rate-limited (429)
    const paxNudgeSpam = await fetch(`${gw.url}/api/public/bookings/${driverId}/${bookingId}/nudge`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cancelToken: bookingToken }),
    });
    expect(paxNudgeSpam.status).toBe(429);

    // Driver sends MSN Nudge back to Passenger -> Passenger receives encrypted Push!
    const drvNudgeRes = await fetch(`${gw.url}/api/me/bookings/${bookingId}/nudge`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ message: "cheguei no local de embarque!" }),
    });
    expect(drvNudgeRes.status).toBe(200);
    expect(
      deliveredPushes.some(
        (p) =>
          p.endpoint.includes("/pax-sub") &&
          p.payload.nudge === true &&
          p.payload.title.includes("Motorista MSN"),
      ),
    ).toBe(true);

    // 5. Stale 410 Gone push endpoint is automatically pruned on next test push
    return410ForDriver = true;
    const testPushRes = await fetch(`${gw.url}/api/me/push/test`, {
      method: "POST",
      headers: { Cookie: driverCookie },
    });
    expect(testPushRes.status).toBe(200);
    const testPushJson = (await testPushRes.json()) as { pushSent: number; pushFailed: number };
    expect(testPushJson.pushSent).toBe(0);
    expect(testPushJson.pushFailed).toBe(1);
    expect(gw.liveNotifications.listPushSubscriptions("driver", driverId).length).toBe(0);

    // 6. LGPD account deletion purges all remaining driver activity logs
    const delRes = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ password: "PasswordSegura123!" }),
    });
    expect(delRes.status).toBe(200);
    expect(gw.liveNotifications.listLogs("driver", driverId).length).toBe(0);
  });
});
