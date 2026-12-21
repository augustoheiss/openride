import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";
import { GOOGLE_DRIVE_FILE_SCOPE } from "../../apps/pilot-gateway/src/google-oauth.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function jsonOf(res: Response): Promise<any> {
  return res.json();
}

function extractCookie(res: Response, name: string): string | null {
  const headers = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie?.() ?? [
    res.headers.get("set-cookie") ?? "",
  ];
  for (const h of headers) {
    const m = h.match(new RegExp(`${name}=([^;]+)`));
    if (m?.[1]) return `${name}=${m[1]}`;
  }
  return null;
}

function makeFakeWebmBuffer(): Buffer {
  // Valid WebM EBML header (1A 45 DF A3) + deterministic payload
  return Buffer.concat([Buffer.from([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81, 0x01, 0x42, 0xf7, 0x81]), Buffer.from("openride-audio-safety-sample-payload")]);
}

function makeFakeMp4Buffer(): Buffer {
  // Valid ISO BMFF MP4 header ("ftyp" at offset 4..7)
  return Buffer.concat([Buffer.from([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x6d, 0x70, 0x34, 0x32]), Buffer.from("openride-video-safety-sample-payload")]);
}

function createMockGoogleOAuthAndDriveFetch() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pubJwk = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
  const kid = "test-google-kid-1";
  const driveUploads: Array<{ folderId?: string; fileName?: string; mimeType?: string }> = [];
  let folderCreatedCount = 0;

  const signIdToken = (claims: Record<string, unknown>) => {
    const hdr = Buffer.from(JSON.stringify({ alg: "RS256", kid, typ: "JWT" })).toString("base64url");
    const pay = Buffer.from(JSON.stringify(claims)).toString("base64url");
    const sig = crypto.sign("RSA-SHA256", Buffer.from(`${hdr}.${pay}`), privateKey).toString("base64url");
    return `${hdr}.${pay}.${sig}`;
  };

  let nextIdentity = {
    sub: "google-sub-pax-001",
    email: "google.pax@example.com",
    name: "Ana Google Teste",
    nonce: "",
    includeDrive: true,
  };

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

    if (url === "https://oauth2.googleapis.com/token") {
      const bodyStr = typeof init?.body === "string" ? init.body : String(init?.body ?? "");
      const params = new URLSearchParams(bodyStr);
      if (params.get("grant_type") === "refresh_token") {
        return new Response(
          JSON.stringify({
            access_token: "ya29.mock_refreshed_drive_access_token",
            expires_in: 3600,
            scope: GOOGLE_DRIVE_FILE_SCOPE,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const idToken = signIdToken({
        iss: "https://accounts.google.com",
        aud: "test-google-client-id.apps.googleusercontent.com",
        sub: nextIdentity.sub,
        email: nextIdentity.email,
        email_verified: true,
        name: nextIdentity.name,
        nonce: nextIdentity.nonce,
        iat: nowSec,
        exp: nowSec + 3600,
      });
      return new Response(
        JSON.stringify({
          id_token: idToken,
          access_token: "ya29.mock_initial_access_token",
          refresh_token: nextIdentity.includeDrive ? "1//mock_drive_refresh_token_secret" : undefined,
          expires_in: 3600,
          scope: nextIdentity.includeDrive
            ? `openid email profile ${GOOGLE_DRIVE_FILE_SCOPE}`
            : "openid email profile",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url === "https://www.googleapis.com/oauth2/v3/certs") {
      return new Response(
        JSON.stringify({ keys: [{ ...pubJwk, kid, alg: "RS256", use: "sig" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.startsWith("https://www.googleapis.com/drive/v3/files") && (init?.method ?? "GET").toUpperCase() === "POST") {
      folderCreatedCount += 1;
      return new Response(JSON.stringify({ id: "drive_folder_openride_01" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.startsWith("https://www.googleapis.com/drive/v3/files?")) {
      return new Response(JSON.stringify({ files: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.startsWith("https://www.googleapis.com/upload/drive/v3/files")) {
      const rawBody = Buffer.isBuffer(init?.body) ? init.body.toString("utf-8") : String(init?.body ?? "");
      const nameMatch = rawBody.match(/"name":"([^"]+)"/);
      const mimeMatch = rawBody.match(/"mimeType":"([^"]+)"/);
      const parentMatch = rawBody.match(/"parents":\["([^"]+)"\]/);
      driveUploads.push({
        folderId: parentMatch?.[1],
        fileName: nameMatch?.[1],
        mimeType: mimeMatch?.[1],
      });
      return new Response(
        JSON.stringify({
          id: `drive_file_${driveUploads.length}`,
          webViewLink: `https://drive.google.com/file/d/drive_file_${driveUploads.length}/view`,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    throw new Error(`Unexpected external URL in Google OAuth/Drive mock: ${url}`);
  };

  return {
    fetchImpl,
    driveUploads,
    getFolderCreatedCount: () => folderCreatedCount,
    setNextIdentity: (patch: Partial<typeof nextIdentity>) => {
      nextIdentity = { ...nextIdentity, ...patch };
    },
  };
}

describe("Waves 20–22 — Mandatory Passenger Auth (Google+Email), Ride Lifecycle Monitoring, Safety Recordings & Google Drive", () => {
  const gateways: RunningPilotGateway[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (gateways.length > 0) {
      await gateways.pop()!.close();
    }
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  async function bootSecuredRealGateway(opts?: {
    nowMsRef?: { value: number };
    googleMock?: ReturnType<typeof createMockGoogleOAuthAndDriveFetch>;
    pushEvents?: Array<{ url: string; body: string }>;
  }) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w20-22-"));
    tempDirs.push(dir);
    const nowRef = opts?.nowMsRef ?? { value: Date.now() };
    const pushEvents = opts?.pushEvents ?? [];

    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir: dir,
      requireKyc: false,
      requirePassengerAuth: true,
      strictRideLifecycle: true,
      reviewerPassword: "strong-reviewer-secret-2026",
      googleOAuth: {
        clientId: "test-google-client-id.apps.googleusercontent.com",
        clientSecret: "test-google-client-secret",
      },
      googleOAuthFetchImpl: opts?.googleMock?.fetchImpl,
      now: () => new Date(nowRef.value),
      liveNotifications: {
        allowInsecureEndpointsForTests: true,
        fetchImpl: async (input, init) => {
          const url = typeof input === "string" ? input : input.toString();
          pushEvents.push({ url, body: String(init?.body ?? "") });
          return new Response("", { status: 201 });
        },
      },
    });
    gateways.push(gw);

    // Register a verified driver with private + carpool roles
    const drvReg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "motorista.w20@example.com",
        password: "StrongPassword123!",
        displayName: "Carlos Motorista W20",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "sedan",
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        pricePerKmCents: 350,
        minFareCents: 2500,
        operatingCostPerKmCents: 110,
        minNetPerKmCents: 190,
        pixKey: "carlos.w20@example.com",
        primaryRole: "mobility.passenger.private",
        serviceRoles: ["mobility.passenger.private", "mobility.carpool.cost_share"],
        termsAccepted: true,
      }),
    });
    expect(drvReg.status).toBe(201);
    const drvData = await jsonOf(drvReg);
    const drvCookie = extractCookie(drvReg, "openride_session")!;
    expect(drvCookie).toBeTruthy();

    const drvId = (drvData.driver?.driverId ?? drvData.driverId) as string;
    expect(drvId).toBeTruthy();
    return { gw, drvId, drvCookie, nowRef, pushEvents };
  }

  async function loginGooglePassengerWithDrive(
    gw: RunningPilotGateway,
    googleMock: ReturnType<typeof createMockGoogleOAuthAndDriveFetch>,
    identity: { sub: string; email: string; name: string; includeDrive: boolean },
  ): Promise<string> {
    const startRes = await fetch(
      `${gw.url}/api/auth/google/start?role=passenger${identity.includeDrive ? "&includeDrive=1" : ""}&next=/book`,
      { redirect: "manual" },
    );
    expect(startRes.status).toBe(302);
    const loc = startRes.headers.get("location")!;
    const locUrl = new URL(loc);
    const stateParam = locUrl.searchParams.get("state")!;
    const oidcNonce = locUrl.searchParams.get("nonce")!;
    if (identity.includeDrive) {
      expect(locUrl.searchParams.get("scope")).toContain(GOOGLE_DRIVE_FILE_SCOPE);
      expect(locUrl.searchParams.get("access_type")).toBe("offline");
    }
    const oauthStateCookie = extractCookie(startRes, "openride_oauth_state")!;
    googleMock.setNextIdentity({ ...identity, nonce: oidcNonce });

    const cbRes = await fetch(
      `${gw.url}/api/auth/google/callback?code=mock_auth_code&state=${encodeURIComponent(stateParam)}`,
      {
        redirect: "manual",
        headers: { Cookie: oauthStateCookie },
      },
    );
    expect(cbRes.status).toBe(302);
    const paxCookie = extractCookie(cbRes, "openride_pax_session")!;
    expect(paxCookie).toBeTruthy();
    return paxCookie;
  }

  it("Wave 20: enforces mandatory passenger auth across quote/open-request/carpool, supports Google+Email sign-in, and shows unified ride counts & anonymous recommendations", async () => {
    const googleMock = createMockGoogleOAuthAndDriveFetch();
    const { gw, drvId, drvCookie, nowRef } = await bootSecuredRealGateway({ googleMock });
    const futureStart = new Date(nowRef.value + 90 * 60_000).toISOString();

    // Publish a carpool route to test SEC-P0-2 carpool auth enforcement
    const cpPub = await fetch(`${gw.url}/api/me/carpool/routes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({
        originCity: "São Paulo",
        originState: "SP",
        destinationCity: "Campinas",
        destinationState: "SP",
        departureAtIso: futureStart,
        estimatedDistanceKm: 100,
        estimatedDurationMin: 80,
        estimatedTollsCents: 2000,
        costSharePerSeatCents: 2500,
        seatsTotal: 3,
        waypoints: [
          { pointId: "pt_sp", kind: "pickup", label: "Barra Funda SP", lat: -23.5255, lng: -46.6675 },
          { pointId: "pt_cp", kind: "dropoff", label: "Rodoviária Campinas", lat: -22.9056, lng: -47.0608 },
        ],
      }),
    });
    expect(cpPub.status).toBe(201);
    const cpRouteId = (await jsonOf(cpPub)).route.routeId as string;

    // 1. Unauthenticated caller MUST receive 401 PASSENGER_AUTH_REQUIRED on ALL 3 public booking endpoints
    const unauthQuote = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: drvId,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: futureStart,
      }),
    });
    expect(unauthQuote.status).toBe(401);
    expect((await jsonOf(unauthQuote)).code).toBe("PASSENGER_AUTH_REQUIRED");

    const unauthOpen = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Guest",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: futureStart,
        minPriceCents: 3000,
        maxPriceCents: 5000,
      }),
    });
    expect(unauthOpen.status).toBe(401);

    const unauthCarpool = await fetch(`${gw.url}/api/public/carpool/routes/${cpRouteId}/reserve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Guest Carpool",
        seatsRequested: 1,
        pickupPointId: "pt_sp",
        dropoffPointId: "pt_cp",
      }),
    });
    expect(unauthCarpool.status).toBe(401);
    expect((await jsonOf(unauthCarpool)).code).toBe("PASSENGER_AUTH_REQUIRED");

    // 2. Sign in Passenger A via Google OAuth + Google Drive (1-click)
    const googlePaxCookie = await loginGooglePassengerWithDrive(gw, googleMock, {
      sub: "google-sub-ana-01",
      email: "ana.google@example.com",
      name: "Ana Google",
      includeDrive: true,
    });

    const meBefore = await jsonOf(
      await fetch(`${gw.url}/api/passenger/auth/me`, { headers: { Cookie: googlePaxCookie } }),
    );
    expect(meBefore.authenticated).toBe(true);
    expect(meBefore.passenger.authProvider).toBe("google");
    expect(meBefore.googleDriveConnected).toBe(true);
    expect(meBefore.profileStats.totalRequestedRides).toBe(0);

    // 3. Sign in Passenger B via Email + Password (both auth methods work!)
    const emailCreated = gw.auth.createPassengerAccount({
      email: "bruno.email@example.com",
      password: "PasswordSeguro123!",
      displayName: "Bruno Email",
      autoVerify: true,
    });
    expect(emailCreated.ok).toBe(true);
    const emailLoginRes = await fetch(`${gw.url}/api/passenger/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "bruno.email@example.com", password: "PasswordSeguro123!" }),
    });
    expect(emailLoginRes.status).toBe(200);
    const emailPaxCookie = extractCookie(emailLoginRes, "openride_pax_session")!;

    // Reserve carpool seat with verified Email passenger -> 201!
    const cpReserve = await fetch(`${gw.url}/api/public/carpool/routes/${cpRouteId}/reserve`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: emailPaxCookie },
      body: JSON.stringify({
        passengerName: "Bruno Email",
        seatsRequested: 1,
        pickupPointId: "pt_sp",
        dropoffPointId: "pt_cp",
      }),
    });
    expect(cpReserve.status).toBe(201);

    // 4. Google Passenger creates an open request, driver accepts, completes ride, and submits anonymous recommendation
    const openRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: googlePaxCookie },
      body: JSON.stringify({
        passengerName: "Ana Google",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: futureStart,
        minPriceCents: 3000,
        maxPriceCents: 6000,
        notes: "Com mala de mão",
      }),
    });
    expect(openRes.status).toBe(201);
    const openReqId = (await jsonOf(openRes)).request.requestId as string;

    // Driver sees verified Google passenger profile on open board (ZERO email/raw ID leaked!)
    const boardRes = await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: drvCookie } });
    const boardJson = await jsonOf(boardRes);
    const reqItem = boardJson.openRequests.find((x: { requestId: string }) => x.requestId === openReqId);
    expect(reqItem).toBeTruthy();
    expect(reqItem.passengerId).toMatch(/^anon_/);
    expect(JSON.stringify(reqItem)).not.toContain("ana.google@example.com");
    expect(reqItem.passengerProfile.verifiedAccount).toBe(true);
    expect(reqItem.passengerProfile.authProvider).toBe("google");
    expect(reqItem.passengerProfile.totalRequestedRides).toBe(1);

    // Driver accepts -> gets bookingId; Passenger recovers boarding PIN via cookie-authenticated GET /api/passenger/rides (ZERO ?token= needed!)
    const acceptRes = await fetch(`${gw.url}/api/me/open-requests/${openReqId}/accept`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ acceptedFareCents: 4500 }),
    });
    expect(acceptRes.status).toBe(200);
    const bookingId = (await jsonOf(acceptRes)).bookingId as string;

    const myRidesRes = await fetch(`${gw.url}/api/passenger/rides`, {
      headers: { Cookie: googlePaxCookie },
    });
    expect(myRidesRes.status).toBe(200);
    const myRides = await jsonOf(myRidesRes);
    expect(myRides.bookings.length).toBe(1);
    const pin = myRides.bookings[0].tracking.boardingPin as string;
    expect(pin).toMatch(/^\d{4}$/);

    // Complete ride cleanly through lifecycle using boarding PIN
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drvCookie },
          body: JSON.stringify({ status: "EN_ROUTE_PICKUP", lat: -23.56, lng: -46.65 }),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drvCookie },
          body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: pin, lat: -23.5614, lng: -46.6559 }),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${bookingId}/complete`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drvCookie },
          body: JSON.stringify({}),
        })
      ).status,
    ).toBe(200);

    // Both parties submit anonymous recommendations -> MUST remain hidden (including in LGPD export!) until admin approves!
    const recRes = await fetch(`${gw.url}/api/me/bookings/${bookingId}/recommendation`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ rating: 5, comment: "Passageira pontual, educada e super tranquila." }),
    });
    expect(recRes.status).toBe(201);
    const recJson = await jsonOf(recRes);
    expect(recJson.status).toBe("PENDING");
    const recId = recJson.recommendationId as string;

    const paxRecRes = await fetch(
      `${gw.url}/api/public/bookings/${encodeURIComponent(drvId)}/${encodeURIComponent(bookingId)}/recommendation`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: googlePaxCookie },
        body: JSON.stringify({ rating: 5, comment: "Motorista excelente, carro limpo e pontual." }),
      },
    );
    expect(paxRecRes.status).toBe(201);
    const paxRecJson = await jsonOf(paxRecRes);
    expect(paxRecJson.status).toBe("PENDING");
    const paxRecId = paxRecJson.recommendationId as string;

    // Before admin approval: ZERO published recommendations on BOTH passenger and driver, AND zero leak in LGPD export!
    const meBeforeApproval = await jsonOf(
      await fetch(`${gw.url}/api/passenger/auth/me`, { headers: { Cookie: googlePaxCookie } }),
    );
    expect(meBeforeApproval.anonymousRecommendations).toHaveLength(0);
    const drvRecsBeforeApproval = await jsonOf(
      await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(drvId)}/recommendations`),
    );
    expect(drvRecsBeforeApproval.recommendations).toHaveLength(0);
    const paxExportBefore = await jsonOf(
      await fetch(`${gw.url}/api/passenger/privacy/export`, { headers: { Cookie: googlePaxCookie } }),
    );
    expect(
      paxExportBefore.recommendations.some(
        (r: { comment?: string }) => r.comment?.includes("Passageira pontual"),
      ),
    ).toBe(false);
    const drvExportBefore = await jsonOf(
      await fetch(`${gw.url}/api/me/privacy/export`, { headers: { Cookie: drvCookie } }),
    );
    expect(
      drvExportBefore.recommendations.some(
        (r: { comment?: string }) => r.comment?.includes("Motorista excelente"),
      ),
    ).toBe(false);

    // Admin reviews & approves both recommendations
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-reviewer-secret-2026" }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = extractCookie(revLogin, "openride_reviewer_session")!;
    expect(
      (
        await fetch(`${gw.url}/api/admin/recommendations/${recId}/decision`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: revCookie },
          body: JSON.stringify({ decision: "APPROVED" }),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await fetch(`${gw.url}/api/admin/recommendations/${paxRecId}/decision`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: revCookie },
          body: JSON.stringify({ decision: "APPROVED" }),
        })
      ).status,
    ).toBe(200);

    // After approval: visible strictly anonymously on BOTH passenger & driver (and anonymized in LGPD exports too!)
    const meAfter = await jsonOf(
      await fetch(`${gw.url}/api/passenger/auth/me`, { headers: { Cookie: googlePaxCookie } }),
    );
    expect(meAfter.profileStats.totalRequestedRides).toBe(1);
    expect(meAfter.profileStats.completedRidesCount).toBe(1);
    expect(meAfter.profileStats.approvedRatingAvg).toBe(5);
    expect(meAfter.anonymousRecommendations.length).toBe(1);
    expect(meAfter.anonymousRecommendations[0].authorLabel).toContain("Motorista anônimo");
    expect(meAfter.anonymousRecommendations[0].comment).toContain("Passageira pontual");
    expect(meAfter.anonymousRecommendations[0].driverId).toBeUndefined();
    expect(meAfter.anonymousRecommendations[0].bookingId).toBeUndefined();

    const drvRecsAfter = await jsonOf(
      await fetch(`${gw.url}/api/public/drivers/${encodeURIComponent(drvId)}/recommendations`),
    );
    expect(drvRecsAfter.recommendations).toHaveLength(1);
    expect(drvRecsAfter.recommendations[0].authorLabel).toContain("Passageiro anônimo");
    expect(drvRecsAfter.recommendations[0].comment).toContain("Motorista excelente");
    expect(drvRecsAfter.recommendations[0].passengerHash).toBeUndefined();
    expect(drvRecsAfter.recommendations[0].bookingId).toBeUndefined();

    const paxExportAfter = await jsonOf(
      await fetch(`${gw.url}/api/passenger/privacy/export`, { headers: { Cookie: googlePaxCookie } }),
    );
    const receivedByPax = paxExportAfter.recommendations.find(
      (r: { direction?: string }) => r.direction === "received_approved_anonymous",
    );
    expect(receivedByPax).toBeTruthy();
    expect(receivedByPax.bookingId).toBeUndefined();
    expect(receivedByPax.driverId).toBeUndefined();
  });

  it("Wave 21: enforces strict ride lifecycle, PIN validation, hides baseLocation in CONFIRMED (SEC-P0-3), tracks breadcrumbs/ETA/reminders/stale-GPS, read-only /track/:token & SOS", async () => {
    const googleMock = createMockGoogleOAuthAndDriveFetch();
    const nowMsRef = { value: Date.now() };
    const pushEvents: Array<{ url: string; body: string }> = [];
    const { gw, drvId, drvCookie } = await bootSecuredRealGateway({ nowMsRef, googleMock, pushEvents });

    const paxCookie = await loginGooglePassengerWithDrive(gw, googleMock, {
      sub: "google-sub-w21-pax",
      email: "monitor.pax@example.com",
      name: "Mariana Monitor",
      includeDrive: false,
    });

    const scheduledAtIso = new Date(nowMsRef.value + 25 * 60_000).toISOString(); // T+25 min (inside T-30 reminder window!)
    const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        driverId: drvId,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Av. Paulista 1578" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Aeroporto Congonhas" },
        scheduledAtIso,
      }),
    });
    expect(quoteRes.status).toBe(200);
    const quoteId = (await jsonOf(quoteRes)).response.quoteId as string;

    const confirmRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        quoteId,
        notes: "Portão azul",
        passengerContact: "+5511999990000",
      }),
    });
    expect(confirmRes.status).toBe(200);
    const confirmData = await jsonOf(confirmRes);
    const bookingId = confirmData.response.bookingId as string;
    const boardingPin = confirmData.boardingPin as string;
    const shareTrackingUrl = confirmData.shareTrackingUrl as string;
    expect(boardingPin).toMatch(/^\d{4}$/);
    expect(shareTrackingUrl).toContain("/track/");
    const shareToken = shareTrackingUrl.split("/track/")[1]!;

    // SEC-P0-3: In CONFIRMED state, driverPosition MUST NOT be exposed (no home baseLocation leak!)
    const statusConfirmedRes = await fetch(`${gw.url}/api/public/booking-status/${drvId}/${bookingId}`, {
      headers: { Cookie: paxCookie },
    });
    const statusConfirmed = await jsonOf(statusConfirmedRes);
    expect(statusConfirmedRes.status, JSON.stringify(statusConfirmed)).toBe(200);
    expect(statusConfirmed.liveStatus).toBe("CONFIRMED");
    expect(statusConfirmed.driverPosition).toBeUndefined();
    expect(statusConfirmed.boardingPin).toBe(boardingPin);

    // Driver dashboard shows decrypted direct contact & notes + passenger trust profile
    const dash = await jsonOf(
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: drvCookie } }),
    );
    expect(dash.passengerContactsByBooking[bookingId]).toBe("+5511999990000");
    expect(dash.passengerNotesByBooking[bookingId]).toBe("Portão azul");
    expect(dash.passengerProfilesByBooking[bookingId].displayName).toBe("Mariana Monitor");

    // Subscribe passenger Web Push so we verify status transitions + scheduled reminders dispatch Web Push!
    const { publicKey: subPub } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const spki = subPub.export({ type: "spki", format: "der" }) as Buffer;
    const p256dh = spki.subarray(spki.length - 65).toString("base64url");
    const authKey = crypto.randomBytes(16).toString("base64url");
    const subRes = await fetch(`${gw.url}/api/public/bookings/${drvId}/${bookingId}/push/subscribe`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        subscription: {
          endpoint: "https://fcm.googleapis.com/fcm/send/test-w21-pax",
          keys: { p256dh, auth: authKey },
        },
      }),
    });
    expect(subRes.status).toBe(201);

    // Scheduled ride monitor fires T-30 min reminder (deduplicated!)
    const tick1 = await gw.rideMonitor.runTick(nowMsRef.value);
    expect(tick1.remindersSent.some((r) => r.bookingId === bookingId && r.window === "t30")).toBe(true);
    const tick1Dup = await gw.rideMonitor.runTick(nowMsRef.value + 5_000);
    expect(tick1Dup.remindersSent.length).toBe(0);

    // SEC-P0-1: Jumping directly CONFIRMED -> COMPLETED MUST be rejected with 409 RIDE_NOT_IN_PROGRESS
    const prematureComplete = await fetch(`${gw.url}/api/me/bookings/${bookingId}/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({}),
    });
    expect(prematureComplete.status).toBe(409);
    expect((await jsonOf(prematureComplete)).code).toBe("RIDE_NOT_IN_PROGRESS");

    // Step 2: EN_ROUTE_PICKUP reveals driverPosition, computes pickup ETA, dispatches Web Push
    const pushCountBefore = pushEvents.length;
    const enRouteRes = await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ status: "EN_ROUTE_PICKUP", lat: -23.55, lng: -46.65, speedKmh: 35 }),
    });
    expect(enRouteRes.status).toBe(200);
    expect(pushEvents.length).toBeGreaterThan(pushCountBefore);

    const statusEnRoute = await jsonOf(
      await fetch(`${gw.url}/api/public/booking-status/${drvId}/${bookingId}`, {
        headers: { Cookie: paxCookie },
      }),
    );
    expect(statusEnRoute.driverPosition).toBeTruthy();
    expect(statusEnRoute.dynamicEta?.target).toBe("pickup");

    // Step 3: ARRIVED_PICKUP + block backward regression ARRIVED_PICKUP -> EN_ROUTE_PICKUP (409)
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drvCookie },
          body: JSON.stringify({ status: "ARRIVED_PICKUP", lat: -23.5614, lng: -46.6559 }),
        })
      ).status,
    ).toBe(200);

    const regressRes = await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ status: "EN_ROUTE_PICKUP" }),
    });
    expect(regressRes.status).toBe(409);
    expect((await jsonOf(regressRes)).code).toBe("INVALID_STATUS_TRANSITION");

    // Step 4: Boarding PIN validation (missing -> 422, wrong -> 422, right -> 200!)
    const missingPin = await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ status: "IN_PROGRESS" }),
    });
    expect(missingPin.status).toBe(422);
    expect((await jsonOf(missingPin)).code).toBe("BOARDING_PIN_REQUIRED");

    const wrongPin = await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: boardingPin === "9998" ? "9997" : "9998" }),
    });
    expect(wrongPin.status).toBe(422);
    expect((await jsonOf(wrongPin)).code).toBe("INVALID_BOARDING_PIN");

    const rightPin = await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({
        status: "IN_PROGRESS",
        boardingPin,
        lat: -23.5614,
        lng: -46.6559,
        speedKmh: 40,
      }),
    });
    expect(rightPin.status).toBe(200);

    // Move along route -> appends breadcrumbs + computes dropoff ETA
    nowMsRef.value += 30_000;
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${bookingId}/location`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drvCookie },
          body: JSON.stringify({ lat: -23.59, lng: -46.656, speedKmh: 45, headingDeg: 180 }),
        })
      ).status,
    ).toBe(200);

    // Read-only /track/:shareToken works without auth, shows breadcrumbs & ETA, NEVER leaks boardingPin!
    const pubTrackHtml = await fetch(`${gw.url}/track/${shareToken}`);
    expect(pubTrackHtml.status).toBe(200);
    const pubTrackApi = await fetch(`${gw.url}/api/public/track/${shareToken}`);
    expect(pubTrackApi.status).toBe(200);
    const pubTrack = (await jsonOf(pubTrackApi)).tracking;
    expect(pubTrack.liveStatus).toBe("IN_PROGRESS");
    expect(pubTrack.boardingPin).toBeUndefined();
    expect(pubTrack.shareTrackingUrl).toBeUndefined();
    expect(pubTrack.dynamicEta?.target).toBe("dropoff");
    expect(pubTrack.breadcrumbs.length).toBeGreaterThanOrEqual(2);

    // Stale GPS watchdog: advance clock by 4 minutes with no GPS update -> flags gpsStaleWarning!
    nowMsRef.value += 4 * 60_000;
    const staleTick = await gw.rideMonitor.runTick(nowMsRef.value);
    expect(staleTick.staleGpsBookings.some((b) => b.bookingId === bookingId)).toBe(true);
    const staleSnap = await jsonOf(await fetch(`${gw.url}/api/public/track/${shareToken}`));
    expect(staleSnap.tracking.gpsStaleWarning).toBe(true);

    // Complete ride -> advance clock by 35 min -> /track/:shareToken expires with 410 TRACKING_LINK_EXPIRED!
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${bookingId}/complete`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: drvCookie },
          body: JSON.stringify({}),
        })
      ).status,
    ).toBe(200);

    nowMsRef.value += 35 * 60_000;
    const expiredTrack = await fetch(`${gw.url}/api/public/track/${shareToken}`);
    expect(expiredTrack.status).toBe(410);
    expect((await jsonOf(expiredTrack)).code).toBe("TRACKING_LINK_EXPIRED");
  });

  it("Wave 22: bilateral safety recordings (audio/video/external SHA-256), magic-byte validation, cross-party 403 isolation, Google Drive upload, SOS legal hold & LGPD Art. 18 erasure", async () => {
    const googleMock = createMockGoogleOAuthAndDriveFetch();
    const nowMsRef = { value: Date.now() };
    const { gw, drvId, drvCookie } = await bootSecuredRealGateway({ nowMsRef, googleMock });

    const paxCookie = await loginGooglePassengerWithDrive(gw, googleMock, {
      sub: "google-sub-w22-pax",
      email: "safety.pax@example.com",
      name: "Clara Safety",
      includeDrive: true,
    });

    const schedIso = new Date(nowMsRef.value + 30 * 60_000).toISOString();
    const qRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({
        driverId: drvId,
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: schedIso,
      }),
    });
    const quoteId = (await jsonOf(qRes)).response.quoteId as string;
    const cRes = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({ quoteId }),
    });
    const cData = await jsonOf(cRes);
    const bookingId = cData.response.bookingId as string;
    const pin = cData.boardingPin as string;

    // Move ride to IN_PROGRESS
    await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ status: "IN_PROGRESS", boardingPin: pin }),
    });

    // 1. Passenger cannot delete account while ride is IN_PROGRESS (SEC-P1-5 -> 409!)
    const delWhileActive = await fetch(`${gw.url}/api/passenger/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({ confirmText: "EXCLUIR" }),
    });
    expect(delWhileActive.status).toBe(409);
    expect((await jsonOf(delWhileActive)).code).toBe("ACTIVE_RIDE_IN_PROGRESS");

    // 2. Passenger starts Audio safety recording -> uploads invalid HTML (415) -> uploads valid WebM to 7d AES-256-GCM vault (201)
    const startPaxRec = await fetch(`${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({ role: "passenger", mediaKind: "audio", mimeType: "audio/webm", storageMode: "local_device" }),
    });
    expect(startPaxRec.status).toBe(201);
    const paxRecId = (await jsonOf(startPaxRec)).recording.recordingId as string;

    // Fake HTML upload MUST be blocked with HTTP 415!
    const fakeHtml = await fetch(
      `${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/${paxRecId}/upload-vault`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: paxCookie },
        body: JSON.stringify({
          role: "passenger",
          dataBase64: Buffer.from("<html><script>alert(1)</script></html>").toString("base64"),
        }),
      },
    );
    expect(fakeHtml.status).toBe(415);

    const webmBuf = makeFakeWebmBuffer();
    const webmSha = crypto.createHash("sha256").update(webmBuf).digest("hex");
    const uploadVault = await fetch(
      `${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/${paxRecId}/upload-vault`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: paxCookie },
        body: JSON.stringify({
          role: "passenger",
          dataBase64: webmBuf.toString("base64"),
          durationSec: 42,
        }),
      },
    );
    expect(uploadVault.status).toBe(201);
    const uploadedRec = (await jsonOf(uploadVault)).recording;
    expect(uploadedRec.manifestSha256).toBe(webmSha);
    expect(uploadedRec.hasVaultCopy).toBe(true);

    // 3. Strict cross-party isolation: Driver gets 403 trying to download or delete Passenger's recording!
    const drvStealDownload = await fetch(
      `${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/${paxRecId}/download?role=driver`,
      { headers: { Cookie: drvCookie } },
    );
    expect(drvStealDownload.status).toBe(403);

    const drvList = await jsonOf(
      await fetch(`${gw.url}/api/bookings/${drvId}/${bookingId}/recordings?role=driver`, {
        headers: { Cookie: drvCookie },
      }),
    );
    expect(drvList.recordings).toEqual([]);
    expect(drvList.recordingStatus.totalRecordingsByPassenger).toBe(1);

    // Owner (Passenger) downloads decrypted bytes cleanly with CSP sandbox header
    const paxDownload = await fetch(
      `${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/${paxRecId}/download?role=passenger`,
      { headers: { Cookie: paxCookie } },
    );
    expect(paxDownload.status).toBe(200);
    expect(paxDownload.headers.get("content-security-policy")).toContain("sandbox");
    const dlBuf = Buffer.from(await paxDownload.arrayBuffer());
    expect(dlBuf.equals(webmBuf)).toBe(true);

    // 4. Passenger uploads safety recording directly to their OWN Google Drive ("OpenRide Seguranca" folder)!
    const driveUp = await fetch(
      `${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/${paxRecId}/upload-drive`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: paxCookie },
        body: JSON.stringify({ role: "passenger" }),
      },
    );
    expect(driveUp.status).toBe(201);
    const driveUpData = await jsonOf(driveUp);
    expect(driveUpData.driveFileId).toBe("drive_file_1");
    expect(driveUpData.driveWebUrl).toContain("drive.google.com");
    expect(googleMock.getFolderCreatedCount()).toBe(1);
    expect(googleMock.driveUploads[0]?.folderId).toBe("drive_folder_openride_01");

    // 5. Driver seals an external dashcam file (SHA-256 only) AND records/uploads Video MP4 to vault
    const startDash = await fetch(`${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ role: "driver", mediaKind: "external", mimeType: "video/mp4", storageMode: "external_seal" }),
    });
    expect(startDash.status).toBe(201);
    const dashId = (await jsonOf(startDash)).recording.recordingId as string;
    const dashSha = crypto.createHash("sha256").update("dashcam-clip-2026").digest("hex");
    const sealDash = await fetch(
      `${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/${dashId}/seal`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({
          role: "driver",
          manifestSha256: dashSha,
          byteSize: 12_345_678,
          storageMode: "external_seal",
        }),
      },
    );
    expect(sealDash.status).toBe(200);

    const startDrvVid = await fetch(`${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({ role: "driver", mediaKind: "video", mimeType: "video/mp4", storageMode: "local_device" }),
    });
    const drvVidId = (await jsonOf(startDrvVid)).recording.recordingId as string;
    const drvVidUp = await fetch(
      `${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/${drvVidId}/upload-vault`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: drvCookie },
        body: JSON.stringify({ role: "driver", dataBase64: makeFakeMp4Buffer().toString("base64"), durationSec: 18 }),
      },
    );
    expect(drvVidUp.status).toBe(201);

    // 6. Trigger SOS -> locks legalHold=true on all booking recordings -> prevents deletion & 7-day auto-purge!
    const sosRes = await fetch(`${gw.url}/api/public/bookings/${drvId}/${bookingId}/sos`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({ lat: -23.58, lng: -46.65 }),
    });
    expect(sosRes.status).toBe(201);
    expect((await jsonOf(sosRes)).lockedRecordingsCount).toBeGreaterThanOrEqual(2);

    const delUnderHold = await fetch(
      `${gw.url}/api/bookings/${drvId}/${bookingId}/recordings/${paxRecId}?role=passenger`,
      { method: "DELETE", headers: { Cookie: paxCookie } },
    );
    expect(delUnderHold.status).toBe(409);
    expect((await jsonOf(delUnderHold)).code).toBe("LEGAL_HOLD_ACTIVE");

    // Even if 10 days pass, purgeExpiredFiles with protectedIds MUST keep legal-hold vault files intact!
    const protectedIds = gw.multiplexer.sharedLedger.listLegalHoldVaultFileIds();
    expect(protectedIds.size).toBeGreaterThanOrEqual(2);
    const purgedProtected = gw.safetyVault.purgeExpiredFiles(
      7 * 24 * 3_600_000,
      Date.now() + 10 * 24 * 3_600_000,
      protectedIds,
    );
    expect(purgedProtected.length).toBe(0);

    // 7. Complete ride, check LGPD Art. 18 export (zero raw Drive refresh token!) & erase account
    await fetch(`${gw.url}/api/me/bookings/${bookingId}/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: drvCookie },
      body: JSON.stringify({}),
    });

    const expRes = await fetch(`${gw.url}/api/passenger/privacy/export`, {
      headers: { Cookie: paxCookie },
    });
    expect(expRes.status).toBe(200);
    const expText = await expRes.text();
    const expData = JSON.parse(expText);
    expect(expData.account.googleDriveConnected).toBe(true);
    expect(expData.directBookings.length).toBe(1);
    expect(expData.safetyRecordings.length).toBe(1);
    expect(expText).not.toContain("mock_drive_refresh_token_secret");

    const delAfterComplete = await fetch(`${gw.url}/api/passenger/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: paxCookie },
      body: JSON.stringify({ confirmText: "EXCLUIR" }),
    });
    expect(delAfterComplete.status).toBe(200);
    const receipt = (await jsonOf(delAfterComplete)).erasureReceipt;
    expect(receipt.verifiedZeroAccount).toBe(true);
  });
});
