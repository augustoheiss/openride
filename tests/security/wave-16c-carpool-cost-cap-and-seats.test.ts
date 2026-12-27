import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { evaluateCarpoolCostCap } from "@openride/protocol";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";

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

const TINY_PNG_B64 = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
  0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
]).toString("base64");

describe("Wave 16C — Carona Solidária Estilo BlaBlaCar (Teto Legal Não-Lucrativo, Corredor H3, Pontos Fixos & Concorrência de Vagas)", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("enforces deterministic 0-token non-profit cost-share ceiling and Zero-PII on waypoints", () => {
    const waypoints = [
      {
        pointId: "pt-cwb",
        label: "Posto Rodoviária Curitiba",
        lat: -25.4372,
        lng: -49.2571,
        kind: "pickup" as const,
        offsetMinutesFromDeparture: 0,
      },
      {
        pointId: "pt-joi",
        label: "Terminal Central Joinville",
        lat: -26.3044,
        lng: -48.8487,
        kind: "dropoff" as const,
        offsetMinutesFromDeparture: 110,
      },
    ];

    // 130 km * R$0.95 + R$15.00 tolls = R$138.50 / 4 occupants (3 seats + driver) = R$34.62 max/seat
    const greedy = evaluateCarpoolCostCap({
      originCity: "Curitiba",
      originState: "PR",
      destinationCity: "Joinville",
      destinationState: "SC",
      departureAtIso: "2026-12-26T21:00:00.000Z",
      estimatedDistanceKm: 130,
      estimatedDurationMin: 110,
      estimatedTollsCents: 1500,
      seatsTotal: 3,
      costSharePerSeatCents: 8000, // R$ 80.00 -> illegal profit!
      waypoints,
      fuelCentsPerKm: 95,
    });
    expect(greedy.approved).toBe(false);
    expect(greedy.llmTokensUsed).toBe(0);
    expect(greedy.maxAllowedSeatCents).toBe(3462);
    expect(greedy.violations[0]!.code).toBe("CARPOOL_COST_CAP_EXCEEDED");

    const fair = evaluateCarpoolCostCap({
      originCity: "Curitiba",
      originState: "PR",
      destinationCity: "Joinville",
      destinationState: "SC",
      departureAtIso: "2026-12-26T21:00:00.000Z",
      estimatedDistanceKm: 130,
      estimatedDurationMin: 110,
      estimatedTollsCents: 1500,
      seatsTotal: 3,
      costSharePerSeatCents: 3000, // R$ 30.00 -> fair cost share!
      waypoints,
      fuelCentsPerKm: 95,
    });
    expect(fair.approved).toBe(true);
    expect(fair.llmTokensUsed).toBe(0);

    // Leaked personal phone inside waypoint label MUST fail LGPD guard
    expect(() =>
      evaluateCarpoolCostCap({
        originCity: "Curitiba",
        originState: "PR",
        destinationCity: "Joinville",
        destinationState: "SC",
        departureAtIso: "2026-12-26T21:00:00.000Z",
        estimatedDistanceKm: 130,
        estimatedDurationMin: 110,
        estimatedTollsCents: 1500,
        seatsTotal: 3,
        costSharePerSeatCents: 3000,
        waypoints: [
          { ...waypoints[0]!, label: "Me chama no (41) 99911-2233" },
          waypoints[1]!,
        ],
        fuelCentsPerKm: 95,
      }),
    ).toThrow(/PII detected/i);
  });

  it("enforces non-EAR carpool KYC, EAR isolation, daily cap, H3 corridor search & atomic 10-way race on last 2 seats", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w16c-"));
    const reviewerPassword = "StrongReviewerPass!2026";
    const gw: RunningPilotGateway = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir: tmpDir,
      reviewerPassword,
      networkSecret: "w16c-network-secret-test-minimum-32-chars-ok",
      pixWebhookSecret: "w16c-pix-webhook-secret-test-minimum-32-chars",
      kycVaultKey: "w16c-kyc-vault-key-test-minimum-32-chars-ok",
      startFleetSimulator: false,
    });
    cleanups.push(async () => {
      await gw.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    // 1. Register carpooler WITHOUT EAR declaration
    const reg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "carona-cwb-joi@example.test",
        password: "StrongPassword123!",
        displayName: "Lucas Carona PR-SC",
        primaryRole: "mobility.carpool.cost_share",
        jobTitle: "Carona Solidária Curitiba-Joinville",
        city: "Curitiba",
        state: "PR",
        vehicleClass: "sedan",
        baseLocation: { lat: -25.4372, lng: -49.2571 },
        pixKey: "carona-lucas@example.com",
        hasEarDeclaration: false,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(reg.status).toBe(201);
    const carpoolCookie = extractCookie(reg, "openride_session");
    const { driver } = (await reg.json()) as {
      driver: { driverId: string; agentDid: string; primaryRole: string };
    };
    expect(driver.primaryRole).toBe("mobility.carpool.cost_share");

    // 2. Upload CNH + CRLV-e and approve WITHOUT EAR
    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      const up = await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: carpoolCookie },
        body: JSON.stringify({ kind, dataBase64: TINY_PNG_B64 }),
      });
      expect(up.status).toBe(201);
    }
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: reviewerPassword }),
    });
    const revCookie = extractCookie(revLogin, "openride_reviewer_session");
    const approve = await fetch(`${gw.url}/api/admin/verifications/${driver.driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: revCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: false,
        crlvConfirmed: true,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59.000Z",
      }),
    });
    expect(approve.status).toBe(200);

    // 3. Strict EAR isolation: non-EAR carpooler CANNOT claim a commercial mobility.passenger.private open ride!
    const paxOpen = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Passageiro Comercial",
        serviceRole: "mobility.passenger.private",
        pickup: { lat: -25.43, lng: -49.27, zoneLabel: "Centro Curitiba" },
        dropoff: { lat: -25.53, lng: -49.17, zoneLabel: "Aeroporto CWB" },
        scheduledAtIso: new Date(Date.now() + 3 * 3_600_000).toISOString(),
        minPriceCents: 4000,
        maxPriceCents: 6000,
      }),
    });
    expect(paxOpen.status).toBe(201);
    const paxOpenJson = (await paxOpen.json()) as { request: { requestId: string } };
    const illegalClaim = await fetch(
      `${gw.url}/api/me/open-requests/${paxOpenJson.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: carpoolCookie },
        body: JSON.stringify({ acceptedFareCents: 5000 }),
      },
    );
    expect(illegalClaim.status).toBe(403);
    expect(((await illegalClaim.json()) as { code: string }).code).toBe("ROLE_MISMATCH");

    // 4. Legal cost-share cap enforcement on route publication
    const depDay1 = new Date(Date.now() + 24 * 3_600_000);
    const depIso1 = new Date(Date.UTC(depDay1.getUTCFullYear(), depDay1.getUTCMonth(), depDay1.getUTCDate(), 11, 0, 0)).toISOString();
    const depIso2 = new Date(Date.UTC(depDay1.getUTCFullYear(), depDay1.getUTCMonth(), depDay1.getUTCDate(), 21, 0, 0)).toISOString();
    const depIso3 = new Date(Date.UTC(depDay1.getUTCFullYear(), depDay1.getUTCMonth(), depDay1.getUTCDate(), 23, 0, 0)).toISOString();

    const waypoints = [
      {
        pointId: "pt-cwb",
        label: "Posto Rodoviária Curitiba",
        lat: -25.4372,
        lng: -49.2571,
        kind: "pickup" as const,
        offsetMinutesFromDeparture: 0,
      },
      {
        pointId: "pt-garuva",
        label: "Trevo Garuva BR-101",
        lat: -26.0267,
        lng: -48.855,
        kind: "both" as const,
        offsetMinutesFromDeparture: 75,
      },
      {
        pointId: "pt-joi",
        label: "Terminal Central Joinville",
        lat: -26.3044,
        lng: -48.8487,
        kind: "dropoff" as const,
        offsetMinutesFromDeparture: 110,
      },
    ];

    const greedyRoute = await fetch(`${gw.url}/api/me/carpool/routes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: carpoolCookie },
      body: JSON.stringify({
        originCity: "Curitiba",
        originState: "PR",
        destinationCity: "Joinville",
        destinationState: "SC",
        departureAtIso: depIso1,
        estimatedDistanceKm: 130,
        estimatedDurationMin: 110,
        estimatedTollsCents: 1500,
        seatsTotal: 2,
        costSharePerSeatCents: 9500, // R$ 95/seat exceeds cap!
        waypoints,
      }),
    });
    expect(greedyRoute.status).toBe(422);
    expect(((await greedyRoute.json()) as { code: string }).code).toBe("CARPOOL_COST_CAP_EXCEEDED");

    // 5. Publish 2 valid routes on the same day (ida + volta), 3rd blocked by daily legal cap (429)!
    const pub1 = await fetch(`${gw.url}/api/me/carpool/routes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: carpoolCookie },
      body: JSON.stringify({
        originCity: "Curitiba",
        originState: "PR",
        destinationCity: "Joinville",
        destinationState: "SC",
        departureAtIso: depIso1,
        estimatedDistanceKm: 130,
        estimatedDurationMin: 110,
        estimatedTollsCents: 1500,
        seatsTotal: 2,
        costSharePerSeatCents: 3500, // R$ 35 <= R$ 46.16 cap (13850 / 3)
        waypoints,
      }),
    });
    expect(pub1.status).toBe(201);
    const { route: route1 } = (await pub1.json()) as {
      route: { routeId: string; seatsAvailable: number; corridorH3: string[] };
    };
    expect(route1.seatsAvailable).toBe(2);
    expect(route1.corridorH3.length).toBeGreaterThan(3);

    const pub2 = await fetch(`${gw.url}/api/me/carpool/routes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: carpoolCookie },
      body: JSON.stringify({
        originCity: "Joinville",
        originState: "SC",
        destinationCity: "Curitiba",
        destinationState: "PR",
        departureAtIso: depIso2,
        estimatedDistanceKm: 130,
        estimatedDurationMin: 110,
        estimatedTollsCents: 1500,
        seatsTotal: 2,
        costSharePerSeatCents: 3500,
        waypoints: [
          { ...waypoints[2]!, kind: "pickup" },
          { ...waypoints[0]!, kind: "dropoff" },
        ],
      }),
    });
    expect(pub2.status).toBe(201);

    const pub3Blocked = await fetch(`${gw.url}/api/me/carpool/routes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: carpoolCookie },
      body: JSON.stringify({
        originCity: "Curitiba",
        originState: "PR",
        destinationCity: "Joinville",
        destinationState: "SC",
        departureAtIso: depIso3,
        estimatedDistanceKm: 130,
        estimatedDurationMin: 110,
        estimatedTollsCents: 1500,
        seatsTotal: 2,
        costSharePerSeatCents: 3500,
        waypoints,
      }),
    });
    expect(pub3Blocked.status).toBe(429);
    expect(((await pub3Blocked.json()) as { code: string }).code).toBe("CARPOOL_DAILY_CAP_EXCEEDED");

    // 6. H3 Corridor Discovery matches intermediate Garuva -> Joinville along the Curitiba-Joinville route!
    const searchRes = await fetch(
      `${gw.url}/api/public/carpool/routes?originLat=-26.0267&originLng=-48.855&destLat=-26.3044&destLng=-48.8487&minSeats=1`,
    );
    expect(searchRes.status).toBe(200);
    const searchJson = (await searchRes.json()) as {
      routes: Array<{ routeId: string; agentDid: string; pricingMode: string }>;
    };
    expect(searchJson.routes.some((r) => r.routeId === route1.routeId)).toBe(true);
    const hit = searchJson.routes.find((r) => r.routeId === route1.routeId)!;
    expect(hit.agentDid).toBe(driver.agentDid);
    expect(hit.pricingMode).toBe("cost_share_capped");

    // 7. Invalid waypoint (reverse order) MUST fail with 400 INVALID_WAYPOINT
    const badWp = await fetch(`${gw.url}/api/public/carpool/routes/${route1.routeId}/reserve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Passageiro Invertido",
        seatsRequested: 1,
        pickupPointId: "pt-joi",
        dropoffPointId: "pt-cwb",
        idempotencyKey: "idem-bad-wp",
      }),
    });
    expect(badWp.status).toBe(400);
    expect(((await badWp.json()) as { code: string }).code).toBe("INVALID_WAYPOINT");

    // 8. Atomic seat concurrency: 10 passengers race for the 2 seats -> EXACTLY 2 win, 8 get 409 SEATS_EXHAUSTED!
    const racers = Array.from({ length: 10 }, (_, idx) =>
      fetch(`${gw.url}/api/public/carpool/routes/${route1.routeId}/reserve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerName: `Caroneiro ${idx + 1}`,
          seatsRequested: 1,
          pickupPointId: "pt-cwb",
          dropoffPointId: "pt-joi",
          idempotencyKey: `idem-race-seat-${idx + 1}`,
        }),
      }).then(async (r) => ({ status: r.status, body: await r.json() })),
    );
    const results = await Promise.all(racers);
    const winners = results.filter((r) => r.status === 201);
    const losers = results.filter((r) => r.status === 409);
    expect(winners.length).toBe(2);
    expect(losers.length).toBe(8);
    for (const w of winners) {
      const b = (w.body as { booking: { platformFeeCents: number; totalCostShareCents: number; pixPayload?: string } })
        .booking;
      expect(b.platformFeeCents).toBe(0);
      expect(b.totalCostShareCents).toBe(3500);
      expect(b.pixPayload?.toLowerCase()).toContain("br.gov.bcb.pix");
    }

    // 9. Idempotent replay of a winning key returns 200 without double-charging!
    const winnerKey = (winners[0]!.body as { booking: { idempotencyKey: string; bookingId: string } }).booking;
    const replay = await fetch(`${gw.url}/api/public/carpool/routes/${route1.routeId}/reserve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Replay Check",
        seatsRequested: 1,
        pickupPointId: "pt-cwb",
        dropoffPointId: "pt-joi",
        idempotencyKey: winnerKey.idempotencyKey,
      }),
    });
    expect(replay.status).toBe(200);
    const replayJson = (await replay.json()) as { idempotentReplay: boolean; booking: { bookingId: string } };
    expect(replayJson.idempotentReplay).toBe(true);
    expect(replayJson.booking.bookingId).toBe(winnerKey.bookingId);
  });
});
