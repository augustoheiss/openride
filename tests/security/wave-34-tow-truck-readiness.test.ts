import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  DEFAULT_CANCELLATION_POLICY,
  calculateCancellationRefund,
  checkTowTruckCapabilityMatch,
  evaluateTowTruckPolicy,
  type DriverPolicy,
} from "@openride/protocol";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function cookiePair(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

function makeStripeSig(rawBody: string, secret: string, tsSec: number): string {
  const sig = crypto
    .createHmac("sha256", secret)
    .update(`${tsSec}.${rawBody}`, "utf-8")
    .digest("hex");
  return `t=${tsSec},v1=${sig}`;
}

const FAKE_PDF_B64 = Buffer.from(
  "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n",
  "utf-8",
).toString("base64");

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 34 — Guincho 24h End-to-End Readiness, Out-of-Area Handoff, En-Route Cancellation & Tow Board Filtering", () => {
  it("W34-1: evaluateTowTruckPolicy computes extraWaitMinutes + estimatedTollsCents + floorAdjustmentCents deterministically with 0 LLM tokens", () => {
    const policy = {
      driverId: "drv-tow-unit",
      displayName: "Guincho Sintetico Unit",
      vehicleClass: "van",
      serviceArea: { city: "São Paulo", state: "SP", coverageZones: ["São Paulo"] },
      baseLocation: { lat: -23.5614, lng: -46.6559 },
      baseFareCents: 1000,
      pricePerKmCents: 800,
      pricePerMinCents: 50,
      minFareCents: 18_000,
      operatingCostPerKmCents: 220,
      minNetPerKmCents: 300,
      extraWaitPerMinCents: 150, // R$ 1,50/min = R$ 90/h
      maxDeadheadKm: 30,
      quoteTtlSeconds: 180,
      holdTtlSeconds: 180,
      maxActiveHoldsPerPassenger: 1,
      avoidZones: [],
      timezone: "America/Sao_Paulo",
      workingHours: [],
      trustedPeers: [],
      handoff: { enabled: true, maxHops: 2, timeoutMs: 3000, maxFanOut: 3 },
      compliance: {
        hasEarDeclaration: false,
        hasAppInsuranceDeclaration: false,
        verificationLevel: "kyc_verified",
      },
      primaryRole: "roadside.tow_truck",
      serviceRoles: ["roadside.tow_truck"],
      capabilities: {
        "roadside.tow_truck": {
          towBedType: "flatbed_plataforma",
          maxVehicleWeightKg: 3500,
          maxGarageHeightCm: 240,
          hasWheelSkates: true,
          hasWinch: true,
          operates24h: true,
          calloutBaseCents: 15_000,
          deadheadPerKmCents: 500,
          wheelSkatesAddonCents: 9_000,
          winchAddonCents: 11_000,
          nightEmergencyAddonCents: 6_000,
          undergroundGarageAddonCents: 7_500,
        },
      },
    } as unknown as DriverPolicy;

    const res = evaluateTowTruckPolicy(
      {
        targetVehicleType: "suv_4x4",
        targetVehicleWeightKg: 2300,
        wheelsLocked: true,
        needsWinch: true,
        inUndergroundGarage: true,
        garageHeightCm: 260,
        isNightEmergency: true,
        extraWaitMinutes: 40, // 40 * 150 = 6000
        estimatedTollsCents: 1450, // R$ 14,50
        pickupZone: "Paulista",
        dropoffZone: "Congonhas",
        tripKm: 10, // 10 * 800 = 8000
        deadheadKm: 4, // 4 * 500 = 2000
        referralCreditCents: 0,
      },
      policy,
    );

    expect(res.approved).toBe(true);
    expect(res.llmTokensUsed).toBe(0);
    expect(res.breakdown.calloutBaseCents).toBe(15_000);
    expect(res.breakdown.deadheadFeeCents).toBe(2_000);
    expect(res.breakdown.loadedDistanceFeeCents).toBe(8_000);
    expect(res.breakdown.wheelSkatesAddonCents).toBe(9_000);
    expect(res.breakdown.winchAddonCents).toBe(11_000);
    expect(res.breakdown.nightEmergencyAddonCents).toBe(6_000);
    expect(res.breakdown.undergroundGarageAddonCents).toBe(7_500);
    expect(res.breakdown.extraWaitFeeCents).toBe(6_000);
    expect(res.breakdown.tollsFeeCents).toBe(1_450);
    expect(res.breakdown.fareCents).toBe(65_950);
    expect(res.breakdown.floorAdjustmentCents).toBe(0);

    // Physical compatibility helper checks
    expect(
      checkTowTruckCapabilityMatch(policy.capabilities!["roadside.tow_truck"] as Record<string, unknown>, {
        targetVehicleWeightKg: 8000,
      }).compatible,
    ).toBe(false);
    expect(
      checkTowTruckCapabilityMatch(policy.capabilities!["roadside.tow_truck"] as Record<string, unknown>, {
        garageHeightCm: 190,
      }).compatible,
    ).toBe(false);
    expect(
      checkTowTruckCapabilityMatch(policy.capabilities!["roadside.tow_truck"] as Record<string, unknown>, {
        targetVehicleWeightKg: 2000,
        garageHeightCm: 250,
        wheelsLocked: true,
        needsWinch: true,
      }).compatible,
    ).toBe(true);
  });

  it("W34-2: cancellation with driverEnRoute=true bypasses free grace/advance windows and applies LATE_PASSENGER_CANCELLATION", () => {
    const res = calculateCancellationRefund({
      actor: "passenger",
      fareCents: 20_000,
      bookedAtIso: "2026-12-30T10:00:00Z",
      scheduledAtIso: "2026-12-30T15:00:00Z", // 5h ahead!
      estimatedEndAtIso: "2026-12-30T16:00:00Z",
      cancelledAtIso: "2026-12-30T10:02:00Z", // inside 5-min grace window!
      rideStatus: "CONFIRMED",
      driverEnRoute: true,
      policy: DEFAULT_CANCELLATION_POLICY,
    });

    expect(res.allowed).toBe(true);
    if (!res.allowed) return;
    expect(res.ruleApplied).toBe("LATE_PASSENGER_CANCELLATION");
    expect(res.refundPercent).toBe(80);
    expect(res.retainedCents).toBe(4_000);
    expect(res.refundCents).toBe(16_000);
  });

  it("W34-3 E2E: full tow truck custom addons, pricingBreakdown, out-of-area & capability handoff, open board physical filtering, and BYOK en-route retention", async () => {
    const dataDir = makeTempDir("openride-w34-e2e-");
    const gw = await startPilotGateway({
      mode: "real",
      port: 0,
      dataDir,
      requireKyc: true,
      requirePassengerAuth: false,
      strictRideLifecycle: true,
      allowByokSimulator: true,
      networkSecret: "w34-network-secret-minimum-32-chars-01234567",
      pixWebhookSecret: "w34-pix-webhook-secret-minimum-32-chars-0123",
      reviewerPassword: "StrongReviewerW34!2026",
      kycVaultKey: "w34-kyc-vault-secret-minimum-32-chars-987654",
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // Reviewer login
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "StrongReviewerW34!2026" }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = cookiePair(revLogin.headers.get("set-cookie"));

    const spBase = { lat: -23.5614, lng: -46.6559 };
    const spDrop = { lat: -23.6261, lng: -46.6564 };
    const curitibaBase = { lat: -25.4284, lng: -49.2733 };
    const curitibaDrop = { lat: -25.4684, lng: -49.2933 };

    // 1. Register Tow A (light 3500kg, SP, custom addons) WITHOUT EAR
    const regA = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        primaryRole: "roadside.tow_truck",
        jobTitle: "Guincho Plataforma SP",
        towTruckCapabilities: {
          towBedType: "flatbed_plataforma",
          maxVehicleWeightKg: 3500,
          maxGarageHeightCm: 240,
          hasWheelSkates: true,
          hasWinch: true,
          calloutBaseCents: 16_000,
          deadheadPerKmCents: 600,
          wheelSkatesAddonCents: 9_000,
          winchAddonCents: 12_000,
          nightEmergencyAddonCents: 5_500,
          undergroundGarageAddonCents: 8_500,
          operates24h: true,
        },
        displayName: "Guincho Alfa SP",
        email: "tow-a-w34@example.com",
        password: "StrongPasswordW34!",
        city: "São Paulo",
        state: "SP",
        vehicleClass: "van",
        baseLocation: spBase,
        coverageZones: ["São Paulo"],
        pricePerKmCents: 850,
        minFareCents: 18_000,
        operatingCostPerKmCents: 220,
        minNetPerKmCents: 300,
        pixKey: "tow-a-w34@example.com",
        vehicleModel: "Plataforma Express 3500",
        vehicleColor: "Branco",
        vehiclePlate: "ABC1D23",
        hasEarDeclaration: false,
        hasAppInsuranceDeclaration: false,
        termsAccepted: true,
      }),
    });
    expect(regA.status).toBe(201);
    const cookieA = cookiePair(regA.headers.get("set-cookie"));
    const idA = ((await regA.json()) as { driver: { driverId: string } }).driver.driverId;

    // 2. Register Tow B (heavy 12000kg, Curitiba) WITHOUT EAR
    const regB = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        primaryRole: "roadside.tow_truck",
        jobTitle: "Guincho Pesado PR",
        towTruckCapabilities: {
          towBedType: "heavy_lanca",
          maxVehicleWeightKg: 12000,
          maxGarageHeightCm: 260,
          hasWheelSkates: true,
          hasWinch: true,
          calloutBaseCents: 22_000,
          deadheadPerKmCents: 700,
          operates24h: true,
        },
        displayName: "Guincho Beta PR",
        email: "tow-b-w34@example.com",
        password: "StrongPasswordW34!",
        city: "Curitiba",
        state: "PR",
        vehicleClass: "van",
        baseLocation: curitibaBase,
        coverageZones: ["Curitiba"],
        pricePerKmCents: 1000,
        minFareCents: 25_000,
        operatingCostPerKmCents: 280,
        minNetPerKmCents: 350,
        pixKey: "tow-b-w34@example.com",
        vehicleModel: "Caminhao Lanca 12T",
        vehicleColor: "Azul",
        vehiclePlate: "XYZ9K88",
        hasEarDeclaration: false,
        hasAppInsuranceDeclaration: false,
        termsAccepted: true,
      }),
    });
    expect(regB.status).toBe(201);
    const cookieB = cookiePair(regB.headers.get("set-cookie"));
    const idB = ((await regB.json()) as { driver: { driverId: string } }).driver.driverId;

    // Upload KYC & approve both WITHOUT EAR
    for (const [id, cookie] of [
      [idA, cookieA],
      [idB, cookieB],
    ] as const) {
      await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ kind: "cnh_ear", dataBase64: FAKE_PDF_B64 }),
      });
      await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ kind: "vehicle_crlv", dataBase64: FAKE_PDF_B64 }),
      });
      const dec = await fetch(`${gw.url}/api/admin/verifications/${encodeURIComponent(id)}/decision`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({
          decision: "APPROVED",
          earConfirmed: false,
          crlvConfirmed: true,
          cnhCategory: "D",
          cnhExpiresAtIso: "2030-06-01T00:00:00Z",
          crlvExerciseYear: 2026,
        }),
      });
      expect(dec.status).toBe(200);
    }

    // Verify dashboard exposes roleCompliance.earRequired === false and peers expose jobTitle + sameCategory
    const dashA = (await (
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: cookieA } })
    ).json()) as { roleCompliance: { earRequired: boolean } };
    expect(dashA.roleCompliance.earRequired).toBe(false);

    const peersListA = (await (
      await fetch(`${gw.url}/api/me/peers`, { headers: { Cookie: cookieA } })
    ).json()) as { availablePeers: Array<{ driverId: string; jobTitle: string; sameCategory: boolean }> };
    const peerBCandidate = peersListA.availablePeers.find((p) => p.driverId === idB);
    expect(peerBCandidate?.jobTitle).toBe("Guincho Pesado PR");
    expect(peerBCandidate?.sameCategory).toBe(true);

    // Update Tow A's policy with custom extraWaitPerMinCents + maxDeadheadKm + custom addons
    const updPolA = await fetch(`${gw.url}/api/me/policy`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({
        maxDeadheadKm: 20,
        extraWaitPerMinCents: 200, // R$ 2,00/min = R$ 120/h
      }),
    });
    expect(updPolA.status).toBe(200);

    // 3. Direct quote on Tow A with full addons + wait + tolls -> returns full pricingBreakdown!
    const sched1 = new Date(Date.now() + 3 * 3_600_000).toISOString();
    const quoteA = (await (
      await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          driverId: idA,
          serviceRole: "roadside.tow_truck",
          rolePayload: {
            targetVehicleType: "suv_4x4",
            targetVehicleWeightKg: 2200,
            wheelsLocked: true,
            needsWinch: true,
            inUndergroundGarage: true,
            garageHeightCm: 250,
            isNightEmergency: true,
            extraWaitMinutes: 30, // 30 * 200 = 6000
            estimatedTollsCents: 1850, // R$ 18,50
          },
          pickup: { lat: spBase.lat, lng: spBase.lng, zoneLabel: "Paulista" },
          dropoff: { lat: spDrop.lat, lng: spDrop.lng, zoneLabel: "Congonhas" },
          scheduledAtIso: sched1,
        }),
      })
    ).json()) as {
      response: {
        kind: string;
        fareCents: number;
        pricingBreakdown?: {
          calloutBaseCents?: number;
          wheelSkatesAddonCents?: number;
          winchAddonCents?: number;
          nightEmergencyAddonCents?: number;
          undergroundGarageAddonCents?: number;
          extraWaitFeeCents?: number;
          tollsFeeCents?: number;
        };
      };
    };
    expect(quoteA.response.kind).toBe("openride.quote_offer");
    expect(quoteA.response.pricingBreakdown?.calloutBaseCents).toBe(16_000);
    expect(quoteA.response.pricingBreakdown?.wheelSkatesAddonCents).toBe(9_000);
    expect(quoteA.response.pricingBreakdown?.winchAddonCents).toBe(12_000);
    expect(quoteA.response.pricingBreakdown?.nightEmergencyAddonCents).toBe(5_500);
    expect(quoteA.response.pricingBreakdown?.undergroundGarageAddonCents).toBe(8_500);
    expect(quoteA.response.pricingBreakdown?.extraWaitFeeCents).toBe(6_000);
    expect(quoteA.response.pricingBreakdown?.tollsFeeCents).toBe(1_850);

    // 4. Add Tow B (Curitiba, heavy 12t) as trusted peer of Tow A (SP, 3.5t) -> OUT-OF-AREA handoff MUST succeed!
    const addPeer = await fetch(`${gw.url}/api/me/peers`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({ driverId: idB, referralCreditCents: 1500 }),
    });
    expect(addPeer.status).toBe(201);

    const outOfAreaQuote = (await (
      await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          driverId: idA,
          serviceRole: "roadside.tow_truck",
          rolePayload: { targetVehicleType: "pesado", targetVehicleWeightKg: 8000 },
          pickup: { lat: curitibaBase.lat, lng: curitibaBase.lng, zoneLabel: "Curitiba Centro" },
          dropoff: { lat: curitibaDrop.lat, lng: curitibaDrop.lng, zoneLabel: "Curitiba Sul" },
          scheduledAtIso: sched1,
          allowHandoff: true,
        }),
      })
    ).json()) as {
      response: {
        kind: string;
        providerDriverId: string;
        viaHandoffFromDriverId?: string;
        handoffChain?: string[];
      };
    };
    expect(outOfAreaQuote.response.kind).toBe("openride.quote_offer");
    expect(outOfAreaQuote.response.providerDriverId).toBe(idB);
    expect(outOfAreaQuote.response.viaHandoffFromDriverId).toBe(idA);
    expect(outOfAreaQuote.response.handoffChain).toEqual([idA, idB]);

    // 5. Open Request physical filtering & Tow Truck floor calculation
    const openHeavy = (await (
      await fetch(`${gw.url}/api/public/open-requests`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerName: "Oficina Teste",
          pickup: { lat: spBase.lat, lng: spBase.lng, zoneLabel: "Paulista" },
          dropoff: { lat: spDrop.lat, lng: spDrop.lng, zoneLabel: "Congonhas" },
          scheduledAtIso: sched1,
          minPriceCents: 18_000,
          maxPriceCents: 35_000,
          serviceRole: "roadside.tow_truck",
          rolePayload: {
            targetVehicleType: "pesado",
            targetVehicleWeightKg: 8000, // incompatible with Tow A (3500kg)
          },
        }),
      })
    ).json()) as { ok: boolean; request: { requestId: string } };
    expect(openHeavy.ok).toBe(true);

    const openCompatible = (await (
      await fetch(`${gw.url}/api/public/open-requests`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          passengerName: "Cliente SUV",
          pickup: { lat: spBase.lat, lng: spBase.lng, zoneLabel: "Paulista" },
          dropoff: { lat: spDrop.lat, lng: spDrop.lng, zoneLabel: "Congonhas" },
          scheduledAtIso: sched1,
          minPriceCents: 18_000,
          maxPriceCents: 50_000,
          serviceRole: "roadside.tow_truck",
          rolePayload: {
            targetVehicleType: "suv_4x4",
            targetVehicleWeightKg: 2100,
            wheelsLocked: true,
            needsWinch: true,
          },
        }),
      })
    ).json()) as { ok: boolean; request: { requestId: string } };
    expect(openCompatible.ok).toBe(true);

    const muralA = (await (
      await fetch(`${gw.url}/api/me/open-requests`, { headers: { Cookie: cookieA } })
    ).json()) as { openRequests: Array<{ requestId: string; driverMinFloorCents: number }> };
    // Heavy 8000kg request MUST NOT appear on Tow A's board!
    expect(muralA.openRequests.some((r) => r.requestId === openHeavy.request.requestId)).toBe(false);
    // Compatible SUV request MUST appear with Tow Truck floor (callout 160 + skates 90 + winch 120 + km >= 370 BRL!)
    const compItem = muralA.openRequests.find((r) => r.requestId === openCompatible.request.requestId);
    expect(compItem).toBeDefined();
    expect(compItem!.driverMinFloorCents).toBeGreaterThanOrEqual(37_000);

    // Direct accept attempt by incompatible Tow A on heavy request MUST fail with 409 CAPABILITY_MISMATCH
    const badAccept = await fetch(
      `${gw.url}/api/me/open-requests/${encodeURIComponent(openHeavy.request.requestId)}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieA },
        body: JSON.stringify({ acceptedFareCents: 25_000 }),
      },
    );
    expect(badAccept.status).toBe(409);
    const badAcceptJson = (await badAccept.json()) as { code?: string };
    expect(badAcceptJson.code).toBe("CAPABILITY_MISMATCH");

    // 6. BYOK en-route cancellation retains late fee even inside 5-min grace window!
    const whSecret = ["whsec", "w34", "byok", "placeholder"].join("_");
    const byokCfg = await fetch(`${gw.url}/api/me/payment-gateway`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({
        provider: "byok_simulator",
        enabled: true,
        secretKey: `sim_test_${"A".repeat(20)}`,
        webhookSecret: whSecret,
      }),
    });
    expect(byokCfg.status).toBe(200);

    const schedByok = new Date(Date.now() + 30 * 60_000).toISOString();
    const qByok = (await (
      await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          driverId: idA,
          serviceRole: "roadside.tow_truck",
          pickup: { lat: spBase.lat, lng: spBase.lng, zoneLabel: "Paulista" },
          dropoff: { lat: spDrop.lat, lng: spDrop.lng, zoneLabel: "Congonhas" },
          scheduledAtIso: schedByok,
        }),
      })
    ).json()) as { response: { quoteId: string; fareCents: number }; guestPassengerId: string };

    const confByok = (await (
      await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          quoteId: qByok.response.quoteId,
          passengerId: qByok.guestPassengerId,
          paymentMethod: "card_preauth_byok",
          passengerName: "Cliente BYOK EnRoute",
        }),
      })
    ).json()) as {
      response: { bookingId: string; fareCents: number; paymentSettlement: { externalPaymentId: string } };
      passengerCancelToken: string;
    };

    const whBody = JSON.stringify({
      id: `evt_w34_${crypto.randomBytes(6).toString("hex")}`,
      type: "preauth.held",
      data: {
        object: {
          id: confByok.response.paymentSettlement.externalPaymentId,
          currency: "brl",
          amount_capturable: confByok.response.fareCents,
          metadata: { openride_booking_id: confByok.response.bookingId, openride_driver_id: idA },
        },
      },
    });
    const whRes = await fetch(`${gw.url}/api/webhooks/payment/${encodeURIComponent(idA)}/byok_simulator`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "stripe-signature": makeStripeSig(whBody, whSecret, Math.floor(Date.now() / 1000)),
      },
      body: whBody,
    });
    expect(whRes.status).toBe(200);

    // Driver departs -> EN_ROUTE_PICKUP
    const enRouteRes = await fetch(
      `${gw.url}/api/me/bookings/${encodeURIComponent(confByok.response.bookingId)}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieA },
        body: JSON.stringify({ status: "EN_ROUTE_PICKUP", lat: spBase.lat, lng: spBase.lng }),
      },
    );
    expect(enRouteRes.status).toBe(200);

    // Passenger cancels immediately (<1 min after booking, normally inside 5-min grace!)
    // Because driver is EN_ROUTE_PICKUP, 20% retention MUST be captured automatically!
    const cancelRes = await fetch(`${gw.url}/api/public/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: idA,
        bookingId: confByok.response.bookingId,
        cancelToken: confByok.passengerCancelToken,
        reason: "Desistiu com guincho a caminho",
      }),
    });
    expect(cancelRes.status).toBe(200);
    const cancelJson = (await cancelRes.json()) as {
      response: { retainedAmountCents: number; refundAmountCents: number; paymentStatus: string };
    };
    const expectedRetained = Math.round(confByok.response.fareCents * 0.2);
    expect(cancelJson.response.retainedAmountCents).toBe(expectedRetained);
    expect(cancelJson.response.paymentStatus).toBe("captured");

    // 7. Static UI sanity assertions: book.js sends serviceRole/rolePayload on requestQuote & driver.html exposes tow addons + policy fields
    const bookJsSrc = fs.readFileSync(
      path.resolve("apps/pilot-gateway/public/pages/book.js"),
      "utf-8",
    );
    const reqQuoteSlice = bookJsSrc.slice(
      bookJsSrc.indexOf("async function requestQuote()"),
      bookJsSrc.indexOf("async function confirmQuote()"),
    );
    expect(reqQuoteSlice).toContain("serviceRole: effectiveServiceRole");
    expect(reqQuoteSlice).toContain("rolePayload: effectiveRolePayload");
    expect(reqQuoteSlice).toContain("pricingBreakdown");

    const driverHtmlSrc = fs.readFileSync(
      path.resolve("apps/pilot-gateway/public/driver.html"),
      "utf-8",
    );
    for (const id of [
      "meTowDeadheadPerKm",
      "meTowWheelSkatesAddon",
      "meTowWinchAddon",
      "meTowNightAddon",
      "meTowGarageAddon",
      "maxDeadheadKm",
      "extraWaitPerMin",
      "freeGraceMin",
    ]) {
      expect(driverHtmlSrc).toContain(`id="${id}"`);
    }
  });
});
