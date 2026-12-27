import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  DriverPolicySchema,
  evaluateTowTruckPolicy,
  verifyComplianceAttestation,
} from "@openride/protocol";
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

describe("Wave 16B — Guinchos & Socorro Automotivo (Tow Truck PolicyGuard, Non-EAR KYC, Role Isolation & Handoff)", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("enforces deterministic 0-token Tow Truck PolicyGuard (weight, garage height, wheel skates, winch & pricing)", () => {
    const towPolicy = DriverPolicySchema.parse({
      driverId: "tow-unit-01",
      displayName: "Guincho Plataforma Sul",
      vehicleClass: "van",
      serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "BR-277"] },
      baseLocation: { lat: -25.4284, lng: -49.2733 },
      baseFareCents: 15_000,
      pricePerKmCents: 800,
      pricePerMinCents: 0,
      minFareCents: 18_000,
      operatingCostPerKmCents: 220,
      minNetPerKmCents: 300,
      maxDeadheadKm: 30,
      handoff: { enabled: true, maxHops: 2, timeoutMs: 3000, maxFanOut: 3 },
      compliance: {
        hasEarDeclaration: false,
        hasAppInsuranceDeclaration: false,
        verificationLevel: "kyc_verified",
      },
      primaryRole: "roadside.tow_truck",
      serviceRoles: ["roadside.tow_truck"],
      jobTitle: "Guincho Plataforma 24h",
      capabilities: {
        "roadside.tow_truck": {
          towBedType: "flatbed_plataforma",
          maxVehicleWeightKg: 3500,
          maxGarageHeightCm: 240,
          hasWheelSkates: false,
          hasWinch: true,
          calloutBaseCents: 15_000,
          deadheadPerKmCents: 400,
          wheelSkatesAddonCents: 8_000,
          winchAddonCents: 10_000,
          nightEmergencyAddonCents: 5_000,
          undergroundGarageAddonCents: 7_000,
        },
      },
    });

    // 1. Overweight truck -> CAPABILITY_MISMATCH
    const heavyRes = evaluateTowTruckPolicy(
      {
        targetVehicleType: "pesado",
        wheelsLocked: false,
        needsWinch: false,
        inUndergroundGarage: false,
        isNightEmergency: false,
        pickupZone: "BR-277",
        dropoffZone: "Centro",
        tripKm: 12,
        deadheadKm: 5,
        referralCreditCents: 0,
      },
      towPolicy,
    );
    expect(heavyRes.approved).toBe(false);
    expect(heavyRes.llmTokensUsed).toBe(0);
    expect(heavyRes.violations[0]!.code).toBe("CAPABILITY_MISMATCH");

    // 2. Low underground garage (190 cm < 240 cm) -> CAPABILITY_MISMATCH
    const garageRes = evaluateTowTruckPolicy(
      {
        targetVehicleType: "carro_passeio",
        wheelsLocked: false,
        needsWinch: false,
        inUndergroundGarage: true,
        garageHeightCm: 190,
        isNightEmergency: false,
        pickupZone: "Batel",
        dropoffZone: "Centro",
        tripKm: 8,
        deadheadKm: 3,
        referralCreditCents: 0,
      },
      towPolicy,
    );
    expect(garageRes.approved).toBe(false);
    expect(garageRes.violations[0]!.code).toBe("CAPABILITY_MISMATCH");

    // 3. Locked wheels when tow truck lacks wheel skates -> CAPABILITY_MISMATCH
    const skatesRes = evaluateTowTruckPolicy(
      {
        targetVehicleType: "suv_4x4",
        wheelsLocked: true,
        needsWinch: false,
        inUndergroundGarage: false,
        isNightEmergency: false,
        pickupZone: "Centro",
        dropoffZone: "CIC",
        tripKm: 10,
        deadheadKm: 4,
        referralCreditCents: 0,
      },
      towPolicy,
    );
    expect(skatesRes.approved).toBe(false);
    expect(skatesRes.violations[0]!.code).toBe("CAPABILITY_MISMATCH");

    // 4. Valid night SUV rescue with winch -> exact deterministic integer-cents quote
    const okRes = evaluateTowTruckPolicy(
      {
        targetVehicleType: "suv_4x4",
        wheelsLocked: false,
        needsWinch: true,
        inUndergroundGarage: false,
        isNightEmergency: true,
        pickupZone: "BR-277",
        dropoffZone: "Centro",
        tripKm: 10,
        deadheadKm: 5,
        referralCreditCents: 0,
      },
      towPolicy,
    );
    expect(okRes.approved).toBe(true);
    expect(okRes.llmTokensUsed).toBe(0);
    // callout 15000 + deadhead 5*400=2000 + loaded 10*800=8000 + winch 10000 + night 5000 = 40000 (R$ 400.00)
    expect(okRes.breakdown.fareCents).toBe(40_000);
    expect(okRes.breakdown.fareBrl).toBe(400);
  });

  it("supports end-to-end Tow Truck signup/KYC (without EAR), role-isolated discovery/open-board, live A2A rescue quote & peer handoff", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w16b-"));
    const reviewerPassword = "StrongReviewerPass!2026";
    const gw: RunningPilotGateway = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir: tmpDir,
      reviewerPassword,
      networkSecret: "w16b-network-secret-test-minimum-32-chars-ok",
      pixWebhookSecret: "w16b-pix-webhook-secret-test-minimum-32-chars",
      kycVaultKey: "w16b-kyc-vault-key-test-minimum-32-chars-ok",
      startFleetSimulator: false,
    });
    cleanups.push(async () => {
      await gw.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: reviewerPassword }),
    });
    const revCookie = extractCookie(revLogin, "openride_reviewer_session");

    const registerAndVerify = async (opts: {
      email: string;
      displayName: string;
      primaryRole: "mobility.passenger.private" | "roadside.tow_truck";
      jobTitle: string;
      hasEarDeclaration: boolean;
      cnhCategory: string;
      earConfirmed: boolean;
      towTruckCapabilities?: Record<string, unknown>;
    }) => {
      const reg = await fetch(`${gw.url}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: opts.email,
          password: "StrongPassword123!",
          displayName: opts.displayName,
          primaryRole: opts.primaryRole,
          jobTitle: opts.jobTitle,
          city: "Curitiba",
          state: "PR",
          vehicleClass: opts.primaryRole === "roadside.tow_truck" ? "van" : "sedan",
          baseLocation: { lat: -25.4284, lng: -49.2733 },
          pricePerKmCents: opts.primaryRole === "roadside.tow_truck" ? 800 : 350,
          minFareCents: opts.primaryRole === "roadside.tow_truck" ? 18_000 : 3_000,
          operatingCostPerKmCents: 200,
          minNetPerKmCents: 250,
          hasEarDeclaration: opts.hasEarDeclaration,
          towTruckCapabilities: opts.towTruckCapabilities,
          termsAccepted: true,
          vehicleModel: "Toyota Corolla",
          vehicleColor: "Prata",
          vehiclePlate: "ABC1D23",
        }),
      });
      expect(reg.status).toBe(201);
      const regJson = (await reg.json()) as {
        driver: { driverId: string; agentDid: string; primaryRole: string };
      };
      const cookie = extractCookie(reg, "openride_session");

      for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
        const up = await fetch(`${gw.url}/api/me/verification/documents`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: cookie },
          body: JSON.stringify({ kind, dataBase64: TINY_PNG_B64 }),
        });
        expect(up.status).toBe(201);
      }

      const dec = await fetch(
        `${gw.url}/api/admin/verifications/${regJson.driver.driverId}/decision`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: revCookie },
          body: JSON.stringify({
            decision: "APPROVED",
            earConfirmed: opts.earConfirmed,
            crlvConfirmed: true,
            cnhCategory: opts.cnhCategory,
            cnhExpiresAtIso: "2029-12-31T23:59:59.000Z",
          }),
        },
      );
      return {
        driverId: regJson.driver.driverId,
        agentDid: regJson.driver.agentDid,
        cookie,
        decisionStatus: dec.status,
      };
    };

    // 1. Tow Truck 1 & Tow Truck 2 approve WITHOUT passenger EAR!
    const tow1 = await registerAndVerify({
      email: "guincho-alfa@example.test",
      displayName: "Guincho Alfa Plataforma",
      primaryRole: "roadside.tow_truck",
      jobTitle: "Guincho Plataforma 24h",
      hasEarDeclaration: false,
      cnhCategory: "C",
      earConfirmed: false,
      towTruckCapabilities: {
        towBedType: "flatbed_plataforma",
        maxVehicleWeightKg: 3500,
        maxGarageHeightCm: 240,
        hasWheelSkates: true,
        hasWinch: true,
        calloutBaseCents: 15_000,
      },
    });
    expect(tow1.decisionStatus).toBe(200);

    const tow2 = await registerAndVerify({
      email: "guincho-beta@example.test",
      displayName: "Guincho Beta Resgate",
      primaryRole: "roadside.tow_truck",
      jobTitle: "Guincho Plataforma & Patins",
      hasEarDeclaration: false,
      cnhCategory: "D",
      earConfirmed: false,
      towTruckCapabilities: {
        towBedType: "flatbed_plataforma",
        maxVehicleWeightKg: 4000,
        maxGarageHeightCm: 230,
        hasWheelSkates: true,
        hasWinch: true,
        calloutBaseCents: 16_000,
      },
    });
    expect(tow2.decisionStatus).toBe(200);

    // 2. Passenger Driver STILL strictly requires EAR (422 if earConfirmed=false, 200 when true)
    const paxBlocked = await registerAndVerify({
      email: "pax-driver@example.test",
      displayName: "Ana Passageiros",
      primaryRole: "mobility.passenger.private",
      jobTitle: "Motorista Particular",
      hasEarDeclaration: true,
      cnhCategory: "B",
      earConfirmed: false,
    });
    expect(paxBlocked.decisionStatus).toBe(422);

    const paxApprove = await fetch(
      `${gw.url}/api/admin/verifications/${paxBlocked.driverId}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({
          decision: "APPROVED",
          earConfirmed: true,
          crlvConfirmed: true,
          cnhCategory: "B",
          cnhExpiresAtIso: "2029-12-31T23:59:59.000Z",
        }),
      },
    );
    expect(paxApprove.status).toBe(200);

    // 3. Verify Tow Truck attestation claims via /.well-known/openride-issuer.json
    const issuerDoc = (await (await fetch(`${gw.url}/.well-known/openride-issuer.json`)).json()) as {
      issuerDid: string;
      publicKeyJwk: Record<string, unknown>;
    };
    const tow1Card = (await (
      await fetch(`${gw.url}/a2a/${encodeURIComponent(tow1.driverId)}/.well-known/agent-card.json`)
    ).json()) as {
      capabilities: { extensions: Array<{ uri: string; params: Record<string, unknown> }> };
    };
    const tow1V2 = tow1Card.capabilities.extensions.find(
      (e) => e.uri === "https://openride.dev/ext/dispatch/v2",
    )!;
    expect(tow1V2.params.primaryRole).toBe("roadside.tow_truck");
    const attVerified = await verifyComplianceAttestation(
      (tow1V2.params.attestations as string[])[0]!,
      issuerDoc.publicKeyJwk as Parameters<typeof verifyComplianceAttestation>[1],
      { expectedSubjectDid: tow1.agentDid, expectedServiceRole: "roadside.tow_truck" },
    );
    expect(attVerified.payload.claims.earConfirmed).toBe(false);
    expect(attVerified.payload.claims.equipmentVerified).toContain("flatbed_plataforma");

    // 4. Role-isolated discovery: ?role=roadside.tow_truck returns ONLY the 2 tow trucks
    const towDisc = (await (
      await fetch(`${gw.url}/api/directory/discover?role=roadside.tow_truck`)
    ).json()) as { agents: Array<{ driverId: string; primaryRole: string }> };
    expect(towDisc.agents.map((a) => a.driverId).sort()).toEqual([tow1.driverId, tow2.driverId].sort());

    const paxDisc = (await (
      await fetch(`${gw.url}/api/directory/discover?role=mobility.passenger.private`)
    ).json()) as { agents: Array<{ driverId: string }> };
    expect(paxDisc.agents.map((a) => a.driverId)).toEqual([paxBlocked.driverId]);

    // 5. Live A2A rescue quote: low garage rejected (CAPABILITY_MISMATCH), valid SUV rescue approved & confirmed!
    const futureIso = new Date(Date.now() + 2 * 3_600_000).toISOString();
    const badGarageRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: tow1.driverId,
        serviceRole: "roadside.tow_truck",
        rolePayload: {
          targetVehicleType: "suv_4x4",
          inUndergroundGarage: true,
          garageHeightCm: 185,
        },
        pickup: { lat: -25.43, lng: -49.27, zoneLabel: "Batel" },
        dropoff: { lat: -25.47, lng: -49.29, zoneLabel: "Oficina CIC" },
        scheduledAtIso: futureIso,
      }),
    });
    expect(badGarageRes.status).toBe(200);
    const badGarageJson = (await badGarageRes.json()) as {
      response: { kind: string; code?: string; llmTokensUsed?: number };
    };
    expect(badGarageJson.response.kind).toBe("openride.rejection");
    expect(badGarageJson.response.code).toBe("CAPABILITY_MISMATCH");
    expect(badGarageJson.response.llmTokensUsed).toBe(0);

    const goodTowRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: tow1.driverId,
        serviceRole: "roadside.tow_truck",
        rolePayload: {
          targetVehicleType: "suv_4x4",
          wheelsLocked: true,
          needsWinch: true,
          isNightEmergency: false,
        },
        pickup: { lat: -25.43, lng: -49.27, zoneLabel: "BR-277" },
        dropoff: { lat: -25.47, lng: -49.29, zoneLabel: "Oficina Centro" },
        scheduledAtIso: futureIso,
      }),
    });
    expect(goodTowRes.status).toBe(200);
    const goodTowJson = (await goodTowRes.json()) as {
      response: { kind: string; quoteId: string; fareCents: number; policyAudit: { llmTokensUsed: number } };
    };
    expect(goodTowJson.response.kind).toBe("openride.quote_offer");
    expect(goodTowJson.response.fareCents).toBeGreaterThanOrEqual(33_000); // callout 150 + skates 80 + winch 100 + km
    expect(goodTowJson.response.policyAudit.llmTokensUsed).toBe(0);

    // Confirm tow1 at futureIso so tow1 becomes BUSY, then link tow2 as trusted peer & prove peer handoff!
    const confirmTow1 = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: goodTowJson.response.quoteId,
        idempotencyKey: "idem-tow1-busy-lock",
        paymentMethod: "pix_on_pickup",
      }),
    });
    expect(confirmTow1.status).toBe(200);

    const tow1Srv = gw.drivers.get(tow1.driverId)!;
    const tow2Srv = gw.drivers.get(tow2.driverId)!;
    tow1Srv.updatePolicy({
      ...tow1Srv.policy,
      trustedPeers: [
        {
          agentId: tow2.driverId,
          displayName: tow2Srv.policy.displayName,
          url: tow2Srv.url,
          referralCreditCents: 1500,
        },
      ],
    });

    const handoffQuoteRes = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: tow1.driverId,
        serviceRole: "roadside.tow_truck",
        rolePayload: { targetVehicleType: "carro_passeio" },
        pickup: { lat: -25.43, lng: -49.27, zoneLabel: "Centro" },
        dropoff: { lat: -25.46, lng: -49.28, zoneLabel: "Oficina Batel" },
        scheduledAtIso: futureIso,
        allowHandoff: true,
      }),
    });
    expect(handoffQuoteRes.status).toBe(200);
    const handoffJson = (await handoffQuoteRes.json()) as {
      response: {
        kind: string;
        providerDriverId: string;
        viaHandoffFromDriverId?: string;
        handoffChain: string[];
      };
    };
    expect(handoffJson.response.kind).toBe("openride.quote_offer");
    expect(handoffJson.response.providerDriverId).toBe(tow2.driverId);
    expect(handoffJson.response.viaHandoffFromDriverId).toBe(tow1.driverId);
    expect(handoffJson.response.handoffChain).toEqual([tow1.driverId, tow2.driverId]);

    // 6. Open Request Board strict Role Isolation (Tow Truck vs Passenger Driver)
    const openTowRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerName: "Motorista em Pane",
        serviceRole: "roadside.tow_truck",
        rolePayload: { targetVehicleType: "carro_passeio", wheelsLocked: true },
        pickup: { lat: -25.43, lng: -49.27, zoneLabel: "BR-277 Km 92" },
        dropoff: { lat: -25.45, lng: -49.28, zoneLabel: "Oficina Sul" },
        scheduledAtIso: new Date(Date.now() + 4 * 3_600_000).toISOString(),
        minPriceCents: 20_000,
        maxPriceCents: 35_000,
      }),
    });
    expect(openTowRes.status).toBe(201);
    const openTowJson = (await openTowRes.json()) as { request: { requestId: string; serviceRole: string } };
    expect(openTowJson.request.serviceRole).toBe("roadside.tow_truck");

    // Passenger driver MUST NOT see tow truck rescue in /api/me/open-requests AND gets 403 ROLE_MISMATCH on accept
    const paxBoardRes = await fetch(`${gw.url}/api/me/open-requests`, {
      headers: { Cookie: paxBlocked.cookie },
    });
    expect(paxBoardRes.status).toBe(200);
    const paxBoard = (await paxBoardRes.json()) as { openRequests: Array<{ requestId: string }> };
    expect(paxBoard.openRequests.some((r) => r.requestId === openTowJson.request.requestId)).toBe(false);

    const paxClaimAttempt = await fetch(
      `${gw.url}/api/me/open-requests/${openTowJson.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: paxBlocked.cookie },
        body: JSON.stringify({ acceptedFareCents: 28_000 }),
      },
    );
    expect(paxClaimAttempt.status).toBe(403);
    const paxClaimJson = (await paxClaimAttempt.json()) as { code: string };
    expect(paxClaimJson.code).toBe("ROLE_MISMATCH");

    // Tow Truck 2 DOES see it and claims it cleanly!
    const tow2BoardRes = await fetch(`${gw.url}/api/me/open-requests`, {
      headers: { Cookie: tow2.cookie },
    });
    expect(tow2BoardRes.status).toBe(200);
    const tow2Board = (await tow2BoardRes.json()) as { openRequests: Array<{ requestId: string }> };
    expect(tow2Board.openRequests.some((r) => r.requestId === openTowJson.request.requestId)).toBe(true);

    const tow2ClaimRes = await fetch(
      `${gw.url}/api/me/open-requests/${openTowJson.request.requestId}/accept`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: tow2.cookie },
        body: JSON.stringify({ acceptedFareCents: 28_000 }),
      },
    );
    expect(tow2ClaimRes.status).toBe(200);
  });
});
