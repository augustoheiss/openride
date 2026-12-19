import { afterEach, describe, expect, it } from "vitest";
import {
  DriverPolicySchema,
  evaluateDeliveryPolicy,
  evaluateFreightMovingPolicy,
  evaluateMerchantOrderPolicy,
  generateAgentIdentityKeyPair,
  signFulfillmentEvent,
  verifyFulfillmentEvent,
} from "@openride/protocol";
import {
  MultiAgentCompositionOrchestrator,
  PassengerAgentClient,
  startDriverAgentServer,
  type RunningDriverAgentServer,
} from "@openride/agents";
import { FederatedDirectoryService } from "@openride/directory";

describe("Wave 16D — Fretes, Entregas & Composição Multi-Agente (Restaurante -> Entregador + Saga Rollback)", () => {
  const servers: RunningDriverAgentServer[] = [];
  const directories: FederatedDirectoryService[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await servers.pop()!.close();
    }
    while (directories.length > 0) {
      directories.pop()!.close();
    }
  });

  it("evaluates Freight/Moving, Delivery, and Merchant cartridges deterministically with 0 LLM tokens", () => {
    const movingPolicy = DriverPolicySchema.parse({
      driverId: "mudanca-cwb-01",
      displayName: "Mudanças Baú Sul",
      vehicleClass: "van",
      serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "Batel"] },
      baseLocation: { lat: -25.43, lng: -49.27 },
      baseFareCents: 20_000,
      pricePerKmCents: 700,
      pricePerMinCents: 0,
      minFareCents: 25_000,
      operatingCostPerKmCents: 250,
      minNetPerKmCents: 300,
      maxDeadheadKm: 25,
      handoff: { enabled: true, maxHops: 2, timeoutMs: 3000, maxFanOut: 3 },
      compliance: {
        hasEarDeclaration: false,
        hasAppInsuranceDeclaration: false,
        verificationLevel: "kyc_verified",
      },
      primaryRole: "logistics.moving.heavy",
      serviceRoles: ["logistics.moving.heavy"],
      jobTitle: "Caminhão Baú Mudanças",
      capabilities: {
        "logistics.moving.heavy": {
          maxPayloadKg: 3000,
          volumeCubicMeters: 18,
          helpersAvailable: 2,
          pricePerHelperCents: 12_000,
          floorStairsFeeCents: 3_000,
        },
      },
    });

    const tooManyHelpers = evaluateFreightMovingPolicy(
      {
        cargoWeightKg: 900,
        cargoVolumeM3: 10,
        helpersRequested: 4,
        stairFlightsCount: 2,
        pickupZone: "Centro",
        dropoffZone: "Batel",
        tripKm: 10,
        deadheadKm: 3,
        referralCreditCents: 0,
      },
      movingPolicy,
    );
    expect(tooManyHelpers.approved).toBe(false);
    expect(tooManyHelpers.violations[0]!.code).toBe("CAPABILITY_MISMATCH");

    const okMove = evaluateFreightMovingPolicy(
      {
        cargoWeightKg: 900,
        cargoVolumeM3: 10,
        helpersRequested: 2,
        stairFlightsCount: 3,
        pickupZone: "Centro",
        dropoffZone: "Batel",
        tripKm: 10,
        deadheadKm: 3,
        referralCreditCents: 0,
      },
      movingPolicy,
    );
    expect(okMove.approved).toBe(true);
    expect(okMove.llmTokensUsed).toBe(0);
    // base 20000 + km 7000 + 2*12000 (24000) + 3*3000 (9000) = 60000 (R$ 600.00)
    expect(okMove.fareCents).toBe(60_000);

    const noThermalCourier = evaluateDeliveryPolicy(
      {
        parcelWeightKg: 2,
        requiresThermalBag: true,
        requiresColdChain: false,
        pickupZone: "Centro",
        dropoffZone: "Batel",
        tripKm: 4,
        deadheadKm: 1,
        referralCreditCents: 0,
      },
      movingPolicy,
      { hasThermalBag: false, maxParcelWeightKg: 10, maxDistanceKm: 15 },
    );
    expect(noThermalCourier.approved).toBe(false);
    expect(noThermalCourier.violations[0]!.code).toBe("CAPABILITY_MISMATCH");

    const unavailableSku = evaluateMerchantOrderPolicy(
      { items: [{ sku: "pizza-queijo-out", quantity: 1 }] },
      movingPolicy,
      {
        defaultPrepMinutes: 20,
        minOrderCents: 1000,
        catalog: [{ sku: "x-tudo", name: "X-Tudo", unitPriceCents: 3500, prepMinutes: 18, available: true }],
      },
    );
    expect(unavailableSku.approved).toBe(false);
    expect(unavailableSku.violations[0]!.code).toBe("CAPABILITY_MISMATCH");
  });

  it("chains Restaurant Agent + Delivery Courier Agent via Federated Directory with Ed25519 verification, signed READY_FOR_PICKUP event, R$ 0.00 fee & automatic Saga Rollback on failure", async () => {
    const merchantIdentity = await generateAgentIdentityKeyPair();
    const courierIdentity = await generateAgentIdentityKeyPair();

    const merchantPolicy = DriverPolicySchema.parse({
      driverId: "merchant-ze-lanches",
      displayName: "Zé Lanches Artesanal",
      vehicleClass: "sedan",
      serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "Batel"] },
      baseLocation: { lat: -25.43, lng: -49.27 },
      baseFareCents: 1000,
      pricePerKmCents: 100,
      pricePerMinCents: 0,
      minFareCents: 1500,
      operatingCostPerKmCents: 0,
      minNetPerKmCents: 1,
      maxDeadheadKm: 10,
      handoff: { enabled: false, maxHops: 0, timeoutMs: 2000, maxFanOut: 1 },
      compliance: {
        hasEarDeclaration: false,
        hasAppInsuranceDeclaration: false,
        verificationLevel: "kyc_verified",
      },
      primaryRole: "commerce.merchant.restaurant",
      serviceRoles: ["commerce.merchant.restaurant"],
      jobTitle: "Restaurante / Lanchonete Artesanal",
      capabilities: {
        "commerce.merchant.restaurant": {
          defaultPrepMinutes: 20,
          minOrderCents: 1500,
          catalog: [
            { sku: "x-tudo", name: "X-Tudo Artesanal", unitPriceCents: 3500, prepMinutes: 20, available: true },
            { sku: "suco-laranja", name: "Suco Natural 500ml", unitPriceCents: 1000, prepMinutes: 5, available: true },
          ],
        },
      },
    });

    const courierPolicy = DriverPolicySchema.parse({
      driverId: "courier-carlinhos-moto",
      displayName: "Motoboy Carlinhos Express",
      vehicleClass: "sedan",
      serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "Batel", "Água Verde"] },
      baseLocation: { lat: -25.432, lng: -49.272 },
      baseFareCents: 800,
      pricePerKmCents: 200,
      pricePerMinCents: 0,
      minFareCents: 1200,
      operatingCostPerKmCents: 40,
      minNetPerKmCents: 100,
      maxDeadheadKm: 12,
      handoff: { enabled: true, maxHops: 2, timeoutMs: 3000, maxFanOut: 2 },
      compliance: {
        hasEarDeclaration: false,
        hasAppInsuranceDeclaration: false,
        verificationLevel: "kyc_verified",
      },
      primaryRole: "logistics.delivery.moto",
      serviceRoles: ["logistics.delivery.moto"],
      jobTitle: "Entregador Moto Bag Térmica",
      capabilities: {
        "logistics.delivery.moto": {
          maxParcelWeightKg: 15,
          hasThermalBag: true,
          supportsColdChain: false,
          maxDistanceKm: 20,
        },
      },
    });

    const merchantSrv = await startDriverAgentServer({
      policy: merchantPolicy,
      port: 0,
      agentIdentity: merchantIdentity,
    });
    const courierSrv = await startDriverAgentServer({
      policy: courierPolicy,
      port: 0,
      agentIdentity: courierIdentity,
    });
    servers.push(merchantSrv, courierSrv);

    const directory = new FederatedDirectoryService({
      nodeId: "dir-composition-test",
      allowLoopback: true,
      defaultTtlSeconds: 300,
    });
    directories.push(directory);

    const mReg = await directory.registerAgent({
      url: merchantSrv.url,
      baseLocation: merchantPolicy.baseLocation,
    });
    const cReg = await directory.registerAgent({
      url: courierSrv.url,
      baseLocation: courierPolicy.baseLocation,
    });
    expect(mReg.cardSignatureVerified).toBe(true);
    expect(mReg.primaryRole).toBe("commerce.merchant.restaurant");
    expect(cReg.cardSignatureVerified).toBe(true);
    expect(cReg.primaryRole).toBe("logistics.delivery.moto");

    const passengerClient = new PassengerAgentClient({ allowLoopback: true });
    const orchestrator = new MultiAgentCompositionOrchestrator({
      passengerClient,
      discoverProviders: async ({ role, lat, lng }) =>
        directory.discover({ role, lat, lng, radiusRings: 3 }),
    });

    // 1. Happy Path: Order X-Tudo (R$ 35) + Suco (R$ 10) + Moto Delivery -> 0% commission, 0 LLM tokens!
    const combo = await orchestrator.executeMerchantAndDelivery({
      requesterId: "pax-fome-01",
      merchantItems: [
        { sku: "x-tudo", quantity: 1 },
        { sku: "suco-laranja", quantity: 1 },
      ],
      merchantPickupPlace: { lat: -25.43, lng: -49.27, zoneLabel: "Centro" },
      customerDropoffPlace: { lat: -25.45, lng: -49.285, zoneLabel: "Água Verde" },
      parcelWeightKg: 1.1,
      requiresThermalBag: true,
    });

    expect(combo.ok).toBe(true);
    if (!combo.ok) throw new Error(combo.reason);

    expect(combo.merchantLeg.discovered.signatureVerified).toBe(true);
    expect(combo.deliveryLeg.discovered.signatureVerified).toBe(true);
    expect(combo.merchantLeg.receipt.fareCents).toBe(4500); // R$ 35 + R$ 10
    expect(combo.deliveryLeg.receipt.fareCents).toBeGreaterThanOrEqual(1200);
    expect(combo.totalCombinedCents).toBe(
      combo.merchantLeg.receipt.fareCents + combo.deliveryLeg.receipt.fareCents,
    );
    expect(combo.totalPlatformFeeCents).toBe(0); // ZERO iFood 27% fee!
    expect(combo.totalLlmTokensUsed).toBe(0);
    expect(combo.pickupVerificationCode).toMatch(/^\d{6}$/);

    // 2. Signed Cross-Agent Fulfillment Event: Restaurant emits READY_FOR_PICKUP -> Courier verifies Ed25519!
    const readyJws = await signFulfillmentEvent(
      {
        eventId: "evt_ready_001",
        correlationId: combo.correlationId,
        senderAgentDid: merchantIdentity.agentDid,
        targetAgentDid: courierIdentity.agentDid,
        bookingId: combo.merchantLeg.receipt.bookingId,
        stage: "READY_FOR_PICKUP",
        pickupVerificationCodeHash: combo.pickupVerificationCodeHash,
        note: "Pedido pronto na bancada!",
        emittedAtIso: new Date().toISOString(),
      },
      merchantIdentity.privateKeyJwk,
    );

    const verifiedEvent = await verifyFulfillmentEvent(readyJws, merchantIdentity.agentDid);
    expect(verifiedEvent.verified).toBe(true);
    expect(verifiedEvent.payload.stage).toBe("READY_FOR_PICKUP");
    expect(verifiedEvent.payload.pickupVerificationCodeHash).toBe(combo.pickupVerificationCodeHash);

    // Wrong expected sender DID MUST fail verification (spoofing defense!)
    await expect(verifyFulfillmentEvent(readyJws, courierIdentity.agentDid)).rejects.toThrow(
      /does not match expected/i,
    );

    // 3. Chaos Test — Saga Rollback: Delivery leg fails at confirm -> Merchant leg is automatically cancelled with 100% free-grace refund!
    const futureNow = () => new Date(Date.now() + 3 * 3_600_000);
    const failedCombo = await orchestrator.executeMerchantAndDelivery({
      requesterId: "pax-saga-02",
      merchantItems: [{ sku: "x-tudo", quantity: 1 }],
      merchantPickupPlace: { lat: -25.43, lng: -49.27, zoneLabel: "Centro" },
      customerDropoffPlace: { lat: -25.45, lng: -49.285, zoneLabel: "Água Verde" },
      now: futureNow,
      beforeConfirmDelivery: async ({ deliveryOffer }) => {
        // Simulate courier slot getting stolen right before confirm!
        courierSrv.ledger.blockSlot({
          driverId: courierPolicy.driverId,
          startAtIso: deliveryOffer.scheduledAtIso,
          endAtIso: deliveryOffer.estimatedEndAtIso,
          reason: "Competing urgent delivery",
        });
      },
    });

    expect(failedCombo.ok).toBe(false);
    if (failedCombo.ok) throw new Error("Expected delivery leg failure");
    expect(failedCombo.stage).toBe("delivery_confirm");
    expect(failedCombo.sagaRolledBack).toBe(true);
    expect(failedCombo.rolledBackMerchantCancellation?.refundPercent).toBe(100);
    expect(failedCombo.rolledBackMerchantCancellation?.retainedAmountCents).toBe(0);
  });
});
