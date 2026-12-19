import { fileURLToPath } from "node:url";
import { DriverPolicySchema } from "@openride/protocol";
import { startPilotGateway } from "../apps/pilot-gateway/src/server.js";

/**
 * Local Staging Preview Launcher (Wave 16A/B/C/D Showcase — 100% synthetic RFC 2606 data).
 *
 * Boots an isolated Pilot Gateway on http://127.0.0.1:4101 with data stored under
 * `data/preview-staging` (gitignored), pre-seeded with:
 *   - Legacy Passenger Drivers (Alfa, Beta, Gamma) with signed Ed25519 did:key AgentCards
 *   - 1 Tow Truck Agent (`roadside.tow_truck` — Guincho Plataforma 24h)
 *   - 1 Carpool Agent (`mobility.carpool.cost_share` — Carona Solidária Curitiba -> Joinville)
 */
async function main(): Promise<void> {
  const port = Number(process.env.OPENRIDE_PREVIEW_PORT || 4101);
  const dataDir = fileURLToPath(new URL("../data/preview-staging", import.meta.url));

  const gw = await startPilotGateway({
    mode: "demo",
    requireKyc: false,
    host: "127.0.0.1",
    port,
    dataDir,
    publicBaseUrl: `http://127.0.0.1:${port}`,
    startFleetSimulator: true,
    legalOperatorName: "OpenRide Staging Preview",
    legalContactEmail: "preview@example.test",
  });

  // Seed 1 synthetic Tow Truck Agent (Wave 16B)
  const towPolicy = DriverPolicySchema.parse({
    driverId: "preview-guincho-sul",
    displayName: "Guincho Plataforma Sul",
    vehicleClass: "van",
    serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "BR-277", "Batel", "CIC"] },
    baseLocation: { lat: -25.432, lng: -49.271 },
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
    serviceRoles: ["roadside.tow_truck", "roadside.assistance"],
    jobTitle: "Guincho Plataforma 24h (Leves & SUVs)",
    capabilities: {
      "roadside.tow_truck": {
        towBedType: "flatbed_plataforma",
        maxVehicleWeightKg: 3500,
        maxGarageHeightCm: 240,
        hasWheelSkates: true,
        hasWinch: true,
        operates24h: true,
        calloutBaseCents: 15_000,
      },
    },
  });
  const towId = await gw.agentIdentities.getOrCreateAgentIdentity(towPolicy.driverId);
  if (gw.agentIdentities.listActiveAttestationJws(towPolicy.driverId).length === 0) {
    await gw.agentIdentities.issueComplianceAttestation({
      driverId: towPolicy.driverId,
      serviceRole: "roadside.tow_truck",
      verificationLevel: "kyc_verified",
      claims: {
        identityVerified: true,
        cnhValid: true,
        cnhCategory: "C",
        earConfirmed: false,
        crlvConfirmed: true,
        appInsuranceConfirmed: false,
        equipmentVerified: ["flatbed_plataforma", "wheel_skates", "winch"],
      },
      expiresAtIso: "2028-12-31T23:59:59.000Z",
    });
  }
  const towAtts = gw.agentIdentities.listActiveAttestationJws(towPolicy.driverId);
  const towSrv = gw.multiplexer.registerDriver(towPolicy, { identity: towId, attestations: towAtts });
  await gw.directory.registerAgent({
    url: towSrv.url,
    baseLocation: towPolicy.baseLocation,
    ttlSeconds: 3600,
    allowLoopbackOverride: true,
  });

  // Seed 1 synthetic Carpool Agent + published route Curitiba -> Joinville (Wave 16C)
  const carpoolPolicy = DriverPolicySchema.parse({
    driverId: "preview-carona-pr-sc",
    displayName: "Lucas Carona PR-SC",
    vehicleClass: "sedan",
    serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "BR-101", "Joinville"] },
    baseLocation: { lat: -25.4372, lng: -49.2571 },
    baseFareCents: 0,
    pricePerKmCents: 95,
    pricePerMinCents: 0,
    minFareCents: 1000,
    operatingCostPerKmCents: 70,
    minNetPerKmCents: 1,
    maxDeadheadKm: 10,
    handoff: { enabled: false, maxHops: 0, timeoutMs: 2000, maxFanOut: 1 },
    compliance: {
      hasEarDeclaration: false,
      hasAppInsuranceDeclaration: false,
      verificationLevel: "kyc_verified",
    },
    primaryRole: "mobility.carpool.cost_share",
    serviceRoles: ["mobility.carpool.cost_share"],
    jobTitle: "Carona Solidária Curitiba → Joinville",
    capabilities: {},
  });
  const cpId = await gw.agentIdentities.getOrCreateAgentIdentity(carpoolPolicy.driverId);
  if (gw.agentIdentities.listActiveAttestationJws(carpoolPolicy.driverId).length === 0) {
    await gw.agentIdentities.issueComplianceAttestation({
      driverId: carpoolPolicy.driverId,
      serviceRole: "mobility.carpool.cost_share",
      verificationLevel: "kyc_verified",
      claims: {
        identityVerified: true,
        cnhValid: true,
        cnhCategory: "B",
        earConfirmed: false,
        crlvConfirmed: true,
        appInsuranceConfirmed: false,
      },
      expiresAtIso: "2028-12-31T23:59:59.000Z",
    });
  }
  const cpAtts = gw.agentIdentities.listActiveAttestationJws(carpoolPolicy.driverId);
  const cpSrv = gw.multiplexer.registerDriver(carpoolPolicy, { identity: cpId, attestations: cpAtts });
  await gw.directory.registerAgent({
    url: cpSrv.url,
    baseLocation: carpoolPolicy.baseLocation,
    ttlSeconds: 3600,
    allowLoopbackOverride: true,
  });

  if (gw.carpoolStore.listByDriver(carpoolPolicy.driverId).length === 0) {
    const depIso = new Date(Date.now() + 24 * 3_600_000).toISOString();
    gw.carpoolStore.publishRoute(carpoolPolicy.driverId, carpoolPolicy.displayName, {
      originCity: "Curitiba",
      originState: "PR",
      destinationCity: "Joinville",
      destinationState: "SC",
      departureAtIso: depIso,
      estimatedDistanceKm: 130,
      estimatedDurationMin: 110,
      estimatedTollsCents: 1500,
      seatsTotal: 3,
      costSharePerSeatCents: 3000,
      fuelCentsPerKm: 95,
      waypoints: [
        {
          pointId: "pt-cwb",
          label: "Posto Rodoviária Curitiba",
          lat: -25.4372,
          lng: -49.2571,
          kind: "pickup",
          offsetMinutesFromDeparture: 0,
        },
        {
          pointId: "pt-garuva",
          label: "Trevo Garuva BR-101",
          lat: -26.0267,
          lng: -48.855,
          kind: "both",
          offsetMinutesFromDeparture: 75,
        },
        {
          pointId: "pt-joi",
          label: "Terminal Central Joinville",
          lat: -26.3044,
          lng: -48.8487,
          kind: "dropoff",
          offsetMinutesFromDeparture: 110,
        },
      ],
      notes: "Rateio solidário sem lucro · bagagem de mão.",
    });
  }

  // Seed 3 additional synthetic multi-service agents (Wave 16D / 17 showcase: Delivery, Freight, Merchant)
  const extraAgents = [
    {
      driverId: "preview-motoboy-expresso",
      displayName: "Rafael Moto Expresso",
      vehicleClass: "sedan" as const,
      primaryRole: "logistics.delivery.moto" as const,
      serviceRoles: ["logistics.delivery.moto", "logistics.delivery.car"] as const,
      jobTitle: "Entregador Moto Rápido (Baú Térmico)",
      baseFareCents: 800,
      pricePerKmCents: 180,
      minFareCents: 1200,
      cnhCategory: "A" as const,
      lat: -25.441,
      lng: -49.279,
    },
    {
      driverId: "preview-frete-fiorino",
      displayName: "Frete & Carreto Batel",
      vehicleClass: "van" as const,
      primaryRole: "logistics.freight.light" as const,
      serviceRoles: ["logistics.freight.light", "logistics.moving.heavy"] as const,
      jobTitle: "Frete Leve & Carretos (Utilitário)",
      baseFareCents: 6000,
      pricePerKmCents: 450,
      minFareCents: 9000,
      cnhCategory: "B" as const,
      lat: -25.448,
      lng: -49.288,
    },
    {
      driverId: "preview-bistro-centro",
      displayName: "Bistrô Aberto Centro",
      vehicleClass: "sedan" as const,
      primaryRole: "commerce.merchant.restaurant" as const,
      serviceRoles: ["commerce.merchant.restaurant"] as const,
      jobTitle: "Restaurante Local · Composição A2A",
      baseFareCents: 0,
      pricePerKmCents: 1,
      minFareCents: 2000,
      cnhCategory: undefined,
      lat: -25.429,
      lng: -49.268,
    },
  ];

  for (const item of extraAgents) {
    const pol = DriverPolicySchema.parse({
      driverId: item.driverId,
      displayName: item.displayName,
      vehicleClass: item.vehicleClass,
      serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro", "Batel", "Água Verde"] },
      baseLocation: { lat: item.lat, lng: item.lng },
      baseFareCents: item.baseFareCents,
      pricePerKmCents: item.pricePerKmCents,
      pricePerMinCents: 0,
      minFareCents: item.minFareCents,
      operatingCostPerKmCents: 60,
      minNetPerKmCents: 1,
      maxDeadheadKm: 15,
      handoff: { enabled: true, maxHops: 2, timeoutMs: 2500, maxFanOut: 2 },
      compliance: {
        hasEarDeclaration: false,
        hasAppInsuranceDeclaration: false,
        verificationLevel: "kyc_verified",
      },
      primaryRole: item.primaryRole,
      serviceRoles: [...item.serviceRoles],
      jobTitle: item.jobTitle,
      capabilities: {},
    });
    const agId = await gw.agentIdentities.getOrCreateAgentIdentity(pol.driverId);
    if (gw.agentIdentities.listActiveAttestationJws(pol.driverId).length === 0) {
      await gw.agentIdentities.issueComplianceAttestation({
        driverId: pol.driverId,
        serviceRole: item.primaryRole,
        verificationLevel: "kyc_verified",
        claims: {
          identityVerified: true,
          cnhValid: Boolean(item.cnhCategory),
          cnhCategory: item.cnhCategory,
          earConfirmed: false,
          crlvConfirmed: Boolean(item.cnhCategory),
          appInsuranceConfirmed: false,
          commercialRegistryVerified: item.primaryRole === "commerce.merchant.restaurant" ? true : undefined,
        },
        expiresAtIso: "2028-12-31T23:59:59.000Z",
      });
    }
    const atts = gw.agentIdentities.listActiveAttestationJws(pol.driverId);
    const srv = gw.multiplexer.registerDriver(pol, { identity: agId, attestations: atts });
    await gw.directory.registerAgent({
      url: srv.url,
      baseLocation: pol.baseLocation,
      ttlSeconds: 3600,
      allowLoopbackOverride: true,
    });
  }

  console.log(`\n====================================================================`);
  console.log(`  OpenRide STAGING PREVIEW (Wave 16A/B/C/D) rodando em ${gw.url}`);
  console.log(`====================================================================`);
  console.log(`  • Página Inicial (Home + Cards):  ${gw.url}/`);
  console.log(`  • Cadastro (Motorista/Guincho/Carona): ${gw.url}/cadastro`);
  console.log(`  • Agendamento / Pedidos:          ${gw.url}/book`);
  console.log(`  • Mapa ao Vivo:                   ${gw.url}/map`);
  console.log(`  • Central Ao Vivo (MSN):          ${gw.url}/central`);
  console.log(`  • Protocolo A2A/MCP:              ${gw.url}/protocolo`);
  console.log(`  • Issuer Ed25519 (RFC-0002):      ${gw.url}/.well-known/openride-issuer.json`);
  console.log(`  • Diretório por Papel (Guincho):  ${gw.url}/api/directory/discover?role=roadside.tow_truck`);
  console.log(`  • Rotas de Carona Solidária:      ${gw.url}/api/public/carpool/routes`);
  console.log(`====================================================================\n`);

  const shutdown = async () => {
    await gw.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err) => {
  console.error("Erro ao subir preview staging:", err);
  process.exit(1);
});
