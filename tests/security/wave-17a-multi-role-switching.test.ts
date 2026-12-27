import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";

const FAKE_PNG_B64 = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
  0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x08, 0xd7, 0x63, 0xf8, 0xcf, 0xc0, 0x00,
  0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xdd, 0x8d, 0xb0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
  0x44, 0xae, 0x42, 0x60, 0x82,
]).toString("base64");

describe("Wave 17A — Multi-Role Agent Profile Switching (Same Account/did:key) & Live Public Role Catalog", () => {
  const gateways: RunningPilotGateway[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (gateways.length > 0) {
      const gw = gateways.pop();
      if (gw) await gw.close();
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir && fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  function extractCookie(res: Response, cookieName: string): string {
    const raw = res.headers.get("set-cookie") ?? "";
    const parts = raw.split(/,\s*(?=[A-Za-z0-9_-]+=)/);
    const match = parts.find((p) => p.startsWith(`${cookieName}=`));
    return (match ?? raw).split(";")[0] ?? "";
  }

  async function registerAndApprove(
    gw: RunningPilotGateway,
    reviewerCookie: string,
    opts: {
      email: string;
      displayName: string;
      primaryRole: string;
      cnhCategory: "B" | "AB" | "C";
      earConfirmed: boolean;
    },
  ): Promise<{ driverId: string; cookie: string }> {
    const regRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: opts.email,
        password: "StrongPassword!2026",
        displayName: opts.displayName,
        city: "Curitiba",
        state: "PR",
        vehicleClass: "sedan",
        pricePerKmCents: 260,
        minFareCents: 1800,
        operatingCostPerKmCents: 90,
        minNetPerKmCents: 120,
        baseLocation: { lat: -25.4284, lng: -49.2733 },
        primaryRole: opts.primaryRole,
        hasEarDeclaration: opts.earConfirmed,
        hasAppInsuranceDeclaration: opts.earConfirmed,
        termsAccepted: true,
        termsVersion: "2026-03-v1",
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regRes.status).toBe(201);
    const regBody = (await regRes.json()) as { driver: { driverId: string } };
    const driverId = regBody.driver.driverId;
    const cookie = extractCookie(regRes, "openride_session");

    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      const upRes = await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ kind, dataBase64: FAKE_PNG_B64 }),
      });
      expect(upRes.status).toBe(201);
    }

    const appRes = await fetch(
      `${gw.url}/api/admin/verifications/${encodeURIComponent(driverId)}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
        body: JSON.stringify({
          decision: "APPROVED",
          cnhCategory: opts.cnhCategory,
          cnhExpiresAtIso: "2029-12-31T23:59:59.000Z",
          earConfirmed: opts.earConfirmed,
          crlvConfirmed: true,
          note: "Wave 17A automated verification",
        }),
      },
    );
    expect(appRes.status).toBe(200);
    return { driverId, cookie };
  }

  it("lets a verified CNH+EAR driver add delivery/freight/carpool roles on the SAME account & did:key, blocks non-EAR self-escalation, enforces CNH category and Zero-PII, and updates /api/public/roles live", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w17a-"));
    tempDirs.push(tmpDir);
    const reviewerPassword = "StrongReviewerPass!2026";
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      reviewerPassword,
      port: 0,
      dataDir: tmpDir,
    });
    gateways.push(gw);

    // Login reviewer
    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: reviewerPassword }),
    });
    expect(revLogin.status).toBe(200);
    const reviewerCookie = extractCookie(revLogin, "openride_reviewer_session");

    // 1. Verified CNH B + EAR driver (existing account!)
    const earDriver = await registerAndApprove(gw, reviewerCookie, {
      email: "motorista.multi@example.test",
      displayName: "Carlos Multi",
      primaryRole: "mobility.passenger.private",
      cnhCategory: "B",
      earConfirmed: true,
    });

    // Grab initial dashboard + did:key
    const dashBefore = (await (
      await fetch(`${gw.url}/api/me/dashboard`, { headers: { Cookie: earDriver.cookie } })
    ).json()) as {
      agentDid: string;
      primaryRole: string;
      serviceRoles: string[];
      roleEligibility: Array<{ role: string; allowedNow: boolean }>;
    };
    expect(dashBefore.agentDid).toMatch(/^did:key:z/);
    expect(dashBefore.primaryRole).toBe("mobility.passenger.private");
    const eligDeliveryCar = dashBefore.roleEligibility.find((r) => r.role === "logistics.delivery.car");
    const eligMoto = dashBefore.roleEligibility.find((r) => r.role === "logistics.delivery.moto");
    expect(eligDeliveryCar?.allowedNow).toBe(true);
    expect(eligMoto?.allowedNow).toBe(false); // Cat B cannot activate Cat A moto!

    // 2. Driver adds Delivery (Car), Freight (Light) & Carpool WITHOUT creating a second account!
    const updRes = await fetch(`${gw.url}/api/me/agent-profile`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: earDriver.cookie },
      body: JSON.stringify({
        primaryRole: "mobility.passenger.private",
        serviceRoles: [
          "mobility.passenger.private",
          "logistics.delivery.car",
          "logistics.freight.light",
          "mobility.carpool.cost_share",
        ],
        jobTitle: "Motorista Particular & Entregas Rápidas",
      }),
    });
    expect(updRes.status).toBe(200);
    const updBody = (await updRes.json()) as {
      ok: boolean;
      agentDid: string;
      serviceRoles: string[];
      jobTitle: string;
      attestationsCount: number;
    };
    expect(updBody.ok).toBe(true);
    expect(updBody.agentDid).toBe(dashBefore.agentDid); // EXACT SAME did:key!
    expect(updBody.serviceRoles).toEqual([
      "mobility.passenger.private",
      "logistics.delivery.car",
      "logistics.freight.light",
      "mobility.carpool.cost_share",
    ]);
    expect(updBody.jobTitle).toBe("Motorista Particular & Entregas Rápidas");
    expect(updBody.attestationsCount).toBeGreaterThanOrEqual(4);

    // 3. Directory discovery & /api/public/roles immediately reflect the new roles + signed AgentCard
    const discDelivery = (await (
      await fetch(`${gw.url}/api/directory/discover?role=logistics.delivery.car`)
    ).json()) as { agents: Array<{ driverId: string; cardSignatureVerified: boolean; jobTitle: string }> };
    expect(discDelivery.agents.some((a) => a.driverId === earDriver.driverId && a.cardSignatureVerified)).toBe(true);

    const rolesCatalog = (await (await fetch(`${gw.url}/api/public/roles`)).json()) as {
      totalActiveAgents: number;
      roles: Array<{ role: string; activeAgentsCount: number }>;
    };
    expect(rolesCatalog.totalActiveAgents).toBe(1);
    expect(rolesCatalog.roles.find((r) => r.role === "logistics.delivery.car")?.activeAgentsCount).toBe(1);
    expect(rolesCatalog.roles.find((r) => r.role === "mobility.carpool.cost_share")?.activeAgentsCount).toBe(1);

    // 4. Cat B driver MUST be blocked from adding Cat A moto delivery
    const motoRes = await fetch(`${gw.url}/api/me/agent-profile`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: earDriver.cookie },
      body: JSON.stringify({
        primaryRole: "logistics.delivery.moto",
        serviceRoles: ["logistics.delivery.moto"],
      }),
    });
    expect(motoRes.status).toBe(403);
    const motoErr = (await motoRes.json()) as { code: string };
    expect(motoErr.code).toBe("ROLE_COMPLIANCE_CNH_CATEGORY_MISMATCH");

    // 5. LGPD Zero-PII MUST reject phone number or license plate in jobTitle
    const piiRes = await fetch(`${gw.url}/api/me/agent-profile`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: earDriver.cookie },
      body: JSON.stringify({
        primaryRole: "logistics.delivery.car",
        serviceRoles: ["logistics.delivery.car"],
        jobTitle: "Entregas 24h WhatsApp (41) 99888-7766",
      }),
    });
    expect(piiRes.status).toBe(422);
    const piiErr = (await piiRes.json()) as { code: string };
    expect(piiErr.code).toBe("LGPD_PII_IN_PUBLIC_METADATA");

    // 6. Non-EAR Carpool account MUST be strictly blocked from self-escalating to mobility.passenger.private!
    const carpoolOnly = await registerAndApprove(gw, reviewerCookie, {
      email: "carona.only@example.test",
      displayName: "Ana Carona",
      primaryRole: "mobility.carpool.cost_share",
      cnhCategory: "B",
      earConfirmed: false,
    });
    const escalateRes = await fetch(`${gw.url}/api/me/agent-profile`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: carpoolOnly.cookie },
      body: JSON.stringify({
        primaryRole: "mobility.passenger.private",
        serviceRoles: ["mobility.passenger.private", "mobility.carpool.cost_share"],
      }),
    });
    expect(escalateRes.status).toBe(403);
    const escErr = (await escalateRes.json()) as { code: string };
    expect(escErr.code).toBe("ROLE_COMPLIANCE_UPGRADE_REQUIRED");
  });
});
