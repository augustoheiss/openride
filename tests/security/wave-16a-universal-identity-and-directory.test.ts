import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  assertNoPiiInAgentCardMetadata,
  didKeyToPublicKeyJwk,
  generateAgentIdentityKeyPair,
  publicKeyJwkToDidKey,
  signAgentCardPayload,
  signComplianceAttestation,
  verifyAgentCardSelfSignature,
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

describe("Wave 16A — Sovereign Ed25519 Identity, Signed AgentCards, LGPD Attestations & Role Discovery", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("round-trips Ed25519 did:key, detects AgentCard tampering, enforces Zero-PII on jobTitle, and validates attestations", async () => {
    const agent = await generateAgentIdentityKeyPair();
    const issuer = await generateAgentIdentityKeyPair();

    expect(agent.agentDid.startsWith("did:key:z")).toBe(true);
    const decodedJwk = didKeyToPublicKeyJwk(agent.agentDid);
    expect(decodedJwk.x).toBe(agent.publicKeyJwk.x);
    expect(publicKeyJwkToDidKey(decodedJwk)).toBe(agent.agentDid);

    // Self-sign an AgentCard and prove tampering breaks signature verification
    const sampleCard: Record<string, unknown> = {
      name: "Agente Teste",
      supportedInterfaces: [{ url: "https://agent.example.com/a2a/jsonrpc", protocolVersion: "1.0" }],
      capabilities: {
        extensions: [
          {
            uri: "https://openride.dev/ext/dispatch/v2",
            params: {
              protocolVersion: "0.2.0",
              agentId: "agt-01",
              agentDid: agent.agentDid,
              keyThumbprint: agent.keyThumbprint,
              publicKeyJwk: agent.publicKeyJwk,
              displayName: "Agente Teste",
              jobTitle: "Motorista Executivo",
              primaryRole: "mobility.passenger.private",
              serviceRoles: ["mobility.passenger.private"],
              serviceArea: { city: "Curitiba", state: "PR", coverageZones: ["Centro"], h3Cells: [] },
              capabilities: {},
              settlementRails: ["pix_direct"],
              acceptsScheduled: true,
              acceptsOnDemand: true,
              supportsHandoff: true,
              supportsCrossRoleComposition: false,
              attestations: [],
            },
          },
        ],
      },
      signatures: [],
    };

    const sig = await signAgentCardPayload(sampleCard, agent, "2026-12-19T12:00:00.000Z");
    sampleCard.signatures = [sig];
    const verified = await verifyAgentCardSelfSignature(sampleCard, agent.agentDid);
    expect(verified.valid).toBe(true);
    expect(verified.agentDid).toBe(agent.agentDid);
    expect(verified.keyThumbprint).toBe(agent.keyThumbprint);

    // Tamper with URL after signing -> MUST fail!
    const tampered = structuredClone(sampleCard);
    (tampered.supportedInterfaces as Array<{ url: string }>)[0]!.url =
      "https://evil.example.com/a2a/jsonrpc";
    await expect(verifyAgentCardSelfSignature(tampered, agent.agentDid)).rejects.toThrow(
      /Invalid AgentCard signature/i,
    );

    // LGPD Zero-PII guard must reject phone numbers or plates leaked inside jobTitle
    expect(() =>
      assertNoPiiInAgentCardMetadata({
        displayName: "Guincho Sul",
        jobTitle: "Guincho 24h (41) 99988-7766",
      }),
    ).toThrow(/PII detected/i);
    expect(() =>
      assertNoPiiInAgentCardMetadata({
        displayName: "Guincho Sul",
        jobTitle: "Guincho Placa ABC1D23",
      }),
    ).toThrow(/PII detected/i);

    // Attestation issuance, verification, expiry & revocation checks
    const attJws = await signComplianceAttestation(
      {
        attestationId: "att_test_001",
        issuerDid: "did:web:openride.dev",
        issuerDisplayName: "OpenRide Test Verifier",
        subjectDid: agent.agentDid,
        serviceRole: "mobility.passenger.private",
        verificationLevel: "kyc_verified",
        claims: {
          identityVerified: true,
          cnhValid: true,
          cnhCategory: "B",
          earConfirmed: true,
          crlvConfirmed: true,
          appInsuranceConfirmed: true,
        },
        issuedAtIso: "2026-12-19T12:00:00.000Z",
        expiresAtIso: "2027-12-19T12:00:00.000Z",
      },
      issuer.privateKeyJwk,
    );

    const okAtt = await verifyComplianceAttestation(attJws, issuer.publicKeyJwk, {
      expectedSubjectDid: agent.agentDid,
      expectedServiceRole: "mobility.passenger.private",
      nowMs: Date.parse("2026-12-20T00:00:00.000Z"),
    });
    expect(okAtt.verified).toBe(true);
    expect(okAtt.payload.claims.earConfirmed).toBe(true);

    // Revoked attestation MUST fail
    await expect(
      verifyComplianceAttestation(attJws, issuer.publicKeyJwk, {
        nowMs: Date.parse("2026-12-20T00:00:00.000Z"),
        revokedAttestationIds: new Set(["att_test_001"]),
      }),
    ).rejects.toThrow(/revoked/i);

    // Expired attestation MUST fail
    await expect(
      verifyComplianceAttestation(attJws, issuer.publicKeyJwk, {
        nowMs: Date.parse("2028-01-01T00:00:00.000Z"),
      }),
    ).rejects.toThrow(/expired/i);

    // W3C did:web with percent-encoded custom port (%3A4101) MUST succeed for self-hosted/staging nodes
    const portAttJws = await signComplianceAttestation(
      {
        attestationId: "att_test_port_002",
        issuerDid: "did:web:127.0.0.1%3A4101",
        issuerDisplayName: "OpenRide Staging Node",
        subjectDid: agent.agentDid,
        serviceRole: "roadside.tow_truck",
        verificationLevel: "kyc_verified",
        claims: { identityVerified: true, earConfirmed: false, crlvConfirmed: true, appInsuranceConfirmed: false },
        issuedAtIso: "2026-12-19T12:00:00.000Z",
        expiresAtIso: "2027-12-19T12:00:00.000Z",
      },
      issuer.privateKeyJwk,
    );
    const okPortAtt = await verifyComplianceAttestation(portAttJws, issuer.publicKeyJwk, {
      expectedIssuerDid: "did:web:127.0.0.1%3A4101",
      expectedSubjectDid: agent.agentDid,
      nowMs: Date.parse("2026-12-20T00:00:00.000Z"),
    });
    expect(okPortAtt.verified).toBe(true);

    // Malformed percent-encoding in did:web host (e.g., %2F path traversal) MUST fail
    await expect(
      signComplianceAttestation(
        {
          attestationId: "att_test_bad_did",
          issuerDid: "did:web:example.com%2Fevil",
          issuerDisplayName: "Bad Issuer",
          subjectDid: agent.agentDid,
          serviceRole: "roadside.tow_truck",
          verificationLevel: "kyc_verified",
          claims: { identityVerified: true, earConfirmed: false, crlvConfirmed: false, appInsuranceConfirmed: false },
          issuedAtIso: "2026-12-19T12:00:00.000Z",
          expiresAtIso: "2027-12-19T12:00:00.000Z",
        },
        issuer.privateKeyJwk,
      ),
    ).rejects.toThrow(/did:web/i);
  });

  it("provisions persistent did:key, publishes issuer/revocations, signs live AgentCards, verifies KYC attestations and revokes on LGPD delete", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w16a-"));
    const reviewerPassword = "StrongReviewerPass!2026";
    const gw: RunningPilotGateway = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir: tmpDir,
      reviewerPassword,
      networkSecret: "w16a-network-secret-test-minimum-32-chars-ok",
      pixWebhookSecret: "w16a-pix-webhook-secret-test-minimum-32-chars",
      kycVaultKey: "w16a-kyc-vault-key-test-minimum-32-chars-ok",
      startFleetSimulator: false,
    });
    cleanups.push(async () => {
      await gw.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    // 1. Public Issuer Document & Root Hub AgentCard
    const issuerRes = await fetch(`${gw.url}/.well-known/openride-issuer.json`);
    expect(issuerRes.status).toBe(200);
    const issuerDoc = (await issuerRes.json()) as {
      issuerDid: string;
      publicKeyJwk: Record<string, unknown>;
      keyThumbprint: string;
    };
    expect(issuerDoc.issuerDid.startsWith("did:web:")).toBe(true);
    expect(issuerDoc.publicKeyJwk.crv).toBe("Ed25519");

    const rootCardRes = await fetch(`${gw.url}/.well-known/agent-card.json`);
    expect(rootCardRes.status).toBe(200);
    const rootCard = (await rootCardRes.json()) as { metadata: Record<string, unknown> };
    expect(rootCard.metadata.dispatchProtocolVersion).toBe("0.2.0");
    expect(Array.isArray(rootCard.metadata.supportedRoles)).toBe(true);

    // 2. Register real driver -> receives Ed25519 did:key immediately
    const regRes = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "sovereign-driver@example.test",
        password: "DriverPassword123!",
        displayName: "Marcos Soberano",
        jobTitle: "Motorista Executivo Aeroporto",
        city: "Curitiba",
        state: "PR",
        vehicleClass: "executive",
        baseLocation: { lat: -25.4284, lng: -49.2733 },
        hasEarDeclaration: true,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(regRes.status).toBe(201);
    const regJson = (await regRes.json()) as {
      driver: { driverId: string; agentDid: string; jobTitle: string; primaryRole: string };
    };
    const driverCookie = extractCookie(regRes, "openride_session");
    const driverId = regJson.driver.driverId;
    const agentDid = regJson.driver.agentDid;
    expect(agentDid.startsWith("did:key:z")).toBe(true);
    expect(regJson.driver.jobTitle).toBe("Motorista Executivo Aeroporto");
    expect(regJson.driver.primaryRole).toBe("mobility.passenger.private");

    // 3. Upload CNH+EAR & CRLV-e docs and approve as reviewer
    for (const kind of ["cnh_ear", "vehicle_crlv"] as const) {
      const up = await fetch(`${gw.url}/api/me/verification/documents`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: driverCookie },
        body: JSON.stringify({
          kind,
          dataBase64: TINY_PNG_B64,
        }),
      });
      expect(up.status).toBe(201);
    }

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: reviewerPassword }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = extractCookie(revLogin, "openride_reviewer_session");

    const approveRes = await fetch(`${gw.url}/api/admin/verifications/${driverId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: revCookie },
      body: JSON.stringify({
        decision: "APPROVED",
        earConfirmed: true,
        crlvConfirmed: true,
        cnhCategory: "B",
        cnhExpiresAtIso: "2029-12-31T23:59:59.000Z",
      }),
    });
    expect(approveRes.status).toBe(200);

    // 4. Fetch live /.well-known/agent-card.json -> verify Ed25519 self-signature AND Issuer Attestation!
    const cardRes = await fetch(`${gw.url}/a2a/${encodeURIComponent(driverId)}/.well-known/agent-card.json`);
    expect(cardRes.status).toBe(200);
    const liveCard = (await cardRes.json()) as Record<string, unknown>;
    const sigCheck = await verifyAgentCardSelfSignature(liveCard, agentDid);
    expect(sigCheck.valid).toBe(true);

    const exts = (liveCard.capabilities as { extensions: Array<{ uri: string; params: Record<string, unknown> }> })
      .extensions;
    const v2 = exts.find((e) => e.uri === "https://openride.dev/ext/dispatch/v2");
    expect(v2).toBeDefined();
    expect(v2!.params.jobTitle).toBe("Motorista Executivo Aeroporto");
    const attestations = v2!.params.attestations as string[];
    expect(attestations.length).toBe(1);

    const verifiedAtt = await verifyComplianceAttestation(
      attestations[0]!,
      issuerDoc.publicKeyJwk as Parameters<typeof verifyComplianceAttestation>[1],
      {
        expectedSubjectDid: agentDid,
        expectedIssuerDid: issuerDoc.issuerDid,
        expectedServiceRole: "mobility.passenger.private",
      },
    );
    expect(verifiedAtt.verified).toBe(true);
    expect(verifiedAtt.payload.claims.earConfirmed).toBe(true);

    // 5. Discover via Federated Directory by role + exact agentDid
    const discRes = await fetch(
      `${gw.url}/api/directory/discover?role=mobility.passenger.private&agentDid=${encodeURIComponent(agentDid)}&verifiedOnly=true`,
    );
    expect(discRes.status).toBe(200);
    const discJson = (await discRes.json()) as {
      agents: Array<{ driverId: string; agentDid: string; jobTitle: string; cardSignatureVerified: boolean }>;
    };
    expect(discJson.agents.length).toBe(1);
    expect(discJson.agents[0]!.driverId).toBe(driverId);
    expect(discJson.agents[0]!.agentDid).toBe(agentDid);
    expect(discJson.agents[0]!.jobTitle).toBe("Motorista Executivo Aeroporto");
    expect(discJson.agents[0]!.cardSignatureVerified).toBe(true);

    // 6. LGPD Art. 18 Account Deletion -> revokes attestation publicly (zero PII) & removes key
    const delRes = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: driverCookie },
      body: JSON.stringify({ password: "DriverPassword123!" }),
    });
    expect(delRes.status).toBe(200);
    const delJson = (await delRes.json()) as { erasureReceipt: { revokedAttestations: number } };
    expect(delJson.erasureReceipt.revokedAttestations).toBeGreaterThanOrEqual(1);

    const revListRes = await fetch(`${gw.url}/.well-known/openride-revocations.json`);
    expect(revListRes.status).toBe(200);
    const revListJson = (await revListRes.json()) as {
      revocations: Array<{ attestationId: string; revokedAtIso: string }>;
    };
    expect(
      revListJson.revocations.some((r) => r.attestationId === verifiedAtt.payload.attestationId),
    ).toBe(true);
  });
});
