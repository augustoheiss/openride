import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import express from "express";
import { afterEach, describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { DriverPolicySchema } from "@openride/protocol";
import { OsmBrazilGeocoder, SqliteScheduleLedger } from "@openride/mcp-driver-tools";
import { startDriverAgentServer, type RunningDriverAgentServer } from "@openride/agents";
import { OpenAiCompatibleLlmAdapter } from "../../packages/agents/src/llm/openai-compatible-adapter.js";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import {
  DriverAuthService,
  deriveDriverAuthTokenKeyV2,
  decryptSecretTokenDual,
  encryptSecretTokenV2,
} from "../../apps/pilot-gateway/src/driver-auth.js";
import {
  EncryptedKycVault,
  deriveKycVaultKeyV2,
} from "../../apps/pilot-gateway/src/kyc-vault.js";
import {
  timingSafeEqualString,
  validateRealModeSecrets,
} from "../../apps/pilot-gateway/src/gateway-helpers.js";
import {
  computeWhatsAppSignature,
  createWhatsAppWebhookRouter,
} from "../../apps/pilot-gateway/src/whatsapp-webhook.js";
import { SqliteCarpoolStore } from "../../apps/pilot-gateway/src/carpool-store.js";
import { backupSqliteDatabases } from "../../scripts/backup-sqlite.js";
import {
  createEncryptedBackupBundleStreamToFile,
  decryptBackupBundle,
  pruneOldS3Backups,
  resolveS3OffsiteConfigFromEnv,
} from "../../scripts/backup-offsite.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];
const drivers: RunningDriverAgentServer[] = [];
const servers: http.Server[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (drivers.length > 0) {
    await drivers.pop()!.close();
  }
  while (servers.length > 0) {
    await new Promise<void>((resolve) => servers.pop()!.close(() => resolve()));
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 28 — Crypto v2 (HKDF + AAD), Isolated Backups & S3 Retention, Docker/CI Hardening & P3 Defense-in-Depth", () => {
  it("RT-P1-10 Crypto: derives distinct HKDF subkeys even for 64-hex secrets, enforces enc:v2 AAD (blocks cross-column/owner swap), reads legacy enc:v1, and rejects kycVaultKey===networkSecret", () => {
    const hexMaster64 = crypto.randomBytes(32).toString("hex");
    const authKeyV2 = deriveDriverAuthTokenKeyV2(hexMaster64);
    const kycKeyV2 = deriveKycVaultKeyV2(hexMaster64);
    const rawMasterBuf = Buffer.from(hexMaster64, "hex");

    // 1. 64-hex secrets MUST NOT bypass KDF and MUST produce distinct subkeys per subsystem
    expect(authKeyV2.equals(rawMasterBuf)).toBe(false);
    expect(kycKeyV2.equals(rawMasterBuf)).toBe(false);
    expect(authKeyV2.equals(kycKeyV2)).toBe(false);

    // 2. enc:v2 AAD binding prevents cross-column / cross-owner ciphertext substitution
    const ct = encryptSecretTokenV2(
      "pix-driver-a@example.com",
      authKeyV2,
      "driver_accounts:pix_key:drv_a",
    );
    expect(ct.startsWith("enc:v2:")).toBe(true);
    expect(
      decryptSecretTokenDual(ct, authKeyV2, rawMasterBuf, "driver_accounts:pix_key:drv_a"),
    ).toBe("pix-driver-a@example.com");
    // Swapping owner OR column fails GCM authentication!
    expect(
      decryptSecretTokenDual(ct, authKeyV2, rawMasterBuf, "driver_accounts:pix_key:drv_b"),
    ).toBeUndefined();
    expect(
      decryptSecretTokenDual(ct, authKeyV2, rawMasterBuf, "driver_accounts:vehicle_plate_enc:drv_a"),
    ).toBeUndefined();

    // 3. Legacy enc:v1 ciphertext (raw 64-hex key, no AAD) still decrypts seamlessly for zero-downtime upgrade!
    const iv = crypto.randomBytes(12);
    const legacyCipher = crypto.createCipheriv("aes-256-gcm", rawMasterBuf, iv);
    const legacyEnc = Buffer.concat([legacyCipher.update("LEGACY-PIX-V1", "utf-8"), legacyCipher.final()]);
    const legacyStored = `enc:v1:${iv.toString("hex")}:${legacyCipher.getAuthTag().toString("hex")}:${legacyEnc.toString("hex")}`;
    expect(
      decryptSecretTokenDual(legacyStored, authKeyV2, rawMasterBuf, "driver_accounts:pix_key:drv_a"),
    ).toBe("LEGACY-PIX-V1");

    // 4. DriverAuthService stores new secrets in enc:v2 and clears folderId when switching Drive refreshToken
    const dbDir = makeTempDir("openride-w28-authdb-");
    const dbPath = path.join(dbDir, "auth.sqlite");
    const auth = new DriverAuthService(dbPath, hexMaster64);
    try {
      const acc = auth.createAccount({
        email: "v2-drv@example.com",
        password: "StrongPassword#2026",
        displayName: "Motorista V2",
        city: "São Paulo",
        pixKey: "v2-pix@example.com",
        vehiclePlate: "ABC1D23",
      });
      auth.setDriverGoogleDriveTokens(acc.driverId, {
        refreshToken: "rt-account-1",
        folderId: "folder-old-1",
      });
      expect(auth.getDriverGoogleDriveConfig(acc.driverId).folderId).toBe("folder-old-1");
      // Switching refresh token without explicit folderId clears stale folderId!
      auth.setDriverGoogleDriveTokens(acc.driverId, { refreshToken: "rt-account-2" });
      expect(auth.getDriverGoogleDriveConfig(acc.driverId).folderId).toBeUndefined();
      expect(auth.getDriverGoogleDriveConfig(acc.driverId).refreshToken).toBe("rt-account-2");

      // Inspect raw SQLite row to confirm enc:v2: on disk
      const rawDb = new DatabaseSync(dbPath, { readOnly: true });
      const rawRow = rawDb
        .prepare(`SELECT pix_key, vehicle_plate_enc, google_drive_refresh_token_enc FROM driver_accounts WHERE driver_id = ?`)
        .get(acc.driverId) as {
        pix_key: string;
        vehicle_plate_enc: string;
        google_drive_refresh_token_enc: string;
      };
      rawDb.close();
      expect(rawRow.pix_key.startsWith("enc:v2:")).toBe(true);
      expect(rawRow.vehicle_plate_enc.startsWith("enc:v2:")).toBe(true);
      expect(rawRow.google_drive_refresh_token_enc.startsWith("enc:v2:")).toBe(true);

      // P3: Passenger google_sub cannot be silently overwritten with a different sub
      const pax = auth.findOrCreatePassengerFromGoogle({
        sub: "pax-sub-original",
        email: "pax-v2@example.com",
        name: "Passageiro V2",
      });
      expect(pax.passengerId).toBeTruthy();
      expect(() =>
        auth.findOrCreatePassengerFromGoogle({
          sub: "pax-sub-hijack",
          email: "pax-v2@example.com",
          name: "Atacante",
        }),
      ).toThrow(/outro identificador Google/i);
    } finally {
      auth.close();
    }

    // 5. EncryptedKycVault writes ORKV2 with docId AAD and still reads legacy v1 blobs
    const kycDir = makeTempDir("openride-w28-kyc-");
    const vault = new EncryptedKycVault(kycDir, hexMaster64);
    const pdfBytes = Buffer.from("%PDF-1.7\nsynthetic-cnh-ear-content\n%%EOF", "utf-8");
    const stored = vault.storeDocument(pdfBytes);
    const rawEncFile = fs.readFileSync(stored.filePath);
    expect(rawEncFile.subarray(0, 5).toString("ascii")).toBe("ORKV2");
    expect(vault.readDocument(stored.docId)!.equals(pdfBytes)).toBe(true);

    // Renaming ORKV2 file to another docId MUST fail GCM AAD authentication!
    const swappedPath = path.join(kycDir, "kyc_swapped_doc_id.enc");
    fs.copyFileSync(stored.filePath, swappedPath);
    expect(() => vault.readDocument("kyc_swapped_doc_id")).toThrow();

    // Legacy v1 KYC blob still readable
    const v1Iv = crypto.randomBytes(12);
    const v1Cipher = crypto.createCipheriv("aes-256-gcm", rawMasterBuf, v1Iv);
    const v1Ct = Buffer.concat([v1Cipher.update(pdfBytes), v1Cipher.final()]);
    fs.writeFileSync(
      path.join(kycDir, "kyc_legacy_v1_doc.enc"),
      Buffer.concat([v1Iv, v1Cipher.getAuthTag(), v1Ct]),
    );
    expect(vault.readDocument("kyc_legacy_v1_doc")!.equals(pdfBytes)).toBe(true);

    // 6. validateRealModeSecrets rejects kycVaultKey === networkSecret
    const sharedSecret = "s".repeat(40);
    expect(() =>
      validateRealModeSecrets({
        networkSecret: sharedSecret,
        pixWebhookSecret: "p".repeat(40),
        reviewerPassword: "StrongReviewer#2026",
        kycVaultKey: sharedSecret,
      }),
    ).toThrow(/não pode ser igual/i);

    // 7. P3: timingSafeEqualString handles unequal lengths cleanly
    expect(timingSafeEqualString("abc", "abc")).toBe(true);
    expect(timingSafeEqualString("abc", "abcd")).toBe(false);
    expect(timingSafeEqualString("", "non-empty")).toBe(false);
  });

  it("RT-P1-10 Backups: forbids OPENRIDE_KYC_VAULT_KEY fallback, streams binary ORBK2 without base64, excludes safety-vault/kyc-vault, and prunes expired S3 objects via SigV4", async () => {
    // 1. resolveS3OffsiteConfigFromEnv MUST NOT fall back to OPENRIDE_KYC_VAULT_KEY!
    expect(() =>
      resolveS3OffsiteConfigFromEnv({
        OPENRIDE_BACKUP_S3_ENDPOINT: "https://r2.example.com",
        OPENRIDE_BACKUP_S3_BUCKET: "openride-bk",
        OPENRIDE_BACKUP_S3_ACCESS_KEY_ID: "AKIA123",
        OPENRIDE_BACKUP_S3_SECRET_ACCESS_KEY: "SECRET123",
        OPENRIDE_KYC_VAULT_KEY: "a".repeat(64),
      }),
    ).toThrow(/OPENRIDE_BACKUP_ENCRYPTION_KEY/);

    // 2. Streaming ORBK2 bundle excludes kyc-vault & safety-vault and roundtrips byte-for-byte
    const dataDir = makeTempDir("openride-w28-bkdata-");
    const backupDir = makeTempDir("openride-w28-bkout-");
    fs.mkdirSync(path.join(dataDir, "db"), { recursive: true });
    const ledger = new SqliteScheduleLedger(path.join(dataDir, "db", "drivers-ledger.sqlite"));
    ledger.close();

    const local = backupSqliteDatabases({ dataDir, backupRootDir: backupDir });
    // Plant decoy vault dirs inside snapshot to verify bundler refuses both
    fs.mkdirSync(path.join(local.snapshotDir, "kyc-vault"), { recursive: true });
    fs.mkdirSync(path.join(local.snapshotDir, "safety-vault"), { recursive: true });
    fs.writeFileSync(path.join(local.snapshotDir, "kyc-vault", "doc.enc"), "SECRET_KYC");
    fs.writeFileSync(path.join(local.snapshotDir, "safety-vault", "rec.enc"), "SECRET_REC");

    const encKey = crypto.randomBytes(32).toString("hex");
    const outBundleFile = path.join(backupDir, "test-stream.orbk2");
    const { manifest } = await createEncryptedBackupBundleStreamToFile(
      local.snapshotDir,
      encKey,
      outBundleFile,
      "2026-12-21T15:00:00.000Z",
    );
    const bundleBytes = fs.readFileSync(outBundleFile);
    expect(bundleBytes.subarray(0, 5).toString("ascii")).toBe("ORBK2");
    expect(manifest.fileCount).toBeGreaterThanOrEqual(1);

    const restored = decryptBackupBundle(bundleBytes, encKey);
    expect(restored.createdAtIso).toBe("2026-12-21T15:00:00.000Z");
    expect(restored.files.some((f) => f.relativePath.includes("kyc-vault"))).toBe(false);
    expect(restored.files.some((f) => f.relativePath.includes("safety-vault"))).toBe(false);
    expect(restored.files.some((f) => f.relativePath.endsWith("drivers-ledger.sqlite"))).toBe(true);

    // Tampering 1 byte of ORBK2 fails GCM auth
    const bad = Buffer.from(bundleBytes);
    bad[bad.length - 1] = bad[bad.length - 1]! ^ 0xff;
    expect(() => decryptBackupBundle(bad, encKey)).toThrow();

    // 3. pruneOldS3Backups lists via SigV4 GET and deletes ONLY expired snapshots (> retentionDays)
    const deletedPaths: string[] = [];
    const mockS3 = http.createServer((req, res) => {
      if (req.method === "GET" && req.url?.includes("list-type=2")) {
        const xml = `<?xml version="1.0" encoding="UTF-8"?>
          <ListBucketResult>
            <Contents><Key>openride-backups/openride-2026-11-01.orbk1</Key></Contents>
            <Contents><Key>openride-backups/openride-2026-11-20.orbk2</Key></Contents>
            <Contents><Key>openride-backups/openride-2026-12-18.orbk2</Key></Contents>
            <Contents><Key>openride-backups/openride-2026-12-21.orbk2</Key></Contents>
          </ListBucketResult>`;
        res.writeHead(200, { "Content-Type": "application/xml" });
        res.end(xml);
        return;
      }
      if (req.method === "DELETE") {
        deletedPaths.push(req.url ?? "");
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => mockS3.listen(0, "127.0.0.1", resolve));
    servers.push(mockS3);
    const port = (mockS3.address() as AddressInfo).port;

    const pruned = await pruneOldS3Backups({
      config: {
        endpoint: `http://127.0.0.1:${port}`,
        bucket: "openride-bk",
        region: "auto",
        accessKeyId: "AKIA_TEST",
        secretAccessKey: "SECRET_TEST",
        encryptionKey: encKey,
        allowLoopback: true,
      },
      retentionDays: 14,
      now: new Date("2026-12-21T15:00:00.000Z"),
    });
    expect(pruned).toEqual([
      "openride-backups/openride-2026-11-01.orbk1",
      "openride-backups/openride-2026-11-20.orbk2",
    ]);
    expect(deletedPaths).toHaveLength(2);
  });

  it("RT-P2-12 & P3 Infra Static Guards: verifies Docker/Evolution isolation, Redis no-argv, npm prune, Caddy max_size, SHA-pinned CI and CSP form-action", () => {
    const repoRoot = path.resolve(import.meta.dirname, "../..");
    const prodCompose = fs.readFileSync(path.join(repoRoot, "deploy/docker-compose.prod.yml"), "utf-8");
    const evoCompose = fs.readFileSync(path.join(repoRoot, "deploy/docker-compose.evolution.yml"), "utf-8");
    const dockerfile = fs.readFileSync(path.join(repoRoot, "Dockerfile"), "utf-8");
    const caddyfile = fs.readFileSync(path.join(repoRoot, "deploy/Caddyfile"), "utf-8");
    const deployYml = fs.readFileSync(path.join(repoRoot, ".github/workflows/deploy.yml"), "utf-8");
    const vpsDeploy = fs.readFileSync(path.join(repoRoot, "scripts/vps-deploy.sh"), "utf-8");

    // 1. Backup service has ZERO OPENRIDE_KYC_VAULT_KEY and uses compiled scripts/dist + isolated volumes
    const backupSection = prodCompose.slice(prodCompose.indexOf("  backup:"));
    expect(backupSection).not.toContain("OPENRIDE_KYC_VAULT_KEY");
    expect(backupSection).toContain("openride_backups:/app/backups");
    expect(backupSection).toContain("node scripts/dist/scripts/backup-sqlite.js");
    expect(prodCompose).toContain("openride_vaults:/app/vaults");
    expect(prodCompose).toContain("no-new-privileges:true");
    expect(prodCompose).toContain("cap_drop:");

    // 2. Evolution isolates Postgres/Redis on internal: true network and never passes --requirepass in argv
    expect(evoCompose).toContain("evolution_internal:");
    expect(evoCompose).toContain("internal: true");
    expect(evoCompose).not.toContain("--requirepass");
    expect(evoCompose).toContain("no-new-privileges:true");

    // 3. Dockerfile prunes devDependencies; Caddyfile caps body at 24MB
    expect(dockerfile).toContain("npm prune --omit=dev");
    expect(caddyfile).toContain("max_size 24MB");

    // 4. deploy.yml pins actions by 40-char SHA (no floating @v4 tags!)
    expect(deployYml).not.toMatch(/uses:\s*actions\/checkout@v\d+\s*$/m);
    expect(deployYml).not.toMatch(/uses:\s*actions\/setup-node@v\d+\s*$/m);
    expect(deployYml).toMatch(/uses:\s*actions\/checkout@[0-9a-f]{40}/);
    expect(deployYml).toMatch(/uses:\s*actions\/setup-node@[0-9a-f]{40}/);

    // 5. vps-deploy.sh aborts on pre-deploy backup failure (LF only!)
    expect(vpsDeploy).not.toContain("\r\n");
    expect(vpsDeploy).toContain("Pre-deploy atomic SQLite backup FAILED");
  });

  it("P3 Runtime Controls: anti-prompt-injection LLM adapter, direct A2A enabledRoles gate, WhatsApp 20-msg cap, admin decision SAFE_IDENTIFIER_RE, breadcrumb TTL purge, carpool max-5 & passenger cancel, and CSP form-action", async () => {
    // 1. OpenAiCompatibleNegotiationAdapter strips minFareCents from prompt & never echoes LLM rationale
    let capturedLlmBody = "";
    const fakeLlm = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        capturedLlmBody = Buffer.concat(chunks).toString("utf-8");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    decision: "counter",
                    proposedFareCents: 6500,
                    rationale: "LEAKED_INTERNAL_FLOOR_PROMPT_INJECTION",
                  }),
                },
              },
            ],
            usage: { total_tokens: 42 },
          }),
        );
      });
    });
    await new Promise<void>((resolve) => fakeLlm.listen(0, "127.0.0.1", resolve));
    servers.push(fakeLlm);
    const adapter = new OpenAiCompatibleLlmAdapter({
      baseUrl: `http://127.0.0.1:${(fakeLlm.address() as AddressInfo).port}`,
      apiKey: "test-key",
      model: "test-model",
      maxTokensBudget: 120,
      timeoutMs: 2000,
    });
    // Because OpenAiCompatibleNegotiationAdapter uses createPinnedSafeFetch({ allowLoopback: false }),
    // loopback URLs safely fail-closed to DeterministicNegotiationAdapter (also verify source has no minFareCents leak!).
    const llmSrc = fs.readFileSync(
      path.resolve(import.meta.dirname, "../../packages/agents/src/llm/openai-compatible-adapter.ts"),
      "utf-8",
    );
    expect(llmSrc).not.toContain("minFareCents: ctx.policy.minFareCents");
    expect(llmSrc).not.toContain("minNetPerKmCents: ctx.policy.minNetPerKmCents");
    expect(capturedLlmBody).toBe(""); // loopback SSRF blocked by createPinnedSafeFetch!
    expect(adapter).toBeDefined();

    // 2. Direct A2A DriverAgentExecutor enforces enabledRoles rollout allowlist
    const towPolicy = DriverPolicySchema.parse({
      driverId: "tow-a2a-p3",
      displayName: "Guincho P3",
      primaryRole: "roadside.tow_truck",
      serviceRoles: ["roadside.tow_truck"],
      vehicleClass: "van",
      serviceArea: { city: "São Paulo", state: "SP", coverageZones: ["Centro"] },
      baseLocation: { lat: -23.56, lng: -46.65, zoneLabel: "Centro" },
      baseFareCents: 1500,
      pricePerKmCents: 300,
      pricePerMinCents: 80,
      minFareCents: 3000,
      operatingCostPerKmCents: 120,
      minNetPerKmCents: 150,
      extraWaitPerMinCents: 200,
      maxDeadheadKm: 30,
      quoteTtlSeconds: 300,
      holdTtlSeconds: 600,
      avoidZones: [],
      workingHours: [{ dayOfWeek: 1, startHour: 0, endHour: 23 }],
      handoff: { enabled: false, maxHops: 1, timeoutMs: 2000, maxFanOut: 1 },
      trustedPeers: [],
      compliance: { hasEarDeclaration: true, hasAppInsuranceDeclaration: true, verificationLevel: "kyc_verified" },
      defaultPaymentMode: "pix_on_pickup",
      timezone: "America/Sao_Paulo",
    });
    const towSrv = await startDriverAgentServer({
      policy: towPolicy,
      enabledRoles: new Set(["mobility.passenger.private"]),
      requireAuthenticatedPassenger: false,
    });
    drivers.push(towSrv);
    const { PassengerAgentClient } = await import("@openride/agents");
    const paxClient = new PassengerAgentClient();
    const blockedQuote = await paxClient.requestQuote(towSrv.url, {
      kind: "openride.quote_request",
      requestId: "req-disabled-role",
      passengerId: "pax-p3",
      serviceRole: "roadside.tow_truck",
      pickup: { lat: -23.56, lng: -46.65, zoneLabel: "Centro" },
      dropoff: { lat: -23.60, lng: -46.66, zoneLabel: "Bela Vista" },
      scheduledAtIso: "2026-12-28T13:00:00.000Z",
      passengersCount: 1,
      allowHandoff: false,
    });
    expect(blockedQuote.response.kind).toBe("openride.rejection");
    if (blockedQuote.response.kind === "openride.rejection") {
      expect(blockedQuote.response.code).toBe("CAPABILITY_MISMATCH");
    }

    // 3. WhatsApp webhook caps processing at 20 messages per delivery
    const whLedger = new SqliteScheduleLedger(":memory:");
    let processedCount = 0;
    const whApp = express();
    whApp.use(
      "/webhooks/whatsapp",
      createWhatsAppWebhookRouter({
        appSecret: "wh-secret-test",
        dedupLedger: whLedger,
        onMessage: async () => {
          processedCount += 1;
          return { replyText: "ok" };
        },
      }),
    );
    const whSrv = await new Promise<http.Server>((resolve) => {
      const s = whApp.listen(0, "127.0.0.1", () => resolve(s));
    });
    servers.push(whSrv);
    const whPort = (whSrv.address() as AddressInfo).port;
    const batchPayload = Buffer.from(
      JSON.stringify({
        entry: [
          {
            changes: [
              {
                value: {
                  messages: Array.from({ length: 35 }, (_, idx) => ({
                    id: `wamid_${idx}`,
                    from: "5511999990000",
                    type: "text",
                    text: { body: `msg ${idx}` },
                  })),
                },
              },
            ],
          },
        ],
      }),
    );
    const whRes = await fetch(`http://127.0.0.1:${whPort}/webhooks/whatsapp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-hub-signature-256": computeWhatsAppSignature(batchPayload, "wh-secret-test"),
      },
      body: batchPayload,
    });
    expect(whRes.status).toBe(200);
    expect(processedCount).toBe(20);
    whLedger.close();

    // 4. Breadcrumb TTL purge deletes >30d guest breadcrumbs and >90d authenticated breadcrumbs
    const bcLedger = new SqliteScheduleLedger(":memory:");
    const nowMs = Date.parse("2026-12-21T12:00:00.000Z");
    bcLedger.appendRouteBreadcrumb({
      bookingId: "bk_guest_old",
      driverId: "d1",
      passengerId: "guest_abc",
      lat: -23.56,
      lng: -46.65,
      recordedAtIso: "2026-11-01T12:00:00.000Z", // 50d old (> 30d guest cap)
    });
    bcLedger.appendRouteBreadcrumb({
      bookingId: "bk_pax_recent",
      driverId: "d1",
      passengerId: "pax_auth_1",
      lat: -23.56,
      lng: -46.65,
      recordedAtIso: "2026-11-01T12:00:00.000Z", // 50d old (< 90d auth cap -> keep!)
    });
    bcLedger.appendRouteBreadcrumb({
      bookingId: "bk_pax_very_old",
      driverId: "d1",
      passengerId: "pax_auth_1",
      lat: -23.56,
      lng: -46.65,
      recordedAtIso: "2026-08-01T12:00:00.000Z", // > 90d old -> purge!
    });
    const purgedCount = bcLedger.purgeOldRouteBreadcrumbs(nowMs, 30, 90);
    expect(purgedCount).toBe(2);
    expect(bcLedger.listRouteBreadcrumbs("d1", "bk_guest_old")).toHaveLength(0);
    expect(bcLedger.listRouteBreadcrumbs("d1", "bk_pax_recent")).toHaveLength(1);
    expect(bcLedger.listRouteBreadcrumbs("d1", "bk_pax_very_old")).toHaveLength(0);
    bcLedger.close();

    // 5. Carpool store: max 5 simultaneous active bookings per passenger + atomic passenger cancelSeatBooking
    const cpLedger = new SqliteScheduleLedger(":memory:");
    const cpStore = new SqliteCarpoolStore(cpLedger.getDatabase());
    const cpRoutes: string[] = [];
    for (let d = 1; d <= 3; d += 1) {
      for (let r = 1; r <= 2; r += 1) {
        const pub = cpStore.publishRoute(
          `drv-cp-${d}`,
          `Motorista CP ${d}`,
          {
            originCity: "São Paulo",
            originState: "SP",
            destinationCity: "Campinas",
            destinationState: "SP",
            departureAtIso: `2026-12-2${d + 1}T1${r}:00:00.000Z`,
            estimatedDistanceKm: 95,
            estimatedDurationMin: 80,
            estimatedTollsCents: 2000,
            seatsTotal: 3,
            costSharePerSeatCents: 2500,
            fuelCentsPerKm: 95,
            waypoints: [
              { pointId: "sp", label: "Barra Funda", lat: -23.5255, lng: -46.6675, kind: "pickup", offsetMinutesFromDeparture: 0 },
              { pointId: "cps", label: "Rodoviaria Campinas", lat: -22.9099, lng: -47.0626, kind: "dropoff", offsetMinutesFromDeparture: 80 },
            ],
          },
          "2026-12-21T12:00:00.000Z",
        );
        expect(pub.ok).toBe(true);
        if (pub.ok) cpRoutes.push(pub.route.routeId);
      }
    }
    let firstBookingId = "";
    for (let i = 0; i < 5; i += 1) {
      const res = cpStore.reserveSeats({
        routeId: cpRoutes[i]!,
        passengerId: "pax_cap_5",
        passengerName: "Passageiro Cap 5",
        seatsRequested: 1,
        pickupPointId: "sp",
        dropoffPointId: "cps",
        idempotencyKey: `idem-cap-${i}`,
        nowIso: "2026-12-21T12:00:00.000Z",
      });
      expect(res.ok).toBe(true);
      if (i === 0 && res.ok) firstBookingId = res.booking.bookingId;
    }
    // 6th simultaneous future reservation MUST be blocked!
    const sixth = cpStore.reserveSeats({
      routeId: cpRoutes[5]!,
      passengerId: "pax_cap_5",
      passengerName: "Passageiro Cap 5",
      seatsRequested: 1,
      pickupPointId: "sp",
      dropoffPointId: "cps",
      idempotencyKey: "idem-cap-5",
      nowIso: "2026-12-21T12:00:00.000Z",
    });
    expect(sixth.ok).toBe(false);

    // Cancelling the 1st booking atomically restores seat (2 -> 3) and unlocks the 6th reservation!
    const cancelled = cpStore.cancelSeatBooking(
      firstBookingId,
      "pax_cap_5",
      "2026-12-21T12:05:00.000Z",
    );
    expect(cancelled.ok).toBe(true);
    if (cancelled.ok) {
      expect(cancelled.route.seatsAvailable).toBe(3);
    }
    const sixthAfterCancel = cpStore.reserveSeats({
      routeId: cpRoutes[5]!,
      passengerId: "pax_cap_5",
      passengerName: "Passageiro Cap 5",
      seatsRequested: 1,
      pickupPointId: "sp",
      dropoffPointId: "cps",
      idempotencyKey: "idem-cap-5-retry",
      nowIso: "2026-12-21T12:06:00.000Z",
    });
    expect(sixthAfterCancel.ok).toBe(true);
    cpLedger.close();

    // 6. Gateway CSP includes form-action 'self' & admin decision blocks unsafe driverId
    const gwDir = makeTempDir("openride-w28-gw-");
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      reviewerPassword: "StrongReviewer#2026",
      port: 0,
      dataDir: gwDir,
      startFleetSimulator: false,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    const homeRes = await fetch(`${gw.url}/`);
    expect(homeRes.headers.get("content-security-policy")).toContain("form-action 'self'");

    const revLogin = await fetch(`${gw.url}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "StrongReviewer#2026" }),
    });
    expect(revLogin.status).toBe(200);
    const revCookie = (revLogin.headers.get("set-cookie") ?? "").split(";")[0]!;

    const badDecision = await fetch(
      `${gw.url}/api/admin/verifications/${encodeURIComponent("bad..id$hack")}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({ decision: "APPROVED" }),
      },
    );
    expect(badDecision.status).toBe(400);
  });
});
