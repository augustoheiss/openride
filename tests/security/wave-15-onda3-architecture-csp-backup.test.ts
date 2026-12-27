import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { SqliteScheduleLedger } from "@openride/mcp-driver-tools";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import type { EmailAlertNotifierPort } from "../../apps/pilot-gateway/src/email-alerts.js";
import { backupSqliteDatabases } from "../../scripts/backup-sqlite.js";
import {
  buildAwsSigV4PutHeaders,
  createEncryptedBackupBundle,
  decryptBackupBundle,
  resolveS3OffsiteConfigFromEnv,
  runBackupWithOffsiteAndAlerts,
  uploadEncryptedSnapshotToS3,
} from "../../scripts/backup-offsite.js";

const tempDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];
const httpServers: http.Server[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (gateways.length > 0) {
    const gw = gateways.pop();
    if (gw) await gw.close();
  }
  while (httpServers.length > 0) {
    const srv = httpServers.pop();
    if (srv) {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Wave 15 (Onda 3) — A2A Multiplexing, Encrypted Off-Site Backup, Strict CSP & Modular Architecture", () => {
  it("multiplexes multiple drivers on 1 TCP port + 1 shared SQLite ledger with LRU lazy-load, cross-driver idempotency & legacy DB migration", async () => {
    const dataDir = makeTempDir("openride-wave15-mux-");
    const dbDir = path.join(dataDir, "db");
    fs.mkdirSync(dbDir, { recursive: true });

    // Pre-seed a legacy per-driver SQLite database (v0.8 layout) to verify idempotent migration into drivers-ledger.sqlite
    const legacyDbPath = path.join(dbDir, "drv-legacy-v08.sqlite");
    const legacyLedger = new SqliteScheduleLedger(legacyDbPath);
    try {
      const futureStart = new Date(Date.now() + 5 * 3600_000).toISOString();
      const futureEnd = new Date(Date.now() + 6 * 3600_000).toISOString();
      const seededHold = legacyLedger.holdSlot({
        driverId: "drv-legacy-v08",
        quoteId: "q-legacy-01",
        requestId: "req-legacy-01",
        passengerId: "pax-legacy",
        startAtIso: futureStart,
        endAtIso: futureEnd,
        ttlSeconds: 600,
        fareCents: 4200,
        maxActiveHoldsPerPassenger: 5,
      });
      expect(seededHold.ok).toBe(true);
      const seededConfirm = legacyLedger.confirmSlot({
        driverId: "drv-legacy-v08",
        bookingId: "bk-legacy-01",
        quoteId: "q-legacy-01",
        requestId: "req-legacy-01",
        passengerId: "pax-legacy",
        startAtIso: futureStart,
        endAtIso: futureEnd,
        idempotencyKey: "idem-legacy-01",
        fareCents: 4200,
      });
      expect(seededConfirm.ok).toBe(true);
    } finally {
      legacyLedger.close();
    }

    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      maxWarmDriverRuntimes: 2,
    });
    gateways.push(gw);

    // 1. Legacy per-driver SQLite migrated into shared drivers-ledger.sqlite (and original file kept intact)
    expect(fs.existsSync(path.join(dbDir, "drivers-ledger.sqlite"))).toBe(true);
    expect(fs.existsSync(legacyDbPath)).toBe(true);
    const migratedSlots = gw.multiplexer.sharedLedger.listActiveSlots("drv-legacy-v08");
    expect(migratedSlots.some((s) => s.quoteId === "q-legacy-01" && s.status === "CONFIRMED")).toBe(true);

    // 2. Register 3 drivers and verify ALL share 1 gateway TCP port & 1 shared SQLite file (no extra db/<driverId>.sqlite)
    const driverIds: string[] = [];
    for (const suffix of ["alpha", "beta", "gamma"]) {
      const regRes = await fetch(`${gw.url}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          displayName: `Motorista ${suffix.toUpperCase()}`,
          email: `mux-${suffix}@example.com`,
          password: `MuxPass_${suffix}_2026!`,
          city: "Curitiba",
          state: "PR",
          vehicleClass: "sedan",
          baseLocation: { lat: -25.4372, lng: -49.2699 },
          coverageZones: ["Curitiba"],
          pricePerKmCents: 300,
          minFareCents: 2000,
          operatingCostPerKmCents: 100,
          minNetPerKmCents: 100,
          hasEarDeclaration: true,
          termsAccepted: true,
          vehicleModel: "Toyota Corolla",
          vehicleColor: "Prata",
          vehiclePlate: "ABC1D23",
        }),
      });
      expect(regRes.status).toBe(201);
      const regData = (await regRes.json()) as { driver?: { driverId?: string }; driverId?: string };
      const createdDriverId = regData.driver?.driverId ?? regData.driverId;
      expect(createdDriverId).toBeTruthy();
      driverIds.push(createdDriverId!);
    }

    expect(driverIds.length).toBe(3);
    for (const id of driverIds) {
      const srv = gw.drivers.get(id);
      expect(srv).toBeDefined();
      expect(srv!.port).toBe(gw.port);
      expect(srv!.url).toBe(`${gw.url}/a2a/${encodeURIComponent(id)}`);
      expect(fs.existsSync(path.join(dbDir, `${id}.sqlite`))).toBe(false);
    }

    // 3. Exercise all 3 drivers with maxWarmDriverRuntimes=2 -> LRU evictions happen transparently, all 3 answer quotes + confirms
    const scheduledBaseMs = Date.now() + 3 * 3600_000;
    const sharedIdempotencyKey = "shared-idem-across-drivers-wave15";

    for (let i = 0; i < driverIds.length; i++) {
      const id = driverIds[i]!;
      const cardRes = await fetch(`${gw.url}/a2a/${encodeURIComponent(id)}/.well-known/agent-card.json`);
      expect(cardRes.status).toBe(200);
      const card = (await cardRes.json()) as {
        url?: string;
        supportedInterfaces?: Array<{ url: string }>;
        name: string;
      };
      const cardUrl = card.supportedInterfaces?.[0]?.url ?? card.url ?? "";
      expect(cardUrl).toContain(`/a2a/${encodeURIComponent(id)}/jsonrpc`);

      const quoteRes = await fetch(`${gw.url}/api/public/quote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          driverId: id,
          passengerId: `pax-mux-${i}`,
          pickup: { lat: -25.4372, lng: -49.2699, zoneLabel: "Centro" },
          dropoff: { lat: -25.4519, lng: -49.2321, zoneLabel: "Jardim Botânico" },
          scheduledAtIso: new Date(scheduledBaseMs + i * 3600_000).toISOString(),
          allowHandoff: false,
        }),
      });
      expect(quoteRes.status).toBe(200);
      const quoteBody = (await quoteRes.json()) as {
        guestPassengerId?: string;
        response?: { kind?: string; quoteId?: string };
      };
      expect(quoteBody.response?.kind).toBe("openride.quote_offer");
      const quoteId = quoteBody.response!.quoteId!;
      const effectivePassengerId = quoteBody.guestPassengerId ?? `pax-mux-${i}`;

      // Confirm using the EXACT SAME idempotencyKey across distinct drivers to verify composite UNIQUE (driver_id, idempotency_key)
      const confirmRes = await fetch(`${gw.url}/api/public/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          quoteId,
          passengerId: effectivePassengerId,
          idempotencyKey: sharedIdempotencyKey,
        }),
      });
      expect(confirmRes.status).toBe(200);
      const confirmBody = (await confirmRes.json()) as { response?: { kind?: string; providerDriverId?: string } };
      expect(confirmBody.response?.kind).toBe("openride.booking_receipt");
      expect(confirmBody.response?.providerDriverId).toBe(id);

      expect(gw.multiplexer.warmRuntimeCount).toBeLessThanOrEqual(2);
    }

    // At least 1 LRU eviction must have occurred after warming 3 drivers with cap=2
    expect(gw.multiplexer.evictionCount).toBeGreaterThanOrEqual(1);

    // Re-hitting the evicted first driver warms it back seamlessly
    const reHealthRes = await fetch(`${gw.url}/a2a/${encodeURIComponent(driverIds[0]!)}/health`);
    expect(reHealthRes.status).toBe(200);
    expect(gw.multiplexer.warmRuntimeCount).toBeLessThanOrEqual(2);

    // 4. Docker / VPS wildcard bind (`host: "0.0.0.0"`) with pre-existing approved drivers must normalize
    // internal A2A origins to 127.0.0.1 (never crashing SSRF guard on 0.0.0.0!)
    await gw.close();
    gateways.pop();
    const gwWildcard = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      host: "0.0.0.0",
      port: 0,
      dataDir,
    });
    gateways.push(gwWildcard);
    const bootedFirst = gwWildcard.drivers.get(driverIds[0]!);
    expect(bootedFirst).toBeDefined();
    expect(bootedFirst!.url).toBe(`http://127.0.0.1:${gwWildcard.port}/a2a/${encodeURIComponent(driverIds[0]!)}`);
    const wildcardCardRes = await fetch(
      `http://127.0.0.1:${gwWildcard.port}/a2a/${encodeURIComponent(driverIds[0]!)}/.well-known/agent-card.json`,
    );
    expect(wildcardCardRes.status).toBe(200);
  });

  it("creates AES-256-GCM ORBK1 backup bundles excluding kyc-vault, uploads via AWS SigV4 with SSRF guard, and alerts on failure", async () => {
    const dataDir = makeTempDir("openride-wave15-backup-");
    const dbDir = path.join(dataDir, "db");
    const backupRoot = path.join(dataDir, "backups");
    fs.mkdirSync(dbDir, { recursive: true });
    fs.mkdirSync(path.join(dataDir, "policies"), { recursive: true });

    // Create a real SQLite DB + policy file
    const ledger = new SqliteScheduleLedger(path.join(dbDir, "drivers-ledger.sqlite"));
    try {
      ledger.holdSlot({
        driverId: "drv-bk-1",
        quoteId: "q-bk-1",
        requestId: "req-bk-1",
        passengerId: "pax-bk-1",
        startAtIso: new Date(Date.now() + 3600_000).toISOString(),
        endAtIso: new Date(Date.now() + 5400_000).toISOString(),
        ttlSeconds: 600,
        fareCents: 3500,
        maxActiveHoldsPerPassenger: 5,
      });
    } finally {
      ledger.close();
    }
    fs.writeFileSync(path.join(dataDir, "policies", "drv-bk-1.json"), JSON.stringify({ driverId: "drv-bk-1" }), "utf8");

    const localBackup = backupSqliteDatabases({ dataDir, backupRootDir: backupRoot });
    expect(localBackup.backedUpFiles.length).toBeGreaterThanOrEqual(1);

    // Plant a decoy kyc-vault file inside snapshotDir to verify bundler strictly excludes kyc-vault/
    fs.mkdirSync(path.join(localBackup.snapshotDir, "kyc-vault"), { recursive: true });
    fs.writeFileSync(path.join(localBackup.snapshotDir, "kyc-vault", "secret-cnh.enc"), "TOP_SECRET_KYC", "utf8");

    const encKey = crypto.randomBytes(32).toString("hex");
    const { bundle, manifest } = createEncryptedBackupBundle(localBackup.snapshotDir, encKey);
    expect(bundle.subarray(0, 5).toString("ascii")).toBe("ORBK1");
    expect(manifest.fileCount).toBeGreaterThanOrEqual(2);

    // Roundtrip decrypt matches byte-for-byte and NEVER includes kyc-vault
    const decrypted = decryptBackupBundle(bundle, encKey);
    const relPaths = decrypted.files.map((f) => f.relativePath);
    expect(relPaths.some((p) => p.includes("kyc-vault"))).toBe(false);
    expect(relPaths.some((p) => p.endsWith("drivers-ledger.sqlite"))).toBe(true);
    const sqliteRel = relPaths.find((p) => p.endsWith("drivers-ledger.sqlite"))!;
    const origSqlite = fs.readFileSync(path.join(localBackup.snapshotDir, sqliteRel));
    const restoredSqlite = decrypted.files.find((f) => f.relativePath === sqliteRel)!.content;
    expect(restoredSqlite.equals(origSqlite)).toBe(true);

    // Tampering 1 byte or wrong key fails AES-256-GCM authentication
    const tampered = Buffer.from(bundle);
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 0x01;
    expect(() => decryptBackupBundle(tampered, encKey)).toThrow();
    expect(() => decryptBackupBundle(bundle, "wrong-encryption-key-123456")).toThrow();

    // SigV4 header shape check
    const sigHeaders = buildAwsSigV4PutHeaders({
      url: new URL("https://example-r2.invalid/my-bucket/openride-backups/test.orbk1"),
      region: "auto",
      accessKeyId: "AKIAEXAMPLE123",
      secretAccessKey: "SecretKeyExample123456",
      payloadSha256Hex: manifest.sha256Hex,
      contentType: "application/octet-stream",
      now: new Date("2026-12-17T03:00:00Z"),
    });
    expect(sigHeaders.Authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123\/20261217\/auto\/s3\/aws4_request/);
    expect(sigHeaders["x-amz-date"]).toBe("20261217T030000Z");
    expect(sigHeaders["x-amz-content-sha256"]).toBe(manifest.sha256Hex);

    // SSRF guard blocks cloud metadata & loopback when allowLoopback=false
    await expect(
      uploadEncryptedSnapshotToS3({
        snapshotDir: localBackup.snapshotDir,
        config: {
          endpoint: "http://169.254.169.254",
          bucket: "openride-bk",
          region: "auto",
          accessKeyId: "AKIAEXAMPLE",
          secretAccessKey: "SecretExample",
          encryptionKey: encKey,
        },
      }),
    ).rejects.toThrow();

    // Local mock S3 + failure webhook server
    let s3FailMode = false;
    let receivedS3Auth = "";
    let receivedS3Sha = "";
    let receivedS3Body = Buffer.alloc(0);
    let receivedWebhookBody: Record<string, unknown> | null = null;

    const mockServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        if (req.url === "/alert-webhook" && req.method === "POST") {
          receivedWebhookBody = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (s3FailMode) {
          res.writeHead(500, { "Content-Type": "text/plain" });
          res.end("Simulated S3 outage");
          return;
        }
        receivedS3Auth = String(req.headers.authorization ?? "");
        receivedS3Sha = String(req.headers["x-amz-content-sha256"] ?? "");
        receivedS3Body = body;
        res.writeHead(200);
        res.end();
      });
    });
    await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", resolve));
    httpServers.push(mockServer);
    const mockPort = (mockServer.address() as AddressInfo).port;
    const mockBaseUrl = `http://127.0.0.1:${mockPort}`;

    // Successful encrypted upload
    const uploadRes = await uploadEncryptedSnapshotToS3({
      snapshotDir: localBackup.snapshotDir,
      config: {
        endpoint: mockBaseUrl,
        bucket: "openride-backups-test",
        region: "auto",
        accessKeyId: "AKIA_TEST_KEY",
        secretAccessKey: "SECRET_TEST_KEY_123456",
        encryptionKey: encKey,
        allowLoopback: true,
      },
    });
    expect(uploadRes.uploaded).toBe(true);
    expect(uploadRes.httpStatus).toBe(200);
    expect(receivedS3Auth).toContain("AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/");
    expect(receivedS3Sha).toBe(crypto.createHash("sha256").update(receivedS3Body).digest("hex"));
    const fromServer = decryptBackupBundle(receivedS3Body, encKey);
    expect(fromServer.files.some((f) => f.relativePath.endsWith("drivers-ledger.sqlite"))).toBe(true);

    // Failed off-site upload triggers priority="critical" email alert + webhook alert!
    s3FailMode = true;
    const sentEmails: Array<{ toEmail: string; subject: string; priority?: string }> = [];
    const spyNotifier: EmailAlertNotifierPort = {
      providerName: "resend",
      async sendEmailAlert(msg) {
        sentEmails.push({ toEmail: msg.toEmail, subject: msg.subject, priority: msg.priority });
        return { ok: true, provider: "resend", messageId: "msg-bk-fail" };
      },
    };

    await expect(
      runBackupWithOffsiteAndAlerts({
        backupOptions: { dataDir, backupRootDir: backupRoot },
        s3Config: {
          endpoint: mockBaseUrl,
          bucket: "openride-backups-test",
          region: "auto",
          accessKeyId: "AKIA_TEST_KEY",
          secretAccessKey: "SECRET_TEST_KEY_123456",
          encryptionKey: encKey,
          allowLoopback: true,
        },
        alertEmail: "ops@example.com",
        emailNotifier: spyNotifier,
        webhookUrl: `${mockBaseUrl}/alert-webhook`,
        allowLoopbackWebhook: true,
        publicBaseUrl: "https://openride.example",
      }),
    ).rejects.toThrow(/HTTP 500/);

    expect(sentEmails.length).toBe(1);
    expect(sentEmails[0]!.priority).toBe("critical");
    expect(sentEmails[0]!.toEmail).toBe("ops@example.com");
    expect(sentEmails[0]!.subject).toContain("Falha no Backup");
    const whPayload = receivedWebhookBody as Record<string, unknown> | null;
    expect(whPayload?.event).toBe("openride.backup.failed");
    expect(whPayload?.stage).toBe("offsite_upload");

    // Env parser enforces encryption key requirement
    expect(resolveS3OffsiteConfigFromEnv({})).toBeNull();
    expect(() =>
      resolveS3OffsiteConfigFromEnv({
        OPENRIDE_BACKUP_S3_ENDPOINT: "https://r2.example.com",
        OPENRIDE_BACKUP_S3_BUCKET: "openride-bk",
        OPENRIDE_BACKUP_S3_ACCESS_KEY_ID: "AKIA123",
        OPENRIDE_BACKUP_S3_SECRET_ACCESS_KEY: "SECRET123",
      }),
    ).toThrow(/OPENRIDE_BACKUP_ENCRYPTION_KEY/);

    // Docker compose & .env.example forward/document off-site backup env vars
    const composeYml = fs.readFileSync(path.resolve(process.cwd(), "deploy", "docker-compose.prod.yml"), "utf8");
    expect(composeYml).toContain("OPENRIDE_BACKUP_S3_ENDPOINT");
    expect(composeYml).toContain("OPENRIDE_BACKUP_ENCRYPTION_KEY");
    expect(composeYml).toContain("OPENRIDE_BACKUP_ALERT_EMAIL");
    const envExample = fs.readFileSync(path.resolve(process.cwd(), ".env.example"), "utf8");
    expect(envExample).toContain("OPENRIDE_BACKUP_S3_ENDPOINT");
    expect(envExample).toContain("OPENRIDE_BACKUP_ENCRYPTION_KEY");
  });

  it("enforces strict CSP script-src 'self' (zero unsafe-inline), zero inline JS/handlers across all HTML, and modular frontend/backend files", async () => {
    const dataDir = makeTempDir("openride-wave15-csp-");
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
    });
    gateways.push(gw);

    // 1. Strict CSP header on key routes: script-src 'self' without 'unsafe-inline'
    for (const route of ["/", "/book", "/map", "/cadastro", "/meu-painel", "/central", "/admin/verificacao", "/termos", "/apoiar", "/protocolo"]) {
      const res = await fetch(`${gw.url}${route}`);
      expect(res.status).toBe(200);
      const csp = res.headers.get("content-security-policy") ?? "";
      expect(csp).toContain("script-src 'self';");
      expect(csp).not.toMatch(/script-src[^;]*'unsafe-inline'/i);
    }

    // 2. All 10 HTML files on disk have 0 inline <script> blocks and 0 inline on*= attributes
    const publicDir = path.resolve(process.cwd(), "apps", "pilot-gateway", "public");
    const htmlFiles = fs.readdirSync(publicDir).filter((f) => f.endsWith(".html"));
    expect(htmlFiles.length).toBeGreaterThanOrEqual(10);
    for (const file of htmlFiles) {
      const content = fs.readFileSync(path.join(publicDir, file), "utf8");
      const inlineScripts = content.match(/<script(?![^>]*\bsrc\s*=)[^>]*>/gi) ?? [];
      const inlineHandlers = content.match(/\son[a-z]+\s*=/gi) ?? [];
      expect(inlineScripts, `${file} must have 0 inline <script> blocks`).toEqual([]);
      expect(inlineHandlers, `${file} must have 0 inline on*= handlers`).toEqual([]);
    }

    // 3. All extracted external JS assets + all 7 modular driver ES modules serve HTTP 200
    const requiredAssets = [
      "/assets/theme-init.js",
      "/assets/pages/index.js",
      "/assets/pages/book.js",
      "/assets/pages/map.js",
      "/assets/pages/cadastro.js",
      "/assets/pages/central.js",
      "/assets/pages/admin-kyc.js",
      "/assets/pages/apoiar.js",
      "/assets/pages/termos.js",
      "/assets/pages/driver/state.js",
      "/assets/pages/driver/wallet.js",
      "/assets/pages/driver/kyc.js",
      "/assets/pages/driver/gps-push.js",
      "/assets/pages/driver/rides-chat.js",
      "/assets/pages/driver/account.js",
      "/assets/pages/driver/main.js",
    ];
    for (const assetPath of requiredAssets) {
      const res = await fetch(`${gw.url}${assetPath}`);
      expect(res.status, `${assetPath} must return 200`).toBe(200);
      const body = await res.text();
      expect(body.length).toBeGreaterThan(50);
      if (assetPath === "/assets/pages/map.js") {
        expect(body).not.toContain("onclick=");
      }
    }

    // 4. Service Worker precaches the modular shell assets for offline /meu-painel & /central
    const swRes = await fetch(`${gw.url}/sw.js`);
    expect(swRes.status).toBe(200);
    const swJs = await swRes.text();
    expect(swJs).toContain("openride-shell-v0.20.0");
    expect(swJs).toContain('"/assets/theme-init.js"');
    expect(swJs).toContain('"/assets/pages/central.js"');
    expect(swJs).toContain('"/assets/pages/driver/main.js"');

    // 5. Structural modularization of server.ts into cohesive domain routers
    const routesDir = path.resolve(process.cwd(), "apps", "pilot-gateway", "src", "routes");
    const expectedRouteFiles = [
      "gateway-context.ts",
      "admin-routes.ts",
      "driver-auth-routes.ts",
      "driver-ops-routes.ts",
      "open-requests-routes.ts",
      "passenger-auth-routes.ts",
      "public-booking-routes.ts",
      "telemetry-directory-routes.ts",
      "wallet-routes.ts",
    ];
    for (const rf of expectedRouteFiles) {
      expect(fs.existsSync(path.join(routesDir, rf)), `Missing route module ${rf}`).toBe(true);
    }
    const serverLines = fs
      .readFileSync(path.resolve(process.cwd(), "apps", "pilot-gateway", "src", "server.ts"), "utf8")
      .split(/\r?\n/).length;
    expect(serverLines).toBeLessThan(3000);
  });
});
