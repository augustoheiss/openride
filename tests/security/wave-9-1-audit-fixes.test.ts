import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import {
  DriverFinanceGoalsSchema,
  VehicleTcoProfileSchema,
  exportFinanceCsv,
  parseFinanceCsvImport,
} from "@openride/finance-engine";
import { OsmBrazilGeocoder } from "@openride/mcp-driver-tools";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w91-audit-"));
  tempDirs.push(dir);
  return dir;
}

function cookiePair(setCookie: string | null): string {
  if (!setCookie) throw new Error("Missing Set-Cookie header");
  return setCookie.split(";")[0]!.trim();
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Onda 9.1 — Correções da Auditoria (LGPD Carteira, CSV Formula Injection, Rate-Limit, PWA Offline, CSP & Higiene)", () => {
  it("exports cloud wallet data in LGPD Art. 18 JSON and purges all personal finance rows on DELETE /api/me/account", async () => {
    const dataDir = createTmpDir();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // 1. Register driver in São Paulo capital
    const reg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "wallet-lgpd@example.com",
        password: "PasswordSegura123!",
        displayName: "Driver Carteira LGPD",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        termsAccepted: true,
      }),
    });
    expect(reg.status).toBe(201);
    const cookie = cookiePair(reg.headers.get("set-cookie"));
    const driverId = ((await reg.json()) as { driver: { driverId: string } }).driver.driverId;

    // 2. Default mode is Local-First: privacy export reports local_first & cloudFinanceData: null
    const exportLocal = (await (
      await fetch(`${gw.url}/api/me/privacy/export`, { headers: { Cookie: cookie } })
    ).json()) as {
      financeStorageMode: string;
      cloudFinanceData: unknown;
    };
    expect(exportLocal.financeStorageMode).toBe("local_first");
    expect(exportLocal.cloudFinanceData).toBeNull();

    // 3. Opt-in to Cloud Vault, add personal expense + revocable API key
    const optIn = await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "cloud_opt_in" }),
    });
    expect(optIn.status).toBe(200);

    const addEntry = await fetch(`${gw.url}/api/me/wallet/entries`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        entryType: "expense",
        category: "Combustível",
        amountCents: 18500,
        date: "2026-12-15",
        description: "Abastecimento Posto Paulista",
      }),
    });
    expect(addEntry.status).toBe(201);

    const keyRes = await fetch(`${gw.url}/api/me/wallet/api-keys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ label: "Agente Pessoal Teste" }),
    });
    expect(keyRes.status).toBe(201);
    const keyJson = (await keyRes.json()) as { rawKey: string; key: { keyId: string } };
    expect(keyJson.rawKey).toBeTruthy();
    expect(keyJson.key.keyId).toBeTruthy();

    // 4. LGPD Export MUST include cloud finance records & NEVER leak raw API key secret
    const exportCloudRes = await fetch(`${gw.url}/api/me/privacy/export`, {
      headers: { Cookie: cookie },
    });
    expect(exportCloudRes.status).toBe(200);
    const exportCloudRaw = await exportCloudRes.text();
    expect(exportCloudRaw).not.toContain(keyJson.rawKey);
    const exportCloud = JSON.parse(exportCloudRaw) as {
      financeStorageMode: string;
      cloudFinanceData: {
        entries: Array<{ description?: string; amountCents: number }>;
        apiKeys: Array<{ keyId: string; label: string }>;
      };
    };
    expect(exportCloud.financeStorageMode).toBe("cloud_opt_in");
    expect(exportCloud.cloudFinanceData.entries.some((e) => e.amountCents === 18500)).toBe(true);
    expect(exportCloud.cloudFinanceData.apiKeys.some((k) => k.keyId === keyJson.key.keyId)).toBe(
      true,
    );

    // 5. Account erasure MUST purge personal cloud wallet rows & report purgedFinanceRows > 0
    const delRes = await fetch(`${gw.url}/api/me/account`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ password: "PasswordSegura123!" }),
    });
    expect(delRes.status).toBe(200);
    const delJson = (await delRes.json()) as {
      ok: boolean;
      erasureReceipt: { purgedFinanceRows: number; verifiedZeroAccount: boolean };
    };
    expect(delJson.ok).toBe(true);
    expect(delJson.erasureReceipt.verifiedZeroAccount).toBe(true);
    expect(delJson.erasureReceipt.purgedFinanceRows).toBeGreaterThanOrEqual(2);

    // 6. Verify directly in SQLite file on disk that 0 personal finance rows remain
    const driverDbPath = path.join(dataDir, "db", `${driverId}.sqlite`);
    if (fs.existsSync(driverDbPath)) {
      const rawDb = new DatabaseSync(driverDbPath, { readOnly: true });
      try {
        for (const table of [
          "driver_finance_entries",
          "driver_work_sessions",
          "driver_finance_goals",
          "driver_vehicle_profiles",
          "driver_finance_api_keys",
        ]) {
          const row = rawDb
            .prepare(`SELECT COUNT(*) AS cnt FROM ${table} WHERE driver_id = ?`)
            .get(driverId) as { cnt: number };
          expect(row.cnt).toBe(0);
        }
      } finally {
        rawDb.close();
      }
    }
  });

  it("neutralizes Excel CSV Formula Injection in excel_tabular while preserving moeda_v3 lossless roundtrip", () => {
    const entries = [
      {
        entryId: "fin_formula_1",
        driverId: "drv_csv_test",
        entryType: "expense" as const,
        category: "+SUM(A1:A2)",
        amountCents: 4250,
        date: "2026-12-15",
        description: "=CMD|'/C calc'!A0",
        source: "manual" as const,
        createdAtIso: "2026-12-15T10:00:00.000Z",
        updatedAtIso: "2026-12-15T10:00:00.000Z",
      },
      {
        entryId: "fin_formula_2",
        driverId: "drv_csv_test",
        entryType: "revenue" as const,
        category: "@HYPERLINK(evil)",
        amountCents: 12000,
        date: "2026-12-15",
        description: "-2+3",
        source: "manual" as const,
        createdAtIso: "2026-12-15T11:00:00.000Z",
        updatedAtIso: "2026-12-15T11:00:00.000Z",
      },
    ];

    const goals = DriverFinanceGoalsSchema.parse({
      driverId: "drv_csv_test",
      updatedAtIso: "2026-12-15T10:00:00.000Z",
    });
    const vehicle = VehicleTcoProfileSchema.parse({
      driverId: "drv_csv_test",
      updatedAtIso: "2026-12-15T10:00:00.000Z",
    });

    const excel = exportFinanceCsv({
      format: "excel_tabular",
      driverId: "drv_csv_test",
      entries,
      goals,
      vehicle,
    });
    expect(excel.content).toContain("'+SUM(A1:A2)");
    expect(excel.content).toContain("'=CMD|'/C calc'!A0");
    expect(excel.content).toContain("'@HYPERLINK(evil)");
    expect(excel.content).toContain("'-2+3");
    // Normal numeric values remain untouched
    expect(excel.content).toContain(";42,50;");
    expect(excel.content).toContain(";120,00;");

    // Lossless moeda_v3 roundtrip still works
    const moeda = exportFinanceCsv({
      format: "moeda_v3",
      driverId: "drv_csv_test",
      entries,
      goals,
      vehicle,
    });
    const reimported = parseFinanceCsvImport(moeda.content);
    expect(reimported.detectedFormat).toBe("moeda_v3");
    expect(reimported.entries).toHaveLength(2);
    expect(reimported.entries[0]?.amountCents).toBe(4250);
  });

  it("enforces HTTP 429 rate limits on /api/v1/finance/* API key probing and /a2a/:driverId/jsonrpc", async () => {
    const dataDir = createTmpDir();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      port: 0,
      dataDir,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // 1. Brute-force invalid API keys on /api/v1/finance/summary -> 429 after 20 failures
    let sawFinance429 = false;
    for (let i = 0; i < 22; i++) {
      const r = await fetch(`${gw.url}/api/v1/finance/summary`, {
        headers: { "X-OpenRide-Finance-Key": `orf_invalid_probe_${i}` },
      });
      if (r.status === 429) {
        sawFinance429 = true;
        expect(Number(r.headers.get("retry-after"))).toBeGreaterThan(0);
        break;
      }
      expect(r.status).toBe(401);
    }
    expect(sawFinance429).toBe(true);

    // 2. Flood on POST /a2a/:driverId/jsonrpc -> 429 after 120 calls
    let sawA2a429 = false;
    for (let i = 0; i < 123; i++) {
      const r = await fetch(`${gw.url}/a2a/drv_nonexistent/jsonrpc`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: i, method: "message/send" }),
      });
      if (r.status === 429) {
        sawA2a429 = true;
        expect(Number(r.headers.get("retry-after"))).toBeGreaterThan(0);
        break;
      }
      expect(r.status).toBe(404);
    }
    expect(sawA2a429).toBe(true);
  });

  it("serves favicon SVG, noindex/clean /admin/verificacao, proxy-aware root AgentCard, empty real-mode landmarks, updated termos/sw.js and single-source CSP", async () => {
    const dataDir = createTmpDir();
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      trustProxy: true,
      port: 0,
      dataDir,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // 1. /favicon.ico returns 200 image/svg+xml
    const fav = await fetch(`${gw.url}/favicon.ico`);
    expect(fav.status).toBe(200);
    expect(fav.headers.get("content-type")).toContain("image/svg+xml");
    expect(await fav.text()).toContain("<svg");

    // 2. /admin/verificacao has X-Robots-Tag noindex and hides internal cookie/env names
    const adminRes = await fetch(`${gw.url}/admin/verificacao`);
    expect(adminRes.status).toBe(200);
    expect(adminRes.headers.get("x-robots-tag")).toBe("noindex, nofollow, noarchive");
    const adminHtml = await adminRes.text();
    expect(adminHtml).toContain('<meta name="robots" content="noindex, nofollow" />');
    expect(adminHtml).not.toContain("OPENRIDE_REVIEWER_PASSWORD");
    expect(adminHtml).not.toContain("openride_reviewer_session");

    // 3. /.well-known/agent-card.json respects reverse-proxy X-Forwarded-Proto & X-Forwarded-Host
    const cardRes = await fetch(`${gw.url}/.well-known/agent-card.json`, {
      headers: {
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "pilot.openride.dev",
      },
    });
    expect(cardRes.status).toBe(200);
    const cardJson = (await cardRes.json()) as {
      version: string;
      url?: string;
      supportedInterfaces?: Array<{ url: string }>;
    };
    expect(cardJson.version).toBe("0.9.1");
    expect(JSON.stringify(cardJson)).toContain("https://pilot.openride.dev");

    // 4. GET /api/public/drivers in mode=real returns landmarks: [] (no demo Curitiba landmarks)
    const drvRes = await fetch(`${gw.url}/api/public/drivers`);
    expect(drvRes.status).toBe(200);
    const drvJson = (await drvRes.json()) as { mode: string; landmarks: unknown[] };
    expect(drvJson.mode).toBe("real");
    expect(drvJson.landmarks).toEqual([]);

    // 5. /termos documents Carteira Financeira (IndexedDB + Cofre Remoto), hides raw env var name, keeps fixed date
    const termosRes = await fetch(`${gw.url}/termos`);
    expect(termosRes.status).toBe(200);
    const termosHtml = await termosRes.text();
    expect(termosHtml).toContain("Carteira Financeira");
    expect(termosHtml).toContain("IndexedDB");
    expect(termosHtml).toContain("Cofre Remoto");
    expect(termosHtml).toContain("15 de dezembro de 2026");
    expect(termosHtml).not.toContain("OPENRIDE_LEGAL_CONTACT_EMAIL");

    // 6. /sw.js caches /meu-painel offline and skips /admin/
    const swRes = await fetch(`${gw.url}/sw.js`);
    expect(swRes.status).toBe(200);
    const swJs = await swRes.text();
    expect(swJs).toContain('openride-shell-v0.9.6');
    expect(swJs).toContain('"/meu-painel"');
    expect(swJs).toContain('url.pathname.startsWith("/admin/")');

    // 7. Single-source CSP: Express emits CSP, deploy/Caddyfile does not duplicate it
    expect(termosRes.headers.get("content-security-policy")).toContain("default-src 'self'");
    const caddyfile = fs.readFileSync(
      path.resolve(process.cwd(), "deploy", "Caddyfile"),
      "utf8",
    );
    const nonCommentLines = caddyfile
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith("#"))
      .join("\n");
    expect(nonCommentLines).not.toContain("Content-Security-Policy");
  });
});
