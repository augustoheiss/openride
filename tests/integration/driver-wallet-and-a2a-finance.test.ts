import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  OsmBrazilGeocoder,
  createEmbeddedMcpDriverToolkit,
  HaversineRouteEstimator,
  SqliteScheduleLedger,
} from "@openride/mcp-driver-tools";
import { HmacJwtPeerAuth } from "@openride/protocol";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

function createTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-w9-wallet-"));
  tempDirs.push(dir);
  return dir;
}

function cookiePair(setCookie: string | null): string {
  if (!setCookie) throw new Error("Missing Set-Cookie");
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

describe("Onda 9.3 — Carteira do Motorista End-to-End, API Assistente Moeda (/api/v1/finance/*), MCP & A2A Financeiro Privado", () => {
  it("auto-syncs completed rides & GPS shifts to wallet, serves 3-step Moeda API with revocable keys, enforces private A2A JWT finance auth, and runs MCP finance tools", async () => {
    const dataDir = createTmpDir();
    const networkSecret = "wallet-test-network-secret-32-chars-min!";
    const gw = await startPilotGateway({
      mode: "real",
      requireKyc: false,
      networkSecret,
      port: 0,
      dataDir,
      geocoder: new OsmBrazilGeocoder({ offlineOnly: true }),
    });
    gateways.push(gw);

    // 1. Register driver
    const reg = await fetch(`${gw.url}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "wallet-driver@example.com",
        password: "PasswordSegura123!",
        displayName: "Motorista Carteira SP",
        city: "São Paulo",
        state: "SP",
        baseLocation: { lat: -23.5614, lng: -46.6559 },
        operatingCostPerKmCents: 90,
        termsAccepted: true,
        vehicleModel: "Toyota Corolla",
        vehicleColor: "Prata",
        vehiclePlate: "ABC1D23",
      }),
    });
    expect(reg.status).toBe(201);
    const cookie = cookiePair(reg.headers.get("set-cookie"));
    const driverId = ((await reg.json()) as { driver: { driverId: string } }).driver.driverId;

    // 2. Driver goes online via GPS (opens automatic work session) -> books & completes a ride -> goes offline
    expect(
      (
        await fetch(`${gw.url}/api/me/gps`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: cookie },
          body: JSON.stringify({ lat: -23.5614, lng: -46.6559, speedKmh: 20 }),
        })
      ).status,
    ).toBe(200);

    const openRes = await fetch(`${gw.url}/api/public/open-requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        passengerId: "pax_wallet_1",
        passengerName: "Passageiro Carteira",
        pickup: { lat: -23.5614, lng: -46.6559, zoneLabel: "Paulista" },
        dropoff: { lat: -23.6261, lng: -46.6564, zoneLabel: "Congonhas" },
        scheduledAtIso: new Date(Date.now() + 20 * 60_000).toISOString(),
        minPriceCents: 4500,
        maxPriceCents: 6000,
      }),
    });
    const reqId = ((await openRes.json()) as { request: { requestId: string } }).request.requestId;

    const acc = await fetch(`${gw.url}/api/me/open-requests/${reqId}/accept`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ acceptedFareCents: 5500 }),
    });
    const bookingId = ((await acc.json()) as { bookingId: string }).bookingId;

    await fetch(`${gw.url}/api/me/bookings/${bookingId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ status: "IN_PROGRESS" }),
    });
    expect(
      (
        await fetch(`${gw.url}/api/me/bookings/${bookingId}/complete`, {
          method: "POST",
          headers: { Cookie: cookie },
        })
      ).status,
    ).toBe(200);
    await fetch(`${gw.url}/api/me/gps/offline`, { method: "POST", headers: { Cookie: cookie } });

    // 2.5 LOCAL-FIRST DEFAULT PRIVACY INVARIANT:
    // By default, ZERO personal financial rows are written on the server (Hostinger) even after GPS shifts & completed rides!
    const storageBefore = (await (
      await fetch(`${gw.url}/api/me/wallet/storage-mode`, { headers: { Cookie: cookie } })
    ).json()) as { mode: string; cloudSyncEnabled: boolean; serverRecordCounts: { total: number } };
    expect(storageBefore.mode).toBe("local_first");
    expect(storageBefore.cloudSyncEnabled).toBe(false);
    expect(storageBefore.serverRecordCounts.total).toBe(0);

    // Pure browser ESM engine is served (and server SQLite store is strictly 404!)
    const browserEsmRes = await fetch(`${gw.url}/vendor/finance-engine/browser.js`);
    expect(browserEsmRes.status).toBe(200);
    expect(browserEsmRes.headers.get("content-type")).toContain("javascript");
    expect((await fetch(`${gw.url}/vendor/finance-engine/sqlite-finance-store.js`)).status).toBe(404);

    // Operational completed ride feed is readable for the browser's IndexedDB wallet
    const rideFeedRes = await fetch(`${gw.url}/api/me/wallet/ride-feed`, { headers: { Cookie: cookie } });
    expect(rideFeedRes.status).toBe(200);
    const rideFeed = (await rideFeedRes.json()) as { rides: Array<{ bookingId: string; fareCents: number }> };
    expect(rideFeed.rides).toHaveLength(1);
    expect(rideFeed.rides[0]!.fareCents).toBe(5500);

    // Server refuses to store personal expenses or issue remote keys until explicit opt-in!
    const blockedExp = await fetch(`${gw.url}/api/me/wallet/entries`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ entryType: "expense", category: "Combustível", amountCents: 1500, date: "2026-12-15" }),
    });
    expect(blockedExp.status).toBe(403);
    expect(((await blockedExp.json()) as { code: string }).code).toBe("CLOUD_FINANCE_OPT_IN_REQUIRED");

    // Local-First CPK update to PolicyGuard works sending ONLY the R$/km number (zero personal rows saved on server!)
    const localCpkApply = await fetch(`${gw.url}/api/me/wallet/apply-cpk-to-policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ operatingCostPerKmCents: 115 }),
    });
    expect(localCpkApply.status).toBe(200);
    expect(((await localCpkApply.json()) as { operatingCostPerKmCents: number }).operatingCostPerKmCents).toBe(115);

    // Confirm STILL 0 personal finance rows stored on server!
    const storageStillZero = (await (
      await fetch(`${gw.url}/api/me/wallet/storage-mode`, { headers: { Cookie: cookie } })
    ).json()) as { serverRecordCounts: { total: number } };
    expect(storageStillZero.serverRecordCounts.total).toBe(0);

    // 2.6 Driver explicitly opts into Cloud Vault (for remote 24/7 Assistente Moeda / A2A agent)
    const optInRes = await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "cloud_opt_in" }),
    });
    expect(optInRes.status).toBe(200);
    const optInJson = (await optInRes.json()) as { mode: string; cloudSyncEnabled: boolean };
    expect(optInJson.mode).toBe("cloud_opt_in");
    expect(optInJson.cloudSyncEnabled).toBe(true);

    // Record a fuel expense & manual 1-hour shift (now allowed in cloud_opt_in mode)
    const todayYmd = new Date().toLocaleDateString("en-CA", { timeZone: "America/Sao_Paulo" });
    const addExp = await fetch(`${gw.url}/api/me/wallet/entries`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        entryType: "expense",
        category: "Combustível",
        amountCents: 1500,
        date: todayYmd,
        description: "Abastecimento piloto",
      }),
    });
    expect(addExp.status).toBe(201);

    // 3. Check /api/me/wallet/summary across day / week / month / year / by_year / all
    for (const period of ["day", "week", "month", "year", "by_year", "all"]) {
      const sumRes = await fetch(`${gw.url}/api/me/wallet/summary?period=${period}`, {
        headers: { Cookie: cookie },
      });
      expect(sumRes.status).toBe(200);
      const sum = (await sumRes.json()) as {
        llmTokensUsed: number;
        totals: { grossRevenueCents: number; loggedExpensesCents: number; netCashProfitCents: number };
        hourly: { grossPerOnlineHourCents: number };
      };
      expect(sum.llmTokensUsed).toBe(0);
      expect(sum.totals.grossRevenueCents).toBe(5500);
      expect(sum.totals.loggedExpensesCents).toBe(1500);
      expect(sum.totals.netCashProfitCents).toBe(4000);
      expect(sum.hourly.grossPerOnlineHourCents).toBeGreaterThan(0);
    }

    // 4. 1-click apply dynamic CPK to PolicyGuard
    const applyCpk = await fetch(`${gw.url}/api/me/wallet/apply-cpk-to-policy`, {
      method: "POST",
      headers: { Cookie: cookie },
    });
    expect(applyCpk.status).toBe(200);
    const applyJson = (await applyCpk.json()) as { operatingCostPerKmCents: number };
    expect(applyJson.operatingCostPerKmCents).toBeGreaterThan(90);

    // 5. Revocable API Key -> full 3-step Assistente Moeda API (/api/v1/finance/*)
    const keyRes = await fetch(`${gw.url}/api/me/wallet/api-keys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ label: "Agente Moeda Teste" }),
    });
    expect(keyRes.status).toBe(201);
    const keyJson = (await keyRes.json()) as { key: { keyId: string }; rawKey: string };
    expect(keyJson.rawKey).toMatch(/^orfk_/);

    // Step 1: /agent-prompt using Sekundo's X-Spreadsheet-Key header!
    const promptRes = await fetch(`${gw.url}/api/v1/finance/agent-prompt`, {
      headers: { "X-Spreadsheet-Key": keyJson.rawKey },
    });
    expect(promptRes.status).toBe(200);
    const promptData = (await promptRes.json()) as { skills: string[]; llmTokensUsed: number };
    expect(promptData.skills).toHaveLength(8);
    expect(promptData.llmTokensUsed).toBe(0);

    // Step 2: /ai-analyst
    const analystRes = await fetch(`${gw.url}/api/v1/finance/ai-analyst?period=month`, {
      headers: { "X-OpenRide-Finance-Key": keyJson.rawKey },
    });
    expect(analystRes.status).toBe(200);
    const analystData = (await analystRes.json()) as {
      markdown: string;
      metrics: { grossRevenueCents: number; netCashProfitCents: number };
    };
    expect(analystData.metrics.grossRevenueCents).toBe(5500);
    expect(analystData.metrics.netCashProfitCents).toBe(4000);
    expect(analystData.markdown).toContain("Economia OpenRide vs Apps 30%");

    // Step 3: batch-sync & CSV export
    const batchRes = await fetch(`${gw.url}/api/v1/finance/transactions/batch-sync`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-OpenRide-Finance-Key": keyJson.rawKey,
      },
      body: JSON.stringify({
        entries: [
          {
            entryType: "expense",
            category: "Lavagem",
            amountCents: 4000,
            date: todayYmd,
            sourceRef: "ext:lavagem-1",
          },
        ],
      }),
    });
    expect(batchRes.status).toBe(200);

    const csvRes = await fetch(`${gw.url}/api/v1/finance/export?format=sekundo_omni`, {
      headers: { "X-OpenRide-Finance-Key": keyJson.rawKey },
    });
    expect(csvRes.status).toBe(200);
    expect(await csvRes.text()).toContain("#SEKUNDO_OMNI_CSV,v1");

    // Revoke key -> subsequent request MUST return 401!
    expect(
      (
        await fetch(`${gw.url}/api/me/wallet/api-keys/${keyJson.key.keyId}`, {
          method: "DELETE",
          headers: { Cookie: cookie },
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await fetch(`${gw.url}/api/v1/finance/ai-analyst`, {
          headers: { "X-OpenRide-Finance-Key": keyJson.rawKey },
        })
      ).status,
    ).toBe(401);

    // 6. Private A2A Finance Extension (via permanent /a2a/:driverId/jsonrpc):
    //    Public AgentCard MUST leak zero financial data; unauthenticated JSON-RPC MUST reject!
    const cardText = await (
      await fetch(`${gw.url}/a2a/${driverId}/.well-known/agent-card.json`)
    ).text();
    expect(cardText).not.toContain("5500");
    expect(cardText).not.toContain("Combustível");

    const makeRpcBody = (reqIdStr: string) =>
      JSON.stringify({
        jsonrpc: "2.0",
        id: reqIdStr,
        method: "SendMessage",
        params: {
          message: {
            messageId: `msg_${reqIdStr}`,
            role: "ROLE_USER",
            parts: [
              {
                data: {
                  kind: "openride.finance.summary",
                  requestId: reqIdStr,
                  period: "month",
                },
              },
            ],
          },
        },
      });

    // Unauthenticated A2A finance call MUST return UNAUTHORIZED_FINANCE_ACCESS!
    const unauthRpc = await fetch(`${gw.url}/a2a/${driverId}/jsonrpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
      },
      body: makeRpcBody("fin_unauth"),
    });
    const unauthText = await unauthRpc.text();
    expect(unauthText).toContain("UNAUTHORIZED_FINANCE_ACCESS");

    // Wrong-driver JWT MUST also be rejected!
    const peerAuth = new HmacJwtPeerAuth(networkSecret);
    const otherJwt = await peerAuth.issueToken("other-driver-id", ["openride:finance:read"], 300);
    const wrongOwnerRpc = await fetch(`${gw.url}/a2a/${driverId}/jsonrpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Authorization: `Bearer ${otherJwt}`,
      },
      body: makeRpcBody("fin_wrong_owner"),
    });
    expect(await wrongOwnerRpc.text()).toContain("UNAUTHORIZED_FINANCE_ACCESS");

    // Authenticated owner JWT issued from /api/me/wallet/a2a-token MUST succeed with 0 LLM tokens!
    const tokRes = await fetch(`${gw.url}/api/me/wallet/a2a-token`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ ttlSeconds: 300 }),
    });
    expect(tokRes.status).toBe(200);
    const { token: ownerJwt } = (await tokRes.json()) as { token: string };

    const authRpc = await fetch(`${gw.url}/a2a/${driverId}/jsonrpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Authorization: `Bearer ${ownerJwt}`,
      },
      body: makeRpcBody("fin_ok"),
    });
    expect(authRpc.status).toBe(200);
    const authText = await authRpc.text();
    expect(authText).toContain("openride.finance.response");
    expect(authText).toContain("5500");

    // 7. Embedded MCP Driver Toolkit exposes the 5 deterministic financial tools!
    const drvSrv = gw.drivers.get(driverId)!;
    const mcp = await createEmbeddedMcpDriverToolkit({
      policy: drvSrv.policy,
      routing: new HaversineRouteEstimator(),
      ledger: drvSrv.ledger as SqliteScheduleLedger,
    });
    try {
      const toolNames = await mcp.listTools();
      expect(toolNames).toContain("get_driver_wallet_summary");
      expect(toolNames).toContain("record_driver_finance_entry");
      expect(toolNames).toContain("compute_driver_cpk");
      expect(toolNames).toContain("get_driver_financial_analyst_context");
      expect(toolNames).toContain("export_moeda_csv");

      const mcpSummary = await mcp.getDriverWalletSummary!({ period: "month" });
      expect(mcpSummary.totals.grossRevenueCents).toBe(5500);
      expect(mcpSummary.llmTokensUsed).toBe(0);
    } finally {
      await mcp.close();
    }

    // 8. Switching back to Local-First purges 100% of personal financial rows from the server and blocks remote A2A!
    const optOutRes = await fetch(`${gw.url}/api/me/wallet/storage-mode`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "local_first", purgeServerData: true }),
    });
    expect(optOutRes.status).toBe(200);
    const optOutJson = (await optOutRes.json()) as {
      mode: string;
      purgedRows: number;
      serverRecordCounts: { total: number };
    };
    expect(optOutJson.mode).toBe("local_first");
    expect(optOutJson.purgedRows).toBeGreaterThan(0);
    expect(optOutJson.serverRecordCounts.total).toBe(0);

    // Previously valid owner JWT MUST now be blocked by Local-First privacy gate!
    const postOptOutRpc = await fetch(`${gw.url}/a2a/${driverId}/jsonrpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Authorization: `Bearer ${ownerJwt}`,
      },
      body: makeRpcBody("fin_after_optout"),
    });
    expect(await postOptOutRpc.text()).toContain("UNAUTHORIZED_FINANCE_ACCESS");
  });
});
