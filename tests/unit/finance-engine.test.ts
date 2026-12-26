import { describe, expect, it } from "vitest";
import {
  SqliteDriverFinanceStore,
  compileFinanceAnalystContext,
  exportFinanceCsv,
  parseFinanceCsvImport,
} from "@openride/finance-engine";

describe("Onda 9.3 — @openride/finance-engine (Motor Assistente Moeda / Sekundo · Centavos · R$/h · CPK · CSV)", () => {
  it("computes multi-period rollups (day/week/month/year/by_year/all), R$/h economics, proration, CPK drift, health score and 0-token analyst context", () => {
    const store = new SqliteDriverFinanceStore(":memory:");
    const driverId = "drv_finance_unit";
    const nowMs = Date.parse("2026-12-15T18:00:00-03:00");

    try {
      store.updateGoals(driverId, {
        timezone: "America/Sao_Paulo",
        hourlyTargetCents: 6000, // R$ 60/h
        monthlySurvivalExpenseCents: 300_000, // R$ 3.000
        reserveTargetCents: 1_000_000, // R$ 10.000
      });

      // Historical 2025 ride (to verify by_year & all rollups!)
      store.recordEntry(driverId, {
        entryType: "revenue",
        category: "Corrida OpenRide",
        amountCents: 12_000, // R$ 120
        date: "2025-11-10",
        occurredAtIso: "2025-11-10T10:00:00-03:00",
        tripKm: 30,
        durationMin: 60,
        source: "openride_booking",
        sourceRef: "booking:bk_2025_1",
      });

      // Today (2026-12-15): 2 OpenRide rides totaling R$ 150,00 (30 km, 60 min active ride)
      store.recordEntry(driverId, {
        entryType: "revenue",
        category: "Corrida OpenRide",
        amountCents: 8_000, // R$ 80
        date: "2026-12-15",
        occurredAtIso: "2026-12-15T09:00:00-03:00",
        tripKm: 16,
        durationMin: 30,
        source: "openride_booking",
        sourceRef: "booking:bk_today_1",
      });
      store.recordEntry(driverId, {
        entryType: "revenue",
        category: "Corrida OpenRide",
        amountCents: 7_000, // R$ 70
        date: "2026-12-15",
        occurredAtIso: "2026-12-15T10:30:00-03:00",
        tripKm: 14,
        durationMin: 30,
        source: "openride_booking",
        sourceRef: "booking:bk_today_2",
      });

      // Fuel expense today: R$ 30,00
      store.recordEntry(driverId, {
        entryType: "expense",
        category: "Combustível",
        amountCents: 3_000,
        date: "2026-12-15",
        liters: 5,
      });

      // Prorated annual insurance across full 2026 (365 days): R$ 3.650,00 -> R$ 10,00/day!
      store.recordEntry(driverId, {
        entryType: "expense",
        category: "Seguro Anual",
        amountCents: 365_000,
        date: "2026-01-01",
        periodStart: "2026-01-01",
        periodEnd: "2026-12-31",
      });

      // Deposit for vehicle reserve: R$ 500,00
      store.recordEntry(driverId, {
        entryType: "deposit",
        category: "Reserva Veículo",
        amountCents: 50_000,
        date: "2026-12-15",
      });

      // Manual 2-hour work shift today (120 min online vs 60 min active ride -> 50% occupancy!)
      store.recordManualWorkSession(driverId, {
        startedAtIso: "2026-12-15T08:30:00-03:00",
        endedAtIso: "2026-12-15T10:30:00-03:00",
        notes: "Turno manhã",
      });

      // 1. DAY view (2026-12-15)
      const daySummary = store.computeWalletSummary(driverId, {
        period: "day",
        anchorDate: "2026-12-15",
        policyOperatingCostPerKmCents: 80, // Intentionally below real CPK to test critical alert!
        nowMs,
      });
      expect(daySummary.llmTokensUsed).toBe(0);
      expect(daySummary.totals.grossRevenueCents).toBe(15_000);
      expect(daySummary.totals.loggedExpensesCents).toBe(3_000);
      expect(daySummary.totals.proratedExpensesCents).toBe(1_000); // Exact R$ 10,00/day proration!
      expect(daySummary.totals.netCashProfitCents).toBe(11_000); // R$ 150 - R$ 30 - R$ 10 = R$ 110
      expect(daySummary.totals.openRideSavingsVsApps30PctCents).toBe(4_500); // 30% of R$ 150
      expect(daySummary.hourly.onlineMinutes).toBe(120);
      expect(daySummary.hourly.activeRideMinutes).toBe(60);
      expect(daySummary.hourly.occupancyRatePct).toBe(50);
      expect(daySummary.hourly.grossPerOnlineHourCents).toBe(7_500); // R$ 150 / 2h = R$ 75/h
      expect(daySummary.hourly.netCashPerOnlineHourCents).toBe(5_500); // R$ 110 / 2h = R$ 55/h
      expect(daySummary.hourly.grossPerActiveRideHourCents).toBe(15_000); // R$ 150 / 1h = R$ 150/h
      expect(daySummary.cpk.totalCpkCents).toBeGreaterThan(100);
      expect(daySummary.cpk.policyAlertLevel).toBe("critical");
      expect(daySummary.health.overallScore).toBeGreaterThan(0);
      expect(daySummary.health.overallScore).toBeLessThanOrEqual(100);

      // 2. BY_YEAR & ALL views include both 2026 and 2025 accurately
      const allSummary = store.computeWalletSummary(driverId, {
        period: "all",
        anchorDate: "2026-12-15",
        nowMs,
      });
      expect(allSummary.availableYears).toEqual([2026, 2025]);
      expect(allSummary.totals.grossRevenueCents).toBe(27_000); // 150 + 120
      expect(allSummary.yearlySeries.find((y) => y.year === 2025)?.grossRevenueCents).toBe(12_000);
      expect(allSummary.yearlySeries.find((y) => y.year === 2026)?.grossRevenueCents).toBe(15_000);

      // 3. Analyst context compiles 0-token DRE & R$/h Markdown
      const ctx = compileFinanceAnalystContext(daySummary);
      expect(ctx.llmTokensUsed).toBe(0);
      expect(ctx.markdown).toContain("R$ 75,00/h");
      expect(ctx.markdown).toContain("Economia OpenRide vs Apps 30%");

      // 4. Lossless CSV Export + Import round-trip across ALL 3 formats!
      const originalEntries = store.listEntries(driverId);
      const goals = store.getGoals(driverId);
      const vehicle = store.getVehicleProfile(driverId);

      for (const format of ["moeda_v3", "sekundo_omni", "excel_tabular"] as const) {
        const exported = exportFinanceCsv({
          format,
          driverId,
          entries: originalEntries,
          goals,
          vehicle,
          exportedAtIso: "2026-12-15T18:00:00.000Z",
        });
        const parsed = parseFinanceCsvImport(exported.content);
        expect(parsed.detectedFormat).toBe(format);
        expect(parsed.entries.length).toBe(originalEntries.length);
        const totalIn = originalEntries.reduce((s, e) => s + e.amountCents, 0);
        const totalOut = parsed.entries.reduce((s, e) => s + e.amountCents, 0);
        expect(totalOut).toBe(totalIn);
      }
    } finally {
      store.close();
    }
  });

  it("preserves global weekly goals and monthly/ISO-week overrides across SQLite, moeda_v3, sekundo_omni, and Coin Engine Backup v3 imports", () => {
    const store = new SqliteDriverFinanceStore(":memory:");
    const driverId = "drv_weekly_goals";

    try {
      store.updateGoals(driverId, {
        timezone: "America/Sao_Paulo",
        weeklyTargetCents: 100_000, // R$ 1.000/sem global
        dailyTargetCents: 14_286,
        weeklyGoalOverrides: {
          "2026-04": 125_000, // R$ 1.250/sem em abril de 2026
          "2026-W20": 115_000, // R$ 1.150/sem na semana 20
        },
      });
      store.recordEntry(driverId, {
        entryType: "revenue",
        category: "Corrida Particular",
        amountCents: 125_000,
        date: "2026-04-12",
        description: "Semana abril",
      });
      store.recordEntry(driverId, {
        entryType: "revenue",
        category: "Corrida Particular",
        amountCents: 100_000,
        date: "2026-10-18",
        description: "Semana outubro",
      });

      // Week summary resolves monthly override in April vs global in October
      const aprWeek = store.computeWalletSummary(driverId, {
        period: "week",
        anchorDate: "2026-04-12",
      });
      expect(aprWeek.survival.periodRevenueTargetCents).toBe(125_000);

      const octWeek = store.computeWalletSummary(driverId, {
        period: "week",
        anchorDate: "2026-10-18",
      });
      expect(octWeek.survival.periodRevenueTargetCents).toBe(100_000);

      const originalEntries = store.listEntries(driverId);
      const goals = store.getGoals(driverId);
      const vehicle = store.getVehicleProfile(driverId);

      // 1. Roundtrip OpenRide moeda_v3 and sekundo_omni
      for (const format of ["moeda_v3", "sekundo_omni"] as const) {
        const exported = exportFinanceCsv({
          format,
          driverId,
          entries: originalEntries,
          goals,
          vehicle,
          exportedAtIso: "2026-10-20T12:00:00.000Z",
        });
        const reimported = parseFinanceCsvImport(exported.content);
        expect(reimported.detectedFormat).toBe(format);
        expect(reimported.entries).toHaveLength(2);
        expect(reimported.goals?.weeklyTargetCents).toBe(100_000);
        expect(reimported.goals?.weeklyGoalOverrides?.["2026-04"]).toBe(125_000);
        expect(reimported.goals?.weeklyGoalOverrides?.["2026-W20"]).toBe(115_000);
      }

      // 2. Import synthetic Coin Engine Backup v3 file format (with table_id, goal_*, ## INVESTOR_PROFILE ##, ## ROWS ##)
      const coinEngineCsv = [
        "## COIN ASSISTANT BACKUP v3 ##",
        "table_id,tbl-synthetic-alpha",
        "api_key,am_sheet_live_local",
        "last_event_seq,0",
        "name,Planilha-Sintetica-Alpha",
        "goal_global_daily,142.86",
        "goal_global_weekly,1000",
        "goal_global_annual,52000",
        "goal_monthly_daily_2026-04,178.57",
        "goal_monthly_weekly_2026-04,1250",
        "goal_monthly_annual_2026-04,65000",
        "## INVESTOR_PROFILE ##",
        "profile_type,safety",
        "emergency_fund_goal_months,12",
        "## ROWS ##",
        "id,date,value,description,entryType,monthlyValue,monthCount,period_start,period_end,category,tags,metadata_json",
        'row-1,2026-01-01,3600.00,"SEGURO FROTA",expense,300.00,12,2026-01-01,2026-12-31,"Geral","PIX","{}"',
        'row-2,2026-04-12,1250,"RECEITA SEMANA",revenue,,,,,"Geral","PIX","{}"',
        'row-3,2026-10-18,250.50,"RECEITA OUT",revenue,,,,,"Geral","PIX","{}"',
      ].join("\n");

      const parsedCoin = parseFinanceCsvImport(coinEngineCsv);
      expect(parsedCoin.detectedFormat).toBe("moeda_v3");
      expect(parsedCoin.entries).toHaveLength(3);
      expect(parsedCoin.entries[0]?.entryType).toBe("expense");
      expect(parsedCoin.entries[0]?.amountCents).toBe(360_000);
      expect(parsedCoin.entries[0]?.periodStart).toBe("2026-01-01");
      expect(parsedCoin.entries[2]?.amountCents).toBe(25_050);
      expect(parsedCoin.goals?.weeklyTargetCents).toBe(100_000);
      expect(parsedCoin.goals?.dailyTargetCents).toBe(14_286);
      expect(parsedCoin.goals?.weeklyGoalOverrides?.["2026-04"]).toBe(125_000);

      // Persist imported goals into a fresh driver and verify roundtrip
      const drv2 = "drv_imported_from_coin";
      store.recordEntriesBatch(drv2, parsedCoin.entries);
      if (parsedCoin.goals) store.updateGoals(drv2, parsedCoin.goals);
      const savedGoals = store.getGoals(drv2);
      expect(savedGoals.weeklyTargetCents).toBe(100_000);
      expect(savedGoals.weeklyGoalOverrides?.["2026-04"]).toBe(125_000);
    } finally {
      store.close();
    }
  });
});
