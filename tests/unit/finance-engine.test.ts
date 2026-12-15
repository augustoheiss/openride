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
});
