/**
 * Browser-safe pure ESM entrypoint for @openride/finance-engine.
 * Zero Node.js APIs, zero external runtime dependencies, zero LLM tokens, integer cents only.
 * Used both by the Local-First IndexedDB Wallet in the browser/PWA and by SqliteFinanceStore on the server.
 */
import type { FinancePeriodKind } from "@openride/protocol";
import {
  DEFAULT_DRIVER_TIMEZONE,
  resolvePeriodWindow,
  sanitizeTimezone,
} from "./date-utils.js";
import { computeFinancialHealthScore } from "./health.js";
import { computeHourlyEconomics } from "./hourly.js";
import {
  aggregateEntriesForWindow,
  buildMonthlyRollupSeriesForYear,
  buildYearlyRollupSeries,
  collectAvailableYears,
  computeSurvivalMetrics,
} from "./metrics.js";
import type {
  DriverFinanceGoals,
  FinanceEntry,
  VehicleTcoProfile,
  WalletSummary,
  WorkSessionRecord,
} from "./types.js";
import { calculateDynamicCpkReport } from "./vehicle-cpk.js";

export * from "./date-utils.js";
export * from "./metrics.js";
export * from "./hourly.js";
export * from "./vehicle-cpk.js";
export * from "./health.js";
export * from "./moeda-csv.js";
export * from "./analyst-context.js";

export function createDefaultFinanceGoals(
  driverId: string,
  nowIso: string = new Date().toISOString(),
): DriverFinanceGoals {
  return {
    driverId,
    timezone: DEFAULT_DRIVER_TIMEZONE,
    monthlyRevenueTargetCents: 600_000,
    monthlySurvivalExpenseCents: 350_000,
    dailyTargetCents: 25_000,
    weeklyTargetCents: 150_000,
    weeklyGoalOverrides: {},
    hourlyTargetCents: 4_500,
    reserveTargetCents: 1_000_000,
    workingDaysPerMonth: 22,
    updatedAtIso: nowIso,
  };
}

export function createDefaultVehicleProfile(
  driverId: string,
  nowIso: string = new Date().toISOString(),
): VehicleTcoProfile {
  return {
    driverId,
    label: "Veículo Principal",
    purchasePriceCents: 6_500_000,
    vehicleAgeYears: 3,
    odometerKm: 60_000,
    monthlyKm: 3_500,
    fuelEfficiencyKmPerLiter: 11,
    fuelPriceCentsPerLiter: 599,
    annualInsuranceCents: 360_000,
    annualIpvaLicensingCents: 240_000,
    maintenanceBaseCentsPerKm: 25,
    tiresAndWashCentsPerKm: 10,
    annualDepreciationPct: 10,
    updatedAtIso: nowIso,
  };
}

export interface ComputeWalletSummaryFromDataInput {
  driverId: string;
  entries: FinanceEntry[];
  sessions: WorkSessionRecord[];
  goals: DriverFinanceGoals;
  vehicle: VehicleTcoProfile;
  period?: FinancePeriodKind;
  anchorDate?: string;
  from?: string;
  to?: string;
  timezone?: string;
  policyOperatingCostPerKmCents?: number;
  nowMs?: number;
}

/**
 * Pure deterministic WalletSummary calculator shared identically between:
 * - Browser Local-First IndexedDB Wallet (zero server financial storage)
 * - Optional Opt-In Server SqliteFinanceStore (for remote A2A / Assistente Moeda agents)
 */
export function computeWalletSummaryFromData(
  input: ComputeWalletSummaryFromDataInput,
): WalletSummary {
  const nowMs = input.nowMs ?? Date.now();
  const timezone = sanitizeTimezone(input.timezone ?? input.goals.timezone);
  const allEntries = input.entries;
  const allSessions = input.sessions;

  let earliestDataDate: string | undefined;
  let latestDataDate: string | undefined;
  for (const e of allEntries) {
    const start = e.periodStart && e.periodStart < e.date ? e.periodStart : e.date;
    const end = e.periodEnd && e.periodEnd > e.date ? e.periodEnd : e.date;
    if (!earliestDataDate || start < earliestDataDate) earliestDataDate = start;
    if (!latestDataDate || end > latestDataDate) latestDataDate = end;
  }

  const window = resolvePeriodWindow({
    period: input.period ?? "month",
    anchorDate: input.anchorDate,
    from: input.from,
    to: input.to,
    timezone,
    nowMs,
    earliestDataDate,
    latestDataDate,
  });

  const agg = aggregateEntriesForWindow(allEntries, window.fromDate, window.toDate);
  const cumulativeReserveCents = allEntries
    .filter((e) => e.entryType === "deposit")
    .reduce((sum, e) => sum + e.amountCents, 0);

  const hourly = computeHourlyEconomics({
    agg,
    matchedEntries: agg.matchedEntries,
    sessions: allSessions,
    fromDate: window.fromDate,
    toDate: window.toDate,
    timezone,
    goals: input.goals,
    nowMs,
  });

  const survival = computeSurvivalMetrics(agg, window, input.goals);
  const cpk = calculateDynamicCpkReport(input.vehicle, input.policyOperatingCostPerKmCents);
  const health = computeFinancialHealthScore({
    agg,
    hourly,
    survival,
    cpk,
    goals: input.goals,
    cumulativeReserveCents,
  });

  const anchorYear = Number(window.anchorDate.slice(0, 4));
  const availableYears = collectAvailableYears(allEntries, allSessions, timezone, anchorYear);
  const yearlySeries = buildYearlyRollupSeries(
    allEntries,
    allSessions,
    availableYears,
    timezone,
    nowMs,
  );
  const monthlySeries = buildMonthlyRollupSeriesForYear(
    allEntries,
    allSessions,
    anchorYear,
    timezone,
    nowMs,
  );

  return {
    driverId: input.driverId,
    generatedAtIso: new Date(nowMs).toISOString(),
    llmTokensUsed: 0,
    window,
    totals: {
      ridesCount: agg.ridesCount,
      openRideRidesCount: agg.openRideRidesCount,
      externalRidesCount: agg.externalRidesCount,
      handoffCreditsCount: agg.handoffCreditsCount,
      totalTripKm: agg.totalTripKm,
      totalDeadheadKm: agg.totalDeadheadKm,
      totalKm: agg.totalKm,
      grossRevenueCents: agg.grossRevenueCents,
      openRideRevenueCents: agg.openRideRevenueCents,
      externalRevenueCents: agg.externalRevenueCents,
      handoffNetCents: agg.handoffNetCents,
      loggedExpensesCents: agg.loggedExpensesCents,
      proratedExpensesCents: agg.proratedExpensesCents,
      totalExpensesCents: agg.totalExpensesCents,
      estimatedVehicleCostCents: agg.estimatedVehicleCostCents,
      netCashProfitCents: agg.netCashProfitCents,
      netEconomicProfitCents: agg.netEconomicProfitCents,
      profitMarginPct: agg.profitMarginPct,
      depositsCents: agg.depositsCents,
      cumulativeReserveCents,
      openRideSavingsVsApps30PctCents: agg.openRideSavingsVsApps30PctCents,
    },
    hourly,
    survival,
    health,
    cpk,
    categories: agg.categories,
    monthlySeries,
    yearlySeries,
    availableYears,
    recentEntries: agg.matchedEntries.slice(0, 100),
  };
}
