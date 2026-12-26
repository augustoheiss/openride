import {
  countDaysInclusive,
  countOverlapDaysInclusive,
  getIsoWeekKeyFromYmd,
  getWeekCompetenceMonthFromYmd,
  toLocalYmd,
} from "./date-utils.js";
import type {
  CategoryBreakdownItem,
  DriverFinanceGoals,
  FinanceEntry,
  MonthlyRollupRow,
  SurvivalMetrics,
  WalletPeriodWindow,
  WorkSessionRecord,
  YearlyRollupRow,
} from "./types.js";

/**
 * Computes the exact integer-cent contribution of an entry within [fromDate, toDate].
 * Mirrors Sekundo's Assistente Moeda proration engine:
 * - Standard entry: full amountCents if entry.date falls inside [fromDate, toDate].
 * - Prorated entry (`periodStart..periodEnd`, e.g., 12-month insurance / IPVA):
 *   distributes integer cents proportionally by covered days inside [fromDate, toDate].
 */
export function computeEntryAmountForWindowCents(
  entry: FinanceEntry,
  fromDate: string,
  toDate: string,
): { directCents: number; proratedCents: number; matched: boolean } {
  if (entry.periodStart && entry.periodEnd && entry.periodEnd >= entry.periodStart) {
    const totalDays = Math.max(1, countDaysInclusive(entry.periodStart, entry.periodEnd));
    const overlapDays = countOverlapDaysInclusive(
      entry.periodStart,
      entry.periodEnd,
      fromDate,
      toDate,
    );
    if (overlapDays <= 0) {
      return { directCents: 0, proratedCents: 0, matched: false };
    }
    const allocatedCents = Math.round((entry.amountCents * overlapDays) / totalDays);
    return { directCents: 0, proratedCents: allocatedCents, matched: true };
  }

  if (entry.date >= fromDate && entry.date <= toDate) {
    return { directCents: entry.amountCents, proratedCents: 0, matched: true };
  }
  return { directCents: 0, proratedCents: 0, matched: false };
}

export function sumWorkSessionMinutesInWindow(
  sessions: WorkSessionRecord[],
  fromDate: string,
  toDate: string,
  timezone: string,
  nowMs: number = Date.now(),
): number {
  let totalMinutes = 0;
  for (const s of sessions) {
    const startYmd = toLocalYmd(s.startedAtIso, timezone);
    if (startYmd < fromDate || startYmd > toDate) continue;
    if (s.durationMinutes > 0) {
      totalMinutes += s.durationMinutes;
    } else if (!s.endedAtIso) {
      const startMs = Date.parse(s.startedAtIso);
      const endMs = Math.min(nowMs, Math.max(startMs, Date.parse(s.lastHeartbeatAtIso)));
      const liveMin = Math.max(1, Math.round((endMs - startMs) / 60_000));
      totalMinutes += liveMin;
    }
  }
  return totalMinutes;
}

export interface WindowAggregation {
  ridesCount: number;
  openRideRidesCount: number;
  externalRidesCount: number;
  handoffCreditsCount: number;
  totalTripKm: number;
  totalDeadheadKm: number;
  totalKm: number;
  activeRideMinutes: number;
  grossRevenueCents: number;
  openRideRevenueCents: number;
  externalRevenueCents: number;
  handoffNetCents: number;
  loggedExpensesCents: number;
  proratedExpensesCents: number;
  totalExpensesCents: number;
  estimatedVehicleCostCents: number;
  netCashProfitCents: number;
  netEconomicProfitCents: number;
  profitMarginPct: number;
  depositsCents: number;
  waiverDaysCount: number;
  openRideSavingsVsApps30PctCents: number;
  categories: CategoryBreakdownItem[];
  matchedEntries: FinanceEntry[];
}

export function aggregateEntriesForWindow(
  entries: FinanceEntry[],
  fromDate: string,
  toDate: string,
): WindowAggregation {
  let ridesCount = 0;
  let openRideRidesCount = 0;
  let externalRidesCount = 0;
  let handoffCreditsCount = 0;
  let totalTripKm = 0;
  let totalDeadheadKm = 0;
  let activeRideMinutes = 0;
  let grossRevenueCents = 0;
  let openRideRevenueCents = 0;
  let externalRevenueCents = 0;
  let handoffInCents = 0;
  let handoffOutCents = 0;
  let loggedExpensesCents = 0;
  let proratedExpensesCents = 0;
  let estimatedVehicleCostCents = 0;
  let depositsCents = 0;
  let waiverDaysCount = 0;

  const matchedEntries: FinanceEntry[] = [];
  const catMap = new Map<
    string,
    { category: string; entryType: FinanceEntry["entryType"]; totalCents: number; count: number }
  >();

  for (const e of entries) {
    const alloc = computeEntryAmountForWindowCents(e, fromDate, toDate);
    if (!alloc.matched) continue;
    matchedEntries.push(e);

    const effectiveCents = alloc.directCents + alloc.proratedCents;

    if (e.entryType === "revenue") {
      grossRevenueCents += effectiveCents;
      if (e.source === "openride_booking") {
        openRideRidesCount += 1;
        openRideRevenueCents += effectiveCents;
      } else {
        externalRidesCount += 1;
        externalRevenueCents += effectiveCents;
      }
      ridesCount += 1;
      totalTripKm += e.tripKm ?? 0;
      totalDeadheadKm += e.deadheadKm ?? 0;
      activeRideMinutes += e.durationMin ?? 0;
      estimatedVehicleCostCents += e.estimatedCostCents ?? 0;
    } else if (e.entryType === "partner_in") {
      handoffCreditsCount += 1;
      handoffInCents += effectiveCents;
      grossRevenueCents += effectiveCents;
    } else if (e.entryType === "partner_out") {
      handoffOutCents += effectiveCents;
      loggedExpensesCents += effectiveCents;
    } else if (e.entryType === "expense") {
      if (alloc.proratedCents > 0) {
        proratedExpensesCents += alloc.proratedCents;
      } else {
        loggedExpensesCents += alloc.directCents;
      }
    } else if (e.entryType === "deposit") {
      depositsCents += effectiveCents;
    } else if (e.entryType === "waiver") {
      waiverDaysCount += 1;
    }

    const key = `${e.entryType}:${e.category}`;
    const bucket = catMap.get(key) ?? {
      category: e.category,
      entryType: e.entryType,
      totalCents: 0,
      count: 0,
    };
    bucket.totalCents += effectiveCents;
    bucket.count += 1;
    catMap.set(key, bucket);
  }

  const totalExpensesCents = loggedExpensesCents + proratedExpensesCents;
  const netCashProfitCents = grossRevenueCents - totalExpensesCents;
  const effectiveEconomicCostCents =
    totalExpensesCents > 0 ? totalExpensesCents : estimatedVehicleCostCents;
  const netEconomicProfitCents = grossRevenueCents - effectiveEconomicCostCents;
  const profitMarginPct =
    grossRevenueCents > 0
      ? Number(((netCashProfitCents / grossRevenueCents) * 100).toFixed(1))
      : 0;
  const openRideSavingsVsApps30PctCents = Math.round(openRideRevenueCents * 0.3);

  const denominatorMap: Record<FinanceEntry["entryType"], number> = {
    revenue: Math.max(1, grossRevenueCents),
    partner_in: Math.max(1, grossRevenueCents),
    expense: Math.max(1, totalExpensesCents),
    partner_out: Math.max(1, totalExpensesCents),
    deposit: Math.max(1, depositsCents),
    waiver: 1,
  };

  const categories: CategoryBreakdownItem[] = [...catMap.values()]
    .map((c) => ({
      ...c,
      sharePct:
        c.totalCents > 0
          ? Number(((c.totalCents / denominatorMap[c.entryType]) * 100).toFixed(1))
          : 0,
    }))
    .sort((a, b) => b.totalCents - a.totalCents);

  return {
    ridesCount,
    openRideRidesCount,
    externalRidesCount,
    handoffCreditsCount,
    totalTripKm: Number(totalTripKm.toFixed(2)),
    totalDeadheadKm: Number(totalDeadheadKm.toFixed(2)),
    totalKm: Number((totalTripKm + totalDeadheadKm).toFixed(2)),
    activeRideMinutes,
    grossRevenueCents,
    openRideRevenueCents,
    externalRevenueCents,
    handoffNetCents: handoffInCents - handoffOutCents,
    loggedExpensesCents,
    proratedExpensesCents,
    totalExpensesCents,
    estimatedVehicleCostCents,
    netCashProfitCents,
    netEconomicProfitCents,
    profitMarginPct,
    depositsCents,
    waiverDaysCount,
    openRideSavingsVsApps30PctCents,
    categories,
    matchedEntries,
  };
}

/**
 * Resolves the effective weekly revenue target in integer cents for a given date (`YYYY-MM-DD`).
 * Precedence matches Assistente Moeda Coin Engine:
 *   1. ISO week sprint override (`YYYY-Www`)
 *   2. Competence month override (`YYYY-MM`, anchored on closing Sunday)
 *   3. Year override (`YYYY`)
 *   4. Global weekly target (`weeklyTargetCents`, falling back to `dailyTargetCents * 7`)
 */
export function resolveWeeklyGoalForDateCents(
  ymd: string,
  goals: DriverFinanceGoals,
): number {
  const overrides = goals.weeklyGoalOverrides;
  if (overrides) {
    const isoWeek = getIsoWeekKeyFromYmd(ymd);
    if (overrides[isoWeek] !== undefined) return overrides[isoWeek]!;
    const compYm = getWeekCompetenceMonthFromYmd(ymd);
    if (overrides[compYm] !== undefined) return overrides[compYm]!;
    const compYear = compYm.slice(0, 4);
    if (overrides[compYear] !== undefined) return overrides[compYear]!;
  }
  if (typeof goals.weeklyTargetCents === "number" && Number.isFinite(goals.weeklyTargetCents)) {
    return goals.weeklyTargetCents;
  }
  return Math.round((goals.dailyTargetCents || 0) * 7);
}

export function computeSurvivalMetrics(
  agg: WindowAggregation,
  window: WalletPeriodWindow,
  goals: DriverFinanceGoals,
): SurvivalMetrics {
  const monthScale = Math.max(1 / 30, window.daysInWindow / 30);
  const periodTargetExpenseCents = Math.round(goals.monthlySurvivalExpenseCents * monthScale);
  const periodRevenueTargetCents =
    window.period === "day"
      ? goals.dailyTargetCents
      : window.period === "week"
        ? resolveWeeklyGoalForDateCents(window.toDate, goals)
        : Math.round(goals.monthlyRevenueTargetCents * monthScale);

  const survivalCoveragePct =
    periodTargetExpenseCents > 0
      ? Number(
          Math.min(
            999,
            (Math.max(0, agg.netCashProfitCents) / periodTargetExpenseCents) * 100,
          ).toFixed(1),
        )
      : 100;

  const remainingToBreakEvenCents = Math.max(
    0,
    periodTargetExpenseCents - Math.max(0, agg.netCashProfitCents),
  );
  const baseWorkingDays = Math.max(1, Math.round(goals.workingDaysPerMonth * monthScale));
  const effectiveWorkingDays = Math.max(1, baseWorkingDays - agg.waiverDaysCount);
  const dailyPaceNeededCents = Math.round(
    Math.max(0, periodRevenueTargetCents - agg.grossRevenueCents) / effectiveWorkingDays,
  );

  return {
    periodTargetExpenseCents,
    periodRevenueTargetCents,
    survivalCoveragePct,
    breakEvenReached: remainingToBreakEvenCents === 0,
    remainingToBreakEvenCents,
    waiverDaysCount: agg.waiverDaysCount,
    effectiveWorkingDays,
    dailyPaceNeededCents,
  };
}

export function collectAvailableYears(
  entries: FinanceEntry[],
  sessions: WorkSessionRecord[],
  timezone: string,
  currentYear: number,
): number[] {
  const years = new Set<number>([currentYear]);
  for (const e of entries) {
    const y = Number(e.date.slice(0, 4));
    if (y >= 2000 && y <= 2100) years.add(y);
    if (e.periodStart && e.periodEnd) {
      const sy = Number(e.periodStart.slice(0, 4));
      const ey = Number(e.periodEnd.slice(0, 4));
      for (let yy = Math.max(2000, sy); yy <= Math.min(2100, ey); yy++) {
        years.add(yy);
      }
    }
  }
  for (const s of sessions) {
    const y = Number(toLocalYmd(s.startedAtIso, timezone).slice(0, 4));
    if (y >= 2000 && y <= 2100) years.add(y);
  }
  return [...years].sort((a, b) => b - a);
}

export function buildYearlyRollupSeries(
  entries: FinanceEntry[],
  sessions: WorkSessionRecord[],
  years: number[],
  timezone: string,
  nowMs: number = Date.now(),
): YearlyRollupRow[] {
  return years.map((year) => {
    const from = `${year}-01-01`;
    const to = `${year}-12-31`;
    const agg = aggregateEntriesForWindow(entries, from, to);
    const onlineMinutes = sumWorkSessionMinutesInWindow(sessions, from, to, timezone, nowMs);
    const effectiveMin = onlineMinutes > 0 ? onlineMinutes : agg.activeRideMinutes;
    const grossPerHourCents =
      effectiveMin > 0 ? Math.round((agg.grossRevenueCents * 60) / effectiveMin) : 0;
    const netPerHourCents =
      effectiveMin > 0 ? Math.round((agg.netCashProfitCents * 60) / effectiveMin) : 0;

    return {
      year,
      ridesCount: agg.ridesCount,
      totalKm: agg.totalKm,
      grossRevenueCents: agg.grossRevenueCents,
      loggedExpensesCents: agg.loggedExpensesCents,
      proratedExpensesCents: agg.proratedExpensesCents,
      netCashProfitCents: agg.netCashProfitCents,
      depositsCents: agg.depositsCents,
      onlineMinutes,
      activeRideMinutes: agg.activeRideMinutes,
      grossPerHourCents,
      netPerHourCents,
      openRideSavingsVsApps30PctCents: agg.openRideSavingsVsApps30PctCents,
    };
  });
}

export function buildMonthlyRollupSeriesForYear(
  entries: FinanceEntry[],
  sessions: WorkSessionRecord[],
  year: number,
  timezone: string,
  nowMs: number = Date.now(),
): MonthlyRollupRow[] {
  const rows: MonthlyRollupRow[] = [];
  for (let m = 1; m <= 12; m++) {
    const mm = String(m).padStart(2, "0");
    const lastDay = new Date(Date.UTC(year, m, 0)).getUTCDate();
    const from = `${year}-${mm}-01`;
    const to = `${year}-${mm}-${String(lastDay).padStart(2, "0")}`;
    const agg = aggregateEntriesForWindow(entries, from, to);
    const onlineMin = sumWorkSessionMinutesInWindow(sessions, from, to, timezone, nowMs);
    const effectiveMin = onlineMin > 0 ? onlineMin : agg.activeRideMinutes;
    rows.push({
      month: `${year}-${mm}`,
      ridesCount: agg.ridesCount,
      totalKm: agg.totalKm,
      grossRevenueCents: agg.grossRevenueCents,
      totalExpensesCents: agg.totalExpensesCents,
      netCashProfitCents: agg.netCashProfitCents,
      grossPerHourCents:
        effectiveMin > 0 ? Math.round((agg.grossRevenueCents * 60) / effectiveMin) : 0,
    });
  }
  return rows;
}
