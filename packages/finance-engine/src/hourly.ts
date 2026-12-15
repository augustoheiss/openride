import { getLocalHour, getWeekdayFromYmd, toLocalYmd } from "./date-utils.js";
import type { WindowAggregation } from "./metrics.js";
import type {
  DriverFinanceGoals,
  FinanceEntry,
  HourlyEconomicsReport,
  HourlySlotBucket,
  WeekdayBucket,
  WorkSessionRecord,
} from "./types.js";

const WEEKDAY_LABELS_PT = ["Dom", "Seg", "Ter", "Qua", "Qui", "Sex", "Sáb"];

/**
 * Computes hourly driver economics (R$/h gross in-ride, R$/h gross online, R$/h net online,
 * occupancy rate, R$/km, hour-of-day and weekday profitability heatmaps) using integer cents.
 */
export function computeHourlyEconomics(input: {
  agg: WindowAggregation;
  matchedEntries: FinanceEntry[];
  sessions: WorkSessionRecord[];
  fromDate: string;
  toDate: string;
  timezone: string;
  goals: DriverFinanceGoals;
  nowMs?: number;
}): HourlyEconomicsReport {
  const { agg, matchedEntries, sessions, fromDate, toDate, timezone, goals } = input;
  const nowMs = input.nowMs ?? Date.now();

  let onlineMinutes = 0;
  const weekdayOnlineMinutes = Array.from({ length: 7 }, () => 0);

  for (const s of sessions) {
    const startYmd = toLocalYmd(s.startedAtIso, timezone);
    if (startYmd < fromDate || startYmd > toDate) continue;
    let mins = s.durationMinutes;
    if (mins <= 0 && !s.endedAtIso) {
      const startMs = Date.parse(s.startedAtIso);
      const endMs = Math.min(nowMs, Math.max(startMs, Date.parse(s.lastHeartbeatAtIso)));
      mins = Math.max(1, Math.round((endMs - startMs) / 60_000));
    }
    onlineMinutes += mins;
    const dow = getWeekdayFromYmd(startYmd);
    weekdayOnlineMinutes[dow] = (weekdayOnlineMinutes[dow] ?? 0) + mins;
  }

  const activeRideMinutes = agg.activeRideMinutes;
  const hoursSource: "work_sessions" | "active_rides_fallback" =
    onlineMinutes > 0 ? "work_sessions" : "active_rides_fallback";
  const effectiveOnlineMinutes = Math.max(onlineMinutes, activeRideMinutes);

  const occupancyRatePct =
    onlineMinutes > 0
      ? Number(Math.min(100, (activeRideMinutes / onlineMinutes) * 100).toFixed(1))
      : activeRideMinutes > 0
        ? 100
        : 0;

  const grossPerActiveRideHourCents =
    activeRideMinutes > 0
      ? Math.round((agg.grossRevenueCents * 60) / activeRideMinutes)
      : 0;

  const grossPerOnlineHourCents =
    effectiveOnlineMinutes > 0
      ? Math.round((agg.grossRevenueCents * 60) / effectiveOnlineMinutes)
      : 0;

  const netCashPerOnlineHourCents =
    effectiveOnlineMinutes > 0
      ? Math.round((agg.netCashProfitCents * 60) / effectiveOnlineMinutes)
      : 0;

  const netEconomicPerOnlineHourCents =
    effectiveOnlineMinutes > 0
      ? Math.round((agg.netEconomicProfitCents * 60) / effectiveOnlineMinutes)
      : 0;

  const grossPerKmCents =
    agg.totalKm > 0 ? Math.round(agg.grossRevenueCents / agg.totalKm) : 0;
  const netPerKmCents =
    agg.totalKm > 0 ? Math.round(agg.netEconomicProfitCents / agg.totalKm) : 0;

  const hourlyTargetAttainmentPct =
    goals.hourlyTargetCents > 0
      ? Number(((grossPerOnlineHourCents / goals.hourlyTargetCents) * 100).toFixed(1))
      : 0;

  // Hour-of-day (0..23) and day-of-week (0..6) breakdown
  const byHourOfDay: HourlySlotBucket[] = Array.from({ length: 24 }, (_, hour) => ({
    hour,
    ridesCount: 0,
    revenueCents: 0,
    activeRideMinutes: 0,
    grossPerRideHourCents: 0,
  }));

  const byDayOfWeek: WeekdayBucket[] = Array.from({ length: 7 }, (_, weekday) => ({
    weekday,
    label: WEEKDAY_LABELS_PT[weekday]!,
    ridesCount: 0,
    revenueCents: 0,
    onlineMinutes: weekdayOnlineMinutes[weekday] ?? 0,
    grossPerHourCents: 0,
  }));

  const weekdayActiveMin = Array.from({ length: 7 }, () => 0);

  for (const e of matchedEntries) {
    if (e.entryType !== "revenue") continue;
    const hour = e.occurredAtIso ? getLocalHour(e.occurredAtIso, timezone) : 12;
    const hBucket = byHourOfDay[hour]!;
    hBucket.ridesCount += 1;
    hBucket.revenueCents += e.amountCents;
    hBucket.activeRideMinutes += e.durationMin ?? 0;

    const dow = getWeekdayFromYmd(e.date);
    const wBucket = byDayOfWeek[dow]!;
    wBucket.ridesCount += 1;
    wBucket.revenueCents += e.amountCents;
    weekdayActiveMin[dow] = (weekdayActiveMin[dow] ?? 0) + (e.durationMin ?? 0);
  }

  let bestHourSlot: HourlySlotBucket | null = null;
  for (const h of byHourOfDay) {
    const mins = h.activeRideMinutes > 0 ? h.activeRideMinutes : h.ridesCount * 30;
    h.grossPerRideHourCents =
      h.ridesCount > 0 && mins > 0 ? Math.round((h.revenueCents * 60) / mins) : 0;
    if (
      h.ridesCount > 0 &&
      (!bestHourSlot || h.grossPerRideHourCents > bestHourSlot.grossPerRideHourCents)
    ) {
      bestHourSlot = h;
    }
  }

  for (let i = 0; i < 7; i++) {
    const w = byDayOfWeek[i]!;
    const mins = w.onlineMinutes > 0 ? w.onlineMinutes : (weekdayActiveMin[i] ?? 0);
    w.grossPerHourCents = mins > 0 ? Math.round((w.revenueCents * 60) / mins) : 0;
  }

  return {
    activeRideMinutes,
    onlineMinutes,
    effectiveOnlineMinutes,
    hoursSource,
    occupancyRatePct,
    grossPerActiveRideHourCents,
    grossPerOnlineHourCents,
    netCashPerOnlineHourCents,
    netEconomicPerOnlineHourCents,
    grossPerKmCents,
    netPerKmCents,
    hourlyTargetCents: goals.hourlyTargetCents,
    hourlyTargetAttainmentPct,
    byHourOfDay,
    byDayOfWeek,
    bestHourSlot,
  };
}
