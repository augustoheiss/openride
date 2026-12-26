import type { FinancePeriodKind } from "@openride/protocol";
import type { WalletPeriodWindow } from "./types.js";

export const DEFAULT_DRIVER_TIMEZONE = "America/Sao_Paulo";

export function sanitizeTimezone(tz?: string): string {
  const candidate = tz?.trim() || DEFAULT_DRIVER_TIMEZONE;
  try {
    new Intl.DateTimeFormat("en-CA", { timeZone: candidate }).format(new Date());
    return candidate;
  } catch {
    return DEFAULT_DRIVER_TIMEZONE;
  }
}

/**
 * Formats an ISO timestamp or Date into YYYY-MM-DD in the driver's IANA timezone.
 */
export function toLocalYmd(input: Date | string | number, timezone = DEFAULT_DRIVER_TIMEZONE): string {
  const date = input instanceof Date ? input : new Date(input);
  const safeTz = sanitizeTimezone(timezone);
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: safeTz,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(date);
  const year = parts.find((p) => p.type === "year")?.value ?? "2026";
  const month = parts.find((p) => p.type === "month")?.value ?? "01";
  const day = parts.find((p) => p.type === "day")?.value ?? "01";
  return `${year}-${month}-${day}`;
}

export function getLocalHour(input: Date | string | number, timezone = DEFAULT_DRIVER_TIMEZONE): number {
  const date = input instanceof Date ? input : new Date(input);
  const safeTz = sanitizeTimezone(timezone);
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: safeTz,
    hour: "2-digit",
    hour12: false,
  }).formatToParts(date);
  const h = Number(parts.find((p) => p.type === "hour")?.value ?? 12);
  return Number.isFinite(h) ? (h === 24 ? 0 : h) : 12;
}

/** Parses YYYY-MM-DD as UTC midnight Date for pure calendar arithmetic. */
export function parseYmdUtc(ymd: string): Date {
  const [y, m, d] = ymd.split("-").map(Number);
  return new Date(Date.UTC(y || 2026, (m || 1) - 1, d || 1));
}

export function formatUtcDateYmd(d: Date): string {
  return d.toISOString().slice(0, 10);
}

export function addDaysYmd(ymd: string, deltaDays: number): string {
  const d = parseYmdUtc(ymd);
  d.setUTCDate(d.getUTCDate() + deltaDays);
  return formatUtcDateYmd(d);
}

export function getWeekdayFromYmd(ymd: string): number {
  return parseYmdUtc(ymd).getUTCDay(); // 0 = Sun .. 6 = Sat
}

export function countDaysInclusive(fromYmd: string, toYmd: string): number {
  const start = parseYmdUtc(fromYmd).getTime();
  const end = parseYmdUtc(toYmd).getTime();
  if (end < start) return 0;
  return Math.floor((end - start) / 86_400_000) + 1;
}

export function countOverlapDaysInclusive(
  aStart: string,
  aEnd: string,
  bStart: string,
  bEnd: string,
): number {
  const start = aStart > bStart ? aStart : bStart;
  const end = aEnd < bEnd ? aEnd : bEnd;
  if (start > end) return 0;
  return countDaysInclusive(start, end);
}

function getLastDayOfMonthYmd(year: number, month1To12: number): string {
  const d = new Date(Date.UTC(year, month1To12, 0));
  return formatUtcDateYmd(d);
}

export function resolvePeriodWindow(input: {
  period: FinancePeriodKind;
  anchorDate?: string;
  from?: string;
  to?: string;
  timezone?: string;
  nowMs?: number;
  earliestDataDate?: string;
  latestDataDate?: string;
}): WalletPeriodWindow {
  const timezone = sanitizeTimezone(input.timezone);
  const todayYmd = toLocalYmd(input.nowMs ?? Date.now(), timezone);
  const anchorDate =
    input.anchorDate && /^\d{4}-\d{2}-\d{2}$/.test(input.anchorDate)
      ? input.anchorDate
      : todayYmd;

  const year = Number(anchorDate.slice(0, 4));
  const month = Number(anchorDate.slice(5, 7));

  switch (input.period) {
    case "day":
      return {
        period: "day",
        timezone,
        anchorDate,
        fromDate: anchorDate,
        toDate: anchorDate,
        daysInWindow: 1,
        label: anchorDate === todayYmd ? `Hoje (${anchorDate.split("-").reverse().join("/")})` : anchorDate.split("-").reverse().join("/"),
      };
    case "week": {
      // ISO week: Monday .. Sunday
      const dow = getWeekdayFromYmd(anchorDate); // 0=Sun..6=Sat
      const daysSinceMonday = (dow + 6) % 7;
      const fromDate = addDaysYmd(anchorDate, -daysSinceMonday);
      const toDate = addDaysYmd(fromDate, 6);
      return {
        period: "week",
        timezone,
        anchorDate,
        fromDate,
        toDate,
        daysInWindow: 7,
        label: `Semana (${fromDate.slice(8)}/${fromDate.slice(5, 7)} a ${toDate.slice(8)}/${toDate.slice(5, 7)})`,
      };
    }
    case "month": {
      const fromDate = `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-01`;
      const toDate = getLastDayOfMonthYmd(year, month);
      return {
        period: "month",
        timezone,
        anchorDate,
        fromDate,
        toDate,
        daysInWindow: countDaysInclusive(fromDate, toDate),
        label: `${String(month).padStart(2, "0")}/${year}`,
      };
    }
    case "year": {
      const fromDate = `${String(year).padStart(4, "0")}-01-01`;
      const toDate = `${String(year).padStart(4, "0")}-12-31`;
      return {
        period: "year",
        timezone,
        anchorDate,
        fromDate,
        toDate,
        daysInWindow: countDaysInclusive(fromDate, toDate),
        label: `Ano ${year}`,
      };
    }
    case "custom": {
      const rawFrom = input.from && /^\d{4}-\d{2}-\d{2}$/.test(input.from) ? input.from : anchorDate;
      const rawTo = input.to && /^\d{4}-\d{2}-\d{2}$/.test(input.to) ? input.to : rawFrom;
      const fromDate = rawFrom <= rawTo ? rawFrom : rawTo;
      const toDate = rawFrom <= rawTo ? rawTo : rawFrom;
      return {
        period: "custom",
        timezone,
        anchorDate,
        fromDate,
        toDate,
        daysInWindow: Math.max(1, countDaysInclusive(fromDate, toDate)),
        label: `${fromDate.split("-").reverse().join("/")} a ${toDate.split("-").reverse().join("/")}`,
      };
    }
    case "by_year":
    case "all": {
      const fromDate =
        input.earliestDataDate && input.earliestDataDate <= todayYmd
          ? input.earliestDataDate
          : `${year}-01-01`;
      const toDate =
        input.latestDataDate && input.latestDataDate >= todayYmd
          ? input.latestDataDate
          : todayYmd;
      return {
        period: input.period,
        timezone,
        anchorDate,
        fromDate,
        toDate,
        daysInWindow: Math.max(1, countDaysInclusive(fromDate, toDate)),
        label: input.period === "by_year" ? "Comparativo por Ano" : "Geral (Todos os Anos)",
      };
    }
  }
}

/**
 * Returns the ISO-8601 week key (`YYYY-Www`, e.g. `2026-W38`) for a `YYYY-MM-DD` date.
 */
export function getIsoWeekKeyFromYmd(ymd: string): string {
  const d = parseYmdUtc(ymd);
  const isoDay = d.getUTCDay() || 7; // Mon=1 .. Sun=7
  d.setUTCDate(d.getUTCDate() + 4 - isoDay);
  const yearStart = new Date(Date.UTC(d.getUTCFullYear(), 0, 1));
  const weekNum = Math.ceil(((d.getTime() - yearStart.getTime()) / 86_400_000 + 1) / 7);
  return `${d.getUTCFullYear()}-W${String(weekNum).padStart(2, "0")}`;
}

/**
 * Returns the competence month (`YYYY-MM`) of the Mon–Sun week containing `ymd`,
 * anchored on the closing Sunday (matches Coin Engine's consequent-month competence rule).
 */
export function getWeekCompetenceMonthFromYmd(ymd: string): string {
  const d = parseYmdUtc(ymd);
  const isoDay = d.getUTCDay() || 7;
  const sunday = new Date(d.getTime() + (7 - isoDay) * 86_400_000);
  const yyyy = String(sunday.getUTCFullYear()).padStart(4, "0");
  const mm = String(sunday.getUTCMonth() + 1).padStart(2, "0");
  return `${yyyy}-${mm}`;
}
