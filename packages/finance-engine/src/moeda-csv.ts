import type {
  CreateFinanceEntryInput,
  DriverFinanceGoals,
  FinanceEntry,
  FinanceEntryType,
  MoedaCsvFormat,
  UpdateFinanceGoalsInput,
  VehicleTcoProfile,
  WeeklyGoalOverrides,
} from "./types.js";

function csvEscape(value: string | number | undefined | null, delimiter = ","): string {
  const s = value === undefined || value === null ? "" : String(value);
  if (s.includes(delimiter) || s.includes('"') || s.includes("\n") || s.includes("\r")) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function stripCommentNewlines(value: string | number | undefined | null): string {
  return String(value ?? "").replace(/[\r\n]+/g, " ");
}

/**
 * Neutralizes CSV Formula Injection (DDE / Excel formulas starting with =, +, -, @, tab, CR)
 * when exporting human-facing spreadsheets (excel_tabular). Pure numeric strings are preserved.
 */
function sanitizeExcelFormulaCell(value: string | number | undefined | null): string {
  if (value === undefined || value === null) return "";
  if (typeof value === "number") return String(value);
  const s = String(value);
  if (
    (/^\s*[=+\-@]/.test(s) || /^[\t\r]/.test(s)) &&
    !/^-?\d+(?:[.,]\d+)?$/.test(s.trim())
  ) {
    return `'${s}`;
  }
  return s;
}

/**
 * RFC-4180 aware row splitter that handles embedded newlines inside quoted fields
 * while preserving `#` comment lines outside quotes.
 */
function splitCsvRecords(text: string): string[] {
  const records: string[] = [];
  let current = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          current += '""';
          i += 1;
        } else {
          inQuotes = false;
          current += ch;
        }
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      // Only treat `"` as quote opener if not inside a # comment line
      if (!current.trimStart().startsWith("#")) {
        inQuotes = true;
      }
      current += ch;
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && text[i + 1] === "\n") {
        i += 1;
      }
      const trimmed = current.trim();
      if (trimmed.length > 0) {
        records.push(trimmed);
      }
      current = "";
    } else {
      current += ch;
    }
  }
  const tail = current.trim();
  if (tail.length > 0) {
    records.push(tail);
  }
  return records;
}

function parseCsvLine(line: string, delimiter = ","): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') {
          cur += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === delimiter) {
      out.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

function parseAmountToCents(raw: string): number {
  const cleaned = raw.trim().replace(/^R\$\s*/i, "").replace(/\s+/g, "");
  if (!cleaned) return 0;
  let normalized: string;
  const hasComma = cleaned.includes(",");
  const hasDot = cleaned.includes(".");
  if (hasComma && hasDot) {
    // Whichever separator appears last is the decimal separator ("1.234,56" vs "1,234.56")
    if (cleaned.lastIndexOf(",") > cleaned.lastIndexOf(".")) {
      normalized = cleaned.replace(/\./g, "").replace(",", ".");
    } else {
      normalized = cleaned.replace(/,/g, "");
    }
  } else if (hasComma) {
    normalized = /^[1-9]\d{0,2}(?:,\d{3})+$/.test(cleaned)
      ? cleaned.replace(/,/g, "")
      : cleaned.replace(",", ".");
  } else if (hasDot) {
    normalized = /^[1-9]\d{0,2}(?:\.\d{3})+$/.test(cleaned)
      ? cleaned.replace(/\./g, "")
      : cleaned;
  } else {
    normalized = cleaned;
  }
  const num = Number(normalized);
  if (!Number.isFinite(num) || num < 0) return 0;
  return Math.round(num * 100);
}

function normalizeEntryType(raw: string): FinanceEntryType {
  const v = raw.trim().toLowerCase();
  if (v === "revenue" || v === "receita" || v === "income" || v === "corrida") return "revenue";
  if (v === "expense" || v === "despesa" || v === "custo") return "expense";
  if (v === "deposit" || v === "reserva" || v === "deposito") return "deposit";
  if (v === "waiver" || v === "folga" || v === "abono") return "waiver";
  if (v === "partner_in" || v === "repasse_recebido") return "partner_in";
  if (v === "partner_out" || v === "repasse_pago") return "partner_out";
  return "expense";
}

/**
 * Lossless CSV Exporter compatible with:
 * - `moeda_v3`: Assistente Moeda Backup v3 (`## COIN ASSISTANT BACKUP v3 ##`)
 * - `sekundo_omni`: Sekundo Omni-CSV (`#PLANILHA,coin_ledger_row`)
 * - `excel_tabular`: PT-BR Excel-ready CSV with semicolon delimiter + UTF-8 BOM
 */
export function exportFinanceCsv(input: {
  format: MoedaCsvFormat;
  driverId: string;
  entries: FinanceEntry[];
  goals: DriverFinanceGoals;
  vehicle: VehicleTcoProfile;
  exportedAtIso?: string;
}): { filename: string; contentType: string; content: string } {
  const exportedAt = input.exportedAtIso ?? new Date().toISOString();
  const safeDate = exportedAt.slice(0, 10);

  if (input.format === "excel_tabular") {
    const header = [
      "Data",
      "Tipo",
      "Categoria",
      "Valor_BRL",
      "Km_Viagem",
      "Km_Deslocamento",
      "Duracao_Min",
      "Inicio_Rateio",
      "Fim_Rateio",
      "Origem",
      "Descricao",
    ].join(";");

    const rows = input.entries.map((e) =>
      [
        e.date,
        sanitizeExcelFormulaCell(e.entryType),
        sanitizeExcelFormulaCell(e.category),
        (e.amountCents / 100).toFixed(2).replace(".", ","),
        e.tripKm !== undefined ? String(e.tripKm).replace(".", ",") : "",
        e.deadheadKm !== undefined ? String(e.deadheadKm).replace(".", ",") : "",
        e.durationMin ?? "",
        e.periodStart ?? "",
        e.periodEnd ?? "",
        sanitizeExcelFormulaCell(e.source),
        sanitizeExcelFormulaCell(e.description ?? ""),
      ]
        .map((v) => csvEscape(v, ";"))
        .join(";"),
    );

    return {
      filename: `openride-carteira-${input.driverId}-${safeDate}.csv`,
      contentType: "text/csv; charset=utf-8",
      content: `\uFEFF${header}\n${rows.join("\n")}\n`,
    };
  }

  if (input.format === "sekundo_omni") {
    const weeklyTargetCents =
      typeof input.goals.weeklyTargetCents === "number" &&
      Number.isFinite(input.goals.weeklyTargetCents)
        ? input.goals.weeklyTargetCents
        : Math.round((input.goals.dailyTargetCents || 0) * 7);
    const lines: string[] = [
      "#SEKUNDO_OMNI_CSV,v1",
      `#ORIGEM,openride,${csvEscape(stripCommentNewlines(input.driverId))},${stripCommentNewlines(exportedAt)}`,
      `#CONFIG,timezone,${csvEscape(stripCommentNewlines(input.goals.timezone))}`,
      `#CONFIG,monthly_revenue_target_cents,${input.goals.monthlyRevenueTargetCents}`,
      `#CONFIG,monthly_survival_expense_cents,${input.goals.monthlySurvivalExpenseCents}`,
      `#CONFIG,daily_target_cents,${input.goals.dailyTargetCents}`,
      `#CONFIG,weekly_target_cents,${weeklyTargetCents}`,
      `#CONFIG,hourly_target_cents,${input.goals.hourlyTargetCents}`,
      `#CONFIG,vehicle_km_per_l,${input.vehicle.fuelEfficiencyKmPerLiter}`,
      `#CONFIG,vehicle_fuel_price_cents,${input.vehicle.fuelPriceCentsPerLiter}`,
    ];

    const overrideEntries = Object.entries(input.goals.weeklyGoalOverrides ?? {}).sort(([a], [b]) =>
      a.localeCompare(b),
    );
    for (const [scopeKey, targetCents] of overrideEntries) {
      if (
        /^(\d{4}|\d{4}-\d{2}|\d{4}-W\d{2})$/.test(scopeKey) &&
        typeof targetCents === "number" &&
        Number.isFinite(targetCents) &&
        targetCents >= 0
      ) {
        lines.push(`#CONFIG,weekly_goal_override,${scopeKey},${Math.round(targetCents)}`);
      }
    }

    lines.push(
      "#PLANILHA,coin_ledger_row,entry_id,date,entry_type,category,amount_brl,trip_km,deadhead_km,duration_min,odometer_km,liters,period_start,period_end,source,source_ref,description",
    );

    for (const e of input.entries) {
      lines.push(
        [
          "coin_ledger_row",
          e.entryId,
          e.date,
          e.entryType,
          e.category,
          (e.amountCents / 100).toFixed(2),
          e.tripKm ?? "",
          e.deadheadKm ?? "",
          e.durationMin ?? "",
          e.odometerKm ?? "",
          e.liters ?? "",
          e.periodStart ?? "",
          e.periodEnd ?? "",
          e.source,
          e.sourceRef ?? "",
          e.description ?? "",
        ]
          .map((v) => csvEscape(v, ","))
          .join(","),
      );
    }

    return {
      filename: `openride-sekundo-omni-${input.driverId}-${safeDate}.csv`,
      contentType: "text/csv; charset=utf-8",
      content: `${lines.join("\n")}\n`,
    };
  }

  // Default: moeda_v3 (Assistente Moeda Backup v3 — lossless roundtrip with Coin Engine & OpenRide)
  const weeklyTargetCents =
    typeof input.goals.weeklyTargetCents === "number" &&
    Number.isFinite(input.goals.weeklyTargetCents)
      ? input.goals.weeklyTargetCents
      : Math.round((input.goals.dailyTargetCents || 0) * 7);
  const dailyTargetCents =
    input.goals.dailyTargetCents > 0
      ? input.goals.dailyTargetCents
      : Math.round(weeklyTargetCents / 7);
  const annualTargetCents = weeklyTargetCents * 52;

  const lines: string[] = [
    "## COIN ASSISTANT BACKUP v3 ##",
    `# OPENRIDE_DRIVER_ID=${stripCommentNewlines(input.driverId)}`,
    `# EXPORTED_AT=${stripCommentNewlines(exportedAt)}`,
    `# TIMEZONE=${stripCommentNewlines(input.goals.timezone)}`,
    `# MONTHLY_REVENUE_TARGET_BRL=${(input.goals.monthlyRevenueTargetCents / 100).toFixed(2)}`,
    `# MONTHLY_SURVIVAL_EXPENSE_BRL=${(input.goals.monthlySurvivalExpenseCents / 100).toFixed(2)}`,
    `# HOURLY_TARGET_BRL=${(input.goals.hourlyTargetCents / 100).toFixed(2)}`,
    `# WEEKLY_TARGET_BRL=${(weeklyTargetCents / 100).toFixed(2)}`,
  ];

  if (weeklyTargetCents > 0 || dailyTargetCents > 0) {
    lines.push(`goal_global_daily,${(dailyTargetCents / 100).toFixed(2)}`);
    lines.push(`goal_global_weekly,${(weeklyTargetCents / 100).toFixed(2)}`);
    lines.push(`goal_global_annual,${(annualTargetCents / 100).toFixed(2)}`);
  }

  const overrides = input.goals.weeklyGoalOverrides ?? {};
  const overrideKeys = Object.keys(overrides).sort((a, b) => a.localeCompare(b));

  for (const key of overrideKeys) {
    const cents = overrides[key];
    if (typeof cents !== "number" || !Number.isFinite(cents) || cents < 0) continue;
    const weeklyBrl = (cents / 100).toFixed(2);
    const dailyBrl = (Math.round(cents / 7) / 100).toFixed(2);
    const annualBrl = ((cents * 52) / 100).toFixed(2);
    if (/^\d{4}$/.test(key)) {
      lines.push(`goal_daily_${key},${dailyBrl}`);
      lines.push(`goal_weekly_${key},${weeklyBrl}`);
      lines.push(`goal_annual_${key},${annualBrl}`);
    } else if (/^\d{4}-\d{2}$/.test(key)) {
      lines.push(`goal_monthly_daily_${key},${dailyBrl}`);
      lines.push(`goal_monthly_weekly_${key},${weeklyBrl}`);
      lines.push(`goal_monthly_annual_${key},${annualBrl}`);
    } else if (/^\d{4}-W\d{2}$/.test(key)) {
      lines.push(`goal_weekly_${key},${weeklyBrl}`);
    }
  }

  lines.push(
    "## ROWS ##",
    "id,date,type,category,amount,periodStart,periodEnd,tripKm,deadheadKm,durationMin,odometerKm,liters,sourceRef,description",
  );

  for (const e of input.entries) {
    lines.push(
      [
        e.entryId,
        e.date,
        e.entryType,
        e.category,
        (e.amountCents / 100).toFixed(2),
        e.periodStart ?? "",
        e.periodEnd ?? "",
        e.tripKm ?? "",
        e.deadheadKm ?? "",
        e.durationMin ?? "",
        e.odometerKm ?? "",
        e.liters ?? "",
        e.sourceRef ?? "",
        e.description ?? "",
      ]
        .map((v) => csvEscape(v, ","))
        .join(","),
    );
  }

  return {
    filename: `openride-moeda-v3-${input.driverId}-${safeDate}.csv`,
    contentType: "text/csv; charset=utf-8",
    content: `${lines.join("\n")}\n`,
  };
}

export const DEFAULT_MAX_CSV_IMPORT_ROWS = 2000;

export class CsvImportLimitError extends Error {
  readonly code = "CSV_ROW_LIMIT_EXCEEDED" as const;
  readonly maxEntries: number;

  constructor(maxEntries: number) {
    super(
      `O arquivo CSV excede o limite máximo de ${maxEntries} lançamentos por importação. Divida em lotes menores.`,
    );
    this.name = "CsvImportLimitError";
    this.maxEntries = maxEntries;
  }
}

function parseGoalKeyValueIntoPatch(
  rawKey: string,
  rawVal: string,
  goalsPatch: UpdateFinanceGoalsInput,
  weeklyOverrides: Map<string, number>,
): boolean {
  const key = rawKey.trim().toLowerCase();
  const cents = parseAmountToCents(rawVal);
  if (!rawVal.trim() || Number.isNaN(cents)) return false;

  if (
    key === "goal_global_weekly" ||
    key === "meta_global_semanal" ||
    key === "goal_weekly" ||
    key === "meta_semanal"
  ) {
    goalsPatch.weeklyTargetCents = cents;
    return true;
  }
  if (
    key === "goal_global_daily" ||
    key === "meta_global_diaria" ||
    key === "goal_daily" ||
    key === "meta_diaria"
  ) {
    goalsPatch.dailyTargetCents = cents;
    return true;
  }

  const isoWeekMatch = key.match(/^(?:goal_weekly_|meta_semanal_)(\d{4})-w(\d{1,2})$/i);
  if (isoWeekMatch) {
    const scopeKey = `${isoWeekMatch[1]}-W${isoWeekMatch[2]!.padStart(2, "0")}`;
    weeklyOverrides.set(scopeKey, cents);
    return true;
  }

  const monthlyWeeklyMatch = key.match(/^goal_monthly_weekly_(\d{4}-\d{2})$/i);
  if (monthlyWeeklyMatch) {
    weeklyOverrides.set(monthlyWeeklyMatch[1]!, cents);
    return true;
  }

  const annualWeeklyMatch = key.match(/^(?:goal_|meta_)(?:weekly|semanal)_(\d{4})$/i);
  if (annualWeeklyMatch) {
    weeklyOverrides.set(annualWeeklyMatch[1]!, cents);
    return true;
  }

  return false;
}

function extractCoinEnvelopeGoalsIntoPatch(
  rawGoals: unknown,
  goalsPatch: UpdateFinanceGoalsInput,
  weeklyOverrides: Map<string, number>,
): void {
  if (!rawGoals || typeof rawGoals !== "object") return;
  const g = rawGoals as Record<string, any>;

  const globalWeekly = Number(g.globalGoals?.weeklyGoal ?? g.weeklyGoals?.global);
  if (Number.isFinite(globalWeekly) && globalWeekly > 0) {
    goalsPatch.weeklyTargetCents = Math.round(globalWeekly * 100);
  }
  const globalDaily = Number(g.globalGoals?.dailyGoal ?? g.dailyGoals?.global);
  if (Number.isFinite(globalDaily) && globalDaily > 0) {
    goalsPatch.dailyTargetCents = Math.round(globalDaily * 100);
  }
  if (g.yearlyGoals && typeof g.yearlyGoals === "object") {
    for (const [yr, prof] of Object.entries<any>(g.yearlyGoals)) {
      if (/^\d{4}$/.test(yr) && Number.isFinite(Number(prof?.weeklyGoal))) {
        weeklyOverrides.set(yr, Math.round(Number(prof.weeklyGoal) * 100));
      }
    }
  }
  if (g.monthlyGoals && typeof g.monthlyGoals === "object") {
    for (const [ym, prof] of Object.entries<any>(g.monthlyGoals)) {
      if (/^\d{4}-\d{2}$/.test(ym) && Number.isFinite(Number(prof?.weeklyGoal))) {
        weeklyOverrides.set(ym, Math.round(Number(prof.weeklyGoal) * 100));
      }
    }
  }
  if (g.weeklyGoals && typeof g.weeklyGoals === "object") {
    for (const [k, val] of Object.entries<any>(g.weeklyGoals)) {
      const n = Number(val);
      if (!Number.isFinite(n) || n < 0) continue;
      if (/^\d{4}-W\d{2}$/i.test(k)) {
        weeklyOverrides.set(k.toUpperCase(), Math.round(n * 100));
      } else if (/^\d{4}$/.test(k) && !weeklyOverrides.has(k)) {
        weeklyOverrides.set(k, Math.round(n * 100));
      }
    }
  }
}

function finalizeParsedGoals(
  goalsPatch: UpdateFinanceGoalsInput,
  weeklyOverrides: Map<string, number>,
): UpdateFinanceGoalsInput | undefined {
  if (goalsPatch.weeklyTargetCents !== undefined && goalsPatch.dailyTargetCents === undefined) {
    goalsPatch.dailyTargetCents = Math.round(goalsPatch.weeklyTargetCents / 7);
  } else if (
    goalsPatch.dailyTargetCents !== undefined &&
    goalsPatch.weeklyTargetCents === undefined
  ) {
    goalsPatch.weeklyTargetCents = Math.round(goalsPatch.dailyTargetCents * 7);
  }
  if (weeklyOverrides.size > 0) {
    goalsPatch.weeklyGoalOverrides = Object.fromEntries(weeklyOverrides) as WeeklyGoalOverrides;
  }
  return Object.keys(goalsPatch).length > 0 ? goalsPatch : undefined;
}

function extractBackupBannerName(line: string): string | null {
  if (!line.startsWith("##") || !line.endsWith("##") || line.length < 5) return null;
  return line.slice(2, -2).trim().toUpperCase();
}

function isTransactionHeaderRow(cols: string[]): boolean {
  const lowered = cols.map((c) => c.trim().toLowerCase());
  const hasDate = lowered.includes("date") || lowered.includes("data");
  const hasAmount =
    lowered.includes("amount") ||
    lowered.includes("value") ||
    lowered.includes("valor") ||
    lowered.includes("valor_brl") ||
    lowered.includes("amount_brl");
  return hasDate && hasAmount;
}

/**
 * Parses Assistente Moeda Backup v3, Sekundo Omni-CSV, or PT-BR Excel Tabular CSV
 * back into typed integer-cent CreateFinanceEntryInput records AND preserves weekly/monthly/global goals.
 */
export function parseFinanceCsvImport(
  csvText: string,
  options: { maxEntries?: number } = {},
): {
  detectedFormat: MoedaCsvFormat;
  entries: CreateFinanceEntryInput[];
  skippedRows: number;
  goals?: UpdateFinanceGoalsInput;
} {
  const maxEntries = Math.max(1, Math.floor(options.maxEntries ?? DEFAULT_MAX_CSV_IMPORT_ROWS));
  const cleanText = csvText.replace(/^\uFEFF/, "");
  const rawLines = splitCsvRecords(cleanText);

  if (rawLines.length === 0) {
    return { detectedFormat: "moeda_v3", entries: [], skippedRows: 0 };
  }

  const isOmni = rawLines.some(
    (l) =>
      l.startsWith("#SEKUNDO_OMNI_CSV") ||
      l.startsWith("coin_ledger_row,") ||
      /^#PLANILHA,coin_ledger_row\b/i.test(l) ||
      /^_container_id,_key,_type,_engines/i.test(l),
  );
  const isMoedaV3 = rawLines.some(
    (l) => l.includes("COIN ASSISTANT BACKUP") || extractBackupBannerName(l) === "ROWS",
  );
  const firstDataLine = rawLines.find((l) => !l.startsWith("#")) ?? "";
  const isExcelSemicolon = !isOmni && !isMoedaV3 && firstDataLine.includes(";");
  const detectedFormat: MoedaCsvFormat = isOmni
    ? "sekundo_omni"
    : isExcelSemicolon
      ? "excel_tabular"
      : "moeda_v3";

  const entries: CreateFinanceEntryInput[] = [];
  let skippedRows = 0;
  const goalsPatch: UpdateFinanceGoalsInput = {};
  const weeklyOverrides = new Map<string, number>();

  if (detectedFormat === "sekundo_omni") {
    let activeMultiSheetHeaders: string[] = [];
    let inCoinMultiSheet = false;

    for (const line of rawLines) {
      if (line.startsWith("#CONFIG,")) {
        const cfg = parseCsvLine(line, ",");
        const cfgKey = (cfg[1] ?? "").trim().toLowerCase();
        const cfgVal = (cfg[2] ?? "").trim();
        if (cfgKey === "timezone" && cfgVal) {
          goalsPatch.timezone = cfgVal;
        } else if (cfgKey === "monthly_revenue_target_cents") {
          const n = Math.round(Number(cfgVal));
          if (Number.isFinite(n) && n >= 0) goalsPatch.monthlyRevenueTargetCents = n;
        } else if (cfgKey === "monthly_survival_expense_cents") {
          const n = Math.round(Number(cfgVal));
          if (Number.isFinite(n) && n >= 0) goalsPatch.monthlySurvivalExpenseCents = n;
        } else if (cfgKey === "daily_target_cents") {
          const n = Math.round(Number(cfgVal));
          if (Number.isFinite(n) && n >= 0) goalsPatch.dailyTargetCents = n;
        } else if (cfgKey === "weekly_target_cents") {
          const n = Math.round(Number(cfgVal));
          if (Number.isFinite(n) && n >= 0) goalsPatch.weeklyTargetCents = n;
        } else if (cfgKey === "hourly_target_cents") {
          const n = Math.round(Number(cfgVal));
          if (Number.isFinite(n) && n >= 0) goalsPatch.hourlyTargetCents = n;
        } else if (cfgKey === "weekly_goal_override") {
          const scopeKey = cfgVal.toUpperCase();
          const cents = Math.round(Number(cfg[3] ?? ""));
          if (
            /^(\d{4}|\d{4}-\d{2}|\d{4}-W\d{2})$/.test(scopeKey) &&
            Number.isFinite(cents) &&
            cents >= 0
          ) {
            weeklyOverrides.set(scopeKey, cents);
          }
        }
        continue;
      }

      if (/^#PLANILHA,/i.test(line)) {
        const sheetCols = parseCsvLine(line, ",");
        inCoinMultiSheet = (sheetCols[1] ?? "").trim().toLowerCase() === "coin_ledger_row";
        activeMultiSheetHeaders = [];
        continue;
      }
      if (/^#(ABA_PLANILHA|FIM_PLANILHA),/i.test(line)) {
        inCoinMultiSheet = false;
        activeMultiSheetHeaders = [];
        continue;
      }
      if (line.startsWith("#")) continue;

      const cols = parseCsvLine(line, ",");

      // OpenRide compact Sekundo Omni row (`coin_ledger_row,...`)
      if (cols[0] === "coin_ledger_row") {
        const date = cols[2]?.trim() ?? "";
        if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
          skippedRows += 1;
          continue;
        }
        const entryType = normalizeEntryType(cols[3] ?? "expense");
        const category = (cols[4] ?? "Geral").trim().slice(0, 64) || "Geral";
        const amountCents = parseAmountToCents(cols[5] ?? "0");
        const numOpt = (s?: string) => {
          const n = Number((s ?? "").replace(",", "."));
          return s && Number.isFinite(n) && n >= 0 ? n : undefined;
        };
        const dateOpt = (s?: string) =>
          s && /^\d{4}-\d{2}-\d{2}$/.test(s.trim()) ? s.trim() : undefined;

        if (entries.length >= maxEntries) {
          throw new CsvImportLimitError(maxEntries);
        }
        entries.push({
          entryType,
          category,
          amountCents,
          date,
          tripKm: numOpt(cols[6]),
          deadheadKm: numOpt(cols[7]),
          durationMin: numOpt(cols[8]) !== undefined ? Math.round(numOpt(cols[8])!) : undefined,
          odometerKm: numOpt(cols[9]),
          liters: numOpt(cols[10]),
          periodStart: dateOpt(cols[11]),
          periodEnd: dateOpt(cols[12]),
          source: "csv_import",
          sourceRef: cols[14]?.trim() || cols[1]?.trim() || undefined,
          description: cols[15]?.trim().slice(0, 240) || undefined,
        });
        continue;
      }

      // Sekundo Multi-Planilha header (`_container_id,_key,_type,_engines,...`)
      if (cols[0]?.trim() === "_container_id" && cols[1]?.trim() === "_key") {
        activeMultiSheetHeaders = cols.map((h) => h.trim().toLowerCase());
        continue;
      }

      if (inCoinMultiSheet && activeMultiSheetHeaders.length > 0) {
        const rowMap = new Map<string, string>();
        activeMultiSheetHeaders.forEach((h, i) => {
          rowMap.set(h, (cols[i] ?? "").trim());
        });
        let meta: Record<string, any> = {};
        const rawMetaJson = rowMap.get("_meta_json") ?? "";
        if (rawMetaJson) {
          try {
            meta = JSON.parse(rawMetaJson);
          } catch {
            meta = {};
          }
        }
        if (meta.tableEnvelope?.goals) {
          extractCoinEnvelopeGoalsIntoPatch(meta.tableEnvelope.goals, goalsPatch, weeklyOverrides);
        }
        if (rowMap.get("_type") === "header" || meta.isTableHeaderOnly) {
          continue;
        }
        const date = (rowMap.get("date_or_cycle") || String(meta.date ?? "")).trim();
        if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
          skippedRows += 1;
          continue;
        }
        if (entries.length >= maxEntries) {
          throw new CsvImportLimitError(maxEntries);
        }
        const dateOpt = (s?: unknown) =>
          typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s.trim()) ? s.trim() : undefined;
        entries.push({
          entryType: normalizeEntryType(
            rowMap.get("secondary_assignee") || String(meta.entryType ?? "expense"),
          ),
          category:
            (rowMap.get("group_or_tier") || String(meta.category ?? "Geral")).slice(0, 64) ||
            "Geral",
          amountCents: parseAmountToCents(
            rowMap.get("primary_assignee") ||
              rowMap.get("notes_or_payload") ||
              String(meta.amount ?? "0"),
          ),
          date,
          periodStart: dateOpt(meta.periodStart ?? meta.period_start),
          periodEnd: dateOpt(meta.periodEnd ?? meta.period_end),
          source: "csv_import",
          sourceRef: rowMap.get("_key") || (typeof meta.id === "string" ? meta.id : undefined),
          description:
            (rowMap.get("title_or_name") || String(meta.description ?? "")).slice(0, 240) ||
            undefined,
        });
      }
    }
    return {
      detectedFormat,
      entries,
      skippedRows,
      goals: finalizeParsedGoals(goalsPatch, weeklyOverrides),
    };
  }

  const delimiter = detectedFormat === "excel_tabular" ? ";" : ",";
  const rowsMarkerIdx = rawLines.findIndex((l) => extractBackupBannerName(l) === "ROWS");
  let headers: string[] = [];
  let inAuxMetadataBlock = false; // skips ## SCHEMA_COLUMNS ## and ## INVESTOR_PROFILE ##

  for (let lineIdx = 0; lineIdx < rawLines.length; lineIdx++) {
    const line = rawLines[lineIdx]!;

    // 1. OpenRide `# KEY=VALUE` header metadata lines
    if (line.startsWith("#")) {
      const bannerName = extractBackupBannerName(line);
      if (bannerName === "SCHEMA_COLUMNS" || bannerName === "INVESTOR_PROFILE") {
        inAuxMetadataBlock = true;
        continue;
      }
      if (bannerName === "ROWS") {
        inAuxMetadataBlock = false;
        continue;
      }
      const eqIdx = line.indexOf("=");
      if (eqIdx > 1) {
        const cKey = line.slice(1, eqIdx).trim().toUpperCase();
        const cVal = line.slice(eqIdx + 1).trim();
        if (cVal && /^[A-Z0-9_]+$/.test(cKey)) {
          if (cKey === "TIMEZONE") goalsPatch.timezone = cVal;
          else if (cKey === "MONTHLY_REVENUE_TARGET_BRL") {
            goalsPatch.monthlyRevenueTargetCents = parseAmountToCents(cVal);
          } else if (cKey === "MONTHLY_SURVIVAL_EXPENSE_BRL") {
            goalsPatch.monthlySurvivalExpenseCents = parseAmountToCents(cVal);
          } else if (cKey === "HOURLY_TARGET_BRL") {
            goalsPatch.hourlyTargetCents = parseAmountToCents(cVal);
          } else if (cKey === "WEEKLY_TARGET_BRL") {
            goalsPatch.weeklyTargetCents = parseAmountToCents(cVal);
          } else if (cKey === "DAILY_TARGET_BRL") {
            goalsPatch.dailyTargetCents = parseAmountToCents(cVal);
          }
        }
      }
      continue;
    }

    // 2. Preamble metadata lines before ## ROWS ## (or before the transaction header row)
    if (rowsMarkerIdx !== -1 && lineIdx < rowsMarkerIdx) {
      if (!inAuxMetadataBlock) {
        const metaCols = parseCsvLine(line, delimiter);
        if (metaCols.length >= 2) {
          parseGoalKeyValueIntoPatch(metaCols[0]!, metaCols[1]!, goalsPatch, weeklyOverrides);
        }
      }
      continue;
    }

    const cols = parseCsvLine(line, delimiter);

    if (headers.length === 0) {
      if (rowsMarkerIdx === -1 && !isTransactionHeaderRow(cols)) {
        if (cols.length >= 2) {
          parseGoalKeyValueIntoPatch(cols[0]!, cols[1]!, goalsPatch, weeklyOverrides);
        }
        continue;
      }
      headers = cols.map((h) => h.trim().toLowerCase());
      continue;
    }

    const get = (...keys: string[]): string => {
      for (const k of keys) {
        const idx = headers.indexOf(k);
        if (idx !== -1 && cols[idx] !== undefined) {
          const val = cols[idx]!.trim();
          if (val !== "") return val;
        }
      }
      return "";
    };

    const date = get("date", "data");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      skippedRows += 1;
      continue;
    }
    const entryType = normalizeEntryType(get("type", "tipo", "entry_type", "entrytype"));
    const category = get("category", "categoria").slice(0, 64) || "Geral";
    const amountCents = parseAmountToCents(get("amount", "value", "valor_brl", "amount_brl", "valor"));
    const numOpt = (s: string) => {
      if (!s) return undefined;
      const n = Number(s.replace(",", "."));
      return Number.isFinite(n) && n >= 0 ? n : undefined;
    };
    const dateOpt = (s: string) => (/^\d{4}-\d{2}-\d{2}$/.test(s) ? s : undefined);
    const dur = numOpt(get("durationmin", "duracao_min", "duration_min"));

    if (entries.length >= maxEntries) {
      throw new CsvImportLimitError(maxEntries);
    }
    entries.push({
      entryType,
      category,
      amountCents,
      date,
      periodStart: dateOpt(get("periodstart", "inicio_rateio", "period_start")),
      periodEnd: dateOpt(get("periodend", "fim_rateio", "period_end")),
      tripKm: numOpt(get("tripkm", "km_viagem", "trip_km")),
      deadheadKm: numOpt(get("deadheadkm", "km_deslocamento", "deadhead_km")),
      durationMin: dur !== undefined ? Math.round(dur) : undefined,
      odometerKm: numOpt(get("odometerkm", "odometer_km")),
      liters: numOpt(get("liters", "litros")),
      source: "csv_import",
      sourceRef: get("sourceref", "source_ref", "id") || undefined,
      description: get("description", "descricao").slice(0, 240) || undefined,
    });
  }

  return {
    detectedFormat,
    entries,
    skippedRows,
    goals: finalizeParsedGoals(goalsPatch, weeklyOverrides),
  };
}
