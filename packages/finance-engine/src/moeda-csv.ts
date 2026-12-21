import type {
  CreateFinanceEntryInput,
  DriverFinanceGoals,
  FinanceEntry,
  FinanceEntryType,
  MoedaCsvFormat,
  VehicleTcoProfile,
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
    const lines: string[] = [
      "#SEKUNDO_OMNI_CSV,v1",
      `#ORIGEM,openride,${csvEscape(stripCommentNewlines(input.driverId))},${stripCommentNewlines(exportedAt)}`,
      `#CONFIG,timezone,${csvEscape(stripCommentNewlines(input.goals.timezone))}`,
      `#CONFIG,monthly_revenue_target_cents,${input.goals.monthlyRevenueTargetCents}`,
      `#CONFIG,monthly_survival_expense_cents,${input.goals.monthlySurvivalExpenseCents}`,
      `#CONFIG,hourly_target_cents,${input.goals.hourlyTargetCents}`,
      `#CONFIG,vehicle_km_per_l,${input.vehicle.fuelEfficiencyKmPerLiter}`,
      `#CONFIG,vehicle_fuel_price_cents,${input.vehicle.fuelPriceCentsPerLiter}`,
      "#PLANILHA,coin_ledger_row,entry_id,date,entry_type,category,amount_brl,trip_km,deadhead_km,duration_min,odometer_km,liters,period_start,period_end,source,source_ref,description",
    ];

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

  // Default: moeda_v3 (Assistente Moeda Backup v3)
  const lines: string[] = [
    "## COIN ASSISTANT BACKUP v3 ##",
    `# OPENRIDE_DRIVER_ID=${stripCommentNewlines(input.driverId)}`,
    `# EXPORTED_AT=${stripCommentNewlines(exportedAt)}`,
    `# TIMEZONE=${stripCommentNewlines(input.goals.timezone)}`,
    `# MONTHLY_REVENUE_TARGET_BRL=${(input.goals.monthlyRevenueTargetCents / 100).toFixed(2)}`,
    `# MONTHLY_SURVIVAL_EXPENSE_BRL=${(input.goals.monthlySurvivalExpenseCents / 100).toFixed(2)}`,
    `# HOURLY_TARGET_BRL=${(input.goals.hourlyTargetCents / 100).toFixed(2)}`,
    "id,date,type,category,amount,periodStart,periodEnd,tripKm,deadheadKm,durationMin,odometerKm,liters,sourceRef,description",
  ];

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

/**
 * Parses Assistente Moeda Backup v3, Sekundo Omni-CSV, or PT-BR Excel Tabular CSV
 * back into typed integer-cent CreateFinanceEntryInput records.
 */
export function parseFinanceCsvImport(
  csvText: string,
  options: { maxEntries?: number } = {},
): {
  detectedFormat: MoedaCsvFormat;
  entries: CreateFinanceEntryInput[];
  skippedRows: number;
} {
  const maxEntries = Math.max(1, Math.floor(options.maxEntries ?? DEFAULT_MAX_CSV_IMPORT_ROWS));
  const cleanText = csvText.replace(/^\uFEFF/, "");
  const rawLines = splitCsvRecords(cleanText);

  if (rawLines.length === 0) {
    return { detectedFormat: "moeda_v3", entries: [], skippedRows: 0 };
  }

  const isOmni = rawLines.some(
    (l) => l.startsWith("#SEKUNDO_OMNI_CSV") || l.startsWith("coin_ledger_row,"),
  );
  const isMoedaV3 = rawLines.some((l) => l.includes("COIN ASSISTANT BACKUP"));
  const firstDataLine = rawLines.find((l) => !l.startsWith("#")) ?? "";
  const isExcelSemicolon = !isOmni && !isMoedaV3 && firstDataLine.includes(";");
  const detectedFormat: MoedaCsvFormat = isOmni
    ? "sekundo_omni"
    : isExcelSemicolon
      ? "excel_tabular"
      : "moeda_v3";

  const entries: CreateFinanceEntryInput[] = [];
  let skippedRows = 0;

  if (detectedFormat === "sekundo_omni") {
    for (const line of rawLines) {
      if (line.startsWith("#")) continue;
      const cols = parseCsvLine(line, ",");
      if (cols[0] !== "coin_ledger_row") continue;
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
    }
    return { detectedFormat, entries, skippedRows };
  }

  const delimiter = detectedFormat === "excel_tabular" ? ";" : ",";
  let headers: string[] = [];
  for (const line of rawLines) {
    if (line.startsWith("#")) continue;
    const cols = parseCsvLine(line, delimiter);
    if (headers.length === 0) {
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
    const entryType = normalizeEntryType(get("type", "tipo", "entry_type"));
    const category = get("category", "categoria").slice(0, 64) || "Geral";
    const amountCents = parseAmountToCents(get("amount", "valor_brl", "amount_brl", "valor"));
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

  return { detectedFormat, entries, skippedRows };
}
