import { z } from "zod";
import type { FinancePeriodKind } from "@openride/protocol";

export const FinanceEntryTypeSchema = z.enum([
  "revenue",
  "expense",
  "deposit",
  "waiver",
  "partner_in",
  "partner_out",
]);
export type FinanceEntryType = z.infer<typeof FinanceEntryTypeSchema>;

export const FinanceEntrySourceSchema = z.enum([
  "openride_booking",
  "openride_handoff",
  "manual",
  "csv_import",
  "a2a_agent",
]);
export type FinanceEntrySource = z.infer<typeof FinanceEntrySourceSchema>;

export const FinanceEntrySchema = z.object({
  entryId: z.string().min(3).max(128),
  driverId: z.string().min(2).max(64),
  entryType: FinanceEntryTypeSchema,
  category: z.string().min(2).max(64),
  amountCents: z.number().int().min(0),
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  occurredAtIso: z.string().datetime({ offset: true }).optional(),
  description: z.string().max(240).optional(),
  tripKm: z.number().min(0).max(50_000).optional(),
  deadheadKm: z.number().min(0).max(50_000).optional(),
  durationMin: z.number().int().min(0).max(10_080).optional(),
  estimatedCostCents: z.number().int().min(0).optional(),
  odometerKm: z.number().min(0).max(5_000_000).optional(),
  liters: z.number().min(0).max(2000).optional(),
  /** Assistente Moeda proration window (e.g., 12-month insurance / IPVA) */
  periodStart: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  periodEnd: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  source: FinanceEntrySourceSchema.default("manual"),
  sourceRef: z.string().max(128).optional(),
  createdAtIso: z.string().datetime({ offset: true }),
  updatedAtIso: z.string().datetime({ offset: true }),
});
export type FinanceEntry = z.infer<typeof FinanceEntrySchema>;

export const CreateFinanceEntryInputSchema = z.object({
  entryType: FinanceEntryTypeSchema,
  category: z.string().min(2).max(64),
  amountCents: z.number().int().min(0).max(500_000_000),
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  occurredAtIso: z.string().datetime({ offset: true }).optional(),
  description: z.string().max(240).optional(),
  tripKm: z.number().min(0).max(50_000).optional(),
  deadheadKm: z.number().min(0).max(50_000).optional(),
  durationMin: z.number().int().min(0).max(10_080).optional(),
  estimatedCostCents: z.number().int().min(0).optional(),
  odometerKm: z.number().min(0).max(5_000_000).optional(),
  liters: z.number().min(0).max(2000).optional(),
  periodStart: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  periodEnd: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  source: FinanceEntrySourceSchema.optional(),
  sourceRef: z.string().max(128).optional(),
});
export type CreateFinanceEntryInput = z.infer<typeof CreateFinanceEntryInputSchema>;

export interface WorkSessionRecord {
  sessionId: string;
  driverId: string;
  startedAtIso: string;
  endedAtIso?: string;
  lastHeartbeatAtIso: string;
  durationMinutes: number;
  source: "gps_auto" | "manual";
  notes?: string;
}

export const WeeklyGoalOverridesSchema = z.record(
  z.string().regex(/^(\d{4}|\d{4}-\d{2}|\d{4}-W\d{2})$/),
  z.number().int().min(0).max(50_000_000),
);
export type WeeklyGoalOverrides = z.infer<typeof WeeklyGoalOverridesSchema>;

export const DriverFinanceGoalsSchema = z.object({
  driverId: z.string().min(2).max(64),
  timezone: z.string().min(2).max(64).default("America/Sao_Paulo"),
  monthlyRevenueTargetCents: z.number().int().min(0).default(800_000),
  monthlySurvivalExpenseCents: z.number().int().min(0).default(350_000),
  dailyTargetCents: z.number().int().min(0).default(32_000),
  weeklyTargetCents: z.number().int().min(0).optional(),
  weeklyGoalOverrides: WeeklyGoalOverridesSchema.optional(),
  hourlyTargetCents: z.number().int().min(0).default(6_000),
  reserveTargetCents: z.number().int().min(0).default(1_500_000),
  workingDaysPerMonth: z.number().int().min(1).max(31).default(24),
  updatedAtIso: z.string().datetime({ offset: true }),
});
export type DriverFinanceGoals = z.infer<typeof DriverFinanceGoalsSchema>;

export const UpdateFinanceGoalsInputSchema = z.object({
  timezone: z.string().min(2).max(64).optional(),
  monthlyRevenueTargetCents: z.number().int().min(0).max(100_000_000).optional(),
  monthlySurvivalExpenseCents: z.number().int().min(0).max(100_000_000).optional(),
  dailyTargetCents: z.number().int().min(0).max(50_000_000).optional(),
  weeklyTargetCents: z.number().int().min(0).max(50_000_000).optional(),
  weeklyGoalOverrides: WeeklyGoalOverridesSchema.optional(),
  hourlyTargetCents: z.number().int().min(0).max(5_000_000).optional(),
  reserveTargetCents: z.number().int().min(0).max(500_000_000).optional(),
  workingDaysPerMonth: z.number().int().min(1).max(31).optional(),
});
export type UpdateFinanceGoalsInput = z.infer<typeof UpdateFinanceGoalsInputSchema>;

export const VehicleTcoProfileSchema = z.object({
  driverId: z.string().min(2).max(64),
  label: z.string().min(2).max(80).default("Meu Veículo"),
  purchasePriceCents: z.number().int().min(100_000).default(8_500_000),
  vehicleAgeYears: z.number().min(0).max(40).default(3),
  odometerKm: z.number().min(0).max(5_000_000).default(45_000),
  monthlyKm: z.number().min(100).max(50_000).default(3_500),
  fuelEfficiencyKmPerLiter: z.number().min(2).max(60).default(11.5),
  fuelPriceCentsPerLiter: z.number().int().min(50).max(5_000).default(619),
  annualInsuranceCents: z.number().int().min(0).default(360_000),
  annualIpvaLicensingCents: z.number().int().min(0).default(240_000),
  maintenanceBaseCentsPerKm: z.number().int().min(0).default(24),
  tiresAndWashCentsPerKm: z.number().int().min(0).default(10),
  annualDepreciationPct: z.number().min(1).max(40).default(10),
  updatedAtIso: z.string().datetime({ offset: true }),
});
export type VehicleTcoProfile = z.infer<typeof VehicleTcoProfileSchema>;

export const UpdateVehicleTcoProfileInputSchema = z.object({
  label: z.string().min(2).max(80).optional(),
  purchasePriceCents: z.number().int().min(100_000).max(200_000_000).optional(),
  vehicleAgeYears: z.number().min(0).max(40).optional(),
  odometerKm: z.number().min(0).max(5_000_000).optional(),
  monthlyKm: z.number().min(100).max(50_000).optional(),
  fuelEfficiencyKmPerLiter: z.number().min(2).max(60).optional(),
  fuelPriceCentsPerLiter: z.number().int().min(50).max(5_000).optional(),
  annualInsuranceCents: z.number().int().min(0).max(50_000_000).optional(),
  annualIpvaLicensingCents: z.number().int().min(0).max(50_000_000).optional(),
  maintenanceBaseCentsPerKm: z.number().int().min(0).max(5_000).optional(),
  tiresAndWashCentsPerKm: z.number().int().min(0).max(5_000).optional(),
  annualDepreciationPct: z.number().min(1).max(40).optional(),
});
export type UpdateVehicleTcoProfileInput = z.infer<typeof UpdateVehicleTcoProfileInputSchema>;

export interface WalletPeriodWindow {
  period: FinancePeriodKind;
  timezone: string;
  anchorDate: string;
  fromDate: string;
  toDate: string;
  daysInWindow: number;
  label: string;
}

export interface CategoryBreakdownItem {
  category: string;
  entryType: FinanceEntryType;
  totalCents: number;
  count: number;
  sharePct: number;
}

export interface HourlySlotBucket {
  hour: number;
  ridesCount: number;
  revenueCents: number;
  activeRideMinutes: number;
  grossPerRideHourCents: number;
}

export interface WeekdayBucket {
  weekday: number; // 0 = Dom .. 6 = Sáb
  label: string;
  ridesCount: number;
  revenueCents: number;
  onlineMinutes: number;
  grossPerHourCents: number;
}

export interface HourlyEconomicsReport {
  activeRideMinutes: number;
  onlineMinutes: number;
  effectiveOnlineMinutes: number;
  hoursSource: "work_sessions" | "active_rides_fallback";
  occupancyRatePct: number;
  grossPerActiveRideHourCents: number;
  grossPerOnlineHourCents: number;
  netCashPerOnlineHourCents: number;
  netEconomicPerOnlineHourCents: number;
  grossPerKmCents: number;
  netPerKmCents: number;
  hourlyTargetCents: number;
  hourlyTargetAttainmentPct: number;
  byHourOfDay: HourlySlotBucket[];
  byDayOfWeek: WeekdayBucket[];
  bestHourSlot: HourlySlotBucket | null;
}

export interface YearlyRollupRow {
  year: number;
  ridesCount: number;
  totalKm: number;
  grossRevenueCents: number;
  loggedExpensesCents: number;
  proratedExpensesCents: number;
  netCashProfitCents: number;
  depositsCents: number;
  onlineMinutes: number;
  activeRideMinutes: number;
  grossPerHourCents: number;
  netPerHourCents: number;
  openRideSavingsVsApps30PctCents: number;
}

export interface MonthlyRollupRow {
  month: string; // YYYY-MM
  ridesCount: number;
  totalKm: number;
  grossRevenueCents: number;
  totalExpensesCents: number;
  netCashProfitCents: number;
  grossPerHourCents: number;
}

export interface SurvivalMetrics {
  periodTargetExpenseCents: number;
  periodRevenueTargetCents: number;
  survivalCoveragePct: number;
  breakEvenReached: boolean;
  remainingToBreakEvenCents: number;
  waiverDaysCount: number;
  effectiveWorkingDays: number;
  dailyPaceNeededCents: number;
}

export interface DynamicCpkReport {
  totalCpkCents: number;
  fuelCpkCents: number;
  maintenanceCpkCents: number;
  tiresWashCpkCents: number;
  depreciationCpkCents: number;
  fixedCpkCents: number;
  estimatedResidualValueCents: number;
  weibullRiskPctNext5kKm: number;
  weibullRecommendation: string;
  policyOperatingCostPerKmCents?: number;
  policyDriftCents?: number;
  policyDriftPct?: number;
  policyAlertLevel: "ok" | "warning" | "critical";
  policyAlertMessage: string;
}

export interface FinancialHealthReport {
  overallScore: number; // 0..100
  grade: "A" | "B" | "C" | "D" | "F";
  pillars: {
    survival: number; // 0..25
    margin: number; // 0..25
    reserve: number; // 0..25
    efficiency: number; // 0..25
  };
  nextBestAction: string;
}

export interface WalletSummary {
  driverId: string;
  generatedAtIso: string;
  llmTokensUsed: 0;
  window: WalletPeriodWindow;
  totals: {
    ridesCount: number;
    openRideRidesCount: number;
    externalRidesCount: number;
    handoffCreditsCount: number;
    totalTripKm: number;
    totalDeadheadKm: number;
    totalKm: number;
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
    cumulativeReserveCents: number;
    openRideSavingsVsApps30PctCents: number;
  };
  hourly: HourlyEconomicsReport;
  survival: SurvivalMetrics;
  health: FinancialHealthReport;
  cpk: DynamicCpkReport;
  categories: CategoryBreakdownItem[];
  monthlySeries: MonthlyRollupRow[];
  yearlySeries: YearlyRollupRow[];
  availableYears: number[];
  recentEntries: FinanceEntry[];
}

export type MoedaCsvFormat = "moeda_v3" | "sekundo_omni" | "excel_tabular";

export interface DriverFinanceApiKeyRecord {
  keyId: string;
  driverId: string;
  label: string;
  keyPrefix: string;
  scopes: string[];
  createdAtIso: string;
  lastUsedAtIso?: string;
  revokedAtIso?: string;
}
