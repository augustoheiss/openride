import type {
  DriverFinanceGoals,
  DynamicCpkReport,
  FinancialHealthReport,
  HourlyEconomicsReport,
  SurvivalMetrics,
} from "./types.js";
import type { WindowAggregation } from "./metrics.js";

/**
 * Deterministic 4-pillar Financial Health Score (0..100) ported from Sekundo's healthEngine.ts
 * and adapted for independent mobility drivers (0 LLM tokens).
 */
export function computeFinancialHealthScore(input: {
  agg: WindowAggregation;
  hourly: HourlyEconomicsReport;
  survival: SurvivalMetrics;
  cpk: DynamicCpkReport;
  goals: DriverFinanceGoals;
  cumulativeReserveCents: number;
}): FinancialHealthReport {
  const { agg, hourly, survival, cpk, goals, cumulativeReserveCents } = input;

  // Pillar 1: Survival & Break-even coverage (0..25)
  const survivalScore = Math.min(25, Math.round((Math.min(100, survival.survivalCoveragePct) / 100) * 25));

  // Pillar 2: Operating Margin (0..25) — target >= 60% net margin on direct 0%-fee rides
  const marginRatio = Math.max(0, Math.min(1, agg.profitMarginPct / 65));
  const marginScore = agg.grossRevenueCents > 0 ? Math.round(marginRatio * 25) : 0;

  // Pillar 3: Vehicle Replacement / Maintenance Reserve (0..25)
  const reserveRatio =
    goals.reserveTargetCents > 0
      ? Math.max(0, Math.min(1, cumulativeReserveCents / goals.reserveTargetCents))
      : 1;
  const reserveScore = Math.round(reserveRatio * 25);

  // Pillar 4: Hourly Efficiency (R$/h vs target & occupancy) (0..25)
  const hourlyRatio =
    goals.hourlyTargetCents > 0
      ? Math.max(0, Math.min(1, hourly.grossPerOnlineHourCents / goals.hourlyTargetCents))
      : 0;
  const occupancyBonus = hourly.occupancyRatePct >= 65 ? 5 : Math.round((hourly.occupancyRatePct / 65) * 5);
  const efficiencyScore = Math.min(25, Math.round(hourlyRatio * 20) + (agg.ridesCount > 0 ? occupancyBonus : 0));

  const overallScore = Math.max(
    0,
    Math.min(100, survivalScore + marginScore + reserveScore + efficiencyScore),
  );

  const grade: FinancialHealthReport["grade"] =
    overallScore >= 85
      ? "A"
      : overallScore >= 70
        ? "B"
        : overallScore >= 55
          ? "C"
          : overallScore >= 40
            ? "D"
            : "F";

  // Deterministic Next Best Action (ordered by impact)
  let nextBestAction: string;
  if (agg.ridesCount === 0 && agg.grossRevenueCents === 0) {
    nextBestAction =
      "Conclua sua primeira corrida ou registre seus turnos e custos na Carteira para destravar seu R$/h real e o diagnóstico financeiro.";
  } else if (cpk.policyAlertLevel === "critical") {
    nextBestAction = cpk.policyAlertMessage;
  } else if (!survival.breakEvenReached && survival.remainingToBreakEvenCents > 0) {
    nextBestAction = `Faltam R$ ${(survival.remainingToBreakEvenCents / 100).toFixed(2).replace(".", ",")} para atingir seu ponto de equilíbrio do período (ritmo sugerido: R$ ${(survival.dailyPaceNeededCents / 100).toFixed(2).replace(".", ",")}/dia).`;
  } else if (hourly.hourlyTargetCents > 0 && hourly.grossPerOnlineHourCents < hourly.hourlyTargetCents) {
    const gapBrl = ((hourly.hourlyTargetCents - hourly.grossPerOnlineHourCents) / 100)
      .toFixed(2)
      .replace(".", ",");
    const bestSlotHint = hourly.bestHourSlot
      ? ` Sua faixa mais rentável até agora foi às ${String(hourly.bestHourSlot.hour).padStart(2, "0")}h.`
      : "";
    nextBestAction = `Seu ganho/hora está R$ ${gapBrl}/h abaixo da meta. Priorize agendamentos diretos e corridas encadeadas.${bestSlotHint}`;
  } else if (reserveScore < 12) {
    nextBestAction =
      "Separe de 5% a 10% do lucro líquido em depósitos de reserva para troca de pneus, manutenção preventiva e renovação do veículo.";
  } else {
    nextBestAction =
      "Operação saudável! Mantenha o registro dos abastecimentos e compartilhe seu link permanente com passageiros recorrentes para ampliar corridas diretas com 0% taxa.";
  }

  return {
    overallScore,
    grade,
    pillars: {
      survival: survivalScore,
      margin: marginScore,
      reserve: reserveScore,
      efficiency: efficiencyScore,
    },
    nextBestAction,
  };
}
