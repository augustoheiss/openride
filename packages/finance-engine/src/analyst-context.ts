import type { WalletSummary } from "./types.js";

function fmtBrl(cents: number): string {
  const sign = cents < 0 ? "-" : "";
  return `${sign}R$ ${(Math.abs(cents) / 100).toFixed(2).replace(".", ",")}`;
}

/**
 * Deterministic 8-skill System Prompt matching Sekundo's Assistente Moeda API (`/agent-prompt`),
 * adapted for OpenRide sovereign drivers (0 LLM tokens to serve).
 */
export function buildOpenRideFinanceAgentPrompt(driverId: string): {
  protocol: "openride-moeda-a2a-v1";
  driverId: string;
  llmTokensUsed: 0;
  skills: string[];
  systemPrompt: string;
} {
  const skills = [
    "1. DRE & Lucro Líquido Real (0% taxa OpenRide vs custos reais e rateios)",
    "2. Economia por Hora (R$/h bruto, R$/h líquido online, taxa de ocupação e melhores horários)",
    "3. Engenharia de Veículo (CPK Dinâmico, depreciação, Weibull e sincronização com PolicyGuard)",
    "4. Rateio Anual Inteligente (IPVA, Seguro, Licenciamento e Revisões via periodStart..periodEnd)",
    "5. Ponto de Equilíbrio & Meta de Sobrevivência (ritmo diário necessário e banco de folgas)",
    "6. Saúde Financeira 0–100 (4 pilares: Sobrevivência, Margem, Reserva e Eficiência)",
    "7. Comparativo Anual & Histórico Geral (Hoje, Semana, Mês, Ano, Todos os Anos e Geral)",
    "8. Soberania & Portabilidade Lossless (Backup v3 Assistente Moeda, Sekundo Omni-CSV e Excel)",
  ];

  const systemPrompt = [
    `Você é o Assistente Financeiro Soberano (Motor Assistente Moeda / Sekundo) conectado à carteira OpenRide do motorista '${driverId}'.`,
    "",
    "Regras Invioláveis:",
    "1. Use EXCLUSIVAMENTE os números compilados pelo endpoint /api/v1/finance/ai-analyst ou ação A2A openride.finance.analyst_context (nunca invente valores).",
    "2. Todos os valores monetários são baseados em centavos inteiros; apresente em Reais (R$ XX,XX).",
    "3. Respeite sempre a soberania do PolicyGuard do motorista: sugira recalibrar operatingCostPerKmBrl quando o CPK real superar o configurado.",
    "4. Jamais exponha dados financeiros deste motorista a passageiros ou a outros motoristas.",
    "",
    "Habilidades Ativas:",
    ...skills,
  ].join("\n");

  return {
    protocol: "openride-moeda-a2a-v1",
    driverId,
    llmTokensUsed: 0,
    skills,
    systemPrompt,
  };
}

/**
 * Compiles a 100% deterministic Markdown + JSON financial intelligence report
 * compatible with Sekundo's `assistente-moeda-api` (`/ai-analyst`), consuming 0 LLM tokens.
 */
export function compileFinanceAnalystContext(summary: WalletSummary): {
  protocol: "openride-moeda-a2a-v1";
  driverId: string;
  generatedAtIso: string;
  llmTokensUsed: 0;
  periodLabel: string;
  markdown: string;
  metrics: {
    grossRevenueCents: number;
    totalExpensesCents: number;
    netCashProfitCents: number;
    netEconomicProfitCents: number;
    grossPerOnlineHourCents: number;
    netCashPerOnlineHourCents: number;
    grossPerActiveRideHourCents: number;
    occupancyRatePct: number;
    totalCpkCents: number;
    healthScore: number;
    healthGrade: string;
    openRideSavingsVsApps30PctCents: number;
  };
} {
  const t = summary.totals;
  const h = summary.hourly;
  const c = summary.cpk;
  const s = summary.health;
  const onlineHrs = (h.effectiveOnlineMinutes / 60).toFixed(1).replace(".", ",");
  const rideHrs = (h.activeRideMinutes / 60).toFixed(1).replace(".", ",");

  const lines = [
    `# Contexto Financeiro OpenRide — ${summary.window.label}`,
    `- **Período:** ${summary.window.fromDate} até ${summary.window.toDate} (${summary.window.timezone})`,
    `- **Saúde Financeira:** **${s.overallScore}/100 (Nota ${s.grade})** — Sobrevivência ${s.pillars.survival}/25 · Margem ${s.pillars.margin}/25 · Reserva ${s.pillars.reserve}/25 · Eficiência ${s.pillars.efficiency}/25`,
    "",
    "## 1. DRE & Resultado do Período",
    `- **Receita Bruta Total:** ${fmtBrl(t.grossRevenueCents)} (${t.ridesCount} corrida(s): ${t.openRideRidesCount} OpenRide + ${t.externalRidesCount} externa(s))`,
    `- **Despesas Lançadas + Rateios:** ${fmtBrl(t.totalExpensesCents)} (diretas: ${fmtBrl(t.loggedExpensesCents)} | rateio anual: ${fmtBrl(t.proratedExpensesCents)})`,
    `- **Lucro Líquido de Caixa:** ${fmtBrl(t.netCashProfitCents)} (Margem: ${t.profitMarginPct}%)`,
    `- **Lucro Líquido Econômico (pós-CPK):** ${fmtBrl(t.netEconomicProfitCents)}`,
    `- **Reserva Acumulada (Depósitos):** ${fmtBrl(t.cumulativeReserveCents)} (no período: ${fmtBrl(t.depositsCents)})`,
    `- **Economia OpenRide vs Apps 30%:** **${fmtBrl(t.openRideSavingsVsApps30PctCents)}** economizados no bolso do motorista!`,
    "",
    "## 2. Economia por Hora (R$/h) & Quilometragem",
    `- **Bruto por Hora Online:** **${fmtBrl(h.grossPerOnlineHourCents)}/h** (${onlineHrs}h online · fonte: ${h.hoursSource === "work_sessions" ? "turnos GPS/manuais" : "tempo em corridas"})`,
    `- **Líquido por Hora Online:** **${fmtBrl(h.netCashPerOnlineHourCents)}/h** (econômico pós-CPK: ${fmtBrl(h.netEconomicPerOnlineHourCents)}/h)`,
    `- **Bruto por Hora em Corrida Ativa:** ${fmtBrl(h.grossPerActiveRideHourCents)}/h (${rideHrs}h dirigindo passageiro · Ocupação: ${h.occupancyRatePct}%)`,
    `- **Km Rodados:** ${t.totalKm.toFixed(1).replace(".", ",")} km (${fmtBrl(h.grossPerKmCents)}/km bruto · ${fmtBrl(h.netPerKmCents)}/km líquido)`,
    "",
    "## 3. CPK Dinâmico & PolicyGuard",
    `- **CPK Real do Veículo:** **${fmtBrl(c.totalCpkCents)}/km** (Combustível ${fmtBrl(c.fuelCpkCents)} · Manutenção ${fmtBrl(c.maintenanceCpkCents)} · Pneus/Lavagem ${fmtBrl(c.tiresWashCpkCents)} · Depreciação ${fmtBrl(c.depreciationCpkCents)} · Fixos ${fmtBrl(c.fixedCpkCents)})`,
    `- **Diagnóstico PolicyGuard [${c.policyAlertLevel.toUpperCase()}]:** ${c.policyAlertMessage}`,
    `- **Risco Weibull (próx. 5.000 km):** ${c.weibullRiskPctNext5kKm}% — ${c.weibullRecommendation}`,
    "",
    "## 4. Próxima Melhor Ação (Determinística)",
    `> ${s.nextBestAction}`,
  ];

  return {
    protocol: "openride-moeda-a2a-v1",
    driverId: summary.driverId,
    generatedAtIso: summary.generatedAtIso,
    llmTokensUsed: 0,
    periodLabel: summary.window.label,
    markdown: lines.join("\n"),
    metrics: {
      grossRevenueCents: t.grossRevenueCents,
      totalExpensesCents: t.totalExpensesCents,
      netCashProfitCents: t.netCashProfitCents,
      netEconomicProfitCents: t.netEconomicProfitCents,
      grossPerOnlineHourCents: h.grossPerOnlineHourCents,
      netCashPerOnlineHourCents: h.netCashPerOnlineHourCents,
      grossPerActiveRideHourCents: h.grossPerActiveRideHourCents,
      occupancyRatePct: h.occupancyRatePct,
      totalCpkCents: c.totalCpkCents,
      healthScore: s.overallScore,
      healthGrade: s.grade,
      openRideSavingsVsApps30PctCents: t.openRideSavingsVsApps30PctCents,
    },
  };
}
