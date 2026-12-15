import type { DynamicCpkReport, VehicleTcoProfile } from "./types.js";

/**
 * Exponential depreciation model (ported from Sekundo vehicleMath.ts) in integer cents.
 */
export function calculateResidualValueCents(
  purchasePriceCents: number,
  ageYears: number,
  annualDepreciationPct: number,
): number {
  const rate = Math.max(0.01, Math.min(0.45, annualDepreciationPct / 100));
  const clampedAge = Math.max(0, ageYears);
  const residual = purchasePriceCents * Math.pow(1 - rate, clampedAge);
  return Math.max(Math.round(purchasePriceCents * 0.15), Math.round(residual));
}

/**
 * Weibull wear-out probability over the next `horizonKm` (default 5,000 km)
 * for high-mileage passenger vehicles (ported from Sekundo vehicleMath.ts).
 */
export function calculateWeibullMaintenanceRisk(
  odometerKm: number,
  horizonKm = 5_000,
  shapeK = 2.4,
  scaleLambdaKm = 90_000,
): { riskPct: number; recommendation: string } {
  const km0 = Math.max(0, odometerKm);
  const km1 = km0 + Math.max(500, horizonKm);
  const r0 = Math.exp(-Math.pow(km0 / scaleLambdaKm, shapeK));
  const r1 = Math.exp(-Math.pow(km1 / scaleLambdaKm, shapeK));
  const conditionalFailure = r0 > 0 ? Math.max(0, Math.min(1, 1 - r1 / r0)) : 1;
  const riskPct = Number((conditionalFailure * 100).toFixed(1));

  if (riskPct >= 20) {
    return {
      riskPct,
      recommendation:
        "Alto desgaste acumulado (Weibull >= 20% nos próximos 5.000 km): antecipe revisão preventiva de suspensão, freios e correias para evitar parada inesperada.",
    };
  }
  if (riskPct >= 10) {
    return {
      riskPct,
      recommendation:
        "Desgaste moderado (Weibull 10–20%): reserve fundo mensal de manutenção e agende inspeção preventiva.",
    };
  }
  return {
    riskPct,
    recommendation:
      "Faixa saudável de confiabilidade mecânica: mantenha trocas de óleo e revisões programadas.",
  };
}

/**
 * Dynamic Cost-Per-Kilometer (CPK) Engine in integer cents + PolicyGuard drift audit.
 * Compares the driver's real TCO CPK against `policyOperatingCostPerKmCents` so the driver
 * never unknowingly drives below real operating cost!
 */
export function calculateDynamicCpkReport(
  profile: VehicleTcoProfile,
  policyOperatingCostPerKmCents?: number,
): DynamicCpkReport {
  const safeMonthlyKm = Math.max(100, profile.monthlyKm);
  const safeAnnualKm = safeMonthlyKm * 12;
  const safeEfficiency = Math.max(2, profile.fuelEfficiencyKmPerLiter);

  const fuelCpkCents = Math.round(profile.fuelPriceCentsPerLiter / safeEfficiency);

  // Wear escalation factor based on odometer (ported from Sekundo wear curve)
  const ageWearMultiplier = 1 + Math.min(0.8, Math.max(0, (profile.odometerKm - 40_000) / 150_000));
  const maintenanceCpkCents = Math.round(profile.maintenanceBaseCentsPerKm * ageWearMultiplier);
  const tiresWashCpkCents = Math.max(0, Math.round(profile.tiresAndWashCentsPerKm));

  const currentResidual = calculateResidualValueCents(
    profile.purchasePriceCents,
    profile.vehicleAgeYears,
    profile.annualDepreciationPct,
  );
  const nextYearResidual = calculateResidualValueCents(
    profile.purchasePriceCents,
    profile.vehicleAgeYears + 1,
    profile.annualDepreciationPct,
  );
  const annualDepreciationCents = Math.max(0, currentResidual - nextYearResidual);
  const depreciationCpkCents = Math.round(annualDepreciationCents / safeAnnualKm);

  const annualFixedCents = profile.annualInsuranceCents + profile.annualIpvaLicensingCents;
  const fixedCpkCents = Math.round(annualFixedCents / safeAnnualKm);

  const totalCpkCents =
    fuelCpkCents + maintenanceCpkCents + tiresWashCpkCents + depreciationCpkCents + fixedCpkCents;

  const weibull = calculateWeibullMaintenanceRisk(profile.odometerKm);

  let policyDriftCents: number | undefined;
  let policyDriftPct: number | undefined;
  let policyAlertLevel: "ok" | "warning" | "critical" = "ok";
  let policyAlertMessage =
    "Seu custo/km real (CPK) está alinhado com o piso configurado no PolicyGuard.";

  if (typeof policyOperatingCostPerKmCents === "number" && policyOperatingCostPerKmCents >= 0) {
    policyDriftCents = totalCpkCents - policyOperatingCostPerKmCents;
    policyDriftPct =
      policyOperatingCostPerKmCents > 0
        ? Number(((policyDriftCents / policyOperatingCostPerKmCents) * 100).toFixed(1))
        : totalCpkCents > 0
          ? 100
          : 0;

    if (policyDriftCents >= 25 || policyDriftPct >= 20) {
      policyAlertLevel = "critical";
      policyAlertMessage = `Atenção: seu custo real por km (R$ ${(totalCpkCents / 100).toFixed(2).replace(".", ",")}/km) está R$ ${(policyDriftCents / 100).toFixed(2).replace(".", ",")}/km ACIMA do configurado no PolicyGuard (R$ ${(policyOperatingCostPerKmCents / 100).toFixed(2).replace(".", ",")}/km). Atualize seu PolicyGuard para proteger sua margem.`;
    } else if (policyDriftCents >= 10 || policyDriftPct >= 10) {
      policyAlertLevel = "warning";
      policyAlertMessage = `Defasagem leve: seu CPK real (R$ ${(totalCpkCents / 100).toFixed(2).replace(".", ",")}/km) subiu acima do PolicyGuard (R$ ${(policyOperatingCostPerKmCents / 100).toFixed(2).replace(".", ",")}/km). Considere recalibrar.`;
    }
  }

  return {
    totalCpkCents,
    fuelCpkCents,
    maintenanceCpkCents,
    tiresWashCpkCents,
    depreciationCpkCents,
    fixedCpkCents,
    estimatedResidualValueCents: currentResidual,
    weibullRiskPctNext5kKm: weibull.riskPct,
    weibullRecommendation: weibull.recommendation,
    policyOperatingCostPerKmCents,
    policyDriftCents,
    policyDriftPct,
    policyAlertLevel,
    policyAlertMessage,
  };
}
