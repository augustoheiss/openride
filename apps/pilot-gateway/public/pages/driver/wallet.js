import { escapeHtml, formatCents, formatLocalPtBr, pad2, state } from "./state.js";
import { loadDashboard } from "./account.js";

export function waitForLocalWallet() {
  if (window.OpenRideLocalWallet) return Promise.resolve(window.OpenRideLocalWallet);
  return new Promise((resolve) => {
    const onReady = () => {
      window.removeEventListener("openride:local-wallet-ready", onReady);
      resolve(window.OpenRideLocalWallet);
    };
    window.addEventListener("openride:local-wallet-ready", onReady);
    setTimeout(() => resolve(window.OpenRideLocalWallet || null), 4000);
  });
}

export function renderWalletPrivacyBanner(localStats) {
  const isCloud = state.financeStorageMode === "cloud_opt_in";
  const pill = document.getElementById("walletStoragePill");
  const desc = document.getElementById("walletStorageDesc");
  const btn = document.getElementById("walletToggleCloudBtn");
  const backupStatus = document.getElementById("walletLocalBackupStatus");
  const optNotice = document.getElementById("finCloudOptInNotice");
  const btnKey = document.getElementById("btnCreateFinKey");
  const btnJwt = document.getElementById("btnIssueFinJwt");

  if (pill) {
    pill.className = isCloud ? "pill demo" : "pill";
    pill.textContent = isCloud
      ? "☁️ Sincronização na Nuvem Ativa (Opcional)"
      : "🔒 Privado · Salvo só neste aparelho";
  }
  if (desc) {
    desc.innerHTML = isCloud
      ? "Você ativou a <strong>sincronização opcional na nuvem</strong> para acessar ou integrar seus dados financeiros em outros aparelhos. Você pode voltar para o modo privado e apagar os dados financeiros da nuvem a qualquer momento."
      : "Seus custos pessoais, corridas particulares, metas e turnos ficam gravados <strong>somente neste aparelho</strong> — nenhum dado financeiro privado sai do seu dispositivo sem sua permissão.";
  }
  if (btn) {
    btn.textContent = isCloud
      ? "🔒 Voltar só p/ Este Aparelho & Apagar da Nuvem"
      : "☁️ Sincronizar na Nuvem";
    btn.className = isCloud ? "danger small" : "secondary small";
  }
  if (optNotice) optNotice.classList.toggle("hidden", isCloud);
  if (btnKey) btnKey.disabled = !isCloud;
  if (btnJwt) btnJwt.disabled = !isCloud;
  if (backupStatus) {
    if (isCloud) {
      backupStatus.textContent = "Dica: você continua podendo baixar seu backup em CSV a qualquer momento.";
    } else if (localStats) {
      const bkp = localStats.lastBackupAtIso
        ? `Último backup CSV: ${formatLocalPtBr(localStats.lastBackupAtIso)}`
        : "Nenhum backup CSV feito ainda — clique em Backup CSV para guardar uma cópia segura caso troque de aparelho.";
      backupStatus.textContent = `Armazenado neste navegador: ${localStats.entryCount} lançamento(s), ${localStats.sessionCount} turno(s) · ${bkp}`;
    }
  }
}

export async function toggleFinanceCloudOptIn() {
  const msg = document.getElementById("walletStorageMsg");
  const lw = await waitForLocalWallet();
  if (!state.activeDriverId) return;

  if (state.financeStorageMode === "local_first") {
    const confirmed = window.openrideConfirmModal
      ? await window.openrideConfirmModal({
          title: "Ativar Cofre Remoto (Opt-In) para Agentes A2A / Moeda?",
          message:
            "Ao ativar, seus lançamentos locais serão sincronizados para o SQLite privado da sua conta no servidor para permitir consultas remotas de agentes (Assistente Moeda / A2A) mesmo com o celular fechado. Você pode desativar e apagar os dados do servidor quando quiser.",
          confirmLabel: "Ativar Cofre Remoto",
          cancelLabel: "Continuar Local-First",
        })
      : window.confirm(
          "Ativar Cofre Remoto (opt-in) no servidor para agentes A2A/Moeda? Seus dados locais serão sincronizados.",
        );
    if (!confirmed) return;

    msg.textContent = "Ativando Cofre Remoto e sincronizando seu histórico local...";
    const res = await fetch("/api/me/wallet/storage-mode", {
      method: "PUT",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "cloud_opt_in" }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      msg.innerHTML = `<span class="err">${escapeHtml(err.error || "Erro ao ativar Cofre Remoto.")}</span>`;
      return;
    }
    if (lw) {
      const snap = await lw.exportSnapshot(state.activeDriverId);
      await fetch("/api/me/wallet/cloud-sync", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(snap),
      });
    }
    state.financeStorageMode = "cloud_opt_in";
    msg.innerHTML = `<span class="ok">Cofre Remoto (opt-in) ativado! Agora você pode gerar chaves API e tokens A2A abaixo.</span>`;
    if (window.openrideToast) window.openrideToast("Cofre Remoto ativado!", "success");
    await loadWalletSummary();
    await loadWalletConfigAndKeys();
    return;
  }

  // Switching BACK from cloud_opt_in -> local_first + purge server personal finance rows!
  const confirmed = window.openrideConfirmModal
    ? await window.openrideConfirmModal({
        title: "Voltar para o modo privado e apagar dados da nuvem?",
        message:
          "Primeiro vamos copiar todos os seus lançamentos, metas, turnos e custos do veículo para este aparelho. Em seguida, TODOS os seus dados financeiros privados e chaves de integração serão apagados da nuvem.",
        confirmLabel: "Salvar neste aparelho & apagar da nuvem",
        cancelLabel: "Cancelar",
        danger: true,
      })
    : window.confirm(
        "Salvar seus dados somente neste aparelho e apagar TODOS os dados financeiros pessoais da nuvem?",
      );
  if (!confirmed) return;

  msg.textContent = "Salvando cópia completa neste aparelho...";
  try {
    if (!lw) {
      throw new Error("Armazenamento local indisponível neste navegador.");
    }
    const [entRes, sesRes, goalRes, vehRes] = await Promise.all([
      fetch("/api/me/wallet/entries?limit=5000", { credentials: "same-origin" }),
      fetch("/api/me/wallet/sessions", { credentials: "same-origin" }),
      fetch("/api/me/wallet/goals", { credentials: "same-origin" }),
      fetch("/api/me/wallet/vehicle", { credentials: "same-origin" }),
    ]);
    if (!entRes.ok || !sesRes.ok || !goalRes.ok || !vehRes.ok) {
      throw new Error("Falha ao baixar todos os dados do servidor antes de apagar.");
    }
    const [entData, sesData, goalData, vehData] = await Promise.all([
      entRes.json(),
      sesRes.json(),
      goalRes.json(),
      vehRes.json(),
    ]);
    await lw.importSnapshot(state.activeDriverId, {
      entries: entData.entries || [],
      sessions: sesData.sessions || [],
      goals: goalData.goals,
      vehicle: vehData.vehicle,
    });
  } catch (syncErr) {
    msg.innerHTML = `<span class="err">${escapeHtml(syncErr instanceof Error ? syncErr.message : "Erro ao copiar dados locais.")} Operação cancelada — nenhum dado foi apagado do servidor!</span>`;
    return;
  }

  msg.textContent = "Apagando dados financeiros pessoais do servidor...";
  const offRes = await fetch("/api/me/wallet/storage-mode", {
    method: "PUT",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: "local_first", purgeServerData: true }),
  });
  const offData = await offRes.json().catch(() => ({}));
  if (!offRes.ok) {
    msg.innerHTML = `<span class="err">${escapeHtml(offData.error || "Erro ao voltar para Local-First.")}</span>`;
    return;
  }
  state.financeStorageMode = "local_first";
  msg.innerHTML = `<span class="ok">Modo Local-First restaurado! ${Number(offData.purgedRows || 0)} registro(s) removidos do servidor — seus dados estão salvos somente neste aparelho.</span>`;
  if (window.openrideToast) window.openrideToast("Modo Local-First ativo · Servidor limpo!", "success");
  await loadWalletSummary();
  await loadWalletConfigAndKeys();
}

export function setWalletPeriod(period) {
  state.walletPeriod = period;
  document.querySelectorAll("#walletPeriodPills .or-period-pill").forEach((b) => {
    b.classList.toggle("active", b.dataset.period === period);
  });
  loadWalletSummary();
}

export function onFinanceTypeChange() {
  const type = document.getElementById("finEntryType").value;
  const cat = document.getElementById("finCategory");
  if (!cat) return;
  const defaults = {
    expense: "Combustível",
    revenue: "Corrida Particular",
    deposit: "Reserva Veículo",
    waiver: "Folga / Oficina",
  };
  cat.value = defaults[type] || "Geral";
}

export async function loadWalletSummary() {
  if (state.authMode !== "cookie" || !state.activeDriverId) return;
  const dateVal = document.getElementById("walletAnchorDate")?.value || "";
  let w = null;

  if (state.financeStorageMode === "local_first") {
    const lw = await waitForLocalWallet();
    if (!lw) return;
    // Pull read-only operational OpenRide completed rides onto this device's IndexedDB
    try {
      const feedRes = await fetch("/api/me/wallet/ride-feed", { credentials: "same-origin" });
      if (feedRes.ok) {
        const feed = await feedRes.json();
        await lw.syncRideFeed(state.activeDriverId, feed.rides || []);
      }
    } catch {
      // Offline-safe: still computes full summary from local IndexedDB!
    }
    w = await lw.computeSummary(state.activeDriverId, {
      period: state.walletPeriod,
      anchorDate: dateVal || undefined,
      policyOperatingCostPerKmCents: state.currentPolicy?.operatingCostPerKmCents,
    });
    const stats = await lw.getStats(state.activeDriverId);
    renderWalletPrivacyBanner(stats);
  } else {
    const qs = new URLSearchParams({ period: state.walletPeriod });
    if (dateVal) qs.set("date", dateVal);
    const res = await fetch(`/api/me/wallet/summary?${qs.toString()}`, {
      credentials: "same-origin",
    });
    if (!res.ok) return;
    w = await res.json();
    renderWalletPrivacyBanner();
  }

  if (!w) return;
  state.walletLoadedOnce = true;
  state.latestCalculatedCpkCents = w.cpk?.totalCpkCents ?? null;

  const t = w.totals;
  const h = w.hourly;
  const c = w.cpk;
  const s = w.health;

  document.getElementById("walletWindowSubtitle").textContent =
    `Período: ${w.window.label} (${w.window.fromDate} a ${w.window.toDate} · ${w.window.timezone})`;

  document.getElementById("wkNetProfit").textContent = `R$ ${formatCents(t.netCashProfitCents)}`;
  document.getElementById("wkNetProfit").style.color =
    t.netCashProfitCents >= 0 ? "var(--green)" : "var(--err, #f87171)";
  document.getElementById("wkMarginSub").textContent =
    `Margem ${t.profitMarginPct}% · Pós-CPK: R$ ${formatCents(t.netEconomicProfitCents)}`;

  document.getElementById("wkGrossRevenue").textContent = `R$ ${formatCents(t.grossRevenueCents)}`;
  document.getElementById("wkRidesSub").textContent =
    `${t.ridesCount} corrida(s) (${t.openRideRidesCount} OpenRide) · ${t.totalKm.toFixed(1).replace(".", ",")} km`;

  const hrsTxt = (h.effectiveOnlineMinutes / 60).toFixed(1).replace(".", ",");
  document.getElementById("wkGrossPerHour").textContent = `R$ ${formatCents(h.grossPerOnlineHourCents)}/h`;
  document.getElementById("wkHoursSub").textContent =
    `${hrsTxt}h (${h.hoursSource === "work_sessions" ? "turnos" : "corridas"}) · Ocupação ${h.occupancyRatePct}%`;

  document.getElementById("wkNetPerHour").textContent = `R$ ${formatCents(h.netCashPerOnlineHourCents)}/h`;
  document.getElementById("wkPerKmSub").textContent =
    `R$ ${formatCents(h.grossPerKmCents)}/km bruto · Em corrida: R$ ${formatCents(h.grossPerActiveRideHourCents)}/h`;

  document.getElementById("wkExpenses").textContent = `R$ ${formatCents(t.totalExpensesCents)}`;
  document.getElementById("wkReserveSub").textContent =
    `Rateio anual: R$ ${formatCents(t.proratedExpensesCents)} · Reserva: R$ ${formatCents(t.cumulativeReserveCents)}`;

  document.getElementById("wkSavings30").textContent = `R$ ${formatCents(t.openRideSavingsVsApps30PctCents)}`;

  // Health Score 0-100
  document.getElementById("wkHealthScore").textContent = `${s.overallScore}/100`;
  const hPill = document.getElementById("wkHealthPill");
  hPill.textContent = `Nota ${s.grade}`;
  hPill.className = s.overallScore >= 70 ? "pill" : "pill demo";
  document.getElementById("wkHealthFill").style.width = `${Math.max(4, s.overallScore)}%`;
  document.getElementById("wkHealthPillars").textContent =
    `Sobrevivência: ${s.pillars.survival}/25 · Margem: ${s.pillars.margin}/25 · Reserva: ${s.pillars.reserve}/25 · Eficiência R$/h: ${s.pillars.efficiency}/25`;
  document.getElementById("wkNextBestAction").textContent = `💡 Próxima melhor ação: ${s.nextBestAction}`;

  // CPK & Tariff Drift
  const cpkBanner = document.getElementById("wkCpkBanner");
  cpkBanner.innerHTML =
    `<strong>Custo Real por Km: R$ ${formatCents(c.totalCpkCents)}/km</strong>` +
    (c.policyOperatingCostPerKmCents !== undefined
      ? ` (Custo atual na sua tabela: R$ ${formatCents(c.policyOperatingCostPerKmCents)}/km)`
      : "") +
    `<div style="margin-top:4px;color:${c.policyAlertLevel === "critical" ? "var(--amber)" : "var(--text)"};">${escapeHtml(c.policyAlertMessage)}</div>`;
  document.getElementById("wkCpkBreakdown").textContent =
    `Composição: Combustível R$ ${formatCents(c.fuelCpkCents)} + Manutenção R$ ${formatCents(c.maintenanceCpkCents)} + Pneus/Lavagem R$ ${formatCents(c.tiresWashCpkCents)} + Depreciação R$ ${formatCents(c.depreciationCpkCents)} + Seguro/IPVA R$ ${formatCents(c.fixedCpkCents)} / km`;
  document.getElementById("wkWeibullNote").textContent =
    `🔧 Previsão de manutenção (próx. 5.000 km): ${c.weibullRiskPctNext5kKm}% — ${c.weibullRecommendation}`;

  // Yearly or Monthly series table
  const seriesWrap = document.getElementById("walletSeriesWrap");
  if (state.walletPeriod === "by_year" || state.walletPeriod === "all") {
    const rows = (w.yearlySeries || [])
      .map(
        (y) => `<tr>
          <td><strong>${y.year}</strong></td>
          <td>${y.ridesCount}</td>
          <td>${y.totalKm.toFixed(1).replace(".", ",")} km</td>
          <td>R$ ${formatCents(y.grossRevenueCents)}</td>
          <td>R$ ${formatCents(y.loggedExpensesCents + y.proratedExpensesCents)}</td>
          <td style="color:${y.netCashProfitCents >= 0 ? "var(--green)" : "var(--err, #f87171)"};font-weight:700;">R$ ${formatCents(y.netCashProfitCents)}</td>
          <td>R$ ${formatCents(y.grossPerHourCents)}/h</td>
          <td style="color:var(--green);">R$ ${formatCents(y.openRideSavingsVsApps30PctCents)}</td>
        </tr>`,
      )
      .join("");
    seriesWrap.innerHTML = `<div class="muted" style="margin-bottom:6px;font-weight:700;">Comparativo Ano a Ano (Todos os Anos)</div>
      <div class="or-table-wrap"><table class="or-table"><thead><tr>
        <th>Ano</th><th>Corridas</th><th>Km</th><th>Bruto</th><th>Custos</th><th>Líquido</th><th>R$/h</th><th>Economia 30%</th>
      </tr></thead><tbody>${rows}</tbody></table></div>`;
  } else {
    const activeMonths = (w.monthlySeries || []).filter(
      (m) => m.grossRevenueCents > 0 || m.totalExpensesCents > 0 || m.ridesCount > 0,
    );
    if (activeMonths.length === 0) {
      seriesWrap.innerHTML = `<div class="muted">Sem movimentação mensal registrada neste ano ainda.</div>`;
    } else {
      const rows = activeMonths
        .map(
          (m) => `<tr>
            <td><strong>${escapeHtml(m.month)}</strong></td>
            <td>${m.ridesCount}</td>
            <td>${m.totalKm.toFixed(1).replace(".", ",")} km</td>
            <td>R$ ${formatCents(m.grossRevenueCents)}</td>
            <td>R$ ${formatCents(m.totalExpensesCents)}</td>
            <td style="color:${m.netCashProfitCents >= 0 ? "var(--green)" : "var(--err, #f87171)"};font-weight:700;">R$ ${formatCents(m.netCashProfitCents)}</td>
            <td>R$ ${formatCents(m.grossPerHourCents)}/h</td>
          </tr>`,
        )
        .join("");
      seriesWrap.innerHTML = `<div class="muted" style="margin-bottom:6px;font-weight:700;">Evolução Mensal do Ano</div>
        <div class="or-table-wrap"><table class="or-table"><thead><tr>
          <th>Mês</th><th>Corridas</th><th>Km</th><th>Bruto</th><th>Custos</th><th>Líquido</th><th>R$/h</th>
        </tr></thead><tbody>${rows}</tbody></table></div>`;
    }
  }

  // Weekday table
  const wRows = (h.byDayOfWeek || [])
    .map(
      (d) => `<tr>
        <td><strong>${escapeHtml(d.label)}</strong></td>
        <td>${d.ridesCount}</td>
        <td>R$ ${formatCents(d.revenueCents)}</td>
        <td>R$ ${formatCents(d.grossPerHourCents)}/h</td>
      </tr>`,
    )
    .join("");
  const bestHourTxt = h.bestHourSlot
    ? `<div class="muted" style="font-size:0.78rem;margin-bottom:6px;">⭐ Melhor faixa horária: <strong>${pad2(h.bestHourSlot.hour)}h</strong> (R$ ${formatCents(h.bestHourSlot.grossPerRideHourCents)}/h em corrida)</div>`
    : "";
  document.getElementById("walletWeekdayWrap").innerHTML =
    `${bestHourTxt}<div class="or-table-wrap"><table class="or-table"><thead><tr><th>Dia</th><th>Corridas</th><th>Bruto</th><th>R$/h</th></tr></thead><tbody>${wRows}</tbody></table></div>`;

  // Recent entries in period
  const entriesEl = document.getElementById("walletEntriesWrap");
  if (!w.recentEntries || w.recentEntries.length === 0) {
    entriesEl.innerHTML = "Nenhum lançamento neste período.";
  } else {
    entriesEl.innerHTML = w.recentEntries
      .slice(0, 25)
      .map((e) => {
        const isOut = e.entryType === "expense" || e.entryType === "partner_out";
        const tag = isOut
          ? `<span class="tag-blk">${escapeHtml(e.category)}</span>`
          : e.entryType === "deposit"
            ? `<span class="pill" style="font-size:0.7rem;">RESERVA</span>`
            : `<span class="tag-ok">${escapeHtml(e.category)}</span>`;
        const rateio =
          e.periodStart && e.periodEnd
            ? ` · rateio ${escapeHtml(e.periodStart)}..${escapeHtml(e.periodEnd)}`
            : "";
        const delBtn =
          e.source !== "openride_booking"
            ? `<button type="button" class="danger small" style="margin:0;width:auto;min-height:28px;padding:3px 8px;font-size:0.74rem;" data-entry-action="delete" data-entry-id="${escapeHtml(e.entryId)}">×</button>`
            : "";
        return `<div class="slot" style="padding:8px 10px;">
          <div style="font-size:0.82rem;">${tag} <strong>${isOut ? "-" : "+"}R$ ${formatCents(e.amountCents)}</strong> · ${escapeHtml(e.date)}${rateio}${e.description ? `<div class="muted" style="font-size:0.76rem;">${escapeHtml(e.description)}</div>` : ""}</div>
          ${delBtn}
        </div>`;
      })
      .join("");
  }
}

export function populateVehicleAndGoalsInputs(vehicle, goals) {
  if (vehicle) {
    document.getElementById("vehFuelPrice").value = (vehicle.fuelPriceCentsPerLiter / 100).toFixed(2);
    document.getElementById("vehKmPerL").value = String(vehicle.fuelEfficiencyKmPerLiter);
    document.getElementById("vehOdometer").value = String(vehicle.odometerKm);
    document.getElementById("vehMonthlyKm").value = String(vehicle.monthlyKm);
    document.getElementById("vehAnnualInsurance").value = (vehicle.annualInsuranceCents / 100).toFixed(0);
    document.getElementById("vehAnnualIpva").value = (vehicle.annualIpvaLicensingCents / 100).toFixed(0);
  }
  if (goals) {
    document.getElementById("goalHourlyTarget").value = (goals.hourlyTargetCents / 100).toFixed(0);
    document.getElementById("goalSurvivalMonth").value = (goals.monthlySurvivalExpenseCents / 100).toFixed(0);
    const weeklyEl = document.getElementById("goalWeeklyTarget");
    if (weeklyEl) {
      const weeklyCents =
        typeof goals.weeklyTargetCents === "number" && Number.isFinite(goals.weeklyTargetCents)
          ? goals.weeklyTargetCents
          : Math.round((goals.dailyTargetCents || 0) * 7);
      weeklyEl.value = (weeklyCents / 100).toFixed(0);
    }
    const overridesEl = document.getElementById("wkWeeklyOverridesNote");
    if (overridesEl) {
      const entries = Object.entries(goals.weeklyGoalOverrides || {}).sort(([a], [b]) => a.localeCompare(b));
      overridesEl.textContent = entries.length
        ? `Metas semanais específicas preservadas: ${entries
            .map(([scope, cents]) => `${scope}: R$ ${formatCents(cents)}/sem`)
            .join(" · ")}`
        : "";
    }
  }
}

export async function loadWalletConfigAndKeys() {
  if (state.authMode !== "cookie" || !state.activeDriverId) return;
  try {
    if (state.financeStorageMode === "local_first") {
      const lw = await waitForLocalWallet();
      if (!lw) return;
      const [vehicle, goals] = await Promise.all([
        lw.getVehicle(state.activeDriverId),
        lw.getGoals(state.activeDriverId),
      ]);
      populateVehicleAndGoalsInputs(vehicle, goals);
      renderFinanceApiKeys([]);
      return;
    }
    const [vehRes, goalRes, keysRes] = await Promise.all([
      fetch("/api/me/wallet/vehicle", { credentials: "same-origin" }),
      fetch("/api/me/wallet/goals", { credentials: "same-origin" }),
      fetch("/api/me/wallet/api-keys", { credentials: "same-origin" }),
    ]);
    const vehicle = vehRes.ok ? (await vehRes.json()).vehicle : null;
    const goals = goalRes.ok ? (await goalRes.json()).goals : null;
    populateVehicleAndGoalsInputs(vehicle, goals);
    if (keysRes.ok) {
      const { keys } = await keysRes.json();
      renderFinanceApiKeys(keys || []);
    }
  } catch {
    // ignore
  }
}

export function renderFinanceApiKeys(keys) {
  const el = document.getElementById("finKeysList");
  if (!el) return;
  if (state.financeStorageMode !== "cloud_opt_in") {
    el.textContent = "Chaves remotas desativadas (Modo Local-First).";
    return;
  }
  if (!keys.length) {
    el.textContent = "Nenhuma chave API financeira ativa.";
    return;
  }
  el.innerHTML = keys
    .map(
      (k) => `<div class="slot" style="padding:8px 10px;">
        <div><strong>${escapeHtml(k.label)}</strong> · <code>${escapeHtml(k.keyPrefix)}…</code></div>
        <button type="button" class="danger small" style="margin:0;width:auto;" data-apikey-action="revoke" data-key-id="${escapeHtml(k.keyId)}">Revogar</button>
      </div>`,
    )
    .join("");
}

export async function saveVehicleAndGoals() {
  const msg = document.getElementById("wkTcoMsg");
  msg.textContent = "Salvando TCO do veículo e metas...";
  const vehiclePatch = {
    fuelPriceCentsPerLiter: Math.round(Number(document.getElementById("vehFuelPrice").value || 6.19) * 100),
    fuelEfficiencyKmPerLiter: Number(document.getElementById("vehKmPerL").value || 11.5),
    odometerKm: Number(document.getElementById("vehOdometer").value || 45000),
    monthlyKm: Number(document.getElementById("vehMonthlyKm").value || 3500),
    annualInsuranceCents: Math.round(Number(document.getElementById("vehAnnualInsurance").value || 3600) * 100),
    annualIpvaLicensingCents: Math.round(Number(document.getElementById("vehAnnualIpva").value || 2400) * 100),
  };
  const weeklyTargetRaw = Number(document.getElementById("goalWeeklyTarget")?.value || 1500);
  const weeklyTargetCents = Math.max(0, Math.round(weeklyTargetRaw * 100));
  const goalsPatch = {
    hourlyTargetCents: Math.round(Number(document.getElementById("goalHourlyTarget").value || 60) * 100),
    monthlySurvivalExpenseCents: Math.round(Number(document.getElementById("goalSurvivalMonth").value || 3500) * 100),
    weeklyTargetCents,
    dailyTargetCents: Math.round(weeklyTargetCents / 7),
  };

  if (state.financeStorageMode === "local_first") {
    const lw = await waitForLocalWallet();
    if (!lw || !state.activeDriverId) return;
    await Promise.all([
      lw.saveVehicle(state.activeDriverId, vehiclePatch),
      lw.saveGoals(state.activeDriverId, goalsPatch),
    ]);
    msg.innerHTML = `<span class="ok">TCO do veículo e metas salvos localmente neste aparelho! CPK recalculado.</span>`;
    await loadWalletSummary();
    return;
  }

  const [r1, r2] = await Promise.all([
    fetch("/api/me/wallet/vehicle", {
      method: "PUT",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(vehiclePatch),
    }),
    fetch("/api/me/wallet/goals", {
      method: "PUT",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(goalsPatch),
    }),
  ]);
  msg.innerHTML =
    r1.ok && r2.ok
      ? `<span class="ok">TCO do veículo e metas atualizados! CPK recalculado.</span>`
      : `<span class="err">Erro ao salvar parâmetros.</span>`;
  await loadWalletSummary();
}

export async function applyCpkToPolicyGuard() {
  const body =
    state.financeStorageMode === "local_first" && typeof state.latestCalculatedCpkCents === "number"
      ? { operatingCostPerKmCents: state.latestCalculatedCpkCents }
      : {};
  const res = await fetch("/api/me/wallet/apply-cpk-to-policy", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (res.ok) {
    if (window.openrideToast) {
      window.openrideToast(`Custo operacional atualizado para R$ ${formatCents(data.operatingCostPerKmCents)}/km!`, "success");
    }
    await loadDashboard();
    await loadWalletSummary();
  }
}

export async function submitFinanceEntry() {
  const msg = document.getElementById("finEntryMsg");
  const entryType = document.getElementById("finEntryType").value;
  const category = document.getElementById("finCategory").value.trim() || "Geral";
  const amountCents = Math.round(Number(document.getElementById("finAmountBrl").value || 0) * 100);
  const date = document.getElementById("finDate").value || new Date().toLocaleDateString("en-CA");
  const description = document.getElementById("finDescription").value.trim() || undefined;
  const periodStart = document.getElementById("finPeriodStart").value || undefined;
  const periodEnd = document.getElementById("finPeriodEnd").value || undefined;
  const tripKmRaw = document.getElementById("finTripKm").value;
  const durationRaw = document.getElementById("finDurationMin").value;

  if (entryType !== "waiver" && amountCents <= 0) {
    msg.innerHTML = `<span class="err">Informe um valor em R$ maior que zero.</span>`;
    return;
  }
  const payload = {
    entryType,
    category,
    amountCents: entryType === "waiver" ? 0 : amountCents,
    date,
    description,
    periodStart,
    periodEnd,
    tripKm: tripKmRaw ? Number(tripKmRaw) : undefined,
    durationMin: durationRaw ? Math.round(Number(durationRaw)) : undefined,
  };

  if (state.financeStorageMode === "local_first") {
    const lw = await waitForLocalWallet();
    if (!lw || !state.activeDriverId) return;
    await lw.upsertEntry(state.activeDriverId, { ...payload, source: "manual" });
    document.getElementById("finAmountBrl").value = "";
    document.getElementById("finDescription").value = "";
    document.getElementById("finPeriodStart").value = "";
    document.getElementById("finPeriodEnd").value = "";
    msg.innerHTML = `<span class="ok">🔒 Lançamento salvo somente neste aparelho!</span>`;
    if (window.openrideToast) window.openrideToast("Lançamento salvo localmente!", "success");
    await loadWalletSummary();
    return;
  }

  const res = await fetch("/api/me/wallet/entries", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (res.ok) {
    document.getElementById("finAmountBrl").value = "";
    document.getElementById("finDescription").value = "";
    document.getElementById("finPeriodStart").value = "";
    document.getElementById("finPeriodEnd").value = "";
    msg.innerHTML = `<span class="ok">Lançamento salvo na sua nuvem privada!</span>`;
    if (window.openrideToast) window.openrideToast("Lançamento salvo na Carteira!", "success");
    await loadWalletSummary();
  } else {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Erro ao salvar lançamento.")}</span>`;
  }
}

export async function deleteFinanceEntry(entryId) {
  if (state.financeStorageMode === "local_first") {
    const lw = await waitForLocalWallet();
    if (!lw || !state.activeDriverId) return;
    await lw.deleteEntry(state.activeDriverId, entryId);
    await loadWalletSummary();
    return;
  }
  const res = await fetch(`/api/me/wallet/entries/${encodeURIComponent(entryId)}`, {
    method: "DELETE",
    credentials: "same-origin",
  });
  if (res.ok) await loadWalletSummary();
}

export async function submitManualShift() {
  const msg = document.getElementById("shiftMsg");
  const s = new Date(document.getElementById("shiftStartLocal").value);
  const e = new Date(document.getElementById("shiftEndLocal").value);
  if (Number.isNaN(s.getTime()) || Number.isNaN(e.getTime()) || e <= s) {
    msg.innerHTML = `<span class="err">Informe início e fim válidos (término após o início).</span>`;
    return;
  }
  const notes = document.getElementById("shiftNotes").value.trim() || undefined;
  if (state.financeStorageMode === "local_first") {
    const lw = await waitForLocalWallet();
    if (!lw || !state.activeDriverId) return;
    const saved = await lw.recordManualSession(state.activeDriverId, {
      startedAtIso: s.toISOString(),
      endedAtIso: e.toISOString(),
      notes,
    });
    msg.innerHTML = `<span class="ok">Turno de ${saved.durationMinutes} min salvo localmente neste aparelho! Seu R$/h foi atualizado.</span>`;
    await loadWalletSummary();
    return;
  }
  const res = await fetch("/api/me/wallet/sessions", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      startedAtIso: s.toISOString(),
      endedAtIso: e.toISOString(),
      notes,
    }),
  });
  const data = await res.json();
  msg.innerHTML = res.ok
    ? `<span class="ok">Turno de ${data.session.durationMinutes} min salvo! Seu R$/h foi atualizado.</span>`
    : `<span class="err">${escapeHtml(data.error || "Erro ao salvar turno.")}</span>`;
  if (res.ok) await loadWalletSummary();
}

export async function downloadWalletCsv(format) {
  if (state.financeStorageMode === "local_first") {
    const lw = await waitForLocalWallet();
    if (!lw || !state.activeDriverId) return;
    const exported = await lw.exportCsv(state.activeDriverId, format);
    const blob = new Blob([exported.content], { type: exported.contentType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = exported.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (window.openrideToast) window.openrideToast("Backup CSV baixado do seu aparelho!", "success");
    const stats = await lw.getStats(state.activeDriverId);
    renderWalletPrivacyBanner(stats);
    return;
  }
  window.location.href = `/api/me/wallet/export?format=${encodeURIComponent(format)}`;
}

export async function importWalletCsv() {
  const fileEl = document.getElementById("walletCsvFile");
  const msg = document.getElementById("walletCsvMsg");
  const file = fileEl.files && fileEl.files[0];
  if (!file) {
    msg.innerHTML = `<span class="err">Selecione um arquivo .csv primeiro.</span>`;
    return;
  }
  const csvText = await file.text();
  if (state.financeStorageMode === "local_first") {
    const lw = await waitForLocalWallet();
    if (!lw || !state.activeDriverId) return;
    const data = await lw.importCsv(state.activeDriverId, csvText);
    fileEl.value = "";
    const goalsNote = data.importedGoals ? " + metas semanais restauradas" : "";
    msg.innerHTML = `<span class="ok">Importados ${data.importedCount} lançamento(s)${goalsNote} localmente neste aparelho (formato: ${escapeHtml(data.detectedFormat)}).</span>`;
    await Promise.all([loadWalletSummary(), loadWalletConfigAndKeys()]);
    return;
  }
  const res = await fetch("/api/me/wallet/import", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ csvText }),
  });
  const data = await res.json();
  if (res.ok) {
    fileEl.value = "";
    const goalsNote = data.importedGoals ? " + metas semanais restauradas" : "";
    msg.innerHTML = `<span class="ok">Importados ${data.importedCount} lançamento(s)${goalsNote} (formato detectado: ${escapeHtml(data.detectedFormat)}).</span>`;
    await Promise.all([loadWalletSummary(), loadWalletConfigAndKeys()]);
  } else {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Erro ao importar CSV.")}</span>`;
  }
}

export async function createFinanceApiKey() {
  const label = document.getElementById("finKeyLabel").value.trim() || "Agente Financeiro";
  const box = document.getElementById("finKeyCreatedBox");
  const res = await fetch("/api/me/wallet/api-keys", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ label }),
  });
  const data = await res.json();
  if (res.ok) {
    document.getElementById("finKeyLabel").value = "";
    box.innerHTML = `<div class="notice-box"><strong>Nova Chave API (copie agora):</strong> <code style="word-break:break-all;">${escapeHtml(data.rawKey)}</code></div>`;
    await loadWalletConfigAndKeys();
  } else {
    box.innerHTML = `<span class="err">${escapeHtml(data.error || "Erro ao gerar chave.")}</span>`;
  }
}

export async function revokeFinanceApiKey(keyId) {
  const res = await fetch(`/api/me/wallet/api-keys/${encodeURIComponent(keyId)}`, {
    method: "DELETE",
    credentials: "same-origin",
  });
  if (res.ok) await loadWalletConfigAndKeys();
}

export async function issueFinanceA2aToken() {
  const box = document.getElementById("finKeyCreatedBox");
  const res = await fetch("/api/me/wallet/a2a-token", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ttlSeconds: 900 }),
  });
  const data = await res.json();
  if (res.ok) {
    box.innerHTML = `<div class="notice-box"><strong>Token temporário (15 min):</strong><div style="word-break:break-all;font-family:var(--font-mono);font-size:0.74rem;margin-top:4px;">${escapeHtml(data.token)}</div></div>`;
  }
}
