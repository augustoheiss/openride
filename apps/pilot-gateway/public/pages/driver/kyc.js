import { escapeHtml } from "./state.js";
import { loadDashboard } from "./account.js";

export function renderKycCard(
  v,
  docs,
  agentActive,
  missingRequiredKinds = [],
  vehicleReadiness = null,
  roleCompliance = null,
) {
  const card = document.getElementById("kycCard");
  const pill = document.getElementById("kycStatusPill");
  const details = document.getElementById("kycStatusDetails");
  const uploadWrap = document.getElementById("kycUploadWrap");
  card.classList.remove("hidden");

  const earRequired = roleCompliance ? Boolean(roleCompliance.earRequired) : true;
  const cnhShortLabel = earRequired ? "CNH + EAR" : "CNH Válida";
  const cnhDocLabel = earRequired ? "CNH Digital com EAR" : "CNH Digital válida (sem EAR)";

  const titleEl = document.getElementById("kycCardTitle");
  if (titleEl) {
    titleEl.textContent = earRequired
      ? "🛡️ Verificação Obrigatória de Motorista (CNH + EAR e CRLV-e)"
      : "🛡️ Verificação Obrigatória do Prestador (CNH Válida e CRLV-e — sem EAR)";
  }
  const step2Hint = document.getElementById("kycCdtStep2Hint");
  if (step2Hint) {
    step2Hint.innerHTML = earRequired
      ? "Toque em <em>Exportar</em> na sua <strong>CNH Digital (com EAR)</strong> e no <strong>CRLV Digital</strong> do veículo."
      : "Toque em <em>Exportar</em> na sua <strong>CNH Digital válida</strong> (não exige EAR nesta categoria) e no <strong>CRLV Digital</strong> do veículo.";
  }
  const slot1Label = document.getElementById("kycSlot1Label");
  if (slot1Label) {
    slot1Label.innerHTML = earRequired
      ? `1. CNH Digital (CDT) com EAR <span style="color:var(--amber);">(Obrigatório)</span>`
      : `1. CNH Digital (CDT) Válida — sem necessidade de EAR <span style="color:var(--amber);">(Obrigatório)</span>`;
  }
  const slot1Btn = document.getElementById("kycSlot1Btn");
  if (slot1Btn) {
    slot1Btn.textContent = earRequired ? "Enviar CNH + EAR" : "Enviar CNH";
  }

  const activeByKind = new Map((docs || []).map((d) => [d.kind, d]));
  const hasCnh = activeByKind.has("cnh_ear");
  const hasCrlv = activeByKind.has("vehicle_crlv");
  const hasApp = activeByKind.has("app_insurance");

  const setSlotBadge = (kind, uploaded, optional) => {
    const el = document.getElementById(`kycSlotBadge_${kind}`);
    if (!el) return;
    if (uploaded) {
      el.className = "pill";
      el.textContent = "✓ Enviado no cofre";
    } else {
      el.className = "pill demo";
      el.textContent = optional ? "Opcional" : "Falta enviar";
    }
  };
  setSlotBadge("cnh_ear", hasCnh, false);
  setSlotBadge("vehicle_crlv", hasCrlv, false);
  setSlotBadge("app_insurance", hasApp, true);

  const labels = {
    PENDING_DOCUMENTS: `Aguardando ${cnhShortLabel} e CRLV-e`,
    UNDER_REVIEW: "Em Análise pelo Revisor (2/2 enviados)",
    APPROVED: `✓ Aprovado — ${cnhShortLabel} + CRLV-e Verificados`,
    REJECTED: "Rejeitado — Reenvie a Documentação",
    SUSPENDED: "Suspenso — Documento Vencido ou Revisão Necessária",
  };
  pill.textContent = labels[v.status] || v.status;
  pill.className = v.status === "APPROVED" ? "pill" : "pill demo";

  const missingVehFields = Array.isArray(vehicleReadiness?.missingFields)
    ? vehicleReadiness.missingFields
    : [];
  const vehicleIncomplete = Boolean(vehicleReadiness?.required && !vehicleReadiness?.complete);
  const vehLabels = { model: "modelo do veículo", color: "cor do veículo", plate: "placa do veículo" };
  const missingVehText = missingVehFields.map((f) => vehLabels[f] || f).join(", ");

  if (v.status === "APPROVED" && agentActive) {
    const expStr = v.cnhExpiresAtIso ? v.cnhExpiresAtIso.slice(0, 10) : "-";
    const crlvStr = v.crlvExerciseYear
      ? ` · CRLV-e: <strong>${escapeHtml(v.crlvExerciseYear)}</strong>`
      : "";
    details.innerHTML =
      `<span class="tag-ok">Seu perfil está ativo e pronto para receber chamados!</span> ` +
      `Categoria: <strong>${escapeHtml(v.cnhCategory || "-")}</strong> · Validade CNH: <strong>${escapeHtml(expStr)}</strong>${crlvStr} · ` +
      `${v.docsPurgedAtIso ? "Documentos originais já apagados do servidor (LGPD)." : ""}`;
    uploadWrap.classList.add("hidden");
  } else if (v.status === "APPROVED" && vehicleIncomplete) {
    const expStr = v.cnhExpiresAtIso ? v.cnhExpiresAtIso.slice(0, 10) : "-";
    const crlvStr = v.crlvExerciseYear
      ? ` · CRLV-e: <strong>${escapeHtml(v.crlvExerciseYear)}</strong>`
      : "";
    details.innerHTML =
      `<span class="tag-ok">Sua documentação (${escapeHtml(cnhShortLabel)} e CRLV-e) já está APROVADA!</span> ` +
      `Categoria: <strong>${escapeHtml(v.cnhCategory || "-")}</strong> · Validade CNH: <strong>${escapeHtml(expStr)}</strong>${crlvStr}. ` +
      `<div style="margin-top:6px;color:var(--amber);">⚠️ <strong>Falta 1 passo obrigatório para aparecer aos clientes e receber cotações:</strong> cadastre <strong>${escapeHtml(missingVehText || "modelo, cor e placa do veículo")}</strong> em <em>Configurações → Veículo</em>.</div>`;
    uploadWrap.classList.add("hidden");
  } else {
    const missingList = Array.isArray(missingRequiredKinds) ? missingRequiredKinds : [];
    const uploadedReqCount = 2 - missingList.length;
    const missingNames = missingList.map((k) =>
      k === "cnh_ear" ? cnhDocLabel : "CRLV-e do Veículo",
    );
    const progressLine =
      missingList.length === 0
        ? `<span class="tag-ok">2/2 documentos obrigatórios enviados!</span> Seu cadastro entrou na fila de análise do revisor.`
        : `Progresso: <strong>${uploadedReqCount}/2 obrigatórios enviados</strong> — falta enviar: <strong style="color:var(--amber);">${escapeHtml(missingNames.join(" e "))}</strong>.`;
    const noteHtml = v.reviewerNote
      ? `<div class="err" style="margin-top:4px;">Motivo: ${escapeHtml(v.reviewerNote)}</div>`
      : "";
    details.innerHTML =
      `<strong>Seu perfil ainda NÃO aparece para clientes.</strong> ${progressLine}${noteHtml}`;
    uploadWrap.classList.remove("hidden");
  }
}

export async function uploadKycDocument(kind) {
  const msg = document.getElementById("kycUploadMsg");
  const fileInput = document.getElementById(`kycFile_${kind}`);
  const file = fileInput && fileInput.files && fileInput.files[0];
  if (!file) {
    msg.innerHTML = `<span class="err">Selecione um arquivo PDF, JPG ou PNG neste campo primeiro.</span>`;
    return;
  }
  if (file.size > 5 * 1024 * 1024) {
    msg.innerHTML = `<span class="err">Arquivo maior que 5 MB.</span>`;
    return;
  }
  msg.textContent = "Enviando documento com segurança...";

  try {
    const dataBase64 = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error("Falha ao ler arquivo"));
      reader.readAsDataURL(file);
    });

    const res = await fetch("/api/me/verification/documents", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ kind, dataBase64 }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Falha no envio.")}</span>`;
      return;
    }
    fileInput.value = "";
    const fieldLabels = { plate: "placa", model: "modelo", year: "ano", color: "cor" };
    const autoFilled = Array.isArray(data.autoFilledVehicleFields)
      ? data.autoFilledVehicleFields.map((f) => fieldLabels[f] || f)
      : [];
    const autoFillNote =
      autoFilled.length > 0
        ? ` <strong>Preenchemos automaticamente pelo PDF da CDT:</strong> ${escapeHtml(autoFilled.join(", "))}!`
        : data.extractedMetadata?.detectedAny && kind === "cnh_ear"
          ? " Leitura automática da CNH Digital concluída!"
          : "";
    const missing = Array.isArray(data.missingRequiredKinds) ? data.missingRequiredKinds : [];
    if (missing.length > 0) {
      const faltam = missing.map((k) => (k === "cnh_ear" ? "CNH Digital com EAR" : "CRLV-e do Veículo"));
      msg.innerHTML = `<span class="ok">Documento enviado com segurança!${autoFillNote} Agora envie também: <strong>${escapeHtml(faltam.join(" e "))}</strong> para liberar a análise.</span>`;
    } else {
      msg.innerHTML = `<span class="ok">Documentação completa enviada!${autoFillNote} Status atualizado para: ${escapeHtml(data.verification.status)}.</span>`;
    }
    if (window.openrideToast) {
      window.openrideToast(
        autoFilled.length > 0
          ? `Documento salvo! Carro preenchido automaticamente (${autoFilled.join(", ")}).`
          : "Documento enviado com segurança!",
        "success",
      );
    }
    await loadDashboard();
  } catch (err) {
    msg.innerHTML = `<span class="err">${escapeHtml(err instanceof Error ? err.message : "Erro de rede ao enviar documento.")}</span>`;
  }
}
