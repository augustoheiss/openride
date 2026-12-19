function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function defaultExpiryDate() {
  const d = new Date();
  d.setUTCFullYear(d.getUTCFullYear() + 2);
  return d.toISOString().slice(0, 10);
}

function showLoggedOut() {
  document.getElementById("loginCard").classList.remove("hidden");
  document.getElementById("guideCard").classList.add("hidden");
  document.getElementById("queueCard").classList.add("hidden");
  document.getElementById("recommendationsCard").classList.add("hidden");
  document.getElementById("mapsGuardrailCard").classList.add("hidden");
  document.getElementById("logoutBtn").classList.add("hidden");
}

function showLoggedIn() {
  document.getElementById("loginCard").classList.add("hidden");
  document.getElementById("guideCard").classList.remove("hidden");
  document.getElementById("queueCard").classList.remove("hidden");
  document.getElementById("recommendationsCard").classList.remove("hidden");
  document.getElementById("mapsGuardrailCard").classList.remove("hidden");
  document.getElementById("logoutBtn").classList.remove("hidden");
}

async function loadQueue() {
  const res = await fetch("/api/admin/verifications", { credentials: "same-origin" });
  if (!res.ok) {
    showLoggedOut();
    return;
  }
  const data = await res.json();
  const el = document.getElementById("queueList");
  const queue = data.queue || [];

  if (queue.length === 0) {
    el.textContent = "Nenhum motorista cadastrado ainda.";
    return;
  }

  el.innerHTML = queue
    .map((item) => {
      const v = item.verification;
      const activeKinds = new Set((item.activeDocuments || []).map((d) => d.kind));
      const missing = Array.isArray(item.missingRequiredKinds) ? item.missingRequiredKinds : [];
      const hasCnh = activeKinds.has("cnh_ear");
      const hasCrlv = activeKinds.has("vehicle_crlv");
      const hasAppDoc = activeKinds.has("app_insurance");
      const docLabels = {
        cnh_ear: "CNH + EAR",
        vehicle_crlv: "CRLV-e (Veículo)",
        app_insurance: "Seguro APP",
      };
      const docsHtml =
        item.activeDocuments.length === 0
          ? `<span class="muted">${v.docsPurgedAtIso ? `Documentos já expurgados do disco em ${escapeHtml(v.docsPurgedAtIso)} (LGPD).` : "Nenhum documento no cofre."}</span>`
          : item.activeDocuments
              .map(
                (d) =>
                  `<a class="doc-link" target="_blank" rel="noopener" href="/api/admin/verifications/${encodeURIComponent(item.driverId)}/docs/${encodeURIComponent(d.docId)}">Abrir ${escapeHtml(docLabels[d.kind] || d.kind)} (${escapeHtml(d.mimeType)} · ${Math.max(1, Math.round(d.byteSize / 1024))} KB) ↗</a>`,
              )
              .join("");

      const vehicleParts = [
        item.vehicle?.model,
        item.vehicle?.year ? String(item.vehicle.year) : null,
        item.vehicle?.color,
        item.vehicle?.plate,
      ].filter(Boolean);
      const featuresTxt =
        Array.isArray(item.vehicle?.features) && item.vehicle.features.length > 0
          ? ` · Extras: ${item.vehicle.features.join(", ")}`
          : "";
      const vehicleLine = vehicleParts.length > 0
        ? `<div class="muted" style="margin-top:4px;font-size:0.84rem;">🚘 Veículo declarado: <strong>${escapeHtml(vehicleParts.join(" · "))}</strong>${escapeHtml(featuresTxt)}</div>`
        : `<div class="muted" style="margin-top:4px;font-size:0.82rem;">🚘 Veículo ainda não preenchido no cadastro (confira no CRLV-e).</div>`;

      const reqPills = v.status === "APPROVED"
        ? `<span class="pill APPROVED">✓ CNH+EAR &amp; CRLV-e validados</span>`
        : `<span class="pill ${hasCnh ? "APPROVED" : "REJECTED"}">${hasCnh ? "✓ CNH+EAR no cofre" : "✗ Falta CNH+EAR"}</span> ` +
          `<span class="pill ${hasCrlv ? "APPROVED" : "REJECTED"}">${hasCrlv ? "✓ CRLV-e no cofre" : "✗ Falta CRLV-e"}</span>` +
          (hasAppDoc ? ` <span class="pill APPROVED">✓ Seguro APP</span>` : "");

      const curExp = v.cnhExpiresAtIso ? v.cnhExpiresAtIso.slice(0, 10) : defaultExpiryDate();
      const curCrlvYear = v.crlvExerciseYear || new Date().getUTCFullYear();
      const curCrlvExp = v.crlvExpiresAtIso ? v.crlvExpiresAtIso.slice(0, 10) : "";
      const safeId = escapeHtml(item.driverId);
      const canApprove = missing.length === 0;

      return `
        <div class="driver-box" id="box-${safeId}">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <div>
              <strong>${escapeHtml(item.displayName)}</strong> (<code>${safeId}</code>)
              <div class="muted">${escapeHtml(item.city)} · ${escapeHtml(item.email)} · Agente A2A ativo: <strong>${item.agentActive ? "SIM" : "NÃO"}</strong></div>
              ${vehicleLine}
            </div>
            <span class="pill ${escapeHtml(v.status)}">${escapeHtml(v.status)}</span>
          </div>

          <div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap;">${reqPills}</div>
          <div style="margin-top:8px;">${docsHtml}</div>
          ${v.reviewerNote ? `<div class="muted" style="margin-top:6px;">Última observação: ${escapeHtml(v.reviewerNote)}</div>` : ""}

          <div class="grid-2" style="margin-top:10px;">
            <div>
              <label for="cat-${safeId}">Categoria CNH</label>
              <select id="cat-${safeId}">
                ${["A", "B", "C", "D", "E", "AB", "AC", "AD", "AE"]
                  .map((c) => `<option value="${c}" ${v.cnhCategory === c ? "selected" : ""}>Categoria ${c}</option>`)
                  .join("")}
              </select>
            </div>
            <div>
              <label for="exp-${safeId}">Validade da CNH (obrigatório)</label>
              <input id="exp-${safeId}" type="date" value="${escapeHtml(curExp)}" />
            </div>
          </div>

          <div class="grid-2" style="margin-top:8px;">
            <div>
              <label for="crlvYear-${safeId}">Ano exercício CRLV-e</label>
              <input id="crlvYear-${safeId}" type="number" min="2020" max="2035" value="${escapeHtml(curCrlvYear)}" />
            </div>
            <div>
              <label for="crlvExp-${safeId}">Validade CRLV-e (opcional — suspende auto se vencer)</label>
              <input id="crlvExp-${safeId}" type="date" value="${escapeHtml(curCrlvExp)}" />
            </div>
          </div>

          <label class="check-row">
            <input id="ear-${safeId}" type="checkbox" ${v.earConfirmed ? "checked" : ""} />
            <span><strong>EAR Confirmado (Obrigatório):</strong> conferi a CNH Digital válida (CDT/Vio) com observação Exerce Atividade Remunerada</span>
          </label>
          <label class="check-row">
            <input id="crlv-${safeId}" type="checkbox" ${v.crlvConfirmed ? "checked" : ""} />
            <span><strong>CRLV-e Confirmado (Obrigatório):</strong> conferi o licenciamento do veículo em dia (CDT/Vio)</span>
          </label>
          <label class="check-row">
            <input id="app-${safeId}" type="checkbox" ${v.appInsuranceConfirmed ? "checked" : ""} />
            <span>Seguro APP para passageiros conferido (opcional)</span>
          </label>

          <label for="note-${safeId}">Observação / motivo (obrigatório para rejeitar ou suspender)</label>
          <input id="note-${safeId}" placeholder="Ex.: CNH Digital com EAR e CRLV-e conferidos via App Vio SERPRO." />

          ${
            item.activeDocuments.length > 0
              ? `<div style="margin-top:10px;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:var(--bg);font-size:0.82rem;">
                  <strong style="display:block;margin-bottom:4px;">Rejeição parcial (opcional — só ao clicar em Rejeitar):</strong>
                  <span class="muted" style="display:block;margin-bottom:6px;">Marque apenas os documentos com problema para mantê-lo sem precisar reenviar o documento que já está correto. Se nada for marcado, todos os documentos são apagados na rejeição.</span>
                  <div style="display:flex;gap:14px;flex-wrap:wrap;">
                    ${hasCnh ? `<label class="check-row" style="margin:0;"><input id="rejectKind_cnh_ear-${safeId}" type="checkbox" /> <span>Rejeitar só CNH + EAR</span></label>` : ""}
                    ${hasCrlv ? `<label class="check-row" style="margin:0;"><input id="rejectKind_vehicle_crlv-${safeId}" type="checkbox" /> <span>Rejeitar só CRLV-e</span></label>` : ""}
                    ${hasAppDoc ? `<label class="check-row" style="margin:0;"><input id="rejectKind_app_insurance-${safeId}" type="checkbox" /> <span>Rejeitar só Seguro APP</span></label>` : ""}
                  </div>
                </div>`
              : ""
          }

          ${!canApprove && v.status !== "APPROVED" ? `<div class="muted" style="margin-top:8px;color:var(--amber);">⚠️ Aprovação bloqueada até o motorista enviar ambos os documentos obrigatórios (CNH+EAR e CRLV-e).</div>` : ""}

          <div class="action-row">
            <button type="button" class="green" data-action="decide" data-driver-id="${safeId}" data-decision="APPROVED" ${!canApprove && v.status !== "APPROVED" ? "disabled" : ""}>Aprovar &amp; Apagar Docs do Disco (LGPD)</button>
            <button type="button" class="danger" data-action="decide" data-driver-id="${safeId}" data-decision="REJECTED">Rejeitar</button>
            <button type="button" class="secondary" data-action="decide" data-driver-id="${safeId}" data-decision="SUSPENDED">Suspender</button>
          </div>
        </div>
      `;
    })
    .join("");
}

document.getElementById("queueList").addEventListener("click", (ev) => {
  const btn = ev.target instanceof Element ? ev.target.closest("button[data-action='decide']") : null;
  if (!btn) return;
  const driverId = btn.getAttribute("data-driver-id");
  const decision = btn.getAttribute("data-decision");
  if (driverId && decision) {
    submitDecision(driverId, decision);
  }
});

async function submitDecision(driverId, decision) {
  const msg = document.getElementById("queueMsg");
  const earConfirmed = document.getElementById(`ear-${driverId}`).checked;
  const crlvConfirmed = document.getElementById(`crlv-${driverId}`).checked;
  const appInsuranceConfirmed = document.getElementById(`app-${driverId}`).checked;
  const cnhCategory = document.getElementById(`cat-${driverId}`).value;
  const expDate = document.getElementById(`exp-${driverId}`).value;
  const cnhExpiresAtIso = expDate ? `${expDate}T23:59:59Z` : undefined;
  const rawCrlvYear = document.getElementById(`crlvYear-${driverId}`).value.trim();
  const crlvExerciseYear = rawCrlvYear ? Number(rawCrlvYear) : undefined;
  const crlvExpDate = document.getElementById(`crlvExp-${driverId}`).value;
  const crlvExpiresAtIso = crlvExpDate ? `${crlvExpDate}T23:59:59Z` : undefined;
  const reviewerNote = document.getElementById(`note-${driverId}`).value.trim();
  const rejectedKinds = [];
  if (decision === "REJECTED") {
    for (const kind of ["cnh_ear", "vehicle_crlv", "app_insurance"]) {
      if (document.getElementById(`rejectKind_${kind}-${driverId}`)?.checked) {
        rejectedKinds.push(kind);
      }
    }
  }

  msg.className = "muted";
  msg.textContent = "Processando decisão e executando expurgo LGPD...";

  const res = await fetch(`/api/admin/verifications/${encodeURIComponent(driverId)}/decision`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      decision,
      earConfirmed,
      crlvConfirmed,
      appInsuranceConfirmed,
      cnhCategory,
      cnhExpiresAtIso,
      crlvExerciseYear,
      crlvExpiresAtIso,
      verificationMethod: "cdt_vio_manual",
      reviewerNote: reviewerNote || undefined,
      rejectedKinds: rejectedKinds.length > 0 ? rejectedKinds : undefined,
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.className = "err";
    msg.textContent = data.error || `Falha (HTTP ${res.status})`;
    return;
  }
  msg.className = "ok";
  const partialInfo =
    Array.isArray(data.partialRejectedKinds) && data.partialRejectedKinds.length > 0
      ? ` (rejeição parcial: ${data.partialRejectedKinds.join(", ")}; demais documentos mantidos no cofre)`
      : "";
  msg.textContent = `Decisão '${decision}' aplicada para ${driverId}! ${data.purgedDocumentsCount} documento(s) apagados do disco (LGPD)${partialInfo}.`;
  if (window.openrideToast) window.openrideToast(`Decisão '${decision}' registrada!`, "success");
  await loadQueue();
}

async function loadRecommendationsQueue() {
  const el = document.getElementById("recQueueList");
  const res = await fetch("/api/admin/recommendations", { credentials: "same-origin" });
  if (!res.ok) return;
  const data = await res.json();
  const items = data.recommendations || [];
  if (items.length === 0) {
    el.textContent = "Nenhuma recomendação enviada ainda.";
    return;
  }
  el.innerHTML = items
    .map((rec) => {
      const safeRecId = escapeHtml(rec.recId);
      const stars = "★".repeat(Math.max(1, Math.min(5, Number(rec.rating) || 5)));
      const dirLabel =
        rec.authorRole === "passenger" ? "Passageiro → Motorista" : "Motorista → Passageiro";
      return `
        <div class="driver-box">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <div>
              <strong>${escapeHtml(dirLabel)}</strong> · <span style="color:var(--amber);">${escapeHtml(stars)} (${rec.rating}/5)</span>
              <div class="muted" style="font-size:0.8rem;">Reserva <code>${escapeHtml(rec.bookingId)}</code> · Motorista <code>${escapeHtml(rec.driverId)}</code> · ${escapeHtml(new Date(rec.createdAtIso).toLocaleString("pt-BR"))}</div>
            </div>
            <span class="pill ${escapeHtml(rec.status)}">${escapeHtml(rec.status)}</span>
          </div>
          <p style="margin:10px 0 8px;padding:10px 12px;border-radius:8px;background:var(--bg);border:1px solid var(--border);">${escapeHtml(rec.comment)}</p>
          ${rec.moderatorNote ? `<div class="muted" style="font-size:0.8rem;">Nota moderação: ${escapeHtml(rec.moderatorNote)}</div>` : ""}
          <div class="action-row">
            <button type="button" class="green small" data-rec-action="APPROVED" data-rec-id="${safeRecId}" ${rec.status === "APPROVED" ? "disabled" : ""}>✓ Aprovar (Publicar Anônima)</button>
            <button type="button" class="danger small" data-rec-action="REJECTED" data-rec-id="${safeRecId}" ${rec.status === "REJECTED" ? "disabled" : ""}>✕ Recusar</button>
          </div>
        </div>
      `;
    })
    .join("");
}

document.getElementById("recQueueList").addEventListener("click", async (ev) => {
  const btn = ev.target instanceof Element ? ev.target.closest("button[data-rec-action]") : null;
  if (!btn) return;
  const recId = btn.getAttribute("data-rec-id");
  const decision = btn.getAttribute("data-rec-action");
  if (!recId || !decision) return;
  const msg = document.getElementById("recQueueMsg");
  msg.className = "muted";
  msg.textContent = "Aplicando moderação...";
  const res = await fetch(`/api/admin/recommendations/${encodeURIComponent(recId)}/decision`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.className = "err";
    msg.textContent = data.error || "Falha ao moderar recomendação.";
    return;
  }
  msg.className = "ok";
  msg.textContent = `Recomendação ${decision === "APPROVED" ? "aprovada e publicada anonimamente" : "recusada"}!`;
  if (window.openrideToast) window.openrideToast("Moderação aplicada!", "success");
  await loadRecommendationsQueue();
});

function mapsStatusBadge(effectiveState) {
  if (effectiveState === "ACTIVE") return `<span class="pill APPROVED">ATIVO (GRÁTIS)</span>`;
  if (effectiveState === "UNCONFIGURED") return `<span class="pill">SEM CHAVE (OK)</span>`;
  if (effectiveState === "GLOBAL_FREE_ONLY") return `<span class="pill PENDING_REVIEW">MODO FREE GLOBAL</span>`;
  if (effectiveState === "PAUSED_MANUAL") return `<span class="pill PENDING_REVIEW">PAUSADO</span>`;
  if (effectiveState === "LOCKED_QUOTA") return `<span class="pill REJECTED">BLOQUEADO · COTA 100%</span>`;
  return `<span class="pill REJECTED">BLOQUEADO · API/PLANO</span>`;
}

function renderMapsGuardrailSnapshot(snap) {
  const banner = document.getElementById("mapsGuardrailBanner");
  const listEl = document.getElementById("mapsProvidersList");
  const eventsEl = document.getElementById("mapsEventsList");
  if (!snap || !banner || !listEl) return;

  const isFreeOnly = Boolean(snap.policy?.globalFreeOnlyMode);
  const cache = snap.cacheStats || {};
  banner.innerHTML = `
    <div class="driver-box" style="margin-bottom:0;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
      <div style="font-size:0.84rem;">
        <strong>Política Zero-Cartão Ativa:</strong> Google Maps desativado · Trava de aprovação explícita: <strong>${snap.policy?.requireExplicitAdminUnlock ? "LIGADA" : "AUTO-RESET"}</strong><br/>
        <span class="muted">Cache SQLite persistente: <strong>${cache.geocodeEntries || 0}</strong> endereços (${cache.totalGeocodeHits || 0} hits) · <strong>${cache.routeEntries || 0}</strong> rotas (${cache.totalRouteHits || 0} hits)</span>
      </div>
      <button type="button" class="${isFreeOnly ? "green" : "danger"} small" id="toggleGlobalFreeMapsBtn" data-next-free="${isFreeOnly ? "false" : "true"}">
        ${isFreeOnly ? "▶️ Sair do Modo 100% Free Global" : "🛑 Forçar Modo 100% Gratuito Agora"}
      </button>
    </div>
  `;

  const providers = Array.isArray(snap.providers) ? snap.providers : [];
  listEl.innerHTML =
    providers
      .map((p) => {
        const safeId = escapeHtml(p.provider);
        const isLocked = p.status !== "ACTIVE";
        return `
          <div class="driver-box">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
              <div>
                <strong>${p.rank}º · ${escapeHtml(p.displayName)}</strong>
                <span class="pill" style="margin-left:6px;font-size:0.7rem;">Sem Cartão</span>
                <div class="muted" style="font-size:0.8rem;">${escapeHtml(p.freeTierSummary)}</div>
                <div class="muted" style="font-size:0.78rem;">${escapeHtml(p.termsNote)}</div>
              </div>
              ${mapsStatusBadge(p.effectiveState)}
            </div>
            <div style="display:flex;gap:14px;flex-wrap:wrap;margin-top:8px;font-size:0.83rem;">
              <span>Hoje: <strong>${p.dailyUsed} / ${p.dailyCap}</strong></span>
              <span>Mês: <strong>${p.monthlyUsed} / ${p.monthlyCap}</strong></span>
              <span>Cache hits hoje: <strong>${p.cacheHitsToday}</strong></span>
              <span>Chave configurada: <strong>${p.configured ? "SIM" : "NÃO"}</strong></span>
            </div>
            ${
              p.lockedReason
                ? `<div class="err" style="margin-top:8px;padding:8px 10px;border-radius:8px;background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.35);font-size:0.82rem;"><strong>Motivo do bloqueio:</strong> ${escapeHtml(p.lockedReason)}</div>`
                : ""
            }
            <div class="grid-2" style="margin-top:10px;">
              <div>
                <label for="capDay-${safeId}">Teto diário gratuito (req/dia)</label>
                <input id="capDay-${safeId}" type="number" min="1" max="500000" value="${escapeHtml(p.dailyCap)}" />
              </div>
              <div>
                <label for="capMonth-${safeId}">Teto mensal gratuito (req/mês)</label>
                <input id="capMonth-${safeId}" type="number" min="1" max="5000000" value="${escapeHtml(p.monthlyCap)}" />
              </div>
            </div>
            <label class="check-row" style="margin-top:8px;">
              <input id="confirmPerm-${safeId}" type="checkbox" />
              <span style="font-size:0.8rem;"><strong>Permissão explícita:</strong> confirmei que ${escapeHtml(p.displayName)} continua no plano gratuito (sem cobrança) e autorizo operar dentro dos tetos acima.</span>
            </label>
            <div class="action-row" style="margin-top:8px;">
              <button type="button" class="green small" data-maps-action="approve" data-maps-provider="${safeId}">🔓 ${isLocked ? "Autorizar e Desbloquear" : "Salvar Tetos / Reautorizar"}</button>
              <button type="button" class="danger small" data-maps-action="pause" data-maps-provider="${safeId}" ${p.status === "PAUSED_MANUAL" ? "disabled" : ""}>⏸️ Pausar (Cair p/ Próximo / Free)</button>
            </div>
          </div>
        `;
      })
      .join("") +
    `
      <div class="driver-box" style="border-color:rgba(16,185,129,0.4);">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
          <div>
            <strong>4º · OSM + ViaCEP + Photon + Nominatim + OSRM (Fallback Nativo)</strong>
            <div class="muted" style="font-size:0.8rem;">100% gratuito, sem chave, sem cartão e sempre ativo automaticamente se qualquer provedor acima pausar, atingir a cota ou mudar de plano.</div>
          </div>
          <span class="pill APPROVED">SEMPRE ATIVO</span>
        </div>
      </div>
    `;

  const events = Array.isArray(snap.recentEvents) ? snap.recentEvents : [];
  if (eventsEl) {
    eventsEl.innerHTML =
      events.length === 0
        ? "Nenhum evento de bloqueio ou alerta registrado ainda."
        : events
            .slice(0, 12)
            .map(
              (ev) =>
                `<div style="padding:6px 0;border-bottom:1px solid var(--border);"><strong>[${escapeHtml(ev.eventType)}]</strong> <code>${escapeHtml(ev.provider)}</code> · ${escapeHtml(new Date(ev.createdAtIso).toLocaleString("pt-BR"))}<br/>${escapeHtml(ev.reason)}</div>`,
            )
            .join("");
  }
}

async function loadMapsGuardrail() {
  const res = await fetch("/api/admin/maps/status", { credentials: "same-origin" });
  if (!res.ok) return;
  const snap = await res.json();
  renderMapsGuardrailSnapshot(snap);
}

async function clearMapsCache() {
  const msg = document.getElementById("mapsGuardrailMsg");
  msg.className = "muted";
  msg.textContent = "Limpando cache SQLite de mapas...";
  const res = await fetch("/api/admin/maps/cache/clear", {
    method: "POST",
    credentials: "same-origin",
  });
  const data = await res.json();
  if (!res.ok) {
    msg.className = "err";
    msg.textContent = data.error || "Falha ao limpar cache.";
    return;
  }
  msg.className = "ok";
  msg.textContent = `Cache limpo: ${data.cleared?.clearedGeocode || 0} endereços e ${data.cleared?.clearedRoutes || 0} rotas removidos.`;
  renderMapsGuardrailSnapshot(data.snapshot);
}

document.getElementById("mapsGuardrailBanner").addEventListener("click", async (ev) => {
  const btn = ev.target instanceof Element ? ev.target.closest("#toggleGlobalFreeMapsBtn") : null;
  if (!btn) return;
  const nextFree = btn.getAttribute("data-next-free") === "true";
  const msg = document.getElementById("mapsGuardrailMsg");
  msg.className = "muted";
  msg.textContent = "Atualizando modo do guardrail...";
  const res = await fetch("/api/admin/maps/mode", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ freeOnlyMode: nextFree }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.className = "err";
    msg.textContent = data.error || "Falha ao alternar modo.";
    return;
  }
  msg.className = "ok";
  msg.textContent = nextFree
    ? "Modo 100% Gratuito Global ATIVADO — todas as buscas vão direto para OSM/ViaCEP/Photon/OSRM."
    : "Cascata sem-cartão liberada sob guardrail rígido.";
  renderMapsGuardrailSnapshot(data.snapshot);
});

document.getElementById("mapsProvidersList").addEventListener("click", async (ev) => {
  const btn = ev.target instanceof Element ? ev.target.closest("button[data-maps-action]") : null;
  if (!btn) return;
  const action = btn.getAttribute("data-maps-action");
  const provider = btn.getAttribute("data-maps-provider");
  if (!action || !provider) return;
  const msg = document.getElementById("mapsGuardrailMsg");

  if (action === "approve") {
    const confirmed = document.getElementById(`confirmPerm-${provider}`)?.checked === true;
    if (!confirmed) {
      msg.className = "err";
      msg.textContent = "Marque a caixa de permissão explícita antes de autorizar/desbloquear este provedor.";
      return;
    }
    const dailyCap = Number(document.getElementById(`capDay-${provider}`)?.value || 0);
    const monthlyCap = Number(document.getElementById(`capMonth-${provider}`)?.value || 0);
    msg.className = "muted";
    msg.textContent = `Autorizando ${provider}...`;
    const res = await fetch(`/api/admin/maps/providers/${encodeURIComponent(provider)}/approve`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        confirmExplicitPermission: true,
        dailyCap: dailyCap > 0 ? dailyCap : undefined,
        monthlyCap: monthlyCap > 0 ? monthlyCap : undefined,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      msg.className = "err";
      msg.textContent = data.error || "Falha ao autorizar provedor.";
      return;
    }
    msg.className = "ok";
    msg.textContent = `Provedor '${provider}' autorizado e ativo dentro dos novos tetos gratuitos!`;
    renderMapsGuardrailSnapshot(data.snapshot);
    return;
  }

  if (action === "pause") {
    msg.className = "muted";
    msg.textContent = `Pausando ${provider}...`;
    const res = await fetch(`/api/admin/maps/providers/${encodeURIComponent(provider)}/pause`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "Pausado manualmente pelo admin no painel." }),
    });
    const data = await res.json();
    if (!res.ok) {
      msg.className = "err";
      msg.textContent = data.error || "Falha ao pausar provedor.";
      return;
    }
    msg.className = "ok";
    msg.textContent = `Provedor '${provider}' pausado! O site segue usando o próximo provedor / modo gratuito sem erros.`;
    renderMapsGuardrailSnapshot(data.snapshot);
  }
});

document.getElementById("reviewerLoginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("loginMsg");
  msg.textContent = "Autenticando revisor...";
  const res = await fetch("/api/admin/auth/login", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: document.getElementById("revPassword").value }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Senha inválida.")}</span>`;
    return;
  }
  document.getElementById("revPassword").value = "";
  msg.textContent = "";
  showLoggedIn();
  await Promise.all([loadQueue(), loadRecommendationsQueue(), loadMapsGuardrail()]);
});

async function reviewerLogout() {
  await fetch("/api/admin/auth/logout", { method: "POST", credentials: "same-origin" });
  showLoggedOut();
}

document.getElementById("logoutBtn")?.addEventListener("click", () => { void reviewerLogout(); });
document.getElementById("refreshQueueBtn")?.addEventListener("click", () => { void loadQueue(); });
document.getElementById("refreshRecommendationsBtn")?.addEventListener("click", () => { void loadRecommendationsQueue(); });
document.getElementById("refreshMapsGuardrailBtn")?.addEventListener("click", () => { void loadMapsGuardrail(); });
document.getElementById("clearMapsCacheBtn")?.addEventListener("click", () => { void clearMapsCache(); });

async function bootstrap() {
  const res = await fetch("/api/admin/auth/me", { credentials: "same-origin" });
  if (res.ok) {
    showLoggedIn();
    await Promise.all([loadQueue(), loadRecommendationsQueue(), loadMapsGuardrail()]);
  } else {
    showLoggedOut();
  }
}

bootstrap();
