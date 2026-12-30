import { escapeHtml, formatCents, runLockedAction, state } from "./state.js";
import { showLoggedIn, showLoggedOut } from "./main.js";
import { stopDriverLiveGps } from "./gps-push.js";
import { loadOpenRequests } from "./rides-chat.js";
import { renderWalletPrivacyBanner, waitForLocalWallet } from "./wallet.js";

let watchCenterSearchResults = [];

export async function loadPeers() {
  if (state.authMode !== "cookie") return;
  const res = await fetch("/api/me/peers", { credentials: "same-origin" });
  if (!res.ok) return;
  const data = await res.json();
  state.trustedPeers = Array.isArray(data.trustedPeers) ? data.trustedPeers : [];

  const peersEl = document.getElementById("peersList");
  const peersDot = document.getElementById("netDotPeers");
  if (peersDot) {
    const hasPeers = state.trustedPeers.length > 0 || (state.partnerContacts || []).length > 0;
    peersDot.classList.toggle("is-ok", hasPeers);
    peersDot.classList.remove("is-warn");
  }
  if (state.trustedPeers.length === 0) {
    peersEl.textContent = "Nenhum colega de handoff cadastrado ainda.";
  } else {
    peersEl.innerHTML = state.trustedPeers
      .map(
        (p) => `
        <div class="slot">
          <div><strong>${escapeHtml(p.displayName)}</strong> (<code>${escapeHtml(p.agentId)}</code>) · Crédito indicação: R$ ${formatCents(p.referralCreditCents)}</div>
          <button type="button" class="danger small" data-peer-action="remove" data-peer-id="${escapeHtml(p.agentId)}">Remover</button>
        </div>`,
      )
      .join("");
  }

  const sel = document.getElementById("peerDirectorySelect");
  sel.innerHTML = "";
  const candidates = data.availablePeers || [];
  if (candidates.length === 0) {
    sel.add(new Option("-- Nenhum outro prestador disponível nesta rede --", ""));
  } else {
    sel.add(new Option("-- Selecione um parceiro da rede --", ""));
    for (const c of candidates) {
      const roleLabel = c.jobTitle || c.vehicleClass || "";
      const matchPrefix = c.sameCategory ? "★ " : "";
      sel.add(
        new Option(`${matchPrefix}${c.displayName} (${c.city}/${c.state} · ${roleLabel})`, c.driverId),
      );
    }
  }
}

export function renderPartnerContacts(contacts) {
  state.partnerContacts = Array.isArray(contacts) ? contacts : [];
  const listEl = document.getElementById("partnerContactsList");
  const peersDot = document.getElementById("netDotPeers");
  if (peersDot) {
    const hasAny = (state.trustedPeers || []).length > 0 || state.partnerContacts.length > 0;
    peersDot.classList.toggle("is-ok", hasAny);
  }
  if (!listEl) return;
  if (state.partnerContacts.length === 0) {
    listEl.textContent = "Nenhum contato parceiro salvo no seu cofre privado ainda.";
    return;
  }
  listEl.innerHTML = state.partnerContacts
    .map((c) => {
      const catBadge = c.category
        ? ` <span class="pill" style="font-size:0.7rem;">${escapeHtml(c.category)}</span>`
        : "";
      const notesTxt = c.notes ? `<div class="muted" style="font-size:0.78rem;">${escapeHtml(c.notes)}</div>` : "";
      return `
        <div class="slot">
          <div>
            <strong>${escapeHtml(c.displayName)}</strong>${catBadge} · <code>${escapeHtml(c.phoneMasked || c.phoneE164)}</code>
            ${notesTxt}
          </div>
          <button type="button" class="danger small" data-partner-contact-action="delete" data-contact-id="${escapeHtml(c.contactId)}">Remover</button>
        </div>`;
    })
    .join("");
}

export async function loadPartnerContacts() {
  if (state.authMode !== "cookie") return;
  try {
    const res = await fetch("/api/me/partner-contacts", { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    renderPartnerContacts(data.contacts || []);
  } catch {
    // ignore transient error
  }
}

export async function addPartnerContact() {
  const msg = document.getElementById("partnerContactMsg");
  const nameEl = document.getElementById("partnerContactName");
  const phoneEl = document.getElementById("partnerContactPhone");
  const catEl = document.getElementById("partnerContactCategory");
  const notesEl = document.getElementById("partnerContactNotes");
  const displayName = (nameEl?.value || "").trim();
  const phone = (phoneEl?.value || "").trim();
  const category = (catEl?.value || "").trim();
  const notes = (notesEl?.value || "").trim();
  if (displayName.length < 2 || !phone) {
    if (msg) msg.innerHTML = `<span class="err">Informe o nome do parceiro e um telefone/WhatsApp com DDD.</span>`;
    return;
  }
  if (msg) msg.textContent = "Cifrando e salvando contato parceiro...";
  try {
    const res = await fetch("/api/me/partner-contacts", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ displayName, phone, category: category || undefined, notes: notes || undefined }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (msg) msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível salvar contato.")}</span>`;
      return;
    }
    if (nameEl) nameEl.value = "";
    if (phoneEl) phoneEl.value = "";
    if (catEl) catEl.value = "";
    if (notesEl) notesEl.value = "";
    if (msg) msg.innerHTML = `<span class="ok">Contato salvo com criptografia AES-256-GCM na sua conta!</span>`;
    if (window.openrideToast) window.openrideToast("Contato parceiro salvo!", "success");
    await loadPartnerContacts();
  } catch {
    if (msg) msg.innerHTML = `<span class="err">Erro de rede ao salvar contato parceiro.</span>`;
  }
}

export async function deletePartnerContact(contactId) {
  const msg = document.getElementById("partnerContactMsg");
  const res = await fetch(`/api/me/partner-contacts/${encodeURIComponent(contactId)}`, {
    method: "DELETE",
    credentials: "same-origin",
  });
  if (res.ok) {
    if (msg) msg.innerHTML = `<span class="ok">Contato removido da sua agenda privada.</span>`;
    await loadPartnerContacts();
  }
}

export async function addTrustedPeer() {
  const msg = document.getElementById("peerMsg");
  const driverId = document.getElementById("peerDirectorySelect").value.trim();
  const url = document.getElementById("peerUrlInput").value.trim();
  const creditCents = Math.round(Number(document.getElementById("peerCreditInput").value || 0) * 100);
  msg.textContent = "Verificando motorista parceiro...";

  const res = await fetch("/api/me/peers", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      driverId: driverId || undefined,
      url: url || undefined,
      referralCreditCents: creditCents,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (res.ok) {
    document.getElementById("peerUrlInput").value = "";
    msg.innerHTML = `<span class="ok">Motorista parceiro adicionado à sua lista de confiança!</span>`;
    await loadPeers();
  } else {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível adicionar colega.")}</span>`;
  }
}

export async function removeTrustedPeer(peerAgentId) {
  const res = await fetch(`/api/me/peers/${encodeURIComponent(peerAgentId)}`, {
    method: "DELETE",
    credentials: "same-origin",
  });
  if (res.ok) {
    document.getElementById("peerMsg").innerHTML = `<span class="ok">Colega removido do handoff.</span>`;
    await loadPeers();
  }
}

export function renderGoogleLinkStatus(linked) {
  state.lastGoogleLinkedState = Boolean(linked);
  const row = document.getElementById("googleLinkRow");
  const txt = document.getElementById("googleLinkStatusText");
  const btn = document.getElementById("googleLinkActionBtn");
  const unlinkBtn = document.getElementById("googleUnlinkActionBtn");
  if (!row) return;
  row.classList.toggle("hidden", !state.driverGoogleOAuthEnabled);
  if (txt) {
    txt.textContent = state.lastGoogleLinkedState
      ? "🔑 Login com Google vinculado a esta conta."
      : "Login com Google ainda não vinculado (vincule explicitamente com confirmação de senha).";
  }
  if (btn) {
    btn.classList.toggle("hidden", state.lastGoogleLinkedState);
  }
  if (unlinkBtn) {
    unlinkBtn.classList.toggle("hidden", !state.lastGoogleLinkedState);
  }
}

export async function startDriverGoogleLink() {
  const msg = document.getElementById("twofaCardMsg");
  const currentPassword = window.openridePromptModal
    ? await window.openridePromptModal({
        title: "Confirmar vinculação de conta Google",
        message: "Por segurança (step-up auth), digite sua senha atual antes de vincular sua conta Google.",
        inputLabel: "Senha atual",
        inputType: "password",
        placeholder: "Sua senha atual",
        confirmLabel: "Continuar",
        cancelLabel: "Cancelar",
        minLength: 4,
      })
    : window.prompt("Digite sua senha atual para vincular sua conta Google:");
  if (!currentPassword) return;

  let totpCode = "";
  const sendIntent = async () =>
    fetch("/api/me/google-link/intent", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ currentPassword, totpCode: totpCode || undefined }),
    });

  let res = await sendIntent();
  let data = await res.json().catch(() => ({}));
  if (res.status === 403 && data.code === "TWO_FACTOR_STEP_UP_REQUIRED") {
    totpCode =
      (window.openridePromptModal
        ? await window.openridePromptModal({
            title: "Código 2FA (Autenticador)",
            message: "Digite o código de 6 dígitos do seu aplicativo autenticador (TOTP).",
            inputLabel: "Código 2FA",
            inputType: "text",
            placeholder: "000000",
            confirmLabel: "Confirmar",
            cancelLabel: "Cancelar",
            minLength: 6,
          })
        : window.prompt("Digite o código 2FA (6 dígitos):")) || "";
    if (!totpCode.trim()) return;
    res = await sendIntent();
    data = await res.json().catch(() => ({}));
  }

  if (!res.ok || !data.startUrl) {
    if (msg) msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível iniciar a vinculação Google.")}</span>`;
    return;
  }
  location.href = data.startUrl;
}

export async function unlinkDriverGoogle() {
  const msg = document.getElementById("twofaCardMsg");
  const currentPassword = window.openridePromptModal
    ? await window.openridePromptModal({
        title: "Desvincular conta Google",
        message: "Digite sua senha atual para desvincular o login com Google desta conta.",
        inputLabel: "Senha atual",
        inputType: "password",
        placeholder: "Sua senha atual",
        confirmLabel: "Desvincular",
        cancelLabel: "Cancelar",
        danger: true,
        minLength: 4,
      })
    : window.prompt("Digite sua senha atual para desvincular sua conta Google:");
  if (!currentPassword) return;

  let totpCode = "";
  const sendUnlink = async () =>
    fetch("/api/me/google-link", {
      method: "DELETE",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ currentPassword, totpCode: totpCode || undefined }),
    });

  let res = await sendUnlink();
  let data = await res.json().catch(() => ({}));
  if (res.status === 403 && data.code === "TWO_FACTOR_STEP_UP_REQUIRED") {
    totpCode =
      (window.openridePromptModal
        ? await window.openridePromptModal({
            title: "Código 2FA (Autenticador)",
            message: "Digite o código de 6 dígitos do seu aplicativo autenticador (TOTP).",
            inputLabel: "Código 2FA",
            inputType: "text",
            placeholder: "000000",
            confirmLabel: "Desvincular",
            cancelLabel: "Cancelar",
            danger: true,
            minLength: 6,
          })
        : window.prompt("Digite o código 2FA (6 dígitos):")) || "";
    if (!totpCode.trim()) return;
    res = await sendUnlink();
    data = await res.json().catch(() => ({}));
  }

  if (!res.ok) {
    if (msg) msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível desvincular conta Google.")}</span>`;
    return;
  }
  renderGoogleLinkStatus(false);
  if (msg) msg.innerHTML = `<span class="ok">${escapeHtml(data.message || "Conta Google desvinculada.")}</span>`;
  if (window.openrideToast) window.openrideToast("Conta Google desvinculada!", "success");
}

export function renderDriverGoogleDriveStatus(connected) {
  state.lastGoogleDriveConnected = Boolean(connected);
  const row = document.getElementById("driverDriveRow");
  const txt = document.getElementById("driverDriveStatusText");
  const connBtn = document.getElementById("driverDriveConnectBtn");
  const discBtn = document.getElementById("driverDriveDisconnectBtn");
  if (!row) return;
  row.classList.toggle("hidden", !state.driverGoogleOAuthEnabled);
  if (txt) {
    txt.textContent = state.lastGoogleDriveConnected
      ? "☁️ Google Drive conectado — pasta exclusiva 'OpenRide Segurança' pronta para backup de gravações."
      : "☁️ Google Drive (Gravações de Segurança): desconectado.";
  }
  if (connBtn) connBtn.classList.toggle("hidden", state.lastGoogleDriveConnected);
  if (discBtn) discBtn.classList.toggle("hidden", !state.lastGoogleDriveConnected);
}

export async function disconnectDriverGoogleDrive() {
  const res = await fetch("/api/me/drive/disconnect", {
    method: "POST",
    credentials: "same-origin",
  });
  if (res.ok) {
    renderDriverGoogleDriveStatus(false);
    if (window.openrideToast) window.openrideToast("Google Drive desconectado.", "success");
  }
}

export async function loadDashboard() {
  if (state.authMode === "cookie") {
    const res = await fetch("/api/me/dashboard", { credentials: "same-origin" });
    if (!res.ok) {
      state.authMode = "none";
      showLoggedOut("real");
      return;
    }
    const data = await res.json();
    showLoggedIn(data);
    return;
  }

  if (state.authMode === "legacy-token" && state.legacyToken) {
    const targetId = state.activeDriverId || "driver-alfa";
    const res = await fetch(`/api/driver/${encodeURIComponent(targetId)}/dashboard`, {
      headers: { Authorization: `Bearer ${state.legacyToken}` },
    });
    if (!res.ok) {
      sessionStorage.removeItem("openride_admin_token");
      state.legacyToken = "";
      state.authMode = "none";
      document.getElementById("authMsg").innerHTML = `<span class="err">Token inválido (HTTP ${res.status}).</span>`;
      showLoggedOut("demo");
      return;
    }
    const data = await res.json();
    showLoggedIn(data);
  }
}

export function cancelTwoFaLogin() {
  state.pendingTwoFaChallengeId = null;
  document.getElementById("twofaLoginForm").classList.add("hidden");
  document.getElementById("loginForm").classList.remove("hidden");
  document.getElementById("twofaCodeInput").value = "";
}

export async function logout() {
  if (state.driverGpsWatchId !== null || state.driverIsOnline) {
    await stopDriverLiveGps();
  }
  let pushEndpoint = "";
  try {
    if ("serviceWorker" in navigator) {
      const reg = await navigator.serviceWorker.getRegistration("/sw.js").catch(() => null);
      const sub = reg ? await reg.pushManager.getSubscription().catch(() => null) : null;
      if (sub) {
        pushEndpoint = sub.endpoint || "";
        await sub.unsubscribe().catch(() => {});
      }
    }
  } catch {
    // ignore
  }
  if (state.authMode === "cookie") {
    await fetch("/api/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(pushEndpoint ? { pushEndpoint } : {}),
    }).catch(() => {});
  }
  try {
    localStorage.removeItem("openride_last_driver_v1");
  } catch {
    // ignore
  }
  try {
    if (typeof window.openrideWipeSafetyLocalCache === "function") {
      await window.openrideWipeSafetyLocalCache();
    }
  } catch {
    // ignore
  }
  sessionStorage.removeItem("openride_admin_token");
  state.legacyToken = "";
  state.authMode = "none";
  const meRes = await fetch("/api/auth/me", { credentials: "same-origin" }).catch(() => null);
  const me = meRes ? await meRes.json().catch(() => ({ mode: "real" })) : { mode: "real" };
  showLoggedOut(me.mode || "real");
}

export async function loadDriverVehicleCatalogOnce(selectedFeatures) {
  if (state.vehicleCatalogLoaded) return;
  state.vehicleCatalogLoaded = true;
  try {
    const res = await fetch("/api/public/vehicle-catalog");
    if (!res.ok) return;
    const data = await res.json();
    const dl = document.getElementById("driverVehicleCatalogDatalist");
    if (dl && Array.isArray(data.models)) {
      dl.innerHTML = data.models
        .map((m) => `<option value="${escapeHtml(m.displayName)}"></option>`)
        .join("");
    }
    const grid = document.getElementById("meVehicleFeaturesGrid");
    const selSet = new Set(selectedFeatures || []);
    if (grid && Array.isArray(data.features)) {
      grid.innerHTML = data.features
        .map(
          (f) => `<label class="feature-check" title="${escapeHtml(f.description || "")}">
            <input type="checkbox" name="meVehicleFeature" value="${escapeHtml(f.code)}" ${selSet.has(f.code) ? "checked" : ""} />
            <span>${escapeHtml(f.label)}</span>
          </label>`,
        )
        .join("");
    }
  } catch {
    state.vehicleCatalogLoaded = false;
  }
}

export function renderAvatarAndPrivacy(data) {
  const img = document.getElementById("meAvatarPreview");
  const delBtn = document.getElementById("deleteAvatarBtn");
  const pubCheck = document.getElementById("showAvatarPubliclyCheck");
  const liveMapCheck = document.getElementById("showLiveOnPublicMapCheck");
  if (img && delBtn) {
    if (data.hasAvatar && data.avatarUrl) {
      img.src = `${data.avatarUrl}?v=${Date.now()}`;
      img.classList.remove("hidden");
      delBtn.classList.remove("hidden");
    } else {
      img.classList.add("hidden");
      delBtn.classList.add("hidden");
    }
  }
  if (pubCheck && data.profilePrivacy) {
    pubCheck.checked = Boolean(data.profilePrivacy.showAvatarPublicly);
  }
  if (liveMapCheck && data.profilePrivacy) {
    liveMapCheck.checked = data.profilePrivacy.showLiveOnPublicMap !== false;
  }
}

export async function uploadDriverAvatar() {
  const fileEl = document.getElementById("meAvatarFile");
  const msg = document.getElementById("avatarPrivacyMsg");
  const file = fileEl?.files?.[0];
  if (!file) {
    msg.innerHTML = `<span class="err">Selecione uma imagem JPEG, PNG ou WebP (máx. 2 MB).</span>`;
    return;
  }
  if (file.size > 2 * 1024 * 1024) {
    msg.innerHTML = `<span class="err">Imagem maior que 2 MB.</span>`;
    return;
  }
  msg.textContent = "Removendo metadados EXIF/GPS e salvando foto...";
  try {
    const dataBase64 = await new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result || ""));
      r.onerror = () => reject(new Error("Erro ao ler imagem."));
      r.readAsDataURL(file);
    });
    const res = await fetch("/api/me/avatar", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ dataBase64 }),
    });
    const data = await res.json();
    if (!res.ok) {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Erro ao salvar foto.")}</span>`;
      return;
    }
    fileEl.value = "";
    msg.innerHTML = `<span class="ok">Foto de perfil salva com metadados EXIF removidos (LGPD)!</span>`;
    if (window.openrideToast) window.openrideToast("Foto de perfil atualizada!", "success");
    await loadDashboard();
  } catch (err) {
    msg.innerHTML = `<span class="err">${escapeHtml(err instanceof Error ? err.message : "Erro ao enviar foto.")}</span>`;
  }
}

export async function deleteDriverAvatar() {
  const msg = document.getElementById("avatarPrivacyMsg");
  const res = await fetch("/api/me/avatar", { method: "DELETE", credentials: "same-origin" });
  if (res.ok) {
    msg.innerHTML = `<span class="ok">Foto de perfil removida.</span>`;
    await loadDashboard();
  }
}

export async function saveProfilePrivacy() {
  const msg = document.getElementById("avatarPrivacyMsg");
  const showAvatarPublicly = document.getElementById("showAvatarPubliclyCheck").checked;
  const liveMapEl = document.getElementById("showLiveOnPublicMapCheck");
  const showLiveOnPublicMap = liveMapEl ? liveMapEl.checked : true;
  const res = await fetch("/api/me/profile-privacy", {
    method: "PUT",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ showAvatarPublicly, showLiveOnPublicMap, publicProfileDiscreet: true }),
  });
  if (res.ok) {
    const mapTxt = showLiveOnPublicMap
      ? "Região H3 (~460 m) visível no mapa quando Online."
      : "Invisível no mapa público /map (alertas privados continuam ativos).";
    msg.innerHTML = `<span class="ok">${showAvatarPublicly ? "Foto visível também no seu link público." : "Modo discreto: foto revelada somente após você aceitar a corrida."} ${mapTxt}</span>`;
  }
}

export function renderTwoFactorSection(status, devices) {
  const pill = document.getElementById("twofaStatusPill");
  const offBox = document.getElementById("twofaOffControls");
  const onBox = document.getElementById("twofaOnControls");
  const devInfo = document.getElementById("twofaTrustedDevicesInfo");
  if (!pill || !offBox || !onBox) return;
  const enabled = Boolean(status?.enabled);
  pill.className = enabled ? "pill" : "pill demo";
  pill.textContent = enabled
    ? `Ativo (${status.method === "totp" ? "App Autenticador TOTP" : "Código por E-mail"})`
    : "Desativado";
  offBox.classList.toggle("hidden", enabled);
  onBox.classList.toggle("hidden", !enabled);
  const disableCodeInput = document.getElementById("twofaDisableCodeInput");
  if (disableCodeInput) {
    disableCodeInput.classList.toggle("hidden", !(enabled && status?.method === "totp"));
  }
  if (enabled && devInfo) {
    devInfo.textContent =
      `Códigos de recuperação restantes: ${status.remainingBackupCodes ?? 0} · Dispositivos confiáveis ativos (30 dias): ${(devices || []).length}`;
  }
}

export async function beginTotp2faSetup() {
  const msg = document.getElementById("twofaCardMsg");
  const currentPassword = document.getElementById("twofaSetupPwInput")?.value || "";
  if (!currentPassword) {
    msg.innerHTML = `<span class="err">Informe sua senha atual no campo acima para iniciar o 2FA.</span>`;
    return;
  }
  msg.textContent = "Gerando segredo TOTP e QR Code...";
  const res = await fetch("/api/me/2fa/setup", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ method: "totp", currentPassword }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Erro ao iniciar 2FA.")}</span>`;
    return;
  }
  state.pendingTotpSecret = data.secretBase32;
  document.getElementById("twofaQrImg").src = data.qrSvgDataUri;
  document.getElementById("twofaSecretCode").textContent = data.secretBase32;
  document.getElementById("twofaTotpSetupBox").classList.remove("hidden");
  msg.textContent = "Escaneie o QR Code no aplicativo autenticador e confirme com o código de 6 dígitos.";
}

export async function confirmTotp2faSetup() {
  const msg = document.getElementById("twofaCardMsg");
  const code = document.getElementById("twofaVerifySetupInput").value.trim();
  const currentPassword = document.getElementById("twofaSetupPwInput")?.value || "";
  if (!currentPassword) {
    msg.innerHTML = `<span class="err">Informe sua senha atual para confirmar a ativação do 2FA.</span>`;
    return;
  }
  const res = await fetch("/api/me/2fa/confirm-totp", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, currentPassword }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Código inválido.")}</span>`;
    return;
  }
  state.pendingTotpSecret = null;
  document.getElementById("twofaTotpSetupBox").classList.add("hidden");
  document.getElementById("twofaVerifySetupInput").value = "";
  if (document.getElementById("twofaSetupPwInput")) document.getElementById("twofaSetupPwInput").value = "";
  if (Array.isArray(data.recoveryCodes)) {
    document.getElementById("twofaRecoveryCodesList").textContent = data.recoveryCodes.join("   ");
    document.getElementById("twofaRecoveryBox").classList.remove("hidden");
  }
  msg.innerHTML = `<span class="ok">2FA via Aplicativo Autenticador ativado com sucesso!</span>`;
  if (window.openrideToast) window.openrideToast("2FA ativado!", "success");
  await loadDashboard();
}

export async function enableEmail2fa() {
  const msg = document.getElementById("twofaCardMsg");
  const currentPassword = document.getElementById("twofaSetupPwInput")?.value || "";
  if (!currentPassword) {
    msg.innerHTML = `<span class="err">Informe sua senha atual no campo acima para ativar o 2FA por e-mail.</span>`;
    return;
  }
  const res = await fetch("/api/me/2fa/setup", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ method: "email", currentPassword }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível ativar 2FA por e-mail.")}</span>`;
    return;
  }
  if (document.getElementById("twofaSetupPwInput")) document.getElementById("twofaSetupPwInput").value = "";
  if (Array.isArray(data.recoveryCodes)) {
    document.getElementById("twofaRecoveryCodesList").textContent = data.recoveryCodes.join("   ");
    document.getElementById("twofaRecoveryBox").classList.remove("hidden");
  }
  msg.innerHTML = `<span class="ok">2FA por E-mail ativado com sucesso!</span>`;
  if (window.openrideToast) window.openrideToast("2FA por e-mail ativado!", "success");
  await loadDashboard();
}

export async function disableDriver2fa() {
  const msg = document.getElementById("twofaCardMsg");
  const currentPassword = document.getElementById("twofaDisablePwInput").value;
  const codeInput = document.getElementById("twofaDisableCodeInput");
  const totpCode = codeInput ? codeInput.value.trim() : "";
  if (!currentPassword) {
    msg.innerHTML = `<span class="err">Informe sua senha atual para desativar o 2FA.</span>`;
    return;
  }
  if (codeInput && !codeInput.classList.contains("hidden") && !totpCode) {
    msg.innerHTML = `<span class="err">Informe o código TOTP de 6 dígitos (ou um código de recuperação) para desativar o 2FA.</span>`;
    return;
  }
  const res = await fetch("/api/me/2fa/disable", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ currentPassword, ...(totpCode ? { totpCode } : {}) }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Senha ou código 2FA incorreto.")}</span>`;
    return;
  }
  document.getElementById("twofaDisablePwInput").value = "";
  if (codeInput) codeInput.value = "";
  document.getElementById("twofaRecoveryBox").classList.add("hidden");
  msg.innerHTML = `<span class="ok">2FA desativado e dispositivos confiáveis revogados.</span>`;
  await loadDashboard();
}

export async function revokeAllTrustedDevices() {
  const msg = document.getElementById("twofaCardMsg");
  const res = await fetch("/api/me/2fa/devices", { method: "DELETE", credentials: "same-origin" });
  const data = await res.json();
  if (res.ok) {
    msg.innerHTML = `<span class="ok">${Number(data.revokedCount || 0)} dispositivo(s) confiável(is) revogado(s).</span>`;
    await loadDashboard();
  }
}

export async function acceptLatestTerms() {
  const msg = document.getElementById("termsUpdateMsg");
  const btn = document.getElementById("acceptLatestTermsBtn");
  if (btn) btn.disabled = true;
  if (msg) msg.textContent = "Registrando aceite...";
  try {
    const res = await fetch("/api/me/terms/accept", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ accepted: true }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (msg) msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível registrar o aceite.")}</span>`;
      if (btn) btn.disabled = false;
      return;
    }
    const banner = document.getElementById("termsUpdateBanner");
    if (banner) banner.classList.add("hidden");
    if (window.openrideToast) window.openrideToast("Aceite dos Termos atualizado!", "success");
    await loadDashboard();
  } catch {
    if (msg) msg.innerHTML = `<span class="err">Erro de rede ao registrar aceite.</span>`;
    if (btn) btn.disabled = false;
  }
}

export async function saveVehicleInfo() {
  const msg = document.getElementById("vehicleMsg");
  const model = document.getElementById("meVehicleModel").value.trim();
  const yearRaw = document.getElementById("meVehicleYear")?.value?.trim() || "";
  const color = document.getElementById("meVehicleColor").value.trim();
  const plate = document.getElementById("meVehiclePlate").value.trim().toUpperCase();
  const features = Array.from(document.querySelectorAll("input[name='meVehicleFeature']:checked")).map((cb) => cb.value);

  const missingClient = [];
  if (model.length < 2) missingClient.push("modelo do carro");
  if (color.length < 2) missingClient.push("cor do carro");
  const cleanPlate = plate.replace(/[^A-Z0-9]/g, "");
  if (!/^[A-Z]{3}\d[A-Z0-9]\d{2}$/.test(cleanPlate)) missingClient.push("placa válida (ex.: ABC1D23 ou ABC-1234)");
  if (state.vehicleReadinessRequired !== false && missingClient.length > 0) {
    msg.innerHTML = `<span class="err">Para receber cotações e corridas, informe ${escapeHtml(missingClient.join(", "))}.</span>`;
    return;
  }

  msg.textContent = "Salvando dados do veículo...";
  try {
    const res = await fetch("/api/me/vehicle", {
      method: "PUT",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model,
        year: yearRaw ? Number(yearRaw) : null,
        color,
        plate,
        features,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      const liberatedNote = data.agentActive
        ? " Seu perfil já está LIBERADO para clientes cotarem e agendarem corridas com você!"
        : " Dados salvos com segurança (assim que sua CNH+EAR e CRLV-e forem aprovados, seu perfil será liberado automaticamente).";
      msg.innerHTML = `<span class="ok">Dados do veículo salvos (placa cifrada na sua conta — nunca exibida no Agent ID/cartão público)!${escapeHtml(liberatedNote)}</span>`;
      if (window.openrideToast) {
        window.openrideToast(
          data.agentActive ? "Veículo salvo e perfil liberado para corridas!" : "Veículo atualizado!",
          "success",
        );
      }
      await loadDashboard();
    } else {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Erro ao salvar veículo.")}</span>`;
    }
  } catch {
    msg.innerHTML = `<span class="err">Erro de rede ao salvar dados do veículo.</span>`;
  }
}

export async function changeDriverPassword() {
  const msg = document.getElementById("passwordMsg");
  const currentPassword = document.getElementById("currentPasswordInput").value;
  const newPassword = document.getElementById("newPasswordInput").value;
  const confirmPw = document.getElementById("confirmNewPasswordInput").value;
  if (!currentPassword || newPassword.length < 8) {
    msg.innerHTML = `<span class="err">Informe sua senha atual e uma nova senha com pelo menos 8 caracteres.</span>`;
    return;
  }
  if (newPassword !== confirmPw) {
    msg.innerHTML = `<span class="err">A confirmação da nova senha não confere.</span>`;
    return;
  }
  msg.textContent = "Atualizando senha...";
  try {
    const res = await fetch("/api/me/password", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ currentPassword, newPassword }),
    });
    const data = await res.json();
    if (res.ok) {
      document.getElementById("currentPasswordInput").value = "";
      document.getElementById("newPasswordInput").value = "";
      document.getElementById("confirmNewPasswordInput").value = "";
      msg.innerHTML = `<span class="ok">${escapeHtml(data.message || "Senha alterada com sucesso!")}</span>`;
      if (window.openrideToast) window.openrideToast("Senha atualizada!", "success");
    } else {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível alterar a senha.")}</span>`;
    }
  } catch {
    msg.innerHTML = `<span class="err">Erro de rede ao alterar senha.</span>`;
  }
}

export async function savePixKey() {
  return runLockedAction("savePixKey", null, async () => {
    const pixKey = document.getElementById("pixKeyInput").value.trim();
    const pixApiProvider = document.getElementById("pixApiProviderSelect").value;
    const apiBaseUrl = document.getElementById("pixApiBaseUrlInput").value.trim();
    const apiToken = document.getElementById("pixApiTokenInput").value.trim();
    const tapToPayEl = document.getElementById("tapToPayEnabledCheck");
    const cashEl = document.getElementById("cashEnabledCheck");
    const linkEl = document.getElementById("driverPaymentLinkInput");
    const clearLinkEl = document.getElementById("clearPaymentLinkCheck");
    const body = {};
    if (pixKey) body.pixKey = pixKey;
    if (tapToPayEl) body.tapToPayEnabled = Boolean(tapToPayEl.checked);
    if (cashEl) body.cashEnabled = Boolean(cashEl.checked);
    if (clearLinkEl?.checked) {
      body.driverPaymentLinkUrl = "";
    } else if (linkEl && linkEl.value.trim()) {
      body.driverPaymentLinkUrl = linkEl.value.trim();
    }
    if (pixApiProvider) {
      body.pixApiProvider = pixApiProvider;
      if (apiBaseUrl) body.apiBaseUrl = apiBaseUrl;
      if (apiToken) body.apiToken = apiToken;
    }
    const res = await fetch("/api/me/payment-methods", {
      method: "PUT",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    const msg = document.getElementById("pixMsg");
    if (res.ok) {
      document.getElementById("pixKeyInput").value = "";
      document.getElementById("pixApiTokenInput").value = "";
      if (linkEl) linkEl.value = "";
      if (clearLinkEl) clearLinkEl.checked = false;
      msg.innerHTML = `<span class="ok">Formas de pagamento direto salvas com segurança!</span>`;
      if (window.openrideToast) window.openrideToast("Pagamentos diretos atualizados!", "success");
      await loadDashboard();
    } else {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Erro ao salvar formas de pagamento.")}</span>`;
    }
  });
}

export async function saveByokGateway(clearSecrets = false) {
  return runLockedAction("saveByokGateway", null, async () => {
    const provider = document.getElementById("byokProviderSelect")?.value || "stripe";
    const enabled = !clearSecrets && Boolean(document.getElementById("byokEnabledCheck")?.checked);
    const secretKey = clearSecrets ? "" : (document.getElementById("byokSecretKeyInput")?.value.trim() || "");
    const webhookSecret = clearSecrets ? "" : (document.getElementById("byokWebhookSecretInput")?.value.trim() || "");
    const body = { provider, enabled, clearSecrets };
    if (secretKey) body.secretKey = secretKey;
    if (webhookSecret) body.webhookSecret = webhookSecret;

    const res = await fetch("/api/me/payment-gateway", {
      method: "PUT",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    const msg = document.getElementById("byokGatewayMsg");
    if (res.ok) {
      const skEl = document.getElementById("byokSecretKeyInput");
      const whEl = document.getElementById("byokWebhookSecretInput");
      if (skEl) skEl.value = "";
      if (whEl) whEl.value = "";
      if (msg) {
        msg.innerHTML = clearSecrets
          ? `<span class="ok">Credenciais BYOK removidas com segurança.</span>`
          : data.byokGateway?.ready
            ? `<span class="ok">Gateway BYOK (${escapeHtml(data.byokGateway.provider)}) ativo com pré-autorização!</span>`
            : `<span class="ok">Configuração salva. Preencha chave secreta + segredo do webhook e marque Ativar para habilitar nas corridas.</span>`;
      }
      if (window.openrideToast) window.openrideToast("Gateway BYOK atualizado!", "success");
      await loadDashboard();
    } else if (msg) {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Erro ao salvar gateway BYOK.")}</span>`;
    }
  });
}

export async function savePolicy() {
  return runLockedAction("savePolicy", null, async () => {
    const rawMaxDeadhead = Number(document.getElementById("maxDeadheadKm")?.value || 25);
    const rawExtraWaitBrl = Number(document.getElementById("extraWaitPerMin")?.value ?? 1);
    const rawFreeGrace = Number(document.getElementById("freeGraceMin")?.value ?? 5);
    const payload = {
      pricePerKmCents: Math.round(Number(document.getElementById("pricePerKm").value) * 100),
      minFareCents: Math.round(Number(document.getElementById("minFare").value) * 100),
      operatingCostPerKmCents: Math.round(Number(document.getElementById("operatingCost").value) * 100),
      minNetPerKmCents: Math.round(Number(document.getElementById("minNetPerKm").value) * 100),
      maxDeadheadKm: Math.max(1, Math.min(100, Number.isFinite(rawMaxDeadhead) ? rawMaxDeadhead : 25)),
      extraWaitPerMinCents: Math.max(0, Math.min(5000, Math.round((Number.isFinite(rawExtraWaitBrl) ? rawExtraWaitBrl : 1) * 100))),
      defaultPaymentMode: document.getElementById("paymentModeSelect").value,
      cancellationPolicy: {
        freeGraceMinutesAfterBooking: Math.max(0, Math.min(60, Math.round(Number.isFinite(rawFreeGrace) ? rawFreeGrace : 5))),
        freeCancelMinHoursBeforePickup: Number(document.getElementById("freeCancelHours").value || 1),
        latePassengerRefundPercent: Math.round(Number(document.getElementById("lateRefundPercent").value || 80)),
        driverCancelRefundPercent: 100,
      },
    };
    const endpoint =
      state.authMode === "cookie"
        ? "/api/me/policy"
        : `/api/driver/${encodeURIComponent(state.activeDriverId)}/policy`;
    const headers = { "Content-Type": "application/json" };
    if (state.authMode === "legacy-token") headers.Authorization = `Bearer ${state.legacyToken}`;

    const res = await fetch(endpoint, {
      method: "PUT",
      credentials: "same-origin",
      headers,
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    document.getElementById("policyMsg").innerHTML = res.ok
      ? `<span class="ok">Tarifas e regras de cancelamento salvas com sucesso!</span>`
      : `<span class="err">${escapeHtml(data.error || "Erro ao salvar tarifas.")}</span>`;
    if (res.ok) {
      if (window.openrideToast) window.openrideToast("Tarifas e regras salvas!", "success");
      await loadDashboard();
    }
  });
}

function updateWatchCenterResolvedUi(lat, lng, label) {
  const resEl = document.getElementById("watchCenterResolved");
  if (!resEl) return;
  if (Number.isFinite(lat) && Number.isFinite(lng)) {
    const safeLabel = label || "Ponto central personalizado";
    resEl.innerHTML = `<span class="ok">🎯 Selecionado: <strong>${escapeHtml(safeLabel)}</strong> (${lat.toFixed(5)}, ${lng.toFixed(5)})</span>`;
  } else {
    resEl.textContent = "Nenhum ponto central fixo selecionado ainda.";
  }
}

export async function searchWatchCenter() {
  const qEl = document.getElementById("watchCenterQuery");
  const sugEl = document.getElementById("watchCenterSuggestions");
  const q = (qEl?.value || "").trim();
  if (q.length < 2) {
    if (sugEl) sugEl.innerHTML = `<div class="muted" style="font-size:0.8rem;">Digite ao menos 2 caracteres para buscar um endereço ou bairro.</div>`;
    return;
  }
  if (sugEl) sugEl.innerHTML = `<div class="muted" style="font-size:0.8rem;">Buscando local...</div>`;
  try {
    const res = await fetch(`/api/public/geocode?q=${encodeURIComponent(q)}`);
    const data = await res.json().catch(() => ({}));
    const places = Array.isArray(data.places) ? data.places : [];
    watchCenterSearchResults = places;
    if (!sugEl) return;
    if (places.length === 0) {
      sugEl.innerHTML = `<div class="muted" style="font-size:0.8rem;">Nenhum local encontrado. Tente incluir a cidade (ex.: "Centro, Santo André").</div>`;
      return;
    }
    sugEl.innerHTML = places
      .map(
        (p, idx) =>
          `<button type="button" class="secondary small" style="text-align:left;justify-content:flex-start;margin:0;" data-watch-pick-idx="${idx}">📍 ${escapeHtml(p.label || p.zoneLabel || `${p.lat}, ${p.lng}`)}</button>`,
      )
      .join("");
  } catch {
    if (sugEl) sugEl.innerHTML = `<span class="err">Erro ao buscar endereço.</span>`;
  }
}

export function pickWatchCenterSuggestion(idx) {
  const p = watchCenterSearchResults[idx];
  if (!p) return;
  const lat = Number(p.lat);
  const lng = Number(p.lng);
  const label = String(p.zoneLabel || p.label || "Ponto central escolhido").slice(0, 120);
  const latEl = document.getElementById("watchCenterLat");
  const lngEl = document.getElementById("watchCenterLng");
  const lblEl = document.getElementById("watchCenterLabel");
  const enEl = document.getElementById("watchCenterEnabled");
  const sugEl = document.getElementById("watchCenterSuggestions");
  if (latEl) latEl.value = String(lat);
  if (lngEl) lngEl.value = String(lng);
  if (lblEl) lblEl.value = label;
  if (enEl) enEl.checked = true;
  if (sugEl) sugEl.innerHTML = "";
  updateWatchCenterResolvedUi(lat, lng, label);
}

export function useGpsForWatchCenter() {
  const msg = document.getElementById("waAlertMsg");
  const applyCoords = (lat, lng) => {
    const label = "Ponto fixado via GPS";
    document.getElementById("watchCenterLat").value = String(lat);
    document.getElementById("watchCenterLng").value = String(lng);
    document.getElementById("watchCenterLabel").value = label;
    document.getElementById("watchCenterEnabled").checked = true;
    updateWatchCenterResolvedUi(lat, lng, label);
  };
  if (state.lastDriverCoords && Number.isFinite(state.lastDriverCoords.lat)) {
    applyCoords(state.lastDriverCoords.lat, state.lastDriverCoords.lng);
    return;
  }
  if (!("geolocation" in navigator)) {
    if (msg) msg.innerHTML = `<span class="err">Navegador sem suporte a GPS. Use a busca de endereço.</span>`;
    return;
  }
  if (msg) msg.textContent = "Capturando sua posição GPS para o ponto central...";
  navigator.geolocation.getCurrentPosition(
    (pos) => {
      applyCoords(pos.coords.latitude, pos.coords.longitude);
      if (msg) msg.textContent = "Posição capturada! Clique em 'Salvar Preferências de Alerta' para ativar.";
    },
    () => {
      if (msg) msg.innerHTML = `<span class="err">Permissão de GPS negada. Use a busca de endereço.</span>`;
    },
    { enableHighAccuracy: true, timeout: 7000 },
  );
}

export function useBaseForWatchCenter() {
  const base = state.currentPolicy?.baseLocation;
  const city = state.currentPolicy?.serviceArea?.city || "Minha Região Base";
  if (!base || !Number.isFinite(base.lat) || !Number.isFinite(base.lng)) return;
  document.getElementById("watchCenterLat").value = String(base.lat);
  document.getElementById("watchCenterLng").value = String(base.lng);
  document.getElementById("watchCenterLabel").value = city;
  document.getElementById("watchCenterEnabled").checked = true;
  updateWatchCenterResolvedUi(base.lat, base.lng, city);
}

export function renderWhatsAppAlertPrefs(prefs, waProvider, emailProvider) {
  const emailInput = document.getElementById("emailAlertAddress");
  const emailEnabledCheck = document.getElementById("emailAlertsEnabled");
  const phoneInput = document.getElementById("waAlertPhone");
  const radiusInput = document.getElementById("waAlertRadiusKm");
  const enabledCheck = document.getElementById("waAlertsEnabled");
  const fromBaseCheck = document.getElementById("waAlertFromBase");
  const emailPill = document.getElementById("emailProviderPill");
  const pill = document.getElementById("waProviderPill");
  if (emailInput && prefs.alertEmail && !emailInput.value) {
    emailInput.value = prefs.alertEmail;
  }
  if (emailEnabledCheck) emailEnabledCheck.checked = Boolean(prefs.emailAlertsEnabled);
  if (phoneInput && prefs.whatsappE164 && !phoneInput.value) {
    phoneInput.value = prefs.whatsappE164;
  }
  if (radiusInput) radiusInput.value = String(prefs.alertRadiusKm ?? 10);
  const modelScopeSel = document.getElementById("alertModelScopeSelect");
  if (modelScopeSel) modelScopeSel.value = prefs.alertOnModelMatchScope || "off";
  if (enabledCheck) enabledCheck.checked = Boolean(prefs.whatsappAlertsEnabled);
  if (fromBaseCheck) fromBaseCheck.checked = prefs.alertFromBaseWhenOffline !== false;

  const wcEnabledEl = document.getElementById("watchCenterEnabled");
  const wcLatEl = document.getElementById("watchCenterLat");
  const wcLngEl = document.getElementById("watchCenterLng");
  const wcLblEl = document.getElementById("watchCenterLabel");
  const wcRadEl = document.getElementById("watchCenterRadiusKm");
  if (wcEnabledEl) wcEnabledEl.checked = Boolean(prefs.watchCenterEnabled);
  if (wcLatEl) wcLatEl.value = typeof prefs.watchCenterLat === "number" ? String(prefs.watchCenterLat) : "";
  if (wcLngEl) wcLngEl.value = typeof prefs.watchCenterLng === "number" ? String(prefs.watchCenterLng) : "";
  if (wcLblEl) wcLblEl.value = prefs.watchCenterLabel || "";
  if (wcRadEl) wcRadEl.value = String(prefs.watchCenterRadiusKm ?? 15);
  updateWatchCenterResolvedUi(
    typeof prefs.watchCenterLat === "number" ? prefs.watchCenterLat : Number.NaN,
    typeof prefs.watchCenterLng === "number" ? prefs.watchCenterLng : Number.NaN,
    prefs.watchCenterLabel || "",
  );

  if (emailPill) {
    if (emailProvider === "resend" || emailProvider === "brevo" || emailProvider === "smtp") {
      emailPill.className = "pill";
      emailPill.textContent = `E-mail Ativo (${emailProvider.toUpperCase()})`;
    } else {
      emailPill.className = "pill demo";
      emailPill.textContent = "E-mail aguardando ativação no servidor";
    }
  }
  if (pill) {
    if (waProvider === "meta_cloud") {
      pill.className = "pill";
      pill.textContent = "WhatsApp Oficial (Meta Cloud API)";
    } else if (waProvider === "evolution_api") {
      pill.className = "pill";
      pill.textContent = "WhatsApp Ativo (Evolution API)";
    } else {
      pill.className = "pill demo";
      pill.textContent = "WhatsApp aguardando ativação no servidor";
    }
  }
}

export async function saveWhatsAppAlertPrefs() {
  const msg = document.getElementById("waAlertMsg");
  msg.className = "muted";
  msg.textContent = "Salvando preferências de alerta...";
  const watchCenterEnabled = Boolean(document.getElementById("watchCenterEnabled")?.checked);
  const rawWcLat = (document.getElementById("watchCenterLat")?.value || "").trim();
  const rawWcLng = (document.getElementById("watchCenterLng")?.value || "").trim();
  const watchCenterLabel = (document.getElementById("watchCenterLabel")?.value || "").trim();
  const watchCenterRadiusKm = Number(document.getElementById("watchCenterRadiusKm")?.value || 15);
  const res = await fetch("/api/me/alerts", {
    method: "PUT",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      alertEmail: document.getElementById("emailAlertAddress").value.trim(),
      emailAlertsEnabled: document.getElementById("emailAlertsEnabled").checked,
      whatsapp: document.getElementById("waAlertPhone").value.trim(),
      alertRadiusKm: Number(document.getElementById("waAlertRadiusKm").value || 10),
      alertOnModelMatchScope: document.getElementById("alertModelScopeSelect")?.value || "off",
      whatsappAlertsEnabled: document.getElementById("waAlertsEnabled").checked,
      alertFromBaseWhenOffline: document.getElementById("waAlertFromBase").checked,
      watchCenterEnabled,
      watchCenterLat: rawWcLat ? Number(rawWcLat) : null,
      watchCenterLng: rawWcLng ? Number(rawWcLng) : null,
      watchCenterLabel: watchCenterLabel || null,
      watchCenterRadiusKm,
    }),
  });
  const data = await res.json();
  if (res.ok && data.prefs) {
    renderWhatsAppAlertPrefs(data.prefs, data.whatsappProvider, data.emailProvider);
    const wcNote = data.prefs.watchCenterEnabled
      ? ` + Ponto Central Fixo (${escapeHtml(data.prefs.watchCenterLabel || "personalizado")} · ${escapeHtml(data.prefs.watchCenterRadiusKm)} km sempre ativo)`
      : "";
    msg.innerHTML = `<span class="ok">Preferências salvas! Raio GPS de ${escapeHtml(data.prefs.alertRadiusKm)} km${wcNote}.</span>`;
    if (window.openrideToast) window.openrideToast("Preferências de alerta salvas!", "success");
    await loadOpenRequests();
  } else {
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Erro ao salvar preferências.")}</span>`;
  }
}

export async function sendEmailAlertTest() {
  const msg = document.getElementById("waAlertMsg");
  msg.className = "muted";
  msg.textContent = "Enviando e-mail de teste...";
  const res = await fetch("/api/me/alerts/test", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ channel: "email" }),
  });
  const data = await res.json();
  msg.innerHTML = res.ok
    ? `<span class="ok">E-mail de teste enviado via ${escapeHtml(data.provider)}!</span>`
    : `<span class="err">${escapeHtml(data.error || "Não foi possível enviar e-mail de teste.")}</span>`;
}

export async function sendWhatsAppAlertTest() {
  const msg = document.getElementById("waAlertMsg");
  msg.className = "muted";
  msg.textContent = "Enviando mensagem de teste no seu WhatsApp...";
  const res = await fetch("/api/me/alerts/test", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ channel: "whatsapp" }),
  });
  const data = await res.json();
  msg.innerHTML = res.ok
    ? `<span class="ok">Mensagem de teste enviada via ${escapeHtml(data.provider)}!</span>`
    : `<span class="err">${escapeHtml(data.error || "Não foi possível enviar teste.")}</span>`;
}

export async function exportMyLgpdData() {
  const msg = document.getElementById("privacyRightsMsg");
  msg.className = "muted";
  msg.textContent = "Gerando exportação JSON dos seus dados (LGPD Art. 18)...";
  try {
    const res = await fetch("/api/me/privacy/export?download=1", { credentials: "same-origin" });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      msg.innerHTML = `<span class="err">${escapeHtml(errData.error || "Não foi possível exportar seus dados.")}</span>`;
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `openride-lgpd-export-${state.activeDriverId || "conta"}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    msg.innerHTML = `<span class="ok">Exportação JSON baixada com sucesso!</span>`;
  } catch {
    msg.innerHTML = `<span class="err">Erro de rede ao exportar seus dados.</span>`;
  }
}

export async function purgeServerFinanceOnly() {
  const msg = document.getElementById("privacyRightsMsg");
  const confirmed = window.openrideConfirmModal
    ? await window.openrideConfirmModal({
        title: "Apagar dados financeiros do servidor (SQLite)?",
        message:
          "Todos os seus lançamentos financeiros, turnos, metas, custos do veículo (TCO) e chaves de API da Carteira serão apagados imediatamente do SQLite do servidor, mantendo sua conta ativa no modo Local-First (apenas neste aparelho). Deseja continuar?",
        confirmLabel: "Apagar financeiros do servidor",
        cancelLabel: "Cancelar",
        danger: true,
      })
    : window.confirm(
        "Apagar todos os seus dados financeiros pessoais do SQLite do servidor e voltar para o modo Local-First?",
      );
  if (!confirmed) return;

  return runLockedAction("purgeServerFinanceOnly", null, async () => {
    msg.className = "muted";
    msg.textContent = "Apagando registros financeiros pessoais do SQLite do servidor...";
    try {
      const res = await fetch("/api/me/wallet/storage-mode", {
        method: "PUT",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "local_first", purgeServerData: true }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível apagar os dados financeiros do servidor.")}</span>`;
        return;
      }
      state.financeStorageMode = "local_first";
      renderWalletPrivacyBanner();
      const purgedCount = Number(data.purgedRows || 0);
      msg.innerHTML = `<span class="ok">Pronto (LGPD)! ${purgedCount} registro(s) financeiro(s) apagado(s) do SQLite do servidor. Sua Carteira está em modo Local-First (0 registros financeiros no servidor).</span>`;
      if (window.openrideToast) {
        window.openrideToast(`SQLite limpo: ${purgedCount} registro(s) financeiro(s) removido(s).`, "success");
      }
    } catch {
      msg.innerHTML = `<span class="err">Erro de rede ao apagar dados financeiros do servidor.</span>`;
    }
  });
}

export async function deleteMyDriverAccount() {
  const msg = document.getElementById("privacyRightsMsg");
  const pwInput = document.getElementById("deleteAccountPassword");
  const password = pwInput?.value || "";
  if (!password) {
    msg.innerHTML = `<span class="err">Informe sua senha atual para confirmar a exclusão.</span>`;
    return;
  }
  const confirmed = window.openrideConfirmModal
    ? await window.openrideConfirmModal({
        title: "Excluir conta, registros e chave do agente?",
        message:
          "Esta ação é irreversível (LGPD Art. 18): sua conta, dados financeiros (SQLite + navegador), chaves Pix/Stripe/Mercado Pago, documentos KYC, perfil público, GPS/rotas e a chave privada pessoal do seu agente (did:key) serão apagados permanentemente. Reservas futuras serão canceladas automaticamente. Deseja continuar?",
        confirmLabel: "Sim, apagar tudo permanentemente",
        cancelLabel: "Cancelar",
        danger: true,
      })
    : window.confirm(
        "Tem certeza que deseja excluir sua conta, registros financeiros e chave privada do agente permanentemente?",
      );
  if (!confirmed) return;

  return runLockedAction("deleteMyDriverAccount", null, async () => {
    msg.className = "muted";
    msg.textContent = "Excluindo conta, registros financeiros e chave privada do agente...";
    const res = await fetch("/api/me/account", {
      method: "DELETE",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.ok) {
      const deletedDriverId = state.activeDriverId;
      if (pwInput) pwInput.value = "";
      try {
        localStorage.removeItem("openride_last_driver_v1");
        if (typeof window.openrideWipeSafetyLocalCache === "function") {
          await window.openrideWipeSafetyLocalCache();
        }
        const lw = await waitForLocalWallet();
        if (lw && deletedDriverId && typeof lw.wipeDriverData === "function") {
          await lw.wipeDriverData(deletedDriverId);
        }
      } catch {
        // ignore local wipe error
      }
      if (window.openrideToast) {
        window.openrideToast("Conta, dados financeiros e chave do agente apagados (LGPD).", "success");
      }
      showLoggedOut("real");
      return;
    }
    msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível excluir a conta.")}</span>`;
  });
}

export function initAccountListeners() {
  document.getElementById("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("authMsg");
    msg.textContent = "Autenticando...";
    const res = await fetch("/api/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: document.getElementById("emailInput").value.trim(),
        password: document.getElementById("passwordInput").value,
        rememberMe: document.getElementById("rememberMeInput").checked,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "E-mail ou senha inválidos.")}</span>`;
      return;
    }
    if (data.twoFactorRequired && data.challengeId) {
      state.pendingTwoFaChallengeId = data.challengeId;
      document.getElementById("loginForm").classList.add("hidden");
      document.getElementById("twofaLoginForm").classList.remove("hidden");
      document.getElementById("twofaPromptMsg").textContent =
        data.method === "email"
          ? "Enviamos um código de 6 dígitos para o seu e-mail cadastrado. Digite abaixo (ou use um código de recuperação)."
          : "Abra seu aplicativo autenticador (Google Authenticator / Authy) e digite o código de 6 dígitos abaixo.";
      document.getElementById("twofaCodeInput").focus();
      msg.textContent = "";
      return;
    }
    state.authMode = "cookie";
    msg.textContent = "";
    await loadDashboard();
  });

  document.getElementById("twofaLoginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.pendingTwoFaChallengeId) return;
    const msg = document.getElementById("authMsg");
    msg.textContent = "Verificando código 2FA...";
    const res = await fetch("/api/auth/login/2fa", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: state.pendingTwoFaChallengeId,
        code: document.getElementById("twofaCodeInput").value.trim(),
        trustDevice: document.getElementById("twofaTrustDeviceInput").checked,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Código 2FA inválido.")}</span>`;
      return;
    }
    state.pendingTwoFaChallengeId = null;
    document.getElementById("twofaCodeInput").value = "";
    document.getElementById("twofaLoginForm").classList.add("hidden");
    document.getElementById("loginForm").classList.remove("hidden");
    state.authMode = "cookie";
    msg.textContent = "";
    await loadDashboard();
  });

  document.getElementById("legacyTokenForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    state.legacyToken = document.getElementById("tokenInput").value.trim();
    sessionStorage.setItem("openride_admin_token", state.legacyToken);
    state.authMode = "legacy-token";
    await loadDashboard();
  });

  document.getElementById("forgotPasswordForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("forgotMsg");
    msg.textContent = "Solicitando link de redefinição...";
    try {
      const res = await fetch("/api/auth/forgot-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: document.getElementById("forgotEmailInput").value.trim() }),
      });
      const data = await res.json();
      msg.innerHTML = res.ok
        ? `<span class="ok">${escapeHtml(data.message)}</span>`
        : `<span class="err">${escapeHtml(data.error || "Não foi possível enviar o link.")}</span>`;
    } catch {
      msg.innerHTML = `<span class="err">Erro de rede ao solicitar redefinição.</span>`;
    }
  });

  document.getElementById("resetPasswordForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("resetMsg");
    const token = document.getElementById("resetTokenHidden").value.trim();
    const newPassword = document.getElementById("resetNewPasswordInput").value;
    const confirmPw = document.getElementById("resetConfirmPasswordInput").value;
    if (newPassword !== confirmPw) {
      msg.innerHTML = `<span class="err">As senhas não conferem.</span>`;
      return;
    }
    msg.textContent = "Salvando nova senha...";
    try {
      const res = await fetch("/api/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, newPassword }),
      });
      const data = await res.json();
      if (res.ok) {
        msg.innerHTML = `<span class="ok">${escapeHtml(data.message)}</span>`;
        document.getElementById("resetNewPasswordInput").value = "";
        document.getElementById("resetConfirmPasswordInput").value = "";
        if (window.history && window.history.replaceState) {
          window.history.replaceState({}, "", "/meu-painel");
        }
      } else {
        msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Token inválido ou expirado.")}</span>`;
      }
    } catch {
      msg.innerHTML = `<span class="err">Erro de rede ao redefinir senha.</span>`;
    }
  });
}
