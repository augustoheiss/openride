import { deriveBoardingCode, escapeHtml, formatCents, formatLocalPtBr, formatPayStatus, initDefaultBlockInputs, isUserEditingInside, normalizeSlugPreview, normalizeWaDigits, state } from "./state.js";
import { applyCpkToPolicyGuard, createFinanceApiKey, deleteFinanceEntry, downloadWalletCsv, importWalletCsv, issueFinanceA2aToken, loadWalletConfigAndKeys, loadWalletSummary, onFinanceTypeChange, renderWalletPrivacyBanner, revokeFinanceApiKey, saveVehicleAndGoals, setWalletPeriod, submitFinanceEntry, submitManualShift, toggleFinanceCloudOptIn } from "./wallet.js";
import { acceptLatestTerms, addPartnerContact, addTrustedPeer, beginTotp2faSetup, cancelTwoFaLogin, changeDriverPassword, confirmTotp2faSetup, deleteDriverAvatar, deleteMyDriverAccount, deletePartnerContact, disableDriver2fa, disconnectDriverGoogleDrive, enableEmail2fa, exportMyLgpdData, initAccountListeners, loadDashboard, loadDriverVehicleCatalogOnce, loadPartnerContacts, loadPeers, logout, pickWatchCenterSuggestion, purgeServerFinanceOnly, removeTrustedPeer, renderAvatarAndPrivacy, renderDriverGoogleDriveStatus, renderGoogleLinkStatus, renderPartnerContacts, renderTwoFactorSection, renderWhatsAppAlertPrefs, revokeAllTrustedDevices, saveByokGateway, savePixKey, savePolicy, saveProfilePrivacy, saveVehicleInfo, saveWhatsAppAlertPrefs, searchWatchCenter, sendEmailAlertTest, sendWhatsAppAlertTest, startDriverGoogleLink, unlinkDriverGoogle, uploadDriverAvatar, useBaseForWatchCenter, useGpsForWatchCenter } from "./account.js";
import { connectLiveAlerts, disableDriverWebPush, enableBrowserNotifications, enableDriverWebPush, initDriverGpsMap, initGpsPushListeners, openLiveCentralWindow, renderDriverPushButtonState, restorePersistedOnlineState, sendBasePositionOnline, sendDriverBookingNudge, toggleDriverLiveGps } from "./gps-push.js";
import { renderKycCard, uploadKycDocument } from "./kyc.js";
import { acceptOpenRequest, advanceOnRoute, blockWindow, cancelDriverBooking, closeDriverChat, closeDriverSafetyModal, closeManualHandoffModal, completeBooking, confirmPaymentReceived, copyLastPrivateHandoffText, declineDirectRequest, executeManualHandoffToContact, executeManualHandoffToDriver, initRidesChatListeners, loadOpenRequests, openDriverChat, openDriverSafetyModal, openManualHandoffModal, retryRefund, sendRealGps, submitDriverPassengerRecommendation, triggerDriverSos, unblockWindow, updateRideStatus } from "./rides-chat.js";
import { copyAgentCardUrl, copyAgentDid, initAgentIdentityListeners, publishCarpoolRoute, renderAgentIdentitySection, saveAgentIdentityProfile } from "./agent-identity.js";

const COCKPIT_SHELL_BY_TAB = {
  operacao: "driverOperacaoShell",
  carteira: "driverCarteiraShell",
  rede: "driverRedeShell",
  conta: "driverSettingsShell",
};

function selectShellGroup(shell, groupName) {
  if (!shell) return;
  const btns = Array.from(shell.querySelectorAll(".or-settings-nav-btn[data-settings-target]"));
  const validTargets = btns
    .filter((b) => !b.classList.contains("hidden"))
    .map((b) => b.getAttribute("data-settings-target") || "");
  const target = validTargets.includes(groupName) ? groupName : "all";
  shell.setAttribute("data-active-group", target);

  btns.forEach((btn) => {
    const active = btn.getAttribute("data-settings-target") === target;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-current", active ? "true" : "false");
  });

  const searchInput = shell.querySelector(".or-settings-search");
  if (searchInput && searchInput.value) searchInput.value = "";

  shell.querySelectorAll(".or-settings-pane").forEach((pane) => {
    const g = pane.getAttribute("data-settings-group");
    pane.classList.toggle("is-group-visible", target === "all" || g === target);
  });

  if (shell.id === "driverOperacaoShell" && (target === "all" || target === "gps") && state.driverGpsMap) {
    setTimeout(() => state.driverGpsMap && state.driverGpsMap.invalidateSize(), 60);
  }
}

export function selectSettingsGroup(groupName, tabName = "conta") {
  const shellId = COCKPIT_SHELL_BY_TAB[tabName] || "driverSettingsShell";
  const shell = document.getElementById(shellId);
  if (shell) selectShellGroup(shell, groupName);
}

function syncShellNavVisibility(shell) {
  if (!shell) return;
  const panes = Array.from(shell.querySelectorAll(".or-settings-pane"));
  const navBtns = Array.from(shell.querySelectorAll(".or-settings-nav-btn[data-settings-target]"));
  const activeGroup = shell.getAttribute("data-active-group") || "all";

  navBtns.forEach((btn) => {
    const target = btn.getAttribute("data-settings-target") || "";
    if (target === "all") return;
    const matching = panes.filter((p) => p.getAttribute("data-settings-group") === target);
    const hasVisiblePane = matching.some((p) => !p.classList.contains("hidden"));
    btn.classList.toggle("hidden", !hasVisiblePane);
  });

  if (activeGroup !== "all" && activeGroup !== "search") {
    const activeBtn = navBtns.find((b) => b.getAttribute("data-settings-target") === activeGroup);
    if (activeBtn && activeBtn.classList.contains("hidden")) {
      selectShellGroup(shell, "all");
    }
  }
}

function syncAllCockpitShellsVisibility() {
  Object.values(COCKPIT_SHELL_BY_TAB).forEach((id) => {
    const shell = document.getElementById(id);
    if (shell) syncShellNavVisibility(shell);
  });
}

function setStatusDot(id, mode) {
  const dot = document.getElementById(id);
  if (!dot) return;
  dot.classList.toggle("is-ok", mode === "ok");
  dot.classList.toggle("is-warn", mode === "warn");
}

function updateSettingsStatusDots(data) {
  // Configurações
  setStatusDot("setDotPix", data?.hasPixKeyConfigured ? "ok" : "warn");
  const hasVeh = data?.vehicleReadiness
    ? Boolean(data.vehicleReadiness.complete)
    : Boolean(data?.vehicle?.model && data?.vehicle?.color && data?.vehicle?.plate);
  setStatusDot("setDotVehicle", hasVeh ? "ok" : "warn");
  setStatusDot("setDotSecurity", data?.twoFactor?.enabled ? "ok" : "warn");

  // Operação
  const gpsOnline = Boolean(data?.onlineState?.online);
  setStatusDot("opsDotGps", gpsOnline ? "ok" : "idle");
  const kycStatus = data?.verification?.status;
  setStatusDot("opsDotKyc", kycStatus === "APPROVED" ? "ok" : kycStatus ? "warn" : "idle");
  const activeSlots = Array.isArray(data?.slots)
    ? data.slots.filter((s) => s.status === "CONFIRMED" || s.status === "HELD").length
    : 0;
  setStatusDot("opsDotAgenda", activeSlots > 0 ? "ok" : "idle");

  // Alertas & Rede
  const prefs = data?.alertPrefs || {};
  const hasAlertsOn = Boolean(
    prefs.emailAlertsEnabled || prefs.whatsappAlertsEnabled || prefs.watchCenterEnabled,
  );
  setStatusDot("netDotChannels", hasAlertsOn ? "ok" : "warn");
  const peersCount =
    (Array.isArray(data?.trustedPeers) ? data.trustedPeers.length : 0) +
    (Array.isArray(data?.partnerContacts) ? data.partnerContacts.length : 0);
  setStatusDot("netDotPeers", peersCount > 0 ? "ok" : "idle");
  setStatusDot("netDotLive", "ok");

  // Sync sidebar visibility after dashboard cards are toggled
  syncAllCockpitShellsVisibility();
}

function initCockpitShells() {
  Object.values(COCKPIT_SHELL_BY_TAB).forEach((shellId) => {
    const shell = document.getElementById(shellId);
    if (!shell) return;

    const nav = shell.querySelector(".or-settings-nav");
    nav?.addEventListener("click", (ev) => {
      const btn = ev.target instanceof Element ? ev.target.closest("[data-settings-target]") : null;
      if (!btn) return;
      selectShellGroup(shell, btn.getAttribute("data-settings-target") || "all");
    });

    const searchInput = shell.querySelector(".or-settings-search");
    searchInput?.addEventListener("input", () => {
      const q = searchInput.value.trim().toLowerCase();
      if (!q) {
        selectShellGroup(shell, "all");
        return;
      }
      shell.setAttribute("data-active-group", "search");
      shell.querySelectorAll(".or-settings-nav-btn").forEach((btn) => {
        btn.classList.remove("is-active");
        btn.setAttribute("aria-current", "false");
      });
      shell.querySelectorAll(".or-settings-pane").forEach((pane) => {
        const text = (pane.textContent || "").toLowerCase();
        pane.classList.toggle("is-group-visible", text.includes(q));
      });
    });

    // React automatically whenever cards inside a tab toggle `.hidden` (e.g. KYC, Carpool role, Demo mode)
    if (typeof MutationObserver === "function") {
      const obs = new MutationObserver(() => syncShellNavVisibility(shell));
      shell.querySelectorAll(".or-settings-pane").forEach((pane) => {
        obs.observe(pane, { attributes: true, attributeFilter: ["class"] });
      });
    }
    syncShellNavVisibility(shell);
  });

  // Keep GPS status dot synced with live pill changes (e.g. toggling Online/Offline)
  const gpsPill = document.getElementById("driverGpsStatusPill");
  if (gpsPill && typeof MutationObserver === "function") {
    const gpsObs = new MutationObserver(() => {
      const txt = (gpsPill.textContent || "").toLowerCase();
      setStatusDot("opsDotGps", txt.includes("online") ? "ok" : "idle");
    });
    gpsObs.observe(gpsPill, { childList: true, characterData: true, subtree: true });
  }

  // Keep Mural status dot synced with open-requests count badge
  const muralBadge = document.getElementById("tabBadgeOperacao");
  if (muralBadge && typeof MutationObserver === "function") {
    const muralObs = new MutationObserver(() => {
      const count = Number(muralBadge.textContent || 0);
      setStatusDot("opsDotMural", count > 0 ? "warn" : "idle");
    });
    muralObs.observe(muralBadge, { childList: true, characterData: true, subtree: true, attributes: true });
  }
}

export function switchCockpitTab(tabName) {
  const valid = ["operacao", "carteira", "rede", "conta"];
  if (!valid.includes(tabName)) tabName = "operacao";
  state.activeTab = tabName;
  for (const t of valid) {
    const panel = document.getElementById(`tab-${t}`);
    if (panel) panel.classList.toggle("hidden", t !== tabName);
  }
  document.querySelectorAll("#cockpitTabs .or-tab-btn").forEach((btn) => {
    const isAct = btn.dataset.tab === tabName;
    btn.classList.toggle("active", isAct);
    btn.setAttribute("aria-selected", isAct ? "true" : "false");
  });
  if (tabName === "operacao" && state.driverGpsMap) {
    setTimeout(() => state.driverGpsMap && state.driverGpsMap.invalidateSize(), 60);
  }
  if (tabName === "carteira" && state.authMode === "cookie") {
    loadWalletSummary();
    loadWalletConfigAndKeys();
  }
}

export function focusVehicleSettings() {
  switchCockpitTab("conta");
  selectSettingsGroup("veiculo", "conta");
  setTimeout(() => {
    const card = document.getElementById("vehicleCard");
    if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
    const firstEmpty = ["meVehicleModel", "meVehicleColor", "meVehiclePlate"]
      .map((id) => document.getElementById(id))
      .find((el) => el && !String(el.value || "").trim());
    (firstEmpty || document.getElementById("meVehiclePlate"))?.focus();
  }, 80);
}

export function updatePublicSlugPreview() {
  const input = document.getElementById("publicSlugInput");
  const prev = document.getElementById("publicSlugPreviewLine");
  if (!input || !prev) return;
  const clean = normalizeSlugPreview(input.value);
  const target = clean || state.activeDriverId || "seu-nome";
  prev.innerHTML = `Prévia: <code>${escapeHtml(`${state.currentPublicOrigin}/book/${target}`)}</code>`;
}

export async function savePublicSlug(resetToDefault) {
  const msg = document.getElementById("publicSlugMsg");
  const input = document.getElementById("publicSlugInput");
  const rawValue = resetToDefault ? "" : (input ? input.value.trim() : "");
  msg.textContent = "Salvando link personalizado...";
  try {
    const res = await fetch("/api/me/public-link", {
      method: "PUT",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ publicSlug: rawValue || null }),
    });
    const data = await res.json();
    if (!res.ok) {
      msg.innerHTML = `<span class="err">${escapeHtml(data.error || "Não foi possível salvar o link.")}</span>`;
      return;
    }
    state.currentPublicSlug = data.publicSlug || "";
    if (input) input.value = state.currentPublicSlug;
    msg.innerHTML = `<span class="ok">Link atualizado para <code>${escapeHtml(data.publicBookingUrl)}</code>!</span>`;
    if (window.openrideToast) window.openrideToast("Link público atualizado!", "success");
    await loadDashboard();
  } catch (err) {
    msg.innerHTML = `<span class="err">${escapeHtml(err instanceof Error ? err.message : "Erro ao salvar link.")}</span>`;
  }
}

export function copyDriverBookingLink() {
  const href = document.getElementById("bookLink").href;
  if (window.openrideCopyText) {
    window.openrideCopyText(href, "Link permanente copiado!");
  }
}

export function showLoggedOut(mode) {
  state.gatewayMode = mode || "real";
  state.walletLoadedOnce = false;
  document.getElementById("authCard").classList.remove("hidden");
  document.getElementById("driverHeaderCard").classList.add("hidden");
  document.getElementById("cockpitTabs").classList.add("hidden");
  for (const t of ["operacao", "carteira", "rede", "conta"]) {
    document.getElementById(`tab-${t}`).classList.add("hidden");
  }
  document.getElementById("logoutBtn").classList.add("hidden");
  // Security polish: wipe all form input values on logout!
  [
    "emailInput",
    "passwordInput",
    "pixKeyInput",
    "pixApiTokenInput",
    "deleteAccountPassword",
    "emailAlertAddress",
    "waAlertPhone",
    "currentPasswordInput",
    "newPasswordInput",
    "confirmNewPasswordInput",
    "meVehicleModel",
    "meVehicleYear",
    "meVehicleColor",
    "meVehiclePlate",
    "twofaCodeInput",
    "twofaDisablePwInput",
  ].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.value = "";
  });
  state.pendingTwoFaChallengeId = null;
  const twofaForm = document.getElementById("twofaLoginForm");
  const loginForm = document.getElementById("loginForm");
  if (twofaForm) twofaForm.classList.add("hidden");
  if (loginForm) loginForm.classList.remove("hidden");
  document.getElementById("legacyDemoBox").classList.toggle("hidden", mode !== "demo");
  if (state.driverEvtSource) {
    state.driverEvtSource.close();
    state.driverEvtSource = null;
  }
}

export function showLoggedIn(data) {
  state.gatewayMode = data.mode || "real";
  state.activeDriverId = data.driverId;
  state.currentPolicy = data.policy;
  state.financeStorageMode = data.financeStorageMode === "cloud_opt_in" ? "cloud_opt_in" : "local_first";
  renderWalletPrivacyBanner();

  document.getElementById("authCard").classList.add("hidden");
  document.getElementById("driverHeaderCard").classList.remove("hidden");
  document.getElementById("cockpitTabs").classList.remove("hidden");
  document.getElementById("alertsCard").classList.remove("hidden");
  document.getElementById("policyCard").classList.remove("hidden");
  document.getElementById("logoutBtn").classList.remove("hidden");

  // Hide dev/simulator buttons in mode=real
  const baseBtn = document.getElementById("driverBaseGpsBtn");
  if (baseBtn) baseBtn.classList.toggle("hidden", state.gatewayMode === "real");

  if (state.authMode === "cookie") {
    try {
      localStorage.setItem(
        "openride_last_driver_v1",
        JSON.stringify({ driverId: data.driverId, displayName: data.policy?.displayName || data.driverId }),
      );
    } catch {
      // ignore storage errors
    }
    document.getElementById("liveGpsCard").classList.remove("hidden");
    document.getElementById("whatsappAlertsCard").classList.remove("hidden");
    document.getElementById("pixCard").classList.remove("hidden");
    document.getElementById("avatarPrivacyCard").classList.remove("hidden");
    document.getElementById("vehicleCard").classList.remove("hidden");
    document.getElementById("twoFactorCard").classList.remove("hidden");
    document.getElementById("passwordCard").classList.remove("hidden");
    document.getElementById("privacyRightsCard").classList.remove("hidden");
    loadDriverVehicleCatalogOnce(data.vehicle?.features || []);
    renderAvatarAndPrivacy(data);
    renderAgentIdentitySection(data);
    renderTwoFactorSection(data.twoFactor, data.trustedDevices || []);
    renderDriverPushButtonState(data.pushSubscriptionsCount || 0);
    renderGoogleLinkStatus(Boolean(data.hasGoogleLinked));
    renderDriverGoogleDriveStatus(Boolean(data.googleDriveConnected));
    updateSettingsStatusDots(data);
    const termsBanner = document.getElementById("termsUpdateBanner");
    if (termsBanner) {
      termsBanner.classList.toggle("hidden", !data.needsTermsReacceptance);
      const verSpan = document.getElementById("termsUpdateTargetVersion");
      if (verSpan && data.currentTermsVersion) verSpan.textContent = data.currentTermsVersion;
    }
    if (data.vehicle && !isUserEditingInside("vehicleCard")) {
      document.getElementById("meVehicleModel").value = data.vehicle.model || "";
      const yrEl = document.getElementById("meVehicleYear");
      if (yrEl) yrEl.value = data.vehicle.year ? String(data.vehicle.year) : "";
      document.getElementById("meVehicleColor").value = data.vehicle.color || "";
      document.getElementById("meVehiclePlate").value = data.vehicle.plate || "";
      const featSet = new Set(data.vehicle.features || []);
      document.querySelectorAll("input[name='meVehicleFeature']").forEach((cb) => {
        cb.checked = featSet.has(cb.value);
      });
    }
    if (data.alertPrefs && !isUserEditingInside("whatsappAlertsCard")) {
      renderWhatsAppAlertPrefs(data.alertPrefs, data.whatsappProvider, data.emailProvider);
    }
    if (Array.isArray(data.partnerContacts)) {
      renderPartnerContacts(data.partnerContacts);
    }
    if (data.agentActive) {
      document.getElementById("peersCard").classList.remove("hidden");
      document.getElementById("openRequestsCard").classList.remove("hidden");
      document.getElementById("scheduleCard").classList.remove("hidden");
    } else {
      document.getElementById("peersCard").classList.add("hidden");
      document.getElementById("openRequestsCard").classList.add("hidden");
      document.getElementById("scheduleCard").classList.add("hidden");
    }
    if (data.requireKyc && data.verification) {
      renderKycCard(
        data.verification,
        data.verificationDocs || [],
        data.agentActive,
        data.missingRequiredKinds || [],
        data.vehicleReadiness || null,
        data.roleCompliance || null,
      );
    } else {
      document.getElementById("kycCard").classList.add("hidden");
    }

    const vehReady = data.vehicleReadiness || {
      required: true,
      complete: Boolean(data.vehicle?.model && data.vehicle?.color && data.vehicle?.plate),
      missingFields: [],
    };
    state.vehicleReadinessRequired = vehReady.required !== false;
    const vehFieldLabels = {
      model: "modelo do carro",
      color: "cor do carro",
      plate: "placa do carro",
    };
    const missingVehList = Array.isArray(vehReady.missingFields)
      ? vehReady.missingFields.map((f) => vehFieldLabels[f] || f)
      : [];
    const missingVehStr =
      missingVehList.length > 1
        ? `${missingVehList.slice(0, -1).join(", ")} e ${missingVehList[missingVehList.length - 1]}`
        : missingVehList[0] || "modelo, cor e placa do carro";
    const vehBanner = document.getElementById("vehicleRequiredBanner");
    const vehBannerText = document.getElementById("vehicleRequiredBannerText");
    if (vehBanner) {
      const showVehBanner = Boolean(vehReady.required && !vehReady.complete);
      vehBanner.classList.toggle("hidden", !showVehBanner);
      if (showVehBanner && vehBannerText) {
        vehBannerText.innerHTML =
          `para deixar seu perfil disponível para clientes cotarem e receber agendamentos de corrida, você precisa cadastrar: <strong>${escapeHtml(missingVehStr)}</strong> (conforme seu CRLV-e).`;
      }
    }
    const vehPill = document.getElementById("vehicleReadinessPill");
    const vehNotice = document.getElementById("vehicleReadinessNotice");
    if (vehPill) {
      if (!vehReady.required) {
        vehPill.className = "pill";
        vehPill.textContent = "Opcional para sua categoria";
      } else if (vehReady.complete) {
        vehPill.className = "pill";
        vehPill.textContent = "✓ Veículo pronto para corridas";
      } else {
        vehPill.className = "pill demo";
        vehPill.textContent = "⚠️ Falta placa/dados obrigatórios";
      }
    }
    if (vehNotice) {
      const showNotice = Boolean(vehReady.required && !vehReady.complete);
      vehNotice.classList.toggle("hidden", !showNotice);
      if (showNotice) {
        vehNotice.innerHTML = `<strong>⚠️ Obrigatório para receber corridas:</strong> faltam <strong>${escapeHtml(missingVehStr)}</strong>. Assim que você salvar abaixo, seu perfil libera automaticamente para cotações (se a CNH+EAR e o CRLV-e já estiverem aprovados).`;
      }
    }
    initDriverGpsMap(data.policy.baseLocation, data.agentActive);
    restorePersistedOnlineState(data.onlineState, data.agentActive);
    const pixStatus = document.getElementById("pixStatus");
    const dpo = data.directPaymentOptions || {};
    const extras = [];
    if (dpo.tapToPayEnabled) extras.push("Google Pay / Cartão no embarque");
    if (dpo.hasPaymentLink) {
      extras.push(
        `Link ${escapeHtml(dpo.paymentLinkProviderLabel || "oficial")}${dpo.paymentLinkHost ? ` (${escapeHtml(dpo.paymentLinkHost)})` : ""}`,
      );
    }
    if (dpo.cashEnabled) extras.push("Dinheiro");
    const apiNote = data.hasExternalPixApiConfigured
      ? ` · API Pix externa ativa (${escapeHtml(data.pixApiProvider || "configurada")})`
      : "";
    const extrasHtml = extras.length > 0 ? ` · Ativos: <strong>${extras.join(" · ")}</strong>` : "";
    pixStatus.innerHTML = data.hasPixKeyConfigured
      ? `Status: <span class="tag-ok">Chave Pix configurada</span> (protegida no servidor)${extrasHtml}${apiNote}`
      : `Status: <span class="tag-blk">Chave Pix não configurada</span>${extrasHtml} — cadastre abaixo para emitir Pix Copia e Cola automático.`;
    if (!isUserEditingInside("pixCard")) {
      const tapEl = document.getElementById("tapToPayEnabledCheck");
      const cashEl = document.getElementById("cashEnabledCheck");
      if (tapEl) tapEl.checked = Boolean(dpo.tapToPayEnabled);
      if (cashEl) cashEl.checked = Boolean(dpo.cashEnabled);
      const bg = data.byokGateway || {};
      const byokSel = document.getElementById("byokProviderSelect");
      const byokChk = document.getElementById("byokEnabledCheck");
      if (byokSel && (bg.provider === "stripe" || bg.provider === "mercadopago")) byokSel.value = bg.provider;
      if (byokChk) byokChk.checked = Boolean(bg.enabled);
    }
    const bgStatus = document.getElementById("byokGatewayStatus");
    const bgUrl = document.getElementById("byokWebhookUrlCode");
    if (bgUrl && data.byokGateway?.webhookUrl) bgUrl.textContent = data.byokGateway.webhookUrl;
    if (bgStatus) {
      const bg = data.byokGateway || {};
      bgStatus.innerHTML = bg.ready
        ? `Status: <span class="tag-ok">Ativo (${escapeHtml(bg.provider)})</span> · Pré-autorização Hold → Capture habilitada`
        : bg.hasSecretKey || bg.hasWebhookSecret
          ? `Status: <span class="tag-blk">Incompleto</span> (chave=${bg.hasSecretKey ? "OK" : "falta"} · webhook=${bg.hasWebhookSecret ? "OK" : "falta"})`
          : `Status: <span class="muted">Desativado (opcional)</span>`;
    }
    const warnEl = document.getElementById("pixPrepaidWarning");
    if (warnEl) {
      const showWarn =
        data.mode === "real" &&
        state.currentPolicy.defaultPaymentMode === "pix_api_prepaid" &&
        !data.hasExternalPixApiConfigured;
      warnEl.classList.toggle("hidden", !showWarn);
    }
    if (data.agentActive) {
      loadPeers();
      loadPartnerContacts();
      loadOpenRequests();
    }
    initDefaultBlockInputs();
  } else {
    document.getElementById("kycCard").classList.add("hidden");
    document.getElementById("liveGpsCard").classList.add("hidden");
    document.getElementById("whatsappAlertsCard").classList.add("hidden");
    document.getElementById("peersCard").classList.add("hidden");
    document.getElementById("pixCard").classList.add("hidden");
    document.getElementById("avatarPrivacyCard").classList.add("hidden");
    document.getElementById("vehicleCard").classList.add("hidden");
    document.getElementById("twoFactorCard").classList.add("hidden");
    document.getElementById("passwordCard").classList.add("hidden");
    document.getElementById("openRequestsCard").classList.add("hidden");
    document.getElementById("privacyRightsCard").classList.add("hidden");
    document.getElementById("scheduleCard").classList.remove("hidden");
    initDefaultBlockInputs();
  }

  const pill = document.getElementById("sessionPill");
  if (state.authMode === "cookie") {
    pill.className = "pill";
    pill.textContent = "Sessão Privada Segura";
  } else {
    pill.className = "pill demo";
    pill.textContent = "Sessão Demo Local";
  }

  document.getElementById("driverDisplayName").textContent = data.policy.displayName;
  const doneCount = Number(data.completedRidesCount || 0);
  const isTowPrimary = data.primaryRole === "roadside.tow_truck";
  const doneTxt = isTowPrimary
    ? `${doneCount} ${doneCount === 1 ? "atendimento concluído" : "atendimentos concluídos"}`
    : `${doneCount} ${doneCount === 1 ? "viagem concluída" : "viagens concluídas"}`;
  const vehicleClassLabels = { sedan: "Sedan", suv: "SUV", executive: "Executivo", van: "Van" };
  const classTxt = isTowPrimary
    ? data.jobTitle || "Guincho Plataforma & Resgate"
    : vehicleClassLabels[data.policy.vehicleClass] || data.policy.vehicleClass;
  document.getElementById("driverSubInfo").textContent =
    `${data.policy.serviceArea.city}/${data.policy.serviceArea.state} · ${classTxt} · ${doneTxt}${data.email ? " · " + data.email : ""}`;

  // Wave 9.2 fix: ALWAYS use server-resolved publicBookingUrl & lock sharing until KYC APPROVED!
  // Never leak loopback/0.0.0.0 links when opened on a real public domain (e.g. https://openride.network).
  const browserIsLocal = location.hostname === "127.0.0.1" || location.hostname === "localhost";
  const serverBaseUrl = String(data.publicBaseUrl || "");
  const serverBaseIsLocal = /^https?:\/\/(127\.0\.0\.1|localhost|0\.0\.0\.0)(:\d+)?(\/|$)/i.test(serverBaseUrl);
  state.currentPublicOrigin =
    serverBaseUrl && (browserIsLocal || !serverBaseIsLocal)
      ? serverBaseUrl.replace(/\/+$/, "")
      : location.origin;
  state.currentPublicSlug = data.publicSlug || "";
  const slugOrId = state.currentPublicSlug || data.driverId;
  const bookUrl = `${state.currentPublicOrigin}/book/${encodeURIComponent(slugOrId)}`;
  const linkEl = document.getElementById("bookLink");
  const openBookBtn = document.getElementById("openBookBtn");
  const shareWaBtn = document.getElementById("shareBookLinkWaBtn");
  const activeRow = document.getElementById("publicLinkActiveRow");
  const lockedNote = document.getElementById("publicLinkLockedNote");
  const lockedReason = document.getElementById("publicLinkLockedReason");
  const lockedVehBtn = document.getElementById("publicLinkLockedVehicleBtn");
  const previewCode = document.getElementById("bookLinkPreviewCode");
  const isVehReady = data.vehicleReadiness ? Boolean(data.vehicleReadiness.complete) : true;
  const isPublicReady = Boolean(data.agentActive) || (!data.requireKyc && isVehReady);

  linkEl.href = bookUrl;
  linkEl.textContent = bookUrl;
  openBookBtn.href = `/book/${encodeURIComponent(slugOrId)}`;
  if (shareWaBtn) {
    const shareText = `Olá! Agende sua corrida particular comigo sem taxa de plataforma pelo meu link permanente no OpenRide: ${bookUrl}`;
    shareWaBtn.href = `https://wa.me/?text=${encodeURIComponent(shareText)}`;
  }
  if (previewCode) previewCode.textContent = bookUrl;
  const previewBtn = document.getElementById("previewBookLinkBtn");
  if (previewBtn) {
    previewBtn.href = `/book/${encodeURIComponent(slugOrId)}?preview=1`;
  }
  if (activeRow) activeRow.classList.toggle("hidden", !isPublicReady);
  if (lockedNote) lockedNote.classList.toggle("hidden", isPublicReady);
  if (lockedReason && !isPublicReady) {
    const kycApproved = !data.requireKyc || data.verification?.status === "APPROVED";
    const cnhReqLabel = data.roleCompliance?.earRequired === false ? "CNH válida" : "CNH + EAR";
    const vehNoun = isTowPrimary ? "caminhão / guincho" : "veículo";
    if (kycApproved && !isVehReady) {
      lockedReason.innerHTML =
        `Sua documentação já está <strong>aprovada</strong>! Para liberar seu link para cotações e chamados, falta apenas cadastrar o <strong>modelo, a cor e a placa do ${vehNoun}</strong> (conforme o CRLV-e) em <em>Configurações → Veículo</em>.`;
    } else if (!kycApproved && !isVehReady) {
      lockedReason.innerHTML =
        `Ele libera automaticamente assim que sua <strong>${cnhReqLabel}</strong> e seu <strong>CRLV-e</strong> forem aprovados <strong>e</strong> você cadastrar o <strong>modelo, a cor e a placa do ${vehNoun}</strong>. Enquanto isso, sua aba <strong>🪙 Carteira</strong> já está liberada!`;
    } else {
      lockedReason.innerHTML =
        `Ele libera para seus clientes automaticamente assim que sua <strong>${cnhReqLabel}</strong> e seu <strong>CRLV-e</strong> forem aprovados. Enquanto isso, sua aba <strong>🪙 Carteira (Lucro Real R$/h)</strong> já está 100% liberada para uso!`;
    }
  }
  if (lockedVehBtn) {
    lockedVehBtn.classList.toggle("hidden", isVehReady);
  }
  openBookBtn.classList.toggle("hidden", !isPublicReady);

  const prefixEl = document.getElementById("publicSlugOriginPrefix");
  if (prefixEl) prefixEl.textContent = `${state.currentPublicOrigin}/book/`;
  if (!isUserEditingInside("publicSlugEditorBox")) {
    const slugInput = document.getElementById("publicSlugInput");
    if (slugInput) slugInput.value = state.currentPublicSlug;
    updatePublicSlugPreview();
  }

  // Do not overwrite policy inputs if driver is currently typing in #policyCard
  if (!isUserEditingInside("policyCard")) {
    document.getElementById("pricePerKm").value = (state.currentPolicy.pricePerKmCents / 100).toFixed(2);
    document.getElementById("minFare").value = (state.currentPolicy.minFareCents / 100).toFixed(2);
    document.getElementById("operatingCost").value = (state.currentPolicy.operatingCostPerKmCents / 100).toFixed(2);
    document.getElementById("minNetPerKm").value = (state.currentPolicy.minNetPerKmCents / 100).toFixed(2);
    const maxDeadEl = document.getElementById("maxDeadheadKm");
    if (maxDeadEl) maxDeadEl.value = String(state.currentPolicy.maxDeadheadKm ?? 25);
    const extraWaitEl = document.getElementById("extraWaitPerMin");
    if (extraWaitEl) {
      const waitBrl = (state.currentPolicy.extraWaitPerMinCents ?? 100) / 100;
      extraWaitEl.value = waitBrl.toFixed(2);
      const hintEl = document.getElementById("extraWaitHourlyHint");
      if (hintEl) hintEl.textContent = `Equivale a R$ ${(waitBrl * 60).toFixed(2).replace(".", ",")}/hora parada`;
    }
    const freeGraceEl = document.getElementById("freeGraceMin");
    if (freeGraceEl) {
      freeGraceEl.value = String(state.currentPolicy.cancellationPolicy?.freeGraceMinutesAfterBooking ?? 5);
    }
    document.getElementById("paymentModeSelect").value =
      state.currentPolicy.defaultPaymentMode || "pix_on_pickup";
    document.getElementById("freeCancelHours").value = String(
      state.currentPolicy.cancellationPolicy?.freeCancelMinHoursBeforePickup ?? 1,
    );
    document.getElementById("lateRefundPercent").value = String(
      state.currentPolicy.cancellationPolicy?.latePassengerRefundPercent ?? 80,
    );
  }

  const settlementsByBooking = new Map(
    (data.settlements || []).map((st) => [st.bookingId, st]),
  );
  const contactsByBooking = data.passengerContactsByBooking || {};
  const notesByBooking = data.passengerNotesByBooking || {};
  const paxProfilesByBooking = data.passengerProfilesByBooking || {};
  state.latestTrackingsByBooking = new Map(
    (data.trackings || []).map((t) => [t.bookingId, t]),
  );

  const list = document.getElementById("slotsList");
  const confirmedCount = (data.activeSlots || []).filter(
    (s) => s.status === "CONFIRMED" && !String(s.passengerId || "").startsWith("manual:"),
  ).length;
  const opBadge = document.getElementById("tabBadgeOperacao");
  if (opBadge) {
    opBadge.textContent = String(confirmedCount);
    opBadge.classList.toggle("hidden", confirmedCount === 0);
  }

  if (!data.activeSlots || data.activeSlots.length === 0) {
    list.innerHTML = "Nenhuma reserva ou bloqueio ativo.";
  } else {
    list.innerHTML = data.activeSlots
      .map((s) => {
        const isManual = String(s.passengerId || "").startsWith("manual:");
        const st = s.bookingId ? settlementsByBooking.get(s.bookingId) : undefined;
        const trk = s.bookingId ? state.latestTrackingsByBooking.get(s.bookingId) : undefined;
        const liveStatus =
          trk?.liveStatus ||
          (st?.rideStatus === "COMPLETED" ? "COMPLETED" : "CONFIRMED");
        const isCompleted = liveStatus === "COMPLETED";
        const isInProgress = liveStatus === "IN_PROGRESS";
        const isEnRoute = liveStatus === "EN_ROUTE_PICKUP";
        const isArrived = liveStatus === "ARRIVED_PICKUP";

        const statusBadgeMap = {
          CONFIRMED: `<span class="tag-ok">CONFIRMADA</span>`,
          EN_ROUTE_PICKUP: `<span class="tag-blk">A CAMINHO (EMBARQUE)</span>`,
          ARRIVED_PICKUP: `<span class="tag-blk" style="color:var(--green);">CHEGOU AO EMBARQUE</span>`,
          IN_PROGRESS: `<span class="tag-ok" style="color:var(--accent);">EM ANDAMENTO (ROTA ATIVA)</span>`,
          COMPLETED: `<span class="tag-ok">CONCLUÍDA</span>`,
          CANCELLED: `<span class="tag-err">CANCELADA</span>`,
        };
        const badge = isManual
          ? `<span class="tag-blk">BLOQUEIO MANUAL</span>`
          : statusBadgeMap[liveStatus] || `<span class="tag-ok">${escapeHtml(s.status)}</span>`;

        const paxProf = s.bookingId ? paxProfilesByBooking[s.bookingId] : null;
        const paxNameLabel = paxProf?.displayName || s.passengerId;
        const paxTrustHtml =
          !isManual && paxProf
            ? `<div class="muted" style="font-size:0.8rem;margin-top:3px;">👤 <strong>${escapeHtml(paxNameLabel)}</strong>${paxProf.verifiedAccount ? ` <span class="pill" style="font-size:0.68rem;">✓ ${paxProf.authProvider === "google" ? "Google" : "Verificado"}</span>` : ""} · ${Number(paxProf.totalRequestedRides || 0)} corridas (${Number(paxProf.completedRidesCount || 0)} concluídas)${paxProf.approvedRatingAvg ? ` · ★ ${Number(paxProf.approvedRatingAvg).toFixed(1)}` : ""}</div>`
            : "";
        const paxNotes = s.bookingId ? notesByBooking[s.bookingId] : undefined;
        const notesMeta = paxNotes
          ? `<div class="muted" style="font-size:0.79rem;margin-top:2px;">Obs.: ${escapeHtml(paxNotes)}</div>`
          : "";
        const sosMeta = trk?.sosAlert
          ? `<div style="margin-top:4px;color:var(--red,#ef4444);font-weight:700;font-size:0.82rem;">🚨 ALERTA SOS ATIVO (${escapeHtml(trk.sosAlert.triggeredBy)})</div>`
          : "";
        const recMeta =
          trk?.recordingStatus && (trk.recordingStatus.passengerActive || trk.recordingStatus.driverActive)
            ? `<div style="margin-top:3px;font-size:0.78rem;color:var(--accent);">🎙️ Gravação de segurança ativa nesta corrida</div>`
            : "";
        const payMeta = st ? ` · ${escapeHtml(formatPayStatus(st.paymentStatus))}` : "";
        const routeMeta =
          trk?.pickupLabel && trk?.dropoffLabel
            ? `<div class="muted" style="font-size:0.8rem;">Rota: ${escapeHtml(trk.pickupLabel)} → ${escapeHtml(trk.dropoffLabel)}</div>`
            : "";
        const rawContact = s.bookingId ? contactsByBooking[s.bookingId] : undefined;
        const waDigits = normalizeWaDigits(rawContact);
        const contactMeta = rawContact
          ? `<div style="font-size:0.82rem;margin-top:3px;color:var(--green);">Contato do passageiro: <strong>${escapeHtml(rawContact)}</strong>${waDigits.length >= 12 ? ` · <a href="https://wa.me/${escapeHtml(waDigits)}" target="_blank" rel="noopener">Abrir WhatsApp ↗</a>` : ""}</div>`
          : "";
        const navLinks = trk?.navigationLinks;
        const mapsLinksMeta =
          !isManual && navLinks
            ? `<div class="or-maps-links-row">
                <a class="or-maps-link-btn" href="${escapeHtml(navLinks.pickupNavigationUrl)}" target="_blank" rel="noopener">📍 Ir até Embarque / GPS (Maps ↗)</a>
                <a class="or-maps-link-btn primary-route" href="${escapeHtml(navLinks.fullRouteUrl)}" target="_blank" rel="noopener">🗺️ Rota Completa A → B (Maps ↗)</a>
                ${trk?.shareTrackingUrl ? `<a class="or-maps-link-btn" href="${escapeHtml(trk.shareTrackingUrl)}" target="_blank" rel="noopener">🔗 Rastreio Compartilhado ↗</a>` : ""}
              </div>`
            : "";

        const boardingBadge =
          !isManual && s.bookingId
            ? ` <span class="pill" style="font-family:var(--font-mono);font-size:0.74rem;">Embarque ${escapeHtml(deriveBoardingCode(s.bookingId))}</span>` +
              (trk?.boardingPinVerifiedAtIso
                ? ` <span class="tag-ok" style="font-size:0.74rem;">✓ PIN validado</span>`
                : trk?.passengerBoardingConfirmedAtIso
                  ? ` <span class="tag-ok" style="font-size:0.74rem;">✓ Passageiro confirmou embarque</span>`
                  : "")
            : "";

        let actionsHtml = "";
        if (isManual && state.authMode === "cookie") {
          const sid = escapeHtml(s.slotId);
          actionsHtml = `<div class="slot-actions"><button type="button" class="danger small" data-slot-action="unblock" data-slot-id="${sid}">Desbloquear</button></div>`;
        } else if (!isManual && s.bookingId && state.authMode === "cookie" && !isCompleted) {
          const bid = escapeHtml(s.bookingId);
          const btns = [];
          btns.push(`<button type="button" class="secondary small" data-slot-action="chat" data-booking-id="${bid}">💬 Chat</button>`);
          btns.push(`<button type="button" class="secondary small" data-slot-action="safety" data-booking-id="${bid}">🎙️ Gravar / SOS</button>`);
          if (liveStatus === "CONFIRMED") {
            btns.push(`<button type="button" class="secondary small" data-slot-action="status" data-booking-id="${bid}" data-status="EN_ROUTE_PICKUP">🚗 A Caminho</button>`);
          }
          if (liveStatus === "CONFIRMED" || isEnRoute) {
            btns.push(`<button type="button" class="secondary small" data-slot-action="status" data-booking-id="${bid}" data-status="ARRIVED_PICKUP">📍 Cheguei</button>`);
          }
          if (liveStatus === "CONFIRMED" || isEnRoute || isArrived) {
            btns.push(`<button type="button" class="small" data-slot-action="status" data-booking-id="${bid}" data-status="IN_PROGRESS">▶️ Iniciar Corrida (PIN)</button>`);
          }
          if (isEnRoute || isArrived || isInProgress) {
            btns.push(`<button type="button" class="secondary small" data-slot-action="gps" data-booking-id="${bid}">Enviar GPS Real</button>`);
            if (state.gatewayMode !== "real") {
              btns.push(`<button type="button" class="secondary small" data-slot-action="advance" data-booking-id="${bid}">Avançar na Rota (Demo)</button>`);
            }
          }
          if (
            !st?.paymentConfirmedByDriverAtIso &&
            st?.paymentStatus !== "pay_on_pickup_confirmed" &&
            st?.paymentStatus !== "paid_pix_api" &&
            st?.paymentStatus !== "captured"
          ) {
            btns.push(`<button type="button" class="secondary small" data-slot-action="confirm-payment" data-booking-id="${bid}">💳 Confirmar Pagamento Recebido</button>`);
          }
          btns.push(`<button type="button" class="green small" data-slot-action="complete" data-booking-id="${bid}">🏁 Concluir Corrida</button>`);
          if (isInProgress) {
            btns.push(`<button type="button" class="danger small" data-slot-action="interrupt" data-booking-id="${bid}">Interromper (Motivo Obrigatório)</button>`);
          } else {
            btns.push(`<button type="button" class="danger small" data-slot-action="cancel" data-booking-id="${bid}">Cancelar</button>`);
          }
          actionsHtml = `<div class="slot-actions">${btns.join("")}</div>`;
        }

        return `<div class="slot">
          <div>${badge}${boardingBadge} · ${escapeHtml(formatLocalPtBr(s.startAtIso))} → ${escapeHtml(formatLocalPtBr(s.endAtIso))} · <code>${escapeHtml(s.bookingId || s.slotId)}</code>${payMeta}${paxTrustHtml}${routeMeta}${notesMeta}${contactMeta}${sosMeta}${recMeta}${mapsLinksMeta}</div>
          ${actionsHtml}
        </div>`;
      })
      .join("");
  }

  const stList = document.getElementById("settlementsList");
  if (!data.settlements || data.settlements.length === 0) {
    stList.innerHTML = "Nenhuma corrida registrada ainda.";
  } else {
    stList.innerHTML = data.settlements
      .map((st) => {
        const rideTag =
          st.rideStatus === "COMPLETED"
            ? `<span class="tag-ok">CONCLUÍDA</span>`
            : st.rideStatus === "CANCELLED"
              ? `<span class="tag-err">CANCELADA (${escapeHtml(st.cancelledBy || "-")})</span>`
              : `<span class="tag-blk">CONFIRMADA</span>`;
        const retryBtn =
          state.authMode === "cookie" && st.paymentStatus === "refund_pending"
            ? `<button type="button" class="secondary small" data-settlement-action="retry-refund" data-booking-id="${escapeHtml(st.bookingId)}">Reprocessar Estorno Pix</button>`
            : "";
        const recBtn =
          state.authMode === "cookie" && st.rideStatus === "COMPLETED"
            ? `<button type="button" class="secondary small" data-settlement-action="recommend" data-booking-id="${escapeHtml(st.bookingId)}">⭐ Recomendar Passageiro</button>`
            : "";
        const refundInfo =
          st.refundedCents > 0
            ? ` · Estorno: R$ ${formatCents(st.refundedCents)}${st.refundId ? ` (${escapeHtml(st.refundId)})` : ""}`
            : "";
        return `<div class="slot">
          <div>${rideTag} · <code>${escapeHtml(st.bookingId)}</code> · R$ ${formatCents(st.grossFareCents)} · ${escapeHtml(formatPayStatus(st.paymentStatus))}${refundInfo}</div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">${retryBtn}${recBtn}</div>
        </div>`;
      })
      .join("");
  }

  syncAllCockpitShellsVisibility();
  switchCockpitTab(state.activeTab);

  if (!state.driverEvtSource) {
    connectLiveAlerts();
  }
}

export async function bootstrap() {
  const cfgPromise = window.openrideGetPublicConfig
    ? window.openrideGetPublicConfig()
    : fetch("/api/public/config").then((r) => (r.ok ? r.json() : null));
  cfgPromise
    .then((cfg) => {
      state.driverGoogleOAuthEnabled = Boolean(cfg?.googleOAuthEnabled);
      const gBtn = document.getElementById("driverGoogleLoginBtn");
      if (gBtn && state.driverGoogleOAuthEnabled) gBtn.classList.remove("hidden");
      // Re-render Google link & Drive rows in case loadDashboard() completed before /api/public/config!
      renderGoogleLinkStatus(state.lastGoogleLinkedState);
      renderDriverGoogleDriveStatus(state.lastGoogleDriveConnected);
    })
    .catch(() => {});

  const qs = new URLSearchParams(location.search);
  const twoFactorChallengeParam = qs.get("twoFactorChallenge");
  const twoFactorMethodParam = qs.get("twoFactorMethod");
  const googleLinkRequired = qs.get("googleLinkRequired");
  const googleLinked = qs.get("googleLinked");
  const driveConnected = qs.get("driveConnected");
  const oauthError = qs.get("oauthError");
  const resetToken = qs.get("resetToken");
  if (resetToken) {
    const wrap = document.getElementById("resetPasswordWrap");
    const hidden = document.getElementById("resetTokenHidden");
    if (wrap && hidden) {
      hidden.value = resetToken;
      wrap.classList.remove("hidden");
    }
    // RT-P2-11: Strip resetToken from browser URL/history/Referer immediately
    if (window.history && window.history.replaceState) {
      const cleanUrl = new URL(location.href);
      cleanUrl.searchParams.delete("resetToken");
      window.history.replaceState({}, "", cleanUrl.pathname + cleanUrl.search + cleanUrl.hash);
    }
  }

  const rawHash = location.hash.replace("#", "");
  const tabParam = qs.get("tab") || rawHash;
  const sectionParam = qs.get("section");
  let pendingDeepLinkSection = null;
  if (rawHash === "privacyRightsCard") {
    state.activeTab = "conta";
    pendingDeepLinkSection = "privacidade";
  } else if (["operacao", "carteira", "rede", "conta"].includes(tabParam)) {
    state.activeTab = tabParam;
    if (sectionParam) {
      pendingDeepLinkSection = sectionParam;
    }
  }

  try {
    const meRes = await fetch("/api/auth/me", { credentials: "same-origin" });
    const me = await meRes.json();
    if (meRes.ok && me.authenticated) {
      state.authMode = "cookie";
      await loadDashboard();
      if (pendingDeepLinkSection) {
        selectSettingsGroup(pendingDeepLinkSection, state.activeTab);
      }
      if (googleLinked === "1") {
        if (window.openrideToast) window.openrideToast("Conta Google vinculada com sucesso!", "success");
        history.replaceState({}, "", location.pathname + location.hash);
      }
      if (driveConnected === "1") {
        if (window.openrideToast) window.openrideToast("☁️ Google Drive conectado para backup de gravações de segurança!", "success");
        history.replaceState({}, "", location.pathname + location.hash);
      }
      if (rawHash === "privacyRightsCard") {
        setTimeout(() => {
          const target = document.getElementById("privacyRightsCard");
          if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 120);
      }
      return;
    }
    if (me.mode === "demo" && state.legacyToken && state.urlDriverId) {
      state.authMode = "legacy-token";
      await loadDashboard();
      return;
    }
    showLoggedOut(me.mode || "real");
    if (twoFactorChallengeParam) {
      state.pendingTwoFaChallengeId = twoFactorChallengeParam;
      document.getElementById("loginForm").classList.add("hidden");
      document.getElementById("twofaLoginForm").classList.remove("hidden");
      document.getElementById("twofaPromptMsg").textContent =
        twoFactorMethodParam === "email"
          ? "Login Google confirmado. Digite o código de 6 dígitos enviado para o seu e-mail (ou código de recuperação)."
          : "Login Google confirmado. Digite o código de 6 dígitos do seu app autenticador (TOTP).";
      document.getElementById("twofaCodeInput").focus();
      history.replaceState({}, "", location.pathname);
    } else if (googleLinkRequired === "1") {
      document.getElementById("authMsg").innerHTML = `<span class="err">Já existe conta com este e-mail. Por segurança, faça login com senha e clique em "Vincular conta Google" na aba Conta.</span>`;
      history.replaceState({}, "", location.pathname);
    } else if (oauthError) {
      document.getElementById("authMsg").innerHTML = `<span class="err">Falha no login Google (${escapeHtml(oauthError)}). Tente novamente.</span>`;
      history.replaceState({}, "", location.pathname);
    }
  } catch {
    // Offline resilience: allow opening Local-First Wallet from IndexedDB if driver logged in previously on this device!
    let cached = null;
    try {
      cached = JSON.parse(localStorage.getItem("openride_last_driver_v1") || "null");
    } catch {
      cached = null;
    }
    if (cached && cached.driverId) {
      state.authMode = "cookie";
      state.activeDriverId = cached.driverId;
      state.financeStorageMode = "local_first";
      document.getElementById("authCard").classList.add("hidden");
      document.getElementById("driverHeaderCard").classList.remove("hidden");
      document.getElementById("cockpitTabs").classList.remove("hidden");
      document.getElementById("driverDisplayName").textContent = cached.displayName || cached.driverId;
      document.getElementById("driverSubInfo").textContent = "Modo Offline · Carteira disponível sem internet";
      const pill = document.getElementById("sessionPill");
      if (pill) {
        pill.className = "pill demo";
        pill.textContent = "Offline · Carteira no Aparelho";
      }
      initDefaultBlockInputs();
      switchCockpitTab("carteira");
    } else {
      showLoggedOut("real");
      document.getElementById("authMsg").innerHTML = `<span class="err">Sem conexão com o servidor no momento. Reconecte-se para fazer login.</span>`;
    }
  }
}

const DRIVER_CLICK_ACTIONS = {
  logout: () => logout(),
  copyDriverBookingLink: () => copyDriverBookingLink(),
  switchCockpitTab: (arg) => switchCockpitTab(arg),
  savePublicSlug: (arg) => savePublicSlug(arg === "true"),
  cancelTwoFaLogin: () => cancelTwoFaLogin(),
  uploadKycDocument: (arg) => uploadKycDocument(arg),
  toggleDriverLiveGps: () => toggleDriverLiveGps(),
  openLiveCentralWindow: () => openLiveCentralWindow(),
  enableDriverWebPush: () => enableDriverWebPush(),
  disableDriverWebPush: () => disableDriverWebPush(),
  sendBasePositionOnline: () => sendBasePositionOnline(),
  loadOpenRequests: () => loadOpenRequests(),
  blockWindow: () => blockWindow(),
  loadWalletSummary: () => loadWalletSummary(),
  downloadWalletCsv: (arg) => downloadWalletCsv(arg),
  toggleFinanceCloudOptIn: () => toggleFinanceCloudOptIn(),
  setWalletPeriod: (arg) => setWalletPeriod(arg),
  applyCpkToPolicyGuard: () => applyCpkToPolicyGuard(),
  saveVehicleAndGoals: () => saveVehicleAndGoals(),
  submitFinanceEntry: () => submitFinanceEntry(),
  submitManualShift: () => submitManualShift(),
  importWalletCsv: () => importWalletCsv(),
  createFinanceApiKey: () => createFinanceApiKey(),
  issueFinanceA2aToken: () => issueFinanceA2aToken(),
  saveWhatsAppAlertPrefs: () => saveWhatsAppAlertPrefs(),
  searchWatchCenter: () => searchWatchCenter(),
  useGpsForWatchCenter: () => useGpsForWatchCenter(),
  useBaseForWatchCenter: () => useBaseForWatchCenter(),
  sendEmailAlertTest: () => sendEmailAlertTest(),
  sendWhatsAppAlertTest: () => sendWhatsAppAlertTest(),
  addTrustedPeer: () => addTrustedPeer(),
  addPartnerContact: () => addPartnerContact(),
  closeManualHandoffModal: () => closeManualHandoffModal(),
  copyLastPrivateHandoffText: () => copyLastPrivateHandoffText(),
  goToPartnerContacts: () => {
    closeManualHandoffModal();
    switchCockpitTab("rede");
    selectSettingsGroup("parceiros", "rede");
    setTimeout(() => {
      document.getElementById("partnerContactName")?.focus();
    }, 80);
  },
  enableBrowserNotifications: () => enableBrowserNotifications(),
  savePolicy: () => savePolicy(),
  savePixKey: () => savePixKey(),
  saveByokGateway: () => saveByokGateway(false),
  clearByokGateway: () => saveByokGateway(true),
  uploadDriverAvatar: () => uploadDriverAvatar(),
  deleteDriverAvatar: () => deleteDriverAvatar(),
  saveVehicleInfo: () => saveVehicleInfo(),
  focusVehicleSettings: () => focusVehicleSettings(),
  beginTotp2faSetup: () => beginTotp2faSetup(),
  enableEmail2fa: () => enableEmail2fa(),
  confirmTotp2faSetup: () => confirmTotp2faSetup(),
  revokeAllTrustedDevices: () => revokeAllTrustedDevices(),
  disableDriver2fa: () => disableDriver2fa(),
  changeDriverPassword: () => changeDriverPassword(),
  exportMyLgpdData: () => exportMyLgpdData(),
  purgeServerFinanceOnly: () => purgeServerFinanceOnly(),
  deleteMyDriverAccount: () => deleteMyDriverAccount(),
  closeDriverChat: () => closeDriverChat(),
  closeDriverSafetyModal: () => closeDriverSafetyModal(),
  triggerDriverSos: () => triggerDriverSos(),
  startDriverGoogleLink: () => startDriverGoogleLink(),
  unlinkDriverGoogle: () => unlinkDriverGoogle(),
  disconnectDriverGoogleDrive: () => disconnectDriverGoogleDrive(),
  sendDriverBookingNudge: () => sendDriverBookingNudge(),
  copyAgentDid: () => copyAgentDid(),
  copyAgentCardUrl: () => copyAgentCardUrl(),
  saveAgentIdentityProfile: (_arg, el) => saveAgentIdentityProfile(el),
  publishCarpoolRoute: (_arg, el) => publishCarpoolRoute(el),
  acceptLatestTerms: () => acceptLatestTerms(),
};

document.getElementById("publicSlugInput")?.addEventListener("input", () => updatePublicSlugPreview());
document.getElementById("extraWaitPerMin")?.addEventListener("input", (ev) => {
  const hint = document.getElementById("extraWaitHourlyHint");
  if (!hint) return;
  const v = Number(ev.target?.value || 0);
  const hourly = Number.isFinite(v) && v >= 0 ? v * 60 : 0;
  hint.textContent = `Equivale a R$ ${hourly.toFixed(2).replace(".", ",")}/hora parada`;
});
document.getElementById("walletAnchorDate")?.addEventListener("change", () => loadWalletSummary());
document.getElementById("finEntryType")?.addEventListener("change", () => onFinanceTypeChange());
document.getElementById("showAvatarPubliclyCheck")?.addEventListener("change", () => saveProfilePrivacy());
document.getElementById("showLiveOnPublicMapCheck")?.addEventListener("change", () => saveProfilePrivacy());

// Delegated click handlers (zero inline JS handlers — strict CSP script-src 'self')
document.addEventListener("click", (ev) => {
  const staticActionEl = ev.target instanceof Element ? ev.target.closest("[data-action]") : null;
  if (staticActionEl) {
    const act = staticActionEl.getAttribute("data-action");
    const fn = act ? DRIVER_CLICK_ACTIONS[act] : null;
    if (fn) {
      fn(staticActionEl.getAttribute("data-arg") || undefined, staticActionEl);
      return;
    }
  }

  const el =
    ev.target instanceof Element
      ? ev.target.closest(
          "button[data-slot-action], button[data-settlement-action], button[data-entry-action], button[data-apikey-action], button[data-peer-action], button[data-partner-contact-action], button[data-watch-pick-idx], button[data-handoff-action], button[data-openreq-action]",
        )
      : null;
  if (!el) return;
  const slotAction = el.getAttribute("data-slot-action");
  if (slotAction) {
    const bid = el.getAttribute("data-booking-id");
    const sid = el.getAttribute("data-slot-id");
    if (slotAction === "unblock" && sid) unblockWindow(sid, el);
    else if (slotAction === "chat" && bid) openDriverChat(bid);
    else if (slotAction === "safety" && bid) openDriverSafetyModal(bid);
    else if (slotAction === "status" && bid) updateRideStatus(bid, el.getAttribute("data-status"), el);
    else if (slotAction === "gps" && bid) sendRealGps(bid);
    else if (slotAction === "advance" && bid) advanceOnRoute(bid);
    else if (slotAction === "confirm-payment" && bid) confirmPaymentReceived(bid, el);
    else if (slotAction === "complete" && bid) completeBooking(bid, el);
    else if (slotAction === "interrupt" && bid) cancelDriverBooking(bid, true, el);
    else if (slotAction === "cancel" && bid) cancelDriverBooking(bid, false, el);
    return;
  }
  const stAction = el.getAttribute("data-settlement-action");
  if (stAction === "retry-refund") {
    const bid = el.getAttribute("data-booking-id");
    if (bid) retryRefund(bid, el);
    return;
  }
  if (stAction === "recommend") {
    const bid = el.getAttribute("data-booking-id");
    if (bid) submitDriverPassengerRecommendation(bid);
    return;
  }
  if (el.getAttribute("data-entry-action") === "delete") {
    const eid = el.getAttribute("data-entry-id");
    if (eid) deleteFinanceEntry(eid);
    return;
  }
  if (el.getAttribute("data-apikey-action") === "revoke") {
    const kid = el.getAttribute("data-key-id");
    if (kid) revokeFinanceApiKey(kid);
    return;
  }
  if (el.getAttribute("data-peer-action") === "remove") {
    const pid = el.getAttribute("data-peer-id");
    if (pid) removeTrustedPeer(pid);
    return;
  }
  if (el.getAttribute("data-partner-contact-action") === "delete") {
    const cid = el.getAttribute("data-contact-id");
    if (cid) deletePartnerContact(cid);
    return;
  }
  const watchIdx = el.getAttribute("data-watch-pick-idx");
  if (watchIdx !== null) {
    pickWatchCenterSuggestion(Number(watchIdx));
    return;
  }
  const handoffAction = el.getAttribute("data-handoff-action");
  if (handoffAction) {
    const targetDriverId = el.getAttribute("data-driver-id");
    const contactId = el.getAttribute("data-contact-id");
    if (handoffAction === "network" && targetDriverId) {
      executeManualHandoffToDriver(targetDriverId, el);
    } else if (handoffAction === "contact" && contactId) {
      executeManualHandoffToContact(contactId, el);
    }
    return;
  }
  const reqAction = el.getAttribute("data-openreq-action");
  if (reqAction) {
    const rid = el.getAttribute("data-req-id");
    if (reqAction === "accept" && rid) acceptOpenRequest(rid, el);
    else if (reqAction === "handoff" && rid) openManualHandoffModal(rid);
    else if (reqAction === "decline" && rid) declineDirectRequest(rid, el);
  }
});

initGpsPushListeners();
initRidesChatListeners();
initAccountListeners();
initAgentIdentityListeners();
initCockpitShells();
bootstrap();
