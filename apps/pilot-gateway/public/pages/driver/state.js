const pathParts = location.pathname.split("/").filter(Boolean);
const urlDriverId = pathParts[0] === "driver" && pathParts[1] ? pathParts[1] : null;

export const state = {
  pathParts,
  urlDriverId,
  authMode: "none",
  gatewayMode: "real",
  activeDriverId: urlDriverId || null,
  activeTab: "operacao",
  walletPeriod: "month",
  walletLoadedOnce: false,
  financeStorageMode: "local_first",
  latestCalculatedCpkCents: null,
  legacyToken: sessionStorage.getItem("openride_admin_token") || "",
  currentPolicy: null,
  driverEvtSource: null,
  latestTrackingsByBooking: new Map(),
  simProgressByBooking: new Map(),
  driverGpsMap: null,
  driverGpsLayer: null,
  driverGpsWatchId: null,
  driverIsOnline: false,
  lastDriverGpsPushMs: 0,
  lastDriverCoords: null,
  driverGpsHeartbeatTimer: null,
  driverGpsRetryTimer: null,
  driverGpsHighAccuracy: true,
  pendingTwoFaChallengeId: null,
  pendingTotpSecret: null,
  activeChatBookingId: null,
  driverChatMessagesCache: [],
  vehicleCatalogLoaded: false,
  vehicleReadinessRequired: true,
  inFlightActions: new Set(),
  currentPublicOrigin: location.origin,
  currentPublicSlug: "",
  driverGoogleOAuthEnabled: false,
  lastGoogleLinkedState: false,
  lastGoogleDriveConnected: false,
  trustedPeers: [],
  partnerContacts: [],
  openRequestsById: new Map(),
  activeHandoffRequestId: null,
};

export async function runLockedAction(lockKey, triggerBtn, fn) {
  if (state.inFlightActions.has(lockKey)) return;
  state.inFlightActions.add(lockKey);
  const btn = triggerBtn instanceof HTMLButtonElement ? triggerBtn : null;
  if (btn) btn.disabled = true;
  try {
    await fn();
  } catch (err) {
    if (window.openrideToast) {
      window.openrideToast(err instanceof Error ? err.message : "Erro de rede. Tente novamente.", "error");
    }
  } finally {
    state.inFlightActions.delete(lockKey);
    if (btn) btn.disabled = false;
  }
}

export async function showSafeBrowserNotification(title, options) {
  try {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    if ("serviceWorker" in navigator) {
      const reg = await navigator.serviceWorker.ready.catch(() => null);
      if (reg && typeof reg.showNotification === "function") {
        await reg.showNotification(title, {
          icon: "/assets/icons/icon-192.png",
          badge: "/assets/icons/badge-96.png",
          ...(options || {}),
        });
        return;
      }
    }
    new Notification(title, options || {});
  } catch {
    // Chrome Android & restricted WebViews forbid `new Notification()` from page context — never crash SSE!
  }
}

export function normalizeSlugPreview(raw) {
  return String(raw || "")
    .trim()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[\s_]+/g, "-")
    .replace(/[^a-z0-9-]/g, "")
    .replace(/-{2,}/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
}

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function deriveBoardingCode(bookingId) {
  const clean = String(bookingId || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  return `#${clean.slice(-4) || "OPEN"}`;
}

export function pad2(n) {
  return String(n).padStart(2, "0");
}

export function toDatetimeLocalValue(date) {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}T${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

export function formatLocalPtBr(iso) {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return String(iso || "-");
  return dt.toLocaleString("pt-BR", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function normalizeWaDigits(rawContact) {
  const digits = String(rawContact || "").replace(/\D+/g, "");
  if (digits.length === 10 || digits.length === 11) return `55${digits}`;
  return digits;
}

export function formatCents(cents) {
  const val = Number(cents || 0);
  const sign = val < 0 ? "-" : "";
  return `${sign}${(Math.abs(val) / 100).toFixed(2).replace(".", ",")}`;
}

export function isUserEditingInside(elId) {
  const el = document.getElementById(elId);
  return Boolean(el && document.activeElement && el.contains(document.activeElement));
}

export function initDefaultBlockInputs() {
  const startEl = document.getElementById("blkStart");
  const endEl = document.getElementById("blkEnd");
  if (startEl && !startEl.value) {
    const s = new Date(Date.now() + 60 * 60_000);
    s.setMinutes(0, 0, 0);
    const e = new Date(s.getTime() + 60 * 60_000);
    startEl.value = toDatetimeLocalValue(s);
    endEl.value = toDatetimeLocalValue(e);
  }
  const todayYmd = new Date().toLocaleDateString("en-CA");
  const anchorEl = document.getElementById("walletAnchorDate");
  if (anchorEl && !anchorEl.value) anchorEl.value = todayYmd;
  const finDateEl = document.getElementById("finDate");
  if (finDateEl && !finDateEl.value) finDateEl.value = todayYmd;
  const shiftStartEl = document.getElementById("shiftStartLocal");
  const shiftEndEl = document.getElementById("shiftEndLocal");
  if (shiftStartEl && !shiftStartEl.value) {
    const endDt = new Date();
    const startDt = new Date(endDt.getTime() - 4 * 3600_000);
    shiftStartEl.value = toDatetimeLocalValue(startDt);
    shiftEndEl.value = toDatetimeLocalValue(endDt);
  }
}

export function formatPayStatus(st) {
  const labels = {
    pay_on_pickup: "Pagar no Embarque",
    pay_on_pickup_confirmed: "✓ Pagamento Confirmado no Embarque",
    pending_direct_pix: "Pix Direto Pendente",
    confirmed_direct_pix: "Pix Direto Confirmado",
    awaiting_driver_payment_link: "Link Oficial do Motorista",
    paid_pix_api: "Pix Pago (API BCB e2eid)",
    preauth_pending: "Pré-autorização Pendente",
    preauth_held: "Pré-autorização Ativa (Hold)",
    captured: "Capturado na Conta do Motorista",
    voided: "Pré-autorização Liberada",
    refunding: "Estornando Pix...",
    refund_pending: "Estorno Pendente (Saldo/Erro)",
    refunded: "Estorno Pix Concluído",
  };
  return labels[st] || st;
}
