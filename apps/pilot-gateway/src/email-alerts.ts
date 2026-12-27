import crypto from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import { assertSafeAgentUrl, classifyIpAddress } from "@openride/protocol";
import {
  buildRideNavigationLinks,
  describeAnchorSourcePtBr,
  type MatchedDriverAlert,
  type OpenRideInDriverRadius,
} from "./dispatch-matcher.js";
import type { OpenRidePoint, OpenRideRequestPublic } from "./open-ride-board.js";
import { sanitizeExternalAlertField } from "./gateway-helpers.js";

export type EmailProviderName = "resend" | "brevo" | "smtp" | "disabled";
export type EmailPriorityLevel = "critical" | "transactional" | "broadcast";

export interface EmailAlertSendInput {
  toEmail: string;
  subject: string;
  text: string;
  html?: string;
  /** Priority tier used to protect daily quota for 2FA/reset/verification ("critical") over bulk alerts ("broadcast") */
  priority?: EmailPriorityLevel;
}

export interface EmailAlertSendResult {
  ok: boolean;
  provider: EmailProviderName;
  externalId?: string;
  error?: string;
}

export interface EmailAlertNotifierPort {
  readonly providerName: EmailProviderName;
  sendEmailAlert(input: EmailAlertSendInput): Promise<EmailAlertSendResult>;
}

const EMAIL_RE =
  /^[^\s@<>()[\]\\,;:"']+@[^\s@<>()[\]\\,;:"']+\.[^\s@<>()[\]\\,;:"']{2,}$/;

export function normalizeEmailAddress(raw: string): string | null {
  if (typeof raw !== "string") return null;
  if (/[\r\n]/.test(raw)) return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed.length > 160) return null;
  if (/\s/.test(trimmed)) return null;
  if (!EMAIL_RE.test(trimmed)) return null;
  return trimmed;
}

export function maskEmailAddress(email?: string): string | undefined {
  if (!email) return undefined;
  const normalized = normalizeEmailAddress(email);
  if (!normalized) return "***";
  const atIdx = normalized.indexOf("@");
  const local = normalized.slice(0, atIdx);
  const domain = normalized.slice(atIdx + 1);
  const prefix = local.length <= 2 ? local.slice(0, 1) : local.slice(0, 2);
  return `${prefix}***@${domain}`;
}

export function stripCrlf(value: string): string {
  return String(value ?? "")
    .replace(/[\r\n]+/g, " ")
    .trim();
}

export function escapeHtml(str: string): string {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBrlCents(cents: number): string {
  return `R$ ${(cents / 100).toFixed(2).replace(".", ",")}`;
}

function assertSafeOutboundEmailUrl(rawUrl: string): URL {
  const parsed = assertSafeAgentUrl(rawUrl, {
    allowLoopback: true,
    allowPrivateNetwork: false,
  });
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (classifyIpAddress(host) === "metadata") {
    throw new Error("Endereço de metadata cloud bloqueado por segurança (anti-SSRF).");
  }
  return parsed;
}

function assertSafeSmtpHost(rawHost: string): string {
  const host = rawHost.trim();
  if (!host || /[\r\n\s]/.test(host)) {
    throw new Error("Host SMTP inválido.");
  }
  const lower = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (
    lower === "169.254.169.254" ||
    lower === "metadata.google.internal" ||
    lower === "metadata.goog" ||
    lower === "0.0.0.0" ||
    lower === "::" ||
    classifyIpAddress(lower) === "metadata"
  ) {
    throw new Error("Host SMTP bloqueado por segurança (anti-SSRF).");
  }
  return host;
}

class EmailPacingAndQuotaGuard {
  private lastSendMs = 0;
  private queue: Promise<void> = Promise.resolve();
  private dayKey = "";
  private sentToday = 0;

  constructor(
    private readonly minIntervalMs: number,
    private readonly dailyCap: number,
    private readonly criticalReserve: number,
  ) {}

  private rolloverIfNeeded(nowMs: number): void {
    const key = new Date(nowMs).toISOString().slice(0, 10);
    if (key !== this.dayKey) {
      this.dayKey = key;
      this.sentToday = 0;
    }
  }

  checkAndReserveQuota(priority: EmailPriorityLevel, nowMs: number = Date.now()): { ok: boolean; reason?: string } {
    this.rolloverIfNeeded(nowMs);
    if (this.dailyCap <= 0) return { ok: true };
    if (priority === "broadcast") {
      const broadcastCap = Math.max(1, this.dailyCap - this.criticalReserve);
      if (this.sentToday >= broadcastCap) {
        return {
          ok: false,
          reason: `Cota diária de alertas de e-mail pausada (${this.sentToday}/${this.dailyCap}) para preservar reserva de segurança (2FA/senha/verificação).`,
        };
      }
    } else if (this.sentToday >= this.dailyCap) {
      return {
        ok: false,
        reason: `Cota diária do provedor de e-mail atingida (${this.sentToday}/${this.dailyCap}).`,
      };
    }
    this.sentToday += 1;
    return { ok: true };
  }

  async waitTurn(): Promise<void> {
    if (this.minIntervalMs <= 0) return;
    const run = async () => {
      const waitMs = this.minIntervalMs - (Date.now() - this.lastSendMs);
      if (waitMs > 0) {
        await new Promise((r) => setTimeout(r, waitMs));
      }
      this.lastSendMs = Date.now();
    };
    const next = this.queue.then(run, run);
    this.queue = next;
    await next;
  }
}

function formatFromDisplayHeader(fromEmail: string, fromName?: string): string {
  const cleanEmail = stripCrlf(fromEmail);
  const cleanName = fromName ? stripCrlf(fromName).replace(/["<>]/g, "").trim() : "";
  if (!cleanName) return cleanEmail;
  if (/^[\x20-\x7E]+$/.test(cleanName)) {
    return `"${cleanName}" <${cleanEmail}>`;
  }
  const encoded = Buffer.from(cleanName, "utf-8").toString("base64");
  return `=?UTF-8?B?${encoded}?= <${cleanEmail}>`;
}

function encodeRfc2047Utf8(value: string): string {
  const clean = stripCrlf(value).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
  if (/^[\x20-\x7E]+$/.test(clean)) return clean;
  // RFC 2047: each encoded-word MUST be <= 75 chars ("=?UTF-8?B?" 10 + base64 <= 60 + "?=" 2 = 72)
  const words: string[] = [];
  let chunk = "";
  for (const ch of clean) {
    const candidate = chunk + ch;
    if (Buffer.byteLength(candidate, "utf-8") > 42 && chunk.length > 0) {
      words.push(`=?UTF-8?B?${Buffer.from(chunk, "utf-8").toString("base64")}?=`);
      chunk = ch;
    } else {
      chunk = candidate;
    }
  }
  if (chunk.length > 0) {
    words.push(`=?UTF-8?B?${Buffer.from(chunk, "utf-8").toString("base64")}?=`);
  }
  return words.join("\r\n ");
}

function wrapBase64(b64: string, lineLen = 76): string {
  if (!b64) return "";
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += lineLen) {
    lines.push(b64.slice(i, i + lineLen));
  }
  return lines.join("\r\n");
}

function renderEmailShell(title: string, badge: string, bodyHtml: string, footerNote: string): string {
  return [
    "<!DOCTYPE html>",
    '<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>',
    '<body style="margin:0;padding:16px;background:#0b1220;color:#e5eefc;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;">',
    '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;margin:0 auto;background:#111b2e;border:1px solid #243554;border-radius:12px;overflow:hidden;">',
    '<tr><td style="padding:18px 20px;background:#0f172a;border-bottom:1px solid #243554;">',
    `<div style="display:inline-block;padding:4px 10px;border-radius:999px;background:#064e3b;color:#6ee7b7;font-size:12px;font-weight:700;margin-bottom:8px;">${escapeHtml(badge)}</div>`,
    `<h1 style="margin:0;font-size:18px;line-height:1.3;color:#f8fafc;">${escapeHtml(title)}</h1>`,
    "</td></tr>",
    `<tr><td style="padding:18px 20px;font-size:14px;line-height:1.55;color:#dbeafe;">${bodyHtml}</td></tr>`,
    `<tr><td style="padding:12px 20px;background:#0f172a;border-top:1px solid #243554;font-size:12px;color:#94a3b8;">${escapeHtml(footerNote)}</td></tr>`,
    "</table></body></html>",
  ].join("");
}

/**
 * LGPD-safe email alert sent to eligible verified drivers inside radius BEFORE claim.
 * NEVER includes passenger phone/contact before atomic claim!
 */
export function formatOpenRideAlertEmail(
  request: OpenRideRequestPublic,
  match: MatchedDriverAlert,
  publicBaseUrl: string,
): { subject: string; text: string; html: string } {
  const base = publicBaseUrl.replace(/\/+$/, "");
  const claimUrl = `${base}/meu-painel?request=${encodeURIComponent(request.requestId)}`;
  const anchorLine = describeAnchorSourcePtBr(match.anchor, match.distanceKm);
  const priceRange = `${formatBrlCents(request.minPriceCents)} a ${formatBrlCents(request.maxPriceCents)}`;
  const when = new Date(request.scheduledAtIso).toLocaleString("pt-BR", {
    timeZone: "America/Sao_Paulo",
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
  const distTxt = `${request.estimatedDistanceKm.toFixed(1).replace(".", ",")} km (${request.estimatedDurationMin} min)`;

  const isDirectOnly = request.visibility === "direct_only";
  const safePickup = sanitizeExternalAlertField(request.pickup.zoneLabel, 120) || "Embarque";
  const safeDropoff = sanitizeExternalAlertField(request.dropoff.zoneLabel, 120) || "Destino";
  const safePrefModel = request.preferredVehicleModel
    ? sanitizeExternalAlertField(request.preferredVehicleModel, 60)
    : "";
  const subject = stripCrlf(
    isDirectOnly
      ? `⭐ Proposta Direta Exclusiva (${priceRange}) — ${safePickup}`
      : `🚗 Nova viagem avulsa (${priceRange}) — ${safePickup}`,
  );

  const text = [
    isDirectOnly
      ? "⭐ Proposta Direta Exclusiva pelo seu link permanente OpenRide (0% taxa)"
      : "Nova viagem avulsa no OpenRide (0% taxa)",
    `Distância até o embarque: ${anchorLine}`,
    `Origem: ${safePickup}`,
    `Destino: ${safeDropoff}`,
    ...(safePrefModel ? [`Preferência de veículo: ${safePrefModel}`] : []),
    `Trajeto estimado: ~${distTxt}`,
    `Faixa do passageiro: ${priceRange} (100% seu)`,
    `Horário: ${when} (Brasília)`,
    "",
    `Ver e aceitar agora: ${claimUrl}`,
    "",
    "Privacidade LGPD: o contato do passageiro só é liberado ao motorista que aceitar primeiro.",
  ].join("\n");

  const bodyHtml = [
    '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;margin-bottom:14px;">',
    `<tr><td style="padding:6px 0;color:#94a3b8;width:38%;">Distância até embarque</td><td style="padding:6px 0;color:#f8fafc;font-weight:600;">${escapeHtml(anchorLine)}</td></tr>`,
    `<tr><td style="padding:6px 0;color:#94a3b8;">Origem</td><td style="padding:6px 0;color:#f8fafc;">${escapeHtml(safePickup)}</td></tr>`,
    `<tr><td style="padding:6px 0;color:#94a3b8;">Destino</td><td style="padding:6px 0;color:#f8fafc;">${escapeHtml(safeDropoff)}</td></tr>`,
    ...(safePrefModel
      ? [
          `<tr><td style="padding:6px 0;color:#94a3b8;">Preferência de veículo</td><td style="padding:6px 0;color:#f8fafc;">${escapeHtml(safePrefModel)}</td></tr>`,
        ]
      : []),
    `<tr><td style="padding:6px 0;color:#94a3b8;">Trajeto estimado</td><td style="padding:6px 0;color:#f8fafc;">~${escapeHtml(distTxt)}</td></tr>`,
    `<tr><td style="padding:6px 0;color:#94a3b8;">Faixa do passageiro</td><td style="padding:6px 0;color:#34d399;font-weight:700;">${escapeHtml(priceRange)} (100% seu)</td></tr>`,
    `<tr><td style="padding:6px 0;color:#94a3b8;">Horário</td><td style="padding:6px 0;color:#f8fafc;">${escapeHtml(when)} (Brasília)</td></tr>`,
    "</table>",
    `<div style="margin-top:16px;text-align:center;"><a href="${escapeHtml(claimUrl)}" style="display:inline-block;padding:12px 22px;border-radius:8px;background:#10b981;color:#052e16;font-weight:800;text-decoration:none;">${isDirectOnly ? "Ver Proposta Direta →" : "Ver e Aceitar Corrida →"}</a></div>`,
    `<p style="margin:14px 0 0;font-size:12px;color:#94a3b8;word-break:break-all;">Link direto: <a href="${escapeHtml(claimUrl)}" style="color:#60a5fa;">${escapeHtml(claimUrl)}</a></p>`,
  ].join("");

  const html = renderEmailShell(
    isDirectOnly ? "⭐ Nova proposta direta exclusiva para você" : "Nova viagem avulsa próxima de você",
    isDirectOnly ? "OpenRide · Proposta Direta · 0% Taxa" : "OpenRide · 0% Taxa",
    bodyHtml,
    "Privacidade LGPD: o telefone/contato do passageiro só é revelado após você aceitar primeiro. Você pode pausar alertas em /meu-painel.",
  );

  return { subject, text, html };
}

/**
 * Unified LGPD-safe email digest listing ALL open rides currently available inside a driver's radius.
 * Delegates to formatOpenRideAlertEmail when only 1 ride is available.
 * NEVER includes passenger phone/contact before atomic claim!
 */
export function formatOpenRidesDigestEmail(
  items: OpenRideInDriverRadius[],
  publicBaseUrl: string,
  maxListed = 15,
): { subject: string; text: string; html: string } {
  if (items.length === 1) {
    const item = items[0]!;
    return formatOpenRideAlertEmail(
      item.request,
      {
        driverId: "",
        displayName: "",
        whatsappAlertsEnabled: false,
        emailAlertsEnabled: true,
        anchor: item.anchor,
        distanceKm: item.distanceKm,
      },
      publicBaseUrl,
    );
  }

  const base = publicBaseUrl.replace(/\/+$/, "");
  const panelUrl = `${base}/meu-painel`;
  const shown = items.slice(0, maxListed);
  const remaining = items.length - shown.length;
  const subject = stripCrlf(
    `🚗 ${items.length} viagens avulsas disponíveis no seu raio — OpenRide`,
  );

  const textLines = [
    `${items.length} viagens avulsas disponíveis no seu raio (OpenRide · 0% taxa)`,
    "",
  ];
  const cardBlocks: string[] = [];

  shown.forEach((item, idx) => {
    const req = item.request;
    const claimUrl = `${base}/meu-painel?request=${encodeURIComponent(req.requestId)}`;
    const anchorLine = describeAnchorSourcePtBr(item.anchor, item.distanceKm);
    const priceRange = `${formatBrlCents(req.minPriceCents)} a ${formatBrlCents(req.maxPriceCents)}`;
    const distTxt = `${req.estimatedDistanceKm.toFixed(1).replace(".", ",")} km (${req.estimatedDurationMin} min)`;
    const when = new Date(req.scheduledAtIso).toLocaleString("pt-BR", {
      timeZone: "America/Sao_Paulo",
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
    const newLabelText = item.isNew ? "[NOVA] " : "";
    const newBadgeHtml = item.isNew
      ? '<span style="display:inline-block;padding:2px 8px;border-radius:999px;background:#065f46;color:#a7f3d0;font-size:11px;font-weight:700;margin-right:6px;">NOVA</span>'
      : "";

    const safeReqPickup = sanitizeExternalAlertField(req.pickup.zoneLabel, 120) || "Embarque";
    const safeReqDropoff = sanitizeExternalAlertField(req.dropoff.zoneLabel, 120) || "Destino";
    textLines.push(
      `${idx + 1}. ${newLabelText}${safeReqPickup} -> ${safeReqDropoff}`,
      `   Distância até embarque: ${anchorLine}`,
      `   Trajeto: ~${distTxt} | Faixa: ${priceRange} (100% seu) | Horário: ${when} (Brasília)`,
      `   Ver e aceitar: ${claimUrl}`,
      "",
    );

    cardBlocks.push(
      '<div style="padding:12px 14px;border:1px solid #243554;border-radius:10px;background:#0f172a;margin-bottom:12px;">',
      `<div style="font-size:14px;font-weight:700;color:#f8fafc;margin-bottom:6px;">${newBadgeHtml}${idx + 1}. ${escapeHtml(safeReqPickup)} → ${escapeHtml(safeReqDropoff)}</div>`,
      `<div style="font-size:13px;color:#cbd5e1;margin-bottom:4px;">📍 ${escapeHtml(anchorLine)} · ~${escapeHtml(distTxt)}</div>`,
      `<div style="font-size:13px;color:#34d399;font-weight:700;margin-bottom:4px;">💰 ${escapeHtml(priceRange)} (100% seu)</div>`,
      `<div style="font-size:12px;color:#94a3b8;margin-bottom:10px;">🕒 ${escapeHtml(when)} (Brasília)</div>`,
      `<a href="${escapeHtml(claimUrl)}" style="display:inline-block;padding:8px 14px;border-radius:7px;background:#10b981;color:#052e16;font-size:13px;font-weight:800;text-decoration:none;">Ver e Aceitar Corrida →</a>`,
      "</div>",
    );
  });

  if (remaining > 0) {
    textLines.push(`+ ${remaining} outra(s) viagem(ns) aberta(s) no seu painel.`, "");
    cardBlocks.push(
      `<p style="margin:6px 0 12px;font-size:12px;color:#94a3b8;">+ ${remaining} outra(s) viagem(ns) aberta(s) aguardando no seu painel.</p>`,
    );
  }

  textLines.push(
    `Ver todas no painel: ${panelUrl}`,
    "",
    "Privacidade LGPD: o contato do passageiro só é liberado ao motorista que aceitar primeiro.",
  );

  const bodyHtml = [
    `<p style="margin:0 0 14px;color:#cbd5e1;">Listamos abaixo todas as <strong>${items.length} viagens avulsas</strong> disponíveis dentro do seu raio neste momento:</p>`,
    ...cardBlocks,
    `<div style="margin-top:14px;text-align:center;"><a href="${escapeHtml(panelUrl)}" style="display:inline-block;padding:11px 22px;border-radius:8px;background:#1e3a8a;color:#e0e7ff;font-weight:700;text-decoration:none;">Abrir Mural Completo no Painel</a></div>`,
  ].join("");

  const html = renderEmailShell(
    `${items.length} viagens avulsas disponíveis no seu raio`,
    "OpenRide · Resumo de Raio · 0% Taxa",
    bodyHtml,
    "Privacidade LGPD: o telefone/contato do passageiro só é revelado após você aceitar primeiro. Você pode pausar alertas em /meu-painel.",
  );

  return { subject, text: textLines.join("\n"), html };
}

/**
 * Full navigation + contact email sent ONLY to the winning driver AFTER accepting or confirming a ride.
 */
export function formatBookingConfirmedDriverEmail(input: {
  bookingId: string;
  passengerName: string;
  passengerContact?: string;
  fareCents: number;
  pickup: OpenRidePoint;
  dropoff: OpenRidePoint;
  scheduledAtIso: string;
  publicBaseUrl: string;
  isPixPaid?: boolean;
}): { subject: string; text: string; html: string } {
  const links = buildRideNavigationLinks(input.pickup, input.dropoff);
  const base = input.publicBaseUrl.replace(/\/+$/, "");
  const panelUrl = `${base}/meu-painel`;
  const fareTxt = formatBrlCents(input.fareCents);
  const header = input.isPixPaid
    ? "Pix Confirmado — Corrida OpenRide"
    : "Corrida Confirmada — OpenRide";
  const badge = input.isPixPaid ? "Pix Confirmado · 0% Taxa" : "Corrida Confirmada · 0% Taxa";
  const subject = stripCrlf(
    input.isPixPaid
      ? `✅ Pix Confirmado (${fareTxt}) — Reserva ${input.bookingId}`
      : `✅ Corrida Confirmada (${fareTxt}) — Reserva ${input.bookingId}`,
  );
  const pickupCoords = `${input.pickup.lat.toFixed(5)}, ${input.pickup.lng.toFixed(5)}`;
  const when = new Date(input.scheduledAtIso).toLocaleString("pt-BR", {
    timeZone: "America/Sao_Paulo",
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });

  const safePickupZone = sanitizeExternalAlertField(input.pickup.zoneLabel, 120) || "Embarque";
  const safeDropoffZone = sanitizeExternalAlertField(input.dropoff.zoneLabel, 120) || "Destino";
  const safePaxName = sanitizeExternalAlertField(input.passengerName, 80) || "Passageiro";
  const textLines = [
    header,
    `Reserva: ${input.bookingId}`,
    `Passageiro: ${safePaxName}`,
    `Horário: ${when} (Brasília)`,
  ];
  if (input.passengerContact) {
    textLines.push(`Contato do passageiro: ${sanitizeExternalAlertField(input.passengerContact, 60)}`);
  }
  textLines.push(
    `Valor fechado: ${fareTxt} (100% seu)`,
    `Embarque: ${safePickupZone} (${pickupCoords})`,
    `Destino: ${safeDropoffZone}`,
    "",
    "1. Ir até o embarque / GPS do cliente (Google Maps):",
    links.pickupNavigationUrl,
    "",
    "2. Rota completa (Embarque -> Destino no Google Maps):",
    links.fullRouteUrl,
    "",
    `Painel da corrida: ${panelUrl}`,
  );

  const contactRow = input.passengerContact
    ? `<tr><td style="padding:6px 0;color:#94a3b8;">Contato</td><td style="padding:6px 0;color:#f8fafc;font-weight:700;">${escapeHtml(sanitizeExternalAlertField(input.passengerContact, 60))}</td></tr>`
    : "";

  const bodyHtml = [
    '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;margin-bottom:14px;">',
    `<tr><td style="padding:6px 0;color:#94a3b8;width:36%;">Reserva</td><td style="padding:6px 0;color:#f8fafc;font-weight:600;">${escapeHtml(input.bookingId)}</td></tr>`,
    `<tr><td style="padding:6px 0;color:#94a3b8;">Passageiro</td><td style="padding:6px 0;color:#f8fafc;">${escapeHtml(safePaxName)}</td></tr>`,
    `<tr><td style="padding:6px 0;color:#94a3b8;">Horário</td><td style="padding:6px 0;color:#f8fafc;font-weight:600;">${escapeHtml(when)} (Brasília)</td></tr>`,
    contactRow,
    `<tr><td style="padding:6px 0;color:#94a3b8;">Valor fechado</td><td style="padding:6px 0;color:#34d399;font-weight:700;">${escapeHtml(fareTxt)} (100% seu)</td></tr>`,
    `<tr><td style="padding:6px 0;color:#94a3b8;">Embarque</td><td style="padding:6px 0;color:#f8fafc;">${escapeHtml(safePickupZone)} (${escapeHtml(pickupCoords)})</td></tr>`,
    `<tr><td style="padding:6px 0;color:#94a3b8;">Destino</td><td style="padding:6px 0;color:#f8fafc;">${escapeHtml(safeDropoffZone)}</td></tr>`,
    "</table>",
    '<div style="display:flex;flex-direction:column;gap:10px;margin-top:16px;">',
    `<a href="${escapeHtml(links.pickupNavigationUrl)}" style="display:block;text-align:center;padding:11px 16px;border-radius:8px;background:#1e3a8a;color:#e0e7ff;font-weight:700;text-decoration:none;margin-bottom:8px;">📍 1. Ir até Embarque / GPS (Maps)</a>`,
    `<a href="${escapeHtml(links.fullRouteUrl)}" style="display:block;text-align:center;padding:11px 16px;border-radius:8px;background:#10b981;color:#052e16;font-weight:800;text-decoration:none;margin-bottom:8px;">🗺️ 2. Rota Completa A → B (Maps)</a>`,
    `<a href="${escapeHtml(panelUrl)}" style="display:block;text-align:center;padding:10px 16px;border-radius:8px;background:#1f2937;color:#f8fafc;font-weight:600;text-decoration:none;border:1px solid #334155;">Abrir Painel da Corrida</a>`,
    "</div>",
  ].join("");

  const html = renderEmailShell(
    header,
    badge,
    bodyHtml,
    "E-mail transacional enviado exclusivamente ao motorista vencedor desta corrida (OpenRide).",
  );

  return { subject, text: textLines.join("\n"), html };
}

export function formatKycSubmittedReviewerEmail(input: {
  driverId: string;
  displayName: string;
  city: string;
  uploadedKinds: string[];
  justUploadedKind?: string;
  missingRequiredKinds?: string[];
  readyForReview?: boolean;
  publicBaseUrl: string;
}): { subject: string; text: string; html: string } {
  const base = input.publicBaseUrl.replace(/\/+$/, "");
  const reviewUrl = `${base}/admin/verificacao`;
  const kindLabel = (k: string) =>
    k === "cnh_ear"
      ? "CNH + EAR"
      : k === "vehicle_crlv"
        ? "CRLV-e (Veículo)"
        : k === "app_insurance"
          ? "Seguro APP"
          : k;
  const docsTxt = input.uploadedKinds.map(kindLabel).join(", ");
  const missing = input.missingRequiredKinds ?? [];
  const isReady = input.readyForReview ?? missing.length === 0;
  const justLabel = input.justUploadedKind ? kindLabel(input.justUploadedKind) : docsTxt;
  const missingTxt = missing.map(kindLabel).join(" e ");

  const subject = stripCrlf(
    isReady
      ? `🛡️ Documentação completa (2/2) pronta para revisão — ${input.displayName}`
      : `📄 Novo documento enviado (${justLabel} · falta ${missingTxt}) — ${input.displayName}`,
  );
  const textLines = [
    isReady
      ? `Motorista pronto para verificação CNH+EAR + CRLV-e no OpenRide:`
      : `Um motorista enviou um documento no OpenRide (ainda faltam obrigatórios para liberar aprovação):`,
    `Nome: ${input.displayName} (${input.driverId})`,
    `Cidade: ${input.city}`,
    `Documento recém-enviado: ${justLabel}`,
    `Documentos no cofre cifrado: ${docsTxt}`,
  ];
  if (!isReady && missingTxt) {
    textLines.push(`Falta enviar: ${missingTxt}`);
  }
  textLines.push("", `Abrir painel de verificação: ${reviewUrl}`);

  const introHtml = isReady
    ? `<p style="margin:0 0 12px;">Um motorista concluiu o envio dos documentos obrigatórios (<strong>CNH + EAR</strong> e <strong>CRLV-e</strong>) e aguarda conferência no App Vio (SERPRO):</p>`
    : `<p style="margin:0 0 12px;">Um motorista enviou <strong>${escapeHtml(justLabel)}</strong> no cofre cifrado. Ainda falta enviar <strong style="color:#fbbf24;">${escapeHtml(missingTxt)}</strong> para liberar a aprovação.</p>`;

  const bodyHtml = [
    introHtml,
    `<p style="margin:0 0 12px;"><strong>${escapeHtml(input.displayName)}</strong> (<code>${escapeHtml(input.driverId)}</code>) · ${escapeHtml(input.city)}<br/>No cofre agora: ${escapeHtml(docsTxt)}</p>`,
    `<div style="text-align:center;margin-top:14px;"><a href="${escapeHtml(reviewUrl)}" style="display:inline-block;padding:11px 20px;border-radius:8px;background:#10b981;color:#052e16;font-weight:800;text-decoration:none;">Abrir /admin/verificacao →</a></div>`,
  ].join("");
  return {
    subject,
    text: textLines.join("\n"),
    html: renderEmailShell(
      isReady ? "Documentação pronta para revisão (2/2)" : "Novo documento KYC enviado",
      "OpenRide · Cofre KYC LGPD",
      bodyHtml,
      "Lembrete LGPD: ao aprovar ou rejeitar, todos os arquivos cifrados são apagados do disco automaticamente.",
    ),
  };
}

export function formatKycDecisionDriverEmail(input: {
  displayName: string;
  decision: "APPROVED" | "REJECTED" | "SUSPENDED";
  reviewerNote?: string;
  publicBookingUrl?: string;
  vehicleIncompleteMissingLabel?: string;
  publicBaseUrl: string;
}): { subject: string; text: string; html: string } {
  const base = input.publicBaseUrl.replace(/\/+$/, "");
  const panelUrl = `${base}/meu-painel`;
  const isApproved = input.decision === "APPROVED";
  const needsVehicle = isApproved && Boolean(input.vehicleIncompleteMissingLabel);
  const subject = stripCrlf(
    isApproved
      ? needsVehicle
        ? `✅ Documentação Aprovada — Cadastre a placa/veículo para ativar seu link!`
        : `✅ Cadastro Aprovado no OpenRide — Seu link já está ativo!`
      : input.decision === "REJECTED"
        ? `⚠️ Documentação precisa de ajuste — OpenRide`
        : `⏸️ Perfil temporariamente suspenso — OpenRide`,
  );
  const textLines = [
    `Olá, ${input.displayName}!`,
    isApproved
      ? "Sua documentação (CNH + EAR e CRLV-e) foi verificada e APROVADA! Seus arquivos originais já foram apagados do servidor (LGPD)."
      : `Sua verificação recebeu status ${input.decision}.`,
  ];
  if (needsVehicle) {
    textLines.push(
      `Ação obrigatória antes de receber corridas: acesse Meu Painel → Configurações → Veículo e cadastre ${input.vehicleIncompleteMissingLabel} (conforme o CRLV-e). Esses dados ficam protegidos na sua conta, nunca aparecem no seu cartão público/Agent ID e são exibidos ao passageiro somente após confirmar uma corrida, para conferência no embarque antes do Pix.`,
    );
  }
  if (input.reviewerNote) textLines.push(`Observação do revisor: ${input.reviewerNote}`);
  if (isApproved && !needsVehicle && input.publicBookingUrl) {
    textLines.push(`Seu link permanente para passageiros: ${input.publicBookingUrl}`);
  }
  textLines.push(`Acessar meu painel: ${panelUrl}`);

  const bodyHtml = [
    `<p style="margin:0 0 10px;">Olá, <strong>${escapeHtml(input.displayName)}</strong>!</p>`,
    isApproved
      ? needsVehicle
        ? `<p style="margin:0 0 12px;color:#34d399;font-weight:600;">Sua verificação documental (CNH + EAR e CRLV-e) foi APROVADA e os arquivos enviados já foram apagados do servidor (LGPD).</p>` +
          `<p style="margin:0 0 12px;padding:10px 12px;border-radius:8px;background:#1e1b0f;border:1px solid #f59e0b;color:#fde68a;"><strong>⚠️ Falta 1 passo obrigatório para receber corridas:</strong> acesse <em>Meu Painel → Configurações → Veículo</em> e cadastre <strong>${escapeHtml(input.vehicleIncompleteMissingLabel!)}</strong>. Esses dados ficam protegidos na sua conta (nunca aparecem no cartão público/Agent ID) e só são mostrados ao passageiro após confirmar uma corrida, para conferência no embarque antes do Pix.</p>`
        : `<p style="margin:0 0 12px;color:#34d399;font-weight:600;">Sua verificação (CNH + EAR e CRLV-e) foi APROVADA e seu agente A2A já está ativo na rede! Os arquivos enviados foram apagados do servidor (LGPD).</p>`
      : `<p style="margin:0 0 12px;color:#fbbf24;">Sua documentação recebeu status <strong>${escapeHtml(input.decision)}</strong>. Confira a observação abaixo e reenvie pelo painel:</p>`,
    input.reviewerNote
      ? `<p style="margin:0 0 12px;padding:10px 12px;border-radius:8px;background:#0f172a;border:1px solid #334155;">Observação: ${escapeHtml(input.reviewerNote)}</p>`
      : "",
    isApproved && !needsVehicle && input.publicBookingUrl
      ? `<p style="margin:0 0 12px;font-size:13px;">Seu link permanente: <a href="${escapeHtml(input.publicBookingUrl)}" style="color:#60a5fa;">${escapeHtml(input.publicBookingUrl)}</a></p>`
      : "",
    `<div style="text-align:center;margin-top:14px;"><a href="${escapeHtml(panelUrl)}" style="display:inline-block;padding:11px 20px;border-radius:8px;background:#10b981;color:#052e16;font-weight:800;text-decoration:none;">Abrir Meu Painel →</a></div>`,
  ].join("");

  return {
    subject,
    text: textLines.join("\n"),
    html: renderEmailShell(
      isApproved ? "Cadastro aprovado!" : "Atualização da verificação documental",
      "OpenRide · Verificação CNH + CRLV",
      bodyHtml,
      "OpenRide Protocol — Taxa 0% · Privacidade LGPD.",
    ),
  };
}

export function formatPasswordResetEmail(input: {
  displayName: string;
  resetUrl: string;
  expiresMinutes: number;
}): { subject: string; text: string; html: string } {
  const subject = "🔑 Redefinição de senha — OpenRide";
  const text = [
    `Olá, ${input.displayName}!`,
    `Recebemos um pedido para redefinir a senha da sua conta de motorista no OpenRide.`,
    `Use o link abaixo (válido por ${input.expiresMinutes} minutos e de uso único):`,
    input.resetUrl,
    "",
    "Se você não solicitou esta troca, ignore este e-mail.",
  ].join("\n");
  const bodyHtml = [
    `<p style="margin:0 0 10px;">Olá, <strong>${escapeHtml(input.displayName)}</strong>!</p>`,
    `<p style="margin:0 0 14px;">Clique no botão abaixo para escolher uma nova senha (link de uso único válido por <strong>${input.expiresMinutes} minutos</strong>):</p>`,
    `<div style="text-align:center;margin:16px 0;"><a href="${escapeHtml(input.resetUrl)}" style="display:inline-block;padding:11px 22px;border-radius:8px;background:#10b981;color:#052e16;font-weight:800;text-decoration:none;">Redefinir Minha Senha →</a></div>`,
    `<p style="margin:0;font-size:12px;color:#94a3b8;word-break:break-all;">Ou copie o link: ${escapeHtml(input.resetUrl)}</p>`,
  ].join("");
  return {
    subject,
    text,
    html: renderEmailShell(
      "Redefinição de senha solicitada",
      "OpenRide · Segurança da Conta",
      bodyHtml,
      "Se você não pediu esta redefinição, ignore com segurança — sua senha atual permanece inalterada.",
    ),
  };
}

export function formatTwoFactorOtpEmail(input: {
  displayName: string;
  code: string;
  expiresMinutes: number;
}): { subject: string; text: string; html: string } {
  const subject = stripCrlf(`🔐 Código de verificação (2FA): ${input.code} — OpenRide`);
  const text = [
    `Olá, ${input.displayName}!`,
    `Seu código de verificação em duas etapas (2FA) no OpenRide é: ${input.code}`,
    `Este código expira em ${input.expiresMinutes} minutos e só pode ser usado uma vez.`,
    "",
    "Se você não tentou entrar na sua conta agora, recomendamos trocar sua senha.",
  ].join("\n");
  const bodyHtml = [
    `<p style="margin:0 0 10px;">Olá, <strong>${escapeHtml(input.displayName)}</strong>!</p>`,
    `<p style="margin:0 0 12px;">Use o código abaixo para concluir seu login no OpenRide (válido por <strong>${input.expiresMinutes} min</strong>):</p>`,
    `<div style="text-align:center;margin:16px 0;"><span style="display:inline-block;padding:12px 24px;border-radius:10px;background:#0f172a;border:1px solid #334155;font-size:26px;font-weight:800;letter-spacing:6px;color:#34d399;font-family:monospace;">${escapeHtml(input.code)}</span></div>`,
    `<p style="margin:0;font-size:12px;color:#94a3b8;">Nunca compartilhe este código com terceiros.</p>`,
  ].join("");
  return {
    subject,
    text,
    html: renderEmailShell(
      "Código de verificação em duas etapas",
      "OpenRide · 2FA",
      bodyHtml,
      "Se você não tentou fazer login agora, ignore este e-mail e altere sua senha.",
    ),
  };
}

export function formatPassengerEmailVerificationEmail(input: {
  displayName: string;
  verifyUrl: string;
}): { subject: string; text: string; html: string } {
  const subject = "✉️ Confirme seu e-mail para usar o OpenRide";
  const text = [
    `Olá, ${input.displayName}!`,
    `Obrigado por criar sua conta de passageiro no OpenRide (0% taxa de intermediação).`,
    `Clique no link abaixo para confirmar seu endereço de e-mail (válido por 24 horas):`,
    input.verifyUrl,
  ].join("\n");
  const bodyHtml = [
    `<p style="margin:0 0 10px;">Olá, <strong>${escapeHtml(input.displayName)}</strong>!</p>`,
    `<p style="margin:0 0 14px;">Para ativar sua conta de passageiro no OpenRide e exibir seu histórico verificado de viagens, confirme seu e-mail clicando abaixo:</p>`,
    `<div style="text-align:center;margin:16px 0;"><a href="${escapeHtml(input.verifyUrl)}" style="display:inline-block;padding:12px 22px;border-radius:8px;background:#10b981;color:#052e16;font-weight:800;text-decoration:none;">Confirmar Meu E-mail →</a></div>`,
    `<p style="margin:0;font-size:12px;color:#94a3b8;word-break:break-all;">Link direto: ${escapeHtml(input.verifyUrl)}</p>`,
  ].join("");
  return {
    subject,
    text,
    html: renderEmailShell(
      "Confirme seu e-mail no OpenRide",
      "OpenRide · Conta de Passageiro",
      bodyHtml,
      "Se você não criou uma conta no OpenRide, basta ignorar esta mensagem.",
    ),
  };
}

export function formatNewRecommendationAdminEmail(input: {
  authorRole: "passenger" | "driver";
  targetId: string;
  rating: number;
  comment: string;
  publicBaseUrl: string;
}): { subject: string; text: string; html: string } {
  const base = input.publicBaseUrl.replace(/\/+$/, "");
  const reviewUrl = `${base}/admin/verificacao`;
  const roleLabel = input.authorRole === "passenger" ? "Passageiro → Motorista" : "Motorista → Passageiro";
  const stars = "★".repeat(Math.max(1, Math.min(5, input.rating)));
  const subject = stripCrlf(`💬 Nova recomendação anônima aguardando aprovação (${stars}) — OpenRide`);
  const text = [
    `Nova recomendação anônima aguardando moderação (${roleLabel}):`,
    `Alvo: ${input.targetId}`,
    `Nota: ${input.rating}/5`,
    `Comentário: "${input.comment}"`,
    "",
    `Aprovar ou recusar em: ${reviewUrl}`,
  ].join("\n");
  const bodyHtml = [
    `<p style="margin:0 0 10px;"><strong>${escapeHtml(roleLabel)}</strong> · Alvo: <code>${escapeHtml(input.targetId)}</code> · Nota: <strong style="color:#fbbf24;">${escapeHtml(stars)} (${input.rating}/5)</strong></p>`,
    `<blockquote style="margin:0 0 14px;padding:10px 12px;border-left:3px solid #10b981;background:#0f172a;color:#e2e8f0;">${escapeHtml(input.comment)}</blockquote>`,
    `<div style="text-align:center;"><a href="${escapeHtml(reviewUrl)}" style="display:inline-block;padding:10px 20px;border-radius:8px;background:#10b981;color:#052e16;font-weight:800;text-decoration:none;">Moderar em /admin/verificacao →</a></div>`,
  ].join("");
  return {
    subject,
    text,
    html: renderEmailShell(
      "Recomendação anônima pendente de aprovação",
      "OpenRide · Moderação",
      bodyHtml,
      "Recomendações nunca são publicadas antes da aprovação de um administrador.",
    ),
  };
}

export function formatMapsGuardrailAlertEmail(input: {
  kind: "warning_80" | "blocked_quota" | "blocked_billing_or_api_change";
  providerLabel: string;
  reason: string;
  dailyUsed: number;
  dailyCap: number;
  monthlyUsed: number;
  monthlyCap: number;
  fallbackActive: string;
  publicBaseUrl: string;
}): { subject: string; text: string; html: string } {
  const base = input.publicBaseUrl.replace(/\/+$/, "");
  const adminUrl = `${base}/admin/verificacao`;
  const isWarning = input.kind === "warning_80";
  const isBilling = input.kind === "blocked_billing_or_api_change";

  const subject = stripCrlf(
    isWarning
      ? `⚠️ Guardrail Mapas (${input.providerLabel}): 80% da cota gratuita atingida — OpenRide`
      : isBilling
        ? `🛑 BLOQUEIO AUTOMÁTICO Mapas (${input.providerLabel}): possível mudança de API/plano — OpenRide`
        : `🛡️ BLOQUEIO AUTOMÁTICO Mapas (${input.providerLabel}): cota gratuita atingida (Fallback Free ativo) — OpenRide`,
  );

  const headline = isWarning
    ? `Alerta preventivo (80% da cota gratuita) — ${input.providerLabel}`
    : isBilling
      ? `Provedor travado automaticamente por segurança — ${input.providerLabel}`
      : `Cota gratuita atingida — Fallback gratuito ativado (${input.providerLabel})`;

  const actionLine = isWarning
    ? "Nenhuma cobrança foi gerada. Caso atinja 100%, o OpenRide bloqueia automaticamente este provedor e desvia para o fallback gratuito."
    : "Este provedor foi BLOQUEADO automaticamente (0 chamadas externas a partir de agora) e NÃO será reativado sem sua permissão explícita no painel /admin/verificacao.";

  const text = [
    headline,
    "",
    `Provedor: ${input.providerLabel}`,
    `Motivo: ${input.reason}`,
    `Uso hoje: ${input.dailyUsed} / ${input.dailyCap}`,
    `Uso no mês: ${input.monthlyUsed} / ${input.monthlyCap}`,
    `Fallback ativo em produção (zero erros para os usuários): ${input.fallbackActive}`,
    "",
    actionLine,
    "",
    `Gerenciar Guardrail de Mapas em: ${adminUrl}`,
  ].join("\n");

  const accentBg = isWarning ? "#451a03" : "#450a0a";
  const accentBorder = isWarning ? "#f59e0b" : "#ef4444";
  const accentText = isWarning ? "#fde68a" : "#fecaca";

  const bodyHtml = [
    `<div style="padding:12px 14px;border-radius:10px;background:${accentBg};border:1px solid ${accentBorder};color:${accentText};margin-bottom:14px;font-size:13px;"><strong>${escapeHtml(headline)}</strong><br/>${escapeHtml(input.reason)}</div>`,
    `<table role="presentation" width="100%" cellspacing="0" cellpadding="6" style="border-collapse:collapse;margin-bottom:14px;font-size:13px;background:#0f172a;border:1px solid #1e293b;border-radius:8px;">`,
    `<tr><td style="color:#94a3b8;">Provedor</td><td style="font-weight:700;color:#f8fafc;">${escapeHtml(input.providerLabel)}</td></tr>`,
    `<tr><td style="color:#94a3b8;">Uso hoje</td><td style="font-weight:700;color:#f8fafc;">${escapeHtml(String(input.dailyUsed))} / ${escapeHtml(String(input.dailyCap))}</td></tr>`,
    `<tr><td style="color:#94a3b8;">Uso no mês</td><td style="font-weight:700;color:#f8fafc;">${escapeHtml(String(input.monthlyUsed))} / ${escapeHtml(String(input.monthlyCap))}</td></tr>`,
    `<tr><td style="color:#94a3b8;">Fallback ativo</td><td style="font-weight:700;color:#34d399;">${escapeHtml(input.fallbackActive)}</td></tr>`,
    `</table>`,
    `<p style="margin:0 0 14px;font-size:13px;color:#cbd5e1;">${escapeHtml(actionLine)}</p>`,
    `<div style="text-align:center;"><a href="${escapeHtml(adminUrl)}" style="display:inline-block;padding:10px 20px;border-radius:8px;background:#10b981;color:#052e16;font-weight:800;text-decoration:none;">Abrir Guardrail em /admin/verificacao →</a></div>`,
  ].join("");

  return {
    subject,
    text,
    html: renderEmailShell(
      headline,
      "OpenRide · Guardrail de Mapas (Custo Zero)",
      bodyHtml,
      "O OpenRide nunca gera cobrança automática: em caso de bloqueio, o site continua funcionando 100% no modo gratuito.",
    ),
  };
}

export function formatBackupFailureAlertEmail(input: {
  stage: "local_sqlite" | "offsite_upload";
  errorMessage: string;
  dataDir: string;
  occurredAtIso: string;
  publicBaseUrl?: string;
}): { subject: string; text: string; html: string } {
  const stageLabel =
    input.stage === "offsite_upload"
      ? "Replicação Off-Site (S3/R2/B2)"
      : "Backup Local Atômico SQLite (VACUUM INTO)";
  const subject = stripCrlf(`🚨 ALERTA CRÍTICO OpenRide — Falha no Backup (${stageLabel})`);
  const cleanErr = input.errorMessage.slice(0, 600);
  const text = [
    `ALERTA CRÍTICO DE BACKUP — OpenRide`,
    "",
    `Etapa com falha: ${stageLabel}`,
    `Data/Hora (UTC): ${input.occurredAtIso}`,
    `Diretório de dados: ${input.dataDir}`,
    input.publicBaseUrl ? `Instância: ${input.publicBaseUrl}` : "",
    "",
    `Erro registrado:`,
    cleanErr,
    "",
    `Ação recomendada: verifique espaço em disco, permissões do volume /app/data e credenciais S3/R2/B2 na VPS.`,
  ]
    .filter(Boolean)
    .join("\n");

  const bodyHtml = [
    `<div style="padding:12px 14px;border-radius:10px;background:#450a0a;border:1px solid #ef4444;color:#fecaca;margin-bottom:14px;font-size:13px;"><strong>Falha detectada em ${escapeHtml(stageLabel)}</strong><br/>${escapeHtml(cleanErr)}</div>`,
    `<table role="presentation" width="100%" cellspacing="0" cellpadding="6" style="border-collapse:collapse;margin-bottom:14px;font-size:13px;background:#0f172a;border:1px solid #1e293b;border-radius:8px;">`,
    `<tr><td style="color:#94a3b8;">Etapa</td><td style="font-weight:700;color:#f8fafc;">${escapeHtml(stageLabel)}</td></tr>`,
    `<tr><td style="color:#94a3b8;">Horário (UTC)</td><td style="font-weight:700;color:#f8fafc;">${escapeHtml(input.occurredAtIso)}</td></tr>`,
    `<tr><td style="color:#94a3b8;">Diretório</td><td style="font-weight:700;color:#f8fafc;">${escapeHtml(input.dataDir)}</td></tr>`,
    input.publicBaseUrl
      ? `<tr><td style="color:#94a3b8;">Instância</td><td style="font-weight:700;color:#34d399;">${escapeHtml(input.publicBaseUrl)}</td></tr>`
      : "",
    `</table>`,
    `<p style="margin:0;font-size:13px;color:#cbd5e1;">Verifique espaço em disco da VPS, integridade do SQLite e credenciais do bucket off-site (S3/R2/B2).</p>`,
  ].join("");

  return {
    subject,
    text,
    html: renderEmailShell(
      "Falha no Backup OpenRide",
      "OpenRide · Alerta Crítico de Infraestrutura",
      bodyHtml,
      "Enviado automaticamente pelo serviço de backup OpenRide com prioridade crítica.",
    ),
  };
}

export function formatTestAlertEmail(
  radiusKm: number,
  publicBaseUrl: string,
): { subject: string; text: string; html: string } {
  const base = publicBaseUrl.replace(/\/+$/, "");
  const panelUrl = `${base}/meu-painel`;
  const subject = "✅ Teste OpenRide — Alertas por E-mail Ativos";
  const text = [
    `Teste OpenRide: seus alertas automáticos de viagem avulsa por e-mail estão ativos para um raio de ${radiusKm} km.`,
    "",
    `Acesse seu painel: ${panelUrl}`,
  ].join("\n");
  const bodyHtml = [
    `<p style="margin:0 0 12px;">Seus alertas automáticos de viagem avulsa por e-mail estão ativos para um raio de <strong>${escapeHtml(String(radiusKm))} km</strong>.</p>`,
    '<p style="margin:0 0 16px;color:#cbd5e1;">Sempre que um passageiro publicar um pedido próximo a você (ou ao ponto final da sua corrida em andamento), você receberá os detalhes aqui — sem risco de bloqueio de número.</p>',
    `<div style="text-align:center;"><a href="${escapeHtml(panelUrl)}" style="display:inline-block;padding:11px 20px;border-radius:8px;background:#10b981;color:#052e16;font-weight:800;text-decoration:none;">Abrir Meu Painel</a></div>`,
  ].join("");
  const html = renderEmailShell(
    "Alertas por e-mail funcionando!",
    "OpenRide · Teste",
    bodyHtml,
    "Você solicitou este teste em /meu-painel.",
  );
  return { subject, text, html };
}

export class NoopEmailNotifier implements EmailAlertNotifierPort {
  readonly providerName = "disabled" as const;

  async sendEmailAlert(_input: EmailAlertSendInput): Promise<EmailAlertSendResult> {
    return {
      ok: false,
      provider: "disabled",
      error: "Envio automático por e-mail desabilitado (OPENRIDE_EMAIL_PROVIDER=disabled).",
    };
  }
}

export interface ResendEmailConfig {
  apiKey: string;
  fromEmail: string;
  fromName?: string;
  baseUrl?: string;
  timeoutMs?: number;
  /** Minimum ms between Resend API calls (default 550ms ~= 1.8 req/s for external API; 0ms on loopback test servers) */
  minIntervalMs?: number;
  /** Daily quota cap (default 100 for Resend free tier) */
  dailyCap?: number;
  /** Reserved daily slots for critical auth emails (2FA, reset password, verification; default 30) */
  criticalReserve?: number;
}

export class ResendEmailNotifier implements EmailAlertNotifierPort {
  readonly providerName = "resend" as const;
  private readonly cfg: ResendEmailConfig;
  private readonly safeBaseUrl: string;
  private readonly guard: EmailPacingAndQuotaGuard;

  constructor(cfg: ResendEmailConfig) {
    const parsed = assertSafeOutboundEmailUrl(cfg.baseUrl || "https://api.resend.com");
    this.safeBaseUrl = parsed.toString().replace(/\/+$/, "");
    this.cfg = cfg;
    const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
    this.guard = new EmailPacingAndQuotaGuard(
      cfg.minIntervalMs ?? (isLoopback ? 0 : 550),
      cfg.dailyCap ?? 100,
      cfg.criticalReserve ?? 30,
    );
  }

  async sendEmailAlert(input: EmailAlertSendInput): Promise<EmailAlertSendResult> {
    const to = normalizeEmailAddress(input.toEmail);
    if (!to) {
      return { ok: false, provider: "resend", error: "Endereço de e-mail de destino inválido." };
    }
    const quota = this.guard.checkAndReserveQuota(input.priority ?? "transactional");
    if (!quota.ok) {
      return { ok: false, provider: "resend", error: quota.reason };
    }
    await this.guard.waitTurn();
    const endpoint = `${this.safeBaseUrl}/emails`;
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        redirect: "error",
        headers: {
          Authorization: `Bearer ${this.cfg.apiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: formatFromDisplayHeader(this.cfg.fromEmail, this.cfg.fromName),
          to: [to],
          subject: stripCrlf(input.subject),
          text: input.text,
          ...(input.html ? { html: input.html } : {}),
        }),
        signal: AbortSignal.timeout(this.cfg.timeoutMs ?? 8000),
      });
      const json = (await res.json().catch(() => ({}))) as {
        id?: string;
        message?: string;
        error?: { message?: string };
      };
      if (!res.ok) {
        return {
          ok: false,
          provider: "resend",
          error: json.message || json.error?.message || `Resend HTTP ${res.status}`,
        };
      }
      return {
        ok: true,
        provider: "resend",
        externalId: json.id,
      };
    } catch (err) {
      return {
        ok: false,
        provider: "resend",
        error: err instanceof Error ? err.message : "Erro de rede ao contatar Resend API",
      };
    }
  }
}

export interface BrevoEmailConfig {
  apiKey: string;
  fromEmail: string;
  fromName?: string;
  baseUrl?: string;
  timeoutMs?: number;
  minIntervalMs?: number;
  dailyCap?: number;
  criticalReserve?: number;
}

export class BrevoEmailNotifier implements EmailAlertNotifierPort {
  readonly providerName = "brevo" as const;
  private readonly cfg: BrevoEmailConfig;
  private readonly safeBaseUrl: string;
  private readonly guard: EmailPacingAndQuotaGuard;

  constructor(cfg: BrevoEmailConfig) {
    const parsed = assertSafeOutboundEmailUrl(cfg.baseUrl || "https://api.brevo.com");
    this.safeBaseUrl = parsed.toString().replace(/\/+$/, "");
    this.cfg = cfg;
    const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
    this.guard = new EmailPacingAndQuotaGuard(
      cfg.minIntervalMs ?? (isLoopback ? 0 : 250),
      cfg.dailyCap ?? 300,
      cfg.criticalReserve ?? 50,
    );
  }

  async sendEmailAlert(input: EmailAlertSendInput): Promise<EmailAlertSendResult> {
    const to = normalizeEmailAddress(input.toEmail);
    if (!to) {
      return { ok: false, provider: "brevo", error: "Endereço de e-mail de destino inválido." };
    }
    const quota = this.guard.checkAndReserveQuota(input.priority ?? "transactional");
    if (!quota.ok) {
      return { ok: false, provider: "brevo", error: quota.reason };
    }
    await this.guard.waitTurn();
    const endpoint = `${this.safeBaseUrl}/v3/smtp/email`;
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        redirect: "error",
        headers: {
          "api-key": this.cfg.apiKey,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          sender: {
            email: stripCrlf(this.cfg.fromEmail),
            name: stripCrlf(this.cfg.fromName || "OpenRide"),
          },
          to: [{ email: to }],
          subject: stripCrlf(input.subject),
          textContent: input.text,
          ...(input.html ? { htmlContent: input.html } : {}),
        }),
        signal: AbortSignal.timeout(this.cfg.timeoutMs ?? 8000),
      });
      const json = (await res.json().catch(() => ({}))) as {
        messageId?: string;
        message?: string;
      };
      if (!res.ok) {
        return {
          ok: false,
          provider: "brevo",
          error: json.message || `Brevo HTTP ${res.status}`,
        };
      }
      return {
        ok: true,
        provider: "brevo",
        externalId: json.messageId,
      };
    } catch (err) {
      return {
        ok: false,
        provider: "brevo",
        error: err instanceof Error ? err.message : "Erro de rede ao contatar Brevo API",
      };
    }
  }
}

export interface SmtpEmailConfig {
  host: string;
  port: number;
  secure?: boolean;
  user?: string;
  pass?: string;
  fromEmail: string;
  fromName?: string;
  timeoutMs?: number;
  /** Strictly for local unit tests against 127.0.0.1 mock SMTP server without TLS */
  allowPlaintextForTest?: boolean;
}

interface SmtpResponse {
  code: number;
  lines: string[];
  raw: string;
}

class SmtpClientSession {
  private socket: net.Socket | tls.TLSSocket;
  private buffer = "";
  private readonly lineQueue: string[] = [];
  private waitLine: { resolve: (line: string) => void; reject: (err: Error) => void } | null = null;
  private closedError: Error | null = null;

  private readonly onData = (chunk: Buffer) => {
    this.buffer += chunk.toString("utf-8");
    let idx: number;
    while ((idx = this.buffer.indexOf("\n")) !== -1) {
      const line = this.buffer.slice(0, idx).replace(/\r$/, "");
      this.buffer = this.buffer.slice(idx + 1);
      if (this.waitLine) {
        const w = this.waitLine;
        this.waitLine = null;
        w.resolve(line);
      } else {
        this.lineQueue.push(line);
      }
    }
  };

  private readonly onError = (err: Error) => {
    this.closedError = err;
    if (this.waitLine) {
      const w = this.waitLine;
      this.waitLine = null;
      w.reject(err);
    }
  };

  private readonly onClose = () => {
    const err = this.closedError ?? new Error("Conexão SMTP encerrada inesperadamente.");
    this.closedError = err;
    if (this.waitLine) {
      const w = this.waitLine;
      this.waitLine = null;
      w.reject(err);
    }
  };

  constructor(socket: net.Socket | tls.TLSSocket) {
    this.socket = socket;
    this.attachListeners();
  }

  private attachListeners(): void {
    this.socket.on("data", this.onData);
    this.socket.on("error", this.onError);
    this.socket.on("close", this.onClose);
  }

  private detachListeners(): void {
    this.socket.off("data", this.onData);
    this.socket.off("error", this.onError);
    this.socket.off("close", this.onClose);
  }

  private readLine(): Promise<string> {
    if (this.lineQueue.length > 0) {
      return Promise.resolve(this.lineQueue.shift()!);
    }
    if (this.closedError) {
      return Promise.reject(this.closedError);
    }
    return new Promise((resolve, reject) => {
      this.waitLine = { resolve, reject };
    });
  }

  async readResponse(): Promise<SmtpResponse> {
    const lines: string[] = [];
    while (true) {
      const line = await this.readLine();
      lines.push(line);
      const match = /^(\d{3})([ -])?(.*)$/.exec(line);
      if (match && match[2] !== "-") {
        return {
          code: Number(match[1]),
          lines,
          raw: lines.join(" | "),
        };
      }
    }
  }

  async sendCommand(cmd: string): Promise<SmtpResponse> {
    if (this.closedError) throw this.closedError;
    await new Promise<void>((resolve, reject) => {
      this.socket.write(`${cmd}\r\n`, "utf-8", (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
    return this.readResponse();
  }

  async sendRawData(payload: string): Promise<SmtpResponse> {
    if (this.closedError) throw this.closedError;
    await new Promise<void>((resolve, reject) => {
      this.socket.write(payload, "utf-8", (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
    return this.readResponse();
  }

  async upgradeToTls(servername: string): Promise<void> {
    this.detachListeners();
    this.buffer = "";
    this.lineQueue.length = 0;
    const sniName = net.isIP(servername) === 0 ? servername : undefined;
    const tlsSocket = await new Promise<tls.TLSSocket>((resolve, reject) => {
      const sock = tls.connect(
        {
          socket: this.socket as net.Socket,
          servername: sniName,
          rejectUnauthorized: true,
        },
        () => {
          sock.off("error", reject);
          resolve(sock);
        },
      );
      this.socket = sock;
      sock.once("error", reject);
    });
    this.socket = tlsSocket;
    this.closedError = null;
    this.attachListeners();
  }

  destroy(): void {
    this.detachListeners();
    this.socket.destroy();
  }
}

export class SmtpEmailNotifier implements EmailAlertNotifierPort {
  readonly providerName = "smtp" as const;
  private readonly cfg: SmtpEmailConfig;
  private readonly safeHost: string;
  private readonly useImplicitTls: boolean;

  constructor(cfg: SmtpEmailConfig) {
    this.safeHost = assertSafeSmtpHost(cfg.host);
    this.cfg = cfg;
    this.useImplicitTls = cfg.secure ?? cfg.port === 465;
  }

  private buildMimeMessage(input: {
    toEmail: string;
    subject: string;
    text: string;
    html?: string;
    messageId: string;
  }): string {
    const boundary = `openride_${crypto.randomBytes(12).toString("hex")}`;
    const headers = [
      `From: ${formatFromDisplayHeader(this.cfg.fromEmail, this.cfg.fromName)}`,
      `To: ${stripCrlf(input.toEmail)}`,
      `Subject: ${encodeRfc2047Utf8(input.subject)}`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: <${input.messageId}>`,
      "MIME-Version: 1.0",
    ];

    if (input.html) {
      headers.push(`Content-Type: multipart/alternative; boundary="${boundary}"`);
      const textB64 = wrapBase64(Buffer.from(input.text, "utf-8").toString("base64"));
      const htmlB64 = wrapBase64(Buffer.from(input.html, "utf-8").toString("base64"));
      return [
        ...headers,
        "",
        `--${boundary}`,
        'Content-Type: text/plain; charset="UTF-8"',
        "Content-Transfer-Encoding: base64",
        "",
        textB64,
        `--${boundary}`,
        'Content-Type: text/html; charset="UTF-8"',
        "Content-Transfer-Encoding: base64",
        "",
        htmlB64,
        `--${boundary}--`,
        "",
        ".\r\n",
      ].join("\r\n");
    }

    const textB64 = wrapBase64(Buffer.from(input.text, "utf-8").toString("base64"));
    headers.push('Content-Type: text/plain; charset="UTF-8"');
    headers.push("Content-Transfer-Encoding: base64");
    return [...headers, "", textB64, "", ".\r\n"].join("\r\n");
  }

  async sendEmailAlert(input: EmailAlertSendInput): Promise<EmailAlertSendResult> {
    const toEmail = normalizeEmailAddress(input.toEmail);
    const fromEmail = normalizeEmailAddress(this.cfg.fromEmail);
    if (!toEmail) {
      return { ok: false, provider: "smtp", error: "Endereço de e-mail de destino inválido." };
    }
    if (!fromEmail) {
      return { ok: false, provider: "smtp", error: "OPENRIDE_EMAIL_FROM inválido para SMTP." };
    }

    const timeoutMs = this.cfg.timeoutMs ?? 10_000;
    const domainPart = fromEmail.split("@")[1] || "openride.network";
    const messageId = `${crypto.randomUUID()}@${domainPart}`;

    const sessionRef: { current: SmtpClientSession | null } = { current: null };
    const rawSocketRef: { current: net.Socket | tls.TLSSocket | null } = { current: null };
    let aborted = false;
    let timeoutHandle: NodeJS.Timeout | undefined;
    const sniName = net.isIP(this.safeHost) === 0 ? this.safeHost : undefined;
    const assertNotAborted = () => {
      if (aborted) {
        throw new Error(`Tempo limite esgotado (${timeoutMs}ms) ao enviar e-mail via SMTP.`);
      }
    };
    try {
      const work = async (): Promise<EmailAlertSendResult> => {
        const socket = await new Promise<net.Socket | tls.TLSSocket>((resolve, reject) => {
          const onError = (err: Error) => reject(err);
          const s = this.useImplicitTls
            ? tls.connect(
                { host: this.safeHost, port: this.cfg.port, servername: sniName, rejectUnauthorized: true },
                () => {
                  s.off("error", onError);
                  resolve(s);
                },
              )
            : net.createConnection({ host: this.safeHost, port: this.cfg.port }, () => {
                s.off("error", onError);
                resolve(s);
              });
          rawSocketRef.current = s;
          s.setTimeout(timeoutMs, () => s.destroy(new Error("SMTP socket timeout")));
          s.once("error", onError);
        });

        if (aborted) {
          socket.destroy();
          return { ok: false, provider: "smtp", error: `Tempo limite esgotado (${timeoutMs}ms) ao enviar e-mail via SMTP.` };
        }

        const session = new SmtpClientSession(socket);
        sessionRef.current = session;
        const greeting = await session.readResponse();
        assertNotAborted();
        if (greeting.code !== 220) {
          return { ok: false, provider: "smtp", error: `SMTP greeting falhou (${greeting.raw})` };
        }

        let ehlo = await session.sendCommand("EHLO openride.network");
        assertNotAborted();
        if (ehlo.code !== 250) {
          return { ok: false, provider: "smtp", error: `SMTP EHLO falhou (${ehlo.raw})` };
        }

        if (!this.useImplicitTls) {
          const supportsStartTls = ehlo.lines.some((l) => /STARTTLS/i.test(l));
          if (supportsStartTls) {
            const st = await session.sendCommand("STARTTLS");
            assertNotAborted();
            if (st.code !== 220) {
              return { ok: false, provider: "smtp", error: `SMTP STARTTLS falhou (${st.raw})` };
            }
            await session.upgradeToTls(this.safeHost);
            assertNotAborted();
            ehlo = await session.sendCommand("EHLO openride.network");
            assertNotAborted();
            if (ehlo.code !== 250) {
              return { ok: false, provider: "smtp", error: `SMTP EHLO pós-TLS falhou (${ehlo.raw})` };
            }
          } else if (!this.cfg.allowPlaintextForTest) {
            return {
              ok: false,
              provider: "smtp",
              error: "Servidor SMTP não suporta STARTTLS (recusado envio em texto puro por segurança).",
            };
          }
        }

        const user = this.cfg.user?.trim();
        const pass = this.cfg.pass ?? "";
        if (user && pass) {
          const authLine = ehlo.lines.find((l) => /\bAUTH\b/i.test(l)) ?? "";
          const hasLogin = /\bLOGIN\b/i.test(authLine);
          const hasPlain = /\bPLAIN\b/i.test(authLine);

          if (!hasLogin && hasPlain) {
            const plainToken = Buffer.from(`\0${user}\0${pass}`, "utf-8").toString("base64");
            const authRes = await session.sendCommand(`AUTH PLAIN ${plainToken}`);
            assertNotAborted();
            if (authRes.code !== 235) {
              return { ok: false, provider: "smtp", error: `SMTP AUTH PLAIN falhou (${authRes.raw})` };
            }
          } else {
            const r1 = await session.sendCommand("AUTH LOGIN");
            assertNotAborted();
            if (r1.code !== 334) {
              return { ok: false, provider: "smtp", error: `SMTP AUTH LOGIN falhou (${r1.raw})` };
            }
            const r2 = await session.sendCommand(Buffer.from(user, "utf-8").toString("base64"));
            assertNotAborted();
            if (r2.code !== 334) {
              return { ok: false, provider: "smtp", error: `SMTP usuário rejeitado (${r2.raw})` };
            }
            const r3 = await session.sendCommand(Buffer.from(pass, "utf-8").toString("base64"));
            assertNotAborted();
            if (r3.code !== 235) {
              return { ok: false, provider: "smtp", error: `SMTP senha rejeitada (${r3.raw})` };
            }
          }
        }

        const mailFrom = await session.sendCommand(`MAIL FROM:<${fromEmail}>`);
        assertNotAborted();
        if (mailFrom.code !== 250) {
          return { ok: false, provider: "smtp", error: `SMTP MAIL FROM falhou (${mailFrom.raw})` };
        }

        const rcptTo = await session.sendCommand(`RCPT TO:<${toEmail}>`);
        assertNotAborted();
        if (rcptTo.code !== 250 && rcptTo.code !== 251) {
          return { ok: false, provider: "smtp", error: `SMTP RCPT TO falhou (${rcptTo.raw})` };
        }

        const dataCmd = await session.sendCommand("DATA");
        assertNotAborted();
        if (dataCmd.code !== 354) {
          return { ok: false, provider: "smtp", error: `SMTP DATA falhou (${dataCmd.raw})` };
        }

        const mime = this.buildMimeMessage({
          toEmail,
          subject: input.subject,
          text: input.text,
          html: input.html,
          messageId,
        });
        const dataDone = await session.sendRawData(mime);
        assertNotAborted();
        if (dataDone.code !== 250) {
          return { ok: false, provider: "smtp", error: `SMTP envio falhou (${dataDone.raw})` };
        }

        await session.sendCommand("QUIT").catch(() => undefined);
        return {
          ok: true,
          provider: "smtp",
          externalId: `<${messageId}>`,
        };
      };

      const timeoutPromise = new Promise<EmailAlertSendResult>((resolve) => {
        timeoutHandle = setTimeout(() => {
          aborted = true;
          sessionRef.current?.destroy();
          rawSocketRef.current?.destroy();
          resolve({
            ok: false,
            provider: "smtp",
            error: `Tempo limite esgotado (${timeoutMs}ms) ao enviar e-mail via SMTP.`,
          });
        }, timeoutMs);
      });

      return await Promise.race([work(), timeoutPromise]);
    } catch (err) {
      return {
        ok: false,
        provider: "smtp",
        error: err instanceof Error ? err.message : "Erro ao enviar e-mail via SMTP.",
      };
    } finally {
      aborted = true;
      if (timeoutHandle) clearTimeout(timeoutHandle);
      sessionRef.current?.destroy();
      rawSocketRef.current?.destroy();
    }
  }
}

export function createEmailAlertNotifierFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): EmailAlertNotifierPort {
  const provider = (env.OPENRIDE_EMAIL_PROVIDER ?? "").trim().toLowerCase();
  const fromName = env.OPENRIDE_EMAIL_FROM_NAME?.trim() || "OpenRide";
  const rawFrom = env.OPENRIDE_EMAIL_FROM?.trim() || "";
  const normalizedFrom = rawFrom ? normalizeEmailAddress(rawFrom) : null;

  if (
    provider === "resend" ||
    (!provider && env.OPENRIDE_EMAIL_RESEND_API_KEY && normalizedFrom)
  ) {
    const apiKey = env.OPENRIDE_EMAIL_RESEND_API_KEY?.trim();
    if (apiKey && normalizedFrom) {
      return new ResendEmailNotifier({
        apiKey,
        fromEmail: normalizedFrom,
        fromName,
        baseUrl: env.OPENRIDE_EMAIL_RESEND_URL?.trim() || undefined,
      });
    }
  }

  if (
    provider === "brevo" ||
    (!provider && env.OPENRIDE_EMAIL_BREVO_API_KEY && normalizedFrom)
  ) {
    const apiKey = env.OPENRIDE_EMAIL_BREVO_API_KEY?.trim();
    if (apiKey && normalizedFrom) {
      return new BrevoEmailNotifier({
        apiKey,
        fromEmail: normalizedFrom,
        fromName,
        baseUrl: env.OPENRIDE_EMAIL_BREVO_URL?.trim() || undefined,
      });
    }
  }

  if (provider === "smtp" || (!provider && env.OPENRIDE_EMAIL_SMTP_HOST)) {
    const host = env.OPENRIDE_EMAIL_SMTP_HOST?.trim();
    const user = env.OPENRIDE_EMAIL_SMTP_USER?.trim();
    const pass = env.OPENRIDE_EMAIL_SMTP_PASS;
    const smtpFrom = normalizedFrom ?? (user ? normalizeEmailAddress(user) : null);
    if (host && smtpFrom) {
      const portRaw = Number(env.OPENRIDE_EMAIL_SMTP_PORT ?? 465);
      const port = Number.isFinite(portRaw) && portRaw > 0 && portRaw <= 65535 ? Math.round(portRaw) : 465;
      const secureEnv = env.OPENRIDE_EMAIL_SMTP_SECURE?.trim().toLowerCase();
      const secure =
        secureEnv === "true" || secureEnv === "1"
          ? true
          : secureEnv === "false" || secureEnv === "0"
            ? false
            : port === 465;
      return new SmtpEmailNotifier({
        host,
        port,
        secure,
        user: user || undefined,
        pass: pass || undefined,
        fromEmail: smtpFrom,
        fromName,
      });
    }
  }

  return new NoopEmailNotifier();
}
