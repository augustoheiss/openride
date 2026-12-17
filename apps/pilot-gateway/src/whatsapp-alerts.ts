export interface WhatsAppAlertSendInput {
  toE164: string;
  text: string;
  templateVars?: string[];
}

export interface WhatsAppAlertSendResult {
  ok: boolean;
  provider: "meta_cloud" | "evolution_api" | "disabled";
  externalId?: string;
  error?: string;
}

export interface WhatsAppAlertNotifierPort {
  readonly providerName: "meta_cloud" | "evolution_api" | "disabled";
  sendTextAlert(input: WhatsAppAlertSendInput): Promise<WhatsAppAlertSendResult>;
}

/**
 * Normalizes Brazilian WhatsApp numbers to E.164 digits-only format ("5511999998888").
 * Accepts "(11) 99999-8888", "11999998888", "+55 11 99999-8888", or international E.164.
 */
export function normalizeBrazilWhatsAppE164(raw: string): string | null {
  const trimmed = raw.trim();
  const digits = trimmed.replace(/\D/g, "");
  if (!digits) return null;

  // Explicit international E.164 (leading "+") MUST be checked first so +1/+33/+34 aren't mangled with "55"!
  if (trimmed.startsWith("+")) {
    if (digits.startsWith("55")) {
      // Handle "+55 011 99999-8888" trunk zero after 55
      const rest = digits.slice(2).replace(/^0/, "");
      if (rest.length === 10 || rest.length === 11) {
        return `55${rest}`;
      }
      return null;
    }
    if (digits.length >= 10 && digits.length <= 15) {
      return digits;
    }
    return null;
  }

  // Brazilian local format with trunk zero ("011 99999-8888" or "011 3333-4444")
  if (digits.startsWith("0") && (digits.length === 11 || digits.length === 12)) {
    const withoutTrunk = digits.slice(1);
    return `55${withoutTrunk}`;
  }
  // Brazilian 10-digit (landline/old) or 11-digit (DDD + 9xxxx-xxxx) without country code
  if ((digits.length === 10 || digits.length === 11) && !digits.startsWith("0")) {
    return `55${digits}`;
  }
  // Brazilian with 55 prefix (12 or 13 digits)
  if ((digits.length === 12 || digits.length === 13) && digits.startsWith("55")) {
    return digits;
  }
  return null;
}

import { assertSafeAgentUrl, classifyIpAddress } from "@openride/protocol";

function assertSafeOutboundWebhookUrl(rawUrl: string): URL {
  // Allow private Docker internal network (e.g. http://evolution-api:8080) & local dev,
  // while strictly blocking IPv4/IPv6 cloud metadata & link-local (169.254/16, fe80::/10, ::ffff:169.254.169.254, 0.0.0.0, ::)
  const parsed = assertSafeAgentUrl(rawUrl, {
    allowLoopback: true,
    allowPrivateNetwork: true,
  });
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (classifyIpAddress(host) === "metadata") {
    throw new Error("Endereço de metadata cloud bloqueado por segurança (anti-SSRF).");
  }
  return parsed;
}

export class NoopWhatsAppNotifier implements WhatsAppAlertNotifierPort {
  readonly providerName = "disabled" as const;

  async sendTextAlert(_input: WhatsAppAlertSendInput): Promise<WhatsAppAlertSendResult> {
    return {
      ok: false,
      provider: "disabled",
      error: "Envio automático WhatsApp desabilitado (OPENRIDE_WHATSAPP_PROVIDER=disabled).",
    };
  }
}

export interface MetaCloudWhatsAppConfig {
  phoneNumberId: string;
  accessToken: string;
  apiVersion?: string;
  /** Optional approved utility template name for outside-24h business-initiated messages */
  templateName?: string;
  templateLang?: string;
  timeoutMs?: number;
}

export class MetaCloudWhatsAppNotifier implements WhatsAppAlertNotifierPort {
  readonly providerName = "meta_cloud" as const;
  private readonly cfg: MetaCloudWhatsAppConfig;

  constructor(cfg: MetaCloudWhatsAppConfig) {
    this.cfg = cfg;
  }

  async sendTextAlert(input: WhatsAppAlertSendInput): Promise<WhatsAppAlertSendResult> {
    const version = this.cfg.apiVersion || "v21.0";
    const endpoint = `https://graph.facebook.com/${version}/${encodeURIComponent(this.cfg.phoneNumberId)}/messages`;

    const useTemplate = Boolean(this.cfg.templateName && input.templateVars && input.templateVars.length > 0);
    const body = useTemplate
      ? {
          messaging_product: "whatsapp",
          recipient_type: "individual",
          to: input.toE164,
          type: "template",
          template: {
            name: this.cfg.templateName,
            language: { code: this.cfg.templateLang || "pt_BR" },
            components: [
              {
                type: "body",
                parameters: input.templateVars!.map((v) => ({ type: "text", text: v })),
              },
            ],
          },
        }
      : {
          messaging_product: "whatsapp",
          recipient_type: "individual",
          to: input.toE164,
          type: "text",
          text: {
            preview_url: false,
            body: input.text,
          },
        };

    try {
      const res = await fetch(endpoint, {
        method: "POST",
        redirect: "error",
        headers: {
          Authorization: `Bearer ${this.cfg.accessToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.cfg.timeoutMs ?? 6000),
      });
      const json = (await res.json().catch(() => ({}))) as {
        messages?: Array<{ id?: string }>;
        error?: { message?: string };
      };
      if (!res.ok) {
        return {
          ok: false,
          provider: "meta_cloud",
          error: json.error?.message || `Meta Cloud API HTTP ${res.status}`,
        };
      }
      return {
        ok: true,
        provider: "meta_cloud",
        externalId: json.messages?.[0]?.id,
      };
    } catch (err) {
      return {
        ok: false,
        provider: "meta_cloud",
        error: err instanceof Error ? err.message : "Erro de rede ao contatar Meta Cloud API",
      };
    }
  }
}

export interface EvolutionApiWhatsAppConfig {
  baseUrl: string;
  instance: string;
  apiKey: string;
  timeoutMs?: number;
}

export class EvolutionApiWhatsAppNotifier implements WhatsAppAlertNotifierPort {
  readonly providerName = "evolution_api" as const;
  private readonly cfg: EvolutionApiWhatsAppConfig;
  private readonly safeBaseUrl: string;

  constructor(cfg: EvolutionApiWhatsAppConfig) {
    const parsed = assertSafeOutboundWebhookUrl(cfg.baseUrl);
    this.safeBaseUrl = parsed.toString().replace(/\/+$/, "");
    this.cfg = cfg;
  }

  async sendTextAlert(input: WhatsAppAlertSendInput): Promise<WhatsAppAlertSendResult> {
    const endpoint = `${this.safeBaseUrl}/message/sendText/${encodeURIComponent(this.cfg.instance)}`;
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        redirect: "error",
        headers: {
          apikey: this.cfg.apiKey,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          number: input.toE164,
          text: input.text,
          linkPreview: false,
        }),
        signal: AbortSignal.timeout(this.cfg.timeoutMs ?? 6000),
      });
      const json = (await res.json().catch(() => ({}))) as {
        key?: { id?: string };
        message?: unknown;
        error?: unknown;
        response?: { message?: unknown };
      };
      if (!res.ok) {
        const rawErr = json.message ?? json.response?.message ?? json.error;
        const errText =
          typeof rawErr === "string"
            ? rawErr
            : Array.isArray(rawErr)
              ? rawErr.map((v) => String(v)).join("; ")
              : rawErr && typeof rawErr === "object"
                ? JSON.stringify(rawErr)
                : `Evolution API HTTP ${res.status}`;
        return {
          ok: false,
          provider: "evolution_api",
          error: errText.slice(0, 240),
        };
      }
      return {
        ok: true,
        provider: "evolution_api",
        externalId: json.key?.id,
      };
    } catch (err) {
      return {
        ok: false,
        provider: "evolution_api",
        error: err instanceof Error ? err.message : "Erro de rede ao contatar Evolution API",
      };
    }
  }
}

export function createWhatsAppAlertNotifierFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): WhatsAppAlertNotifierPort {
  const provider = (env.OPENRIDE_WHATSAPP_PROVIDER ?? "").trim().toLowerCase();

  if (
    provider === "meta_cloud" ||
    (!provider && env.WHATSAPP_PHONE_NUMBER_ID && env.WHATSAPP_ACCESS_TOKEN)
  ) {
    const phoneNumberId = env.WHATSAPP_PHONE_NUMBER_ID?.trim();
    const accessToken = env.WHATSAPP_ACCESS_TOKEN?.trim();
    if (phoneNumberId && accessToken) {
      return new MetaCloudWhatsAppNotifier({
        phoneNumberId,
        accessToken,
        templateName: env.WHATSAPP_ALERT_TEMPLATE_NAME?.trim() || undefined,
        templateLang: env.WHATSAPP_ALERT_TEMPLATE_LANG?.trim() || "pt_BR",
      });
    }
  }

  if (
    provider === "evolution_api" ||
    (!provider &&
      env.OPENRIDE_WHATSAPP_EVOLUTION_URL &&
      env.OPENRIDE_WHATSAPP_EVOLUTION_INSTANCE &&
      env.OPENRIDE_WHATSAPP_EVOLUTION_APIKEY)
  ) {
    const baseUrl = env.OPENRIDE_WHATSAPP_EVOLUTION_URL?.trim();
    const instance = env.OPENRIDE_WHATSAPP_EVOLUTION_INSTANCE?.trim();
    const apiKey = env.OPENRIDE_WHATSAPP_EVOLUTION_APIKEY?.trim();
    if (baseUrl && instance && apiKey) {
      return new EvolutionApiWhatsAppNotifier({ baseUrl, instance, apiKey });
    }
  }

  return new NoopWhatsAppNotifier();
}
