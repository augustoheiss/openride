import { isIP } from "node:net";

/**
 * Strict allowlist of regulated payment checkout domains permitted for
 * `driver_payment_link` (BYOP — Bring Your Own Payments).
 *
 * Security invariants (RT-29-1):
 * - HTTPS only, default port (443), no embedded credentials, no IP literals,
 *   no punycode/IDN homographs (`xn--`), no generic URL shorteners (`bit.ly`, etc.).
 * - Exact hostname match (or explicitly allowlisted subdomain) to prevent
 *   spoofing like `checkout.infinitepay.io.evil.com`.
 */
const ALLOWED_PAYMENT_LINK_HOSTS: ReadonlyArray<{
  host: string;
  providerLabel: string;
  allowSubdomains?: boolean;
  sandboxOnly?: boolean;
}> = [
  { host: "checkout.infinitepay.io", providerLabel: "InfinitePay" },
  { host: "pay.infinitepay.io", providerLabel: "InfinitePay" },
  { host: "link.mercadopago.com.br", providerLabel: "Mercado Pago" },
  { host: "mpago.la", providerLabel: "Mercado Pago" },
  { host: "pag.ae", providerLabel: "PagBank / PagSeguro" },
  { host: "cobranca.pagbank.com.br", providerLabel: "PagBank / PagSeguro" },
  { host: "pagseguro.uol.com.br", providerLabel: "PagBank / PagSeguro" },
  { host: "pay.sumup.com", providerLabel: "SumUp" },
  { host: "buy.stripe.com", providerLabel: "Stripe" },
  { host: "checkout.stripe.com", providerLabel: "Stripe" },
  { host: "www.asaas.com", providerLabel: "Asaas" },
  { host: "asaas.com", providerLabel: "Asaas" },
  { host: "sandbox.asaas.com", providerLabel: "Asaas (Sandbox)", sandboxOnly: true },
];

export const ALLOWED_PAYMENT_LINK_PROVIDERS_SUMMARY =
  "InfinitePay, Mercado Pago, PagBank/PagSeguro, SumUp, Stripe ou Asaas";

export type SafePaymentLinkResult =
  | {
      ok: true;
      normalizedUrl: string;
      host: string;
      providerLabel: string;
    }
  | {
      ok: false;
      reason: string;
    };

export function validateSafeDriverPaymentLink(
  rawUrl: string,
  options: { allowSandbox?: boolean } = {},
): SafePaymentLinkResult {
  const trimmed = String(rawUrl ?? "").trim();
  if (!trimmed) {
    return { ok: false, reason: "Informe uma URL HTTPS válida de pagamento." };
  }
  if (trimmed.length > 300) {
    return { ok: false, reason: "Link de pagamento muito longo (máximo 300 caracteres)." };
  }
  if (/[\s\x00-\x1f\x7f\\]/.test(trimmed)) {
    return { ok: false, reason: "Link de pagamento contém espaços, barras invertidas ou caracteres de controle inválidos." };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "Link de pagamento inválido. Use uma URL HTTPS completa." };
  }

  if (parsed.protocol !== "https:") {
    return {
      ok: false,
      reason: "Por segurança, o link de pagamento próprio deve usar exclusivamente HTTPS.",
    };
  }
  if (parsed.username || parsed.password || trimmed.includes("@")) {
    return {
      ok: false,
      reason: "Link de pagamento não pode conter credenciais ou '@' na URL.",
    };
  }
  if (parsed.port && parsed.port !== "443") {
    return {
      ok: false,
      reason: "Link de pagamento deve usar a porta HTTPS padrão (443).",
    };
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host || isIP(host) !== 0 || host.includes("xn--")) {
    return {
      ok: false,
      reason: "Domínio inválido ou bloqueado (IPs e domínios punycode não são permitidos).",
    };
  }

  const allowSandbox = options.allowSandbox ?? false;
  const matched = ALLOWED_PAYMENT_LINK_HOSTS.find((entry) => {
    if (entry.sandboxOnly && !allowSandbox) return false;
    if (host === entry.host) return true;
    if (entry.allowSubdomains && host.endsWith(`.${entry.host}`)) return true;
    return false;
  });

  if (!matched) {
    return {
      ok: false,
      reason:
        `Domínio '${host}' fora da lista oficial anti-phishing. ` +
        `Use links diretos de ${ALLOWED_PAYMENT_LINK_PROVIDERS_SUMMARY}.`,
    };
  }

  // Require a clean non-root path (block raw/encoded path traversal, double slashes, and script schemes BEFORE URL normalization)
  const rawAfterScheme = trimmed.slice(8);
  const rawSlashIdx = rawAfterScheme.indexOf("/");
  const rawPathAndRest = rawSlashIdx >= 0 ? rawAfterScheme.slice(rawSlashIdx) : "";
  if (!parsed.pathname || parsed.pathname === "/") {
    return {
      ok: false,
      reason: "Informe o link completo da sua página de pagamento (não apenas o domínio raiz).",
    };
  }
  if (
    rawPathAndRest.includes("..") ||
    rawPathAndRest.includes("//") ||
    /(?:%2e%2e|%2f%2f)/i.test(rawPathAndRest) ||
    parsed.pathname.includes("//") ||
    parsed.pathname.includes("..") ||
    /(?:javascript|data|vbscript):/i.test(`${parsed.pathname}${parsed.search}${parsed.hash}`)
  ) {
    return {
      ok: false,
      reason: "Link de pagamento contém caminho ou parâmetros inseguros.",
    };
  }

  return {
    ok: true,
    normalizedUrl: parsed.toString(),
    host,
    providerLabel: matched.providerLabel,
  };
}

export const PAYMENT_METHOD_LABELS_PT_BR: Record<string, string> = {
  pix_on_pickup: "Pix direto no embarque (0% taxa)",
  pix_direct: "Pix direto (0% taxa)",
  pix_scheduled: "Pix agendado (0% taxa)",
  pix_api_prepaid: "Pix antecipado via API do motorista (estorno automático)",
  tap_to_pay_on_pickup: "Cartão / Google Pay / Apple Pay no embarque",
  driver_payment_link: "Link oficial do motorista (Cartão / Google Pay)",
  cash_on_pickup: "Dinheiro no embarque",
  card_preauth_byok: "Pré-autorização Cartão / Google Pay (conta do motorista)",
};

export function resolveDriverAcceptedPaymentMethods(policy: {
  defaultPaymentMode: string;
  acceptedPaymentMethods?: readonly string[];
}): string[] {
  if (policy.acceptedPaymentMethods && policy.acceptedPaymentMethods.length > 0) {
    const uniq = Array.from(new Set(policy.acceptedPaymentMethods));
    if (policy.defaultPaymentMode === "pix_api_prepaid" && !uniq.includes("pix_api_prepaid")) {
      uniq.unshift("pix_api_prepaid");
    }
    return uniq;
  }
  if (policy.defaultPaymentMode === "pix_api_prepaid") {
    return ["pix_api_prepaid"];
  }
  if (policy.defaultPaymentMode === "tap_to_pay_on_pickup") {
    return ["tap_to_pay_on_pickup", "pix_on_pickup"];
  }
  return [policy.defaultPaymentMode || "pix_on_pickup"];
}

export function isPaymentMethodAcceptedByPolicy(
  policy: {
    defaultPaymentMode: string;
    acceptedPaymentMethods?: readonly string[];
  },
  requestedMethod: string,
): boolean {
  const accepted = resolveDriverAcceptedPaymentMethods(policy);
  if (accepted.includes(requestedMethod)) return true;
  // Backward compatibility: when a driver accepts on-pickup Pix, legacy A2A/API clients may send
  // pix_direct, pix_scheduled, or pix_api_prepaid. Opt-in Wave 29 methods (tap_to_pay_on_pickup,
  // driver_payment_link, cash_on_pickup, card_preauth_byok) ALWAYS require explicit inclusion in acceptedPaymentMethods.
  if (
    (requestedMethod === "pix_direct" ||
      requestedMethod === "pix_scheduled" ||
      requestedMethod === "pix_api_prepaid") &&
    accepted.includes("pix_on_pickup")
  ) {
    return true;
  }
  return false;
}

