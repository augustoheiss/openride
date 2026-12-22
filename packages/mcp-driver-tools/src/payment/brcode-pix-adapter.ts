import {
  generatePixBrCode,
  sanitizePixTxid,
  validateSafeDriverPaymentLink,
  type PaymentMethod,
  type PaymentPort,
  type PaymentSettlementReceipt,
} from "@openride/protocol";
import { SimulatedPixSettlementAdapter } from "./simulated-pix-adapter.js";

export interface DriverPixAccountConfig {
  pixKey: string;
  merchantName: string;
  merchantCity: string;
  /** Wave 29 BYOP: optional driver-owned payment link (validated against regulated provider allowlist) */
  paymentLinkUrl?: string;
  paymentLinkProviderLabel?: string;
  /** Wave 29 BYOP: driver accepts contactless card / Google Pay / Apple Pay / Pix tap on pickup */
  tapToPayEnabled?: boolean;
  /** Wave 29 BYOP: driver accepts cash on pickup */
  cashEnabled?: boolean;
}

export type DriverPixConfigResolver = (driverId: string) => DriverPixAccountConfig | undefined;

const DEFAULT_TAP_TO_PAY_HINTS = [
  "Google Pay",
  "Apple Pay",
  "Cartão por aproximação",
  "Pix no embarque",
];

/**
 * Generates direct-to-driver payment settlement metadata (BYOP — Bring Your Own Payments):
 * - Zero platform fee (`platformFeeCents === 0`) and zero platform custody across ALL methods.
 * - Supports BCB EMV Pix BR Code, on-pickup contactless (Google Pay / Apple Pay / Card NFC),
 *   allowlisted driver-owned checkout links, and cash on pickup.
 * Falls back cleanly to SimulatedPixSettlementAdapter if a driver has not configured Pix/direct options yet.
 */
export class BrCodePixPaymentAdapter implements PaymentPort {
  private readonly fallback = new SimulatedPixSettlementAdapter();

  constructor(private readonly resolvePixConfig: DriverPixConfigResolver) {}

  async prepareSettlement(input: {
    bookingId: string;
    providerDriverId: string;
    grossFareCents: number;
    referralCreditCents: number;
    method: PaymentMethod;
  }): Promise<PaymentSettlementReceipt> {
    const config = this.resolvePixConfig(input.providerDriverId);
    const txid = sanitizePixTxid(input.bookingId);

    const buildOptionalPixPayload = (): string | undefined => {
      if (!config?.pixKey?.trim()) return undefined;
      try {
        return generatePixBrCode({
          pixKey: config.pixKey,
          merchantName: config.merchantName,
          merchantCity: config.merchantCity,
          amountCents: input.grossFareCents,
          txid,
          description: `OpenRide ${txid.slice(0, 14)}`,
        });
      } catch {
        return undefined;
      }
    };

    if (input.method === "card_preauth_byok") {
      return {
        method: "card_preauth_byok",
        referenceCode: txid,
        status: "preauth_pending",
        grossFareCents: input.grossFareCents,
        driverNetCents: input.grossFareCents,
        platformFeeCents: 0,
        referralCreditCents: input.referralCreditCents,
        pixPayload: buildOptionalPixPayload(),
      };
    }

    if (input.method === "tap_to_pay_on_pickup") {
      return {
        method: "tap_to_pay_on_pickup",
        referenceCode: txid,
        status: "pay_on_pickup",
        grossFareCents: input.grossFareCents,
        driverNetCents: input.grossFareCents,
        platformFeeCents: 0,
        referralCreditCents: input.referralCreditCents,
        onPickupAcceptedHints: [...DEFAULT_TAP_TO_PAY_HINTS],
        pixPayload: buildOptionalPixPayload(),
      };
    }

    if (input.method === "cash_on_pickup") {
      return {
        method: "cash_on_pickup",
        referenceCode: txid,
        status: "pay_on_pickup",
        grossFareCents: input.grossFareCents,
        driverNetCents: input.grossFareCents,
        platformFeeCents: 0,
        referralCreditCents: input.referralCreditCents,
        onPickupAcceptedHints: ["Dinheiro no embarque"],
        pixPayload: buildOptionalPixPayload(),
      };
    }

    if (input.method === "driver_payment_link") {
      const linkCheck = config?.paymentLinkUrl
        ? validateSafeDriverPaymentLink(config.paymentLinkUrl)
        : null;
      if (linkCheck && linkCheck.ok) {
        return {
          method: "driver_payment_link",
          referenceCode: txid,
          status: "awaiting_driver_payment_link",
          grossFareCents: input.grossFareCents,
          driverNetCents: input.grossFareCents,
          platformFeeCents: 0,
          referralCreditCents: input.referralCreditCents,
          paymentLinkUrl: linkCheck.normalizedUrl,
          paymentLinkProviderLabel: config?.paymentLinkProviderLabel || linkCheck.providerLabel,
          pixPayload: buildOptionalPixPayload(),
        };
      }
      // Defense-in-depth fallback: never emit an unvalidated or missing external checkout link
      return {
        method: "driver_payment_link",
        referenceCode: txid,
        status: "pay_on_pickup",
        grossFareCents: input.grossFareCents,
        driverNetCents: input.grossFareCents,
        platformFeeCents: 0,
        referralCreditCents: input.referralCreditCents,
        pixPayload: buildOptionalPixPayload(),
      };
    }

    if (!config || !config.pixKey?.trim()) {
      const sim = await this.fallback.prepareSettlement(input);
      return input.method === "pix_on_pickup" ? { ...sim, status: "pay_on_pickup" } : sim;
    }

    const pixPayload = generatePixBrCode({
      pixKey: config.pixKey,
      merchantName: config.merchantName,
      merchantCity: config.merchantCity,
      amountCents: input.grossFareCents,
      txid,
      description: `OpenRide ${txid.slice(0, 14)}`,
    });

    return {
      method: input.method,
      referenceCode: txid,
      status: input.method === "pix_on_pickup" ? "pay_on_pickup" : "pending_direct_pix",
      grossFareCents: input.grossFareCents,
      driverNetCents: input.grossFareCents,
      platformFeeCents: 0,
      referralCreditCents: input.referralCreditCents,
      pixPayload,
    };
  }
}
