import {
  generatePixBrCode,
  sanitizePixTxid,
  type PaymentMethod,
  type PaymentPort,
  type PaymentSettlementReceipt,
} from "@openride/protocol";
import { SimulatedPixSettlementAdapter } from "./simulated-pix-adapter.js";

export interface DriverPixAccountConfig {
  pixKey: string;
  merchantName: string;
  merchantCity: string;
}

export type DriverPixConfigResolver = (driverId: string) => DriverPixAccountConfig | undefined;

/**
 * Generates an official BCB EMV BR Code ("Pix Copia e Cola") directly to the driver's account
 * with zero platform fee and zero payment gateway fees.
 * Falls back cleanly to SimulatedPixSettlementAdapter if a driver has not configured a Pix key yet.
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
    if (!config) {
      const sim = await this.fallback.prepareSettlement(input);
      return input.method === "pix_on_pickup" ? { ...sim, status: "pay_on_pickup" } : sim;
    }

    const txid = sanitizePixTxid(input.bookingId);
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
