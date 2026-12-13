import crypto from "node:crypto";
import type {
  PaymentMethod,
  PaymentPort,
  PaymentSettlementReceipt,
} from "@openride/protocol";

/**
 * v0.1 direct-to-driver Pix settlement adapter (zero platform commission).
 * Isolated behind PaymentPort so Phase 2 can plug Efí/Asaas Pix API + AP2 Mandates
 * without touching domain or A2A agent logic.
 */
export class SimulatedPixSettlementAdapter implements PaymentPort {
  async prepareSettlement(input: {
    bookingId: string;
    providerDriverId: string;
    grossFareCents: number;
    referralCreditCents: number;
    method: PaymentMethod;
  }): Promise<PaymentSettlementReceipt> {
    const hash = crypto
      .createHash("sha256")
      .update(`${input.bookingId}:${input.providerDriverId}:${input.grossFareCents}`)
      .digest("hex")
      .slice(0, 12)
      .toUpperCase();

    return {
      method: input.method,
      referenceCode: `OPENRIDE-PIX-${hash}`,
      status: "pending_direct_pix",
      grossFareCents: input.grossFareCents,
      // Zero platform cut: 100% of fare goes directly to driver
      driverNetCents: input.grossFareCents,
      platformFeeCents: 0,
      referralCreditCents: input.referralCreditCents,
    };
  }
}
