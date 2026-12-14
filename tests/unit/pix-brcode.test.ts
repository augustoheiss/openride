import { describe, expect, it } from "vitest";
import {
  crc16Ccitt,
  generatePixBrCode,
  sanitizeEmvAscii,
  sanitizePixTxid,
  verifyPixBrCodeCrc,
} from "@openride/protocol";
import { BrCodePixPaymentAdapter } from "@openride/mcp-driver-tools";

describe("Pix EMV BR Code (BCB Standard) & BrCodePixPaymentAdapter", () => {
  it("matches the canonical CRC16-CCITT (0x1021 / 0xFFFF) check vector", () => {
    expect(crc16Ccitt("123456789")).toBe("29B1");
  });

  it("sanitizes diacritics, merchant limits, and alphanumeric txid strictly per BCB rules", () => {
    expect(sanitizeEmvAscii("São José dos Pinhais — PR", 15)).toBe("SAO JOSE DOS PI");
    expect(sanitizeEmvAscii("João & Maria Transporte Executivo LTDA", 25)).toBe(
      "JOAO MARIA TRANSPORTE EXE",
    );
    expect(sanitizePixTxid("bk_driver-beta_7a1c432b")).toBe("bkdriverbeta7a1c432b");
    expect(sanitizePixTxid("___---___")).toBe("***");
  });

  it("generates a valid EMV TLV payload with verified CRC16 and detects 1-byte tampering", () => {
    const payload = generatePixBrCode({
      pixKey: "00000000-0000-4000-8000-000000000001",
      merchantName: "Beta Executivo",
      merchantCity: "Curitiba",
      amountCents: 9387,
      txid: "bk_driver-beta_7a1c432b",
    });

    expect(payload.startsWith("000201")).toBe(true);
    expect(payload).toContain("0014br.gov.bcb.pix");
    expect(payload).toContain("52040000");
    expect(payload).toContain("5303986");
    expect(payload).toContain("540593.87");
    expect(payload).toContain("5802BR");
    expect(payload).toContain("5914BETA EXECUTIVO");
    expect(payload).toContain("6008CURITIBA");
    expect(payload).toContain("0520bkdriverbeta7a1c432b");
    expect(verifyPixBrCodeCrc(payload)).toBe(true);

    // Tampering with 1 character must invalidate CRC immediately
    const tampered = payload.replace("93.87", "13.87");
    expect(verifyPixBrCodeCrc(tampered)).toBe(false);
  });

  it("supports BCB open-value static Pix (omitting Tag 54) and clamps Tag 26 description <= 99 bytes", () => {
    const openValuePayload = generatePixBrCode({
      pixKey: "apoio@openride.dev",
      merchantName: "OpenRide Projeto",
      merchantCity: "São Paulo",
      txid: "OPENRIDEAPOIO",
      description: "Apoio voluntario para infraestrutura da comunidade OpenRide",
    });

    expect(openValuePayload.startsWith("000201")).toBe(true);
    expect(openValuePayload).toContain("0118apoio@openride.dev");
    expect(openValuePayload).not.toContain("530398654");
    expect(openValuePayload).toContain("53039865802BR");
    expect(openValuePayload).toContain("5916OPENRIDE PROJETO");
    expect(openValuePayload).toContain("6009SAO PAULO");
    expect(verifyPixBrCodeCrc(openValuePayload)).toBe(true);

    // Long 36-char EVP key + long description must never overflow Tag 26 (> 99 bytes)
    const longEvpPayload = generatePixBrCode({
      pixKey: "00000000-0000-4000-8000-000000000099",
      merchantName: "Cooperativa Teste",
      merchantCity: "Sao Paulo",
      amountCents: 1000,
      description: "Descricao muito longa que ultrapassaria 99 bytes sem corte automatico",
    });
    expect(verifyPixBrCodeCrc(longEvpPayload)).toBe(true);
    expect(longEvpPayload).toContain("540510.00");
  });

  it("produces zero-commission direct Pix BR Code receipt via BrCodePixPaymentAdapter", async () => {
    const adapter = new BrCodePixPaymentAdapter((driverId) =>
      driverId === "driver-beta"
        ? {
            pixKey: "00000000-0000-4000-8000-000000000002",
            merchantName: "Beta Executivo",
            merchantCity: "Curitiba",
          }
        : undefined,
    );

    const receiptWithPix = await adapter.prepareSettlement({
      bookingId: "bk_driver-beta_9911",
      providerDriverId: "driver-beta",
      grossFareCents: 8667,
      referralCreditCents: 300,
      method: "pix_direct",
    });

    expect(receiptWithPix.platformFeeCents).toBe(0);
    expect(receiptWithPix.driverNetCents).toBe(8667);
    expect(receiptWithPix.pixPayload).toBeDefined();
    expect(verifyPixBrCodeCrc(receiptWithPix.pixPayload!)).toBe(true);

    // Fallback when driver has no Pix key configured yet
    const fallbackReceipt = await adapter.prepareSettlement({
      bookingId: "bk_driver-gamma_1122",
      providerDriverId: "driver-gamma",
      grossFareCents: 12000,
      referralCreditCents: 0,
      method: "pix_direct",
    });
    expect(fallbackReceipt.platformFeeCents).toBe(0);
    expect(fallbackReceipt.pixPayload).toBeUndefined();
    expect(fallbackReceipt.referenceCode).toMatch(/^OPENRIDE-PIX-/);
  });
});
