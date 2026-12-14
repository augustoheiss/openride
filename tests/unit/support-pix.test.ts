import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyPixBrCodeCrc } from "@openride/protocol";
import { startPilotGateway, type RunningPilotGateway } from "../../apps/pilot-gateway/src/server.js";
import {
  buildSupportPixPayload,
  loadLocalDotEnvIfPresent,
} from "../../apps/pilot-gateway/src/support-pix.js";

const tmpDirs: string[] = [];
const gateways: RunningPilotGateway[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-support-pix-"));
  tmpDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Onda 5.1 — Apoio Voluntário Comunitário via Pix (Chave, QR Code SVG Local & Copia e Cola)", () => {
  it("generates open-value and fixed-amount BCB Pix BR Codes + local offline SVG QR codes", async () => {
    const openPayload = await buildSupportPixPayload({
      pixKey: "apoio@openride.dev",
      recipientName: "OpenRide Comunidade",
      city: "São Paulo",
      description: "Apoio voluntario OpenRide",
    });

    expect(openPayload.enabled).toBe(true);
    expect(openPayload.voluntaryOnly).toBe(true);
    expect(openPayload.pixKey).toBe("apoio@openride.dev");
    expect(openPayload.amountCents).toBeNull();
    expect(openPayload.amountBrl).toBeNull();
    expect(verifyPixBrCodeCrc(openPayload.pixBrCode)).toBe(true);
    expect(openPayload.pixBrCode).toContain("0118apoio@openride.dev");
    expect(openPayload.pixBrCode).toContain("53039865802BR");
    expect(openPayload.qrSvgDataUri.startsWith("data:image/svg+xml;base64,")).toBe(true);

    const decodedSvg = Buffer.from(
      openPayload.qrSvgDataUri.slice("data:image/svg+xml;base64,".length),
      "base64",
    ).toString("utf-8");
    expect(decodedSvg).toContain("<svg");
    expect(decodedSvg).toContain("#ffffff");

    const fixedPayload = await buildSupportPixPayload(
      {
        pixKey: "apoio@openride.dev",
        recipientName: "OpenRide Comunidade",
        city: "São Paulo",
      },
      1500,
    );
    expect(fixedPayload.amountCents).toBe(1500);
    expect(fixedPayload.amountBrl).toContain("15,00");
    expect(fixedPayload.pixBrCode).toContain("540515.00");
    expect(verifyPixBrCodeCrc(fixedPayload.pixBrCode)).toBe(true);
  });

  it("loads local .env values without overriding existing process.env entries", () => {
    const dir = createTempDir();
    const envPath = path.join(dir, ".env");
    fs.writeFileSync(
      envPath,
      [
        "# Comment line",
        "OPENRIDE_TEST_SUPPORT_A=from-file",
        'OPENRIDE_TEST_SUPPORT_B="quoted value"',
      ].join("\n"),
      "utf-8",
    );

    process.env.OPENRIDE_TEST_SUPPORT_A = "already-set";
    delete process.env.OPENRIDE_TEST_SUPPORT_B;

    try {
      expect(loadLocalDotEnvIfPresent(envPath)).toBe(true);
      expect(process.env.OPENRIDE_TEST_SUPPORT_A).toBe("already-set");
      expect(process.env.OPENRIDE_TEST_SUPPORT_B).toBe("quoted value");
      expect(loadLocalDotEnvIfPresent(path.join(dir, "missing.env"))).toBe(false);
    } finally {
      delete process.env.OPENRIDE_TEST_SUPPORT_A;
      delete process.env.OPENRIDE_TEST_SUPPORT_B;
    }
  });

  it("serves /apoiar and /api/public/support-pix cleanly for enabled, disabled and invalid inputs", async () => {
    const disabledGw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir: createTempDir(),
      supportPix: null,
    });
    gateways.push(disabledGw);

    const cfgOff = (await (await fetch(`${disabledGw.url}/api/public/config`)).json()) as {
      supportPixEnabled: boolean;
    };
    expect(cfgOff.supportPixEnabled).toBe(false);
    const pixOff = await (await fetch(`${disabledGw.url}/api/public/support-pix`)).json();
    expect(pixOff).toEqual({ enabled: false });

    const enabledGw = await startPilotGateway({
      mode: "real",
      requireKyc: true,
      port: 0,
      dataDir: createTempDir(),
      supportPix: {
        pixKey: "apoio@openride.dev",
        recipientName: "OpenRide Projeto",
        city: "Sao Paulo",
        description: "Apoio voluntario OpenRide",
      },
    });
    gateways.push(enabledGw);

    const cfgOn = (await (await fetch(`${enabledGw.url}/api/public/config`)).json()) as {
      supportPixEnabled: boolean;
    };
    expect(cfgOn.supportPixEnabled).toBe(true);

    const pageRes = await fetch(`${enabledGw.url}/apoiar`);
    expect(pageRes.status).toBe(200);
    const html = await pageRes.text();
    expect(html).toContain("Apoie o Projeto");
    expect(html).toContain("NÃO use este Pix para pagar corridas");

    const freeRes = await fetch(`${enabledGw.url}/api/public/support-pix`);
    expect(freeRes.status).toBe(200);
    const freeJson = (await freeRes.json()) as {
      enabled: boolean;
      pixKey: string;
      pixBrCode: string;
      qrSvgDataUri: string;
      amountCents: number | null;
    };
    expect(freeJson.enabled).toBe(true);
    expect(freeJson.pixKey).toBe("apoio@openride.dev");
    expect(freeJson.amountCents).toBeNull();
    expect(verifyPixBrCodeCrc(freeJson.pixBrCode)).toBe(true);
    expect(freeJson.qrSvgDataUri.startsWith("data:image/svg+xml;base64,")).toBe(true);

    const suggestedRes = await fetch(`${enabledGw.url}/api/public/support-pix?amountCents=2000`);
    expect(suggestedRes.status).toBe(200);
    const suggestedJson = (await suggestedRes.json()) as {
      amountCents: number;
      pixBrCode: string;
    };
    expect(suggestedJson.amountCents).toBe(2000);
    expect(suggestedJson.pixBrCode).toContain("540520.00");
    expect(verifyPixBrCodeCrc(suggestedJson.pixBrCode)).toBe(true);

    const badZero = await fetch(`${enabledGw.url}/api/public/support-pix?amountCents=0`);
    expect(badZero.status).toBe(400);
    const badText = await fetch(`${enabledGw.url}/api/public/support-pix?amountCents=-500`);
    expect(badText.status).toBe(400);
  });
});
