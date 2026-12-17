import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyPixBrCodeCrc } from "@openride/protocol";
import {
  startPilotGateway,
  type RunningPilotGateway,
} from "../../apps/pilot-gateway/src/server.js";
import { computeWhatsAppSignature } from "../../apps/pilot-gateway/src/whatsapp-webhook.js";
import { parseNaturalRideIntent } from "../../apps/pilot-gateway/src/intent-parser.js";

const gateways: RunningPilotGateway[] = [];
const tempDirs: string[] = [];

afterEach(async () => {
  while (gateways.length > 0) {
    await gateways.pop()?.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function createTmpDataDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "openride-pilot-"));
  tempDirs.push(dir);
  return dir;
}

describe("Onda 2 Fatia 2.2 — Pilot Gateway, Mobile Booking, Pix BR Code & WhatsApp Webhook", () => {
  it("parses PT-BR natural-language ride requests deterministically with 0 tokens", () => {
    const parsed = parseNaturalRideIntent(
      "Preciso ir do Centro pro Aeroporto amanhã às 08h15, 2 passageiros",
      "2026-12-13T15:00:00Z",
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.pickup.zoneLabel).toBe("Centro");
    expect(parsed.dropoff.zoneLabel).toBe("Aeroporto Afonso Pena");
    expect(parsed.scheduledAtIso).toBe("2026-12-14T11:15:00.000Z"); // 08:15 BRT == 11:15 UTC
    expect(parsed.passengersCount).toBe(2);
    expect(parsed.tokensUsed).toBe(0);
  });

  it("handles public quote + handoff + confirm returning valid EMV Pix BR Code and protects admin routes", async () => {
    const adminToken = "pilot-admin-secret-token-test";
    const gw = await startPilotGateway({
      port: 0,
      dataDir: createTmpDataDir(),
      adminToken,
      whatsappVerifyToken: "verify-xyz",
      whatsappAppSecret: "wa-app-secret-test",
      driverPixConfigs: {
        "driver-beta": {
          pixKey: "00000000-0000-4000-8000-000000000099",
          merchantName: "Beta Executivo",
          merchantCity: "Curitiba",
        },
      },
    });
    gateways.push(gw);

    // 1. Public discovery exposes zero PII (never leaks pixKey!)
    const discRes = await fetch(`${gw.url}/api/public/drivers`);
    expect(discRes.status).toBe(200);
    const discText = await discRes.text();
    expect(discText).not.toContain("00000000-0000-4000-8000-000000000099");

    // 2. Public quote targeting busy Alfa at 11:15 UTC -> triggers A2A handoff to Beta
    const quoteHttp = await fetch(`${gw.url}/api/public/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        driverId: "driver-alfa",
        passengerId: "pax-web-1",
        pickup: { lat: -25.432, lng: -49.271, zoneLabel: "Centro" },
        dropoff: { lat: -25.5317, lng: -49.1758, zoneLabel: "Aeroporto Afonso Pena" },
        scheduledAtIso: "2026-12-14T11:15:00Z",
        allowHandoff: true,
      }),
    });
    expect(quoteHttp.status).toBe(200);
    const quoteBody = (await quoteHttp.json()) as {
      guestPassengerId?: string;
      response: {
        kind: string;
        quoteId: string;
        providerDriverId: string;
        viaHandoffFromDriverId?: string;
        handoffChain: string[];
      };
    };
    expect(quoteBody.response.kind).toBe("openride.quote_offer");
    expect(quoteBody.response.providerDriverId).toBe("driver-beta");
    expect(quoteBody.response.viaHandoffFromDriverId).toBe("driver-alfa");
    expect(quoteBody.response.handoffChain).toEqual(["driver-alfa", "driver-beta"]);

    // 3. Confirm booking -> generates official BCB EMV Pix BR Code + WhatsApp share text
    const confirmHttp = await fetch(`${gw.url}/api/public/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quoteId: quoteBody.response.quoteId,
        passengerId: quoteBody.guestPassengerId,
        paymentMethod: "pix_direct",
      }),
    });
    expect(confirmHttp.status).toBe(200);
    const confirmBody = (await confirmHttp.json()) as {
      response: {
        kind: string;
        handoffChain: string[];
        paymentSettlement: { platformFeeCents: number; pixPayload?: string };
      };
      whatsappShareText?: string;
      pixQrSvgDataUri?: string;
    };
    expect(confirmBody.response.kind).toBe("openride.booking_receipt");
    expect(confirmBody.response.handoffChain).toEqual(["driver-alfa", "driver-beta"]);
    expect(confirmBody.response.paymentSettlement.platformFeeCents).toBe(0);
    expect(confirmBody.response.paymentSettlement.pixPayload).toBeDefined();
    expect(confirmBody.pixQrSvgDataUri).toBeDefined();
    expect(confirmBody.pixQrSvgDataUri!.startsWith("data:image/svg+xml;base64,")).toBe(true);
    const decodedDriverQrSvg = Buffer.from(
      confirmBody.pixQrSvgDataUri!.slice("data:image/svg+xml;base64,".length),
      "base64",
    ).toString("utf-8");
    expect(decodedDriverQrSvg).toContain("<svg");
    expect(verifyPixBrCodeCrc(confirmBody.response.paymentSettlement.pixPayload!)).toBe(true);
    expect(confirmBody.whatsappShareText).toContain("OpenRide");

    // 4. Admin route blocks unauthenticated requests (401) and allows valid Bearer token (200)
    const unauthDash = await fetch(`${gw.url}/api/driver/driver-alfa/dashboard`);
    expect(unauthDash.status).toBe(401);

    const authDash = await fetch(`${gw.url}/api/driver/driver-alfa/dashboard`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    expect(authDash.status).toBe(200);

    // 5. Update driver policy atomically and block manual schedule window
    const putPolicy = await fetch(`${gw.url}/api/driver/driver-alfa/policy`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ minFareCents: 4200 }),
    });
    expect(putPolicy.status).toBe(200);
    expect(gw.drivers.get("driver-alfa")?.policy.minFareCents).toBe(4200);

    const blk = await fetch(`${gw.url}/api/driver/driver-alfa/block`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        startAtIso: "2026-12-16T15:00:00Z",
        endAtIso: "2026-12-16T16:00:00Z",
        reason: "consulta_medica",
      }),
    });
    expect(blk.status).toBe(200);

    // 6. WhatsApp Cloud API Webhook: challenge handshake + HMAC-SHA256 verification + wamid idempotency
    const challengeRes = await fetch(
      `${gw.url}/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=verify-xyz&hub.challenge=CHALLENGE_OK`,
    );
    expect(challengeRes.status).toBe(200);
    expect(await challengeRes.text()).toBe("CHALLENGE_OK");

    const waPayload = JSON.stringify({
      entry: [
        {
          changes: [
            {
              value: {
                messages: [
                  {
                    id: "wamid.TEST_UNIQUE_001",
                    from: "5541900000000",
                    type: "text",
                    text: { body: "Quero ir do Centro pro Aeroporto 2026-12-17 às 09h00" },
                  },
                ],
              },
            },
          ],
        },
      ],
    });

    // Invalid HMAC signature must be rejected with 401
    const badSig = await fetch(`${gw.url}/webhooks/whatsapp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Hub-Signature-256": "sha256=deadbeef",
      },
      body: waPayload,
    });
    expect(badSig.status).toBe(401);

    // Valid HMAC processes the message and returns A2A quote
    const validSig = computeWhatsAppSignature(Buffer.from(waPayload, "utf-8"), "wa-app-secret-test");
    const firstDelivery = await fetch(`${gw.url}/webhooks/whatsapp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Hub-Signature-256": validSig,
      },
      body: waPayload,
    });
    expect(firstDelivery.status).toBe(200);
    const firstJson = (await firstDelivery.json()) as {
      results: Array<{ status: string; replyText?: string }>;
    };
    expect(firstJson.results[0]?.status).toBe("processed");
    expect(firstJson.results[0]?.replyText).toContain("Cotação OpenRide");

    // Replay of exact same wamid must be deduplicated cleanly
    const replayDelivery = await fetch(`${gw.url}/webhooks/whatsapp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Hub-Signature-256": validSig,
      },
      body: waPayload,
    });
    expect(replayDelivery.status).toBe(200);
    const replayJson = (await replayDelivery.json()) as {
      results: Array<{ status: string }>;
    };
    expect(replayJson.results[0]?.status).toBe("deduplicated");
  });
});
