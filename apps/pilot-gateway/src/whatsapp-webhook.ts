import crypto from "node:crypto";
import express from "express";
import type { ScheduleLedgerPort } from "@openride/protocol";

export interface IncomingWhatsAppMessage {
  messageId: string;
  from: string;
  text: string;
  timestamp?: string;
}

export interface WhatsAppWebhookOptions {
  verifyToken: string;
  appSecret?: string;
  dedupLedger: ScheduleLedgerPort;
  onMessage: (msg: IncomingWhatsAppMessage) => Promise<{ replyText: string; data?: unknown }>;
}

export function computeWhatsAppSignature(rawBody: Buffer, appSecret: string): string {
  const digest = crypto.createHmac("sha256", appSecret).update(rawBody).digest("hex");
  return `sha256=${digest}`;
}

export function verifyWhatsAppSignature(
  rawBody: Buffer,
  signatureHeader: string | undefined,
  appSecret: string,
): boolean {
  if (!signatureHeader || !signatureHeader.startsWith("sha256=")) {
    return false;
  }
  const expected = computeWhatsAppSignature(rawBody, appSecret);
  const providedBuf = Buffer.from(signatureHeader, "utf-8");
  const expectedBuf = Buffer.from(expected, "utf-8");
  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

interface MetaWebhookBody {
  entry?: Array<{
    changes?: Array<{
      value?: {
        messages?: Array<{
          id?: string;
          from?: string;
          timestamp?: string;
          type?: string;
          text?: { body?: string };
        }>;
      };
    }>;
  }>;
}

export function createWhatsAppWebhookRouter(opts: WhatsAppWebhookOptions): express.Router {
  const router = express.Router();

  // Meta Webhook Verification Handshake
  router.get("/", (req, res) => {
    const mode = req.query["hub.mode"];
    const token = req.query["hub.verify_token"];
    const challenge = req.query["hub.challenge"];

    if (mode === "subscribe" && token === opts.verifyToken && typeof challenge === "string") {
      return res.status(200).send(challenge);
    }
    return res.status(403).json({ error: "Invalid webhook verify token" });
  });

  // Incoming Meta Cloud API Webhook with raw-body HMAC-SHA256 verification + wamid deduplication
  router.post("/", express.raw({ type: "application/json", limit: "256kb" }), async (req, res) => {
    const rawBody = Buffer.isBuffer(req.body)
      ? req.body
      : Buffer.from(typeof req.body === "string" ? req.body : JSON.stringify(req.body ?? {}));

    if (opts.appSecret) {
      const signature = req.header("x-hub-signature-256");
      if (!verifyWhatsAppSignature(rawBody, signature, opts.appSecret)) {
        return res.status(401).json({ error: "Invalid X-Hub-Signature-256" });
      }
    }

    let parsed: MetaWebhookBody;
    try {
      parsed = JSON.parse(rawBody.toString("utf-8")) as MetaWebhookBody;
    } catch {
      return res.status(400).json({ error: "Malformed JSON webhook body" });
    }

    const messages =
      parsed.entry?.flatMap((e) => e.changes ?? []).flatMap((c) => c.value?.messages ?? []) ?? [];

    const results: Array<{
      messageId: string;
      status: "processed" | "deduplicated" | "ignored";
      replyText?: string;
      data?: unknown;
    }> = [];

    for (const m of messages) {
      const messageId = m.id?.trim();
      const from = m.from?.trim();
      const text = m.text?.body?.trim();

      if (!messageId || !from || m.type !== "text" || !text) {
        if (messageId) {
          results.push({ messageId, status: "ignored" });
        }
        continue;
      }

      // Atomic idempotency check against SQLite
      const firstSeen = opts.dedupLedger.tryMarkWebhookProcessed(messageId);
      if (!firstSeen) {
        results.push({ messageId, status: "deduplicated" });
        continue;
      }

      const outcome = await opts.onMessage({
        messageId,
        from,
        text,
        timestamp: m.timestamp,
      });

      results.push({
        messageId,
        status: "processed",
        replyText: outcome.replyText,
        data: outcome.data,
      });
    }

    return res.status(200).json({ ok: true, results });
  });

  return router;
}
