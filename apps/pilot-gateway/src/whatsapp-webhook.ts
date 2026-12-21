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
  verifyToken?: string;
  appSecret?: string;
  /** When true (production/real mode), refuse GET/POST with 503 if verifyToken/appSecret are not explicitly configured */
  requireConfiguredSecrets?: boolean;
  dedupLedger: ScheduleLedgerPort;
  onMessage: (msg: IncomingWhatsAppMessage) => Promise<{ replyText: string; data?: unknown }>;
}

const SAFE_CHALLENGE_REGEX = /^[A-Za-z0-9._-]{1,128}$/;

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf-8");
  const bufB = Buffer.from(b, "utf-8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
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

  // Meta Webhook Verification Handshake (SEC-01 hardened: text/plain, strict challenge regex, timingSafeEqual)
  router.get("/", (req, res) => {
    const verifyToken = opts.verifyToken?.trim();
    if (!verifyToken) {
      return res.status(503).json({
        error: "WhatsApp webhook não configurado neste servidor (WHATSAPP_VERIFY_TOKEN ausente).",
      });
    }

    const mode = req.query["hub.mode"];
    const token = req.query["hub.verify_token"];
    const challenge = req.query["hub.challenge"];

    if (
      mode === "subscribe" &&
      typeof token === "string" &&
      timingSafeStringEqual(token, verifyToken) &&
      typeof challenge === "string"
    ) {
      if (!SAFE_CHALLENGE_REGEX.test(challenge)) {
        return res.status(400).json({ error: "Invalid hub.challenge format" });
      }
      res.setHeader("X-Content-Type-Options", "nosniff");
      return res.status(200).type("text/plain; charset=utf-8").send(challenge);
    }
    return res.status(403).json({ error: "Invalid webhook verify token" });
  });

  // Incoming Meta Cloud API Webhook with raw-body HMAC-SHA256 verification + wamid deduplication
  router.post("/", express.raw({ type: "application/json", limit: "256kb" }), async (req, res) => {
    const rawBody = Buffer.isBuffer(req.body)
      ? req.body
      : Buffer.from(typeof req.body === "string" ? req.body : JSON.stringify(req.body ?? {}));

    const appSecret = opts.appSecret?.trim();
    if (opts.requireConfiguredSecrets && !appSecret) {
      return res.status(503).json({
        error: "WhatsApp webhook desativado: WHATSAPP_APP_SECRET obrigatório em modo real.",
      });
    }

    if (appSecret) {
      const signature = req.header("x-hub-signature-256");
      if (!verifyWhatsAppSignature(rawBody, signature, appSecret)) {
        return res.status(401).json({ error: "Invalid X-Hub-Signature-256" });
      }
    }

    let parsed: MetaWebhookBody;
    try {
      parsed = JSON.parse(rawBody.toString("utf-8")) as MetaWebhookBody;
    } catch {
      return res.status(400).json({ error: "Malformed JSON webhook body" });
    }

    const allMessages =
      parsed.entry?.flatMap((e) => e.changes ?? []).flatMap((c) => c.value?.messages ?? []) ?? [];
    // P3: Cap messages processed per webhook delivery (anti-DoS amplification)
    const MAX_WEBHOOK_MESSAGES_PER_BATCH = 20;
    const messages = allMessages.slice(0, MAX_WEBHOOK_MESSAGES_PER_BATCH);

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
