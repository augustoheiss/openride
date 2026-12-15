import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export type LiveActivityCategory =
  | "status_online"
  | "status_offline"
  | "open_ride_radius"
  | "open_ride_model_match"
  | "direct_proposal"
  | "trusted_network_ride"
  | "booking_confirmed"
  | "pix_confirmed"
  | "boarding_confirmed"
  | "chat_message"
  | "nudge"
  | "kyc_update"
  | "system";

export type LiveOwnerType = "driver" | "passenger_booking";

export interface LiveActivityLogRecord {
  logId: string;
  ownerType: LiveOwnerType;
  ownerId: string;
  category: LiveActivityCategory;
  title: string;
  body: string;
  url?: string;
  badge?: string;
  nudge: boolean;
  channels: string[];
  metadata?: Record<string, unknown>;
  createdAtIso: string;
}

export interface WebPushSubscriptionInput {
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
}

export interface StoredPushSubscription {
  subId: string;
  ownerType: LiveOwnerType;
  ownerId: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  userAgent?: string;
  createdAtIso: string;
  updatedAtIso: string;
}

export interface WebPushPayload {
  title: string;
  body: string;
  url?: string;
  tag?: string;
  category?: LiveActivityCategory;
  nudge?: boolean;
  createdAtIso?: string;
}

export interface VapidKeyPair {
  publicKeyB64Url: string;
  privateKeyPem: string;
  subject: string;
}

export interface LiveNotificationServiceOptions {
  vapidSubject?: string;
  /** Optional custom fetch for deterministic Web Push tests */
  fetchImpl?: typeof fetch;
  /** Allow non-HTTPS localhost endpoints ONLY in automated tests */
  allowInsecureEndpointsForTests?: boolean;
  /** Timeout per Web Push HTTP delivery (default 6000 ms) */
  pushTimeoutMs?: number;
  now?: () => Date;
}

function toBase64Url(buf: Buffer | Uint8Array): string {
  return Buffer.from(buf).toString("base64url");
}

function fromBase64Url(str: string): Buffer {
  return Buffer.from(str, "base64url");
}

function extractUncompressedP256PublicKeyFromSpki(publicKeyPem: string): Buffer {
  const keyObj = crypto.createPublicKey(publicKeyPem);
  const der = keyObj.export({ type: "spki", format: "der" }) as Buffer;
  // Standard P-256 SPKI DER ends with the 65-byte uncompressed EC point (0x04 || X(32) || Y(32))
  const raw65 = der.subarray(der.length - 65);
  if (raw65.length !== 65 || raw65[0] !== 0x04) {
    throw new Error("Invalid P-256 uncompressed public key");
  }
  return Buffer.from(raw65);
}

/**
 * Generates an ECDSA P-256 keypair suitable for W3C VAPID (RFC 8292).
 */
export function generateVapidKeyPair(subject = "https://openride.network"): VapidKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const rawPub = extractUncompressedP256PublicKeyFromSpki(publicKey);
  return {
    publicKeyB64Url: toBase64Url(rawPub),
    privateKeyPem: privateKey,
    subject,
  };
}

/**
 * Signs an RFC 8292 VAPID ES256 JWT Authorization header for a Web Push endpoint origin.
 */
export function buildVapidAuthorizationHeader(input: {
  audience: string;
  subject: string;
  publicKeyB64Url: string;
  privateKeyPem: string;
  nowSec?: number;
  ttlSeconds?: number;
}): { authorization: string; jwt: string } {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const exp = nowSec + Math.min(24 * 3600, Math.max(60, input.ttlSeconds ?? 12 * 3600));
  const headerB64 = toBase64Url(Buffer.from(JSON.stringify({ typ: "JWT", alg: "ES256" }), "utf8"));
  const claimsB64 = toBase64Url(
    Buffer.from(
      JSON.stringify({
        aud: input.audience,
        exp,
        sub: input.subject,
      }),
      "utf8",
    ),
  );
  const signingInput = `${headerB64}.${claimsB64}`;
  const signature = crypto.sign("sha256", Buffer.from(signingInput, "utf8"), {
    key: input.privateKeyPem,
    dsaEncoding: "ieee-p1363",
  });
  const jwt = `${signingInput}.${toBase64Url(signature)}`;
  return {
    jwt,
    authorization: `vapid t=${jwt}, k=${input.publicKeyB64Url}`,
  };
}

/**
 * Encrypts a UTF-8 Web Push payload strictly according to RFC 8291 (aes128gcm) + RFC 8188.
 * Zero external dependencies — uses native Node 22 crypto (ECDH prime256v1 + HKDF-SHA256 + AES-128-GCM).
 */
export function encryptWebPushPayloadAes128Gcm(input: {
  userPublicKeyB64Url: string;
  userAuthB64Url: string;
  payloadText: string;
  /** Optional deterministic salt/ecdh for unit testing */
  salt?: Buffer;
}): Buffer {
  const uaPublic = fromBase64Url(input.userPublicKeyB64Url);
  const authSecret = fromBase64Url(input.userAuthB64Url);
  if (uaPublic.length !== 65 || uaPublic[0] !== 0x04) {
    throw new Error("Chave p256dh inválida na inscrição Web Push.");
  }
  if (authSecret.length !== 16) {
    throw new Error("Segredo auth inválido na inscrição Web Push.");
  }

  // Ephemeral application server ECDH keypair
  const senderEcdh = crypto.createECDH("prime256v1");
  senderEcdh.generateKeys();
  const asPublic = senderEcdh.getPublicKey(); // 65 bytes uncompressed
  const ecdhSecret = senderEcdh.computeSecret(uaPublic);

  // RFC 8291 Section 3.3: IKM = HKDF(salt=auth_secret, ikm=ecdh_secret, info="WebPush: info\0" || ua_public || as_public, L=32)
  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\0", "utf8"), uaPublic, asPublic]);
  const ikm = Buffer.from(crypto.hkdfSync("sha256", ecdhSecret, authSecret, keyInfo, 32));

  // RFC 8291 Section 3.4 / RFC 8188: derive CEK (16 bytes) and NONCE (12 bytes)
  const salt = input.salt ?? crypto.randomBytes(16);
  const cek = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0", "utf8"), 16),
  );
  const nonce = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0", "utf8"), 12),
  );

  // Ensure single-record framing <= 4096 bytes (leaving plenty of margin for delimiter + 16-byte GCM tag)
  let payloadBuf = Buffer.from(input.payloadText, "utf8");
  if (payloadBuf.length > 3800) {
    payloadBuf = payloadBuf.subarray(0, 3800);
  }
  // RFC 8188 final-record padding delimiter 0x02
  const plaintext = Buffer.concat([payloadBuf, Buffer.from([0x02])]);

  const cipher = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  // RFC 8188 header: salt(16) || rs(4, BE=4096) || idlen(1=65) || keyid(65=asPublic)
  const header = Buffer.alloc(16 + 4 + 1 + 65);
  salt.copy(header, 0);
  header.writeUInt32BE(4096, 16);
  header.writeUInt8(65, 20);
  asPublic.copy(header, 21);

  return Buffer.concat([header, encrypted, authTag]);
}

function isSafeWebPushEndpoint(rawUrl: string, allowInsecureForTests: boolean): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Endpoint Web Push inválido.");
  }
  if (parsed.protocol !== "https:" && !allowInsecureForTests) {
    throw new Error("Endpoint Web Push deve usar HTTPS.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Protocolo de endpoint Web Push não permitido.");
  }
  const host = parsed.hostname.toLowerCase();
  if (!allowInsecureForTests) {
    if (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host.startsWith("10.") ||
      host.startsWith("192.168.") ||
      host.startsWith("169.254.") ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
      host.endsWith(".local") ||
      host.endsWith(".internal")
    ) {
      throw new Error("Endpoint Web Push privado/local bloqueado por segurança.");
    }
  }
  return parsed;
}

export type LiveFeedListener = (record: LiveActivityLogRecord) => void;

/**
 * Persistent SQLite Activity Log + Zero-Dep W3C Web Push (VAPID + aes128gcm) + Live SSE Pub/Sub.
 * Powers the MSN-style Central Ao Vivo, background browser notifications, email/WhatsApp mirroring,
 * and bidirectional MSN Nudges ("Chamar Atenção").
 */
export class LiveNotificationService {
  private readonly db: DatabaseSync;
  private readonly vapid: VapidKeyPair;
  private readonly fetchImpl: typeof fetch;
  private readonly allowInsecureForTests: boolean;
  private readonly pushTimeoutMs: number;
  private readonly nowFn: () => Date;
  private readonly listeners = new Map<string, Set<LiveFeedListener>>();
  private closed = false;

  constructor(dbPath: string, options: LiveNotificationServiceOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.allowInsecureForTests = Boolean(options.allowInsecureEndpointsForTests);
    this.pushTimeoutMs = options.pushTimeoutMs ?? 6000;
    this.nowFn = options.now ?? (() => new Date());

    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`PRAGMA journal_mode = WAL;`);
    this.db.exec(`PRAGMA busy_timeout = 5000;`);
    this.migrate();
    this.vapid = this.loadOrCreateVapidKeys(
      options.vapidSubject?.trim() ||
        process.env.OPENRIDE_VAPID_SUBJECT?.trim() ||
        "https://openride.network",
    );
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS vapid_keys (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        public_key_b64url TEXT NOT NULL,
        private_key_pem TEXT NOT NULL,
        subject TEXT NOT NULL,
        created_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS push_subscriptions (
        sub_id TEXT PRIMARY KEY,
        owner_type TEXT NOT NULL CHECK (owner_type IN ('driver', 'passenger_booking')),
        owner_id TEXT NOT NULL,
        endpoint TEXT NOT NULL UNIQUE,
        p256dh TEXT NOT NULL,
        auth TEXT NOT NULL,
        user_agent TEXT,
        created_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_push_subs_owner
        ON push_subscriptions (owner_type, owner_id);

      CREATE TABLE IF NOT EXISTS activity_feed_logs (
        log_id TEXT PRIMARY KEY,
        owner_type TEXT NOT NULL CHECK (owner_type IN ('driver', 'passenger_booking')),
        owner_id TEXT NOT NULL,
        category TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        url TEXT,
        badge TEXT,
        nudge INTEGER NOT NULL DEFAULT 0,
        channels_json TEXT NOT NULL DEFAULT '[]',
        metadata_json TEXT,
        created_at_iso TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_activity_feed_owner_time
        ON activity_feed_logs (owner_type, owner_id, created_at_iso DESC);
    `);
  }

  private loadOrCreateVapidKeys(defaultSubject: string): VapidKeyPair {
    const existing = this.db
      .prepare(`SELECT public_key_b64url, private_key_pem, subject FROM vapid_keys WHERE id = 1`)
      .get() as
      | { public_key_b64url: string; private_key_pem: string; subject: string }
      | undefined;

    if (existing) {
      return {
        publicKeyB64Url: existing.public_key_b64url,
        privateKeyPem: existing.private_key_pem,
        subject: existing.subject,
      };
    }

    const generated = generateVapidKeyPair(defaultSubject);
    this.db
      .prepare(
        `INSERT INTO vapid_keys (id, public_key_b64url, private_key_pem, subject, created_at_iso)
         VALUES (1, ?, ?, ?, ?)`,
      )
      .run(
        generated.publicKeyB64Url,
        generated.privateKeyPem,
        generated.subject,
        this.nowFn().toISOString(),
      );
    return generated;
  }

  getVapidPublicKey(): string {
    return this.vapid.publicKeyB64Url;
  }

  private ownerKey(ownerType: LiveOwnerType, ownerId: string): string {
    return `${ownerType}:${ownerId}`;
  }

  subscribeLiveFeed(ownerType: LiveOwnerType, ownerId: string, listener: LiveFeedListener): () => void {
    const key = this.ownerKey(ownerType, ownerId);
    let bucket = this.listeners.get(key);
    if (!bucket) {
      bucket = new Set();
      this.listeners.set(key, bucket);
    }
    bucket.add(listener);
    return () => {
      const b = this.listeners.get(key);
      if (!b) return;
      b.delete(listener);
      if (b.size === 0) this.listeners.delete(key);
    };
  }

  savePushSubscription(input: {
    ownerType: LiveOwnerType;
    ownerId: string;
    subscription: WebPushSubscriptionInput;
    userAgent?: string;
  }): StoredPushSubscription {
    const endpointUrl = isSafeWebPushEndpoint(input.subscription.endpoint, this.allowInsecureForTests);
    const p256dh = String(input.subscription.keys?.p256dh ?? "").trim();
    const auth = String(input.subscription.keys?.auth ?? "").trim();
    const p256Buf = fromBase64Url(p256dh);
    const authBuf = fromBase64Url(auth);
    if (p256Buf.length !== 65 || p256Buf[0] !== 0x04) {
      throw new Error("Chave p256dh da inscrição Web Push é inválida.");
    }
    if (authBuf.length !== 16) {
      throw new Error("Chave auth da inscrição Web Push é inválida.");
    }

    const nowIso = this.nowFn().toISOString();
    const subId = `psub_${crypto.randomBytes(10).toString("hex")}`;
    const cleanUa = input.userAgent ? input.userAgent.slice(0, 180) : null;

    this.db
      .prepare(
        `INSERT INTO push_subscriptions (
          sub_id, owner_type, owner_id, endpoint, p256dh, auth, user_agent, created_at_iso, updated_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(endpoint) DO UPDATE SET
          owner_type = excluded.owner_type,
          owner_id = excluded.owner_id,
          p256dh = excluded.p256dh,
          auth = excluded.auth,
          user_agent = excluded.user_agent,
          updated_at_iso = excluded.updated_at_iso`,
      )
      .run(
        subId,
        input.ownerType,
        input.ownerId,
        endpointUrl.toString(),
        p256dh,
        auth,
        cleanUa,
        nowIso,
        nowIso,
      );

    const row = this.db
      .prepare(`SELECT * FROM push_subscriptions WHERE endpoint = ?`)
      .get(endpointUrl.toString()) as {
      sub_id: string;
      owner_type: LiveOwnerType;
      owner_id: string;
      endpoint: string;
      p256dh: string;
      auth: string;
      user_agent: string | null;
      created_at_iso: string;
      updated_at_iso: string;
    };

    return {
      subId: row.sub_id,
      ownerType: row.owner_type,
      ownerId: row.owner_id,
      endpoint: row.endpoint,
      p256dh: row.p256dh,
      auth: row.auth,
      userAgent: row.user_agent ?? undefined,
      createdAtIso: row.created_at_iso,
      updatedAtIso: row.updated_at_iso,
    };
  }

  removePushSubscription(ownerType: LiveOwnerType, ownerId: string, endpoint?: string): number {
    if (endpoint) {
      const res = this.db
        .prepare(`DELETE FROM push_subscriptions WHERE owner_type = ? AND owner_id = ? AND endpoint = ?`)
        .run(ownerType, ownerId, endpoint);
      return Number(res.changes ?? 0);
    }
    const res = this.db
      .prepare(`DELETE FROM push_subscriptions WHERE owner_type = ? AND owner_id = ?`)
      .run(ownerType, ownerId);
    return Number(res.changes ?? 0);
  }

  listPushSubscriptions(ownerType: LiveOwnerType, ownerId: string): StoredPushSubscription[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM push_subscriptions WHERE owner_type = ? AND owner_id = ? ORDER BY updated_at_iso DESC`,
      )
      .all(ownerType, ownerId) as Array<{
      sub_id: string;
      owner_type: LiveOwnerType;
      owner_id: string;
      endpoint: string;
      p256dh: string;
      auth: string;
      user_agent: string | null;
      created_at_iso: string;
      updated_at_iso: string;
    }>;
    return rows.map((r) => ({
      subId: r.sub_id,
      ownerType: r.owner_type,
      ownerId: r.owner_id,
      endpoint: r.endpoint,
      p256dh: r.p256dh,
      auth: r.auth,
      userAgent: r.user_agent ?? undefined,
      createdAtIso: r.created_at_iso,
      updatedAtIso: r.updated_at_iso,
    }));
  }

  listLogs(ownerType: LiveOwnerType, ownerId: string, limit = 80): LiveActivityLogRecord[] {
    const clamped = Math.max(1, Math.min(250, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT * FROM activity_feed_logs
         WHERE owner_type = ? AND owner_id = ?
         ORDER BY created_at_iso DESC, rowid DESC
         LIMIT ?`,
      )
      .all(ownerType, ownerId, clamped) as Array<{
      log_id: string;
      owner_type: LiveOwnerType;
      owner_id: string;
      category: LiveActivityCategory;
      title: string;
      body: string;
      url: string | null;
      badge: string | null;
      nudge: number;
      channels_json: string;
      metadata_json: string | null;
      created_at_iso: string;
    }>;

    return rows.map((r) => ({
      logId: r.log_id,
      ownerType: r.owner_type,
      ownerId: r.owner_id,
      category: r.category,
      title: r.title,
      body: r.body,
      url: r.url ?? undefined,
      badge: r.badge ?? undefined,
      nudge: r.nudge === 1,
      channels: (() => {
        try {
          const arr = JSON.parse(r.channels_json);
          return Array.isArray(arr) ? arr : [];
        } catch {
          return [];
        }
      })(),
      metadata: (() => {
        if (!r.metadata_json) return undefined;
        try {
          return JSON.parse(r.metadata_json) as Record<string, unknown>;
        } catch {
          return undefined;
        }
      })(),
      createdAtIso: r.created_at_iso,
    }));
  }

  /**
   * Persists a live activity log, broadcasts immediately to all open SSE Central/Panel tabs,
   * and optionally sends real encrypted W3C Web Push to all subscribed devices (even with tabs closed!).
   */
  async publish(input: {
    ownerType: LiveOwnerType;
    ownerId: string;
    category: LiveActivityCategory;
    title: string;
    body: string;
    url?: string;
    badge?: string;
    nudge?: boolean;
    channels?: string[];
    metadata?: Record<string, unknown>;
    sendWebPush?: boolean;
    pushTag?: string;
  }): Promise<{ record: LiveActivityLogRecord; pushSent: number; pushFailed: number }> {
    if (this.closed) {
      const fallback: LiveActivityLogRecord = {
        logId: "closed",
        ownerType: input.ownerType,
        ownerId: input.ownerId,
        category: input.category,
        title: input.title,
        body: input.body,
        url: input.url,
        badge: input.badge,
        nudge: Boolean(input.nudge),
        channels: input.channels ?? ["central"],
        metadata: input.metadata,
        createdAtIso: this.nowFn().toISOString(),
      };
      return { record: fallback, pushSent: 0, pushFailed: 0 };
    }

    const nowIso = this.nowFn().toISOString();
    const logId = `log_${crypto.randomBytes(10).toString("hex")}`;
    const subs = input.sendWebPush !== false
      ? this.listPushSubscriptions(input.ownerType, input.ownerId)
      : [];
    const channelsSet = new Set<string>(["central", ...(input.channels ?? [])]);
    if (subs.length > 0 && input.sendWebPush !== false) {
      channelsSet.add("web_push");
    }
    const channels = [...channelsSet];

    const record: LiveActivityLogRecord = {
      logId,
      ownerType: input.ownerType,
      ownerId: input.ownerId,
      category: input.category,
      title: input.title.slice(0, 140),
      body: input.body.slice(0, 600),
      url: input.url,
      badge: input.badge,
      nudge: Boolean(input.nudge),
      channels,
      metadata: input.metadata,
      createdAtIso: nowIso,
    };

    this.db
      .prepare(
        `INSERT INTO activity_feed_logs (
          log_id, owner_type, owner_id, category, title, body, url, badge, nudge, channels_json, metadata_json, created_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.logId,
        record.ownerType,
        record.ownerId,
        record.category,
        record.title,
        record.body,
        record.url ?? null,
        record.badge ?? null,
        record.nudge ? 1 : 0,
        JSON.stringify(record.channels),
        record.metadata ? JSON.stringify(record.metadata) : null,
        record.createdAtIso,
      );

    // Keep at most 250 logs per owner
    this.db
      .prepare(
        `DELETE FROM activity_feed_logs
         WHERE owner_type = ? AND owner_id = ?
           AND log_id NOT IN (
             SELECT log_id FROM activity_feed_logs
             WHERE owner_type = ? AND owner_id = ?
             ORDER BY created_at_iso DESC, rowid DESC
             LIMIT 250
           )`,
      )
      .run(record.ownerType, record.ownerId, record.ownerType, record.ownerId);

    // Immediate in-process SSE fan-out (MSN Central + open panels)
    const bucket = this.listeners.get(this.ownerKey(record.ownerType, record.ownerId));
    if (bucket) {
      for (const fn of [...bucket]) {
        try {
          fn(record);
        } catch {
          // Never interrupt broadcast loop
        }
      }
    }

    if (subs.length === 0 || input.sendWebPush === false) {
      return { record, pushSent: 0, pushFailed: 0 };
    }

    const pushPayload: WebPushPayload = {
      title: record.title,
      body: record.body,
      url: record.url ?? (record.ownerType === "driver" ? "/central" : "/"),
      tag: input.pushTag ?? `${record.category}-${record.logId.slice(-6)}`,
      category: record.category,
      nudge: record.nudge,
      createdAtIso: record.createdAtIso,
    };

    const results = await Promise.all(
      subs.map((sub) => this.sendEncryptedWebPush(sub, pushPayload)),
    );
    const pushSent = results.filter((r) => r.ok).length;
    const pushFailed = results.length - pushSent;
    return { record, pushSent, pushFailed };
  }

  private async sendEncryptedWebPush(
    sub: StoredPushSubscription,
    payload: WebPushPayload,
  ): Promise<{ ok: boolean; status?: number }> {
    try {
      const parsed = isSafeWebPushEndpoint(sub.endpoint, this.allowInsecureForTests);
      const audience = `${parsed.protocol}//${parsed.host}`;
      const { authorization } = buildVapidAuthorizationHeader({
        audience,
        subject: this.vapid.subject,
        publicKeyB64Url: this.vapid.publicKeyB64Url,
        privateKeyPem: this.vapid.privateKeyPem,
        nowSec: Math.floor(this.nowFn().getTime() / 1000),
      });
      const encryptedBody = encryptWebPushPayloadAes128Gcm({
        userPublicKeyB64Url: sub.p256dh,
        userAuthB64Url: sub.auth,
        payloadText: JSON.stringify(payload),
      });

      const res = await this.fetchImpl(sub.endpoint, {
        method: "POST",
        headers: {
          Authorization: authorization,
          "Content-Encoding": "aes128gcm",
          "Content-Type": "application/octet-stream",
          TTL: payload.nudge ? "180" : "3600",
          Urgency: "high",
        },
        body: new Uint8Array(encryptedBody),
        signal: AbortSignal.timeout(this.pushTimeoutMs),
      });

      if (res.status === 404 || res.status === 410) {
        // Subscription expired/revoked by browser push service — prune automatically!
        this.db.prepare(`DELETE FROM push_subscriptions WHERE sub_id = ?`).run(sub.subId);
        return { ok: false, status: res.status };
      }

      return { ok: res.ok, status: res.status };
    } catch {
      return { ok: false };
    }
  }

  purgeOwnerData(ownerType: LiveOwnerType, ownerId: string): { deletedSubs: number; deletedLogs: number } {
    const s = this.db
      .prepare(`DELETE FROM push_subscriptions WHERE owner_type = ? AND owner_id = ?`)
      .run(ownerType, ownerId);
    const l = this.db
      .prepare(`DELETE FROM activity_feed_logs WHERE owner_type = ? AND owner_id = ?`)
      .run(ownerType, ownerId);
    this.listeners.delete(this.ownerKey(ownerType, ownerId));
    return {
      deletedSubs: Number(s.changes ?? 0),
      deletedLogs: Number(l.changes ?? 0),
    };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.listeners.clear();
    this.db.close();
  }
}
