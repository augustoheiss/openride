import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createPinnedSafeFetch } from "@openride/protocol";
import { assertSafeAgentUrlWithDns } from "@openride/directory";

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
  | "ride_status"
  | "ride_reminder"
  | "ride_gps_stale"
  | "safety_sos"
  | "safety_recording"
  | "security_alert"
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
  /** Optional master secret used to encrypt vapid_keys.private_key_pem at rest (AES-256-GCM) */
  vapidEncryptionSecret?: string;
  /** Optional custom fetch for deterministic Web Push tests */
  fetchImpl?: typeof fetch;
  /** Allow non-HTTPS / arbitrary test endpoints ONLY in automated tests */
  allowInsecureEndpointsForTests?: boolean;
  /** Allow public non-allowlisted HTTPS Push endpoints (still DNS-SSRF checked; default false = official Push vendors only) */
  allowAnyPublicHttpsEndpoint?: boolean;
  /** Timeout per Web Push HTTP delivery (default 6000 ms) */
  pushTimeoutMs?: number;
  now?: () => Date;
}

const MAX_DRIVER_PUSH_SUBS = 5;
const MAX_BOOKING_PUSH_SUBS = 3;
const MAX_PUSH_CONCURRENCY = 5;
const MAX_WEBPUSH_PAYLOAD_BYTES = 3800;
const VAPID_ENC_PREFIX = "enc:v1:";
const VAPID_ENC_AAD = Buffer.from("openride:vapid_keys:1", "utf8");

const OFFICIAL_PUSH_EXACT_HOSTS = new Set([
  "fcm.googleapis.com",
  "android.googleapis.com",
  "jmt17.google.com",
  "updates.push.services.mozilla.com",
  "web.push.apple.com",
]);

const OFFICIAL_PUSH_SUFFIXES = [
  ".push.services.mozilla.com",
  ".push.apple.com",
  ".notify.windows.com",
  ".push.samsungosp.com",
  ".webpush.opera.com",
  ".push.yandex.ru",
];

function isOfficialPushVendorHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/\.+$/, "");
  if (OFFICIAL_PUSH_EXACT_HOSTS.has(h)) return true;
  return OFFICIAL_PUSH_SUFFIXES.some((suffix) => h.endsWith(suffix) && h.length > suffix.length);
}

function deriveVapidAesKey(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync("sha256", Buffer.from(secret, "utf8"), Buffer.alloc(0), "openride:vapid-at-rest:v1", 32),
  );
}

function encryptVapidPrivateKey(pem: string, key: Buffer): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(VAPID_ENC_AAD);
  const ciphertext = Buffer.concat([cipher.update(pem, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${VAPID_ENC_PREFIX}${iv.toString("hex")}:${tag.toString("hex")}:${ciphertext.toString("hex")}`;
}

function decryptVapidPrivateKey(stored: string, key?: Buffer): string {
  if (!stored.startsWith(VAPID_ENC_PREFIX)) {
    return stored;
  }
  if (!key) {
    throw new Error("Chave de descriptografia VAPID ausente.");
  }
  const parts = stored.slice(VAPID_ENC_PREFIX.length).split(":");
  if (parts.length !== 3) {
    throw new Error("Formato inválido de chave VAPID cifrada.");
  }
  const iv = Buffer.from(parts[0]!, "hex");
  const tag = Buffer.from(parts[1]!, "hex");
  const ciphertext = Buffer.from(parts[2]!, "hex");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(VAPID_ENC_AAD);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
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
  const raw65 = der.subarray(der.length - 65);
  if (raw65.length !== 65 || raw65[0] !== 0x04) {
    throw new Error("Invalid P-256 uncompressed public key");
  }
  return Buffer.from(raw65);
}

function validateP256SubscriptionKeys(p256dh: string, auth: string): void {
  const p256Buf = fromBase64Url(p256dh);
  const authBuf = fromBase64Url(auth);
  if (p256Buf.length !== 65 || p256Buf[0] !== 0x04) {
    throw new Error("Chave p256dh da inscrição Web Push é inválida.");
  }
  if (authBuf.length !== 16) {
    throw new Error("Chave auth da inscrição Web Push é inválida.");
  }
  // Cryptographically verify that p256dh is a valid point on prime256v1 (prevents silent runtime failure)
  try {
    const checkEcdh = crypto.createECDH("prime256v1");
    checkEcdh.generateKeys();
    checkEcdh.computeSecret(p256Buf);
  } catch {
    throw new Error("Chave p256dh fora da curva P-256.");
  }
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

function truncateUtf8ByCodePoints(text: string, maxChars: number): string {
  const chars = [...text];
  return chars.length <= maxChars ? text : `${chars.slice(0, Math.max(0, maxChars - 1)).join("")}…`;
}

function serializeWebPushPayloadSafe(payload: WebPushPayload): string {
  let current: WebPushPayload = { ...payload };
  let serialized = JSON.stringify(current);
  if (Buffer.byteLength(serialized, "utf8") <= MAX_WEBPUSH_PAYLOAD_BYTES) {
    return serialized;
  }
  current = {
    ...current,
    title: truncateUtf8ByCodePoints(current.title, 100),
    body: truncateUtf8ByCodePoints(current.body, 320),
  };
  serialized = JSON.stringify(current);
  if (Buffer.byteLength(serialized, "utf8") <= MAX_WEBPUSH_PAYLOAD_BYTES) {
    return serialized;
  }
  return JSON.stringify({
    title: truncateUtf8ByCodePoints(current.title, 80),
    body: truncateUtf8ByCodePoints(current.body, 140),
    url: current.url ?? "/",
    nudge: Boolean(current.nudge),
  });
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

  const payloadBuf = Buffer.from(input.payloadText, "utf8");
  if (payloadBuf.length > MAX_WEBPUSH_PAYLOAD_BYTES) {
    throw new Error(`Payload Web Push excede o limite seguro de ${MAX_WEBPUSH_PAYLOAD_BYTES} bytes.`);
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

/**
 * Hardened SSRF-safe validation for Web Push subscription endpoints.
 * In production:
 * - HTTPS only, default port 443, zero embedded credentials
 * - Rejects single-label hostnames (Docker internal names like `evolution-api`, `caddy`)
 * - Enforces official W3C Push vendor host allowlist by default
 * - Resolves DNS (`assertSafeAgentUrlWithDns`) rejecting loopback, RFC1918, CGNAT, link-local,
 *   IPv6 `[::1]`/`fe80::`/`fc00::`/`::ffff:127.0.0.1`, and cloud metadata `169.254.169.254`.
 */
export async function assertSafeWebPushEndpoint(
  rawUrl: string,
  options: { allowInsecureForTests?: boolean; allowAnyPublicHttps?: boolean } = {},
): Promise<URL> {
  if (typeof rawUrl !== "string" || rawUrl.trim().length < 10 || rawUrl.length > 2048) {
    throw new Error("Endpoint Web Push inválido.");
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("Endpoint Web Push inválido.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Endpoint Web Push não pode conter credenciais na URL.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Protocolo de endpoint Web Push não permitido.");
  }

  if (options.allowInsecureForTests) {
    return parsed;
  }

  if (parsed.protocol !== "https:") {
    throw new Error("Endpoint Web Push deve usar HTTPS.");
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    throw new Error("Endpoint Web Push deve usar a porta padrão HTTPS (443).");
  }
  const cleanHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!cleanHost || !cleanHost.includes(".")) {
    throw new Error("Hostname de endpoint Web Push interno/inválido bloqueado por segurança.");
  }

  if (!options.allowAnyPublicHttps && !isOfficialPushVendorHost(cleanHost)) {
    throw new Error(
      "Serviço de Web Push não reconhecido. Use um navegador compatível (Chrome/FCM, Firefox, Safari/Apple, Edge/Windows, Samsung ou Opera).",
    );
  }

  try {
    await assertSafeAgentUrlWithDns(parsed.toString(), { allowLoopback: false });
  } catch {
    throw new Error("Endpoint Web Push privado/local bloqueado por proteção anti-SSRF.");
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
  private readonly vapidAesKey?: Buffer;
  private readonly fetchImpl: typeof fetch;
  private readonly allowInsecureForTests: boolean;
  private readonly allowAnyPublicHttps: boolean;
  private readonly pushTimeoutMs: number;
  private readonly nowFn: () => Date;
  private readonly listeners = new Map<string, Set<LiveFeedListener>>();
  private closed = false;

  constructor(dbPath: string, options: LiveNotificationServiceOptions = {}) {
    this.allowInsecureForTests = Boolean(options.allowInsecureEndpointsForTests);
    this.allowAnyPublicHttps = Boolean(options.allowAnyPublicHttpsEndpoint);
    this.pushTimeoutMs = options.pushTimeoutMs ?? 6000;
    // P3: Pin resolved DNS IP on real Web Push deliveries to prevent DNS rebinding
    this.fetchImpl =
      options.fetchImpl ??
      createPinnedSafeFetch({
        allowLoopback: this.allowInsecureForTests,
        timeoutMs: this.pushTimeoutMs,
      });
    this.nowFn = options.now ?? (() => new Date());
    this.vapidAesKey = options.vapidEncryptionSecret
      ? deriveVapidAesKey(options.vapidEncryptionSecret)
      : undefined;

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
        endpoint TEXT NOT NULL,
        p256dh TEXT NOT NULL,
        auth TEXT NOT NULL,
        user_agent TEXT,
        created_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL,
        UNIQUE (owner_type, owner_id, endpoint)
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

    // Migrate legacy global UNIQUE(endpoint) -> UNIQUE(owner_type, owner_id, endpoint)
    // Prevents cross-owner clobbering when same browser tests /meu-painel and /book
    const subTableSql = this.db
      .prepare(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'push_subscriptions'`)
      .get() as { sql?: string } | undefined;
    if (subTableSql?.sql && !subTableSql.sql.includes("UNIQUE (owner_type, owner_id, endpoint)")) {
      this.db.exec("BEGIN IMMEDIATE;");
      try {
        this.db.exec(`
          DROP TABLE IF EXISTS push_subscriptions_v2;
          CREATE TABLE push_subscriptions_v2 (
            sub_id TEXT PRIMARY KEY,
            owner_type TEXT NOT NULL CHECK (owner_type IN ('driver', 'passenger_booking')),
            owner_id TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            p256dh TEXT NOT NULL,
            auth TEXT NOT NULL,
            user_agent TEXT,
            created_at_iso TEXT NOT NULL,
            updated_at_iso TEXT NOT NULL,
            UNIQUE (owner_type, owner_id, endpoint)
          );
          INSERT OR IGNORE INTO push_subscriptions_v2
            (sub_id, owner_type, owner_id, endpoint, p256dh, auth, user_agent, created_at_iso, updated_at_iso)
          SELECT sub_id, owner_type, owner_id, endpoint, p256dh, auth, user_agent, created_at_iso, updated_at_iso
          FROM push_subscriptions;
          DROP TABLE push_subscriptions;
          ALTER TABLE push_subscriptions_v2 RENAME TO push_subscriptions;
          CREATE INDEX IF NOT EXISTS idx_push_subs_owner
            ON push_subscriptions (owner_type, owner_id);
        `);
        this.db.exec("COMMIT;");
      } catch (err) {
        this.db.exec("ROLLBACK;");
        throw err;
      }
    }
  }

  private loadOrCreateVapidKeys(desiredSubject: string): VapidKeyPair {
    const existing = this.db
      .prepare(`SELECT public_key_b64url, private_key_pem, subject FROM vapid_keys WHERE id = 1`)
      .get() as
      | { public_key_b64url: string; private_key_pem: string; subject: string }
      | undefined;

    if (existing) {
      const plainPem = decryptVapidPrivateKey(existing.private_key_pem, this.vapidAesKey);
      const effectiveSubject = desiredSubject || existing.subject;
      const needsEncrypt = Boolean(this.vapidAesKey && !existing.private_key_pem.startsWith(VAPID_ENC_PREFIX));
      const needsSubjectUpdate = effectiveSubject !== existing.subject;

      if (needsEncrypt || needsSubjectUpdate) {
        const storedPem = this.vapidAesKey
          ? encryptVapidPrivateKey(plainPem, this.vapidAesKey)
          : existing.private_key_pem;
        this.db
          .prepare(`UPDATE vapid_keys SET private_key_pem = ?, subject = ? WHERE id = 1`)
          .run(storedPem, effectiveSubject);
      }

      return {
        publicKeyB64Url: existing.public_key_b64url,
        privateKeyPem: plainPem,
        subject: effectiveSubject,
      };
    }

    const generated = generateVapidKeyPair(desiredSubject);
    const storedPem = this.vapidAesKey
      ? encryptVapidPrivateKey(generated.privateKeyPem, this.vapidAesKey)
      : generated.privateKeyPem;
    this.db
      .prepare(
        `INSERT INTO vapid_keys (id, public_key_b64url, private_key_pem, subject, created_at_iso)
         VALUES (1, ?, ?, ?, ?)`,
      )
      .run(
        generated.publicKeyB64Url,
        storedPem,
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

  async savePushSubscription(input: {
    ownerType: LiveOwnerType;
    ownerId: string;
    subscription: WebPushSubscriptionInput;
    userAgent?: string;
  }): Promise<StoredPushSubscription> {
    const endpointUrl = await assertSafeWebPushEndpoint(input.subscription.endpoint, {
      allowInsecureForTests: this.allowInsecureForTests,
      allowAnyPublicHttps: this.allowAnyPublicHttps,
    });
    const p256dh = String(input.subscription.keys?.p256dh ?? "").trim();
    const auth = String(input.subscription.keys?.auth ?? "").trim();
    validateP256SubscriptionKeys(p256dh, auth);

    const nowIso = this.nowFn().toISOString();
    const subId = `psub_${crypto.randomBytes(10).toString("hex")}`;
    const cleanUa = input.userAgent ? input.userAgent.slice(0, 180) : null;
    const maxSubs = input.ownerType === "driver" ? MAX_DRIVER_PUSH_SUBS : MAX_BOOKING_PUSH_SUBS;

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      this.db
        .prepare(
          `INSERT INTO push_subscriptions (
            sub_id, owner_type, owner_id, endpoint, p256dh, auth, user_agent, created_at_iso, updated_at_iso
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(owner_type, owner_id, endpoint) DO UPDATE SET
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

      // Prune oldest subscriptions beyond per-owner cap to prevent outbound amplification
      this.db
        .prepare(
          `DELETE FROM push_subscriptions
           WHERE owner_type = ? AND owner_id = ?
             AND sub_id NOT IN (
               SELECT sub_id FROM push_subscriptions
               WHERE owner_type = ? AND owner_id = ?
               ORDER BY updated_at_iso DESC, rowid DESC
               LIMIT ?
             )`,
        )
        .run(input.ownerType, input.ownerId, input.ownerType, input.ownerId, maxSubs);
      this.db.exec("COMMIT;");
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }

    const row = this.db
      .prepare(
        `SELECT * FROM push_subscriptions WHERE owner_type = ? AND owner_id = ? AND endpoint = ?`,
      )
      .get(input.ownerType, input.ownerId, endpointUrl.toString()) as {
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

    // Bounded concurrency chunks (prevents outbound fan-out / CPU spikes)
    let pushSent = 0;
    let pushFailed = 0;
    for (let i = 0; i < subs.length; i += MAX_PUSH_CONCURRENCY) {
      const batch = subs.slice(i, i + MAX_PUSH_CONCURRENCY);
      const results = await Promise.all(
        batch.map((sub) => this.sendEncryptedWebPush(sub, pushPayload)),
      );
      for (const r of results) {
        if (r.ok) pushSent += 1;
        else pushFailed += 1;
      }
    }
    return { record, pushSent, pushFailed };
  }

  private async sendEncryptedWebPush(
    sub: StoredPushSubscription,
    payload: WebPushPayload,
  ): Promise<{ ok: boolean; status?: number }> {
    try {
      const parsed = await assertSafeWebPushEndpoint(sub.endpoint, {
        allowInsecureForTests: this.allowInsecureForTests,
        allowAnyPublicHttps: this.allowAnyPublicHttps,
      });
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
        payloadText: serializeWebPushPayloadSafe(payload),
      });

      const res = await this.fetchImpl(sub.endpoint, {
        method: "POST",
        redirect: "error",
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

  /**
   * Purges passenger_booking push subscriptions & logs for a specific finished/cancelled booking.
   */
  purgeByBooking(driverId: string, bookingId: string): { deletedSubs: number; deletedLogs: number } {
    return this.purgeOwnerData("passenger_booking", `${driverId}:${bookingId}`);
  }

  /**
   * Complete LGPD erasure for a driver: removes both driver records and any passenger_booking records
   * scoped to `<driverId>:*`.
   */
  purgeDriverAndRelatedBookings(driverId: string): { deletedSubs: number; deletedLogs: number } {
    const own = this.purgeOwnerData("driver", driverId);
    const bookingPrefix = `${driverId}:%`;
    const s2 = this.db
      .prepare(`DELETE FROM push_subscriptions WHERE owner_type = 'passenger_booking' AND owner_id LIKE ?`)
      .run(bookingPrefix);
    const l2 = this.db
      .prepare(`DELETE FROM activity_feed_logs WHERE owner_type = 'passenger_booking' AND owner_id LIKE ?`)
      .run(bookingPrefix);
    for (const key of [...this.listeners.keys()]) {
      if (key.startsWith(`passenger_booking:${driverId}:`)) {
        this.listeners.delete(key);
      }
    }
    return {
      deletedSubs: own.deletedSubs + Number(s2.changes ?? 0),
      deletedLogs: own.deletedLogs + Number(l2.changes ?? 0),
    };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.listeners.clear();
    this.db.close();
  }
}
