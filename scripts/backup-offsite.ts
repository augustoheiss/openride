import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import {
  assertSafeAgentUrlWithDns,
  createPinnedSafeFetch,
} from "@openride/protocol";
import {
  createEmailAlertNotifierFromEnv,
  formatBackupFailureAlertEmail,
  normalizeEmailAddress,
  type EmailAlertNotifierPort,
} from "../apps/pilot-gateway/src/email-alerts.js";
import {
  backupSqliteDatabases,
  type BackupSqliteOptions,
  type BackupSqliteResult,
} from "./backup-sqlite.js";

const BUNDLE_MAGIC = Buffer.from("ORBK1", "ascii");
const SALT_LEN = 16;
const IV_LEN = 12;
const TAG_LEN = 16;

export interface S3OffsiteBackupConfig {
  /** Base endpoint URL (e.g. https://<account>.r2.cloudflarestorage.com, https://s3.us-east-005.backblazeb2.com, https://s3.sa-east-1.amazonaws.com) */
  endpoint: string;
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  /** Optional object key prefix (default: "openride-backups") */
  prefix?: string;
  /** Encryption secret/passphrase or 64-char hex AES-256 key (REQUIRED — never upload unencrypted backups!) */
  encryptionKey: string;
  /** Only for unit tests against local mock HTTP servers (default false) */
  allowLoopback?: boolean;
}

export interface EncryptedBackupManifest {
  createdAtIso: string;
  fileCount: number;
  totalPlainBytes: number;
  encryptedBytes: number;
  sha256Hex: string;
}

export interface DecryptedBackupFile {
  relativePath: string;
  content: Buffer;
}

export interface OffsiteUploadResult {
  uploaded: boolean;
  objectKey: string;
  endpointUrl: string;
  httpStatus: number;
  manifest: EncryptedBackupManifest;
}

export interface BackupFailureAlertResult {
  emailAttempted: boolean;
  emailSent: boolean;
  webhookAttempted: boolean;
  webhookSent: boolean;
}

export interface RunBackupWithOffsiteResult {
  local: BackupSqliteResult;
  offsite?: OffsiteUploadResult;
}

function deriveAes256Key(secret: string, salt: Buffer): Buffer {
  const trimmed = secret.trim();
  if (trimmed.length < 16) {
    throw new Error(
      "OPENRIDE_BACKUP_ENCRYPTION_KEY must be at least 16 characters (or 64 hex chars).",
    );
  }
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    const rawKey = Buffer.from(trimmed, "hex");
    // Mix per-bundle random salt via HKDF-SHA256 so each backup gets a unique derived key
    return Buffer.from(
      crypto.hkdfSync("sha256", rawKey, salt, Buffer.from("openride-backup-v1"), 32),
    );
  }
  return crypto.scryptSync(trimmed, salt, 32, { N: 16384, r: 8, p: 1 });
}

function collectFilesRecursively(rootDir: string, currentDir: string = rootDir): string[] {
  const out: string[] = [];
  if (!fs.existsSync(currentDir)) return out;
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    // LGPD defense-in-depth: NEVER include kyc-vault documents in backups!
    if (entry.name === "kyc-vault" || entry.name.endsWith(".tmp")) continue;
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectFilesRecursively(rootDir, full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort((a, b) => a.localeCompare(b));
}

/**
 * Packages a daily backup snapshot directory into a gzipped + AES-256-GCM authenticated binary bundle (`ORBK1`).
 * Zero external dependencies — ready for off-site upload to S3 / Cloudflare R2 / Backblaze B2.
 */
export function createEncryptedBackupBundle(
  snapshotDir: string,
  encryptionKey: string,
  nowIso: string = new Date().toISOString(),
): { bundle: Buffer; manifest: EncryptedBackupManifest } {
  const filePaths = collectFilesRecursively(snapshotDir);
  let totalPlainBytes = 0;
  const entries = filePaths.map((fullPath) => {
    const rel = path.relative(snapshotDir, fullPath).replace(/\\/g, "/");
    const raw = fs.readFileSync(fullPath);
    totalPlainBytes += raw.byteLength;
    return {
      relativePath: rel,
      dataBase64: raw.toString("base64"),
    };
  });

  const payloadJson = JSON.stringify({
    format: "openride-backup-v1",
    createdAtIso: nowIso,
    files: entries,
  });
  const compressed = zlib.gzipSync(Buffer.from(payloadJson, "utf-8"), { level: 6 });

  const salt = crypto.randomBytes(SALT_LEN);
  const iv = crypto.randomBytes(IV_LEN);
  const key = deriveAes256Key(encryptionKey, salt);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(BUNDLE_MAGIC);
  const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const bundle = Buffer.concat([BUNDLE_MAGIC, salt, iv, authTag, ciphertext]);
  const sha256Hex = crypto.createHash("sha256").update(bundle).digest("hex");

  return {
    bundle,
    manifest: {
      createdAtIso: nowIso,
      fileCount: entries.length,
      totalPlainBytes,
      encryptedBytes: bundle.byteLength,
      sha256Hex,
    },
  };
}

/**
 * Authenticates and decrypts an `ORBK1` AES-256-GCM backup bundle back into its files.
 * Throws immediately if the key is wrong or any byte was tampered with.
 */
export function decryptBackupBundle(
  bundle: Buffer,
  encryptionKey: string,
): { createdAtIso: string; files: DecryptedBackupFile[] } {
  const minLen = BUNDLE_MAGIC.byteLength + SALT_LEN + IV_LEN + TAG_LEN + 1;
  if (bundle.byteLength < minLen) {
    throw new Error("Invalid OpenRide backup bundle: truncated payload.");
  }
  const magic = bundle.subarray(0, BUNDLE_MAGIC.byteLength);
  if (!magic.equals(BUNDLE_MAGIC)) {
    throw new Error("Invalid OpenRide backup bundle: unrecognized magic header.");
  }

  let offset = BUNDLE_MAGIC.byteLength;
  const salt = bundle.subarray(offset, offset + SALT_LEN);
  offset += SALT_LEN;
  const iv = bundle.subarray(offset, offset + IV_LEN);
  offset += IV_LEN;
  const authTag = bundle.subarray(offset, offset + TAG_LEN);
  offset += TAG_LEN;
  const ciphertext = bundle.subarray(offset);

  const key = deriveAes256Key(encryptionKey, salt);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(BUNDLE_MAGIC);
  decipher.setAuthTag(authTag);

  const compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  // Cap gunzip expansion (256 MiB) to mitigate zip-bomb DoS on restore
  const jsonStr = zlib
    .gunzipSync(compressed, { maxOutputLength: 256 * 1024 * 1024 })
    .toString("utf-8");
  const parsed = JSON.parse(jsonStr) as {
    format?: string;
    createdAtIso?: string;
    files?: Array<{ relativePath: string; dataBase64: string }>;
  };

  if (parsed.format !== "openride-backup-v1" || !Array.isArray(parsed.files)) {
    throw new Error("Invalid OpenRide backup bundle: unexpected manifest schema.");
  }

  const files: DecryptedBackupFile[] = [];
  for (const f of parsed.files) {
    const rel = String(f.relativePath ?? "").trim();
    if (
      !rel ||
      rel.startsWith("/") ||
      rel.startsWith("\\") ||
      /^[A-Za-z]:/.test(rel) ||
      rel.includes("\\") ||
      rel.includes("\0") ||
      /[\x00-\x1f\x7f]/.test(rel)
    ) {
      throw new Error(`Invalid backup entry path (unsafe/absolute): '${rel}'`);
    }
    const segments = rel.split("/");
    if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) {
      throw new Error(`Invalid backup entry path (path traversal blocked): '${rel}'`);
    }
    files.push({
      relativePath: rel,
      content: Buffer.from(f.dataBase64, "base64"),
    });
  }

  return {
    createdAtIso: String(parsed.createdAtIso ?? ""),
    files,
  };
}

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data, "utf-8").digest();
}

function encodeS3Path(rawPath: string): string {
  return rawPath
    .split("/")
    .map((seg) => {
      let decoded = seg;
      try {
        decoded = decodeURIComponent(seg);
      } catch {
        // Keep raw segment if not valid percent-encoding
      }
      return encodeURIComponent(decoded).replace(
        /[!'()*]/g,
        (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
      );
    })
    .join("/");
}

/**
 * Computes AWS Signature Version 4 headers for S3 / Cloudflare R2 / Backblaze B2 `PUT Object` (zero deps).
 */
export function buildAwsSigV4PutHeaders(input: {
  url: URL;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  payloadSha256Hex: string;
  contentType: string;
  now?: Date;
}): Record<string, string> {
  const now = input.now ?? new Date();
  const amzDate = now
    .toISOString()
    .replace(/[-:]/g, "")
    .replace(/\.\d{3}Z$/, "Z");
  const dateStamp = amzDate.slice(0, 8);
  const service = "s3";

  const hostHeader = input.url.host;
  const canonicalUri = encodeS3Path(input.url.pathname || "/");
  const canonicalHeaders =
    `content-type:${input.contentType}\n` +
    `host:${hostHeader}\n` +
    `x-amz-content-sha256:${input.payloadSha256Hex}\n` +
    `x-amz-date:${amzDate}\n`;
  const signedHeaders = "content-type;host;x-amz-content-sha256;x-amz-date";

  const canonicalRequest = [
    "PUT",
    canonicalUri,
    "",
    canonicalHeaders,
    signedHeaders,
    input.payloadSha256Hex,
  ].join("\n");

  const credentialScope = `${dateStamp}/${input.region}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = hmacSha256(`AWS4${input.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, input.region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = crypto
    .createHmac("sha256", kSigning)
    .update(stringToSign, "utf-8")
    .digest("hex");

  return {
    "Content-Type": input.contentType,
    "x-amz-content-sha256": input.payloadSha256Hex,
    "x-amz-date": amzDate,
    Authorization: `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

/**
 * Encrypts a backup snapshot locally (AES-256-GCM) and uploads it to an S3-compatible endpoint
 * (Cloudflare R2, Backblaze B2, AWS S3, MinIO) using native AWS SigV4 + anti-SSRF validation.
 */
export async function uploadEncryptedSnapshotToS3(input: {
  snapshotDir: string;
  config: S3OffsiteBackupConfig;
  now?: Date;
  fetchImpl?: typeof fetch;
}): Promise<OffsiteUploadResult> {
  const now = input.now ?? new Date();
  const allowLoopback = input.config.allowLoopback ?? false;
  const baseEndpoint = await assertSafeAgentUrlWithDns(input.config.endpoint, {
    allowLoopback,
  });
  const bucket = input.config.bucket.trim().replace(/^\/+|\/+$/g, "");
  if (!bucket || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)) {
    throw new Error(`Invalid S3 bucket name: '${input.config.bucket}'`);
  }

  const folderName = path.basename(input.snapshotDir);
  const prefix = (input.config.prefix ?? "openride-backups").trim().replace(/^\/+|\/+$/g, "");
  const objectKey = prefix ? `${prefix}/openride-${folderName}.orbk1` : `openride-${folderName}.orbk1`;

  const { bundle, manifest } = createEncryptedBackupBundle(
    input.snapshotDir,
    input.config.encryptionKey,
    now.toISOString(),
  );

  const basePath = baseEndpoint.pathname.replace(/\/+$/, "");
  const targetUrl = new URL(`${baseEndpoint.origin}${basePath}/${bucket}/${objectKey}`);
  const headers = buildAwsSigV4PutHeaders({
    url: targetUrl,
    region: input.config.region.trim() || "auto",
    accessKeyId: input.config.accessKeyId.trim(),
    secretAccessKey: input.config.secretAccessKey.trim(),
    payloadSha256Hex: manifest.sha256Hex,
    contentType: "application/octet-stream",
    now,
  });

  const doFetch =
    input.fetchImpl ??
    createPinnedSafeFetch({
      allowLoopback,
      timeoutMs: 60_000,
      requiredOrigin: targetUrl.origin,
    });
  const res = await doFetch(targetUrl.toString(), {
    method: "PUT",
    headers,
    body: new Uint8Array(bundle),
    redirect: "error",
    signal: AbortSignal.timeout(60_000),
  });

  if (!res.ok) {
    const errSnippet = (await res.text().catch(() => "")).slice(0, 300);
    throw new Error(`Off-site S3 upload failed (HTTP ${res.status}): ${errSnippet || res.statusText}`);
  }

  return {
    uploaded: true,
    objectKey,
    endpointUrl: targetUrl.toString(),
    httpStatus: res.status,
    manifest,
  };
}

export function resolveS3OffsiteConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): S3OffsiteBackupConfig | null {
  const endpoint = (env.OPENRIDE_BACKUP_S3_ENDPOINT ?? "").trim();
  const bucket = (env.OPENRIDE_BACKUP_S3_BUCKET ?? "").trim();
  const accessKeyId = (env.OPENRIDE_BACKUP_S3_ACCESS_KEY_ID ?? "").trim();
  const secretAccessKey = (env.OPENRIDE_BACKUP_S3_SECRET_ACCESS_KEY ?? "").trim();
  const encryptionKey = (
    env.OPENRIDE_BACKUP_ENCRYPTION_KEY ??
    env.OPENRIDE_KYC_VAULT_KEY ??
    ""
  ).trim();

  if (!endpoint || !bucket) {
    return null;
  }
  if (!accessKeyId || !secretAccessKey) {
    throw new Error(
      "OPENRIDE_BACKUP_S3_ENDPOINT and OPENRIDE_BACKUP_S3_BUCKET are set, but S3 access credentials are missing.",
    );
  }
  if (encryptionKey.length < 16) {
    throw new Error(
      "Off-site backup requires OPENRIDE_BACKUP_ENCRYPTION_KEY (min 16 chars) so backups are encrypted locally before upload.",
    );
  }

  return {
    endpoint,
    bucket,
    region: (env.OPENRIDE_BACKUP_S3_REGION ?? "auto").trim() || "auto",
    accessKeyId,
    secretAccessKey,
    prefix: (env.OPENRIDE_BACKUP_S3_PREFIX ?? "openride-backups").trim() || "openride-backups",
    encryptionKey,
  };
}

/**
 * Dispatches critical failure alerts via configured email notifier (`priority: "critical"`)
 * and/or optional failure webhook (`OPENRIDE_BACKUP_ALERT_WEBHOOK_URL`) — never throws.
 */
export async function notifyBackupFailure(input: {
  stage: "local_sqlite" | "offsite_upload";
  errorMessage: string;
  dataDir: string;
  occurredAtIso?: string;
  publicBaseUrl?: string;
  alertEmail?: string;
  emailNotifier?: EmailAlertNotifierPort;
  webhookUrl?: string;
  allowLoopbackWebhook?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<BackupFailureAlertResult> {
  const occurredAtIso = input.occurredAtIso ?? new Date().toISOString();
  const result: BackupFailureAlertResult = {
    emailAttempted: false,
    emailSent: false,
    webhookAttempted: false,
    webhookSent: false,
  };

  const toEmail = normalizeEmailAddress(input.alertEmail ?? "");
  const notifier = input.emailNotifier ?? createEmailAlertNotifierFromEnv(process.env);
  if (toEmail && notifier.providerName !== "disabled") {
    result.emailAttempted = true;
    try {
      const mail = formatBackupFailureAlertEmail({
        stage: input.stage,
        errorMessage: input.errorMessage,
        dataDir: input.dataDir,
        occurredAtIso,
        publicBaseUrl: input.publicBaseUrl,
      });
      const sent = await notifier.sendEmailAlert({
        toEmail,
        subject: mail.subject,
        text: mail.text,
        html: mail.html,
        priority: "critical",
      });
      result.emailSent = sent.ok;
    } catch {
      result.emailSent = false;
    }
  }

  const rawWebhook = (input.webhookUrl ?? "").trim();
  if (rawWebhook) {
    result.webhookAttempted = true;
    try {
      const allowLoopbackWebhook = input.allowLoopbackWebhook ?? false;
      const safeWebhook = await assertSafeAgentUrlWithDns(rawWebhook, {
        allowLoopback: allowLoopbackWebhook,
      });
      const doFetch =
        input.fetchImpl ??
        createPinnedSafeFetch({
          allowLoopback: allowLoopbackWebhook,
          timeoutMs: 8_000,
          requiredOrigin: safeWebhook.origin,
        });
      const whRes = await doFetch(safeWebhook.toString(), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          event: "openride.backup.failed",
          stage: input.stage,
          occurredAtIso,
          dataDir: input.dataDir,
          publicBaseUrl: input.publicBaseUrl ?? null,
          error: input.errorMessage.slice(0, 600),
        }),
        redirect: "error",
        signal: AbortSignal.timeout(8_000),
      });
      result.webhookSent = whRes.ok;
    } catch {
      result.webhookSent = false;
    }
  }

  return result;
}

export async function runBackupWithOffsiteAndAlerts(input: {
  backupOptions: BackupSqliteOptions;
  s3Config?: S3OffsiteBackupConfig | null;
  alertEmail?: string;
  emailNotifier?: EmailAlertNotifierPort;
  webhookUrl?: string;
  allowLoopbackWebhook?: boolean;
  publicBaseUrl?: string;
  fetchImpl?: typeof fetch;
}): Promise<RunBackupWithOffsiteResult> {
  const now = input.backupOptions.now ?? new Date();
  let local: BackupSqliteResult;
  try {
    local = backupSqliteDatabases(input.backupOptions);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    await notifyBackupFailure({
      stage: "local_sqlite",
      errorMessage: errMsg,
      dataDir: input.backupOptions.dataDir,
      occurredAtIso: now.toISOString(),
      publicBaseUrl: input.publicBaseUrl,
      alertEmail: input.alertEmail,
      emailNotifier: input.emailNotifier,
      webhookUrl: input.webhookUrl,
      allowLoopbackWebhook: input.allowLoopbackWebhook,
      fetchImpl: input.fetchImpl,
    });
    throw err;
  }

  if (!input.s3Config) {
    return { local };
  }

  try {
    const offsite = await uploadEncryptedSnapshotToS3({
      snapshotDir: local.snapshotDir,
      config: input.s3Config,
      now,
      fetchImpl: input.fetchImpl,
    });
    return { local, offsite };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    await notifyBackupFailure({
      stage: "offsite_upload",
      errorMessage: errMsg,
      dataDir: input.backupOptions.dataDir,
      occurredAtIso: now.toISOString(),
      publicBaseUrl: input.publicBaseUrl,
      alertEmail: input.alertEmail,
      emailNotifier: input.emailNotifier,
      webhookUrl: input.webhookUrl,
      allowLoopbackWebhook: input.allowLoopbackWebhook,
      fetchImpl: input.fetchImpl,
    });
    throw err;
  }
}
