import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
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

const BUNDLE_MAGIC_V1 = Buffer.from("ORBK1", "ascii");
const BUNDLE_MAGIC_V2 = Buffer.from("ORBK2", "ascii");
const BUNDLE_MAGIC = BUNDLE_MAGIC_V1;
const SALT_LEN = 16;
const IV_LEN = 12;
const TAG_LEN = 16;
const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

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
  prunedOffsiteKeys?: string[];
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
    // LGPD defense-in-depth: NEVER include kyc-vault or safety-vault documents in backups!
    if (
      entry.name === "kyc-vault" ||
      entry.name === "safety-vault" ||
      entry.name.endsWith(".tmp")
    ) {
      continue;
    }
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectFilesRecursively(rootDir, full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort((a, b) => a.localeCompare(b));
}

function assertSafeRelativeBackupPath(rawPath: string): string {
  const rel = String(rawPath ?? "").trim();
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
  return rel;
}

/**
 * RT-P1-10: Streaming binary ORBK2 packager (zero base64 JSON inflation in RAM -> avoids OOM in 512 MB containers).
 * Wire format inside gzip+AES-256-GCM:
 *   [u32 createdAtLen][utf8 createdAtIso][u32 fileCount]
 *   repeated fileCount times: [u32 pathLen][utf8 relPath][u32 dataLen][raw file bytes]
 * Outer file format (fixed 49-byte header + ciphertext + 16-byte GCM authTag at trailer):
 *   [5-byte "ORBK2"][16-byte salt][12-byte iv][ciphertext...][16-byte authTag]
 */
export async function createEncryptedBackupBundleStreamToFile(
  snapshotDir: string,
  encryptionKey: string,
  outFilePath: string,
  nowIso: string = new Date().toISOString(),
): Promise<{ filePath: string; manifest: EncryptedBackupManifest }> {
  const filePaths = collectFilesRecursively(snapshotDir);
  let totalPlainBytes = 0;
  const entries = filePaths.map((fullPath) => {
    const rel = assertSafeRelativeBackupPath(
      path.relative(snapshotDir, fullPath).replace(/\\/g, "/"),
    );
    const size = fs.statSync(fullPath).size;
    totalPlainBytes += size;
    return { fullPath, rel, size };
  });

  const salt = crypto.randomBytes(SALT_LEN);
  const iv = crypto.randomBytes(IV_LEN);
  const key = deriveAes256Key(encryptionKey, salt);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(BUNDLE_MAGIC_V2);
  const gzip = zlib.createGzip({ level: 6 });

  const header = Buffer.concat([BUNDLE_MAGIC_V2, salt, iv]);
  const outHash = crypto.createHash("sha256");
  let encryptedBytes = 0;

  async function* generatePlainBinaryStream(): AsyncGenerator<Buffer> {
    const isoBuf = Buffer.from(nowIso, "utf-8");
    const intro = Buffer.alloc(8 + isoBuf.byteLength);
    intro.writeUInt32BE(isoBuf.byteLength, 0);
    isoBuf.copy(intro, 4);
    intro.writeUInt32BE(entries.length, 4 + isoBuf.byteLength);
    yield intro;

    for (const item of entries) {
      const pathBuf = Buffer.from(item.rel, "utf-8");
      const meta = Buffer.alloc(8 + pathBuf.byteLength);
      meta.writeUInt32BE(pathBuf.byteLength, 0);
      pathBuf.copy(meta, 4);
      meta.writeUInt32BE(item.size, 4 + pathBuf.byteLength);
      yield meta;

      for await (const chunk of fs.createReadStream(item.fullPath, { highWaterMark: 64 * 1024 })) {
        yield Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      }
    }
  }

  const outStream = fs.createWriteStream(outFilePath, { mode: 0o600 });
  const writeTracked = async (buf: Buffer): Promise<void> => {
    outHash.update(buf);
    encryptedBytes += buf.byteLength;
    if (!outStream.write(buf)) {
      await new Promise<void>((resolve, reject) => {
        outStream.once("drain", resolve);
        outStream.once("error", reject);
      });
    }
  };

  try {
    await writeTracked(header);
    const compressedReadable = Readable.from(generatePlainBinaryStream());
    const encryptedTransform = cipher;
    const sink = new (await import("node:stream")).Writable({
      write(chunk: Buffer, _enc, cb) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        outHash.update(buf);
        encryptedBytes += buf.byteLength;
        if (outStream.write(buf)) {
          cb();
        } else {
          outStream.once("drain", () => cb());
        }
      },
    });
    await pipeline(compressedReadable, gzip, encryptedTransform, sink);
    const authTag = cipher.getAuthTag();
    await writeTracked(authTag);
    await new Promise<void>((resolve, reject) => {
      outStream.end((err?: Error | null) => (err ? reject(err) : resolve()));
    });
    try {
      fs.chmodSync(outFilePath, 0o600);
    } catch {
      // Windows best-effort
    }
  } catch (err) {
    outStream.destroy();
    fs.rmSync(outFilePath, { force: true });
    throw err;
  }

  return {
    filePath: outFilePath,
    manifest: {
      createdAtIso: nowIso,
      fileCount: entries.length,
      totalPlainBytes,
      encryptedBytes,
      sha256Hex: outHash.digest("hex"),
    },
  };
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
 * Authenticates and decrypts an `ORBK1` or streaming `ORBK2` AES-256-GCM backup bundle back into its files.
 * Throws immediately if the key is wrong or any byte was tampered with.
 */
export function decryptBackupBundle(
  bundle: Buffer,
  encryptionKey: string,
): { createdAtIso: string; files: DecryptedBackupFile[] } {
  const minLen = BUNDLE_MAGIC_V1.byteLength + SALT_LEN + IV_LEN + TAG_LEN + 1;
  if (bundle.byteLength < minLen) {
    throw new Error("Invalid OpenRide backup bundle: truncated payload.");
  }
  const magic = bundle.subarray(0, 5);
  const isV2 = magic.equals(BUNDLE_MAGIC_V2);
  const isV1 = magic.equals(BUNDLE_MAGIC_V1);
  if (!isV1 && !isV2) {
    throw new Error("Invalid OpenRide backup bundle: unrecognized magic header.");
  }

  let offset = 5;
  const salt = bundle.subarray(offset, offset + SALT_LEN);
  offset += SALT_LEN;
  const iv = bundle.subarray(offset, offset + IV_LEN);
  offset += IV_LEN;

  const authTag = isV2
    ? bundle.subarray(bundle.byteLength - TAG_LEN)
    : bundle.subarray(offset, offset + TAG_LEN);
  const ciphertext = isV2
    ? bundle.subarray(offset, bundle.byteLength - TAG_LEN)
    : bundle.subarray(offset + TAG_LEN);

  const key = deriveAes256Key(encryptionKey, salt);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(isV2 ? BUNDLE_MAGIC_V2 : BUNDLE_MAGIC_V1);
  decipher.setAuthTag(authTag);

  const compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  // Cap gunzip expansion (256 MiB) to mitigate zip-bomb DoS on restore
  const plainBuf = zlib.gunzipSync(compressed, { maxOutputLength: 256 * 1024 * 1024 });

  if (isV2) {
    let pos = 0;
    if (plainBuf.byteLength < 8) {
      throw new Error("Invalid ORBK2 backup bundle: truncated header.");
    }
    const isoLen = plainBuf.readUInt32BE(pos);
    pos += 4;
    if (pos + isoLen + 4 > plainBuf.byteLength) {
      throw new Error("Invalid ORBK2 backup bundle: truncated timestamp.");
    }
    const createdAtIso = plainBuf.subarray(pos, pos + isoLen).toString("utf-8");
    pos += isoLen;
    const fileCount = plainBuf.readUInt32BE(pos);
    pos += 4;
    const files: DecryptedBackupFile[] = [];
    for (let i = 0; i < fileCount; i += 1) {
      if (pos + 4 > plainBuf.byteLength) {
        throw new Error("Invalid ORBK2 backup bundle: truncated entry path length.");
      }
      const pathLen = plainBuf.readUInt32BE(pos);
      pos += 4;
      if (pos + pathLen + 4 > plainBuf.byteLength) {
        throw new Error("Invalid ORBK2 backup bundle: truncated entry metadata.");
      }
      const rel = assertSafeRelativeBackupPath(
        plainBuf.subarray(pos, pos + pathLen).toString("utf-8"),
      );
      pos += pathLen;
      const dataLen = plainBuf.readUInt32BE(pos);
      pos += 4;
      if (pos + dataLen > plainBuf.byteLength) {
        throw new Error("Invalid ORBK2 backup bundle: truncated entry content.");
      }
      files.push({
        relativePath: rel,
        content: Buffer.from(plainBuf.subarray(pos, pos + dataLen)),
      });
      pos += dataLen;
    }
    return { createdAtIso, files };
  }

  const jsonStr = plainBuf.toString("utf-8");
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
    const rel = assertSafeRelativeBackupPath(f.relativePath);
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

function encodeAwsQueryParam(val: string): string {
  return encodeURIComponent(val).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function buildCanonicalQueryString(url: URL): string {
  const pairs: Array<[string, string]> = [];
  url.searchParams.forEach((v, k) => {
    pairs.push([encodeAwsQueryParam(k), encodeAwsQueryParam(v)]);
  });
  pairs.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

/**
 * Computes AWS Signature Version 4 headers for S3 / Cloudflare R2 / Backblaze B2 (`GET`/`PUT`/`DELETE`).
 */
export function buildAwsSigV4Headers(input: {
  method: "GET" | "PUT" | "DELETE";
  url: URL;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  payloadSha256Hex: string;
  contentType?: string;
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
  const canonicalQuery = buildCanonicalQueryString(input.url);
  const headersMap: Array<[string, string]> = [
    ...(input.contentType ? ([["content-type", input.contentType]] as Array<[string, string]>) : []),
    ["host", hostHeader],
    ["x-amz-content-sha256", input.payloadSha256Hex],
    ["x-amz-date", amzDate],
  ];
  headersMap.sort((a, b) => a[0].localeCompare(b[0]));
  const canonicalHeaders = headersMap.map(([k, v]) => `${k}:${v}\n`).join("");
  const signedHeaders = headersMap.map(([k]) => k).join(";");

  const canonicalRequest = [
    input.method,
    canonicalUri,
    canonicalQuery,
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
    ...(input.contentType ? { "Content-Type": input.contentType } : {}),
    "x-amz-content-sha256": input.payloadSha256Hex,
    "x-amz-date": amzDate,
    Authorization: `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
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
  return buildAwsSigV4Headers({ ...input, method: "PUT" });
}

/**
 * Encrypts a backup snapshot locally in streaming binary ORBK2 (AES-256-GCM, low RAM)
 * and uploads it to an S3-compatible endpoint using native AWS SigV4 + anti-SSRF validation.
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
  const objectKey = prefix ? `${prefix}/openride-${folderName}.orbk2` : `openride-${folderName}.orbk2`;

  const tmpBundlePath = path.join(
    os.tmpdir(),
    `openride-bk-${process.pid}-${crypto.randomBytes(6).toString("hex")}.orbk2.tmp`,
  );

  try {
    const { manifest } = await createEncryptedBackupBundleStreamToFile(
      input.snapshotDir,
      input.config.encryptionKey,
      tmpBundlePath,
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

    // Stream encrypted bundle directly from 0600 temp file to S3 PUT body (with Content-Length)
    const fileStream = Readable.toWeb(fs.createReadStream(tmpBundlePath)) as unknown as NonNullable<
      RequestInit["body"]
    >;
    const reqInit: RequestInit & { duplex?: "half" } = {
      method: "PUT",
      headers: {
        ...headers,
        "Content-Length": String(manifest.encryptedBytes),
      },
      body: fileStream,
      duplex: "half",
      redirect: "error",
      signal: AbortSignal.timeout(60_000),
    };
    const res = await doFetch(targetUrl.toString(), reqInit);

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
  } finally {
    fs.rmSync(tmpBundlePath, { force: true });
  }
}

/**
 * RT-P1-10 (LGPD finite retention): Lists encrypted OpenRide backups under the S3 prefix
 * via SigV4 ListObjectsV2 and deletes any `openride-YYYY-MM-DD.orbk[12]` older than `retentionDays`.
 */
export async function pruneOldS3Backups(input: {
  config: S3OffsiteBackupConfig;
  retentionDays: number;
  now?: Date;
  fetchImpl?: typeof fetch;
}): Promise<string[]> {
  const now = input.now ?? new Date();
  const retentionDays = Math.max(1, Math.floor(input.retentionDays || 14));
  const allowLoopback = input.config.allowLoopback ?? false;
  const baseEndpoint = await assertSafeAgentUrlWithDns(input.config.endpoint, {
    allowLoopback,
  });
  const bucket = input.config.bucket.trim().replace(/^\/+|\/+$/g, "");
  if (!bucket || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)) {
    return [];
  }
  const prefix = (input.config.prefix ?? "openride-backups").trim().replace(/^\/+|\/+$/g, "");
  const keyPrefix = prefix ? `${prefix}/openride-` : "openride-";
  const basePath = baseEndpoint.pathname.replace(/\/+$/, "");
  const listUrl = new URL(`${baseEndpoint.origin}${basePath}/${bucket}`);
  listUrl.searchParams.set("list-type", "2");
  listUrl.searchParams.set("prefix", keyPrefix);

  const region = input.config.region.trim() || "auto";
  const accessKeyId = input.config.accessKeyId.trim();
  const secretAccessKey = input.config.secretAccessKey.trim();

  const doFetch =
    input.fetchImpl ??
    createPinnedSafeFetch({
      allowLoopback,
      timeoutMs: 30_000,
      requiredOrigin: baseEndpoint.origin,
    });

  const listHeaders = buildAwsSigV4Headers({
    method: "GET",
    url: listUrl,
    region,
    accessKeyId,
    secretAccessKey,
    payloadSha256Hex: EMPTY_SHA256,
    now,
  });
  const listRes = await doFetch(listUrl.toString(), {
    method: "GET",
    headers: listHeaders,
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
  });
  if (!listRes.ok) return [];
  const xml = await listRes.text().catch(() => "");
  const keyMatches = [...xml.matchAll(/<Key>([^<]+)<\/Key>/g)].map((m) => m[1]!.trim());
  if (keyMatches.length === 0) return [];

  const todayYmd = now.toISOString().slice(0, 10);
  const cutoffMs = Date.parse(`${todayYmd}T00:00:00.000Z`) - retentionDays * 24 * 3_600_000;
  const deleted: string[] = [];

  for (const key of keyMatches) {
    const dateMatch = key.match(/openride-(\d{4}-\d{2}-\d{2})\.orbk[12]$/);
    if (!dateMatch) continue;
    const dateStr = dateMatch[1]!;
    if (dateStr === todayYmd) continue;
    const objectMs = Date.parse(`${dateStr}T00:00:00.000Z`);
    if (!Number.isFinite(objectMs) || objectMs >= cutoffMs) continue;

    const delUrl = new URL(`${baseEndpoint.origin}${basePath}/${bucket}/${key}`);
    const delHeaders = buildAwsSigV4Headers({
      method: "DELETE",
      url: delUrl,
      region,
      accessKeyId,
      secretAccessKey,
      payloadSha256Hex: EMPTY_SHA256,
      now,
    });
    const delRes = await doFetch(delUrl.toString(), {
      method: "DELETE",
      headers: delHeaders,
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    if (delRes.ok || delRes.status === 204 || delRes.status === 404) {
      deleted.push(key);
    }
  }
  return deleted;
}

export function resolveS3OffsiteConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): S3OffsiteBackupConfig | null {
  const endpoint = (env.OPENRIDE_BACKUP_S3_ENDPOINT ?? "").trim();
  const bucket = (env.OPENRIDE_BACKUP_S3_BUCKET ?? "").trim();
  const accessKeyId = (env.OPENRIDE_BACKUP_S3_ACCESS_KEY_ID ?? "").trim();
  const secretAccessKey = (env.OPENRIDE_BACKUP_S3_SECRET_ACCESS_KEY ?? "").trim();
  // RT-P1-10: Strict cryptographic key separation — NEVER fall back to OPENRIDE_KYC_VAULT_KEY!
  const encryptionKey = (env.OPENRIDE_BACKUP_ENCRYPTION_KEY ?? "").trim();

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
    let prunedOffsiteKeys: string[] = [];
    try {
      prunedOffsiteKeys = await pruneOldS3Backups({
        config: input.s3Config,
        retentionDays: input.backupOptions.retentionDays ?? 14,
        now,
        fetchImpl: input.fetchImpl,
      });
    } catch {
      // Best-effort S3 retention pruning; upload itself already succeeded
    }
    return { local, offsite, prunedOffsiteKeys };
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
