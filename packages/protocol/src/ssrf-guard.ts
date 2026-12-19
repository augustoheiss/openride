import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";

export class SsrfBlockedError extends Error {
  readonly code = "SSRF_BLOCKED" as const;

  constructor(message: string) {
    super(message);
    this.name = "SsrfBlockedError";
  }
}

export interface SafeUrlOptions {
  /** Allow 127.0.0.1 / localhost in local development & tests (cloud metadata IPs are ALWAYS blocked) */
  allowLoopback?: boolean;
  /** Allow RFC1918 private network hosts (e.g. Docker internal services like evolution-api); cloud metadata is STILL blocked */
  allowPrivateNetwork?: boolean;
  /** Optional dynamic allowlist of trusted local origins (e.g. local gateway driver servers on 127.0.0.1:<port>) */
  allowedOrigins?: ReadonlySet<string> | (() => ReadonlySet<string>);
}

const ALWAYS_BLOCKED_HOSTS = new Set([
  "0.0.0.0",
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
  "::",
  "::0",
]);

function normalizeHostLiteral(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const oct = Number(part);
    if (oct < 0 || oct > 255) return null;
    val = ((val << 8) | oct) >>> 0;
  }
  return val;
}

function classifyIpv4Uint32(ip: number): "metadata" | "loopback" | "private" | "public" {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;

  if (a === 0 || (a === 169 && b === 254)) return "metadata";
  if (a === 127) return "loopback";
  if (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  ) {
    return "private";
  }
  return "public";
}

function parseIpv6ToBigInt(rawIp: string): bigint | null {
  const withoutZone = rawIp.split("%")[0] ?? rawIp;
  let ip = withoutZone.toLowerCase();

  // Convert trailing embedded IPv4 dotted quad (e.g. ::ffff:169.254.169.254) into two 16-bit hex groups
  const lastColon = ip.lastIndexOf(":");
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4ToUint32(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = ip.split("::");
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;

  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;

  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return value;
}

export function classifyIpAddress(rawIp: string): "metadata" | "loopback" | "private" | "public" {
  const lower = normalizeHostLiteral(rawIp);
  const ipVersion = isIP(lower);

  if (ipVersion === 4) {
    const u32 = parseIpv4ToUint32(lower);
    return u32 === null ? "private" : classifyIpv4Uint32(u32);
  }

  if (ipVersion === 6) {
    const v6 = parseIpv6ToBigInt(lower);
    if (v6 === null) return "private";
    if (v6 === 0n) return "metadata";
    if (v6 === 1n) return "loopback";

    const top16 = Number((v6 >> 112n) & 0xffffn);
    const top32 = Number((v6 >> 96n) & 0xffffffffn);
    const top96 = v6 >> 32n;
    const low32 = Number(v6 & 0xffffffffn);

    // ::ffff:0:0/96 (IPv4-mapped), ::ffff:0:0:0/96 (RFC 2765 IPv4-translated = 0xffff0000n) & 64:ff9b::/96 (NAT64)
    if (
      top96 === 0xffffn ||
      top96 === 0xffff0000n ||
      top96 === 0xffff00000000n ||
      top96 === 0x0064ff9b0000000000000000n
    ) {
      return classifyIpv4Uint32(low32 >>> 0);
    }
    // Deprecated IPv4-compatible ::/96
    if (top96 === 0n) {
      return classifyIpv4Uint32(low32 >>> 0);
    }
    // 64:ff9b:1::/48 local-use NAT64
    if (v6 >> 80n === 0x0064ff9b0001n) {
      return "private";
    }
    // 2002::/16 (6to4 embeds IPv4 in bits 16..47)
    if (top16 === 0x2002) {
      const embeddedV4 = Number((v6 >> 80n) & 0xffffffffn);
      const v4Class = classifyIpv4Uint32(embeddedV4 >>> 0);
      if (v4Class !== "public") return v4Class;
    }
    // fe80::/10 link-local
    if ((top16 & 0xffc0) === 0xfe80) return "metadata";
    // fc00::/7 unique local, ff00::/8 multicast, 100::/64 discard, 2001:db8::/32 doc
    if (
      (top16 & 0xfe00) === 0xfc00 ||
      (top16 & 0xff00) === 0xff00 ||
      v6 >> 64n === 0x0100000000000000n ||
      top32 === 0x20010db8
    ) {
      return "private";
    }
    return "public";
  }

  return "public";
}

function isPrivateOrMetadataIp(hostname: string): "metadata" | "loopback" | "private" | "public" {
  const lower = normalizeHostLiteral(hostname);

  if (!lower || ALWAYS_BLOCKED_HOSTS.has(lower)) {
    return "metadata";
  }
  if (lower === "localhost" || lower.endsWith(".localhost")) {
    return "loopback";
  }
  if (lower.endsWith(".internal") || lower.endsWith(".local")) {
    return "private";
  }

  const ipVersion = isIP(lower);
  if (ipVersion === 0) {
    return "public";
  }

  return classifyIpAddress(lower);
}

function assertClassificationAllowed(
  classification: "metadata" | "loopback" | "private" | "public",
  target: string,
  options: SafeUrlOptions,
): void {
  if (classification === "metadata") {
    throw new SsrfBlockedError(`Blocked cloud metadata / link-local host '${target}'`);
  }
  if (classification === "private" && !options.allowPrivateNetwork) {
    throw new SsrfBlockedError(`Blocked private RFC1918 network host '${target}'`);
  }
  if (classification === "loopback" && !options.allowLoopback) {
    throw new SsrfBlockedError(
      `Blocked loopback host '${target}' (enable allowLoopback only in local dev/tests)`,
    );
  }
}

function isOriginExplicitlyAllowed(parsed: URL, options: SafeUrlOptions): boolean {
  if (!options.allowedOrigins) return false;
  const set =
    typeof options.allowedOrigins === "function"
      ? options.allowedOrigins()
      : options.allowedOrigins;
  return set.has(parsed.origin);
}

export function assertSameOrigin(urlA: string, urlB: string, label = "URL"): void {
  let a: URL;
  let b: URL;
  try {
    a = new URL(urlA);
    b = new URL(urlB);
  } catch {
    throw new SsrfBlockedError(`Malformed ${label} while checking origin match`);
  }
  if (a.origin !== b.origin) {
    throw new SsrfBlockedError(
      `Blocked cross-origin ${label} '${a.origin}' (expected '${b.origin}')`,
    );
  }
}

export function assertSafeAgentUrl(rawUrl: string, options: SafeUrlOptions = {}): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SsrfBlockedError(`Malformed URL: '${rawUrl}'`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfBlockedError(
      `Unsupported URL protocol '${parsed.protocol}' (only http/https allowed)`,
    );
  }

  const classification = isPrivateOrMetadataIp(parsed.hostname);
  const effectiveAllowLoopback =
    Boolean(options.allowLoopback) || isOriginExplicitlyAllowed(parsed, options);
  assertClassificationAllowed(classification, parsed.hostname, {
    ...options,
    allowLoopback: effectiveAllowLoopback,
  });

  return parsed;
}

export interface ResolvedSafeAgentTarget {
  url: URL;
  pinnedAddress: string;
  pinnedFamily: 4 | 6;
}

export async function resolveSafeAgentTarget(
  rawUrl: string,
  options: SafeUrlOptions = {},
): Promise<ResolvedSafeAgentTarget> {
  const parsed = assertSafeAgentUrl(rawUrl, options);
  const effectiveOptions: SafeUrlOptions = {
    ...options,
    allowLoopback: Boolean(options.allowLoopback) || isOriginExplicitlyAllowed(parsed, options),
  };
  const host = normalizeHostLiteral(parsed.hostname);
  const ipVersion = isIP(host);
  if (ipVersion === 4 || ipVersion === 6) {
    return { url: parsed, pinnedAddress: host, pinnedFamily: ipVersion };
  }
  if (host === "localhost" || host.endsWith(".localhost")) {
    return { url: parsed, pinnedAddress: "127.0.0.1", pinnedFamily: 4 };
  }
  const records = await dns.lookup(host, { all: true });
  if (!records.length) {
    throw new SsrfBlockedError(`DNS lookup returned no addresses for '${parsed.hostname}'`);
  }
  for (const rec of records) {
    const classification = classifyIpAddress(rec.address);
    assertClassificationAllowed(
      classification,
      `${parsed.hostname} (${rec.address})`,
      effectiveOptions,
    );
  }
  const primary = records[0]!;
  return {
    url: parsed,
    pinnedAddress: primary.address,
    pinnedFamily: primary.family === 6 ? 6 : 4,
  };
}

export async function assertSafeAgentUrlWithDns(
  rawUrl: string,
  options: SafeUrlOptions = {},
): Promise<URL> {
  const resolved = await resolveSafeAgentTarget(rawUrl, options);
  return resolved.url;
}

export interface PinnedSafeFetchOptions extends SafeUrlOptions {
  timeoutMs?: number;
  maxResponseBytes?: number;
  requiredOrigin?: string;
}

/**
 * Zero-dependency IP-pinned HTTP/HTTPS fetch implementation that eliminates DNS-rebinding
 * TOCTOU windows and strictly blocks 3xx redirects (`redirect: "error"` semantics).
 */
export function createPinnedSafeFetch(options: PinnedSafeFetchOptions = {}): typeof fetch {
  const defaultTimeoutMs = options.timeoutMs ?? 5000;
  const maxResponseBytes = options.maxResponseBytes ?? 2 * 1024 * 1024;

  return async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const rawUrl =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

    const target = await resolveSafeAgentTarget(rawUrl, options);
    if (options.requiredOrigin && target.url.origin !== options.requiredOrigin) {
      throw new SsrfBlockedError(
        `Blocked outbound request to unexpected origin '${target.url.origin}' (expected '${options.requiredOrigin}')`,
      );
    }

    const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    const mergedHeaders = new Headers(input instanceof Request ? input.headers : undefined);
    if (init?.headers) {
      new Headers(init.headers).forEach((v, k) => mergedHeaders.set(k, v));
    }

    let bodyBuf: Buffer | undefined;
    if (init?.body !== undefined && init.body !== null) {
      if (typeof init.body === "string") {
        bodyBuf = Buffer.from(init.body, "utf8");
      } else if (init.body instanceof Uint8Array) {
        bodyBuf = Buffer.from(init.body.buffer, init.body.byteOffset, init.body.byteLength);
      } else if (init.body instanceof ArrayBuffer) {
        bodyBuf = Buffer.from(init.body);
      } else {
        bodyBuf = Buffer.from(await new Response(init.body).arrayBuffer());
      }
      if (!mergedHeaders.has("content-length")) {
        mergedHeaders.set("content-length", String(bodyBuf.byteLength));
      }
    } else if (input instanceof Request && method !== "GET" && method !== "HEAD") {
      const ab = await input.clone().arrayBuffer();
      if (ab.byteLength > 0) {
        bodyBuf = Buffer.from(ab);
        if (!mergedHeaders.has("content-length")) {
          mergedHeaders.set("content-length", String(bodyBuf.byteLength));
        }
      }
    }

    const reqHeaders: Record<string, string> = {};
    mergedHeaders.forEach((v, k) => {
      if (k.toLowerCase() === "host") return;
      reqHeaders[k] = v;
    });
    // Always pin Host header to the validated target URL host (prevents Host header injection)
    reqHeaders.host = target.url.host;

    const isHttps = target.url.protocol === "https:";
    const transport = isHttps ? https : http;
    const isHostnameLiteralIp = isIP(normalizeHostLiteral(target.url.hostname)) !== 0;

    const pinnedLookup = (
      _hostname: string,
      lookupOpts: unknown,
      cb?: (
        err: NodeJS.ErrnoException | null,
        address: string | Array<{ address: string; family: number }>,
        family?: number,
      ) => void,
    ) => {
      const callback = typeof lookupOpts === "function" ? (lookupOpts as typeof cb) : cb;
      const all =
        typeof lookupOpts === "object" &&
        lookupOpts !== null &&
        Boolean((lookupOpts as { all?: boolean }).all);
      if (!callback) return;
      if (all) {
        callback(null, [{ address: target.pinnedAddress, family: target.pinnedFamily }]);
      } else {
        callback(null, target.pinnedAddress, target.pinnedFamily);
      }
    };

    return new Promise<Response>((resolve, reject) => {
      const externalSignal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
      if (externalSignal?.aborted) {
        reject(externalSignal.reason ?? new Error("Request aborted"));
        return;
      }

      let settled = false;
      const done = (fn: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (externalSignal) {
          externalSignal.removeEventListener("abort", onAbort);
        }
        fn();
      };

      const req = transport.request(
        {
          protocol: target.url.protocol,
          hostname: target.url.hostname,
          port: target.url.port ? Number(target.url.port) : isHttps ? 443 : 80,
          path: `${target.url.pathname}${target.url.search}`,
          method,
          headers: reqHeaders,
          lookup: pinnedLookup as unknown as typeof import("node:dns").lookup,
          ...(isHttps && !isHostnameLiteralIp
            ? { servername: target.url.hostname.replace(/\.+$/, "") }
            : {}),
        },
        (res) => {
          const status = res.statusCode ?? 500;
          if (status >= 300 && status < 400 && res.headers.location) {
            res.resume();
            done(() =>
              reject(
                new SsrfBlockedError(
                  `Blocked HTTP ${status} redirect from '${target.url.origin}' (redirects disabled)`,
                ),
              ),
            );
            return;
          }

          const chunks: Buffer[] = [];
          let totalBytes = 0;
          res.on("data", (chunk: Buffer) => {
            totalBytes += chunk.byteLength;
            if (totalBytes > maxResponseBytes) {
              req.destroy();
              res.destroy();
              done(() =>
                reject(
                  new Error(`Outbound response exceeded max size (${maxResponseBytes} bytes)`),
                ),
              );
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () => {
            try {
              if (status < 200 || status > 599) {
                done(() =>
                  reject(new Error(`Peer returned out-of-range HTTP status ${status}`)),
                );
                return;
              }
              const outHeaders = new Headers();
              for (const [k, val] of Object.entries(res.headers)) {
                if (Array.isArray(val)) {
                  for (const item of val) outHeaders.append(k, item);
                } else if (typeof val === "string") {
                  outHeaders.set(k, val);
                }
              }
              const payload = Buffer.concat(chunks);
              const isNullBodyStatus = status === 204 || status === 205 || status === 304;
              const body = isNullBodyStatus ? null : new Uint8Array(payload);
              const safeStatusText = String(res.statusMessage ?? "").replace(/[^\x20-\x7e]/g, "");
              const response = new Response(body, {
                status,
                statusText: safeStatusText,
                headers: outHeaders,
              });
              done(() => resolve(response));
            } catch (err) {
              done(() => reject(err instanceof Error ? err : new Error(String(err))));
            }
          });
          res.on("error", (err) => done(() => reject(err)));
        },
      );

      const onAbort = () => {
        req.destroy(new Error("Request aborted"));
        done(() => reject(externalSignal?.reason ?? new Error("Request aborted")));
      };

      const timer = setTimeout(() => {
        req.destroy(new Error(`Request timed out after ${defaultTimeoutMs}ms`));
        done(() => reject(new Error(`Request timed out after ${defaultTimeoutMs}ms`)));
      }, defaultTimeoutMs);
      timer.unref?.();

      if (externalSignal) {
        externalSignal.addEventListener("abort", onAbort, { once: true });
      }

      req.on("error", (err) => done(() => reject(err)));
      if (bodyBuf && bodyBuf.byteLength > 0) {
        req.write(bodyBuf);
      }
      req.end();
    });
  };
}
