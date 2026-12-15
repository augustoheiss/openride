import dns from "node:dns/promises";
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

function classifyIp(rawIp: string): "metadata" | "loopback" | "private" | "public" {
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

    // ::ffff:0:0/96 (IPv4-mapped) & ::ffff:0:0:0/96 (IPv4-translated) & 64:ff9b::/96 (NAT64)
    if (top96 === 0xffffn || top96 === 0xffff00000000n || top96 === 0x0064ff9b0000000000000000n) {
      return classifyIpv4Uint32(low32 >>> 0);
    }
    // Deprecated IPv4-compatible ::/96
    if (top96 === 0n) {
      return classifyIpv4Uint32(low32 >>> 0);
    }
    // 64:ff9b:1::/48 local-use NAT64
    if ((v6 >> 80n) === 0x0064ff9b0001n) {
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
      (v6 >> 64n) === 0x0100000000000000n ||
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

  return classifyIp(lower);
}

function assertClassificationAllowed(
  classification: "metadata" | "loopback" | "private" | "public",
  target: string,
  options: SafeUrlOptions,
): void {
  if (classification === "metadata") {
    throw new SsrfBlockedError(`Blocked cloud metadata / link-local host '${target}'`);
  }
  if (classification === "private") {
    throw new SsrfBlockedError(`Blocked private RFC1918 network host '${target}'`);
  }
  if (classification === "loopback" && !options.allowLoopback) {
    throw new SsrfBlockedError(
      `Blocked loopback host '${target}' (enable allowLoopback only in local dev/tests)`,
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
    throw new SsrfBlockedError(`Unsupported URL protocol '${parsed.protocol}' (only http/https allowed)`);
  }

  const classification = isPrivateOrMetadataIp(parsed.hostname);
  assertClassificationAllowed(classification, parsed.hostname, options);

  return parsed;
}

export async function assertSafeAgentUrlWithDns(
  rawUrl: string,
  options: SafeUrlOptions = {},
): Promise<URL> {
  const parsed = assertSafeAgentUrl(rawUrl, options);
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (isIP(host) === 0 && host !== "localhost" && !host.endsWith(".localhost")) {
    const records = await dns.lookup(host, { all: true });
    for (const rec of records) {
      const classification = classifyIp(rec.address);
      assertClassificationAllowed(classification, `${parsed.hostname} (${rec.address})`, options);
    }
  }
  return parsed;
}
