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
  "::",
  "::0",
]);

function extractMappedIpv4(ipv6: string): string | null {
  const dottedMatch = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ipv6);
  if (dottedMatch?.[1]) {
    return dottedMatch[1];
  }
  const hexMatch = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ipv6);
  if (hexMatch?.[1] && hexMatch?.[2]) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

function classifyIp(rawIp: string): "metadata" | "loopback" | "private" | "public" {
  const lower = rawIp.toLowerCase().replace(/^\[|\]$/g, "");
  const ipVersion = isIP(lower);

  if (ipVersion === 4) {
    if (lower.startsWith("0.") || lower.startsWith("169.254.")) {
      return "metadata";
    }
    if (lower.startsWith("127.")) {
      return "loopback";
    }
    if (
      lower.startsWith("10.") ||
      lower.startsWith("192.168.") ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(lower) ||
      /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(lower)
    ) {
      return "private";
    }
    return "public";
  }

  if (ipVersion === 6) {
    const mappedIpv4 = extractMappedIpv4(lower);
    if (mappedIpv4) {
      return classifyIp(mappedIpv4);
    }
    if (lower === "::1" || lower === "0:0:0:0:0:0:0:1") {
      return "loopback";
    }
    if (lower === "::" || lower === "::0" || lower === "0:0:0:0:0:0:0:0") {
      return "metadata";
    }
    if (lower.startsWith("fe80:") || /^fe[89ab][0-9a-f]:/.test(lower)) {
      return "metadata";
    }
    if (/^f[cd][0-9a-f]{2}:/.test(lower)) {
      return "private";
    }
    return "public";
  }

  return "public";
}

function isPrivateOrMetadataIp(hostname: string): "metadata" | "loopback" | "private" | "public" {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "");

  if (ALWAYS_BLOCKED_HOSTS.has(lower)) {
    return "metadata";
  }
  if (lower === "localhost" || lower.endsWith(".localhost")) {
    return "loopback";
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
