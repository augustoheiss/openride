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
  "[::]",
  "::",
]);

function isPrivateOrMetadataIp(hostname: string): "metadata" | "loopback" | "private" | "public" {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "");

  if (ALWAYS_BLOCKED_HOSTS.has(lower) || lower.startsWith("169.254.") || lower.startsWith("fe80:")) {
    return "metadata";
  }
  if (lower === "localhost" || lower === "::1" || lower.startsWith("127.")) {
    return "loopback";
  }
  if (
    lower.startsWith("10.") ||
    lower.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(lower) ||
    lower.startsWith("fc") ||
    lower.startsWith("fd")
  ) {
    return "private";
  }
  return "public";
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
  if (classification === "metadata") {
    throw new SsrfBlockedError(`Blocked cloud metadata / link-local host '${parsed.hostname}'`);
  }
  if (classification === "private") {
    throw new SsrfBlockedError(`Blocked private RFC1918 network host '${parsed.hostname}'`);
  }
  if (classification === "loopback" && !options.allowLoopback) {
    throw new SsrfBlockedError(
      `Blocked loopback host '${parsed.hostname}' (enable allowLoopback only in local dev/tests)`,
    );
  }

  return parsed;
}
