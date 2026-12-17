import { SignJWT, jwtVerify } from "jose";
import type { PeerAuthPort, VerifiedPeer } from "./ports.js";

const NETWORK_AUDIENCE = "openride-closed-network";

export class UnauthorizedPeerError extends Error {
  readonly code = "UNAUTHORIZED_PEER" as const;

  constructor(message: string) {
    super(message);
    this.name = "UnauthorizedPeerError";
  }
}

export class HmacJwtPeerAuth implements PeerAuthPort {
  private readonly secretKey: Uint8Array;
  private readonly allowedAgentIds?: ReadonlySet<string>;

  constructor(secret: string, allowedAgentIds?: string[]) {
    if (secret.length < 16) {
      throw new Error("PeerAuth secret must be at least 16 characters long");
    }
    this.secretKey = new TextEncoder().encode(secret);
    this.allowedAgentIds = allowedAgentIds ? new Set(allowedAgentIds) : undefined;
  }

  async issueToken(
    agentId: string,
    scopes: string[] = ["openride:quote", "openride:handoff"],
    ttlSeconds = 60,
    audience: string = NETWORK_AUDIENCE,
  ): Promise<string> {
    return new SignJWT({ scopes })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuer(agentId)
      .setSubject(agentId)
      .setAudience(audience)
      .setIssuedAt()
      .setExpirationTime(`${ttlSeconds}s`)
      .sign(this.secretKey);
  }

  async verifyToken(token: string, expectedAudience?: string): Promise<VerifiedPeer> {
    try {
      const allowedAudiences =
        expectedAudience && expectedAudience !== NETWORK_AUDIENCE
          ? [expectedAudience, NETWORK_AUDIENCE]
          : NETWORK_AUDIENCE;
      const { payload } = await jwtVerify(token, this.secretKey, {
        algorithms: ["HS256"],
        audience: allowedAudiences,
      });

      if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
        throw new UnauthorizedPeerError("Missing required exp claim in peer JWT");
      }

      const agentId = typeof payload.sub === "string" ? payload.sub : "";
      if (!agentId) {
        throw new UnauthorizedPeerError("Missing subject in peer JWT");
      }

      if (this.allowedAgentIds && !this.allowedAgentIds.has(agentId)) {
        throw new UnauthorizedPeerError(`Peer '${agentId}' is not in trusted network allowlist`);
      }

      const scopes = Array.isArray(payload.scopes)
        ? payload.scopes.filter((s): s is string => typeof s === "string")
        : [];

      return { agentId, scopes };
    } catch (err) {
      if (err instanceof UnauthorizedPeerError) {
        throw err;
      }
      throw new UnauthorizedPeerError(
        `Invalid or expired peer token: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
}

export function extractBearerToken(authHeader: string | undefined): string | null {
  if (!authHeader) return null;
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  return match?.[1]?.trim() || null;
}
