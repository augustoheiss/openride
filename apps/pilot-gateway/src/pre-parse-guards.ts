import type express from "express";
import type { VerifiedPeer } from "@openride/protocol";
import type { DriverAuthService } from "./driver-auth.js";
import type { SlidingWindowRateLimiter } from "./rate-limiter.js";

export type PreParseGuardKind =
  | "safety_media"
  | "driver_upload"
  | "wallet_driver"
  | "wallet_apikey";

export interface PreParseGuardDeps {
  auth: DriverAuthService;
  nowFn: () => Date;
  getClientIp: (req: express.Request) => string;
  mediaUploadRateLimiter: SlidingWindowRateLimiter;
  maxConcurrentMediaUploads?: number;
}

/**
 * RT-P1-6 / RT-P1-7: Authenticates, enforces Content-Length, rate-limits and bounds concurrency
 * BEFORE Express runs large JSON body parsers (22 MB / 8 MB / 2 MB), blocking pre-auth RAM exhaustion.
 */
export function createPreParseLargeBodyGuardFactory(deps: PreParseGuardDeps) {
  let activeMediaUploads = 0;
  const maxConcurrent = deps.maxConcurrentMediaUploads ?? 2;

  return (kind: PreParseGuardKind, maxBytes: number): express.RequestHandler => {
    return (req, res, next) => {
      const contentLen = Number(req.headers["content-length"] ?? "");
      if (Number.isFinite(contentLen) && contentLen > maxBytes) {
        return res.status(413).json({
          code: "PAYLOAD_TOO_LARGE",
          error: "Corpo da requisição excede o limite permitido.",
        });
      }

      if (kind === "safety_media") {
        const nowMs = deps.nowFn().getTime();
        const hasDriverSess = Boolean(deps.auth.verifySessionFromCookieHeader(req.headers.cookie, nowMs));
        const hasPaxSess = Boolean(
          deps.auth.verifyPassengerSessionFromCookieHeader(req.headers.cookie, nowMs),
        );
        const rawHdrToken = String(req.headers["x-openride-booking-token"] ?? "").trim();
        const rawQueryToken = typeof req.query.token === "string" ? req.query.token.trim() : "";
        if (!hasDriverSess && !hasPaxSess && rawHdrToken.length < 16 && rawQueryToken.length < 16) {
          return res.status(401).json({
            error: "Autenticação obrigatória antes do envio de gravação de segurança.",
          });
        }
        const mRateKey = `media-up:${deps.getClientIp(req)}`;
        const mRate = deps.mediaUploadRateLimiter.check(mRateKey);
        if (!mRate.allowed) {
          res.setHeader("Retry-After", String(mRate.retryAfterSeconds));
          return res.status(429).json({
            error: `Muitos envios de mídia em sequência. Aguarde ${mRate.retryAfterSeconds}s.`,
          });
        }
        deps.mediaUploadRateLimiter.recordFailure(mRateKey);
        if (activeMediaUploads >= maxConcurrent) {
          res.setHeader("Retry-After", "5");
          return res.status(503).json({
            code: "MEDIA_UPLOAD_BUSY",
            error: "Servidor processando outros envios de mídia. Tente novamente em instantes.",
          });
        }
        activeMediaUploads += 1;
        let released = false;
        const release = () => {
          if (released) return;
          released = true;
          activeMediaUploads = Math.max(0, activeMediaUploads - 1);
        };
        res.once("finish", release);
        res.once("close", release);
        return next();
      }

      if (kind === "driver_upload" || kind === "wallet_driver") {
        const hasDriverSess = Boolean(
          deps.auth.verifySessionFromCookieHeader(req.headers.cookie, deps.nowFn().getTime()),
        );
        if (!hasDriverSess) {
          return res.status(401).json({ error: "Faça login com sua conta de motorista." });
        }
        return next();
      }

      const hasApiKey = Boolean(
        req.headers["x-openride-finance-key"] ||
          req.headers["x-spreadsheet-key"] ||
          req.headers.authorization,
      );
      if (!hasApiKey) {
        return res.status(401).json({ error: "Chave de API financeira obrigatória." });
      }
      return next();
    };
  };
}

/**
 * RT-P1-1: Distinguishes legitimate cross-driver handoff peers and same-driver finance/ops JWTs
 * from unauthorized cross-driver finance JWT reuse.
 */
export function isAuthorizedA2aPeerJwt(verifiedPeer: VerifiedPeer, targetDriverId: string): boolean {
  const isCrossDriverHandoff =
    verifiedPeer.agentId !== targetDriverId && verifiedPeer.scopes.includes("openride:handoff");
  const isSelfDriverToken =
    verifiedPeer.agentId === targetDriverId &&
    verifiedPeer.scopes.some(
      (s) =>
        s.startsWith("openride:finance:") ||
        s === "openride:driver:ops" ||
        s === "openride:driver:*" ||
        s === "openride:booking:cancel" ||
        s === "openride:handoff",
    );
  return isCrossDriverHandoff || isSelfDriverToken;
}

/**
 * RT-P1-1: Applies bounded per-subject rate limiting for authenticated peers and per-IP limiting
 * for external callers (never grants infinite unthrottled bypass on /a2a/:driverId/jsonrpc).
 */
export function enforceA2aJsonRpcRateLimit(input: {
  req: express.Request;
  res: express.Response;
  hasInternalGatewayAuth: boolean;
  hasPeerJwt: boolean;
  verifiedPeerSubject: string | null;
  peerA2aRateLimiter: SlidingWindowRateLimiter;
  a2aProxyRateLimiter: SlidingWindowRateLimiter;
  getClientIp: (req: express.Request) => string;
}): boolean {
  if (input.hasInternalGatewayAuth) return true;
  if (input.hasPeerJwt && input.verifiedPeerSubject) {
    const key = `a2a-peer:${input.verifiedPeerSubject}`;
    const r = input.peerA2aRateLimiter.check(key);
    if (!r.allowed) {
      input.res.setHeader("Retry-After", String(r.retryAfterSeconds));
      input.res.status(429).json({
        error: `Muitas requisições A2A autenticadas em sequência. Aguarde ${r.retryAfterSeconds}s.`,
      });
      return false;
    }
    input.peerA2aRateLimiter.recordFailure(key);
    return true;
  }
  const key = `a2a:${input.getClientIp(input.req)}`;
  const r = input.a2aProxyRateLimiter.check(key);
  if (!r.allowed) {
    input.res.setHeader("Retry-After", String(r.retryAfterSeconds));
    input.res.status(429).json({
      error: `Muitas requisições A2A em sequência. Aguarde ${r.retryAfterSeconds}s.`,
    });
    return false;
  }
  input.a2aProxyRateLimiter.recordFailure(key);
  return true;
}
