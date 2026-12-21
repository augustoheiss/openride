import crypto from "node:crypto";
import type express from "express";
import type { ScheduleLedgerPort, VerifiedPeer } from "@openride/protocol";
import type { SqliteDriverFinanceStore } from "@openride/finance-engine";
import type { DriverAuthService } from "./driver-auth.js";
import type { SlidingWindowRateLimiter } from "./rate-limiter.js";
import { timingSafeEqualString } from "./gateway-helpers.js";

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
  /** Cryptographic pre-parse verification of X-OpenRide-Booking-Token / ?token against stored cancelTokenHash */
  verifyBookingToken?: (driverId: string, bookingId: string, token: string) => boolean;
  /** Pre-parse ownership check for authenticated driver/passenger session before parsing 22 MB body */
  checkSafetyBookingAccess?: (
    driverId: string,
    bookingId: string,
    actor: { role: "driver"; driverId: string } | { role: "passenger"; passengerId: string },
  ) => "allowed" | "not_found" | "forbidden";
  /** Cryptographic pre-parse verification of finance API key before parsing 2 MB batch-sync body */
  verifyFinanceApiKey?: (
    rawKey: string,
    nowIso: string,
  ) => { driverId: string; keyId: string; scopes: string[] } | null;
}

/**
 * RT-P1-6 / RT-P1-7 / Wave-29: Authenticates cryptographically, enforces Content-Length,
 * rate-limits and bounds concurrency BEFORE Express runs large JSON body parsers
 * (22 MB / 8 MB / 2 MB), blocking pre-auth RAM exhaustion and concurrency semaphore starvation.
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
        const driverId = String(req.params?.driverId ?? "").trim();
        const bookingId = String(req.params?.bookingId ?? "").trim();
        const driverSess = deps.auth.verifySessionFromCookieHeader(req.headers.cookie, nowMs);
        const paxSess = deps.auth.verifyPassengerSessionFromCookieHeader(req.headers.cookie, nowMs);
        const rawHdrToken = String(req.headers["x-openride-booking-token"] ?? "").trim();
        const rawQueryToken = typeof req.query.token === "string" ? req.query.token.trim() : "";
        const rawToken = rawHdrToken || rawQueryToken;

        let authorized = false;
        let deniedStatus: 401 | 403 | 404 = 401;
        let deniedError = "Autenticação obrigatória antes do envio de gravação de segurança.";

        if (driverSess && (!driverId || driverSess.driverId === driverId)) {
          if (driverId && bookingId && deps.checkSafetyBookingAccess) {
            const access = deps.checkSafetyBookingAccess(driverId, bookingId, {
              role: "driver",
              driverId: driverSess.driverId,
            });
            if (access === "allowed") {
              authorized = true;
            } else if (access === "not_found") {
              deniedStatus = 404;
              deniedError = "Corrida não encontrada para gravação de segurança.";
            } else {
              deniedStatus = 403;
              deniedError = "Acesso negado: você não é o motorista titular desta corrida.";
            }
          } else {
            authorized = true;
          }
        }

        if (!authorized && paxSess) {
          if (driverId && bookingId && deps.checkSafetyBookingAccess) {
            const access = deps.checkSafetyBookingAccess(driverId, bookingId, {
              role: "passenger",
              passengerId: paxSess.passengerId,
            });
            if (access === "allowed") {
              authorized = true;
            } else if (access === "not_found") {
              deniedStatus = 404;
              deniedError = "Corrida não encontrada para gravação de segurança.";
            } else {
              deniedStatus = 403;
              deniedError =
                "Acesso negado: apenas o passageiro ou o motorista titular desta corrida pode enviar gravações.";
            }
          } else {
            authorized = true;
          }
        }

        if (!authorized && rawToken.length >= 16) {
          if (deps.verifyBookingToken) {
            if (driverId && bookingId && deps.verifyBookingToken(driverId, bookingId, rawToken)) {
              authorized = true;
            } else {
              deniedStatus = 401;
              deniedError = "Token da corrida inválido para envio de gravação de segurança.";
            }
          } else {
            authorized = true;
          }
        }

        if (!authorized) {
          if (driverSess && driverId && driverSess.driverId !== driverId && deniedStatus === 401) {
            deniedStatus = 403;
            deniedError = "Acesso negado: você não é o motorista titular desta corrida.";
          }
          return res.status(deniedStatus).json({ error: deniedError });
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

      const rawKey = String(
        req.headers["x-openride-finance-key"] ?? req.headers["x-spreadsheet-key"] ?? "",
      ).trim();
      if (!rawKey) {
        return res.status(401).json({ error: "Chave de API financeira obrigatória." });
      }
      if (deps.verifyFinanceApiKey) {
        const verified = deps.verifyFinanceApiKey(rawKey, deps.nowFn().toISOString());
        if (!verified) {
          return res.status(401).json({ error: "Chave financeira inválida ou revogada." });
        }
      }
      return next();
    };
  };
}

/**
 * Wave-29: Convenience wrapper wiring cryptographic booking-token, ownership, and finance-key
 * verification into the pre-parse large-body guard factory while keeping server.ts lean.
 */
export function createGatewayPreParseAuthGuard(deps: {
  auth: DriverAuthService;
  nowFn: () => Date;
  getClientIp: (req: express.Request) => string;
  mediaUploadRateLimiter: SlidingWindowRateLimiter;
  getLedgerForDriver: (driverId: string) => ScheduleLedgerPort;
  sharedFinanceStore: SqliteDriverFinanceStore;
}) {
  return createPreParseLargeBodyGuardFactory({
    auth: deps.auth,
    nowFn: deps.nowFn,
    getClientIp: deps.getClientIp,
    mediaUploadRateLimiter: deps.mediaUploadRateLimiter,
    verifyBookingToken: (driverId, bookingId, token) => {
      if (!driverId || !bookingId || !token) return false;
      const settlement = deps.getLedgerForDriver(driverId).getBookingSettlement(driverId, bookingId);
      if (!settlement?.cancelTokenHash) return false;
      const providedHash = crypto.createHash("sha256").update(token).digest("hex");
      return timingSafeEqualString(providedHash, settlement.cancelTokenHash);
    },
    checkSafetyBookingAccess: (driverId, bookingId, actor) => {
      const settlement = deps.getLedgerForDriver(driverId).getBookingSettlement(driverId, bookingId);
      if (!settlement) return "not_found";
      if (actor.role === "driver") return actor.driverId === driverId ? "allowed" : "forbidden";
      return settlement.passengerId === actor.passengerId ? "allowed" : "forbidden";
    },
    verifyFinanceApiKey: (rawKey, nowIso) =>
      deps.sharedFinanceStore.verifyFinanceApiKey(rawKey, nowIso),
  });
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
