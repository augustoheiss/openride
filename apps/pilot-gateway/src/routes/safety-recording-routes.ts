import crypto from "node:crypto";
import express from "express";
import type {
  BookingSafetyRecordingRecord,
  SafetyRecordingMediaKind,
  SafetyRecordingRole,
  SafetyRecordingStorageMode,
} from "@openride/protocol";
import {
  ensureOpenRideDriveFolder,
  refreshGoogleAccessToken,
  revokeGoogleTokenBestEffort,
  uploadSafetyRecordingToGoogleDrive,
} from "../google-oauth.js";
import {
  MAX_SAFETY_RECORDING_BYTES,
  SAFETY_VAULT_DEFAULT_TTL_MS,
  SafetyRecordingValidationError,
  detectAllowedSafetyMediaMimeType,
} from "../safety-recording-vault.js";
import { getClientIp } from "../gateway-helpers.js";
import type { GatewayRouteContext } from "./gateway-context.js";

const MAX_RECORDINGS_PER_ROLE_PER_BOOKING = 10;
const MAX_TOTAL_RECORDINGS_PER_ROLE_PER_BOOKING = 15;
const MAX_DAILY_VAULT_BYTES_PER_ACTOR = 150 * 1024 * 1024; // 150 MB / 24h per actor
const RECORDING_ALERT_COOLDOWN_MS = 60_000;

const ALLOWED_SAFETY_RECORDING_MIME_TYPES = new Set([
  "audio/webm",
  "video/webm",
  "audio/ogg",
  "audio/mp4",
  "video/mp4",
  "audio/wav",
  "audio/mpeg",
]);

function normalizeSafeMediaMimeType(raw?: string): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || /[\r\n]/.test(trimmed)) return null;
  const base = trimmed.split(";")[0]?.trim().toLowerCase() ?? "";
  if (!ALLOWED_SAFETY_RECORDING_MIME_TYPES.has(base)) return null;
  return base;
}

interface ResolvedRecordingActor {
  role: SafetyRecordingRole;
  driverId: string;
  passengerId: string;
}

function sanitizeRecordingForOwner(rec: BookingSafetyRecordingRecord) {
  return {
    recordingId: rec.recordingId,
    bookingId: rec.bookingId,
    driverId: rec.driverId,
    recordedByRole: rec.recordedByRole,
    mediaKind: rec.mediaKind,
    mimeType: rec.mimeType,
    storageMode: rec.storageMode,
    status: rec.status,
    durationSec: rec.durationSec,
    byteSize: rec.byteSize,
    chunkCount: rec.chunkCount,
    manifestSha256: rec.manifestSha256,
    hasVaultCopy: Boolean(rec.vaultFileId),
    driveFileId: rec.driveFileId,
    driveWebUrl: rec.driveWebUrl,
    legalHold: rec.legalHold,
    startedAtIso: rec.startedAtIso,
    endedAtIso: rec.endedAtIso,
    expiresAtIso: rec.expiresAtIso,
    purgedAtIso: rec.purgedAtIso,
    createdAtIso: rec.createdAtIso,
    updatedAtIso: rec.updatedAtIso,
  };
}

export function summarizeBookingRecordingStatus(
  records: ReadonlyArray<BookingSafetyRecordingRecord>,
): {
  passengerActive: boolean;
  driverActive: boolean;
  totalRecordingsByPassenger: number;
  totalRecordingsByDriver: number;
} {
  let passengerActive = false;
  let driverActive = false;
  let totalRecordingsByPassenger = 0;
  let totalRecordingsByDriver = 0;
  for (const r of records) {
    if (r.status === "PURGED") continue;
    if (r.recordedByRole === "passenger") {
      totalRecordingsByPassenger += 1;
      if (r.status === "RECORDING") passengerActive = true;
    } else {
      totalRecordingsByDriver += 1;
      if (r.status === "RECORDING") driverActive = true;
    }
  }
  return {
    passengerActive,
    driverActive,
    totalRecordingsByPassenger,
    totalRecordingsByDriver,
  };
}

function extensionForMime(mimeType: string): string {
  if (mimeType.includes("webm")) return "webm";
  if (mimeType.includes("ogg")) return "ogg";
  if (mimeType.includes("mp4")) return mimeType.startsWith("video/") ? "mp4" : "m4a";
  if (mimeType.includes("wav")) return "wav";
  if (mimeType.includes("mpeg")) return "mp3";
  return "bin";
}

/**
 * Wave 22 — Bilateral Safety Recordings Router (Local-First + SHA-256 Seal + AES-256-GCM 7d Vault + Google Drive).
 * Enforces strict owner isolation: a driver can never access a passenger's recording and vice versa.
 */
export function createSafetyRecordingRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const {
    auth,
    authorizePassengerBookingAccess,
    chatRateLimiter,
    drivers,
    googleOAuth,
    googleOAuthFetchImpl,
    liveNotifications,
    multiplexer,
    nowFn,
    pushBookingTrackingUpdate,
    requireOwnDriverSession,
    resolveSessionDriver,
    resolveSessionPassenger,
    safetyVault,
  } = ctx;

  const resolveBookingAndActor = (
    req: express.Request,
    driverId: string,
    bookingId: string,
  ):
    | { ok: true; actor: ResolvedRecordingActor; settlement: NonNullable<ReturnType<typeof multiplexer.sharedLedger.getBookingSettlement>> }
    | { ok: false; status: number; error: string } => {
    const srv = drivers.get(driverId);
    const ledger = srv?.ledger ?? multiplexer.sharedLedger;
    const settlement = ledger.getBookingSettlement(driverId, bookingId);
    if (!settlement) {
      return { ok: false, status: 404, error: "Corrida não encontrada." };
    }

    const drvSession = resolveSessionDriver(req);
    const preferredRole =
      typeof req.body?.role === "string"
        ? req.body.role.trim().toLowerCase()
        : typeof req.query.role === "string"
          ? req.query.role.trim().toLowerCase()
          : "";

    const isDriverOwner = Boolean(drvSession && drvSession.driverId === driverId);
    const paxAuth = authorizePassengerBookingAccess(req, driverId, bookingId);

    if (preferredRole === "driver" && isDriverOwner) {
      return {
        ok: true,
        actor: { role: "driver", driverId, passengerId: settlement.passengerId },
        settlement,
      };
    }
    if (preferredRole === "passenger" && paxAuth.authorized) {
      return {
        ok: true,
        actor: { role: "passenger", driverId, passengerId: settlement.passengerId },
        settlement,
      };
    }
    if (isDriverOwner && !paxAuth.authorized) {
      return {
        ok: true,
        actor: { role: "driver", driverId, passengerId: settlement.passengerId },
        settlement,
      };
    }
    if (paxAuth.authorized) {
      return {
        ok: true,
        actor: { role: "passenger", driverId, passengerId: settlement.passengerId },
        settlement,
      };
    }

    return {
      ok: false,
      status: 403,
      error: "Acesso negado: apenas o passageiro ou o motorista titular desta corrida pode gerenciar suas próprias gravações.",
    };
  };

  const lastRecordingNotifyAtMs = new Map<string, number>();

  /**
   * Wave-29: Enforces bounded recording/upload windows so old COMPLETED or far-future CONFIRMED
   * rides cannot be abused for post-hoc disk exhaustion, fake notifications or permanent legal_hold stuffing.
   */
  const checkRecordingTimeWindow = (input: {
    driverId: string;
    bookingId: string;
    settlement: { rideStatus: string; completedAtIso?: string };
    storageMode: SafetyRecordingStorageMode;
    action: "start" | "upload";
    recStartedAtIso?: string;
    nowMs: number;
  }): { ok: true } | { ok: false; code: string; error: string } => {
    const { driverId, bookingId, settlement, storageMode, action, recStartedAtIso, nowMs } = input;
    if (settlement.rideStatus === "CANCELLED") {
      return {
        ok: false,
        code: "RECORDING_RIDE_CANCELLED",
        error: "Não é possível iniciar ou enviar gravação em uma corrida já cancelada.",
      };
    }

    const tracking = multiplexer.sharedLedger.getBookingTracking(driverId, bookingId);
    if (settlement.rideStatus === "COMPLETED" || tracking?.liveStatus === "COMPLETED") {
      const endedRef = settlement.completedAtIso ?? tracking?.updatedAtIso;
      const endedMs = endedRef ? Date.parse(endedRef) : Number.NaN;
      if (Number.isFinite(endedMs)) {
        let maxGraceMs = 30 * 60_000;
        if (action === "start" && storageMode === "external_seal") {
          maxGraceMs = 24 * 3_600_000;
        } else if (action === "upload" && recStartedAtIso) {
          const startedMs = Date.parse(recStartedAtIso);
          if (Number.isFinite(startedMs) && startedMs <= endedMs + 30 * 60_000) {
            maxGraceMs = 60 * 60_000;
          }
        }
        if (nowMs - endedMs > maxGraceMs) {
          return {
            ok: false,
            code: "RECORDING_WINDOW_EXPIRED",
            error:
              storageMode === "external_seal"
                ? "A janela de 24 horas após a conclusão da corrida para registrar selo externo expirou."
                : "A janela de gravação/envio após o encerramento da corrida expirou.",
          };
        }
      }
      return { ok: true };
    }

    const liveStatus = tracking?.liveStatus ?? "CONFIRMED";
    if (
      liveStatus === "CONFIRMED" &&
      !tracking?.passengerBoardingConfirmedAtIso
    ) {
      const slot = multiplexer.sharedLedger.getBookingById(driverId, bookingId);
      const startMs = slot?.startAtIso ? Date.parse(slot.startAtIso) : Number.NaN;
      if (Number.isFinite(startMs) && startMs - nowMs > 180 * 60_000) {
        return {
          ok: false,
          code: "RECORDING_RIDE_NOT_ACTIVE",
          error:
            "Gravações de segurança só podem ser iniciadas com a corrida ativa ou dentro de 3 horas do horário agendado.",
        };
      }
    }
    return { ok: true };
  };

  // Start a new safety recording session (notifies transparency indicator on tracking snapshot)
  router.post("/api/bookings/:driverId/:bookingId/recordings/start", (req, res) => {
    const driverId = String(req.params.driverId ?? "").trim();
    const bookingId = String(req.params.bookingId ?? "").trim();
    const resolved = resolveBookingAndActor(req, driverId, bookingId);
    if (!resolved.ok) return res.status(resolved.status).json({ error: resolved.error });

    const { actor, settlement } = resolved;
    const actorRateKey = `rec-start:${actor.role}:${actor.role === "driver" ? driverId : actor.passengerId}`;
    const startRate = chatRateLimiter.check(actorRateKey);
    if (!startRate.allowed) {
      res.setHeader("Retry-After", String(startRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas sessões de gravação iniciadas em sequência. Aguarde ${startRate.retryAfterSeconds}s.`,
      });
    }
    chatRateLimiter.recordFailure(actorRateKey);

    const mediaKind: SafetyRecordingMediaKind =
      req.body?.mediaKind === "video"
        ? "video"
        : req.body?.mediaKind === "external"
          ? "external"
          : "audio";
    const storageMode: SafetyRecordingStorageMode =
      req.body?.storageMode === "emergency_vault" ||
      req.body?.storageMode === "google_drive" ||
      req.body?.storageMode === "external_seal"
        ? req.body.storageMode
        : "local_device";
    const rawMimeType =
      typeof req.body?.mimeType === "string" && req.body.mimeType.trim().length > 0
        ? req.body.mimeType.trim()
        : undefined;
    const mimeType = rawMimeType
      ? normalizeSafeMediaMimeType(rawMimeType)
      : mediaKind === "video"
        ? "video/webm"
        : "audio/webm";
    if (!mimeType) {
      return res.status(415).json({
        code: "UNSUPPORTED_MEDIA_TYPE",
        error:
          "Tipo MIME inválido para gravação de segurança. Use apenas áudio/vídeo permitido (WebM, Ogg, MP4, WAV ou MP3).",
      });
    }

    const nowMs = nowFn().getTime();
    const windowCheck = checkRecordingTimeWindow({
      driverId,
      bookingId,
      settlement,
      storageMode,
      action: "start",
      nowMs,
    });
    if (!windowCheck.ok) {
      return res.status(409).json({
        code: windowCheck.code,
        error: windowCheck.error,
      });
    }

    const allRoleRecordings = multiplexer.sharedLedger
      .listSafetyRecordingsForBooking(driverId, bookingId)
      .filter((r) => r.recordedByRole === actor.role);
    // RT-P1-6: Cap total lifetime recordings per role/booking (INCLUDING PURGED) to block start->delete flooding
    if (allRoleRecordings.length >= MAX_TOTAL_RECORDINGS_PER_ROLE_PER_BOOKING) {
      return res.status(429).json({
        code: "RECORDING_TOTAL_LIMIT_REACHED",
        error: `Limite total de ${MAX_TOTAL_RECORDINGS_PER_ROLE_PER_BOOKING} gravações criadas nesta corrida atingido.`,
      });
    }
    const existing = allRoleRecordings.filter((r) => r.status !== "PURGED");
    if (existing.length >= MAX_RECORDINGS_PER_ROLE_PER_BOOKING) {
      return res.status(429).json({
        error: `Limite máximo de ${MAX_RECORDINGS_PER_ROLE_PER_BOOKING} gravações por corrida atingido.`,
      });
    }

    const nowIso = new Date(nowMs).toISOString();
    const recordingId = `rec_${crypto.randomBytes(10).toString("hex")}`;
    const created = multiplexer.sharedLedger.createSafetyRecording({
      recordingId,
      bookingId,
      driverId,
      passengerId: actor.passengerId,
      recordedByRole: actor.role,
      mediaKind,
      mimeType,
      storageMode,
      status: "RECORDING",
      startedAtIso: nowIso,
    });

    pushBookingTrackingUpdate(driverId, bookingId);
    const notifyKey = `${driverId}:${bookingId}:${actor.role}`;
    const lastNotify = lastRecordingNotifyAtMs.get(notifyKey) ?? 0;
    if (nowMs - lastNotify >= RECORDING_ALERT_COOLDOWN_MS) {
      if (lastRecordingNotifyAtMs.size >= 5000) {
        lastRecordingNotifyAtMs.clear();
      }
      lastRecordingNotifyAtMs.set(notifyKey, nowMs);
      const otherTarget =
        actor.role === "passenger"
          ? { ownerType: "driver" as const, ownerId: driverId }
          : { ownerType: "passenger_booking" as const, ownerId: `${driverId}:${bookingId}` };
      const actorLabel = actor.role === "passenger" ? "O passageiro" : "O motorista";
      void liveNotifications.publish({
        ownerType: otherTarget.ownerType,
        ownerId: otherTarget.ownerId,
        category: "safety_recording",
        title: "🎙️ Gravação de Segurança Ativada",
        body: `${actorLabel} ativou a gravação de segurança (${mediaKind === "video" ? "vídeo/áudio" : "áudio"}) nesta corrida (${bookingId}). A mídia permanece criptografada sob posse exclusiva de quem gravou.`,
        url: actor.role === "passenger" ? "/meu-painel" : "/book",
        badge: "SEGURANÇA",
        sendWebPush: false,
        metadata: { bookingId, recordedByRole: actor.role, mediaKind },
      });
    }

    return res.status(201).json({
      ok: true,
      recording: sanitizeRecordingForOwner(created),
    });
  });

  // Seal a local-first recording OR an external dashcam/recorder file with SHA-256 proof
  router.post("/api/bookings/:driverId/:bookingId/recordings/:recordingId/seal", (req, res) => {
    const driverId = String(req.params.driverId ?? "").trim();
    const bookingId = String(req.params.bookingId ?? "").trim();
    const recordingId = String(req.params.recordingId ?? "").trim();
    const resolved = resolveBookingAndActor(req, driverId, bookingId);
    if (!resolved.ok) return res.status(resolved.status).json({ error: resolved.error });

    const rec = multiplexer.sharedLedger.getSafetyRecording(recordingId);
    if (!rec || rec.driverId !== driverId || rec.bookingId !== bookingId) {
      return res.status(404).json({ error: "Registro de gravação não encontrado." });
    }
    if (rec.recordedByRole !== resolved.actor.role) {
      return res.status(403).json({
        error: "Isolamento de segurança: você só pode selar suas próprias gravações.",
      });
    }
    if (rec.status === "PURGED") {
      return res.status(409).json({
        code: "RECORDING_ALREADY_PURGED",
        error: "Esta gravação já foi expurgada e não pode mais ser selada ou alterada.",
      });
    }
    // RT-P1-2: Never allow overwriting forensic SHA-256 chain-of-custody under legal hold or after sealing!
    if (rec.legalHold) {
      return res.status(409).json({
        code: "LEGAL_HOLD_ACTIVE",
        error:
          "Esta gravação está em retenção legal de segurança (SOS acionado) e seu selo criptográfico é imutável.",
      });
    }
    if (rec.manifestSha256 || rec.status !== "RECORDING") {
      return res.status(409).json({
        code: "RECORDING_ALREADY_SEALED",
        error:
          "Esta gravação já possui selo criptográfico registrado e não pode ser alterada (inicie um novo registro se precisar selar outro arquivo).",
      });
    }

    const sha = String(req.body?.manifestSha256 ?? "").trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(sha)) {
      return res.status(400).json({
        error: "Informe manifestSha256 válido (64 caracteres hexadecimais SHA-256).",
      });
    }
    const durationSec = Math.max(0, Math.min(86_400, Math.round(Number(req.body?.durationSec ?? 0))));
    const byteSize = Math.max(0, Math.min(2_000_000_000, Math.round(Number(req.body?.byteSize ?? 0))));
    const chunkCount = Math.max(1, Math.min(10_000, Math.round(Number(req.body?.chunkCount ?? 1))));
    const storageMode: SafetyRecordingStorageMode | undefined =
      req.body?.storageMode === "external_seal"
        ? "external_seal"
        : req.body?.storageMode === "local_device"
          ? "local_device"
          : undefined;
    const nowIso = nowFn().toISOString();

    const updated = multiplexer.sharedLedger.updateSafetyRecording({
      recordingId,
      status: rec.vaultFileId ? "UPLOADED_VAULT" : rec.driveFileId ? "UPLOADED_DRIVE" : "SEALED",
      storageMode,
      durationSec,
      byteSize,
      chunkCount,
      manifestSha256: sha,
      endedAtIso: rec.endedAtIso ?? nowIso,
      nowIso,
    });

    pushBookingTrackingUpdate(driverId, bookingId);
    return res.json({
      ok: true,
      recording: updated ? sanitizeRecordingForOwner(updated) : null,
    });
  });

  // Upload encrypted emergency copy to 7-day AES-256-GCM vault (15 MB max, strict magic bytes)
  router.post(
    "/api/bookings/:driverId/:bookingId/recordings/:recordingId/upload-vault",
    (req, res) => {
      const rateKey = `rec-vault:${getClientIp(req)}`;
      const rate = chatRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitos envios em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }
      chatRateLimiter.recordFailure(rateKey);

      const driverId = String(req.params.driverId ?? "").trim();
      const bookingId = String(req.params.bookingId ?? "").trim();
      const recordingId = String(req.params.recordingId ?? "").trim();
      const resolved = resolveBookingAndActor(req, driverId, bookingId);
      if (!resolved.ok) return res.status(resolved.status).json({ error: resolved.error });

      const rec = multiplexer.sharedLedger.getSafetyRecording(recordingId);
      if (!rec || rec.driverId !== driverId || rec.bookingId !== bookingId) {
        return res.status(404).json({ error: "Registro de gravação não encontrado." });
      }
      if (rec.recordedByRole !== resolved.actor.role) {
        return res.status(403).json({
          error: "Isolamento de segurança: apenas o autor pode enviar mídia para este registro.",
        });
      }
      if (rec.status === "PURGED") {
        return res.status(409).json({
          code: "RECORDING_ALREADY_PURGED",
          error: "Esta gravação já foi expurgada e não aceita novos envios.",
        });
      }
      // RT-P1-2: Enforce strict forensic immutability (append-only): NEVER overwrite or purge an existing vault file!
      if (rec.legalHold && (rec.vaultFileId || rec.manifestSha256)) {
        return res.status(409).json({
          code: "LEGAL_HOLD_ACTIVE",
          error:
            "Esta gravação está em retenção legal de segurança (SOS acionado) e não pode ser sobrescrita.",
        });
      }
      if (rec.vaultFileId) {
        return res.status(409).json({
          code: "RECORDING_IMMUTABLE",
          error:
            "Esta gravação já possui cópia imutável no cofre de emergência. Inicie um novo registro para enviar outra mídia.",
        });
      }
      const uploadWindowCheck = checkRecordingTimeWindow({
        driverId,
        bookingId,
        settlement: resolved.settlement,
        storageMode: "emergency_vault",
        action: "upload",
        recStartedAtIso: rec.startedAtIso,
        nowMs: nowFn().getTime(),
      });
      if (!uploadWindowCheck.ok) {
        return res.status(409).json({
          code: uploadWindowCheck.code,
          error: uploadWindowCheck.error,
        });
      }

      const rawBase64 = String(req.body?.dataBase64 ?? "").trim();
      if (!rawBase64) {
        return res.status(400).json({ error: "Envie o arquivo de mídia em dataBase64." });
      }
      const cleanB64 = rawBase64.replace(/^data:[^;]+;base64,/i, "");
      const maxB64Chars = Math.ceil((MAX_SAFETY_RECORDING_BYTES * 4) / 3) + 128;
      if (cleanB64.length > maxB64Chars) {
        return res.status(413).json({
          error: "Gravação excede o limite máximo de 15 MB do cofre de emergência.",
        });
      }
      const buffer = Buffer.from(cleanB64, "base64");

      // RT-P1-6: Per-actor 24h upload quota (150 MB) prevents single-account disk exhaustion
      const actorQuotaId =
        resolved.actor.role === "passenger" ? resolved.actor.passengerId : driverId;
      const since24hIso = new Date(nowFn().getTime() - 24 * 3_600_000).toISOString();
      const used24h = multiplexer.sharedLedger.sumSafetyRecordingBytesSince(
        resolved.actor.role,
        actorQuotaId,
        since24hIso,
      );
      if (used24h + buffer.length > MAX_DAILY_VAULT_BYTES_PER_ACTOR) {
        return res.status(429).json({
          code: "DAILY_VAULT_QUOTA_EXCEEDED",
          error:
            "Cota diária de envio ao cofre de emergência (150 MB / 24h) atingida. Salve no aparelho ou envie ao seu Google Drive.",
        });
      }

      try {
        const stored = safetyVault.storeRecording({
          buffer,
          bookingId,
          recordingId,
          recordedByRole: rec.recordedByRole,
          mediaKind: rec.mediaKind,
        });

        const nowMs = nowFn().getTime();
        const nowIso = new Date(nowMs).toISOString();
        const expiresAtIso = new Date(nowMs + SAFETY_VAULT_DEFAULT_TTL_MS).toISOString();
        const durationSec = Number.isFinite(Number(req.body?.durationSec))
          ? Math.max(0, Math.round(Number(req.body.durationSec)))
          : rec.durationSec;

        // Inherit legal hold automatically if booking already had SOS triggered
        const tracking = multiplexer.sharedLedger.getBookingTracking(driverId, bookingId);
        const autoLegalHold = Boolean(tracking?.sosTriggeredAtIso) || rec.legalHold;

        const updated = multiplexer.sharedLedger.updateSafetyRecording({
          recordingId,
          mimeType: stored.mimeType,
          status: "UPLOADED_VAULT",
          storageMode: "emergency_vault",
          durationSec,
          byteSize: stored.byteSize,
          manifestSha256: stored.sha256,
          vaultFileId: stored.vaultFileId,
          legalHold: autoLegalHold,
          endedAtIso: rec.endedAtIso ?? nowIso,
          expiresAtIso,
          nowIso,
        });

        pushBookingTrackingUpdate(driverId, bookingId);
        return res.status(201).json({
          ok: true,
          recording: updated ? sanitizeRecordingForOwner(updated) : null,
        });
      } catch (err) {
        if (err instanceof SafetyRecordingValidationError) {
          return res.status(err.statusCode).json({ error: err.message });
        }
        return res.status(400).json({
          error: err instanceof Error ? err.message : "Erro ao salvar gravação no cofre.",
        });
      }
    },
  );

  // Upload safety recording to owner's OWN Google Drive (drive.file scope -> folder "OpenRide Seguranca")
  router.post(
    "/api/bookings/:driverId/:bookingId/recordings/:recordingId/upload-drive",
    async (req, res) => {
      if (!googleOAuth) {
        return res.status(503).json({
          code: "GOOGLE_OAUTH_DISABLED",
          error: "Integração Google OAuth/Drive não está configurada neste servidor.",
        });
      }

      const rateKey = `rec-drive:${getClientIp(req)}`;
      const rate = chatRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitos envios ao Google Drive em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }
      chatRateLimiter.recordFailure(rateKey);

      const driverId = String(req.params.driverId ?? "").trim();
      const bookingId = String(req.params.bookingId ?? "").trim();
      const recordingId = String(req.params.recordingId ?? "").trim();
      const resolved = resolveBookingAndActor(req, driverId, bookingId);
      if (!resolved.ok) return res.status(resolved.status).json({ error: resolved.error });

      const rec = multiplexer.sharedLedger.getSafetyRecording(recordingId);
      if (!rec || rec.driverId !== driverId || rec.bookingId !== bookingId) {
        return res.status(404).json({ error: "Registro de gravação não encontrado." });
      }
      if (rec.recordedByRole !== resolved.actor.role) {
        return res.status(403).json({
          error: "Isolamento de segurança: você só pode enviar suas próprias gravações ao Google Drive.",
        });
      }
      if (rec.status === "PURGED") {
        return res.status(409).json({
          code: "RECORDING_ALREADY_PURGED",
          error: "Esta gravação já foi expurgada e não pode ser enviada ao Google Drive.",
        });
      }

      // Resolve owner's stored Drive refresh token
      const driveCfg =
        resolved.actor.role === "passenger"
          ? auth.getPassengerGoogleDriveConfig(resolved.actor.passengerId)
          : auth.getDriverGoogleDriveConfig(driverId);

      if (!driveCfg.connected || !driveCfg.refreshToken) {
        const connectRole =
          resolved.actor.role === "passenger" ? "passenger_drive" : "driver_drive";
        return res.status(409).json({
          code: "GOOGLE_DRIVE_NOT_CONNECTED",
          error:
            "Conecte primeiro seu Google Drive (permissão exclusiva para a pasta OpenRide Segurança) antes de enviar gravações.",
          connectUrl: `/api/auth/google/start?role=${connectRole}`,
        });
      }

      // Obtain media bytes: either from request body `dataBase64` OR from owner's existing vault copy
      let mediaBuffer: Buffer | null = null;
      let verifiedMime = rec.mimeType;
      const rawBase64 = typeof req.body?.dataBase64 === "string" ? req.body.dataBase64.trim() : "";
      if (rawBase64 && rec.legalHold && (rec.vaultFileId || rec.manifestSha256)) {
        return res.status(409).json({
          code: "LEGAL_HOLD_ACTIVE",
          error:
            "Gravação em retenção legal (SOS): não é permitido enviar payload substituto. Exporte apenas a cópia já selada no cofre.",
        });
      }
      if (rawBase64) {
        const driveUploadWindow = checkRecordingTimeWindow({
          driverId,
          bookingId,
          settlement: resolved.settlement,
          storageMode: "google_drive",
          action: "upload",
          recStartedAtIso: rec.startedAtIso,
          nowMs: nowFn().getTime(),
        });
        if (!driveUploadWindow.ok) {
          return res.status(409).json({
            code: driveUploadWindow.code,
            error: driveUploadWindow.error,
          });
        }
        const cleanB64 = rawBase64.replace(/^data:[^;]+;base64,/i, "");
        const maxB64Chars = Math.ceil((MAX_SAFETY_RECORDING_BYTES * 4) / 3) + 128;
        if (cleanB64.length > maxB64Chars) {
          return res.status(413).json({
            error: "Arquivo excede o limite de 15 MB por envio ao Google Drive.",
          });
        }
        mediaBuffer = Buffer.from(cleanB64, "base64");
        const detected = detectAllowedSafetyMediaMimeType(mediaBuffer, rec.mediaKind);
        if (!detected) {
          return res.status(415).json({
            error: "Formato de mídia inválido. Envie apenas áudio ou vídeo válido (WebM, MP4/M4A, Ogg, WAV ou MP3).",
          });
        }
        verifiedMime = detected;
      } else if (rec.vaultFileId) {
        mediaBuffer = safetyVault.readRecording({
          vaultFileId: rec.vaultFileId,
          bookingId,
          recordingId,
          recordedByRole: rec.recordedByRole,
        });
        if (mediaBuffer && mediaBuffer.length > 0) {
          verifiedMime =
            detectAllowedSafetyMediaMimeType(mediaBuffer, rec.mediaKind) ??
            normalizeSafeMediaMimeType(rec.mimeType) ??
            "application/octet-stream";
        }
      }
      verifiedMime = normalizeSafeMediaMimeType(verifiedMime) ?? "application/octet-stream";

      if (!mediaBuffer || mediaBuffer.length === 0) {
        return res.status(400).json({
          error: "Envie a mídia em dataBase64 ou faça upload para o cofre antes de enviar ao Google Drive.",
        });
      }

      try {
        const tokenRes = await refreshGoogleAccessToken({
          cfg: googleOAuth,
          refreshToken: driveCfg.refreshToken,
          fetchImpl: googleOAuthFetchImpl,
        });

        let folderId = driveCfg.folderId;
        if (!folderId) {
          folderId = await ensureOpenRideDriveFolder({
            accessToken: tokenRes.accessToken,
            fetchImpl: googleOAuthFetchImpl,
          });
          if (resolved.actor.role === "passenger") {
            auth.setPassengerGoogleDriveTokens(resolved.actor.passengerId, {
              folderId,
              nowIso: nowFn().toISOString(),
            });
          } else {
            auth.setDriverGoogleDriveTokens(driverId, {
              folderId,
              nowIso: nowFn().toISOString(),
            });
          }
        }

        const sha256 = crypto.createHash("sha256").update(mediaBuffer).digest("hex");
        const ext = extensionForMime(verifiedMime);
        const stamp = nowFn().toISOString().replace(/[:.]/g, "-").slice(0, 19);
        const fileName = `OpenRide_${bookingId}_${rec.recordedByRole}_${stamp}.${ext}`;
        const uploaded = await uploadSafetyRecordingToGoogleDrive({
          accessToken: tokenRes.accessToken,
          folderId,
          fileName,
          mimeType: verifiedMime,
          content: mediaBuffer,
          description: `OpenRide Safety Recording | bookingId=${bookingId} | role=${rec.recordedByRole} | sha256=${sha256}`,
          fetchImpl: googleOAuthFetchImpl,
        });

        const nowIso = nowFn().toISOString();
        const durationSec = Number.isFinite(Number(req.body?.durationSec))
          ? Math.max(0, Math.round(Number(req.body.durationSec)))
          : rec.durationSec;

        const updated = multiplexer.sharedLedger.updateSafetyRecording({
          recordingId,
          mimeType: verifiedMime,
          status: "UPLOADED_DRIVE",
          storageMode: "google_drive",
          durationSec,
          byteSize: mediaBuffer.length,
          manifestSha256: rec.legalHold && rec.manifestSha256 ? rec.manifestSha256 : sha256,
          driveFileId: uploaded.fileId,
          driveWebUrl: uploaded.webViewLink,
          endedAtIso: rec.endedAtIso ?? nowIso,
          nowIso,
        });

        pushBookingTrackingUpdate(driverId, bookingId);
        return res.status(201).json({
          ok: true,
          driveFileId: uploaded.fileId,
          driveWebUrl: uploaded.webViewLink,
          recording: updated ? sanitizeRecordingForOwner(updated) : null,
        });
      } catch (err) {
        return res.status(502).json({
          error:
            err instanceof Error
              ? `Falha ao enviar para o Google Drive: ${err.message}`
              : "Falha ao enviar gravação para o Google Drive.",
        });
      }
    },
  );

  // List owner's own recordings + bilateral transparency status (NEVER exposes other party's files!)
  router.get("/api/bookings/:driverId/:bookingId/recordings", (req, res) => {
    const driverId = String(req.params.driverId ?? "").trim();
    const bookingId = String(req.params.bookingId ?? "").trim();
    const resolved = resolveBookingAndActor(req, driverId, bookingId);
    if (!resolved.ok) return res.status(resolved.status).json({ error: resolved.error });

    const all = multiplexer.sharedLedger.listSafetyRecordingsForBooking(driverId, bookingId);
    const ownRecordings = all
      .filter((r) => r.recordedByRole === resolved.actor.role)
      .map(sanitizeRecordingForOwner);
    const driveConnected =
      resolved.actor.role === "passenger"
        ? auth.getPassengerGoogleDriveConfig(resolved.actor.passengerId).connected
        : auth.getDriverGoogleDriveConfig(driverId).connected;

    return res.json({
      ok: true,
      role: resolved.actor.role,
      googleDriveConnected: driveConnected,
      googleOAuthEnabled: Boolean(googleOAuth),
      recordingStatus: summarizeBookingRecordingStatus(all),
      recordings: ownRecordings,
    });
  });

  // Owner-only download from encrypted 7-day vault
  router.get("/api/bookings/:driverId/:bookingId/recordings/:recordingId/download", (req, res) => {
    const driverId = String(req.params.driverId ?? "").trim();
    const bookingId = String(req.params.bookingId ?? "").trim();
    const recordingId = String(req.params.recordingId ?? "").trim();
    const resolved = resolveBookingAndActor(req, driverId, bookingId);
    if (!resolved.ok) return res.status(resolved.status).json({ error: resolved.error });

    const rec = multiplexer.sharedLedger.getSafetyRecording(recordingId);
    if (!rec || rec.driverId !== driverId || rec.bookingId !== bookingId) {
      return res.status(404).json({ error: "Gravação não encontrada." });
    }
    if (rec.recordedByRole !== resolved.actor.role) {
      return res.status(403).json({
        error: "Acesso bloqueado: você não pode baixar gravações feitas pela outra parte.",
      });
    }
    if (!rec.vaultFileId) {
      return res.status(404).json({
        error: "Esta gravação não possui cópia armazenada no cofre temporário (está apenas no seu dispositivo ou Google Drive).",
      });
    }

    const buf = safetyVault.readRecording({
      vaultFileId: rec.vaultFileId,
      bookingId,
      recordingId,
      recordedByRole: rec.recordedByRole,
    });
    if (!buf) {
      return res.status(404).json({ error: "Arquivo criptografado já expurgado ou indisponível." });
    }

    const safeMime =
      normalizeSafeMediaMimeType(rec.mimeType) ??
      detectAllowedSafetyMediaMimeType(buf, rec.mediaKind) ??
      "application/octet-stream";
    const ext = extensionForMime(safeMime);
    res.setHeader("Content-Type", safeMime);
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="openride-${recordingId}.${ext}"`,
    );
    res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "private, no-store");
    return res.send(buf);
  });

  // Owner-only immediate LGPD deletion (blocked if SOS legalHold is active)
  router.delete("/api/bookings/:driverId/:bookingId/recordings/:recordingId", (req, res) => {
    const driverId = String(req.params.driverId ?? "").trim();
    const bookingId = String(req.params.bookingId ?? "").trim();
    const recordingId = String(req.params.recordingId ?? "").trim();
    const resolved = resolveBookingAndActor(req, driverId, bookingId);
    if (!resolved.ok) return res.status(resolved.status).json({ error: resolved.error });

    const delRateKey = `rec-del:${resolved.actor.role}:${resolved.actor.role === "driver" ? driverId : resolved.actor.passengerId}`;
    const delRate = chatRateLimiter.check(delRateKey);
    if (!delRate.allowed) {
      res.setHeader("Retry-After", String(delRate.retryAfterSeconds));
      return res.status(429).json({
        error: `Muitas exclusões de gravação em sequência. Aguarde ${delRate.retryAfterSeconds}s.`,
      });
    }
    chatRateLimiter.recordFailure(delRateKey);

    const rec = multiplexer.sharedLedger.getSafetyRecording(recordingId);
    if (!rec || rec.driverId !== driverId || rec.bookingId !== bookingId) {
      return res.status(404).json({ error: "Gravação não encontrada." });
    }
    if (rec.recordedByRole !== resolved.actor.role) {
      return res.status(403).json({
        error: "Acesso bloqueado: você só pode excluir suas próprias gravações.",
      });
    }
    if (rec.legalHold) {
      return res.status(409).json({
        code: "LEGAL_HOLD_ACTIVE",
        error:
          "Esta gravação está em retenção legal de segurança (SOS acionado) e não pode ser excluída durante a apuração.",
      });
    }

    let purgedFile = false;
    if (rec.vaultFileId) {
      purgedFile = safetyVault.purgeRecording(rec.vaultFileId);
    }
    const nowIso = nowFn().toISOString();
    multiplexer.sharedLedger.updateSafetyRecording({
      recordingId,
      status: "PURGED",
      vaultFileId: null,
      purgedAtIso: nowIso,
      nowIso,
    });
    pushBookingTrackingUpdate(driverId, bookingId);
    return res.json({ ok: true, recordingId, purgedVaultFile: purgedFile });
  });

  // Google Drive disconnect endpoints (passenger & driver) — P3: best-effort OAuth token revocation
  router.post("/api/passenger/drive/disconnect", (req, res) => {
    const pax = resolveSessionPassenger(req);
    if (!pax) {
      return res.status(401).json({ error: "Faça login como passageiro." });
    }
    const prev = auth.getPassengerGoogleDriveConfig(pax.passengerId);
    auth.disconnectPassengerGoogleDrive(pax.passengerId);
    if (prev.refreshToken) {
      void revokeGoogleTokenBestEffort(prev.refreshToken, googleOAuthFetchImpl);
    }
    return res.json({ ok: true, googleDriveConnected: false });
  });

  router.post("/api/me/drive/disconnect", requireOwnDriverSession, (req, res) => {
    const drv = resolveSessionDriver(req)!;
    const prev = auth.getDriverGoogleDriveConfig(drv.driverId);
    auth.disconnectDriverGoogleDrive(drv.driverId);
    if (prev.refreshToken) {
      void revokeGoogleTokenBestEffort(prev.refreshToken, googleOAuthFetchImpl);
    }
    return res.json({ ok: true, googleDriveConnected: false });
  });

  return router;
}
