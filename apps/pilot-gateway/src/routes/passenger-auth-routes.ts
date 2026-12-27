import express from "express";
import { rateLimit } from "express-rate-limit";
import { formatPassengerEmailVerificationEmail, formatPasswordResetEmail, normalizeEmailAddress } from "../email-alerts.js";
import { CURRENT_TERMS_VERSION, buildClearPassengerSessionCookieHeader, buildPassengerSessionCookieHeader } from "../driver-auth.js";
import { buildPassengerReputationSummary } from "../passenger-reputation.js";
import crypto from "node:crypto";
import { getClientIp } from "../gateway-helpers.js";
import { type GatewayRouteContext } from "./gateway-context.js";

export function createPassengerAuthRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const accountEraseRateLimit = rateLimit({
    windowMs: 60_000,
    limit: 20,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    validate: { xForwardedForHeader: false },
    message: { error: "Muitas tentativas de exclusão em sequência. Aguarde um minuto." },
  });
  const {
    auth,
    buildBookingTrackingSnapshot,
    carpoolStore,
    drivers,
    emailAlertNotifier,
    emailLoginRateLimiter,
    emailResetRateLimiter,
    enrichOpenRequestWithDispatchSummary,
    executeSafeCancellation,
    forgotIpRateLimiter,
    forgotPasswordRateLimiter,
    getPublicBaseUrl,
    googleOAuth,
    legalOperatorName,
    liveNotifications,
    multiplexer,
    nowFn,
    openRideBoard,
    passengerAuthRateLimiter,
    paxLoginIpRateLimiter,
    pushDriverAlert,
    recommendations,
    requirePassengerAuth,
    resolveSessionPassenger,
    rideChat,
    safetyVault,
  } = ctx;

  const getPassengerReputation = (passengerId: string) =>
    buildPassengerReputationSummary({
      passengerId,
      auth,
      openRideBoard,
      sharedLedger: multiplexer.sharedLedger,
      carpoolStore,
      recommendations,
    });

  router.post("/api/passenger/auth/register", async (req, res) => {
      const rateKey = `paxreg:${getClientIp(req)}`;
      const rate = passengerAuthRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de cadastro. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }
      passengerAuthRateLimiter.recordFailure(rateKey);

      if (req.body?.termsAccepted !== true) {
        return res.status(400).json({
          code: "TERMS_NOT_ACCEPTED",
          error: "É obrigatório concordar com os Termos de Uso e Privacidade para criar sua conta.",
        });
      }

      const email = normalizeEmailAddress(String(req.body?.email ?? ""));
      if (!email) {
        return res.status(400).json({ error: "Informe um endereço de e-mail válido." });
      }
      const password = String(req.body?.password ?? "");
      const displayName = String(req.body?.displayName ?? "").trim();
      const nowMs = nowFn().getTime();
      const created = auth.createPassengerAccount(
        {
          email,
          password,
          displayName,
          termsVersion: CURRENT_TERMS_VERSION,
          termsAcceptedAtIso: new Date(nowMs).toISOString(),
          autoVerify: false,
        },
        nowMs,
      );
      if (!created.ok) {
        return res.status(created.status).json({ error: created.error });
      }

      const emailDeliveryConfigured = emailAlertNotifier.providerName !== "disabled";
      const verifyUrl = `${getPublicBaseUrl(req)}/api/passenger/auth/verify-email?token=${encodeURIComponent(created.verificationToken)}`;
      if (emailDeliveryConfigured) {
        const mail = formatPassengerEmailVerificationEmail({
          displayName: created.passenger.displayName,
          verifyUrl,
        });
        void emailAlertNotifier
          .sendEmailAlert({
            toEmail: created.passenger.email,
            subject: mail.subject,
            text: mail.text,
            html: mail.html,
            priority: "critical",
          })
          .catch(() => {});
      }

      return res.status(201).json({
        ok: true,
        passenger: created.passenger,
        emailVerificationRequired: true,
        emailDeliveryConfigured,
        message: emailDeliveryConfigured
          ? "Conta criada! Enviamos um link de confirmação para o seu e-mail. Confirme para entrar e solicitar viagens."
          : "Conta criada! O servidor de e-mail ainda não está configurado para envio automático.",
      });
    });

  const handlePassengerEmailVerifyPost = (
      rawToken: string,
      req: express.Request,
      res: express.Response,
    ) => {
      const nowMs = nowFn().getTime();
      const result = auth.verifyPassengerEmailToken(rawToken, nowMs);
      if (!result.ok) {
        return res.status(400).json({ error: result.error });
      }
      // RT-P2-4: Never silently overwrite an active session belonging to a DIFFERENT passenger!
      const existingPax = resolveSessionPassenger(req);
      const sessionPreserved = Boolean(
        existingPax && existingPax.passengerId !== result.passenger.passengerId,
      );
      if (!sessionPreserved) {
        const session = auth.createPassengerSession(result.passenger.passengerId, true, nowMs);
        const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
        res.setHeader(
          "Set-Cookie",
          buildPassengerSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
        );
      }
      const rep = getPassengerReputation(result.passenger.passengerId);
      return res.json({
        ok: true,
        emailVerified: true,
        sessionPreserved,
        passenger: result.passenger,
        requestedRidesCount: rep.totalRequestedRides,
        googleDriveConnected: rep.googleDriveConnected,
        profileStats: rep,
        anonymousRecommendations: rep.anonymousRecommendations,
        message: sessionPreserved
          ? "E-mail confirmado! Outra conta já está conectada neste navegador — saia dela se quiser entrar nesta conta."
          : "E-mail confirmado com sucesso! Sua conta está ativa.",
      });
    };

  // RT-P2-4: Non-mutating GET redirect only (eliminates Login CSRF & prevents email link scanners from burning tokens!)
  router.get("/api/passenger/auth/verify-email", (req, res) => {
      const rateKey = `paxverify:${getClientIp(req)}`;
      const rate = passengerAuthRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).send("Muitas tentativas de confirmação. Tente novamente mais tarde.");
      }
      passengerAuthRateLimiter.recordFailure(rateKey);
      const token = String(req.query.token ?? "").trim();
      if (!token || token.length < 16) {
        return res.status(400).send("Token de confirmação inválido ou ausente.");
      }
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      return res.redirect(302, `/book?verifyEmailToken=${encodeURIComponent(token)}`);
    });

  router.post("/api/passenger/auth/verify-email", (req, res) => {
      const rateKey = `paxverify:${getClientIp(req)}`;
      const rate = passengerAuthRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de confirmação. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }
      passengerAuthRateLimiter.recordFailure(rateKey);
      const token = String(req.body?.token ?? "").trim();
      return handlePassengerEmailVerifyPost(token, req, res);
    });

  router.post("/api/passenger/auth/login", (req, res) => {
      const email = String(req.body?.email ?? "");
      const normEmailLower = email.trim().toLowerCase();
      const password = String(req.body?.password ?? "");
      const rememberMe = req.body?.rememberMe !== false;
      const ip = getClientIp(req);
      const ipKey = `paxloginip:${ip}`;
      const ipRate = paxLoginIpRateLimiter.check(ipKey);
      if (!ipRate.allowed) {
        res.setHeader("Retry-After", String(ipRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de login deste endereço. Aguarde ${Math.ceil(ipRate.retryAfterSeconds / 60)} min.`,
        });
      }
      // RT-P2-8: IP-independent per-email login bucket against distributed brute-force
      const emailBucketKey = `paxloginemail:${normEmailLower || "empty"}`;
      const emailRate = emailLoginRateLimiter.check(emailBucketKey);
      if (!emailRate.allowed) {
        res.setHeader("Retry-After", String(emailRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas inválidas para esta conta. Aguarde ${Math.ceil(emailRate.retryAfterSeconds / 60)} min.`,
        });
      }
      const rateKey = `paxlogin:${ip}:${normEmailLower}`;
      const rate = passengerAuthRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas inválidas. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
        });
      }

      if (password.length > 128) {
        passengerAuthRateLimiter.recordFailure(rateKey);
        paxLoginIpRateLimiter.recordFailure(ipKey);
        emailLoginRateLimiter.recordFailure(emailBucketKey);
        return res.status(401).json({ error: "E-mail ou senha inválidos." });
      }

      const pax = auth.authenticatePassenger(email, password);
      if (!pax) {
        passengerAuthRateLimiter.recordFailure(rateKey);
        paxLoginIpRateLimiter.recordFailure(ipKey);
        emailLoginRateLimiter.recordFailure(emailBucketKey);
        return res.status(401).json({ error: "E-mail ou senha inválidos." });
      }
      if (!pax.emailVerified) {
        return res.status(403).json({
          code: "EMAIL_NOT_VERIFIED",
          error: "Seu e-mail ainda não foi confirmado. Clique no link enviado para a sua caixa de entrada.",
        });
      }

      passengerAuthRateLimiter.reset(rateKey);
      emailLoginRateLimiter.reset(emailBucketKey);
      const session = auth.createPassengerSession(pax.passengerId, rememberMe, nowFn().getTime());
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      res.setHeader(
        "Set-Cookie",
        buildPassengerSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
      );
      const rep = getPassengerReputation(pax.passengerId);
      return res.json({
        ok: true,
        passenger: pax,
        requestedRidesCount: rep.totalRequestedRides,
        googleDriveConnected: rep.googleDriveConnected,
        profileStats: rep,
        anonymousRecommendations: rep.anonymousRecommendations,
      });
    });

  router.post("/api/passenger/auth/resend-verification", async (req, res) => {
      const ip = getClientIp(req);
      const rawEmail = String(req.body?.email ?? "").trim();
      const normEmail = normalizeEmailAddress(rawEmail);
      const ipRate = forgotIpRateLimiter.check(`paxresendip:${ip}`);
      if (!ipRate.allowed) {
        res.setHeader("Retry-After", String(ipRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas solicitações de reenvio. Aguarde ${Math.ceil(ipRate.retryAfterSeconds / 60)} min.`,
        });
      }
      forgotIpRateLimiter.recordFailure(`paxresendip:${ip}`);

      const rateKey = `paxresend:${ip}:${normEmail ?? "invalid"}`;
      const rate = forgotPasswordRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min antes de reenviar o link.`,
        });
      }
      forgotPasswordRateLimiter.recordFailure(rateKey);
      if (normEmail) {
        const emailBucket = `paxresendemail:${normEmail}`;
        const emailRate = emailResetRateLimiter.check(emailBucket);
        if (!emailRate.allowed) {
          res.setHeader("Retry-After", String(emailRate.retryAfterSeconds));
          return res.status(429).json({
            error: `Aguarde ${Math.ceil(emailRate.retryAfterSeconds / 60)} min antes de reenviar o link para este e-mail.`,
          });
        }
        emailResetRateLimiter.recordFailure(emailBucket);
      }

      if (!normEmail) {
        return res.status(400).json({ error: "Informe um e-mail válido." });
      }
      const emailDeliveryConfigured = emailAlertNotifier.providerName !== "disabled";
      const reissued = auth.reissuePassengerEmailVerificationToken(normEmail, nowFn().getTime());
      if (reissued.ok && emailDeliveryConfigured) {
        const verifyUrl = `${getPublicBaseUrl(req)}/api/passenger/auth/verify-email?token=${encodeURIComponent(reissued.verificationToken)}`;
        const mail = formatPassengerEmailVerificationEmail({
          displayName: reissued.passenger.displayName,
          verifyUrl,
        });
        void emailAlertNotifier
          .sendEmailAlert({
            toEmail: reissued.passenger.email,
            subject: mail.subject,
            text: mail.text,
            html: mail.html,
            priority: "critical",
          })
          .catch(() => {});
      }
      return res.json({
        ok: true,
        emailDeliveryConfigured,
        message: emailDeliveryConfigured
          ? "Se existir uma conta pendente de confirmação com este e-mail, reenviamos um novo link agora."
          : "O envio automático de e-mail não está configurado neste servidor no momento.",
      });
    });

  router.post("/api/passenger/auth/forgot-password", async (req, res) => {
      const ip = getClientIp(req);
      const rawEmail = String(req.body?.email ?? "").trim();
      const normEmail = normalizeEmailAddress(rawEmail);
      const ipRate = forgotIpRateLimiter.check(`paxforgotip:${ip}`);
      if (!ipRate.allowed) {
        res.setHeader("Retry-After", String(ipRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas solicitações de redefinição. Aguarde ${Math.ceil(ipRate.retryAfterSeconds / 60)} min.`,
        });
      }
      forgotIpRateLimiter.recordFailure(`paxforgotip:${ip}`);

      const rateKey = `paxforgot:${ip}:${normEmail ?? "invalid"}`;
      const rate = forgotPasswordRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas solicitações de redefinição. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
        });
      }
      forgotPasswordRateLimiter.recordFailure(rateKey);
      if (normEmail) {
        const emailBucket = `paxforgotemail:${normEmail}`;
        const emailRate = emailResetRateLimiter.check(emailBucket);
        if (!emailRate.allowed) {
          res.setHeader("Retry-After", String(emailRate.retryAfterSeconds));
          return res.status(429).json({
            error: `Muitas solicitações de redefinição para este e-mail. Aguarde ${Math.ceil(emailRate.retryAfterSeconds / 60)} min.`,
          });
        }
        emailResetRateLimiter.recordFailure(emailBucket);
      }

      if (!normEmail) {
        return res.status(400).json({ error: "Informe um e-mail válido." });
      }
      const emailDeliveryConfigured = emailAlertNotifier.providerName !== "disabled";
      const resetData = auth.createPassengerPasswordResetToken(normEmail, 30, nowFn().getTime());
      if (resetData && emailDeliveryConfigured) {
        const resetUrl = `${getPublicBaseUrl(req)}/book?paxResetToken=${encodeURIComponent(resetData.rawToken)}`;
        const mail = formatPasswordResetEmail({
          displayName: resetData.displayName,
          resetUrl,
          expiresMinutes: 30,
        });
        void emailAlertNotifier
          .sendEmailAlert({
            toEmail: resetData.email,
            subject: mail.subject,
            text: mail.text,
            html: mail.html,
            priority: "critical",
          })
          .catch(() => {});
      }
      return res.json({
        ok: true,
        emailDeliveryConfigured,
        message: emailDeliveryConfigured
          ? "Se existir uma conta de passageiro com este e-mail, enviamos um link para criar uma nova senha."
          : "O envio automático de e-mail não está configurado neste servidor no momento.",
      });
    });

  router.post("/api/passenger/auth/reset-password", (req, res) => {
      const rateKey = `paxreset:${getClientIp(req)}`;
      const rate = forgotPasswordRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de redefinição. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
        });
      }
      const token = String(req.body?.token ?? "").trim();
      const newPassword = String(req.body?.newPassword ?? "");
      const consumed = auth.consumePassengerPasswordResetToken(token, newPassword, nowFn().getTime());
      if (!consumed.ok) {
        forgotPasswordRateLimiter.recordFailure(rateKey);
        return res.status(400).json({ error: consumed.error });
      }
      forgotPasswordRateLimiter.reset(rateKey);
      return res.json({
        ok: true,
        message: "Senha da conta de passageiro atualizada! Agora você já pode entrar com a nova senha.",
      });
    });

  router.post("/api/passenger/auth/logout", (req, res) => {
      auth.revokePassengerSessionFromCookieHeader(req.headers.cookie);
      res.setHeader("Set-Cookie", buildClearPassengerSessionCookieHeader());
      return res.json({ ok: true });
    });

  router.get("/api/passenger/auth/me", (req, res) => {
      const pax = resolveSessionPassenger(req);
      if (!pax) {
        return res.json({
          authenticated: false,
          requirePassengerAuth,
          googleOAuthEnabled: Boolean(googleOAuth),
        });
      }
      const rep = getPassengerReputation(pax.passengerId);
      return res.json({
        authenticated: true,
        requirePassengerAuth,
        googleOAuthEnabled: Boolean(googleOAuth),
        passenger: pax,
        requestedRidesCount: rep.totalRequestedRides,
        googleDriveConnected: rep.googleDriveConnected,
        profileStats: rep,
        anonymousRecommendations: rep.anonymousRecommendations,
      });
    });

  router.get("/api/passenger/rides", (req, res) => {
      const pax = resolveSessionPassenger(req);
      if (!pax) {
        return res.status(401).json({
          code: "PASSENGER_AUTH_REQUIRED",
          error: "Faça login como passageiro para ver suas corridas e agendamentos.",
        });
      }
      res.setHeader("Cache-Control", "no-store");
      const settlements = multiplexer.sharedLedger.listPassengerSettlements(pax.passengerId, 50);
      const bookings = settlements.map((s) => {
        const tracking = buildBookingTrackingSnapshot(s.driverId, s.bookingId, {
          includePrivateSecrets: true,
        });
        return {
          bookingId: s.bookingId,
          driverId: s.driverId,
          rideStatus: s.rideStatus,
          paymentMethod: s.paymentMethod,
          paymentStatus: s.paymentStatus,
          grossFareCents: s.grossFareCents,
          bookedAtIso: s.bookedAtIso,
          startedAtIso: s.startedAtIso,
          completedAtIso: s.completedAtIso,
          cancelledAtIso: s.cancelledAtIso,
          cancelReason: s.cancelReason,
          tracking,
        };
      });
      const openRequests = openRideBoard
        .listRequestsByPassenger(pax.passengerId, 30)
        .map((r) => enrichOpenRequestWithDispatchSummary(r));
      const carpoolBookings = carpoolStore.listByPassenger(pax.passengerId);
      const profileStats = getPassengerReputation(pax.passengerId);
      return res.json({
        ok: true,
        passenger: pax,
        profileStats,
        openRequests,
        bookings,
        carpoolBookings,
      });
    });

  router.get("/api/passenger/privacy/export", (req, res) => {
      const pax = resolveSessionPassenger(req);
      if (!pax) {
        return res.status(401).json({ error: "Faça login como passageiro para exportar seus dados." });
      }
      res.setHeader("Cache-Control", "no-store");
      const directBookings = multiplexer.sharedLedger
        .listPassengerSettlements(pax.passengerId, 500)
        .map((s) => ({ ...s, cancelTokenHash: undefined }));
      const safetyRecordings = multiplexer.sharedLedger
        .listSafetyRecordingsByPassenger(pax.passengerId, 500)
        .map((r) => ({ ...r, vaultFileId: r.vaultFileId ? "[encrypted-vault]" : undefined }));
      const payload = {
        exportedAtIso: nowFn().toISOString(),
        termsVersion: CURRENT_TERMS_VERSION,
        legalOperatorName,
        account: auth.getPassengerPrivacyRecord(pax.passengerId) ?? null,
        openRideRequests: openRideBoard.listRequestsByPassenger(pax.passengerId),
        directBookings,
        carpoolBookings: carpoolStore.listByPassenger(pax.passengerId),
        safetyRecordings,
        chatMessages: rideChat.listByPassenger(pax.passengerId),
        recommendations: recommendations.listByPassengerForExport(pax.passengerId),
        a2aTokens: auth.listPassengerA2aTokens(pax.passengerId),
      };
      if (req.query.download === "1") {
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="openride-lgpd-passenger-${pax.passengerId}.json"`,
        );
      }
      return res.json(payload);
    });

  router.get("/api/passenger/a2a-tokens", (req, res) => {
      const pax = resolveSessionPassenger(req);
      if (!pax) {
        return res.status(401).json({ error: "Faça login como passageiro para gerenciar tokens A2A." });
      }
      res.setHeader("Cache-Control", "no-store");
      return res.json({
        ok: true,
        hubDiscoveryUrl: `${getPublicBaseUrl(req)}/.well-known/agent-card.json`,
        directoryUrl: `${getPublicBaseUrl(req)}/api/directory/discover`,
        tokens: auth.listPassengerA2aTokens(pax.passengerId),
      });
    });

  router.post("/api/passenger/a2a-tokens", (req, res) => {
      const pax = resolveSessionPassenger(req);
      if (!pax) {
        return res.status(401).json({ error: "Faça login como passageiro para gerar um token A2A." });
      }
      res.setHeader("Cache-Control", "no-store");

      // RT-P1-4: Step-up authentication when browser session is older than 15 minutes
      const nowMs = nowFn().getTime();
      const sessionCreatedMs = pax.sessionCreatedAtIso ? Date.parse(pax.sessionCreatedAtIso) : Number.NaN;
      const isRecentSession =
        Number.isFinite(sessionCreatedMs) && nowMs - sessionCreatedMs <= 15 * 60_000;
      if (!isRecentSession) {
        const privacyRecord = auth.getPassengerPrivacyRecord(pax.passengerId);
        if (privacyRecord?.hasPasswordConfigured) {
          const currentPassword =
            typeof req.body?.currentPassword === "string" ? req.body.currentPassword : "";
          if (!currentPassword || !auth.verifyPassengerPassword(pax.passengerId, currentPassword)) {
            return res.status(403).json({
              code: "REAUTH_REQUIRED",
              error:
                "Por segurança, confirme sua senha atual (currentPassword) ou faça login novamente antes de gerar um novo token A2A.",
            });
          }
        } else {
          return res.status(403).json({
            code: "REAUTH_REQUIRED",
            error:
              "Por segurança, faça login novamente com o Google (últimos 15 minutos) antes de gerar um novo token A2A.",
          });
        }
      }

      const label = typeof req.body?.label === "string" ? req.body.label : "Meu Agente IA";
      const scopes = Array.isArray(req.body?.scopes)
        ? req.body.scopes.filter((x: unknown): x is string => typeof x === "string")
        : undefined;
      const ttlDays =
        req.body?.expiresInDays !== undefined ? Number(req.body.expiresInDays) : 90;
      const created = auth.createPassengerA2aToken({
        passengerId: pax.passengerId,
        label,
        scopes,
        ttlDays: Number.isFinite(ttlDays) ? ttlDays : 90,
        nowMs,
      });
      if (!created.ok) {
        const status =
          created.code === "UNVERIFIED" ? 403 : created.code === "MAX_TOKENS_REACHED" ? 409 : 404;
        return res.status(status).json({ code: created.code, error: created.error });
      }
      if (emailAlertNotifier.providerName !== "disabled" && pax.email) {
        void emailAlertNotifier
          .sendEmailAlert({
            toEmail: pax.email,
            subject: "[OpenRide Segurança] Novo token A2A pessoal gerado na sua conta",
            text:
              `Um novo token A2A pessoal foi criado na sua conta OpenRide.\n` +
              `Rótulo: ${created.token.label}\n` +
              `Prefixo: ${created.token.tokenPrefix}\n` +
              `Escopos: ${created.token.scopes.join(", ")}\n` +
              `Validade até: ${created.token.expiresAtIso}\n\n` +
              `Se você não reconhece esta ação, acesse ${getPublicBaseUrl(req)}/book, revogue o token e redefina sua senha imediatamente.`,
            priority: "critical",
          })
          .catch(() => {});
      }
      return res.status(201).json({
        ok: true,
        rawToken: created.rawToken,
        token: created.token,
        hubDiscoveryUrl: `${getPublicBaseUrl(req)}/.well-known/agent-card.json`,
        directoryUrl: `${getPublicBaseUrl(req)}/api/directory/discover`,
        notice:
          "Copie este token agora — por segurança (hash SHA-256), ele não poderá ser exibido novamente.",
      });
    });

  router.delete("/api/passenger/a2a-tokens/:tokenId", (req, res) => {
      const pax = resolveSessionPassenger(req);
      if (!pax) {
        return res.status(401).json({ error: "Faça login como passageiro para revogar tokens A2A." });
      }
      const tokenId = String(req.params.tokenId ?? "").trim();
      const revoked = auth.revokePassengerA2aToken(pax.passengerId, tokenId, nowFn().toISOString());
      if (!revoked) {
        return res.status(404).json({ error: "Token A2A não encontrado ou já revogado." });
      }
      return res.json({ ok: true, tokenId, revoked: true });
    });

  router.delete("/api/passenger/account", accountEraseRateLimit, async (req, res) => {
      const pax = resolveSessionPassenger(req);
      if (!pax) {
        return res.status(401).json({ error: "Faça login como passageiro para excluir sua conta." });
      }
      if (multiplexer.sharedLedger.hasActiveInProgressRideForPassenger(pax.passengerId)) {
        return res.status(409).json({
          code: "ACTIVE_RIDE_IN_PROGRESS",
          error:
            "Aguarde o encerramento ou cancelamento da corrida ativa (a caminho, no embarque ou em andamento) antes de excluir sua conta.",
        });
      }
      const rateKey = `paxdel:${pax.passengerId}`;
      const rate = passengerAuthRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas inválidas. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }

      const record = auth.getPassengerPrivacyRecord(pax.passengerId);
      if (!record) {
        return res.status(404).json({ error: "Conta de passageiro não encontrada." });
      }
      if (record.hasPasswordConfigured) {
        const password = typeof req.body?.password === "string" ? req.body.password : "";
        if (!auth.verifyPassengerPassword(pax.passengerId, password)) {
          passengerAuthRateLimiter.recordFailure(rateKey);
          return res.status(403).json({
            error: "Senha incorreta. Confirme sua senha atual para excluir a conta de passageiro.",
          });
        }
      } else {
        const confirm = String(req.body?.confirmText ?? "").trim().toUpperCase();
        if (confirm !== "EXCLUIR") {
          passengerAuthRateLimiter.recordFailure(rateKey);
          return res.status(400).json({
            error: 'Para contas Google sem senha, envie confirmText: "EXCLUIR" para confirmar a exclusão.',
          });
        }
      }
      passengerAuthRateLimiter.reset(rateKey);

      const nowIso = nowFn().toISOString();
      const boardPurge = openRideBoard.purgePassengerData(pax.passengerId, nowIso);
      const directSettlements = multiplexer.sharedLedger.listPassengerSettlements(pax.passengerId, 500);
      // Wave-29: Auto-cancel any remaining future CONFIRMED bookings and free driver slots cleanly before erasing account
      let cancelledFutureBookings = 0;
      for (const s of directSettlements) {
        if (s.rideStatus !== "CONFIRMED") continue;
        const drvSrv = drivers.get(s.driverId);
        let didCancel = false;
        if (drvSrv) {
          const cancelRes = await executeSafeCancellation({
            srv: drvSrv,
            bookingId: s.bookingId,
            actor: "passenger",
            reason: "passenger_account_deleted_lgpd",
            cancelledAtIso: nowIso,
          });
          didCancel = cancelRes.ok;
        } else {
          const began = multiplexer.sharedLedger.beginBookingCancellation({
            driverId: s.driverId,
            bookingId: s.bookingId,
            actor: "passenger",
            reason: "passenger_account_deleted_lgpd",
            policy: {
              freeGraceMinutesAfterBooking: 10,
              freeCancelMinHoursBeforePickup: 2,
              latePassengerRefundPercent: 100,
              driverCancelRefundPercent: 100,
            },
            cancelledAtIso: nowIso,
          });
          didCancel = began.ok;
        }
        if (didCancel) {
          cancelledFutureBookings += 1;
          pushDriverAlert({
            timestampIso: nowIso,
            agentId: s.driverId,
            phase: "booking_confirmed",
            summary: `Reserva futura ${s.bookingId} cancelada automaticamente (exclusão de conta LGPD pelo passageiro). Agenda liberada.`,
            data: { bookingId: s.bookingId, reason: "passenger_account_deleted_lgpd" },
          });
          void liveNotifications
            .publish({
              ownerType: "driver",
              ownerId: s.driverId,
              category: "ride_status",
              title: "🗓️ Reserva cancelada (agenda liberada)",
              body: `A reserva futura ${s.bookingId} foi cancelada automaticamente porque o passageiro encerrou sua conta (LGPD). O horário voltou a ficar livre.`,
              url: "/meu-painel",
              badge: "CANCELADA",
              pushTag: `cancel-lgpd-${s.bookingId}`,
              metadata: { bookingId: s.bookingId },
            })
            .catch(() => {});
        }
      }
      const uniqueBookingKeys = new Set<string>();
      let purgedPushSubs = 0;
      for (const bk of boardPurge.relatedBookings) {
        const k = `${bk.driverId}:${bk.bookingId}`;
        if (!uniqueBookingKeys.has(k)) {
          uniqueBookingKeys.add(k);
          purgedPushSubs += liveNotifications.purgeByBooking(bk.driverId, bk.bookingId).deletedSubs;
        }
      }
      for (const s of directSettlements) {
        const k = `${s.driverId}:${s.bookingId}`;
        if (!uniqueBookingKeys.has(k)) {
          uniqueBookingKeys.add(k);
          purgedPushSubs += liveNotifications.purgeByBooking(s.driverId, s.bookingId).deletedSubs;
        }
      }
      const purgedBreadcrumbs = multiplexer.sharedLedger.purgeRouteBreadcrumbsByPassenger(
        pax.passengerId,
      );
      const purgedSafety = multiplexer.sharedLedger.purgeSafetyRecordingsByPassenger(pax.passengerId);
      let purgedSafetyVaultFiles = 0;
      for (const vfId of purgedSafety.vaultFileIds) {
        if (safetyVault.purgeRecording(vfId)) {
          purgedSafetyVaultFiles += 1;
        }
      }
      const purgedLedger = multiplexer.sharedLedger.purgePassengerLedgerData(pax.passengerId, nowIso);
      const purgedChatMessages = rideChat.purgeByPassenger(pax.passengerId);
      const purgedRecommendations = recommendations.purgeByPassenger(pax.passengerId);
      const purgedCarpoolBookings = carpoolStore.purgePassengerBookings(pax.passengerId, nowIso);
      const purgedA2aTokens = auth.purgePassengerA2aTokens(pax.passengerId);
      auth.deletePassengerAccount(pax.passengerId);
      const verifiedZeroAccount = !auth.getPassengerPrivacyRecord(pax.passengerId);

      res.setHeader("Set-Cookie", buildClearPassengerSessionCookieHeader());
      const erasureId = `lgpd_pax_${crypto.randomBytes(8).toString("hex")}`;
      const subjectHash = crypto
        .createHash("sha256")
        .update(`erasure-pax:${pax.passengerId}`)
        .digest("hex");

      return res.json({
        ok: true,
        erasureReceipt: {
          erasureId,
          subjectHash,
          purgedRequests: boardPurge.purgedRequests,
          cancelledFutureBookings,
          scrubbedTrackingRows: purgedLedger.scrubbedTrackingRows,
          anonymizedSettlements: purgedLedger.anonymizedSettlements,
          anonymizedSlots: purgedLedger.anonymizedSlots,
          purgedMandates: purgedLedger.purgedMandates,
          purgedCarpoolBookings,
          purgedChatMessages,
          purgedRecommendations,
          purgedPushSubs,
          purgedBreadcrumbs,
          purgedSafetyRecordings: purgedSafety.deletedRows,
          purgedSafetyVaultFiles,
          purgedA2aTokens,
          verifiedZeroAccount,
          deletedAtIso: nowIso,
        },
      });
    });

  return router;
}
