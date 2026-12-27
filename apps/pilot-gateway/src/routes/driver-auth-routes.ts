import express from "express";
import {
  CURRENT_TERMS_VERSION,
  DriverRegisterInputSchema,
  GOOGLE_SIGNUP_COOKIE_NAME,
  GOOGLE_SIGNUP_TTL_SECONDS,
  OAUTH_STATE_COOKIE_NAME,
  buildClearGoogleSignupCookieHeader,
  buildClearOAuthStateCookieHeader,
  buildClearSessionCookieHeader,
  buildClearTrustedDeviceCookieHeader,
  buildGoogleSignupCookieHeader,
  buildOAuthStateCookieHeader,
  buildPassengerSessionCookieHeader,
  buildSessionCookieHeader,
  buildTrustedDeviceCookieHeader,
  formatMissingVehicleFieldsPtBr,
  normalizeBrazilLicensePlate,
  parseCookieHeader,
  signGoogleSignupToken,
  verifyGoogleSignupToken,
} from "../driver-auth.js";
import {
  DriverPolicySchema,
  TowTruckCapabilitiesSchema,
  aggregateRoleCompliance,
  assertNoPiiInAgentCardMetadata,
  generatePixBrCode,
  isRoleEnabled,
  resolveDefaultJobTitle,
} from "@openride/protocol";
import { sanitizeVehicleFeatures } from "../vehicle-catalog.js";
import path from "node:path";
import { saveDriverPolicyAtomic, type RunningDriverAgentServer } from "@openride/agents";
import { formatPasswordResetEmail, formatTwoFactorOtpEmail, normalizeEmailAddress } from "../email-alerts.js";
import crypto from "node:crypto";
import {
  GOOGLE_DRIVE_FILE_SCOPE,
  buildGoogleAuthUrl,
  createPkcePair,
  exchangeGoogleCodeForIdentity,
} from "../google-oauth.js";
import { AvatarValidationError, MAX_AVATAR_BYTES } from "../avatar-store.js";
import { renderPixQrSvgDataUri } from "../support-pix.js";
import {
  GOOGLE_LINK_INTENT_COOKIE_NAME,
  GOOGLE_LINK_INTENT_TTL_SECONDS,
  buildClearGoogleLinkIntentCookieHeader,
  buildGoogleLinkIntentCookieHeader,
  getClientIp,
  sanitizeInternalRedirectPath,
  signGoogleLinkIntentToken,
  timingSafeEqualString,
  verifyGoogleLinkIntentToken,
} from "../gateway-helpers.js";
import { type GatewayRouteContext } from "./gateway-context.js";

export function createDriverAuthRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const {
    agentIdentities,
    auth,
    avatarStore,
    avatarUploadRateLimiter,
    bootAndRegisterDriver,
    broadcastTelemetrySnapshot,
    clearDriverLivePresence,
    closeDriverSseStreams,
    dataDir,
    dispatchPendingOpenRidesForDriver,
    drivers,
    emailAlertNotifier,
    emailLoginRateLimiter,
    emailResetRateLimiter,
    enabledRoles,
    forgotIpRateLimiter,
    forgotPasswordRateLimiter,
    getDriverSession,
    getDriverVehicleReadiness,
    getPublicBaseUrl,
    googleOAuth,
    googleOAuthFetchImpl,
    inviteCode,
    liveNotifications,
    loginIpRateLimiter,
    loginRateLimiter,
    mode,
    multiplexer,
    networkSecret,
    nowFn,
    oauthRateLimiter,
    onTrace,
    perDriverTwoFaRateLimiter,
    registerRateLimiter,
    requireKyc,
    requireOwnDriverSession,
    resolveSessionDriver,
    resolveSessionPassenger,
    syncDriverPublishState,
    telemetry,
    twoFaRateLimiter,
  } = ctx;

  router.post("/api/auth/register", async (req, res) => {
      const ipKey = `reg:${getClientIp(req)}`;
      const rateCheck = registerRateLimiter.check(ipKey);
      if (!rateCheck.allowed) {
        res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de cadastro. Tente novamente em ${rateCheck.retryAfterSeconds}s.`,
        });
      }
      // SEC-A1: Count EVERY registration attempt (including successful ones) to prevent mass account creation
      registerRateLimiter.recordFailure(ipKey);

      try {
        if (inviteCode) {
          const providedInvite = String(req.body?.inviteCode ?? "").trim();
          if (!providedInvite || !timingSafeEqualString(providedInvite, inviteCode)) {
            return res.status(403).json({
              code: "INVITE_CODE_REQUIRED",
              error: "Código de convite inválido ou ausente. Este piloto aceita apenas motoristas convidados.",
            });
          }
        }

        const input = DriverRegisterInputSchema.parse(req.body);
        const primaryRole = input.primaryRole ?? "mobility.passenger.private";
        const serviceRoles =
          input.serviceRoles && input.serviceRoles.length > 0
            ? Array.from(new Set([primaryRole, ...input.serviceRoles]))
            : [primaryRole];
        const disabledRole = serviceRoles.find((r) => !isRoleEnabled(r, enabledRoles));
        if (disabledRole) {
          return res.status(403).json({
            code: "ROLE_DISABLED_BY_ROLLOUT",
            role: disabledRole,
            error: `O serviço '${resolveDefaultJobTitle(disabledRole)}' ainda não está habilitado nesta instância (OPENRIDE_ENABLED_ROLES).`,
          });
        }
        const jobTitle = input.jobTitle?.trim() || resolveDefaultJobTitle(primaryRole);
        const aggregatedCompliance = aggregateRoleCompliance(serviceRoles);

        if (input.termsAccepted !== true) {
          return res.status(400).json({
            code: "TERMS_NOT_ACCEPTED",
            error:
              "É obrigatório ler e aceitar os Termos de Uso e a Política de Privacidade (LGPD) para criar sua conta.",
          });
        }
        if (aggregatedCompliance.earRequired && input.hasEarDeclaration !== true) {
          return res.status(400).json({
            code: "EAR_DECLARATION_REQUIRED",
            error:
              "É obrigatório declarar que sua CNH possui a observação EAR (Exerce Atividade Remunerada) conforme Lei 13.640/2018.",
          });
        }

        const capabilities: Record<string, unknown> = {};
        if (primaryRole === "roadside.tow_truck" || serviceRoles.includes("roadside.tow_truck")) {
          capabilities["roadside.tow_truck"] = TowTruckCapabilitiesSchema.parse(
            input.towTruckCapabilities ?? {},
          );
        }

        // Fail-fast LGPD Zero-PII check on public displayName, jobTitle & capabilities before persisting
        assertNoPiiInAgentCardMetadata({
          displayName: input.displayName,
          jobTitle,
          capabilities,
        });
        const cleanPix = input.pixKey?.trim() ?? "";
        if (cleanPix.length > 0) {
          try {
            generatePixBrCode({
              pixKey: cleanPix,
              merchantName: input.displayName || "OPENRIDE",
              merchantCity: input.city || "SAO PAULO",
              amountCents: 1000,
              txid: "OPENRIDECHECK",
            });
          } catch (pixErr) {
            return res.status(422).json({
              code: "INVALID_PIX_KEY",
              error:
                pixErr instanceof Error
                  ? `Chave Pix incompatível com o padrão EMV BR Code: ${pixErr.message}`
                  : "Chave Pix inválida.",
            });
          }
        }
        let normalizedPlate: string | undefined;
        if (input.vehiclePlate && input.vehiclePlate.trim().length > 0) {
          normalizedPlate = normalizeBrazilLicensePlate(input.vehiclePlate);
          if (!normalizedPlate) {
            return res.status(422).json({
              code: "INVALID_LICENSE_PLATE",
              error: "Placa do veículo inválida. Informe padrão Mercosul (ex.: ABC1D23) ou antigo (ex.: ABC-1234).",
            });
          }
        }
        const account = auth.createAccount({
          email: input.email,
          password: input.password,
          displayName: input.displayName,
          city: input.city,
          pixKey: cleanPix || undefined,
          vehicleModel: input.vehicleModel,
          vehicleColor: input.vehicleColor,
          vehiclePlate: normalizedPlate,
          vehicleYear: input.vehicleYear,
          vehicleFeatures: sanitizeVehicleFeatures(input.vehicleFeatures),
          termsVersion: input.termsVersion?.trim() || CURRENT_TERMS_VERSION,
          termsAcceptedAtIso: nowFn().toISOString(),
        });

        if (input.emailAlertsEnabled === true) {
          auth.upsertDriverAlertPrefs(
            account.driverId,
            { emailAlertsEnabled: true, alertRadiusKm: 10, alertFromBaseWhenOffline: true },
            nowFn().toISOString(),
          );
        }

        const policy = DriverPolicySchema.parse({
          driverId: account.driverId,
          displayName: input.displayName,
          vehicleClass: input.vehicleClass,
          serviceArea: {
            city: input.city,
            state: input.state.toUpperCase(),
            coverageZones:
              input.coverageZones && input.coverageZones.length > 0
                ? input.coverageZones
                : [input.city],
          },
          baseLocation: input.baseLocation,
          baseFareCents: 1000,
          pricePerKmCents: input.pricePerKmCents,
          pricePerMinCents: 50,
          minFareCents: input.minFareCents,
          operatingCostPerKmCents: input.operatingCostPerKmCents,
          minNetPerKmCents: input.minNetPerKmCents,
          extraWaitPerMinCents: 100,
          maxDeadheadKm: 25,
          quoteTtlSeconds: 180,
          holdTtlSeconds: 180,
          maxActiveHoldsPerPassenger: 1,
          avoidZones: [],
          timezone: "America/Sao_Paulo",
          workingHours: [],
          trustedPeers: [],
          handoff: { enabled: true, maxHops: 2, timeoutMs: 3000, maxFanOut: 3 },
          compliance: {
            hasEarDeclaration: aggregatedCompliance.earRequired ? input.hasEarDeclaration : false,
            hasAppInsuranceDeclaration: input.hasAppInsuranceDeclaration,
            verificationLevel: "self_declared",
          },
          primaryRole,
          serviceRoles,
          jobTitle,
          capabilities,
        });

        const policyFile = path.join(dataDir, "policies", `${account.driverId}.json`);
        saveDriverPolicyAtomic(policyFile, policy);

        // Provision sovereign Ed25519 keypair immediately so the provider has a public did:key from Day 1
        const agentIdentity = await agentIdentities.getOrCreateAgentIdentity(account.driverId);

        const verification = auth.ensureVerificationRecord(
          account.driverId,
          requireKyc ? "PENDING_DOCUMENTS" : "APPROVED",
        );
        const vehicleReadiness = getDriverVehicleReadiness(account.driverId, policy);

        let runningSrv: RunningDriverAgentServer | undefined;
        if (!requireKyc && vehicleReadiness.complete) {
          runningSrv = await bootAndRegisterDriver(policy);
          if (input.emailAlertsEnabled === true) {
            void dispatchPendingOpenRidesForDriver(account.driverId, { ignoreCooldown: true });
          }
        }

        let googleLinked = false;
        const cookies = parseCookieHeader(req.headers.cookie);
        const rawGoogleSignup = cookies[GOOGLE_SIGNUP_COOKIE_NAME];
        if (rawGoogleSignup) {
          const verifiedGoogleSignup = verifyGoogleSignupToken(
            rawGoogleSignup,
            networkSecret,
            nowFn().getTime(),
          );
          if (
            verifiedGoogleSignup &&
            verifiedGoogleSignup.email === account.email.toLowerCase()
          ) {
            const linkRes = auth.linkDriverGoogleSub(account.driverId, verifiedGoogleSignup.sub);
            googleLinked = linkRes.ok;
          }
        }

        const session = auth.createSession(account.driverId, input.rememberMe);
        const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
        const sessionCookie = buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps);
        res.setHeader(
          "Set-Cookie",
          rawGoogleSignup
            ? [sessionCookie, buildClearGoogleSignupCookieHeader()]
            : sessionCookie,
        );

        return res.status(201).json({
          ok: true,
          agentActive: Boolean(runningSrv),
          verificationStatus: verification.status,
          vehicleReadiness,
          googleLinked,
          driver: {
            driverId: account.driverId,
            agentDid: agentIdentity.agentDid,
            keyThumbprint: agentIdentity.keyThumbprint,
            publicKeyJwk: agentIdentity.publicKeyJwk,
            primaryRole,
            serviceRoles,
            jobTitle,
            displayName: account.displayName,
            email: account.email,
            city: account.city,
            bookingUrl: `/book/${account.driverId}`,
            publicBookingUrl: `${getPublicBaseUrl(req)}/book/${encodeURIComponent(account.driverId)}`,
            a2aAgentCardUrl: runningSrv ? `${runningSrv.url}/.well-known/agent-card.json` : undefined,
            a2aCardPublicUrl: `${getPublicBaseUrl(req)}/a2a/${encodeURIComponent(account.driverId)}/.well-known/agent-card.json`,
          },
        });
      } catch (err) {
        return res.status(400).json({
          error: err instanceof Error ? err.message : String(err),
        });
      }
    });

  router.post("/api/auth/login", (req, res) => {
      const email = String(req.body?.email ?? "");
      const normEmailLower = email.trim().toLowerCase();
      const password = String(req.body?.password ?? "");
      const rememberMe = req.body?.rememberMe !== false;

      const ip = getClientIp(req);
      const ipBucketKey = `loginip:${ip}`;
      const ipRateCheck = loginIpRateLimiter.check(ipBucketKey);
      if (!ipRateCheck.allowed) {
        res.setHeader("Retry-After", String(ipRateCheck.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de login deste endereço. Aguarde ${Math.ceil(ipRateCheck.retryAfterSeconds / 60)} minuto(s) e tente novamente.`,
        });
      }

      // RT-P2-8: IP-independent per-email bucket against distributed brute-force
      const emailBucketKey = `loginemail:${normEmailLower || "empty"}`;
      const emailRateCheck = emailLoginRateLimiter.check(emailBucketKey);
      if (!emailRateCheck.allowed) {
        res.setHeader("Retry-After", String(emailRateCheck.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de login inválidas para esta conta. Aguarde ${Math.ceil(emailRateCheck.retryAfterSeconds / 60)} minuto(s) e tente novamente.`,
        });
      }

      const rateKey = `login:${ip}:${normEmailLower}`;
      const rateCheck = loginRateLimiter.check(rateKey);
      if (!rateCheck.allowed) {
        res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de login inválidas. Aguarde ${Math.ceil(rateCheck.retryAfterSeconds / 60)} minuto(s) e tente novamente.`,
        });
      }

      // SEC-A2: Reject oversized passwords BEFORE invoking scryptSync
      if (password.length > 128) {
        loginRateLimiter.recordFailure(rateKey);
        loginIpRateLimiter.recordFailure(ipBucketKey);
        emailLoginRateLimiter.recordFailure(emailBucketKey);
        return res.status(401).json({ error: "E-mail ou senha inválidos." });
      }

      const driver = auth.authenticateCredentials(email, password);
      if (!driver) {
        const afterFail = loginRateLimiter.recordFailure(rateKey);
        loginIpRateLimiter.recordFailure(ipBucketKey);
        emailLoginRateLimiter.recordFailure(emailBucketKey);
        if (!afterFail.allowed) {
          res.setHeader("Retry-After", String(afterFail.retryAfterSeconds));
        }
        return res.status(401).json({ error: "E-mail ou senha inválidos." });
      }
      emailLoginRateLimiter.reset(emailBucketKey);

      loginRateLimiter.reset(rateKey);
      const nowMs = nowFn().getTime();
      const twoFaStatus = auth.getTwoFactorStatus(driver.driverId, nowMs);
      const isTrustedDevice = auth.verifyTrustedDeviceFromCookieHeader(
        driver.driverId,
        req.headers.cookie,
        nowMs,
      );

      if (twoFaStatus.enabled && !isTrustedDevice) {
        const challenge = auth.createTwoFactorChallenge(driver.driverId, rememberMe, nowMs);
        if (challenge && "throttled" in challenge && challenge.throttled) {
          res.setHeader("Retry-After", String(challenge.retryAfterSeconds));
          return res.status(429).json({
            error: `Um código de verificação já foi enviado recentemente. Aguarde ${challenge.retryAfterSeconds}s antes de solicitar outro.`,
          });
        }
        if (challenge && !challenge.throttled) {
          if (
            challenge.method === "email" &&
            challenge.emailOtpPlain &&
            emailAlertNotifier.providerName !== "disabled"
          ) {
            const mail = formatTwoFactorOtpEmail({
              displayName: driver.displayName,
              code: challenge.emailOtpPlain,
              expiresMinutes: 10,
            });
            void emailAlertNotifier
              .sendEmailAlert({
                toEmail: driver.email,
                subject: mail.subject,
                text: mail.text,
                html: mail.html,
                priority: "critical",
              })
              .catch(() => {});
          }
          return res.json({
            ok: false,
            twoFactorRequired: true,
            challengeId: challenge.challengeId,
            method: challenge.method,
            expiresAtIso: challenge.expiresAtIso,
            emailDeliveryConfigured: emailAlertNotifier.providerName !== "disabled",
          });
        }
      }

      const session = auth.createSession(driver.driverId, rememberMe, nowMs);
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      res.setHeader(
        "Set-Cookie",
        buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
      );
      return res.json({ ok: true, driver, trustedDeviceUsed: twoFaStatus.enabled && isTrustedDevice });
    });

  router.post("/api/auth/login/2fa", (req, res) => {
      const rateKey = `2fa:${getClientIp(req)}`;
      const rate = twoFaRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de verificação 2FA. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
        });
      }

      const challengeId = String(req.body?.challengeId ?? "").trim();
      const challengeDriverId = auth.getTwoFactorChallengeDriverId(challengeId);
      const driverRateKey = challengeDriverId ? `2fa:drv:${challengeDriverId}` : null;
      if (driverRateKey) {
        const drvRate = perDriverTwoFaRateLimiter.check(driverRateKey);
        if (!drvRate.allowed) {
          res.setHeader("Retry-After", String(drvRate.retryAfterSeconds));
          return res.status(429).json({
            error: `Muitas tentativas de verificação 2FA nesta conta. Aguarde ${Math.ceil(drvRate.retryAfterSeconds / 60)} min.`,
          });
        }
      }

      const code = String(req.body?.code ?? "").trim();
      const trustDevice = req.body?.trustDevice === true;
      const deviceLabel =
        typeof req.body?.deviceLabel === "string" && req.body.deviceLabel.trim()
          ? req.body.deviceLabel.trim().slice(0, 80)
          : String(req.headers["user-agent"] ?? "Navegador").slice(0, 80);

      const nowMs = nowFn().getTime();
      const verified = auth.verifyTwoFactorChallenge(challengeId, code, nowMs);
      if (!verified.ok) {
        twoFaRateLimiter.recordFailure(rateKey);
        if (driverRateKey) perDriverTwoFaRateLimiter.recordFailure(driverRateKey);
        return res.status(401).json({ error: verified.error });
      }

      twoFaRateLimiter.reset(rateKey);
      if (driverRateKey) perDriverTwoFaRateLimiter.reset(driverRateKey);
      const session = auth.createSession(verified.driver.driverId, verified.rememberMe, nowMs);
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      const cookiesToSet: string[] = [
        buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
      ];
      if (trustDevice) {
        const trusted = auth.createTrustedDevice(verified.driver.driverId, deviceLabel, 30, nowMs);
        cookiesToSet.push(
          buildTrustedDeviceCookieHeader(trusted.rawToken, trusted.maxAgeSeconds, isHttps),
        );
      }
      res.setHeader("Set-Cookie", cookiesToSet);
      return res.json({
        ok: true,
        driver: verified.driver,
        usedRecoveryCode: verified.usedRecoveryCode,
        deviceTrusted: trustDevice,
      });
    });

  router.get("/api/auth/google/start", (req, res) => {
      if (!googleOAuth) {
        return res.status(503).json({
          error:
            "Login com Google não configurado nesta instância (defina OPENRIDE_GOOGLE_CLIENT_ID e OPENRIDE_GOOGLE_CLIENT_SECRET).",
        });
      }
      const oauthKey = `oauth:start:${getClientIp(req)}`;
      const oauthRate = oauthRateLimiter.check(oauthKey);
      if (!oauthRate.allowed) {
        res.setHeader("Retry-After", String(oauthRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas OAuth. Aguarde ${oauthRate.retryAfterSeconds}s.`,
        });
      }
      oauthRateLimiter.recordFailure(oauthKey);

      const rawRole = String(req.query.role ?? "passenger");
      const role:
        | "driver"
        | "passenger"
        | "driver_link"
        | "passenger_drive"
        | "driver_drive" =
        rawRole === "driver_link"
          ? "driver_link"
          : rawRole === "driver_drive"
            ? "driver_drive"
            : rawRole === "passenger_drive"
              ? "passenger_drive"
              : rawRole === "driver"
                ? "driver"
                : "passenger";
      const includeDrive =
        role === "passenger_drive" ||
        role === "driver_drive" ||
        (role === "passenger" && String(req.query.includeDrive ?? "") === "1");

      let linkDriverId: string | undefined;
      let linkPassengerId: string | undefined;
      if (role === "driver_link" || role === "driver_drive") {
        const ownSession = resolveSessionDriver(req);
        if (!ownSession) {
          return res.status(401).json({
            error: "Faça login na sua conta de motorista antes de conectar sua conta Google.",
          });
        }
        if (role === "driver_link") {
          // RT-P2-5: Require fresh step-up auth intent cookie (password + TOTP if enabled) before linking Google account
          const linkCookies = parseCookieHeader(req.headers.cookie);
          const intentValid = verifyGoogleLinkIntentToken(
            linkCookies[GOOGLE_LINK_INTENT_COOKIE_NAME],
            ownSession.driverId,
            networkSecret,
            nowFn().getTime(),
          );
          if (!intentValid) {
            return res.status(403).json({
              code: "STEP_UP_REQUIRED",
              error:
                "Confirme sua senha atual (e código 2FA, se ativo) em POST /api/me/google-link/intent antes de vincular sua conta Google.",
            });
          }
          if (auth.hasDriverGoogleLinked(ownSession.driverId)) {
            return res.status(409).json({
              code: "GOOGLE_ALREADY_LINKED",
              error: "Já existe uma conta Google vinculada. Desvincule a atual antes de vincular outra.",
            });
          }
        }
        linkDriverId = ownSession.driverId;
      }
      if (role === "passenger_drive") {
        const paxSession = resolveSessionPassenger(req);
        if (!paxSession) {
          return res.status(401).json({
            error: "Faça login como passageiro antes de conectar seu Google Drive.",
          });
        }
        linkPassengerId = paxSession.passengerId;
      }

      const rawNext = typeof req.query.next === "string" ? req.query.next : "";
      const fallbackNext =
        role === "passenger" || role === "passenger_drive" ? "/book" : "/meu-painel";
      const safeNext = sanitizeInternalRedirectPath(rawNext, fallbackNext);

      const nowMs = nowFn().getTime();
      const stateNonce = crypto.randomBytes(20).toString("hex");
      const oidcNonce = crypto.randomBytes(16).toString("hex");
      const pkce = createPkcePair();
      const statePayload = JSON.stringify({
        nonce: stateNonce,
        oidcNonce,
        cv: pkce.codeVerifier,
        role,
        includeDrive,
        driverId: linkDriverId,
        passengerId: linkPassengerId,
        next: safeNext,
        exp: nowMs + 600_000,
      });
      const sig = crypto
        .createHmac("sha256", networkSecret)
        .update(statePayload)
        .digest("base64url");
      const cookieValue = `${Buffer.from(statePayload, "utf-8").toString("base64url")}.${sig}`;
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      res.setHeader("Set-Cookie", buildOAuthStateCookieHeader(cookieValue, 600, isHttps));

      const redirectUri = `${getPublicBaseUrl(req)}/api/auth/google/callback`;
      return res.redirect(
        302,
        buildGoogleAuthUrl({
          clientId: googleOAuth.clientId,
          redirectUri,
          state: stateNonce,
          nonce: oidcNonce,
          codeChallenge: pkce.codeChallenge,
          extraScopes: includeDrive ? [GOOGLE_DRIVE_FILE_SCOPE] : undefined,
          requestOfflineAccess: includeDrive,
          includeGrantedScopes: includeDrive,
        }),
      );
    });

  router.get("/api/auth/google/callback", async (req, res) => {
      if (!googleOAuth) {
        return res.status(503).send("Google OAuth não configurado.");
      }
      const oauthCbKey = `oauth:cb:${getClientIp(req)}`;
      const oauthCbRate = oauthRateLimiter.check(oauthCbKey);
      if (!oauthCbRate.allowed) {
        res.setHeader("Retry-After", String(oauthCbRate.retryAfterSeconds));
        return res.status(429).send("Muitas tentativas OAuth. Tente novamente em instantes.");
      }
      oauthRateLimiter.recordFailure(oauthCbKey);

      const code = typeof req.query.code === "string" ? req.query.code.trim() : "";
      const state = typeof req.query.state === "string" ? req.query.state.trim() : "";
      const cookies = parseCookieHeader(req.headers.cookie);
      const rawCookie = cookies[OAUTH_STATE_COOKIE_NAME] ?? "";
      const parts = rawCookie.split(".");
      if (!code || !state || parts.length !== 2) {
        res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
        return res.status(400).type("text/plain; charset=utf-8").send("Sessão OAuth inválida ou expirada. Tente entrar novamente.");
      }

      const nowMs = nowFn().getTime();
      let parsedState: {
        nonce: string;
        oidcNonce?: string;
        cv?: string;
        role: "driver" | "passenger" | "driver_link" | "passenger_drive" | "driver_drive";
        includeDrive?: boolean;
        driverId?: string;
        passengerId?: string;
        next: string;
        exp?: number;
      };
      try {
        const payloadStr = Buffer.from(parts[0]!, "base64url").toString("utf-8");
        const expectedSig = crypto
          .createHmac("sha256", networkSecret)
          .update(payloadStr)
          .digest("base64url");
        if (!timingSafeEqualString(parts[1]!, expectedSig)) {
          throw new Error("Assinatura OAuth inválida.");
        }
        parsedState = JSON.parse(payloadStr) as typeof parsedState;
        if (!timingSafeEqualString(parsedState.nonce, state)) {
          throw new Error("State mismatch.");
        }
        if (typeof parsedState.exp !== "number" || parsedState.exp <= nowMs) {
          throw new Error("Estado OAuth expirado.");
        }
        const singleUseOk = auth.consumeOAuthStateNonce(
          parsedState.nonce,
          new Date(parsedState.exp).toISOString(),
          nowMs,
        );
        if (!singleUseOk) {
          throw new Error("Estado OAuth já consumido.");
        }
      } catch {
        res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
        return res.status(400).type("text/plain; charset=utf-8").send("Falha na validação de segurança OAuth (state). Tente novamente.");
      }

      try {
        const redirectUri = `${getPublicBaseUrl(req)}/api/auth/google/callback`;
        const identity = await exchangeGoogleCodeForIdentity({
          cfg: googleOAuth,
          code,
          redirectUri,
          codeVerifier: parsedState.cv,
          expectedNonce: parsedState.oidcNonce,
          fetchImpl: googleOAuthFetchImpl,
        });
        const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
        const safeRedirect = sanitizeInternalRedirectPath(
          parsedState.next,
          parsedState.role === "passenger" || parsedState.role === "passenger_drive"
            ? "/book"
            : "/meu-painel",
        );
        const nowIso = new Date(nowMs).toISOString();
        // P3: Strictly verify that Google actually granted drive.file scope when grantedScopes is returned
        const driveScopeGranted =
          identity.grantedScopes !== undefined
            ? identity.grantedScopes.includes(GOOGLE_DRIVE_FILE_SCOPE)
            : Boolean(parsedState.includeDrive);
        const grantedDrive = Boolean(identity.refreshToken) && driveScopeGranted;

        if (parsedState.role === "passenger_drive") {
          const paxSession = resolveSessionPassenger(req);
          res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
          if (
            !paxSession ||
            !parsedState.passengerId ||
            paxSession.passengerId !== parsedState.passengerId
          ) {
            return res.status(401).type("text/plain; charset=utf-8").send("Sessão de passageiro inválida para conectar Google Drive.");
          }
          if (grantedDrive && identity.refreshToken) {
            auth.setPassengerGoogleDriveTokens(paxSession.passengerId, {
              refreshToken: identity.refreshToken,
              nowIso,
            });
          }
          const sep = safeRedirect.includes("?") ? "&" : "?";
          return res.redirect(
            302,
            `${safeRedirect}${sep}${grantedDrive ? "driveConnected=1" : "driveConnectError=1"}`,
          );
        }

        if (parsedState.role === "driver_drive") {
          const ownSession = resolveSessionDriver(req);
          res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
          if (!ownSession || !parsedState.driverId || ownSession.driverId !== parsedState.driverId) {
            return res.status(401).type("text/plain; charset=utf-8").send("Sessão de motorista inválida para conectar Google Drive.");
          }
          if (grantedDrive && identity.refreshToken) {
            auth.setDriverGoogleDriveTokens(ownSession.driverId, {
              refreshToken: identity.refreshToken,
              nowIso,
            });
          }
          const sep = safeRedirect.includes("?") ? "&" : "?";
          return res.redirect(
            302,
            `${safeRedirect}${sep}${grantedDrive ? "driveConnected=1" : "driveConnectError=1"}`,
          );
        }

        if (parsedState.role === "driver_link") {
          const ownSession = resolveSessionDriver(req);
          res.setHeader("Set-Cookie", [
            buildClearOAuthStateCookieHeader(),
            buildClearGoogleLinkIntentCookieHeader(),
          ]);
          if (!ownSession || !parsedState.driverId || ownSession.driverId !== parsedState.driverId) {
            return res.status(401).send("Sessão de motorista inválida para vincular conta Google.");
          }
          const linked = auth.linkDriverGoogleSub(ownSession.driverId, identity.sub);
          if (!linked.ok) {
            return res.redirect(302, `/meu-painel?googleLinkError=1`);
          }
          return res.redirect(302, `/meu-painel?googleLinked=1`);
        }

        if (parsedState.role === "driver") {
          const driver = auth.findDriverByGoogleSub(identity.sub);
          if (!driver) {
            if (auth.driverEmailExists(identity.email)) {
              res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
              return res.redirect(302, `/meu-painel?googleLinkRequired=1`);
            }
            const googleSignupToken = signGoogleSignupToken(
              { sub: identity.sub, email: identity.email, name: identity.name },
              networkSecret,
              nowMs,
              GOOGLE_SIGNUP_TTL_SECONDS,
            );
            res.setHeader("Set-Cookie", [
              buildClearOAuthStateCookieHeader(),
              buildGoogleSignupCookieHeader(googleSignupToken, GOOGLE_SIGNUP_TTL_SECONDS, isHttps),
            ]);
            // RT-P2-11: Never pass googleEmail/googleName/googleNotice in spoofable query params; /cadastro reads signed HttpOnly cookie via /api/auth/google/pending-signup
            return res.redirect(302, `/cadastro?googleSignup=1`);
          }

          // Enforce 2FA on Google OAuth driver sign-in (prevents 2FA bypass!)
          const twoFaStatus = auth.getTwoFactorStatus(driver.driverId, nowMs);
          const isTrustedDevice = auth.verifyTrustedDeviceFromCookieHeader(
            driver.driverId,
            req.headers.cookie,
            nowMs,
          );
          if (twoFaStatus.enabled && !isTrustedDevice) {
            res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
            const challenge = auth.createTwoFactorChallenge(driver.driverId, true, nowMs);
            if (challenge && !("throttled" in challenge && challenge.throttled)) {
              if (
                challenge.method === "email" &&
                challenge.emailOtpPlain &&
                emailAlertNotifier.providerName !== "disabled"
              ) {
                const mail = formatTwoFactorOtpEmail({
                  displayName: driver.displayName,
                  code: challenge.emailOtpPlain,
                  expiresMinutes: 10,
                });
                void emailAlertNotifier
                  .sendEmailAlert({
                    toEmail: driver.email,
                    subject: mail.subject,
                    text: mail.text,
                    html: mail.html,
                    priority: "critical",
                  })
                  .catch(() => {});
              }
              const qs = new URLSearchParams({
                twoFactorChallenge: challenge.challengeId,
                twoFactorMethod: challenge.method,
              });
              return res.redirect(302, `/meu-painel?${qs.toString()}`);
            }
            return res.redirect(302, `/meu-painel?twoFactorRequired=1`);
          }

          const session = auth.createSession(driver.driverId, true, nowMs);
          res.setHeader("Set-Cookie", [
            buildClearOAuthStateCookieHeader(),
            buildSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
          ]);
          return res.redirect(302, safeRedirect);
        }

        const pax = auth.findOrCreatePassengerFromGoogle(identity, CURRENT_TERMS_VERSION, nowMs);
        if (grantedDrive && identity.refreshToken) {
          auth.setPassengerGoogleDriveTokens(pax.passengerId, {
            refreshToken: identity.refreshToken,
            nowIso,
          });
        }
        const paxSession = auth.createPassengerSession(pax.passengerId, true, nowMs);
        res.setHeader("Set-Cookie", [
          buildClearOAuthStateCookieHeader(),
          buildPassengerSessionCookieHeader(paxSession.rawToken, paxSession.maxAgeSeconds, isHttps),
        ]);
        const sep = safeRedirect.includes("?") ? "&" : "?";
        return res.redirect(
          302,
          grantedDrive ? `${safeRedirect}${sep}driveConnected=1` : safeRedirect,
        );
      } catch (err) {
        res.setHeader("Set-Cookie", buildClearOAuthStateCookieHeader());
        return res
          .status(400)
          .send(err instanceof Error ? err.message : "Erro ao concluir login com Google.");
      }
    });

  router.post("/api/auth/logout", (req, res) => {
      const session = resolveSessionDriver(req);
      if (session) {
        clearDriverLivePresence(session.driverId);
        closeDriverSseStreams(session.driverId);
        const pushEndpoint = typeof req.body?.pushEndpoint === "string" ? req.body.pushEndpoint.trim() : "";
        if (pushEndpoint) {
          liveNotifications.removePushSubscription("driver", session.driverId, pushEndpoint);
        }
      }
      auth.revokeSessionFromCookieHeader(req.headers.cookie);
      res.setHeader("Set-Cookie", buildClearSessionCookieHeader());
      return res.json({ ok: true });
    });

  // RT-P2-11: Server-authenticated state for /cadastro Google signup banner (replaces spoofable query params)
  router.get("/api/auth/google/pending-signup", (req, res) => {
      res.setHeader("Cache-Control", "no-store");
      const cookies = parseCookieHeader(req.headers.cookie);
      const rawGoogleSignup = cookies[GOOGLE_SIGNUP_COOKIE_NAME];
      if (!rawGoogleSignup) {
        return res.json({ pending: false });
      }
      const verified = verifyGoogleSignupToken(rawGoogleSignup, networkSecret, nowFn().getTime());
      if (!verified) {
        return res.json({ pending: false });
      }
      return res.json({
        pending: true,
        email: verified.email,
        name: verified.name,
      });
    });

  router.get("/api/auth/me", (req, res) => {
      const session = resolveSessionDriver(req);
      if (!session) {
        return res.status(401).json({ authenticated: false, mode });
      }
      return res.json({ authenticated: true, mode, driver: session });
    });

  // RT-P2-5: Step-up authentication (current password + TOTP when enabled) required before linking Google to driver account
  router.post("/api/me/google-link/intent", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const rateKey = `glink:${session.driverId}`;
      const rate = loginRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas inválidas. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
        });
      }
      if (auth.hasDriverGoogleLinked(session.driverId)) {
        return res.status(409).json({
          code: "GOOGLE_ALREADY_LINKED",
          error: "Já existe uma conta Google vinculada. Desvincule a atual antes de vincular outra.",
        });
      }
      const currentPassword = String(req.body?.currentPassword ?? "");
      if (
        !currentPassword ||
        currentPassword.length > 128 ||
        !auth.verifyDriverPassword(session.driverId, currentPassword)
      ) {
        loginRateLimiter.recordFailure(rateKey);
        return res.status(403).json({ error: "Senha atual incorreta." });
      }
      const nowMs = nowFn().getTime();
      const twoFa = auth.getTwoFactorStatus(session.driverId, nowMs);
      if (twoFa.enabled && twoFa.method === "totp") {
        const totpCode = String(req.body?.totpCode ?? "").trim();
        const check = auth.verifyDriverTotpStepUp(session.driverId, totpCode, nowMs);
        if (!check.ok) {
          loginRateLimiter.recordFailure(rateKey);
          return res.status(403).json({ code: "TWO_FACTOR_STEP_UP_REQUIRED", error: check.error });
        }
      }
      loginRateLimiter.reset(rateKey);
      const token = signGoogleLinkIntentToken(
        session.driverId,
        networkSecret,
        nowMs,
        GOOGLE_LINK_INTENT_TTL_SECONDS,
      );
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      res.setHeader(
        "Set-Cookie",
        buildGoogleLinkIntentCookieHeader(token, GOOGLE_LINK_INTENT_TTL_SECONDS, isHttps),
      );
      return res.json({
        ok: true,
        startUrl: "/api/auth/google/start?role=driver_link&next=/meu-painel",
      });
    });

  // RT-P2-5: Explicit Google account unlink with step-up verification (password + TOTP if enabled)
  router.delete("/api/me/google-link", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const rateKey = `gunlink:${session.driverId}`;
      const rate = loginRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas inválidas. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} min.`,
        });
      }
      const currentPassword = String(req.body?.currentPassword ?? "");
      if (
        !currentPassword ||
        currentPassword.length > 128 ||
        !auth.verifyDriverPassword(session.driverId, currentPassword)
      ) {
        loginRateLimiter.recordFailure(rateKey);
        return res.status(403).json({ error: "Senha atual incorreta." });
      }
      const nowMs = nowFn().getTime();
      const twoFa = auth.getTwoFactorStatus(session.driverId, nowMs);
      if (twoFa.enabled && twoFa.method === "totp") {
        const totpCode = String(req.body?.totpCode ?? "").trim();
        const check = auth.verifyDriverTotpStepUp(session.driverId, totpCode, nowMs);
        if (!check.ok) {
          loginRateLimiter.recordFailure(rateKey);
          return res.status(403).json({ code: "TWO_FACTOR_STEP_UP_REQUIRED", error: check.error });
        }
      }
      loginRateLimiter.reset(rateKey);
      const result = auth.unlinkDriverGoogleSub(session.driverId);
      res.setHeader("Set-Cookie", buildClearGoogleLinkIntentCookieHeader());
      return res.json({
        ok: true,
        unlinked: result.unlinked,
        message: result.unlinked
          ? "Conta Google desvinculada com sucesso. Seu login segue protegido por senha."
          : "Nenhuma conta Google estava vinculada.",
      });
    });

  router.post("/api/auth/forgot-password", async (req, res) => {
      const ip = getClientIp(req);
      const ipRate = forgotIpRateLimiter.check(`forgotip:${ip}`);
      if (!ipRate.allowed) {
        res.setHeader("Retry-After", String(ipRate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas solicitações de redefinição deste endereço. Aguarde ${Math.ceil(ipRate.retryAfterSeconds / 60)} minuto(s).`,
        });
      }
      forgotIpRateLimiter.recordFailure(`forgotip:${ip}`);

      const rawEmail = String(req.body?.email ?? "").trim();
      const normEmail = normalizeEmailAddress(rawEmail);
      const rateKey = `forgot:${ip}:${normEmail ?? "invalid"}`;
      const rate = forgotPasswordRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas solicitações de redefinição. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} minuto(s).`,
        });
      }
      forgotPasswordRateLimiter.recordFailure(rateKey);
      if (normEmail) {
        // RT-P2-8: IP-independent per-email rate limit prevents distributed reset email flooding
        const emailBucket = `forgotemail:${normEmail}`;
        const emailRate = emailResetRateLimiter.check(emailBucket);
        if (!emailRate.allowed) {
          res.setHeader("Retry-After", String(emailRate.retryAfterSeconds));
          return res.status(429).json({
            error: `Muitas solicitações de redefinição para este e-mail. Aguarde ${Math.ceil(emailRate.retryAfterSeconds / 60)} minuto(s).`,
          });
        }
        emailResetRateLimiter.recordFailure(emailBucket);
      }

      if (!normEmail) {
        return res.status(400).json({ error: "Informe um endereço de e-mail válido." });
      }

      const emailDeliveryConfigured = emailAlertNotifier.providerName !== "disabled";
      const genericMessage = emailDeliveryConfigured
        ? "Se existir uma conta cadastrada com este e-mail, enviamos um link de redefinição válido por 15 minutos."
        : "O envio automático de e-mail não está configurado neste servidor no momento. Entre em contato com o operador do piloto para redefinir seu acesso.";

      const acc = auth.findAccountByEmail(normEmail);
      if (acc && emailDeliveryConfigured) {
        const { rawToken } = auth.createPasswordResetToken(acc.driverId, 900, nowFn().getTime());
        const resetUrl = `${getPublicBaseUrl(req)}/meu-painel?resetToken=${encodeURIComponent(rawToken)}`;
        const mail = formatPasswordResetEmail({
          displayName: acc.displayName,
          resetUrl,
          expiresMinutes: 15,
        });
        void emailAlertNotifier
          .sendEmailAlert({
            toEmail: acc.email,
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
        message: genericMessage,
      });
    });

  router.post("/api/auth/reset-password", (req, res) => {
      const rateKey = `reset:${getClientIp(req)}`;
      const rate = forgotPasswordRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas de redefinição. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} minuto(s).`,
        });
      }

      const token = String(req.body?.token ?? "").trim();
      const newPassword = String(req.body?.newPassword ?? "");
      if (newPassword.length < 8 || newPassword.length > 128) {
        return res.status(400).json({
          error: "A nova senha deve ter entre 8 e 128 caracteres.",
        });
      }

      const consumed = auth.consumePasswordResetToken(token, newPassword, nowFn().getTime());
      if (!consumed.ok) {
        forgotPasswordRateLimiter.recordFailure(rateKey);
        return res.status(400).json({ error: consumed.error });
      }
      // SEC-A6 + RT-P2-5: Close open SSE streams AND revoke all finance API keys (`orfk_...`) on password reset
      closeDriverSseStreams(consumed.driverId);
      multiplexer.sharedFinanceStore.revokeAllFinanceApiKeys(
        consumed.driverId,
        nowFn().toISOString(),
      );
      forgotPasswordRateLimiter.reset(rateKey);
      return res.json({
        ok: true,
        message: "Senha redefinida com sucesso! Todas as sessões anteriores foram encerradas. Faça login com a nova senha.",
      });
    });

  router.post("/api/me/password", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const rateKey = `chpw:${session.driverId}`;
      const rate = loginRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas inválidas. Aguarde ${Math.ceil(rate.retryAfterSeconds / 60)} minuto(s).`,
        });
      }

      const currentPassword = String(req.body?.currentPassword ?? "");
      const newPassword = String(req.body?.newPassword ?? "");
      if (currentPassword.length > 128 || !auth.verifyDriverPassword(session.driverId, currentPassword)) {
        loginRateLimiter.recordFailure(rateKey);
        return res.status(403).json({ error: "Senha atual incorreta." });
      }
      if (newPassword.length < 8 || newPassword.length > 128) {
        return res.status(400).json({ error: "A nova senha deve ter entre 8 e 128 caracteres." });
      }
      if (newPassword === currentPassword) {
        return res.status(400).json({ error: "A nova senha deve ser diferente da senha atual." });
      }

      loginRateLimiter.reset(rateKey);
      auth.updatePassword(session.driverId, newPassword, true);
      // SEC-A6 + RT-P2-5: Close open SSE streams AND revoke all finance API keys (`orfk_...`) on password change
      closeDriverSseStreams(session.driverId);
      multiplexer.sharedFinanceStore.revokeAllFinanceApiKeys(
        session.driverId,
        nowFn().toISOString(),
      );
      const freshSession = auth.createSession(session.driverId, true, nowFn().getTime());
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      res.setHeader(
        "Set-Cookie",
        buildSessionCookieHeader(freshSession.rawToken, freshSession.maxAgeSeconds, isHttps),
      );
      return res.json({
        ok: true,
        message: "Senha alterada com sucesso. Outros dispositivos foram desconectados.",
      });
    });

  router.put("/api/me/vehicle", requireOwnDriverSession, async (req, res) => {
      const session = getDriverSession(req);
      try {
        const currentReadiness = getDriverVehicleReadiness(session.driverId);
        if (currentReadiness.required) {
          const clearingModel =
            req.body?.model !== undefined &&
            (req.body.model === null || String(req.body.model).trim().length < 2);
          const clearingColor =
            req.body?.color !== undefined &&
            (req.body.color === null || String(req.body.color).trim().length < 2);
          const clearingPlate =
            req.body?.plate !== undefined &&
            (req.body.plate === null || String(req.body.plate).trim().length === 0);
          if (clearingModel || clearingColor || clearingPlate) {
            const missingCleared: Array<"model" | "color" | "plate"> = [];
            if (clearingModel) missingCleared.push("model");
            if (clearingColor) missingCleared.push("color");
            if (clearingPlate) missingCleared.push("plate");
            return res.status(422).json({
              code: "VEHICLE_REQUIRED_FIELDS",
              missingVehicleFields: missingCleared,
              error: `Para manter seu cadastro apto a receber cotações e corridas, informe ${formatMissingVehicleFieldsPtBr(missingCleared)} válidos.`,
            });
          }
        }

        const wasActive = drivers.has(session.driverId);
        const updated = auth.updateVehicleInfo(session.driverId, {
          model: req.body?.model === undefined ? undefined : (req.body.model === null ? null : String(req.body.model)),
          color: req.body?.color === undefined ? undefined : (req.body.color === null ? null : String(req.body.color)),
          plate: req.body?.plate === undefined ? undefined : (req.body.plate === null ? null : String(req.body.plate)),
          year:
            req.body?.year === undefined
              ? undefined
              : req.body.year === null || req.body.year === ""
                ? null
                : Number(req.body.year),
          features:
            req.body?.features === undefined
              ? undefined
              : req.body.features === null
                ? null
                : Array.isArray(req.body.features)
                  ? req.body.features.map(String)
                  : [],
        });

        const agentActive = await syncDriverPublishState(session.driverId);
        const vehicleReadiness = getDriverVehicleReadiness(session.driverId);
        if (!wasActive && agentActive) {
          void dispatchPendingOpenRidesForDriver(session.driverId, { ignoreCooldown: true });
          onTrace({
            timestampIso: nowFn().toISOString(),
            agentId: session.driverId,
            phase: "discovery",
            summary:
              "Dados obrigatórios do veículo (modelo, cor e placa) salvos — perfil liberado para cotações e corridas.",
          });
        }
        return res.json({ ok: true, vehicle: updated, vehicleReadiness, agentActive });
      } catch (err) {
        return res.status(422).json({
          error: err instanceof Error ? err.message : "Dados do veículo inválidos.",
        });
      }
    });

  router.post("/api/me/avatar", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const rateKey = `avatar:${session.driverId}`;
      const rate = avatarUploadRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitos envios de foto em sequência. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }
      avatarUploadRateLimiter.recordFailure(rateKey);

      const rawBase64 = String(req.body?.dataBase64 ?? "").trim();
      if (!rawBase64) {
        return res.status(400).json({ error: "Envie a foto de perfil em base64 (JPEG, PNG ou WebP)." });
      }
      const cleanB64 = rawBase64.replace(/^data:[^;]+;base64,/i, "");
      const maxB64Chars = Math.ceil((MAX_AVATAR_BYTES * 4) / 3) + 64;
      if (cleanB64.length > maxB64Chars) {
        return res.status(413).json({ error: "Foto muito grande (máximo 2 MB)." });
      }
      const buffer = Buffer.from(cleanB64, "base64");
      try {
        const saved = avatarStore.saveAvatar(session.driverId, buffer);
        return res.status(201).json({
          ok: true,
          avatar: saved,
          avatarUrl: `/api/public/drivers/${encodeURIComponent(session.driverId)}/avatar`,
        });
      } catch (err) {
        if (err instanceof AvatarValidationError) {
          return res.status(err.statusCode).json({ error: err.message });
        }
        return res.status(400).json({ error: err instanceof Error ? err.message : "Foto inválida." });
      }
    });

  router.delete("/api/me/avatar", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const removed = avatarStore.deleteAvatar(session.driverId);
      return res.json({ ok: true, removed });
    });

  router.put("/api/me/profile-privacy", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const updated = auth.updateDriverProfilePrivacy(session.driverId, {
        publicProfileDiscreet:
          typeof req.body?.publicProfileDiscreet === "boolean"
            ? req.body.publicProfileDiscreet
            : undefined,
        showAvatarPublicly:
          typeof req.body?.showAvatarPublicly === "boolean"
            ? req.body.showAvatarPublicly
            : undefined,
        showLiveOnPublicMap:
          typeof req.body?.showLiveOnPublicMap === "boolean"
            ? req.body.showLiveOnPublicMap
            : undefined,
      });
      if (!updated.showLiveOnPublicMap) {
        telemetry.removeVehicle(`drv-live-${session.driverId}`);
        broadcastTelemetrySnapshot();
      }
      return res.json({ ok: true, profilePrivacy: updated });
    });

  router.get("/api/me/2fa", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const nowMs = nowFn().getTime();
      return res.json({
        status: auth.getTwoFactorStatus(session.driverId, nowMs),
        trustedDevices: auth.listTrustedDevices(session.driverId, nowMs),
        emailDeliveryConfigured: emailAlertNotifier.providerName !== "disabled",
      });
    });

  router.post("/api/me/2fa/setup", requireOwnDriverSession, async (req, res) => {
      const session = getDriverSession(req);
      const rateKey = `2fa-manage:${session.driverId}`;
      const rate = loginRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas inválidas. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }

      const currentPassword = String(req.body?.currentPassword ?? "");
      if (!auth.verifyDriverPassword(session.driverId, currentPassword)) {
        loginRateLimiter.recordFailure(rateKey);
        return res.status(403).json({
          error: "Confirme sua senha atual para configurar ou alterar o 2FA.",
        });
      }
      loginRateLimiter.reset(rateKey);

      const nowMs = nowFn().getTime();
      const existing2fa = auth.getTwoFactorStatus(session.driverId, nowMs);
      if (existing2fa.enabled) {
        return res.status(409).json({
          code: "TWOFA_ALREADY_ENABLED",
          error: "O 2FA já está ativo. Desative o 2FA atual antes de configurar um novo método.",
        });
      }

      const method = req.body?.method === "email" ? "email" : "totp";
      if (method === "email") {
        if (emailAlertNotifier.providerName === "disabled") {
          return res.status(503).json({
            error:
              "O envio automático de e-mail não está configurado neste servidor. Use o modo Aplicativo Autenticador (TOTP), que funciona 100% offline.",
          });
        }
        const enabled = auth.enableEmailTwoFactor(session.driverId);
        return res.json({
          ok: true,
          method: "email",
          recoveryCodes: enabled.recoveryCodes,
          status: auth.getTwoFactorStatus(session.driverId, nowFn().getTime()),
        });
      }

      const setup = auth.prepareTotpSetup(session.driverId, nowMs);
      const qrSvgDataUri = await renderPixQrSvgDataUri(setup.otpAuthUri);
      return res.json({
        ok: true,
        method: "totp",
        secretBase32: setup.secretBase32,
        otpAuthUri: setup.otpAuthUri,
        expiresAtIso: setup.expiresAtIso,
        qrSvgDataUri,
      });
    });

  router.post("/api/me/2fa/confirm-totp", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const rateKey = `2fa-manage:${session.driverId}`;
      const rate = loginRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas inválidas. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }

      const currentPassword = String(req.body?.currentPassword ?? "");
      if (!auth.verifyDriverPassword(session.driverId, currentPassword)) {
        loginRateLimiter.recordFailure(rateKey);
        return res.status(403).json({
          error: "Confirme sua senha atual para concluir a ativação do 2FA.",
        });
      }

      const nowMs = nowFn().getTime();
      if (auth.getTwoFactorStatus(session.driverId, nowMs).enabled) {
        return res.status(409).json({
          code: "TWOFA_ALREADY_ENABLED",
          error: "O 2FA já está ativo. Desative o 2FA atual antes de reconfigurar.",
        });
      }

      // Security: strictly validates against server-side pending secret (ignores any client secretBase32!)
      const code = String(req.body?.code ?? "").trim();
      const result = auth.enableTotpTwoFactor(session.driverId, code, nowMs);
      if (!result.ok) {
        loginRateLimiter.recordFailure(rateKey);
        return res.status(422).json({ error: result.error });
      }
      loginRateLimiter.reset(rateKey);
      return res.json({
        ok: true,
        method: "totp",
        recoveryCodes: result.recoveryCodes,
        status: auth.getTwoFactorStatus(session.driverId, nowFn().getTime()),
      });
    });

  router.post("/api/me/2fa/disable", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const rateKey = `disable2fa:${session.driverId}`;
      const rate = loginRateLimiter.check(rateKey);
      if (!rate.allowed) {
        res.setHeader("Retry-After", String(rate.retryAfterSeconds));
        return res.status(429).json({
          error: `Muitas tentativas inválidas. Aguarde ${rate.retryAfterSeconds}s.`,
        });
      }
      const currentPassword = String(req.body?.currentPassword ?? "");
      if (
        !currentPassword ||
        currentPassword.length > 128 ||
        !auth.verifyDriverPassword(session.driverId, currentPassword)
      ) {
        loginRateLimiter.recordFailure(rateKey);
        return res.status(403).json({ error: "Senha atual incorreta." });
      }
      const nowMs = nowFn().getTime();
      const twoFa = auth.getTwoFactorStatus(session.driverId, nowMs);
      if (twoFa.enabled && twoFa.method === "totp") {
        const stepUpCode = String(
          req.body?.totpCode ?? req.body?.code ?? req.body?.recoveryCode ?? "",
        ).trim();
        const check = auth.verifyDriverTwoFactorStepUp(session.driverId, stepUpCode, nowMs);
        if (!check.ok) {
          loginRateLimiter.recordFailure(rateKey);
          return res.status(403).json({
            code: "TWO_FACTOR_STEP_UP_REQUIRED",
            error: check.error,
          });
        }
      }
      loginRateLimiter.reset(rateKey);
      auth.disableTwoFactor(session.driverId);
      res.setHeader("Set-Cookie", buildClearTrustedDeviceCookieHeader());

      if (twoFa.enabled) {
        const nowIso = new Date(nowMs).toISOString();
        void liveNotifications
          .publish({
            ownerType: "driver",
            ownerId: session.driverId,
            category: "security_alert",
            title: "⚠️ 2FA desativado na sua conta",
            body: "A autenticação em duas etapas (2FA) foi desativada. Se não foi você, altere sua senha imediatamente.",
            url: "/meu-painel",
            badge: "SEGURANÇA",
            pushTag: `2fa-disabled-${session.driverId}`,
            metadata: { disabledAtIso: nowIso, previousMethod: twoFa.method },
          })
          .catch(() => {});

        const account = auth.getAccountPrivacyRecord(session.driverId);
        if (account?.email && emailAlertNotifier.providerName !== "disabled") {
          void emailAlertNotifier
            .sendEmailAlert({
              toEmail: account.email,
              subject: "⚠️ [OpenRide Segurança] Autenticação em duas etapas (2FA) desativada",
              text: [
                `Olá, ${account.displayName}!`,
                "",
                `A autenticação em duas etapas (${twoFa.method === "totp" ? "App Autenticador TOTP" : "Código por E-mail"}) da sua conta de motorista OpenRide foi desativada em ${nowIso}.`,
                "Todos os dispositivos confiáveis também foram revogados.",
                "",
                "Se você NÃO realizou essa ação, redefina sua senha imediatamente e reative o 2FA no seu painel.",
              ].join("\n"),
              priority: "critical",
            })
            .catch(() => {});
        }
      }

      return res.json({
        ok: true,
        status: auth.getTwoFactorStatus(session.driverId, nowFn().getTime()),
      });
    });

  router.delete("/api/me/2fa/devices", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const revokedCount = auth.revokeTrustedDevices(session.driverId);
      res.setHeader("Set-Cookie", buildClearTrustedDeviceCookieHeader());
      return res.json({ ok: true, revokedCount });
    });

  router.delete("/api/me/2fa/devices/:deviceId", requireOwnDriverSession, (req, res) => {
      const session = getDriverSession(req);
      const revokedCount = auth.revokeTrustedDevices(session.driverId, String(req.params.deviceId));
      return res.json({ ok: true, revokedCount });
    });

  return router;
}
