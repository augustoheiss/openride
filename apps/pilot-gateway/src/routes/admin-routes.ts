import express from "express";
import {
  buildClearReviewerSessionCookieHeader,
  buildReviewerSessionCookieHeader,
  formatMissingVehicleFieldsPtBr,
} from "../driver-auth.js";
import path from "node:path";
import fs from "node:fs";
import {
  DriverPolicySchema,
  SAFE_IDENTIFIER_RE,
  aggregateRoleCompliance,
  type CnhCategory,
  type KycDocumentKind,
  type KycVerificationMethod,
  type ServiceRole,
} from "@openride/protocol";
import { loadDriverPolicyFromFile, saveDriverPolicyAtomic } from "@openride/agents";
import { formatKycDecisionDriverEmail } from "../email-alerts.js";
import { NO_CARD_MAPS_PROVIDERS_PRIORITY, type NoCardMapsProviderId } from "../maps-guardrail.js";
import { getClientIp, timingSafeEqualString } from "../gateway-helpers.js";
import { type GatewayRouteContext } from "./gateway-context.js";

export function createAdminRouter(ctx: GatewayRouteContext): express.Router {
  const router = express.Router();
  const {
    adminGlobalRateLimiter,
    agentIdentities,
    auth,
    bootAndRegisterDriver,
    dataDir,
    decommissionDriverAgent,
    dispatchPendingOpenRidesForDriver,
    drivers,
    emailAlertNotifier,
    enforceAllApprovedCnhValidity,
    getDriverVehicleReadiness,
    getPublicBaseUrl,
    getRequiredKycKindsForDriver,
    kycVault,
    mapsGovernor,
    mode,
    multiplexer,
    nowFn,
    onTrace,
    recommendations,
    requireKyc,
    requireReviewerSession,
    reviewerPassword,
    reviewerRateLimiter,
    syncDriverPublishState,
  } = ctx;

  router.post("/api/admin/auth/login", (req, res) => {
      const ipKey = `rev:${getClientIp(req)}`;
      const globalKey = "rev:global";
      const rateCheck = reviewerRateLimiter.check(ipKey);
      const globalCheck = adminGlobalRateLimiter.check(globalKey);
      if (!rateCheck.allowed || !globalCheck.allowed) {
        const waitSec = Math.max(
          rateCheck.allowed ? 0 : rateCheck.retryAfterSeconds,
          globalCheck.allowed ? 0 : globalCheck.retryAfterSeconds,
        );
        res.setHeader("Retry-After", String(waitSec));
        return res.status(429).json({
          error: `Muitas tentativas inválidas de revisor. Aguarde ${Math.ceil(waitSec / 60)} min.`,
        });
      }

      const password = String(req.body?.password ?? "");
      if (!password || !timingSafeEqualString(password, reviewerPassword)) {
        const afterFail = reviewerRateLimiter.recordFailure(ipKey);
        const afterGlobal = adminGlobalRateLimiter.recordFailure(globalKey);
        if (!afterFail.allowed || !afterGlobal.allowed) {
          const waitSec = Math.max(
            afterFail.allowed ? 0 : afterFail.retryAfterSeconds,
            afterGlobal.allowed ? 0 : afterGlobal.retryAfterSeconds,
          );
          res.setHeader("Retry-After", String(waitSec));
        }
        return res.status(401).json({ error: "Senha de revisor inválida." });
      }

      reviewerRateLimiter.reset(ipKey);
      adminGlobalRateLimiter.reset(globalKey);
      const session = auth.createReviewerSession(8 * 3600);
      const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
      res.setHeader(
        "Set-Cookie",
        buildReviewerSessionCookieHeader(session.rawToken, session.maxAgeSeconds, isHttps),
      );
      return res.json({ ok: true });
    });

  router.post("/api/admin/auth/logout", (req, res) => {
      auth.revokeReviewerSessionFromCookieHeader(req.headers.cookie);
      res.setHeader("Set-Cookie", buildClearReviewerSessionCookieHeader());
      return res.json({ ok: true });
    });

  router.get("/api/admin/auth/me", (req, res) => {
      const authenticated = auth.verifyReviewerSessionFromCookieHeader(req.headers.cookie);
      if (!authenticated) return res.status(401).json({ authenticated: false });
      return res.json({ authenticated: true, mode, requireKyc });
    });

  router.get("/api/admin/verifications", requireReviewerSession, async (_req, res) => {
      await enforceAllApprovedCnhValidity();
      const queue = auth.listVerificationQueue(getRequiredKycKindsForDriver).map((item) => ({
        ...item,
        agentActive: drivers.has(item.driverId),
        vehicleReadiness: getDriverVehicleReadiness(item.driverId),
      }));
      return res.json({ requireKyc, queue });
    });

  router.get("/api/admin/verifications/:driverId/docs/:docId", requireReviewerSession, (req, res) => {
      const driverId = String(req.params.driverId);
      const docId = String(req.params.docId);
      const meta = auth.getVerificationDoc(driverId, docId);
      if (!meta) {
        return res.status(404).json({ error: "Documento não encontrado ou já expurgado (LGPD)." });
      }
      const decrypted = kycVault.readDocument(docId);
      if (!decrypted) {
        return res.status(404).json({ error: "Arquivo já expurgado do cofre." });
      }
      res.setHeader("Content-Type", meta.mimeType);
      res.setHeader("Content-Disposition", "inline");
      res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader(
        "Content-Security-Policy",
        meta.mimeType === "application/pdf"
          ? "default-src 'none'; object-src 'self'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"
          : "default-src 'none'; img-src 'self'; frame-ancestors 'none'",
      );
      return res.send(decrypted);
    });

  router.post("/api/admin/verifications/:driverId/decision", requireReviewerSession, async (req, res) => {
      const driverId = String(req.params.driverId ?? "").trim();
      if (!SAFE_IDENTIFIER_RE.test(driverId)) {
        return res.status(400).json({ error: "Identificador de motorista inválido." });
      }
      const decision = String(req.body?.decision ?? "").toUpperCase();
      if (decision !== "APPROVED" && decision !== "REJECTED" && decision !== "SUSPENDED") {
        return res.status(400).json({ error: "Decisão inválida. Use APPROVED, REJECTED ou SUSPENDED." });
      }

      const policyFile = path.join(dataDir, "policies", `${driverId}.json`);
      if (!fs.existsSync(policyFile)) {
        return res.status(404).json({ error: "Motorista não encontrado." });
      }

      const earConfirmed = req.body?.earConfirmed === true;
      const crlvConfirmed = req.body?.crlvConfirmed === true;
      const appInsuranceConfirmed = req.body?.appInsuranceConfirmed === true;
      const cnhCategory = req.body?.cnhCategory ? String(req.body.cnhCategory).toUpperCase() : undefined;
      const cnhExpiresAtIso = req.body?.cnhExpiresAtIso
        ? String(req.body.cnhExpiresAtIso).trim()
        : undefined;
      const rawCrlvYear = req.body?.crlvExerciseYear;
      const crlvExerciseYear =
        rawCrlvYear !== undefined && rawCrlvYear !== null && String(rawCrlvYear).trim() !== ""
          ? Number(rawCrlvYear)
          : undefined;
      const crlvExpiresAtIso = req.body?.crlvExpiresAtIso
        ? String(req.body.crlvExpiresAtIso).trim()
        : undefined;
      const reviewerNote = req.body?.reviewerNote ? String(req.body.reviewerNote).trim().slice(0, 300) : undefined;
      const verificationMethod = (req.body?.verificationMethod ?? "cdt_vio_manual") as KycVerificationMethod;

      const currentPolicy = loadDriverPolicyFromFile(policyFile);
      const primaryRole = currentPolicy.primaryRole ?? "mobility.passenger.private";
      const allRoles: ServiceRole[] =
        currentPolicy.serviceRoles && currentPolicy.serviceRoles.length > 0
          ? Array.from(new Set([primaryRole, ...currentPolicy.serviceRoles]))
          : [primaryRole];
      const roleRule = aggregateRoleCompliance(allRoles);
      const validCategories = new Set<string>(roleRule.allowedCnhCategories);
      const nowMs = nowFn().getTime();

      if (decision === "APPROVED") {
        const missingDocs = auth.getMissingRequiredKycKinds(driverId, roleRule.requiredKycDocKinds);
        if (missingDocs.length > 0) {
          const labels = missingDocs.map((k) =>
            k === "cnh_ear"
              ? roleRule.earRequired
                ? "CNH Digital com EAR"
                : "CNH Digital válida"
              : "CRLV-e (Licenciamento do Veículo)",
          );
          return res.status(422).json({
            code: "MISSING_REQUIRED_KYC_DOCS",
            missingRequiredKinds: missingDocs,
            error: `Aprovação bloqueada: faltam documentos obrigatórios no cofre cifrado (${labels.join(" e ")}).`,
          });
        }
        if (roleRule.earRequired && !earConfirmed) {
          return res.status(422).json({
            error: "Aprovação bloqueada: é obrigatório confirmar a observação EAR na CNH válida.",
          });
        }
        if (roleRule.crlvRequired && !crlvConfirmed) {
          return res.status(422).json({
            error: "Aprovação bloqueada: é obrigatório confirmar o CRLV-e (licenciamento em dia) do veículo.",
          });
        }
        if (roleRule.cnhRequired && (!cnhCategory || !validCategories.has(cnhCategory))) {
          return res.status(422).json({
            error: `Informe uma categoria de CNH válida para os papéis [${allRoles.join(", ")}] (${roleRule.allowedCnhCategories.join(", ")}).`,
          });
        }
        const expMs = cnhExpiresAtIso ? Date.parse(cnhExpiresAtIso) : Number.NaN;
        if (roleRule.cnhRequired && (!cnhExpiresAtIso || !Number.isFinite(expMs) || expMs <= nowMs)) {
          return res.status(422).json({
            error: "Informe uma data de validade da CNH estritamente futura (ISO 8601).",
          });
        }
        if (
          crlvExerciseYear !== undefined &&
          (!Number.isInteger(crlvExerciseYear) || crlvExerciseYear < 2020 || crlvExerciseYear > 2035)
        ) {
          return res.status(422).json({
            error: "Informe um ano de exercício do CRLV válido (entre 2020 e 2035).",
          });
        }
        if (crlvExpiresAtIso) {
          const crlvExpMs = Date.parse(crlvExpiresAtIso);
          if (!Number.isFinite(crlvExpMs) || crlvExpMs <= nowMs) {
            return res.status(422).json({
              error: "A validade do CRLV (se informada) deve ser uma data futura (ISO 8601).",
            });
          }
        }
      } else if (!reviewerNote || reviewerNote.length < 4) {
        return res.status(422).json({
          error: "Informe o motivo da rejeição/suspensão (mínimo 4 caracteres).",
        });
      }

      const verifiedCnhFact =
        decision === "APPROVED" &&
        Boolean(cnhCategory) &&
        Boolean(cnhExpiresAtIso && Number.isFinite(Date.parse(cnhExpiresAtIso)) && Date.parse(cnhExpiresAtIso) > nowMs);
      const verifiedEarFact = decision === "APPROVED" && Boolean(earConfirmed);
      const verifiedCrlvFact = decision === "APPROVED" && Boolean(crlvConfirmed);

      const verification = auth.decideVerification({
        driverId,
        status: decision,
        earConfirmed: verifiedEarFact,
        crlvConfirmed: verifiedCrlvFact,
        appInsuranceConfirmed: decision === "APPROVED" ? appInsuranceConfirmed : false,
        cnhCategory: verifiedCnhFact ? (cnhCategory as CnhCategory) : undefined,
        cnhExpiresAtIso:
          verifiedCnhFact && cnhExpiresAtIso
            ? new Date(cnhExpiresAtIso).toISOString()
            : undefined,
        crlvExerciseYear: decision === "APPROVED" ? crlvExerciseYear : undefined,
        crlvExpiresAtIso:
          decision === "APPROVED" && crlvExpiresAtIso
            ? new Date(crlvExpiresAtIso).toISOString()
            : undefined,
        verificationMethod,
        reviewerNote:
          reviewerNote ??
          (decision === "APPROVED"
            ? roleRule.earRequired
              ? "CNH Digital com EAR e CRLV-e do veículo conferidos e validados."
              : roleRule.cnhRequired
                ? `Documentação validada para ${allRoles.join(", ")} (CNH + CRLV-e conferidos).`
                : `Cadastro verificado para ${allRoles.join(", ")}.`
            : undefined),
        nowIso: new Date(nowMs).toISOString(),
      });

      // LGPD MINIMIZATION:
      // - On APPROVED or SUSPENDED (or full REJECTED), zero-fill and unlink ALL active docs immediately.
      // - On REJECTED with optional partial `rejectedKinds` (e.g. ["vehicle_crlv"]), purge ONLY the rejected
      //   document(s) so the driver does not need to re-upload valid documents (e.g. CNH already OK)!
      const rawRejectedKinds = Array.isArray(req.body?.rejectedKinds) ? req.body.rejectedKinds : [];
      const validRejectedKinds = rawRejectedKinds.filter(
        (k: unknown): k is KycDocumentKind =>
          k === "cnh_ear" || k === "vehicle_crlv" || k === "app_insurance",
      );
      const partialKinds =
        decision === "REJECTED" && validRejectedKinds.length > 0 ? validRejectedKinds : undefined;
      const purgedDocIds = auth.markDriverDocsPurged(
        driverId,
        new Date(nowMs).toISOString(),
        partialKinds,
      );
      for (const id of purgedDocIds) {
        kycVault.purgeDocument(id);
      }

      if (decision === "APPROVED") {
        const verifiedPolicy = DriverPolicySchema.parse({
          ...currentPolicy,
          compliance: {
            hasEarDeclaration: roleRule.earRequired ? true : earConfirmed,
            hasAppInsuranceDeclaration: appInsuranceConfirmed,
            verificationLevel: "kyc_verified",
          },
        });
        saveDriverPolicyAtomic(policyFile, verifiedPolicy);

        // Mint RFC-0002 Verifiable Compliance Attestation (Zero PII, signed by gateway Ed25519 issuer)
        const attExpCandidates: number[] = [];
        if (cnhExpiresAtIso) {
          const t = Date.parse(cnhExpiresAtIso);
          if (Number.isFinite(t)) attExpCandidates.push(t);
        }
        if (crlvExpiresAtIso) {
          const t = Date.parse(crlvExpiresAtIso);
          if (Number.isFinite(t)) attExpCandidates.push(t);
        }
        const defaultOneYearMs = nowMs + 365 * 24 * 3_600_000;
        const attExpiresAtIso = new Date(
          attExpCandidates.length > 0 ? Math.min(...attExpCandidates) : defaultOneYearMs,
        ).toISOString();
        const towCaps = verifiedPolicy.capabilities?.["roadside.tow_truck"] as
          | { towBedType?: string; hasWheelSkates?: boolean; hasWinch?: boolean }
          | undefined;
        const equipmentVerified: string[] = [];
        if (towCaps?.towBedType) equipmentVerified.push(towCaps.towBedType);
        if (towCaps?.hasWheelSkates) equipmentVerified.push("wheel_skates");
        if (towCaps?.hasWinch) equipmentVerified.push("winch");

        for (const attestedRole of allRoles) {
          await agentIdentities.issueComplianceAttestation({
            driverId,
            serviceRole: attestedRole,
            verificationLevel: "kyc_verified",
            claims: {
              identityVerified: true,
              cnhValid: verifiedCnhFact ? true : undefined,
              cnhCategory: verifiedCnhFact ? (cnhCategory as CnhCategory) : undefined,
              earConfirmed: verifiedEarFact,
              crlvConfirmed: verifiedCrlvFact,
              appInsuranceConfirmed,
              equipmentVerified: equipmentVerified.length > 0 ? equipmentVerified : undefined,
            },
            issuedAtIso: new Date(nowMs).toISOString(),
            expiresAtIso: attExpiresAtIso,
          });
        }

        const publishedNow = await syncDriverPublishState(driverId, verifiedPolicy);
        const vehReadinessOnApprove = getDriverVehicleReadiness(driverId, verifiedPolicy);
        if (publishedNow) {
          void dispatchPendingOpenRidesForDriver(driverId, { ignoreCooldown: true });
        }

        onTrace({
          timestampIso: new Date(nowMs).toISOString(),
          agentId: driverId,
          phase: "discovery",
          summary: publishedNow
            ? `Verificação (${primaryRole}) APROVADA! Atestação Ed25519 emitida, agente A2A publicado e ${purgedDocIds.length} documento(s) expurgados (LGPD).`
            : `Verificação (${primaryRole}) APROVADA e ${purgedDocIds.length} documento(s) expurgados (LGPD). Publicação aguardando cadastro obrigatório do veículo (${formatMissingVehicleFieldsPtBr(vehReadinessOnApprove.missingFields)}).`,
        });
      } else {
        agentIdentities.revokeDriverAttestations(
          driverId,
          decision === "SUSPENDED" ? "admin_suspended" : "admin_rejected",
          new Date(nowMs).toISOString(),
        );
        await decommissionDriverAgent(driverId);
      }

      const vehicleReadiness = getDriverVehicleReadiness(driverId);
      // Notify driver by email about the KYC decision (best-effort)
      const accInfo = auth.getAccountPrivacyRecord(driverId);
      if (accInfo?.email && emailAlertNotifier.providerName !== "disabled") {
        const pubBase = getPublicBaseUrl(req);
        const slugOrId = auth.getPublicSlug(driverId) || driverId;
        const mail = formatKycDecisionDriverEmail({
          displayName: accInfo.displayName,
          decision,
          reviewerNote: verification.reviewerNote,
          publicBookingUrl:
            decision === "APPROVED" && vehicleReadiness.complete
              ? `${pubBase}/book/${encodeURIComponent(slugOrId)}`
              : undefined,
          vehicleIncompleteMissingLabel:
            decision === "APPROVED" && !vehicleReadiness.complete
              ? formatMissingVehicleFieldsPtBr(vehicleReadiness.missingFields)
              : undefined,
          publicBaseUrl: pubBase,
        });
        void emailAlertNotifier
          .sendEmailAlert({
            toEmail: accInfo.email,
            subject: mail.subject,
            text: mail.text,
            html: mail.html,
            priority: "transactional",
          })
          .catch(() => {});
      }

      const latestVerification = auth.getVerificationRecord(driverId) ?? verification;
      return res.json({
        ok: true,
        agentActive: drivers.has(driverId),
        vehicleReadiness,
        purgedDocumentsCount: purgedDocIds.length,
        partialRejectedKinds: partialKinds,
        remainingActiveDocuments: auth.listVerificationDocs(driverId, true),
        verification: latestVerification,
      });
    });

  router.get("/api/admin/recommendations", requireReviewerSession, (req, res) => {
      const rawStatus = typeof req.query.status === "string" ? req.query.status.toUpperCase() : "";
      const statusFilter =
        rawStatus === "PENDING" || rawStatus === "APPROVED" || rawStatus === "REJECTED"
          ? rawStatus
          : undefined;
      return res.json({
        recommendations: recommendations.listForAdmin(statusFilter),
      });
    });

  router.post("/api/admin/recommendations/:recId/decision", requireReviewerSession, (req, res) => {
      const recId = String(req.params.recId ?? "").trim();
      const decision = String(req.body?.decision ?? "").toUpperCase();
      if (decision !== "APPROVED" && decision !== "REJECTED") {
        return res.status(400).json({ error: "Decisão inválida. Use APPROVED ou REJECTED." });
      }
      const moderatorNote =
        typeof req.body?.moderatorNote === "string" ? req.body.moderatorNote : undefined;
      const updated = recommendations.moderate({
        recId,
        decision,
        moderatorNote,
        nowIso: nowFn().toISOString(),
      });
      if (!updated) {
        return res.status(404).json({ error: "Recomendação não encontrada." });
      }
      return res.json({ ok: true, recommendation: updated });
    });

  router.get("/api/admin/maps/status", requireReviewerSession, (_req, res) => {
      return res.json(mapsGovernor.getDashboardSnapshot());
    });

  router.post("/api/admin/maps/mode", requireReviewerSession, (req, res) => {
      const freeOnlyMode = Boolean(req.body?.freeOnlyMode);
      const adminNote =
        typeof req.body?.adminNote === "string" ? req.body.adminNote.slice(0, 200) : undefined;
      mapsGovernor.setGlobalFreeOnlyMode(freeOnlyMode, adminNote);
      return res.json({ ok: true, snapshot: mapsGovernor.getDashboardSnapshot() });
    });

  router.post("/api/admin/maps/providers/:provider/approve", requireReviewerSession, (req, res) => {
      const rawProvider = String(req.params.provider ?? "").trim().toLowerCase();
      if (!(NO_CARD_MAPS_PROVIDERS_PRIORITY as readonly string[]).includes(rawProvider)) {
        return res.status(400).json({
          error: "Provedor inválido. Provedores sem-cartão permitidos: tomtom, geoapify, locationiq.",
        });
      }
      const confirmExplicitPermission = req.body?.confirmExplicitPermission === true;
      const dailyCap =
        req.body?.dailyCap !== undefined && req.body?.dailyCap !== ""
          ? Number(req.body.dailyCap)
          : undefined;
      const monthlyCap =
        req.body?.monthlyCap !== undefined && req.body?.monthlyCap !== ""
          ? Number(req.body.monthlyCap)
          : undefined;
      const adminNote =
        typeof req.body?.adminNote === "string" ? req.body.adminNote.slice(0, 200) : undefined;

      const result = mapsGovernor.approveAndUnlockProvider(rawProvider as NoCardMapsProviderId, {
        confirmExplicitPermission,
        dailyCap,
        monthlyCap,
        adminNote,
      });
      if (!result.ok) {
        return res.status(400).json({ error: result.error });
      }
      return res.json({ ok: true, provider: result.state, snapshot: mapsGovernor.getDashboardSnapshot() });
    });

  router.post("/api/admin/maps/providers/:provider/pause", requireReviewerSession, (req, res) => {
      const rawProvider = String(req.params.provider ?? "").trim().toLowerCase();
      if (!(NO_CARD_MAPS_PROVIDERS_PRIORITY as readonly string[]).includes(rawProvider)) {
        return res.status(400).json({
          error: "Provedor inválido. Provedores sem-cartão permitidos: tomtom, geoapify, locationiq.",
        });
      }
      const reason = typeof req.body?.reason === "string" ? req.body.reason.slice(0, 200) : undefined;
      const updated = mapsGovernor.pauseProvider(rawProvider as NoCardMapsProviderId, reason);
      return res.json({ ok: true, provider: updated, snapshot: mapsGovernor.getDashboardSnapshot() });
    });

  router.post("/api/admin/maps/cache/clear", requireReviewerSession, (_req, res) => {
      const cleared = mapsGovernor.clearCaches();
      return res.json({ ok: true, cleared, snapshot: mapsGovernor.getDashboardSnapshot() });
    });

  // RT-P1-6: Audited admin endpoint to release SOS legal_hold after investigation/judicial archiving
  router.post(
    "/api/admin/safety-recordings/:recordingId/release-legal-hold",
    requireReviewerSession,
    (req, res) => {
      const recordingId = String(req.params.recordingId ?? "").trim();
      const reason = typeof req.body?.reason === "string" ? req.body.reason.trim() : "";
      if (reason.length < 5 || reason.length > 300) {
        return res.status(400).json({
          error: "Informe uma justificativa auditável (reason, 5–300 caracteres) para liberar a retenção legal.",
        });
      }
      const existing = multiplexer.sharedLedger.getSafetyRecording(recordingId);
      if (!existing) {
        return res.status(404).json({ error: "Gravação de segurança não encontrada." });
      }
      const updated = multiplexer.sharedLedger.releaseLegalHoldOnSafetyRecording(
        recordingId,
        nowFn().toISOString(),
      );
      return res.json({
        ok: true,
        recordingId,
        legalHold: updated?.legalHold ?? false,
        reason,
      });
    },
  );

  return router;
}
