import {
  CANONICAL_SERVICE_ROLES,
  OPENRIDE_APP_VERSION,
  OPENRIDE_DISPATCH_EXTENSION_URI,
  OPENRIDE_DISPATCH_PROTOCOL_VERSION,
  OPENRIDE_EXTENSION_URI,
  extractBearerToken,
  isRoleEnabled,
  resolveDriverAcceptedPaymentMethods,
  type AgentAvailabilityStatus,
  type DriverPolicy,
  type PaymentMethod,
  type RideStatusResponse,
  type ServiceRole,
} from "@openride/protocol";
import type {
  AgentDiscoveryProfile,
  DriverBookingConfirmedHook,
  DriverRideStatusHandler,
  PassengerA2aAuthResolver,
  RunningDriverAgentServer,
} from "@openride/agents";
import type { SqliteScheduleLedger } from "@openride/mcp-driver-tools";
import { computeCoarseDirectoryH3Cells, type DirectoryAgentRecord } from "@openride/directory";
import type { DriverAuthService } from "./driver-auth.js";
import type { RecommendationService } from "./recommendations.js";
import type { AgentIdentityStore } from "./agent-identity-store.js";
import {
  encryptBookingSecret,
  generateBoardingPin,
  generateTrackingShareToken,
} from "./passenger-reputation.js";
import type { BookingTrackingSnapshot } from "./routes/gateway-context.js";

export function createGatewayA2aPassengerHooks(input: {
  auth: DriverAuthService;
  nowFn: () => Date;
  getLedger: () => SqliteScheduleLedger;
  kycVaultKey: string;
  getPublicBaseUrlFallback: () => string;
  buildBookingTrackingSnapshot: (
    driverId: string,
    bookingId: string,
    opts?: { includePrivateSecrets?: boolean },
  ) => BookingTrackingSnapshot | null;
}): {
  passengerAuth: PassengerA2aAuthResolver;
  onBookingConfirmed: DriverBookingConfirmedHook;
  rideStatusHandler: DriverRideStatusHandler;
} {
  const passengerAuth: PassengerA2aAuthResolver = (req) => {
    const bearer = extractBearerToken(req.headers.authorization);
    if (bearer && bearer.startsWith("orp_")) {
      const verified = input.auth.verifyPassengerA2aToken(bearer, input.nowFn().getTime());
      if (verified) return { passengerId: verified.passengerId, scopes: verified.scopes };
    }
    const paxSess = input.auth.verifyPassengerSessionFromCookieHeader(
      req.headers.cookie,
      input.nowFn().getTime(),
    );
    if (paxSess && paxSess.emailVerified) {
      return { passengerId: paxSess.passengerId, scopes: ["openride:passenger:*"] };
    }
    return null;
  };

  const onBookingConfirmed: DriverBookingConfirmedHook = ({
    bookingId,
    driverId,
    confirmedAtIso,
  }) => {
    const { rawPin, pinHash } = generateBoardingPin(input.kycVaultKey, bookingId);
    const { rawToken, tokenHash } = generateTrackingShareToken();
    input.getLedger().upsertBookingTracking({
      bookingId,
      driverId,
      liveStatus: "CONFIRMED",
      boardingPinHash: pinHash,
      boardingPinEnc: encryptBookingSecret(rawPin, input.kycVaultKey),
      shareTokenHash: tokenHash,
      shareTokenEnc: encryptBookingSecret(rawToken, input.kycVaultKey),
      updatedAtIso: confirmedAtIso,
    });
    const base = input.getPublicBaseUrlFallback().replace(/\/+$/, "");
    return { boardingPin: rawPin, shareTrackingUrl: `${base}/track/${rawToken}` };
  };

  const rideStatusHandler: DriverRideStatusHandler = ({ requestId, bookingId, driverId }) => {
    const snap = input.buildBookingTrackingSnapshot(driverId, bookingId, {
      includePrivateSecrets: true,
    });
    if (!snap) return null;
    return {
      kind: "openride.ride_status_response",
      requestId,
      bookingId,
      driverId,
      liveStatus: snap.liveStatus as RideStatusResponse["liveStatus"],
      boardingPin: snap.boardingPin,
      boardingPinVerifiedAtIso: snap.boardingPinVerifiedAtIso,
      shareTrackingUrl: snap.shareTrackingUrl,
      driverPosition: snap.driverPosition
        ? {
            lat: snap.driverPosition.lat,
            lng: snap.driverPosition.lng,
            speedKmh: snap.driverPosition.speedKmh,
            headingDeg: snap.driverPosition.headingDeg,
          }
        : undefined,
      etaMinutes: snap.dynamicEta?.etaMin,
      remainingKm: snap.dynamicEta?.distanceKm,
      sosAlert: snap.sosAlert
        ? { triggeredAtIso: snap.sosAlert.triggeredAtIso, triggeredBy: snap.sosAlert.triggeredBy }
        : undefined,
      recordingActiveByDriver: snap.recordingStatus?.driverActive,
      recordingActiveByPassenger: snap.recordingStatus?.passengerActive,
      updatedAtIso: snap.updatedAtIso,
    };
  };

  return { passengerAuth, onBookingConfirmed, rideStatusHandler };
}

export function buildHubRootAgentCard(input: {
  pubBase: string;
  mode: "demo" | "real";
  requireKyc: boolean;
  requirePassengerAuth: boolean;
  enabledRoles: ReadonlySet<string> | null;
  activeVerifiedDrivers: number;
  issuerDid?: string;
}): Record<string, unknown> {
  const { pubBase, mode, requireKyc, requirePassengerAuth, enabledRoles, activeVerifiedDrivers, issuerDid } = input;
  const supportedRoles = CANONICAL_SERVICE_ROLES.filter((r) => isRoleEnabled(r, enabledRoles));

  return {
    name: "OpenRide Federated Mobility & Service Hub",
    description:
      "Protocolo aberto A2A v1.0 + MCP (RFC-0001 & RFC-0002) para mobilidade e serviços físicos descentralizados com taxa R$ 0,00, identidade Ed25519 did:key, atestações LGPD verificáveis e Pix direto.",
    url: pubBase,
    version: OPENRIDE_APP_VERSION,
    protocolVersion: "1.0",
    supportedInterfaces: [
      {
        url: `${pubBase}/api/directory/discover`,
        protocolBinding: "HTTP_JSON",
        tenant: "",
        protocolVersion: "1.0",
      },
    ],
    provider: {
      organization: "OpenRide Federated Network",
      url: pubBase,
    },
    capabilities: {
      streaming: true,
      pushNotifications: false,
      extensions: [
        {
          uri: OPENRIDE_DISPATCH_EXTENSION_URI,
          description: "OpenRide Universal Service & Dispatch Hub v0.2 (discovery + Ed25519 issuer)",
          required: false,
          params: {
            protocolVersion: OPENRIDE_DISPATCH_PROTOCOL_VERSION,
            directoryEndpoint: `${pubBase}/api/directory/discover`,
            issuerDocumentUrl: `${pubBase}/.well-known/openride-issuer.json`,
            revocationsUrl: `${pubBase}/.well-known/openride-revocations.json`,
            issuerDid,
            supportedRoles,
            requirePassengerAuth,
          },
        },
        {
          uri: OPENRIDE_EXTENSION_URI,
          description: "OpenRide Mobility Profile v0.1",
          required: false,
          params: {
            mode,
            requireKyc,
            activeVerifiedDrivers,
          },
        },
      ],
    },
    securitySchemes: {
      passengerBearer: {
        httpAuthSecurityScheme: {
          description:
            "Revocable personal Bearer token (orp_...) issued by a verified passenger account via POST /api/passenger/a2a-tokens (Google Sign-In or verified Email)",
          scheme: "Bearer",
          bearerFormat: "OpenRide-Passenger-Token",
        },
      },
      peerBearer: {
        httpAuthSecurityScheme: {
          description: "Closed-network JWT Bearer authentication for trusted peer handoffs",
          scheme: "Bearer",
          bearerFormat: "JWT",
        },
      },
    },
    securityRequirements: [],
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json", "text/plain"],
    skills: [
      {
        id: "openride.discover_agents",
        name: "Discover Verified Service Agents",
        description:
          "Query GET /api/directory/discover with city, state, role, lat/lng (H3 res-7), onlineOnly, feature, minPassengers, paymentMode and minRating to find the right driver or service agent before invoking their A2A JSON-RPC endpoint.",
        tags: ["discovery", "directory", "h3", "openride"],
        examples: [
          "GET /api/directory/discover?city=Sao%20Paulo&verifiedOnly=true&onlineOnly=true&feature=pet_friendly",
        ],
        inputModes: ["application/json"],
        outputModes: ["application/json"],
      },
      {
        id: "openride.verify_issuer",
        name: "Verify KYC Attestations Offline",
        description:
          "Fetch /.well-known/openride-issuer.json and /.well-known/openride-revocations.json to cryptographically verify Ed25519 agent compliance attestations with zero PII.",
        tags: ["identity", "did", "ed25519", "kyc", "lgpd"],
        examples: ["GET /.well-known/openride-issuer.json"],
        inputModes: ["application/json"],
        outputModes: ["application/json"],
      },
      {
        id: "openride.book_via_driver_agent",
        name: "Quote, Book & Monitor via Individual Driver Agent",
        description:
          "Resolve each agent's public A2A URL returned by /api/directory/discover (e.g. /a2a/:driverId/.well-known/agent-card.json) and invoke quote, confirm, cancel or ride_status via JSON-RPC using Authorization: Bearer orp_....",
        tags: ["mobility", "quote", "booking", "tracking", "pix"],
        examples: ["POST /a2a/{driverId}/jsonrpc"],
        inputModes: ["application/json"],
        outputModes: ["application/json"],
        securityRequirements: requirePassengerAuth
          ? [{ schemes: { passengerBearer: { list: ["openride:quote", "openride:book", "openride:ride:read"] } } }]
          : [],
      },
    ],
    metadata: {
      mode,
      requireKyc,
      requirePassengerAuth,
      dispatchProtocolVersion: OPENRIDE_DISPATCH_PROTOCOL_VERSION,
      dispatchExtensionUri: OPENRIDE_DISPATCH_EXTENSION_URI,
      directoryEndpoint: `${pubBase}/api/directory/discover`,
      issuerDocumentUrl: `${pubBase}/.well-known/openride-issuer.json`,
      revocationsUrl: `${pubBase}/.well-known/openride-revocations.json`,
      passengerTokenEndpoint: `${pubBase}/api/passenger/a2a-tokens`,
      issuerDid,
      supportedRoles,
      activeVerifiedDrivers,
    },
  };
}

export function buildDriverDiscoveryProfile(input: {
  driverId: string;
  policy: DriverPolicy;
  srv?: RunningDriverAgentServer;
  auth: DriverAuthService;
  recommendations: RecommendationService;
  requirePassengerAuth: boolean;
}): AgentDiscoveryProfile {
  const { driverId, policy, srv, auth, recommendations, requirePassengerAuth } = input;
  const trackings = srv ? srv.ledger.listBookingTrackings(driverId) : [];
  const hasActiveTrip = trackings.some(
    (t) =>
      t.liveStatus === "EN_ROUTE_PICKUP" ||
      t.liveStatus === "ARRIVED_PICKUP" ||
      t.liveStatus === "IN_PROGRESS",
  );
  const onlineState = auth.getDriverOnlineState(driverId);
  const availabilityStatus: AgentAvailabilityStatus = hasActiveTrip
    ? "on_trip"
    : onlineState.online
      ? "online_available"
      : "scheduled_only";

  const vehicleInfo = auth.getVehicleInfo(driverId);
  const vehicleFeatures = vehicleInfo.features ?? [];
  const completedRidesCount = srv ? (srv.ledger.countCompletedRides?.(driverId) ?? 0) : 0;
  const recSummary = recommendations.listApprovedForDriver(driverId);
  const h3Cells = computeCoarseDirectoryH3Cells(policy.baseLocation);

  return {
    availabilityStatus,
    acceptsOnDemand: availabilityStatus === "online_available",
    vehicleFeatures,
    languages: ["pt-BR"],
    reputation: {
      completedRidesCount,
      approvedRecommendationsCount: recSummary.count,
      approvedRatingAvg: recSummary.avgRating,
    },
    safetyCapabilities: [
      "boarding_pin_4d",
      "live_share_tracking",
      "bilateral_safety_recording",
      "audited_sos",
    ],
    h3Cells,
    requirePassengerAuth,
  };
}

/**
 * Automatically backfills RFC-0002 Ed25519 compliance attestations on boot for already-APPROVED
 * drivers (e.g. accounts approved before Wave 16A) so federated Zero-Trust directories always
 * verify their `kyc_verified` level cryptographically.
 */
export async function ensureApprovedDriverAttestations(input: {
  policy: DriverPolicy;
  auth: DriverAuthService;
  agentIdentities: AgentIdentityStore;
  nowMs: number;
}): Promise<string[]> {
  const { policy, auth, agentIdentities, nowMs } = input;
  const existing = agentIdentities.listActiveAttestationJws(policy.driverId, nowMs);
  if (existing.length > 0) return existing;

  const verification = auth.getVerificationRecord(policy.driverId);
  if (!verification || verification.status !== "APPROVED") {
    return existing;
  }
  if (!agentIdentities.getCachedIssuerPublicDocument()) {
    return existing;
  }

  const primaryRole: ServiceRole = policy.primaryRole ?? "mobility.passenger.private";
  const roles: ServiceRole[] =
    policy.serviceRoles && policy.serviceRoles.length > 0
      ? Array.from(new Set([primaryRole, ...policy.serviceRoles]))
      : [primaryRole];

  const candidateExpiries: number[] = [];
  for (const iso of [verification.cnhExpiresAtIso, verification.crlvExpiresAtIso]) {
    if (iso) {
      const parsed = Date.parse(iso);
      if (Number.isFinite(parsed) && parsed > nowMs) {
        candidateExpiries.push(parsed);
      }
    }
  }
  const expiresMs =
    candidateExpiries.length > 0
      ? Math.min(...candidateExpiries)
      : nowMs + 180 * 86_400_000;
  const issuedAtIso = new Date(nowMs).toISOString();
  const expiresAtIso = new Date(expiresMs).toISOString();

  for (const role of roles) {
    try {
      await agentIdentities.issueComplianceAttestation({
        driverId: policy.driverId,
        serviceRole: role,
        verificationLevel: "kyc_verified",
        claims: {
          identityVerified: true,
          cnhValid: Boolean(verification.cnhCategory || verification.earConfirmed),
          cnhCategory: verification.cnhCategory,
          earConfirmed: Boolean(verification.earConfirmed),
          crlvConfirmed: Boolean(verification.crlvConfirmed),
          appInsuranceConfirmed: Boolean(verification.appInsuranceConfirmed),
        },
        issuedAtIso,
        expiresAtIso,
      });
    } catch {
      // Never block driver boot on best-effort attestation backfill
    }
  }
  return agentIdentities.listActiveAttestationJws(policy.driverId, nowMs);
}

const LOOPBACK_URL_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?(?:\/|$)/i;

export function formatDirectoryAgentForPublicDiscovery(input: {
  record: DirectoryAgentRecord;
  pubBase: string;
  localDriver?: RunningDriverAgentServer;
  publicSlug?: string;
  liveProfile?: AgentDiscoveryProfile;
  activeAttestations?: string[];
}): DirectoryAgentRecord & { a2aCardUrl: string; publicBookingUrl?: string } {
  const { record, pubBase, localDriver, publicSlug, liveProfile, activeAttestations } = input;
  const cleanPubBase = pubBase.replace(/\/+$/, "");
  const isLocal = Boolean(localDriver) || LOOPBACK_URL_RE.test(record.url);
  const publicUrl = isLocal
    ? `${cleanPubBase}/a2a/${encodeURIComponent(record.driverId)}`
    : record.url;

  const features = liveProfile?.vehicleFeatures ?? record.vehicleSpecs?.features ?? [];
  const vehicleClass = localDriver?.policy.vehicleClass ?? record.vehicleClass;
  const defaultMaxPassengers = features.includes("seven_seats")
    ? 6
    : vehicleClass === "van"
      ? 7
      : 4;
  const defaultLuggage: "standard" | "large" | "cargo" =
    vehicleClass === "van"
      ? "cargo"
      : features.includes("big_trunk") || vehicleClass === "suv"
        ? "large"
        : "standard";

  const cancel = localDriver?.policy.cancellationPolicy;
  const cancelSummary = cancel
    ? {
        freeGraceMinutesAfterBooking: cancel.freeGraceMinutesAfterBooking,
        freeCancelMinHoursBeforePickup: cancel.freeCancelMinHoursBeforePickup,
        latePassengerRefundPercent: cancel.latePassengerRefundPercent,
        driverCancelRefundPercent: cancel.driverCancelRefundPercent,
        summaryPtBr:
          localDriver?.policy.defaultPaymentMode === "pix_api_prepaid"
            ? `Pix antecipado: 100% grátis até ${cancel.freeGraceMinutesAfterBooking} min após reserva ou >=${cancel.freeCancelMinHoursBeforePickup}h antes; após isso, ${cancel.latePassengerRefundPercent}% estorno.`
            : "Pix no embarque: cancelamento livre antes do início da corrida (0% taxa de plataforma).",
      }
    : record.cancellationPolicy;

  return {
    ...record,
    url: publicUrl,
    attestations:
      activeAttestations && activeAttestations.length > 0
        ? activeAttestations
        : record.attestations,
    h3Cells: liveProfile?.h3Cells ?? record.h3Cells,
    availabilityStatus: liveProfile?.availabilityStatus ?? record.availabilityStatus,
    acceptsOnDemand: liveProfile?.acceptsOnDemand ?? record.acceptsOnDemand,
    workingHours: localDriver
      ? {
          timezone: localDriver.policy.timezone,
          operates24h: localDriver.policy.workingHours.length === 0,
          windows: localDriver.policy.workingHours,
        }
      : record.workingHours,
    vehicleSpecs: liveProfile
      ? {
          vehicleClass,
          maxPassengers: liveProfile.maxPassengers ?? defaultMaxPassengers,
          luggageCapacity: liveProfile.luggageCapacity ?? defaultLuggage,
          features,
        }
      : record.vehicleSpecs,
    languages: liveProfile?.languages ?? record.languages ?? ["pt-BR"],
    reputation: liveProfile?.reputation ?? record.reputation,
    paymentPolicy: localDriver
      ? (() => {
          const accepted = resolveDriverAcceptedPaymentMethods(localDriver.policy) as PaymentMethod[];
          return {
            defaultMode: localDriver.policy.defaultPaymentMode,
            acceptedMethods: accepted,
            supportsContactlessOnPickup: accepted.includes("tap_to_pay_on_pickup"),
            zeroPlatformFee: true as const,
            currency: "BRL" as const,
          };
        })()
      : record.paymentPolicy,
    cancellationPolicy: cancelSummary,
    safetyCapabilities: liveProfile?.safetyCapabilities ?? record.safetyCapabilities,
    a2aCardUrl: `${publicUrl}/.well-known/agent-card.json`,
    publicBookingUrl: isLocal
      ? `${cleanPubBase}/book/${encodeURIComponent(publicSlug || record.driverId)}`
      : undefined,
  };
}
