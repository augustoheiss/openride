import type express from "express";
import type {
  CancellationActor,
  DriverPolicy,
  GeocodingPort,
  KycDocumentKind,
  MandateKeyPairJwk,
  RideQuoteOffer,
  RoutingPort,
} from "@openride/protocol";
import type {
  BcbPixApiPaymentAdapter,
  DriverPixAccountConfig,
} from "@openride/mcp-driver-tools";
import type { SqliteDriverFinanceStore } from "@openride/finance-engine";
import type {
  AgentTraceEvent,
  PassengerAgentClient,
  RunningDriverAgentServer,
} from "@openride/agents";
import type { FederatedDirectoryService } from "@openride/directory";
import type { FleetTelemetrySimulator, TelemetryEngine } from "@openride/telemetry";
import type {
  AuthenticatedDriver,
  AuthenticatedPassenger,
  DriverAuthService,
} from "../driver-auth.js";
import type { DriverAvatarStore } from "../avatar-store.js";
import type { RideChatService } from "../ride-chat.js";
import type { RecommendationService } from "../recommendations.js";
import type { LiveNotificationService } from "../live-notifications.js";
import type { GoogleOAuthConfig } from "../google-oauth.js";
import type {
  GuardedCascadeGeocoder,
  GuardedRoutePreviewService,
  MapsBudgetGovernor,
} from "../maps-guardrail.js";
import type { EncryptedKycVault } from "../kyc-vault.js";
import type { OpenRideBoardService, OpenRideRequestPublic } from "../open-ride-board.js";
import type { SlidingWindowRateLimiter } from "../rate-limiter.js";
import type { ActiveRideDropoffInfo } from "../dispatch-matcher.js";
import type { WhatsAppAlertNotifierPort } from "../whatsapp-alerts.js";
import type { EmailAlertNotifierPort } from "../email-alerts.js";
import type { SupportPixConfig } from "../support-pix.js";
import type { DriverAgentMultiplexer } from "../driver-multiplexer.js";
import type { AgentIdentityStore } from "../agent-identity-store.js";
import type { SqliteCarpoolStore } from "../carpool-store.js";

export interface RecentOfferEntry {
  offer: RideQuoteOffer;
  passengerId?: string;
  taskId?: string;
  contextId?: string;
  pickup?: { lat: number; lng: number; zoneLabel: string };
  dropoff?: { lat: number; lng: number; zoneLabel: string };
}

export type SafeCancellationResult =
  | {
      ok: false;
      httpStatus: number;
      code: string;
      error: string;
    }
  | {
      ok: true;
      receipt: {
        kind: "openride.cancellation_receipt";
        bookingId: string;
        providerDriverId: string;
        cancelledBy: CancellationActor;
        cancelledAtIso: string;
        reason: string;
        paymentStatus: string;
        refundRequired: boolean;
        refundAmountCents: number;
        retainedAmountCents: number;
        refundPercent: number;
        refundId?: string;
        endToEndId?: string;
        explanation: string;
      };
    };

export interface BookingTrackingSnapshot {
  bookingId: string;
  driverId: string;
  driverDisplayName: string;
  driverVehicle?: ReturnType<DriverAuthService["getVehicleInfo"]>;
  driverHasAvatar: boolean;
  driverAvatarUrl?: string;
  driverCompletedRidesCount: number;
  liveStatus: string;
  paymentMethod: string;
  paymentStatus: string;
  fareCents: number;
  scheduledAtIso?: string;
  estimatedEndAtIso?: string;
  passengerBoardingConfirmedAtIso?: string;
  driverBoardingConfirmedAtIso?: string;
  terminatedEarlyReason?: string;
  terminatedAtPosition?: { lat: number; lng: number };
  cancelledBy?: string;
  cancelReason?: string;
  pickup?: { lat: number; lng: number; label: string };
  dropoff?: { lat: number; lng: number; label: string };
  driverPosition?: {
    lat: number;
    lng: number;
    speedKmh: number;
    updatedAtIso: string;
  };
  updatedAtIso: string;
}

export interface GatewayRouteContext {
  // Core config & clock
  mode: "demo" | "real";
  requireKyc: boolean;
  /** Optional OPENRIDE_ENABLED_ROLES rollout allowlist (`null` means all canonical roles enabled) */
  enabledRoles: ReadonlySet<string> | null;
  getRequiredKycKindsForDriver: (driverId: string) => KycDocumentKind[];
  inviteCode?: string;
  reviewerPassword: string;
  supportPixConfig: SupportPixConfig | null | undefined;
  dataDir: string;
  networkSecret: string;
  pixWebhookSecret: string;
  requirePassengerAuth: boolean;
  legalOperatorName: string;
  legalContactEmail: string | null | undefined;
  reviewerAlertEmail: string | null | undefined;
  legalForum: string;
  nowFn: () => Date;
  getPublicBaseUrl: (req?: express.Request) => string;
  getResolvedPublicBaseUrl: () => string;

  // Core stores & services
  auth: DriverAuthService;
  agentIdentities: AgentIdentityStore;
  carpoolStore: SqliteCarpoolStore;
  kycVault: EncryptedKycVault;
  avatarStore: DriverAvatarStore;
  rideChat: RideChatService;
  recommendations: RecommendationService;
  googleOAuth: GoogleOAuthConfig | null;
  multiplexer: DriverAgentMultiplexer;
  drivers: Map<string, RunningDriverAgentServer>;
  directory: FederatedDirectoryService;
  telemetry: TelemetryEngine;
  fleetSimulator: FleetTelemetrySimulator;
  openRideBoard: OpenRideBoardService;
  mapsGovernor: MapsBudgetGovernor;
  guardedGeocoder: GuardedCascadeGeocoder;
  geocoder: GeocodingPort;
  routingPort: RoutingPort;
  routePreviewService: GuardedRoutePreviewService;
  liveNotifications: LiveNotificationService;
  passenger: PassengerAgentClient;
  paymentAdapter: BcbPixApiPaymentAdapter;
  whatsappAlertNotifier: WhatsAppAlertNotifierPort;
  emailAlertNotifier: EmailAlertNotifierPort;
  gatewayMandateKeys: MandateKeyPairJwk;
  demoPixMap: Map<string, DriverPixAccountConfig>;
  traces: AgentTraceEvent[];

  // Rate limiters
  loginRateLimiter: SlidingWindowRateLimiter;
  loginIpRateLimiter: SlidingWindowRateLimiter;
  reviewerRateLimiter: SlidingWindowRateLimiter;
  registerRateLimiter: SlidingWindowRateLimiter;
  openRequestRateLimiter: SlidingWindowRateLimiter;
  telemetryPingRateLimiter: SlidingWindowRateLimiter;
  kycUploadRateLimiter: SlidingWindowRateLimiter;
  forgotPasswordRateLimiter: SlidingWindowRateLimiter;
  forgotIpRateLimiter: SlidingWindowRateLimiter;
  publicGeocodeRateLimiter: SlidingWindowRateLimiter;
  publicRouteRateLimiter: SlidingWindowRateLimiter;
  publicParseIntentRateLimiter: SlidingWindowRateLimiter;
  publicQuoteRateLimiter: SlidingWindowRateLimiter;
  publicConfirmRateLimiter: SlidingWindowRateLimiter;
  chatRateLimiter: SlidingWindowRateLimiter;
  nudgeRateLimiter: SlidingWindowRateLimiter;
  recommendationRateLimiter: SlidingWindowRateLimiter;
  twoFaRateLimiter: SlidingWindowRateLimiter;
  perDriverTwoFaRateLimiter: SlidingWindowRateLimiter;
  passengerAuthRateLimiter: SlidingWindowRateLimiter;
  paxLoginIpRateLimiter: SlidingWindowRateLimiter;
  alertTestRateLimiter: SlidingWindowRateLimiter;
  alertTestIpRateLimiter: SlidingWindowRateLimiter;
  pushSubRateLimiter: SlidingWindowRateLimiter;
  oauthRateLimiter: SlidingWindowRateLimiter;
  avatarUploadRateLimiter: SlidingWindowRateLimiter;
  driverGpsRateLimiter: SlidingWindowRateLimiter;

  // Live state & SSE client buckets
  recentOffers: Map<string, RecentOfferEntry>;
  cancelTokensByIdempotency: Map<string, string>;
  driverLiveEphemeralIds: Map<string, Set<string>>;
  driverLastKnownCoords: Map<string, { lat: number; lng: number; updatedAtMs: number }>;
  driverAlertClients: Map<string, Set<express.Response>>;
  liveFeedSseClients: Map<string, Set<express.Response>>;
  openRequestStreamClients: Map<string, Set<express.Response>>;
  bookingTrackingClients: Map<string, Set<express.Response>>;
  telemetrySseClients: Set<express.Response>;
  telemetrySseByIp: Map<string, number>;

  // Auth / session middleware & resolvers
  resolveSessionDriver: (req: express.Request) => AuthenticatedDriver | null;
  resolveSessionPassenger: (req: express.Request) => AuthenticatedPassenger | null;
  isLegacyDevAdminToken: (req: express.Request) => boolean;
  getDriverSession: (req: unknown) => AuthenticatedDriver;
  requireOwnDriverSession: express.RequestHandler;
  requireReviewerSession: express.RequestHandler;
  requireDriverAccessForParam: express.RequestHandler;

  // Orchestration helpers
  onTrace: (ev: AgentTraceEvent) => void;
  pushDriverAlert: (ev: AgentTraceEvent) => void;
  getOrCreateDriverFinanceStore: (driverId: string) => SqliteDriverFinanceStore;
  bootAndRegisterDriver: (policy: DriverPolicy) => Promise<RunningDriverAgentServer>;
  decommissionDriverAgent: (driverId: string) => Promise<void>;
  enforceAllApprovedCnhValidity: (nowMs?: number) => Promise<void>;
  getLiveDriverCoords: (
    driverId: string,
  ) => { lat: number; lng: number; updatedAtMs: number } | undefined;
  closeDriverSseStreams: (driverId: string) => void;
  findActiveRideForDriver: (srv: RunningDriverAgentServer) => ActiveRideDropoffInfo | undefined;
  dispatchPendingOpenRidesForDriver: (
    driverId: string,
    options?: { ignoreCooldown?: boolean },
  ) => Promise<void>;
  dispatchOpenRideAlerts: (request: OpenRideRequestPublic) => Promise<void>;
  notifyDriverBooking: (input: {
    driverId: string;
    bookingId: string;
    passengerName: string;
    passengerContact?: string;
    fareCents: number;
    pickup: { lat: number; lng: number; zoneLabel: string };
    dropoff: { lat: number; lng: number; zoneLabel: string };
    scheduledAtIso: string;
    isPixPaid?: boolean;
  }) => Promise<void>;
  broadcastOpenRequestEvent: (requestId: string, payload: unknown) => void;
  broadcastOpenBoardChangeToDrivers: (summary: string, data?: Record<string, unknown>) => void;
  trackDriverEphemeralId: (driverId: string, ephemeralId: string) => void;
  pruneRecentOffers: (nowMs?: number) => void;
  rememberCancelToken: (idempotencyKey: string, token: string) => void;
  buildAvatarScopedToken: (driverId: string, bookingId: string, cancelToken: string) => string;
  buildDriverAvatarUrl: (
    driverId: string,
    bookingContext?: { bookingId: string; token?: string },
  ) => string | undefined;
  buildBookingTrackingSnapshot: (
    driverId: string,
    bookingId: string,
    passengerToken?: string,
  ) => BookingTrackingSnapshot | null;
  pushBookingChatEvent: (driverId: string, bookingId: string, message: unknown) => void;
  pushBookingNudgeEvent: (
    driverId: string,
    bookingId: string,
    nudge: {
      fromRole: "driver" | "passenger";
      fromName: string;
      message: string;
      createdAtIso: string;
    },
  ) => void;
  pushBookingTrackingUpdate: (driverId: string, bookingId: string) => void;
  broadcastTelemetrySnapshot: () => void;
  clearDriverLivePresence: (driverId: string) => void;
  executeSafeCancellation: (input: {
    srv: RunningDriverAgentServer;
    bookingId: string;
    actor: CancellationActor;
    reason: string;
    cancelledAtIso?: string;
  }) => Promise<SafeCancellationResult>;
  verifyPassengerBookingToken: (
    driverId: string,
    bookingId: string,
    token: string,
  ) => boolean;
}
