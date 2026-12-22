import { AgentCard } from "@a2a-js/sdk";
import { DefaultAgentCardResolver } from "@a2a-js/sdk/client";
import { gridDisk, latLngToCell } from "h3-js";
import {
  AgentAvailabilityStatusSchema,
  AgentCancellationPolicySummarySchema,
  AgentPaymentPolicySchema,
  AgentReputationSummarySchema,
  AgentSafetyCapabilitySchema,
  AgentVehicleSpecsSchema,
  AgentWorkingHoursSummarySchema,
  DID_KEY_RE,
  Ed25519PublicKeyJwkSchema,
  OPENRIDE_DISPATCH_EXTENSION_URI,
  OPENRIDE_EXTENSION_URI,
  OPENRIDE_PROTOCOL_VERSION,
  OpenRideAgentCardMetadataSchema,
  OpenRideUniversalAgentMetadataSchema,
  ServiceRoleSchema,
  assertNoPiiInAgentCardMetadata,
  publicKeyJwkToDidKey,
  resolveDefaultJobTitle,
  verifyAgentCardSelfSignature,
  verifyComplianceAttestation,
  type Ed25519PublicKeyJwk,
  type GeoPoint,
  type ServiceRole,
  type VehicleClass,
} from "@openride/protocol";
import { z } from "zod";
import { SqliteDirectoryStore, type DirectoryAgentRecord } from "./directory-store.js";
import { assertSafeAgentUrlWithDns, createPinnedSafeFetch } from "./ssrf-guard.js";

// LGPD privacy-by-design (Wave 24): H3 resolution 7 (~1.22 km edge / ~5.16 km² neighborhood hexagon)
// prevents pinpointing a driver's residential block from public /api/directory/discover h3Cells.
export const H3_DIR_RESOLUTION = 7;

export function computeCoarseDirectoryH3Cells(baseLocation: GeoPoint): string[] {
  return gridDisk(latLngToCell(baseLocation.lat, baseLocation.lng, H3_DIR_RESOLUTION), 1);
}

export interface FederatedDirectoryOptions {
  nodeId: string;
  dbPath?: string;
  allowLoopback?: boolean;
  defaultTtlSeconds?: number;
  requestTimeoutMs?: number;
  /** Optional map (or provider) of trusted issuer did:web -> Ed25519 publicKeyJwk for verifying kyc_verified attestations */
  trustedIssuerKeys?:
    | ReadonlyMap<string, Ed25519PublicKeyJwk>
    | (() => ReadonlyMap<string, Ed25519PublicKeyJwk>);
  /** Optional set (or provider) of revoked attestation IDs */
  revokedAttestationIds?: ReadonlySet<string> | (() => ReadonlySet<string>);
}

export interface RegisterAgentInput {
  url: string;
  baseLocation?: GeoPoint;
  ttlSeconds?: number;
  nowMs?: number;
  /** Optional per-call override (only for trusted local gateway registrations in real mode) */
  allowLoopbackOverride?: boolean;
  /** True ONLY when invoked internally by the gateway itself for a locally KYC-approved driver */
  trustedLocalRegistration?: boolean;
}

export interface DiscoverAgentsQuery {
  city?: string;
  state?: string;
  zone?: string;
  role?: string;
  agentDid?: string;
  verifiedOnly?: boolean;
  vehicleClass?: VehicleClass;
  supportsHandoff?: boolean;
  lat?: number;
  lng?: number;
  radiusRings?: number;
  onlineOnly?: boolean;
  feature?: string;
  minPassengers?: number;
  paymentMode?: "pix_on_pickup" | "tap_to_pay_on_pickup" | "pix_api_prepaid" | "card_preauth_byok";
  paymentMethod?: string;
  minRating?: number;
  nowMs?: number;
}

const PeerDiscoveryResponseSchema = z.object({
  agents: z.array(
    z.object({
      driverId: z.string().min(2),
      agentDid: z.string().regex(DID_KEY_RE).optional(),
      keyThumbprint: z.string().min(32).max(128).optional(),
      publicKeyJwk: Ed25519PublicKeyJwkSchema.optional(),
      displayName: z.string().min(2),
      jobTitle: z.string().min(2).max(80).optional(),
      primaryRole: ServiceRoleSchema.optional(),
      serviceRoles: z.array(ServiceRoleSchema).min(1).max(8).optional(),
      capabilities: z.record(z.string(), z.unknown()).optional(),
      attestations: z.array(z.string().min(20).max(4096)).max(16).optional(),
      cardSignatureVerified: z.boolean().optional(),
      signedAtIso: z.string().datetime({ offset: true }).optional(),
      url: z.string().url(),
      city: z.string().min(2),
      state: z.string().length(2),
      coverageZones: z.array(z.string().min(2)).min(1),
      h3Cells: z.array(z.string()).default([]),
      vehicleClass: z.enum(["sedan", "suv", "executive", "van"]).default("sedan"),
      acceptsScheduled: z.boolean().default(true),
      acceptsOnDemand: z.boolean().optional(),
      supportsHandoff: z.boolean().default(true),
      compliance: z.object({
        hasEarDeclaration: z.boolean(),
        hasAppInsuranceDeclaration: z.boolean(),
        verificationLevel: z.enum(["self_declared", "network_vouched", "kyc_verified"]),
      }),
      availabilityStatus: AgentAvailabilityStatusSchema.optional(),
      workingHours: AgentWorkingHoursSummarySchema.optional(),
      vehicleSpecs: AgentVehicleSpecsSchema.optional(),
      languages: z.array(z.string().min(2).max(16)).max(8).optional(),
      reputation: AgentReputationSummarySchema.optional(),
      paymentPolicy: AgentPaymentPolicySchema.optional(),
      cancellationPolicy: AgentCancellationPolicySummarySchema.optional(),
      safetyCapabilities: z.array(AgentSafetyCapabilitySchema).max(8).optional(),
      registeredAtIso: z.string().datetime({ offset: true }),
      expiresAtIso: z.string().datetime({ offset: true }),
    }),
  ),
});

export class FederatedDirectoryService {
  private readonly store: SqliteDirectoryStore;
  private readonly allowLoopback: boolean;
  private readonly defaultTtlSeconds: number;
  private readonly requestTimeoutMs: number;
  private readonly peerDirectories = new Set<string>();

  constructor(private readonly options: FederatedDirectoryOptions) {
    this.store = new SqliteDirectoryStore(options.dbPath ?? ":memory:");
    this.allowLoopback = options.allowLoopback ?? false;
    this.defaultTtlSeconds = options.defaultTtlSeconds ?? 120;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 3000;
  }

  get nodeId(): string {
    return this.options.nodeId;
  }

  listPeerDirectories(): string[] {
    return [...this.peerDirectories];
  }

  private resolveTrustedIssuerKeys(): ReadonlyMap<string, Ed25519PublicKeyJwk> {
    if (!this.options.trustedIssuerKeys) return new Map();
    return typeof this.options.trustedIssuerKeys === "function"
      ? this.options.trustedIssuerKeys()
      : this.options.trustedIssuerKeys;
  }

  private resolveRevokedAttestationIds(): ReadonlySet<string> | undefined {
    if (!this.options.revokedAttestationIds) return undefined;
    return typeof this.options.revokedAttestationIds === "function"
      ? this.options.revokedAttestationIds()
      : this.options.revokedAttestationIds;
  }

  private async verifyAttestationsAgainstTrustedIssuers(
    attestations: ReadonlyArray<string> | undefined,
    subjectDid: string | undefined,
    nowMs: number,
  ): Promise<{
    verifiedAttestations: string[];
    verifiedKycRoles: Set<ServiceRole>;
    hasVerifiedKyc: boolean;
  }> {
    if (!attestations || attestations.length === 0 || !subjectDid) {
      return { verifiedAttestations: [], verifiedKycRoles: new Set(), hasVerifiedKyc: false };
    }
    const trustedKeys = this.resolveTrustedIssuerKeys();
    if (trustedKeys.size === 0) {
      return { verifiedAttestations: [], verifiedKycRoles: new Set(), hasVerifiedKyc: false };
    }
    const revokedIds = this.resolveRevokedAttestationIds();
    const verifiedAttestations: string[] = [];
    const verifiedKycRoles = new Set<ServiceRole>();
    let hasVerifiedKyc = false;

    for (const jws of attestations) {
      try {
        const parts = jws.split(".");
        if (parts.length !== 3) continue;
        const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8")) as {
          kid?: unknown;
        };
        const issuerDid = typeof header.kid === "string" ? header.kid : "";
        const issuerPub = trustedKeys.get(issuerDid);
        if (!issuerPub) continue;
        const verified = await verifyComplianceAttestation(jws, issuerPub, {
          expectedIssuerDid: issuerDid,
          expectedSubjectDid: subjectDid,
          nowMs,
          revokedAttestationIds: revokedIds,
        });
        verifiedAttestations.push(jws);
        if (verified.payload.verificationLevel === "kyc_verified") {
          hasVerifiedKyc = true;
          verifiedKycRoles.add(verified.payload.serviceRole);
        }
      } catch {
        // Ignore invalid/untrusted/revoked/expired attestation tokens
      }
    }
    return { verifiedAttestations, verifiedKycRoles, hasVerifiedKyc };
  }

  /**
   * Actively fetches and verifies /.well-known/agent-card.json before registering an agent.
   * Enforces SSRF guard, A2A OpenRide extension schema, and LGPD zero-PII guard.
   */
  async registerAgent(input: RegisterAgentInput): Promise<DirectoryAgentRecord> {
    const effectiveAllowLoopback = input.allowLoopbackOverride ?? this.allowLoopback;
    const parsedUrl = await assertSafeAgentUrlWithDns(input.url, {
      allowLoopback: effectiveAllowLoopback,
    });
    const normalizedUrl = parsedUrl.toString().replace(/\/+$/, "");

    const pinnedFetch = createPinnedSafeFetch({
      allowLoopback: effectiveAllowLoopback,
      timeoutMs: this.requestTimeoutMs,
    });

    const resolver = new DefaultAgentCardResolver({ fetchImpl: pinnedFetch });
    // Trailing slash ensures path-prefixed agent URLs (e.g. /a2a/:driverId) resolve .well-known/agent-card.json cleanly
    const card = await resolver.resolve(`${normalizedUrl}/`);

    // 2nd-order SSRF defense: validate every interface URL advertised inside the AgentCard
    const cardInterfaces = Array.isArray((card as { supportedInterfaces?: Array<{ url?: string }> }).supportedInterfaces)
      ? (card as { supportedInterfaces?: Array<{ url?: string }> }).supportedInterfaces!
      : [];
    for (const iface of cardInterfaces) {
      if (iface?.url) {
        const safeIface = await assertSafeAgentUrlWithDns(iface.url, {
          allowLoopback: effectiveAllowLoopback,
        });
        if (safeIface.origin !== parsedUrl.origin) {
          throw new Error(
            `AgentCard interface origin '${safeIface.origin}' does not match registered origin '${parsedUrl.origin}'`,
          );
        }
      }
    }

    const extV1 = card.capabilities?.extensions?.find((e) => e.uri === OPENRIDE_EXTENSION_URI);
    const extV2 = card.capabilities?.extensions?.find(
      (e) => e.uri === OPENRIDE_DISPATCH_EXTENSION_URI,
    );
    if (!extV1?.params && !extV2?.params) {
      throw new Error(
        `Agent at '${normalizedUrl}' does not advertise required extension '${OPENRIDE_EXTENSION_URI}' or '${OPENRIDE_DISPATCH_EXTENSION_URI}'`,
      );
    }

    const metaV1 = extV1?.params ? OpenRideAgentCardMetadataSchema.parse(extV1.params) : null;
    if (metaV1) {
      assertNoPiiInAgentCardMetadata(metaV1);
    }

    const metaV2 = extV2?.params
      ? OpenRideUniversalAgentMetadataSchema.parse(extV2.params)
      : null;
    if (metaV2) {
      assertNoPiiInAgentCardMetadata(metaV2);
      const derivedDid = publicKeyJwkToDidKey(metaV2.publicKeyJwk);
      if (derivedDid !== metaV2.agentDid) {
        throw new Error(
          `Agent at '${normalizedUrl}' has mismatched publicKeyJwk and agentDid '${metaV2.agentDid}'`,
        );
      }
    }

    let cardSignatureVerified = false;
    let signedAtIso: string | undefined;
    if (Array.isArray(card.signatures) && card.signatures.length > 0) {
      const sigResult = await verifyAgentCardSelfSignature(
        AgentCard.toJSON(card) as Record<string, unknown>,
        metaV2?.agentDid,
      );
      cardSignatureVerified = sigResult.valid;
      signedAtIso = sigResult.signedAtIso;
    }

    const nowMs = input.nowMs ?? Date.now();
    const ttlSeconds = Math.max(5, Math.min(3600, input.ttlSeconds ?? this.defaultTtlSeconds));

    const driverId = metaV1?.driverId ?? metaV2!.agentId;
    const displayName = metaV1?.displayName ?? metaV2!.displayName;
    const serviceArea = metaV1?.serviceArea ?? metaV2!.serviceArea;
    const primaryRole: ServiceRole = metaV2?.primaryRole ?? "mobility.passenger.private";
    const serviceRoles: ServiceRole[] =
      metaV2 && metaV2.serviceRoles.length > 0 ? metaV2.serviceRoles : [primaryRole];
    const jobTitle = metaV2?.jobTitle ?? resolveDefaultJobTitle(primaryRole);

    const attCheck = await this.verifyAttestationsAgainstTrustedIssuers(
      metaV2?.attestations,
      metaV2?.agentDid,
      nowMs,
    );
    // RT-P1-5: Every declared serviceRole MUST be backed by a matching kyc_verified attestation
    // (blocks cross-role escalation, e.g. bicycle delivery attestation claiming passenger rides).
    const allDeclaredRolesVerified =
      serviceRoles.length > 0 && serviceRoles.every((role) => attCheck.verifiedKycRoles.has(role));
    const hasTrustedCryptoKyc = cardSignatureVerified && allDeclaredRolesVerified;

    const computedH3Cells = input.baseLocation
      ? gridDisk(
          latLngToCell(input.baseLocation.lat, input.baseLocation.lng, H3_DIR_RESOLUTION),
          1,
        )
      : (metaV2?.serviceArea.h3Cells ?? []);

    // Zero-Trust KYC level: NEVER grant `kyc_verified` to untrusted external cards based on
    // self-declared metadata, unverified attestation strings, or mismatched serviceRole!
    let effectiveVerificationLevel: "self_declared" | "network_vouched" | "kyc_verified";
    if (input.trustedLocalRegistration) {
      effectiveVerificationLevel =
        metaV1?.compliance.verificationLevel ??
        (hasTrustedCryptoKyc ? "kyc_verified" : "self_declared");
    } else if (hasTrustedCryptoKyc) {
      effectiveVerificationLevel = "kyc_verified";
    } else if (metaV1?.compliance.verificationLevel === "network_vouched") {
      effectiveVerificationLevel = "network_vouched";
    } else {
      effectiveVerificationLevel = "self_declared";
    }

    const record: DirectoryAgentRecord = {
      driverId,
      agentDid: metaV2?.agentDid,
      keyThumbprint: metaV2?.keyThumbprint,
      publicKeyJwk: metaV2?.publicKeyJwk,
      displayName,
      jobTitle,
      primaryRole,
      serviceRoles,
      capabilities: metaV2?.capabilities,
      attestations: input.trustedLocalRegistration
        ? metaV2?.attestations
        : attCheck.verifiedAttestations.length > 0
          ? attCheck.verifiedAttestations
          : undefined,
      cardSignatureVerified,
      signedAtIso,
      url: normalizedUrl,
      city: serviceArea.city,
      state: serviceArea.state,
      coverageZones: serviceArea.coverageZones,
      h3Cells: computedH3Cells,
      vehicleClass: metaV1?.vehicleClass ?? metaV2?.vehicleSpecs?.vehicleClass ?? "sedan",
      acceptsScheduled: metaV1?.acceptsScheduled ?? metaV2?.acceptsScheduled ?? true,
      acceptsOnDemand: metaV2?.acceptsOnDemand,
      supportsHandoff: metaV1?.supportsHandoff ?? metaV2?.supportsHandoff ?? true,
      compliance: {
        hasEarDeclaration: metaV1?.compliance.hasEarDeclaration ?? false,
        hasAppInsuranceDeclaration: metaV1?.compliance.hasAppInsuranceDeclaration ?? false,
        verificationLevel: effectiveVerificationLevel,
      },
      availabilityStatus: metaV2?.availabilityStatus,
      workingHours: metaV2?.workingHours,
      vehicleSpecs: metaV2?.vehicleSpecs,
      languages: metaV2?.languages,
      reputation: metaV2?.reputation,
      paymentPolicy: metaV2?.paymentPolicy,
      cancellationPolicy: metaV2?.cancellationPolicy,
      safetyCapabilities: metaV2?.safetyCapabilities,
      sourceDirectory: this.options.nodeId,
      registeredAtIso: new Date(nowMs).toISOString(),
      expiresAtIso: new Date(nowMs + ttlSeconds * 1000).toISOString(),
    };

    this.store.pruneExpired(new Date(nowMs).toISOString());

    // SEC-P1-10: Prevent an external registration from hijacking an active driverId bound to a
    // different Ed25519 DID, downgrading a signed AgentCard to unsigned, or replaying a stale signedAtIso.
    if (!input.trustedLocalRegistration) {
      const existing = this.store.get(driverId);
      if (existing && Date.parse(existing.expiresAtIso) > nowMs) {
        if (existing.agentDid && record.agentDid !== existing.agentDid) {
          throw new Error(
            `Agent '${driverId}' is already bound to a different cryptographic DID ('${existing.agentDid}') and cannot be overwritten.`,
          );
        }
        if (existing.cardSignatureVerified && !record.cardSignatureVerified) {
          throw new Error(
            `Cannot downgrade cryptographically signed agent '${driverId}' with an unsigned AgentCard.`,
          );
        }
        if (
          existing.signedAtIso &&
          record.signedAtIso &&
          Date.parse(record.signedAtIso) < Date.parse(existing.signedAtIso)
        ) {
          throw new Error(
            `Stale AgentCard replay rejected for '${driverId}' (signedAtIso older than existing record).`,
          );
        }
      }
    }

    this.store.upsert(record);
    return record;
  }

  discover(query: DiscoverAgentsQuery = {}): DirectoryAgentRecord[] {
    const nowIso = new Date(query.nowMs ?? Date.now()).toISOString();

    let h3SearchCells: Set<string> | undefined;
    if (query.lat !== undefined && query.lng !== undefined) {
      const center = latLngToCell(query.lat, query.lng, H3_DIR_RESOLUTION);
      const rings = Math.max(0, Math.min(10, query.radiusRings ?? 3));
      h3SearchCells = new Set(gridDisk(center, rings));
    }

    return this.store.query(
      {
        city: query.city,
        state: query.state,
        zone: query.zone,
        role: query.role,
        agentDid: query.agentDid,
        verifiedOnly: query.verifiedOnly,
        vehicleClass: query.vehicleClass,
        supportsHandoff: query.supportsHandoff,
        h3SearchCells,
        onlineOnly: query.onlineOnly,
        feature: query.feature,
        minPassengers: query.minPassengers,
        paymentMode: query.paymentMode,
        minRating: query.minRating,
      },
      nowIso,
    );
  }

  /**
   * Pulls active agents from an independent peer directory node, re-validating every record
   * against SSRF & LGPD PII invariants before merging locally (true decentralized federation).
   */
  async syncFromPeerDirectory(
    peerDirectoryBaseUrl: string,
    nowMs: number = Date.now(),
  ): Promise<{ syncedCount: number; skippedCount: number }> {
    const safePeer = await assertSafeAgentUrlWithDns(peerDirectoryBaseUrl, {
      allowLoopback: this.allowLoopback,
    });
    const base = safePeer.toString().replace(/\/+$/, "");
    this.peerDirectories.add(base);

    const pinnedFetch = createPinnedSafeFetch({
      allowLoopback: this.allowLoopback,
      timeoutMs: this.requestTimeoutMs,
      requiredOrigin: safePeer.origin,
    });
    const res = await pinnedFetch(`${base}/api/directory/discover`, {
      method: "GET",
    });

    if (!res.ok) {
      throw new Error(`Peer directory '${base}' returned HTTP ${res.status}`);
    }

    const parsed = PeerDiscoveryResponseSchema.parse(await res.json());
    let syncedCount = 0;
    let skippedCount = 0;

    for (const agent of parsed.agents) {
      try {
        const expMs = Date.parse(agent.expiresAtIso);
        const regMs = Date.parse(agent.registeredAtIso);
        if (!Number.isFinite(expMs) || expMs <= nowMs) {
          skippedCount += 1;
          continue;
        }
        // Protect locally registered authoritative records AND cross-peer DID ownership from hijacking
        const existingLocal = this.store.get(agent.driverId);
        if (existingLocal && Date.parse(existingLocal.expiresAtIso) > nowMs) {
          if (existingLocal.sourceDirectory === this.options.nodeId) {
            skippedCount += 1;
            continue;
          }
          // RT-P1-5: Never let Peer B hijack a driverId bound to a different cryptographic DID from Peer A!
          if (existingLocal.agentDid && agent.agentDid !== existingLocal.agentDid) {
            skippedCount += 1;
            continue;
          }
          if (
            existingLocal.sourceDirectory !== base &&
            (existingLocal.cardSignatureVerified || !agent.agentDid)
          ) {
            skippedCount += 1;
            continue;
          }
        }

        // Protect against signedAtIso downgrade replay and future-timestamp poisoning from peer directories
        const peerSignedAtMs = agent.signedAtIso ? Date.parse(agent.signedAtIso) : Number.NaN;
        const sanitizedPeerSignedAtIso =
          Number.isFinite(peerSignedAtMs) && peerSignedAtMs <= nowMs + 5 * 60_000
            ? new Date(peerSignedAtMs).toISOString()
            : undefined;
        if (existingLocal?.signedAtIso) {
          if (
            !sanitizedPeerSignedAtIso ||
            Date.parse(sanitizedPeerSignedAtIso) < Date.parse(existingLocal.signedAtIso)
          ) {
            skippedCount += 1;
            continue;
          }
        }
        if (agent.agentDid && agent.publicKeyJwk) {
          if (publicKeyJwkToDidKey(agent.publicKeyJwk) !== agent.agentDid) {
            skippedCount += 1;
            continue;
          }
        }

        const peerAttCheck = await this.verifyAttestationsAgainstTrustedIssuers(
          agent.attestations,
          agent.agentDid,
          nowMs,
        );
        // RT-P1-5: NEVER promote synced peer records to `kyc_verified` without local Proof-of-Possession
        // (fetching & verifying the signed AgentCard directly at agent.url via registerAgent).
        const safePeerVerificationLevel =
          agent.compliance.verificationLevel === "network_vouched"
            ? ("network_vouched" as const)
            : ("self_declared" as const);

        const safeAgentUrl = await assertSafeAgentUrlWithDns(agent.url, {
          allowLoopback: this.allowLoopback,
        });
        const validatedMeta = OpenRideAgentCardMetadataSchema.parse({
          protocolVersion: OPENRIDE_PROTOCOL_VERSION,
          driverId: agent.driverId,
          displayName: agent.displayName,
          serviceArea: {
            city: agent.city,
            state: agent.state,
            coverageZones: agent.coverageZones,
          },
          vehicleClass: agent.vehicleClass,
          acceptsScheduled: agent.acceptsScheduled,
          supportsHandoff: agent.supportsHandoff,
          compliance: agent.compliance,
        });
        assertNoPiiInAgentCardMetadata(validatedMeta);
        assertNoPiiInAgentCardMetadata({
          displayName: agent.displayName,
          jobTitle: agent.jobTitle,
          capabilities: agent.capabilities,
        });

        const primaryRole: ServiceRole = agent.primaryRole ?? "mobility.passenger.private";
        const serviceRoles: ServiceRole[] =
          agent.serviceRoles && agent.serviceRoles.length > 0
            ? agent.serviceRoles
            : [primaryRole];
        const jobTitle = agent.jobTitle ?? resolveDefaultJobTitle(primaryRole);

        const clampedExpMs = Math.min(expMs, nowMs + 3600 * 1000);
        const normalizedRegIso = Number.isFinite(regMs)
          ? new Date(Math.min(regMs, nowMs)).toISOString()
          : new Date(nowMs).toISOString();

        this.store.upsert({
          ...agent,
          // Never blindly trust peer-claimed cardSignatureVerified or unverified kyc_verified without local cryptographic check
          cardSignatureVerified: false,
          signedAtIso: sanitizedPeerSignedAtIso,
          attestations:
            peerAttCheck.verifiedAttestations.length > 0
              ? peerAttCheck.verifiedAttestations
              : undefined,
          compliance: {
            ...agent.compliance,
            verificationLevel: safePeerVerificationLevel,
          },
          primaryRole,
          serviceRoles,
          jobTitle,
          url: safeAgentUrl.toString().replace(/\/+$/, ""),
          registeredAtIso: normalizedRegIso,
          expiresAtIso: new Date(clampedExpMs).toISOString(),
          sourceDirectory: base,
        });
        syncedCount += 1;
      } catch {
        skippedCount += 1;
      }
    }

    return { syncedCount, skippedCount };
  }

  removeAgent(driverId: string): boolean {
    return this.store.remove(driverId);
  }

  close(): void {
    this.store.close();
  }
}
