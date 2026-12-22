import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  matchesServiceRoleFilter,
  normalizeZone,
  resolveDefaultJobTitle,
  type AgentAvailabilityStatus,
  type AgentCancellationPolicySummary,
  type AgentPaymentPolicy,
  type AgentReputationSummary,
  type AgentSafetyCapability,
  type AgentVehicleSpecs,
  type AgentWorkingHoursSummary,
  type ComplianceDeclaration,
  type Ed25519PublicKeyJwk,
  type ServiceRole,
  type VehicleClass,
} from "@openride/protocol";

export interface DirectoryAgentDiscoveryProfile {
  availabilityStatus?: AgentAvailabilityStatus;
  workingHours?: AgentWorkingHoursSummary;
  vehicleSpecs?: AgentVehicleSpecs;
  languages?: string[];
  reputation?: AgentReputationSummary;
  paymentPolicy?: AgentPaymentPolicy;
  cancellationPolicy?: AgentCancellationPolicySummary;
  safetyCapabilities?: AgentSafetyCapability[];
  acceptsOnDemand?: boolean;
}

export interface DirectoryAgentRecord {
  driverId: string;
  agentDid?: string;
  keyThumbprint?: string;
  publicKeyJwk?: Ed25519PublicKeyJwk;
  displayName: string;
  jobTitle: string;
  primaryRole: ServiceRole;
  serviceRoles: ServiceRole[];
  capabilities?: Record<string, unknown>;
  attestations?: string[];
  cardSignatureVerified?: boolean;
  signedAtIso?: string;
  url: string;
  city: string;
  state: string;
  coverageZones: string[];
  h3Cells: string[];
  vehicleClass: VehicleClass;
  acceptsScheduled: boolean;
  acceptsOnDemand?: boolean;
  supportsHandoff: boolean;
  compliance: ComplianceDeclaration;
  availabilityStatus?: AgentAvailabilityStatus;
  workingHours?: AgentWorkingHoursSummary;
  vehicleSpecs?: AgentVehicleSpecs;
  languages?: string[];
  reputation?: AgentReputationSummary;
  paymentPolicy?: AgentPaymentPolicy;
  cancellationPolicy?: AgentCancellationPolicySummary;
  safetyCapabilities?: AgentSafetyCapability[];
  sourceDirectory: string;
  registeredAtIso: string;
  expiresAtIso: string;
}

export interface DirectoryStoreQuery {
  city?: string;
  state?: string;
  zone?: string;
  role?: string;
  agentDid?: string;
  verifiedOnly?: boolean;
  vehicleClass?: VehicleClass;
  supportsHandoff?: boolean;
  h3SearchCells?: ReadonlySet<string>;
  onlineOnly?: boolean;
  feature?: string;
  minPassengers?: number;
  paymentMode?: "pix_on_pickup" | "tap_to_pay_on_pickup" | "pix_api_prepaid" | "card_preauth_byok";
  minRating?: number;
}

interface RawRow {
  driver_id: string;
  agent_did: string | null;
  key_thumbprint: string | null;
  public_key_jwk_json: string | null;
  display_name: string;
  job_title: string | null;
  primary_role: string | null;
  service_roles_json: string | null;
  capabilities_json: string | null;
  attestations_json: string | null;
  card_signature_verified: number | null;
  signed_at_iso: string | null;
  url: string;
  city: string;
  state: string;
  coverage_zones_json: string;
  h3_cells_json: string;
  vehicle_class: VehicleClass;
  accepts_scheduled: number;
  supports_handoff: number;
  compliance_json: string;
  discovery_profile_json: string | null;
  source_directory: string;
  registered_at_iso: string;
  expires_at_iso: string;
}

function rowToRecord(row: RawRow): DirectoryAgentRecord {
  const primaryRole = (row.primary_role || "mobility.passenger.private") as ServiceRole;
  const parsedRoles = row.service_roles_json
    ? (JSON.parse(row.service_roles_json) as ServiceRole[])
    : [primaryRole];
  const serviceRoles = parsedRoles.length > 0 ? parsedRoles : [primaryRole];
  let profile: DirectoryAgentDiscoveryProfile | undefined;
  if (row.discovery_profile_json) {
    try {
      profile = JSON.parse(row.discovery_profile_json) as DirectoryAgentDiscoveryProfile;
    } catch {
      profile = undefined;
    }
  }
  return {
    driverId: row.driver_id,
    agentDid: row.agent_did ?? undefined,
    keyThumbprint: row.key_thumbprint ?? undefined,
    publicKeyJwk: row.public_key_jwk_json
      ? (JSON.parse(row.public_key_jwk_json) as Ed25519PublicKeyJwk)
      : undefined,
    displayName: row.display_name,
    jobTitle: row.job_title || resolveDefaultJobTitle(primaryRole),
    primaryRole,
    serviceRoles,
    capabilities: row.capabilities_json
      ? (JSON.parse(row.capabilities_json) as Record<string, unknown>)
      : undefined,
    attestations: row.attestations_json
      ? (JSON.parse(row.attestations_json) as string[])
      : undefined,
    cardSignatureVerified:
      row.card_signature_verified !== null && row.card_signature_verified !== undefined
        ? Boolean(row.card_signature_verified)
        : undefined,
    signedAtIso: row.signed_at_iso ?? undefined,
    url: row.url,
    city: row.city,
    state: row.state,
    coverageZones: JSON.parse(row.coverage_zones_json) as string[],
    h3Cells: JSON.parse(row.h3_cells_json) as string[],
    vehicleClass: row.vehicle_class,
    acceptsScheduled: Boolean(row.accepts_scheduled),
    acceptsOnDemand: profile?.acceptsOnDemand,
    supportsHandoff: Boolean(row.supports_handoff),
    compliance: JSON.parse(row.compliance_json) as ComplianceDeclaration,
    availabilityStatus: profile?.availabilityStatus,
    workingHours: profile?.workingHours,
    vehicleSpecs: profile?.vehicleSpecs,
    languages: profile?.languages,
    reputation: profile?.reputation,
    paymentPolicy: profile?.paymentPolicy,
    cancellationPolicy: profile?.cancellationPolicy,
    safetyCapabilities: profile?.safetyCapabilities,
    sourceDirectory: row.source_directory,
    registeredAtIso: row.registered_at_iso,
    expiresAtIso: row.expires_at_iso,
  };
}

export class SqliteDirectoryStore {
  private readonly db: DatabaseSync;

  constructor(dbPath = ":memory:") {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS federated_agents (
        driver_id TEXT PRIMARY KEY,
        agent_did TEXT,
        key_thumbprint TEXT,
        public_key_jwk_json TEXT,
        display_name TEXT NOT NULL,
        job_title TEXT NOT NULL DEFAULT 'Motorista Particular',
        primary_role TEXT NOT NULL DEFAULT 'mobility.passenger.private',
        service_roles_json TEXT NOT NULL DEFAULT '["mobility.passenger.private"]',
        capabilities_json TEXT,
        attestations_json TEXT,
        card_signature_verified INTEGER NOT NULL DEFAULT 0,
        signed_at_iso TEXT,
        url TEXT NOT NULL,
        city TEXT NOT NULL,
        state TEXT NOT NULL,
        coverage_zones_json TEXT NOT NULL,
        h3_cells_json TEXT NOT NULL,
        vehicle_class TEXT NOT NULL,
        accepts_scheduled INTEGER NOT NULL,
        supports_handoff INTEGER NOT NULL,
        compliance_json TEXT NOT NULL,
        discovery_profile_json TEXT,
        source_directory TEXT NOT NULL,
        registered_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_directory_expiry ON federated_agents (expires_at_iso);
    `);

    // Backward-compatible migrations for pre-Wave-16 directory.sqlite databases (v0.7/v0.8/v0.15)
    const cols = this.db
      .prepare(`PRAGMA table_info(federated_agents)`)
      .all() as Array<{ name: string }>;
    const colNames = new Set(cols.map((c) => c.name));
    const additions: Array<[string, string]> = [
      ["agent_did", "TEXT"],
      ["key_thumbprint", "TEXT"],
      ["public_key_jwk_json", "TEXT"],
      ["job_title", "TEXT NOT NULL DEFAULT 'Motorista Particular'"],
      ["primary_role", "TEXT NOT NULL DEFAULT 'mobility.passenger.private'"],
      ["service_roles_json", `TEXT NOT NULL DEFAULT '["mobility.passenger.private"]'`],
      ["capabilities_json", "TEXT"],
      ["attestations_json", "TEXT"],
      ["card_signature_verified", "INTEGER NOT NULL DEFAULT 0"],
      ["signed_at_iso", "TEXT"],
      ["discovery_profile_json", "TEXT"],
    ];
    for (const [col, def] of additions) {
      if (!colNames.has(col)) {
        this.db.exec(`ALTER TABLE federated_agents ADD COLUMN ${col} ${def};`);
      }
    }
    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_directory_primary_role ON federated_agents (primary_role);
      CREATE INDEX IF NOT EXISTS idx_directory_agent_did ON federated_agents (agent_did);
    `);
  }

  get(driverId: string): DirectoryAgentRecord | undefined {
    const row = this.db
      .prepare(`SELECT * FROM federated_agents WHERE driver_id = ?`)
      .get(driverId) as unknown as RawRow | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  upsert(record: DirectoryAgentRecord): void {
    const primaryRole = record.primaryRole || "mobility.passenger.private";
    const serviceRoles =
      record.serviceRoles && record.serviceRoles.length > 0
        ? record.serviceRoles
        : [primaryRole];
    const jobTitle = record.jobTitle || resolveDefaultJobTitle(primaryRole);

    const discoveryProfile: DirectoryAgentDiscoveryProfile = {
      availabilityStatus: record.availabilityStatus,
      workingHours: record.workingHours,
      vehicleSpecs: record.vehicleSpecs,
      languages: record.languages,
      reputation: record.reputation,
      paymentPolicy: record.paymentPolicy,
      cancellationPolicy: record.cancellationPolicy,
      safetyCapabilities: record.safetyCapabilities,
      acceptsOnDemand: record.acceptsOnDemand,
    };
    const hasDiscoveryProfile = Object.values(discoveryProfile).some((v) => v !== undefined);

    this.db
      .prepare(
        `INSERT INTO federated_agents (
          driver_id, agent_did, key_thumbprint, public_key_jwk_json, display_name,
          job_title, primary_role, service_roles_json, capabilities_json, attestations_json,
          card_signature_verified, signed_at_iso,
          url, city, state, coverage_zones_json,
          h3_cells_json, vehicle_class, accepts_scheduled, supports_handoff,
          compliance_json, discovery_profile_json, source_directory, registered_at_iso, expires_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(driver_id) DO UPDATE SET
          agent_did = excluded.agent_did,
          key_thumbprint = excluded.key_thumbprint,
          public_key_jwk_json = excluded.public_key_jwk_json,
          display_name = excluded.display_name,
          job_title = excluded.job_title,
          primary_role = excluded.primary_role,
          service_roles_json = excluded.service_roles_json,
          capabilities_json = excluded.capabilities_json,
          attestations_json = excluded.attestations_json,
          card_signature_verified = excluded.card_signature_verified,
          signed_at_iso = excluded.signed_at_iso,
          url = excluded.url,
          city = excluded.city,
          state = excluded.state,
          coverage_zones_json = excluded.coverage_zones_json,
          h3_cells_json = excluded.h3_cells_json,
          vehicle_class = excluded.vehicle_class,
          accepts_scheduled = excluded.accepts_scheduled,
          supports_handoff = excluded.supports_handoff,
          compliance_json = excluded.compliance_json,
          discovery_profile_json = excluded.discovery_profile_json,
          source_directory = excluded.source_directory,
          registered_at_iso = excluded.registered_at_iso,
          expires_at_iso = excluded.expires_at_iso`,
      )
      .run(
        record.driverId,
        record.agentDid ?? null,
        record.keyThumbprint ?? null,
        record.publicKeyJwk ? JSON.stringify(record.publicKeyJwk) : null,
        record.displayName,
        jobTitle,
        primaryRole,
        JSON.stringify(serviceRoles),
        record.capabilities ? JSON.stringify(record.capabilities) : null,
        record.attestations ? JSON.stringify(record.attestations) : null,
        record.cardSignatureVerified ? 1 : 0,
        record.signedAtIso ?? null,
        record.url,
        record.city,
        record.state,
        JSON.stringify(record.coverageZones),
        JSON.stringify(record.h3Cells),
        record.vehicleClass,
        record.acceptsScheduled ? 1 : 0,
        record.supportsHandoff ? 1 : 0,
        JSON.stringify(record.compliance),
        hasDiscoveryProfile ? JSON.stringify(discoveryProfile) : null,
        record.sourceDirectory,
        record.registeredAtIso,
        record.expiresAtIso,
      );
  }

  pruneExpired(nowIso: string = new Date().toISOString()): number {
    const res = this.db
      .prepare(`DELETE FROM federated_agents WHERE expires_at_iso <= ?`)
      .run(nowIso);
    return Number(res.changes);
  }

  query(filter: DirectoryStoreQuery = {}, nowIso: string = new Date().toISOString()): DirectoryAgentRecord[] {
    const rows = this.db
      .prepare(`SELECT * FROM federated_agents WHERE expires_at_iso > ? ORDER BY driver_id ASC`)
      .all(nowIso) as unknown as RawRow[];

    const records = rows.map(rowToRecord);
    const wantedCity = filter.city ? normalizeZone(filter.city) : undefined;
    const wantedState = filter.state ? filter.state.trim().toUpperCase() : undefined;
    const wantedZone = filter.zone ? normalizeZone(filter.zone) : undefined;

    return records.filter((rec) => {
      if (wantedCity && normalizeZone(rec.city) !== wantedCity) return false;
      if (wantedState && rec.state.toUpperCase() !== wantedState) return false;
      if (wantedZone && !rec.coverageZones.some((z) => normalizeZone(z) === wantedZone)) {
        return false;
      }
      if (filter.role && !matchesServiceRoleFilter(rec.serviceRoles, filter.role)) return false;
      if (filter.agentDid && rec.agentDid !== filter.agentDid) return false;
      if (filter.verifiedOnly) {
        if (rec.compliance.verificationLevel !== "kyc_verified") return false;
        // RT-P1-5: Any DID-bearing agent returned as kyc_verified MUST have local Proof-of-Possession verified.
        if (rec.agentDid && !rec.cardSignatureVerified) return false;
      }
      if (filter.vehicleClass && rec.vehicleClass !== filter.vehicleClass) return false;
      if (filter.supportsHandoff !== undefined && rec.supportsHandoff !== filter.supportsHandoff) {
        return false;
      }
      if (filter.h3SearchCells && filter.h3SearchCells.size > 0) {
        const hit = rec.h3Cells.some((cell) => filter.h3SearchCells!.has(cell));
        if (!hit) return false;
      }
      if (filter.onlineOnly && rec.availabilityStatus !== "online_available") {
        return false;
      }
      if (filter.feature) {
        const wantedFeat = filter.feature.trim().toLowerCase();
        const feats = rec.vehicleSpecs?.features ?? [];
        if (!feats.some((f) => f.toLowerCase() === wantedFeat)) return false;
      }
      if (filter.minPassengers !== undefined && Number.isFinite(filter.minPassengers)) {
        const cap =
          rec.vehicleSpecs?.maxPassengers ??
          (rec.vehicleClass === "van" ? 7 : 4);
        if (cap < filter.minPassengers) return false;
      }
      if (filter.paymentMode && rec.paymentPolicy?.defaultMode !== filter.paymentMode) {
        return false;
      }
      if (filter.minRating !== undefined && Number.isFinite(filter.minRating)) {
        const avg = rec.reputation?.approvedRatingAvg;
        if (avg === null || avg === undefined || avg < filter.minRating) return false;
      }
      return true;
    });
  }

  remove(driverId: string): boolean {
    const res = this.db.prepare(`DELETE FROM federated_agents WHERE driver_id = ?`).run(driverId);
    return Number(res.changes) > 0;
  }

  close(): void {
    this.db.close();
  }
}
