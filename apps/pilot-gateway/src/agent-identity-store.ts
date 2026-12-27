import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { JWK } from "jose";
import {
  generateAgentIdentityKeyPair,
  signComplianceAttestation,
  type AgentIdentityKeyPair,
  type ComplianceAttestationClaims,
  type Ed25519PublicKeyJwk,
  type ServiceRole,
} from "@openride/protocol";

const KEY_ENC_PREFIX_V1 = "enc:v1:";
const KEY_ENC_PREFIX_V2 = "enc:v2:";
const KEY_ENC_AAD_V1 = Buffer.from("openride:agent-identity:v1", "utf8");
const KEY_HKDF_SALT_V2 = Buffer.from("openride:agent-identity-hkdf-salt:v2", "utf8");
const MAX_CACHED_AGENT_IDENTITIES = 500;

function deriveIdentityAesKeyV1(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      Buffer.alloc(0),
      "openride:agent-identity-at-rest:v1",
      32,
    ),
  );
}

function deriveIdentityAesKeyV2(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      KEY_HKDF_SALT_V2,
      "openride:agent-identity-at-rest:v2",
      32,
    ),
  );
}

function buildScopeAadV2(scopeId: string): Buffer {
  return Buffer.from(`openride:agent-identity:v2:${scopeId}`, "utf8");
}

function encryptPrivateJwk(privateKeyJwk: JWK, keyV2: Buffer, scopeId: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyV2, iv);
  cipher.setAAD(buildScopeAadV2(scopeId));
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(privateKeyJwk), "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return `${KEY_ENC_PREFIX_V2}${iv.toString("hex")}:${tag.toString("hex")}:${ciphertext.toString("hex")}`;
}

function decryptPrivateJwk(stored: string, keyV2: Buffer, keyV1: Buffer, scopeId: string): JWK {
  if (stored.startsWith(KEY_ENC_PREFIX_V2)) {
    const parts = stored.slice(KEY_ENC_PREFIX_V2.length).split(":");
    if (parts.length !== 3) {
      throw new Error("Malformed encrypted Ed25519 private key (v2)");
    }
    const iv = Buffer.from(parts[0]!, "hex");
    const tag = Buffer.from(parts[1]!, "hex");
    const ciphertext = Buffer.from(parts[2]!, "hex");
    const decipher = crypto.createDecipheriv("aes-256-gcm", keyV2, iv);
    decipher.setAAD(buildScopeAadV2(scopeId));
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
    return JSON.parse(plain) as JWK;
  }
  if (stored.startsWith(KEY_ENC_PREFIX_V1)) {
    const parts = stored.slice(KEY_ENC_PREFIX_V1.length).split(":");
    if (parts.length !== 3) {
      throw new Error("Malformed encrypted Ed25519 private key");
    }
    const iv = Buffer.from(parts[0]!, "hex");
    const tag = Buffer.from(parts[1]!, "hex");
    const ciphertext = Buffer.from(parts[2]!, "hex");
    const decipher = crypto.createDecipheriv("aes-256-gcm", keyV1, iv);
    decipher.setAAD(KEY_ENC_AAD_V1);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
    return JSON.parse(plain) as JWK;
  }
  return JSON.parse(stored) as JWK;
}

export interface StoredIssuerIdentity {
  issuerDid: string;
  displayName: string;
  keyThumbprint: string;
  publicKeyJwk: Ed25519PublicKeyJwk;
  privateKeyJwk: JWK;
  createdAtIso: string;
}

export interface StoredAgentPublicIdentity {
  driverId: string;
  agentDid: string;
  keyThumbprint: string;
  publicKeyJwk: Ed25519PublicKeyJwk;
  createdAtIso: string;
}

export interface StoredComplianceAttestation {
  attestationId: string;
  driverId: string;
  subjectDid: string;
  serviceRole: ServiceRole;
  jws: string;
  issuedAtIso: string;
  expiresAtIso: string;
  revokedAtIso?: string;
  revokeReason?: string;
}

export interface RevocationEntry {
  attestationId: string;
  revokedAtIso: string;
}

/**
 * Wave 16A — Persistent Sovereign Ed25519 Agent Identity & LGPD Compliance Attestation Store.
 *
 * - Encrypts all Ed25519 private keys at rest using HKDF + AES-256-GCM (AAD-bound).
 * - Issues RFC-0002 Verifiable Compliance Attestations (`openride-attestation+jws`) with ZERO PII.
 * - Maintains a zero-PII public revocation list (`/.well-known/openride-revocations.json`).
 */
export class AgentIdentityStore {
  private readonly db: DatabaseSync;
  private readonly aesKeyV1: Buffer;
  private readonly aesKeyV2: Buffer;
  private readonly issuerDisplayName: string;
  private cachedIssuer: StoredIssuerIdentity | null = null;
  private readonly cachedAgentIdentities = new Map<string, AgentIdentityKeyPair>();
  private readonly inFlightAgentIdentityCreates = new Map<string, Promise<AgentIdentityKeyPair>>();

  constructor(
    dbFilePath: string,
    encryptionSecret: string,
    issuerDisplayName: string = "OpenRide Pilot Verifier",
  ) {
    if (dbFilePath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbFilePath), { recursive: true });
    }
    this.aesKeyV1 = deriveIdentityAesKeyV1(encryptionSecret);
    this.aesKeyV2 = deriveIdentityAesKeyV2(encryptionSecret);
    this.issuerDisplayName = issuerDisplayName.trim().slice(0, 80) || "OpenRide Pilot Verifier";
    this.db = new DatabaseSync(dbFilePath);
    if (dbFilePath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS gateway_issuer_keys (
        id TEXT PRIMARY KEY,
        issuer_did TEXT NOT NULL,
        display_name TEXT NOT NULL,
        key_thumbprint TEXT NOT NULL,
        public_key_jwk_json TEXT NOT NULL,
        private_key_jwk_enc TEXT NOT NULL,
        created_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS agent_identities (
        driver_id TEXT PRIMARY KEY,
        agent_did TEXT NOT NULL UNIQUE,
        key_thumbprint TEXT NOT NULL,
        public_key_jwk_json TEXT NOT NULL,
        private_key_jwk_enc TEXT NOT NULL,
        created_at_iso TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS agent_attestations (
        attestation_id TEXT PRIMARY KEY,
        driver_id TEXT NOT NULL,
        subject_did TEXT NOT NULL,
        service_role TEXT NOT NULL,
        jws TEXT NOT NULL,
        issued_at_iso TEXT NOT NULL,
        expires_at_iso TEXT NOT NULL,
        revoked_at_iso TEXT,
        revoke_reason TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_agent_attestations_driver
        ON agent_attestations (driver_id, revoked_at_iso, expires_at_iso);
      CREATE INDEX IF NOT EXISTS idx_agent_attestations_revoked
        ON agent_attestations (revoked_at_iso);
    `);
  }

  async ensureIssuerIdentity(issuerDid: string): Promise<StoredIssuerIdentity> {
    if (this.cachedIssuer && this.cachedIssuer.issuerDid === issuerDid) {
      return this.cachedIssuer;
    }
    const row = this.db
      .prepare(`SELECT * FROM gateway_issuer_keys WHERE id = 'primary'`)
      .get() as
      | {
          issuer_did: string;
          display_name: string;
          key_thumbprint: string;
          public_key_jwk_json: string;
          private_key_jwk_enc: string;
          created_at_iso: string;
        }
      | undefined;

    if (row) {
      // Keep the persisted cryptographic keypair stable across restarts; sync issuerDid/displayName if host changed
      if (row.issuer_did !== issuerDid || row.display_name !== this.issuerDisplayName) {
        this.db
          .prepare(`UPDATE gateway_issuer_keys SET issuer_did = ?, display_name = ? WHERE id = 'primary'`)
          .run(issuerDid, this.issuerDisplayName);
      }
      const identity: StoredIssuerIdentity = {
        issuerDid,
        displayName: this.issuerDisplayName,
        keyThumbprint: row.key_thumbprint,
        publicKeyJwk: JSON.parse(row.public_key_jwk_json) as Ed25519PublicKeyJwk,
        privateKeyJwk: decryptPrivateJwk(row.private_key_jwk_enc, this.aesKeyV2, this.aesKeyV1, "issuer:primary"),
        createdAtIso: row.created_at_iso,
      };
      this.cachedIssuer = identity;
      return identity;
    }

    const generated = await generateAgentIdentityKeyPair();
    const createdAtIso = new Date().toISOString();
    const encPriv = encryptPrivateJwk(generated.privateKeyJwk, this.aesKeyV2, "issuer:primary");
    this.db
      .prepare(
        `INSERT INTO gateway_issuer_keys (
          id, issuer_did, display_name, key_thumbprint,
          public_key_jwk_json, private_key_jwk_enc, created_at_iso
        ) VALUES ('primary', ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        issuerDid,
        this.issuerDisplayName,
        generated.keyThumbprint,
        JSON.stringify(generated.publicKeyJwk),
        encPriv,
        createdAtIso,
      );

    const identity: StoredIssuerIdentity = {
      issuerDid,
      displayName: this.issuerDisplayName,
      keyThumbprint: generated.keyThumbprint,
      publicKeyJwk: generated.publicKeyJwk,
      privateKeyJwk: generated.privateKeyJwk,
      createdAtIso,
    };
    this.cachedIssuer = identity;
    return identity;
  }

  getCachedIssuerPublicDocument(): {
    issuerDid: string;
    displayName: string;
    keyThumbprint: string;
    publicKeyJwk: Ed25519PublicKeyJwk;
  } | null {
    if (!this.cachedIssuer) return null;
    return {
      issuerDid: this.cachedIssuer.issuerDid,
      displayName: this.cachedIssuer.displayName,
      keyThumbprint: this.cachedIssuer.keyThumbprint,
      publicKeyJwk: this.cachedIssuer.publicKeyJwk,
    };
  }

  private cacheAgentIdentityLru(driverId: string, identity: AgentIdentityKeyPair): void {
    this.cachedAgentIdentities.delete(driverId);
    this.cachedAgentIdentities.set(driverId, identity);
    while (this.cachedAgentIdentities.size > MAX_CACHED_AGENT_IDENTITIES) {
      const oldestKey = this.cachedAgentIdentities.keys().next().value;
      if (!oldestKey) break;
      this.cachedAgentIdentities.delete(oldestKey);
    }
  }

  async getOrCreateAgentIdentity(driverId: string): Promise<AgentIdentityKeyPair> {
    const cached = this.cachedAgentIdentities.get(driverId);
    if (cached) {
      this.cacheAgentIdentityLru(driverId, cached);
      return cached;
    }
    const pending = this.inFlightAgentIdentityCreates.get(driverId);
    if (pending) return pending;

    const task = (async (): Promise<AgentIdentityKeyPair> => {
      const row = this.db
        .prepare(`SELECT * FROM agent_identities WHERE driver_id = ?`)
        .get(driverId) as
        | {
            agent_did: string;
            key_thumbprint: string;
            public_key_jwk_json: string;
            private_key_jwk_enc: string;
          }
        | undefined;

      if (row) {
        const identity: AgentIdentityKeyPair = {
          agentDid: row.agent_did,
          keyThumbprint: row.key_thumbprint,
          publicKeyJwk: JSON.parse(row.public_key_jwk_json) as Ed25519PublicKeyJwk,
          privateKeyJwk: decryptPrivateJwk(
            row.private_key_jwk_enc,
            this.aesKeyV2,
            this.aesKeyV1,
            `driver:${driverId}`,
          ),
        };
        this.cacheAgentIdentityLru(driverId, identity);
        return identity;
      }

      const generated = await generateAgentIdentityKeyPair();
      const createdAtIso = new Date().toISOString();
      const encPriv = encryptPrivateJwk(generated.privateKeyJwk, this.aesKeyV2, `driver:${driverId}`);
      this.db
        .prepare(
          `INSERT OR IGNORE INTO agent_identities (
            driver_id, agent_did, key_thumbprint, public_key_jwk_json, private_key_jwk_enc, created_at_iso
          ) VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(
          driverId,
          generated.agentDid,
          generated.keyThumbprint,
          JSON.stringify(generated.publicKeyJwk),
          encPriv,
          createdAtIso,
        );
      // Re-read to ensure concurrent callers converge on the exact persisted keypair
      const persisted = this.db
        .prepare(`SELECT * FROM agent_identities WHERE driver_id = ?`)
        .get(driverId) as {
        agent_did: string;
        key_thumbprint: string;
        public_key_jwk_json: string;
        private_key_jwk_enc: string;
      };
      const finalIdentity: AgentIdentityKeyPair = {
        agentDid: persisted.agent_did,
        keyThumbprint: persisted.key_thumbprint,
        publicKeyJwk: JSON.parse(persisted.public_key_jwk_json) as Ed25519PublicKeyJwk,
        privateKeyJwk: decryptPrivateJwk(
          persisted.private_key_jwk_enc,
          this.aesKeyV2,
          this.aesKeyV1,
          `driver:${driverId}`,
        ),
      };
      this.cacheAgentIdentityLru(driverId, finalIdentity);
      return finalIdentity;
    })();

    this.inFlightAgentIdentityCreates.set(driverId, task);
    try {
      return await task;
    } finally {
      this.inFlightAgentIdentityCreates.delete(driverId);
    }
  }

  getPublicIdentity(driverId: string): StoredAgentPublicIdentity | null {
    const row = this.db
      .prepare(
        `SELECT driver_id, agent_did, key_thumbprint, public_key_jwk_json, created_at_iso
         FROM agent_identities WHERE driver_id = ?`,
      )
      .get(driverId) as
      | {
          driver_id: string;
          agent_did: string;
          key_thumbprint: string;
          public_key_jwk_json: string;
          created_at_iso: string;
        }
      | undefined;
    if (!row) return null;
    return {
      driverId: row.driver_id,
      agentDid: row.agent_did,
      keyThumbprint: row.key_thumbprint,
      publicKeyJwk: JSON.parse(row.public_key_jwk_json) as Ed25519PublicKeyJwk,
      createdAtIso: row.created_at_iso,
    };
  }

  async issueComplianceAttestation(input: {
    driverId: string;
    serviceRole: ServiceRole;
    verificationLevel: "self_declared" | "network_vouched" | "kyc_verified";
    claims: ComplianceAttestationClaims;
    issuedAtIso?: string;
    expiresAtIso: string;
  }): Promise<StoredComplianceAttestation> {
    if (!this.cachedIssuer) {
      throw new Error("Gateway issuer identity not initialized");
    }
    const agentIdentity = await this.getOrCreateAgentIdentity(input.driverId);
    const issuedAtIso = input.issuedAtIso ?? new Date().toISOString();
    const attestationId = `att_${crypto.randomBytes(12).toString("hex")}`;

    // Revoke superseded active attestations for the same driver+role before issuing the fresh one
    this.db
      .prepare(
        `UPDATE agent_attestations
         SET revoked_at_iso = ?, revoke_reason = 'superseded'
         WHERE driver_id = ? AND service_role = ? AND revoked_at_iso IS NULL`,
      )
      .run(issuedAtIso, input.driverId, input.serviceRole);

    const jws = await signComplianceAttestation(
      {
        attestationId,
        issuerDid: this.cachedIssuer.issuerDid,
        issuerDisplayName: this.cachedIssuer.displayName,
        subjectDid: agentIdentity.agentDid,
        serviceRole: input.serviceRole,
        verificationLevel: input.verificationLevel,
        claims: input.claims,
        issuedAtIso,
        expiresAtIso: input.expiresAtIso,
      },
      this.cachedIssuer.privateKeyJwk,
    );

    this.db
      .prepare(
        `INSERT INTO agent_attestations (
          attestation_id, driver_id, subject_did, service_role, jws, issued_at_iso, expires_at_iso
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        attestationId,
        input.driverId,
        agentIdentity.agentDid,
        input.serviceRole,
        jws,
        issuedAtIso,
        input.expiresAtIso,
      );

    return {
      attestationId,
      driverId: input.driverId,
      subjectDid: agentIdentity.agentDid,
      serviceRole: input.serviceRole,
      jws,
      issuedAtIso,
      expiresAtIso: input.expiresAtIso,
    };
  }

  listActiveAttestationJws(driverId: string, nowMs: number = Date.now()): string[] {
    const nowIso = new Date(nowMs).toISOString();
    const rows = this.db
      .prepare(
        `SELECT jws FROM agent_attestations
         WHERE driver_id = ? AND revoked_at_iso IS NULL AND expires_at_iso > ?
         ORDER BY issued_at_iso DESC`,
      )
      .all(driverId, nowIso) as Array<{ jws: string }>;
    return rows.map((r) => r.jws);
  }

  listActiveAttestedRoles(driverId: string, nowMs: number = Date.now()): Set<string> {
    const nowIso = new Date(nowMs).toISOString();
    const rows = this.db
      .prepare(
        `SELECT DISTINCT service_role FROM agent_attestations
         WHERE driver_id = ? AND revoked_at_iso IS NULL AND expires_at_iso > ?`,
      )
      .all(driverId, nowIso) as Array<{ service_role: string }>;
    return new Set(rows.map((r) => r.service_role));
  }

  revokeDriverAttestations(
    driverId: string,
    reason: string,
    nowIso: string = new Date().toISOString(),
  ): number {
    const res = this.db
      .prepare(
        `UPDATE agent_attestations
         SET revoked_at_iso = ?, revoke_reason = ?
         WHERE driver_id = ? AND revoked_at_iso IS NULL`,
      )
      .run(nowIso, reason.slice(0, 120), driverId);
    return Number(res.changes ?? 0);
  }

  listRevocations(limit = 5000, nowIso: string = new Date().toISOString()): RevocationEntry[] {
    const safeLimit = Math.max(1, Math.min(50_000, Math.floor(limit)));
    // SEC-P1-4: Only serve unexpired revocations so old expired records never crowd out active revocations!
    const rows = this.db
      .prepare(
        `SELECT attestation_id, revoked_at_iso
         FROM agent_attestations
         WHERE revoked_at_iso IS NOT NULL AND expires_at_iso > ?
         ORDER BY revoked_at_iso DESC
         LIMIT ?`,
      )
      .all(nowIso, safeLimit) as Array<{ attestation_id: string; revoked_at_iso: string }>;
    return rows.map((r) => ({
      attestationId: r.attestation_id,
      revokedAtIso: r.revoked_at_iso,
    }));
  }

  listActiveAttestationsSummary(
    driverId: string,
    nowMs: number = Date.now(),
  ): Array<{
    attestationId: string;
    serviceRole: string;
    issuedAtIso: string;
    expiresAtIso: string;
  }> {
    const nowIso = new Date(nowMs).toISOString();
    const rows = this.db
      .prepare(
        `SELECT attestation_id, service_role, issued_at_iso, expires_at_iso
         FROM agent_attestations
         WHERE driver_id = ? AND revoked_at_iso IS NULL AND expires_at_iso > ?
         ORDER BY issued_at_iso DESC`,
      )
      .all(driverId, nowIso) as Array<{
      attestation_id: string;
      service_role: string;
      issued_at_iso: string;
      expires_at_iso: string;
    }>;
    return rows.map((r) => ({
      attestationId: r.attestation_id,
      serviceRole: r.service_role,
      issuedAtIso: r.issued_at_iso,
      expiresAtIso: r.expires_at_iso,
    }));
  }

  /** Checks whether an Ed25519 agent private key row still exists in SQLite for a driver (used for LGPD postcondition check). */
  hasAgentIdentity(driverId: string): boolean {
    const row = this.db
      .prepare(`SELECT 1 AS hit FROM agent_identities WHERE driver_id = ? LIMIT 1`)
      .get(driverId);
    return Boolean(row);
  }

  /** LGPD Art. 18 erasure: revokes active attestations, anonymizes driver/DID links on revocation rows, and purges Ed25519 private key from disk */
  deleteAgentIdentity(driverId: string, nowIso: string = new Date().toISOString()): number {
    this.cachedAgentIdentities.delete(driverId);
    const revoked = this.revokeDriverAttestations(driverId, "account_deleted_lgpd", nowIso);
    const anonOwner = `deleted:${crypto.randomBytes(8).toString("hex")}`;
    // Retain only zero-PII attestation_id + revoked_at_iso for the public revocation list; scrub driver_id, subject_did & jws
    this.db
      .prepare(
        `UPDATE agent_attestations
         SET driver_id = ?, subject_did = 'did:key:zDeleted', jws = ''
         WHERE driver_id = ?`,
      )
      .run(anonOwner, driverId);
    this.db.prepare(`DELETE FROM agent_identities WHERE driver_id = ?`).run(driverId);
    return revoked;
  }

  close(): void {
    this.cachedAgentIdentities.clear();
    this.cachedIssuer = null;
    this.db.close();
  }
}

export function deriveIssuerDidFromBaseUrl(baseUrl: string): string {
  try {
    const u = new URL(baseUrl);
    const hostPart = u.port
      ? `${u.hostname.toLowerCase()}%3A${u.port}`
      : u.hostname.toLowerCase();
    return `did:web:${hostPart}`;
  } catch {
    return "did:web:openride.network";
  }
}
