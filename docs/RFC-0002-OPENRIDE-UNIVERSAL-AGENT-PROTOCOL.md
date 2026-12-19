# RFC-0002: OpenRide Universal Service & Dispatch Agent Protocol (A2A v1.0 Extension)

- **Extension URI:** `https://openride.dev/ext/dispatch/v2` (backward-compatible superset of RFC-0001 `https://openride.dev/ext/mobility/v1`)
- **Status:** Draft (`experimental-ext-dispatch` candidate)
- **Version:** `0.2.0`
- **Date:** `2026-12-19`
- **License:** Apache-2.0
- **Supersedes / Extends:** [RFC-0001](./RFC-0001-OPENRIDE-MOBILITY-EXTENSION.md) (`v0.1.0` remains supported for legacy passenger mobility agents)
- **Reference Implementation:** `https://github.com/augustoheiss/openride` (TypeScript `@a2a-js/sdk` + Python `a2a-sdk` interop)

---

## 1. Abstract & Motivation

[RFC-0001](./RFC-0001-OPENRIDE-MOBILITY-EXTENSION.md) established a zero-commission, A2A v1.0 + MCP profile for scheduled private passenger rides (`sedan`, `suv`, `executive`, `van`). However, real-world local logistics and mobility span a far wider set of physical services — roadside towing (*guinchos*), freight & moving, non-profit cost-sharing carpools (BlaBlaCar model), local courier deliveries, and multi-agent commercial fulfillment (e.g., a Restaurant Agent chaining with a Delivery Agent).

Today, all of these verticals remain locked inside centralized platform silos because intermediaries control two assets:
1. **Provider identity and reputation** (bound to proprietary platform databases); and
2. **Real-time spatial discovery** (who performs which role, where, and under what compliance posture).

**RFC-0002** generalizes OpenRide into a **Universal Service & Dispatch Protocol** over A2A v1.0 + MCP by introducing:
- **Sovereign Public Identity (`did:key` / Ed25519)** and **self-signed `AgentCard`s**;
- **Public `serviceRole` (`jobTitle`) taxonomy and role-specific capability profiles**;
- **LGPD-compliant Verifiable Compliance Attestations** (cryptographic proofs of document verification with **Zero PII** published);
- **Bilateral Deterministic `PolicyGuard`** (commercial profit floors for paid providers AND legal cost-sharing ceilings for non-EAR carpools);
- **Multi-Agent Composition & Cross-Role Chaining** (enabling independent agents such as merchants and couriers to fulfill composite orders with direct peer-to-peer Pix/AP2 settlement and zero platform commission).

---

## 2. Conventions and Terminology

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"NOT RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in **BCP 14** ([RFC 2119](https://datatracker.ietf.org/doc/html/rfc2119), [RFC 8174](https://datatracker.ietf.org/doc/html/rfc8174)) when, and only when, they appear in all capitals.

- **Provider Agent:** An autonomous A2A v1.0 agent acting on behalf of an independent human operator, cooperative, or merchant (driver, tow truck operator, courier, moving crew, carpool host, restaurant).
- **Requester Agent:** An A2A v1.0 client acting on behalf of a consumer or another agent (personal AI assistant, web gateway, mobile client).
- **Sovereign Agent Identity (`agentDid`):** A cryptographic public identifier derived from an Ed25519 public key (`did:key`), independent of hosting domain or directory operator.
- **Service Role (`serviceRole`):** A standardized hierarchical dot-separated machine identifier (e.g., `roadside.tow_truck`) paired with a human-readable `jobTitle` (e.g., `"Guincho Plataforma 24h"`).
- **Verifiable Attestation:** A signed compact JWS issued by a trusted verifier node attesting compliance claims about an `agentDid` without disclosing raw personal documents.
- **Federated Directory Node:** Any independent server indexing signed `AgentCard` records by `serviceRole` and H3 spatial cells and optionally syncing with peer directory nodes.

---

## 3. Sovereign Public Identity (`did:key` / Ed25519) & Signed AgentCards

1. Every compliant v2 Provider Agent **MUST** possess an **Ed25519** asymmetric key pair (`alg: "EdDSA"`, `crv: "Ed25519"`).
2. The agent's public key **MUST** be exposed publicly as:
   - `agentDid`: a `did:key` URI encoding the Ed25519 public key with multicodec prefix `0xed01` and base58btc multibase prefix `z` (e.g., `did:key:z6Mk...`), **AND**
   - `publicKeyJwk`: the matching RFC 8037 OKP JWK (`{ kty: "OKP", crv: "Ed25519", x: "<base64url>", alg: "EdDSA" }`) alongside its RFC 7638 JWK Thumbprint (`keyThumbprint`, SHA-256 base64url).
3. The private key **MUST NEVER** be exposed in public endpoints, logs, backups without envelope encryption, or `AgentCard` metadata.
4. **Self-Signed `AgentCard`:** A compliant Provider Agent **MUST** sign its `AgentCard` (excluding the `signatures` array itself, serialized via RFC 8785 JSON Canonicalization Scheme — JCS) using its Ed25519 private key and populate `AgentCard.signatures[]` with a compact JWS (`protected: { alg: "EdDSA", typ: "openride-card+jws", kid: "<agentDid>" }`).
5. **Identity Portability:** A Provider Agent **MAY** change its hosting server, gateway, or URL at any time. By continuing to sign its `AgentCard` with the same Ed25519 private key, its `agentDid`, Verifiable Attestations, and signed historical receipts remain cryptographically valid across all Federated Directory Nodes.
6. **Key Rotation:** If an agent rotates keys, it **SHOULD** publish a signed `keyRotationProof` linking `previousAgentDid -> agentDid` signed by both the old and new private keys for a transition window.
7. **Right to Erasure (LGPD Art. 18):** Because `agentDid` is an opaque cryptographic identifier containing zero personal data, unpublishing the `AgentCard` and letting short directory TTLs expire removes the provider from active discovery without leaving PII behind in peer directories.

---

## 4. LGPD Public-by-Design & Verifiable Compliance Attestations (Zero PII)

### 4.1 Zero-PII Public Invariant
1. Every public `AgentCard`, directory listing, and attestation payload **MUST** pass a fail-fast Zero-PII guard (`assertNoPiiInAgentCardMetadata`) prior to network binding and prior to directory ingestion.
2. Public discovery records **MUST NOT** contain:
   - National personal IDs (e.g., Brazilian CPF, RG, CNH registration numbers);
   - Personal residential street addresses or personal mobile phone numbers;
   - Exact vehicle license plates;
   - Bank account numbers, Pix keys, or private pricing floors.
3. Exact street pickup/dropoff addresses, vehicle license plates (for boarding/tow safety), and direct payment settlement instructions (EMV BR Code Pix) **MUST** only be exchanged after a booking reaches `HELD` or `CONFIRMED`.

### 4.2 Verifiable Compliance Attestations (`openride-attestation+jws`)
To verify regulatory compliance (driver's license, EAR, vehicle registration, tow equipment, merchant CNPJ) **without centralizing or leaking personal documents**:

1. A Verifier Node (e.g., `did:web:openride.network`, a municipal registry, a towing guild, or a cooperative) inspects documents inside an ephemeral encrypted vault (`AES-256-GCM`) and purges raw files immediately after decision (preserving LGPD data minimization).
2. Upon approval, the Verifier Node signs a compact JWS (`alg: "EdDSA"`, `typ: "openride-attestation+jws"`) whose payload conforms to:

```json
{
  "attestationId": "att_01J...",
  "protocol": "openride-attestation-v2",
  "issuerDid": "did:web:openride.network",
  "issuerDisplayName": "OpenRide Pilot Verifier",
  "subjectDid": "did:key:z6Mk...",
  "serviceRole": "roadside.tow_truck",
  "verificationLevel": "kyc_verified",
  "claims": {
    "identityVerified": true,
    "cnhValid": true,
    "cnhCategory": "C",
    "earConfirmed": false,
    "crlvConfirmed": true,
    "appInsuranceConfirmed": false,
    "equipmentVerified": ["flatbed_plataforma", "wheel_skates"]
  },
  "issuedAtIso": "2026-12-19T16:00:00Z",
  "expiresAtIso": "2027-12-19T16:00:00Z"
}
```

3. Requester Agents and Federated Directories **MUST** verify the issuer's public key (resolved via `https://<issuer-domain>/.well-known/openride-issuer.json` with SSRF pinning) and check `expiresAtIso > now` before trusting any attestation badge.
4. Verifier Nodes **SHOULD** expose a lightweight revocation list (`GET /.well-known/openride-revocations.json`) containing only revoked `attestationId`s and timestamps (zero PII) so suspended or expired credentials are rejected network-wide.

### 4.3 Role-Scoped Compliance Matrix (Brazil Baseline)

| `serviceRole` | Identity Verified | CNH Required | EAR Required | CRLV-e Required | Pricing Guardrail Mode |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `mobility.passenger.private` | REQUIRED | B/C/D/E | **REQUIRED** | REQUIRED | Commercial Floor (`minFare`, `minNetPerKm`) |
| `mobility.carpool.cost_share` | REQUIRED | B/C/D/E | **NOT REQUIRED** | REQUIRED | **Legal Cost-Share Ceiling** (strictly non-profit) |
| `roadside.tow_truck` | REQUIRED | B/C/D/E | NOT REQUIRED | REQUIRED | Commercial Floor + Equipment/Weight Match |
| `roadside.assistance` | REQUIRED | Optional (if motorized) | NOT REQUIRED | If motorized | Commercial Floor + Service Capability Match |
| `logistics.freight.*` / `logistics.moving.*` | REQUIRED | B/C/D/E | Optional / RNTRC | REQUIRED | Commercial Floor + Payload/Volume/Helpers |
| `logistics.delivery.moto` | REQUIRED | A / AB | Optional (municipal) | REQUIRED | Commercial Floor + Max Parcel Weight |
| `logistics.delivery.bicycle` | REQUIRED | NOT REQUIRED | NOT REQUIRED | NOT REQUIRED | Commercial Floor + Max Distance/Weight |
| `commerce.merchant.*` | REQUIRED (CNPJ/MEI) | NOT REQUIRED | NOT REQUIRED | NOT REQUIRED | Catalog Price + Prep-Time SLA |

---

## 5. Standardized `serviceRole` (`jobTitle`) Taxonomy & AgentCard Extension

### 5.1 Hierarchical Role Namespaces
A Provider Agent **MUST** declare at least one `serviceRole` matching `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$` and a human-readable `jobTitle` (2–64 chars, zero PII).

Standardized v0.2 namespaces:
- **`mobility.*`**
  - `mobility.passenger.private` — Private scheduled/on-demand passenger transport (RFC-0001 compatible).
  - `mobility.carpool.cost_share` — Non-profit intercity/commuter cost-sharing carpool with driver-defined corridors and fixed meeting waypoints.
  - `mobility.pet` — Dedicated pet transport (*táxi dog* / veterinary & grooming transfers).
  - `mobility.accessible` — Wheelchair-accessible / PCD / non-emergency medical transport.
  - `mobility.charter_van` — Scheduled group van / school / university / tourism shuttle.
- **`roadside.*`**
  - `roadside.tow_truck` — Flatbed (*plataforma*), wheel-lift (*asa delta*), or heavy vehicle towing.
  - `roadside.assistance` — Mobile battery jumpstart/replacement, tire change, locksmith, fuel delivery.
- **`logistics.*`**
  - `logistics.delivery.moto` / `logistics.delivery.bicycle` / `logistics.delivery.car` — Local point-to-point parcel, pharmacy, retail, and food delivery.
  - `logistics.freight.light` — Utility vans / pickups (*Fiorino, Kombi, HR, VUC*) for local freight.
  - `logistics.moving.heavy` — Residential/commercial moving trucks (*baú 3/4, toco, truck*) with optional moving helpers.
  - `logistics.rural` — Rural/agricultural flatbed, machinery, and farm-supply haulage.
- **`commerce.*`**
  - `commerce.merchant.restaurant` — Food preparation agent exposing menu quoting and `READY_FOR_PICKUP` handoff hooks.
  - `commerce.merchant.pharmacy` / `commerce.merchant.retail` — Local retail order fulfillment agents.

Custom community extensions **MAY** use `x.<namespace>.<role>` until standardized in a subsequent RFC.

### 5.2 `OpenRideUniversalAgentMetadata` Schema (`ext/dispatch/v2`)
Published inside `AgentCard.capabilities.extensions` under URI `https://openride.dev/ext/dispatch/v2`:

```json
{
  "protocolVersion": "0.2.0",
  "agentId": "agt-curitiba-tow-01",
  "agentDid": "did:key:z6Mk...",
  "keyThumbprint": "base64url-sha256-jkt",
  "publicKeyJwk": {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": "...",
    "alg": "EdDSA"
  },
  "displayName": "Guincho Plataforma Sul",
  "jobTitle": "Guincho Plataforma 24h (Leves & SUVs)",
  "primaryRole": "roadside.tow_truck",
  "serviceRoles": ["roadside.tow_truck", "roadside.assistance"],
  "serviceArea": {
    "city": "Curitiba",
    "state": "PR",
    "coverageZones": ["Centro", "BR-277", "CIC", "Batel"],
    "h3Cells": ["89a8100c5b3ffff"]
  },
  "capabilities": {
    "roadside.tow_truck": {
      "towBedType": "flatbed_plataforma",
      "maxVehicleWeightKg": 3500,
      "maxGarageHeightCm": 240,
      "hasWheelSkates": true,
      "hasWinch": true,
      "operates24h": true
    }
  },
  "settlementRails": ["pix_direct", "ap2_ed25519"],
  "acceptsScheduled": true,
  "acceptsOnDemand": true,
  "supportsHandoff": true,
  "supportsCrossRoleComposition": true,
  "attestations": ["eyJhbGciOiJFZERTQSJ9..."]
}
```

---

## 6. Federated Directory Discovery & Cryptographic Sync

To eliminate centralized databases without blockchain latency or token friction:

1. **Discovery Query:** Any Federated Directory Node **MUST** expose `GET /api/directory/discover` supporting filters:
   - `role` (exact or prefix match, e.g., `roadside.tow_truck` or `logistics.delivery.*`);
   - `city`, `state`, `zone`;
   - Spatial radius: `lat`, `lng`, `radiusRings` (H3 resolution 9 `gridDisk`);
   - Corridor match (for `mobility.carpool.cost_share`): `originH3`, `destinationH3`, `departureAfterIso`, `departureBeforeIso`, `minSeats`;
   - Trust filter: `verifiedOnly=true`, `trustedIssuerDid=...`, `agentDid=...` (direct lookup by public key!).
2. **Cryptographic Verification on Registration & Peer Sync:**
   - Before storing or rebroadcasting an agent record received via `POST /api/directory/register` or `syncFromPeerDirectory()`, a directory node **MUST**:
     1. Enforce DNS-pinned anti-SSRF validation on the agent URL and `AgentCard.supportedInterfaces[].url`;
     2. Verify the Ed25519 self-signature in `AgentCard.signatures[]` against `publicKeyJwk` / `agentDid`;
     3. Validate the schema and run `assertNoPiiInAgentCardMetadata()`;
     4. Verify `expiresAtIso > now` and prevent overwriting a fresher signed card with an older timestamp (`signedAtIso` monotonicity prevents replay/downgrade attacks by rogue peer directories).
3. **Standalone Self-Hosted Agents:** Any operator hosting their own server (`https://provider.example.com/.well-known/agent-card.json`) **MAY** register with one or more independent Federated Directory Nodes; peer gossip propagates the signed card across the network without central approval.

---

## 7. Domain Action Envelopes, Bilateral PolicyGuard & Carpool Mechanics

### 7.1 Generalized Envelopes (Backward-Compatible)
Alongside RFC-0001 envelopes (`openride.quote_request`, `openride.confirm_booking`, etc.), v2 defines role-aware envelopes inside A2A `Part` (`mediaType: "application/json"`):

1. `openride.service_quote_request` — Carries `requestId`, `requesterId`, `serviceRole`, `correlationId?`, `pickup`, `dropoff?`, `scheduledAtIso`, `quantity` (default `1`; e.g., seats for carpool or helpers for moving), `maxBudgetCents?`, `allowHandoff`, and `rolePayload` (validated against the role's Zod schema).
2. `openride.carpool_publish_route` / `openride.carpool_query_routes` — Allows `mobility.carpool.cost_share` agents to advertise scheduled routes with ordered H3 corridor cells, **driver-chosen fixed pickup/dropoff meeting points**, `seatsTotal`, `seatsAvailable`, and `costSharePerSeatCents`.
3. `openride.service_quote_offer` — Signed by the Provider Agent's Ed25519 key; carries `quoteId`, `providerAgentDid`, `providerUrl`, `serviceRole`, `fareCents`, `platformFeeCents: 0`, `pricingMode` (`"commercial_floor"` | `"cost_share_capped"`), `estimatedReadyAtIso?`, `estimatedDurationMin`, `validUntilIso`, `policyAudit` (`llmTokensUsed`, `passedPolicyGuard`), and `handoffChain?`.
4. `openride.confirm_booking` & `openride.cancel_booking` — Reuses RFC-0001 atomic SQLite `BEGIN IMMEDIATE` reservation, `idempotencyKey`, `quantity`/seat decrement, AP2 Ed25519 mandate verification, and direct Pix BR Code settlement.
5. `openride.fulfillment_event` — Signed lifecycle telemetry between chained agents (`PREPARING`, `READY_FOR_PICKUP`, `PICKED_UP`, `EN_ROUTE`, `ARRIVED`, `DELIVERED`, `COMPLETED`).

### 7.2 Deterministic PolicyGuard — Dual Mode (Regra 90/10 Preserved)
All routine quotes **MUST** remain 100% deterministic (`llmTokensUsed === 0`) and use **integer cents** exclusively:

1. **Commercial Floor Mode** (`mobility.passenger.private`, `roadside.tow_truck`, `logistics.*`, `commerce.*`):
   - Validates `deadheadKm <= maxDeadheadKm`, `fareCents >= minFareCents`, `netPerKmCents >= minNetPerKmCents`, `avoidZones`, working hours, and **role-specific physical constraints** (e.g., for `roadside.tow_truck`: `targetVehicleWeightKg <= maxVehicleWeightKg`, `garageHeightCm <= maxGarageHeightCm`, `requiresWheelSkates => hasWheelSkates`; rejects with `CAPABILITY_MISMATCH` if incompatible!).
2. **Legal Cost-Share Ceiling Mode** (`mobility.carpool.cost_share`):
   - Computes the deterministic maximum allowed per-seat contribution:
     `maxAllowedSeatCents = Math.floor((estimatedFuelCents(tripKm) + estimatedTollsCents) / Math.max(2, seatsOffered + 1))`
     (including the driver as one occupant sharing the cost).
   - If a proposed or configured `costSharePerSeatCents > maxAllowedSeatCents`, the `PolicyGuard` **MUST** reject with `CARPOOL_COST_CAP_EXCEEDED`.
   - Enforces fixed meeting points chosen by the driver (`pickupPointId` / `dropoffPointId`) so carpools remain incidental shared trips rather than on-demand commercial taxi dispatch.

---

## 8. Multi-Agent Composition & Cross-Role Chaining

To enable composite real-world workflows (such as ordering food from a `commerce.merchant.restaurant` agent and delivering it via an independent `logistics.delivery.moto` agent):

### 8.1 Pattern A — Requester-Orchestrated Composition (Recommended Default)
1. Requester Agent discovers and quotes **Agent 1** (`commerce.merchant.restaurant`, e.g., `R$ 35,00`, `estimatedReadyAtIso = T + 20m`, `pickup = Merchant H3`).
2. Requester Agent discovers and quotes **Agent 2** (`logistics.delivery.moto`, e.g., `R$ 12,00`, `scheduledAtIso = T + 20m`, `pickup = Merchant H3`, `dropoff = User H3`).
3. Requester Agent generates a shared `correlationId` and a 6-digit `pickupVerificationCode` (hashed in public metadata, revealed to both parties upon confirmation).
4. Requester Agent confirms both bookings atomically with independent direct settlement (`platformFeeCents = 0` on both legs). If Leg 2 fails to confirm before Leg 1 starts preparing, Requester Agent **MUST** invoke `openride.cancel_booking` on Leg 1 within its free grace window (saga rollback).
5. When Agent 1 marks the order ready, it sends a signed `openride.fulfillment_event` (`READY_FOR_PICKUP`) directly to Agent 2's callback endpoint (or via the Requester Agent relay).

### 8.2 Pattern B — Cross-Role Handoff (`openride.cross_role_handoff`)
1. Provider Agent A (e.g., a Restaurant or a Tow Truck needing a Locksmith first) invokes Provider Agent B of a **different `serviceRole`** using the same anti-loop DAG invariants from RFC-0001:
   - `visitedAgentDids[]` (cycle detection via cryptographic `agentDid`);
   - `hopCount <= maxHops` (hard cap `<= 3`);
   - `deadlineIso` strict timeout;
   - Authenticated via Ed25519 signed request or closed-network JWT Bearer.
2. Agent B returns its signed `openride.service_quote_offer` with `providerUrl` and `providerAgentDid` preserved so the Requester Agent sees **full price transparency** and settles directly with each fulfilling provider.

---

## 9. Backward Compatibility with RFC-0001 (`v0.1.0`)

1. Existing passenger driver agents **MUST** continue publishing `https://openride.dev/ext/mobility/v1` in `AgentCard.capabilities.extensions` alongside `https://openride.dev/ext/dispatch/v2` during the transition period.
2. Legacy RFC-0001 clients (including `interop/python-passenger/passenger_a2a_client.py`) **MUST** remain 100% functional without modification:
   - Incoming `openride.quote_request` envelopes automatically map to `serviceRole = "mobility.passenger.private"`.
   - Directory records without an explicit `service_roles` column default to `["mobility.passenger.private"]` on SQLite upgrade (`v0.7`/`v0.8` -> `v0.16`).
   - Legacy `driverId` remains supported as a local alias mapped 1:1 to `agentDid`.

---

## 10. Security, Threat Model & Regulatory Considerations

| Threat Vector | Protocol Mitigation |
| :--- | :--- |
| **Directory Spoofing / Agent Impersonation** | Every `AgentCard` is self-signed with the agent's Ed25519 private key (`signatures[]`); peer directories reject unsigned or tampered cards. |
| **Fake KYC / Unverified Compliance Claims** | Self-declared claims are explicitly marked `self_declared`; `kyc_verified` requires a valid Verifier JWS (`openride-attestation+jws`) from a client-trusted `issuerDid` with non-expired `expiresAtIso` and revocation check. |
| **LGPD Data Leakage in Federation** | Raw documents live exclusively in an ephemeral `AES-256-GCM` verifier vault and are purged post-decision; public cards & attestations contain **zero PII** (`assertNoPiiInAgentCardMetadata`). |
| **Illegal Commercial Use of Non-EAR Carpool** | `PolicyGuard` enforces a deterministic non-profit cost-share cap (`CARPOOL_COST_CAP_EXCEEDED`), fixed driver waypoints, and daily/weekly trip frequency caps on `mobility.carpool.cost_share`. |
| **SSRF via Self-Hosted Agent URLs or Attestation Issuers** | Mandatory DNS-pinned `assertSafeAgentUrlWithDns` + origin matching across `AgentCard`, `supportedInterfaces`, peer directory sync, and issuer `.well-known` lookups. |
| **Cross-Role Handoff Infinite Loops / Saga Orphans** | Anti-loop DAG (`visitedAgentDids`, `maxHops <= 3`, `deadlineIso`) + TTL holds + free-grace saga cancellation when a composite leg fails. |
| **LLM Prompt Injection on Pricing / Equipment** | 90/10 Rule (`llmTokensUsed = 0`) + sovereign deterministic `PolicyGuard` validating floors, caps, and physical equipment limits before any quote is emitted. |
