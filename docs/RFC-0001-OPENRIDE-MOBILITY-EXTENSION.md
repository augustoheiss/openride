# RFC-0001: OpenRide Mobility Profile Extension for A2A v1.0

- **Extension URI:** `https://openride.dev/ext/mobility/v1` (candidate incubation URI: `https://a2a-protocol.org/extensions/mobility/v1`)
- **Status:** Draft (`experimental-ext-mobility` candidate)
- **Version:** `0.1.0`
- **Date:** `2026-12-13`
- **License:** Apache-2.0
- **Reference Implementation:** `https://github.com/augustoheiss/openride` (TypeScript `@a2a-js/sdk` + Python `a2a-sdk` interop)

---

## 1. Abstract
This specification defines a vendor-neutral **Agent2Agent (A2A v1.0) Profile Extension** for decentralized urban mobility and scheduled private passenger transport. It enables independent, opaque Driver Agents and Passenger Agents to discover capabilities without exposing sensitive personally identifiable information (PII), quote fares deterministically against private economic policies, perform authenticated federated peer handoffs when busy, and confirm atomic bookings with direct peer-to-peer settlement (zero platform commission).

## 2. Conventions and Terminology
The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"NOT RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in **BCP 14** ([RFC 2119](https://datatracker.ietf.org/doc/html/rfc2119), [RFC 8174](https://datatracker.ietf.org/doc/html/rfc8174)) when, and only when, they appear in all capitals.

## 3. AgentCard Declaration & Privacy Requirements (Zero PII)
1. A compliant Driver Agent **MUST** advertise the OpenRide extension inside `AgentCard.capabilities.extensions` using the URI `https://openride.dev/ext/mobility/v1`.
2. The `params` object of the extension **MUST** conform to `OpenRideAgentCardMetadata`:
   - `protocolVersion` (string, REQUIRED): `"0.1.0"`.
   - `driverId` (string, REQUIRED): opaque agent identifier.
   - `displayName` (string, REQUIRED): public commercial alias.
   - `serviceArea` (object, REQUIRED): `{ city, state, coverageZones[] }`.
   - `vehicleClass` (enum, REQUIRED): `"sedan" | "suv" | "executive" | "van"`.
   - `acceptsScheduled` (boolean, REQUIRED).
   - `supportsHandoff` (boolean, REQUIRED).
   - `compliance` (object, REQUIRED): `{ hasEarDeclaration, hasAppInsuranceDeclaration, verificationLevel }`.
3. A Driver Agent **MUST NOT** expose raw national identification numbers (e.g., Brazilian CPF/RG), personal mobile phone numbers, residential street addresses, vehicle license plates, bank account numbers, Pix keys, or private pricing floors in its public `AgentCard`.
4. Implementations **SHOULD** enforce a startup fail-fast PII filter against `AgentCard` metadata prior to binding network listeners.
5. Exact pickup street addresses and direct payment settlement instructions (e.g., EMV BR Code Pix payloads) **MUST** only be exchanged after a booking reaches `HELD` or `CONFIRMED`.

## 4. A2A Transport, Headers & Structured Data Envelopes
1. Compliant agents **MUST** support A2A v1.0 over `JSONRPC` (`supportedInterfaces[].protocolVersion = "1.0"`).
2. Clients activating this extension **SHOULD** include the extension URI in `Message.extensions` and in the `A2A-Extensions` header when supported by the binding.
3. Domain actions **MUST** be carried inside an A2A `Part` using structured JSON data (`mediaType: "application/json"`) discriminated by the `kind` field:
   - `openride.quote_request`
   - `openride.handoff_request`
   - `openride.counter_offer`
   - `openride.confirm_booking`
   - `openride.cancel_booking`
4. Domain responses **MUST** be emitted both as structured `Artifact` payloads and in `TaskStatus.message`, discriminated by `kind`:
   - `openride.quote_offer`
   - `openride.booking_receipt`
   - `openride.rejection`

## 5. Task Lifecycle & State Mapping
Compliant Driver Agents **MUST** map internal ride lifecycle transitions to canonical A2A v1.0 `TaskState` values as follows:

| OpenRide Domain State | Required A2A v1.0 `TaskState` | Notes |
| :--- | :--- | :--- |
| `REQUESTED` | `TASK_STATE_SUBMITTED` | Initial request acknowledged |
| `EVALUATING`, `HANDING_OFF`, `COUNTER_OFFERED`, `HELD` | `TASK_STATE_WORKING` | Local MCP evaluation, peer fan-out, or schedule lock |
| `QUOTED` | `TASK_STATE_INPUT_REQUIRED` | Valid offer awaiting passenger confirmation or counter-offer |
| `CONFIRMED` | `TASK_STATE_COMPLETED` | Atomic booking committed + settlement receipt artifact |
| `REJECTED` | `TASK_STATE_REJECTED` | Deterministic rejection with typed `RejectionCode` |
| `EXPIRED` | `TASK_STATE_FAILED` | Quote or hold TTL elapsed |
| `CANCELLED` | `TASK_STATE_CANCELED` | Explicit booking cancellation |

Per A2A v1.0 ordering rules, every `execute()` stream **MUST** publish a `Task` (or `Message`) event prior to any `TaskStatusUpdateEvent` or `TaskArtifactUpdateEvent`.

## 6. Deterministic Economic Guardrails (`PolicyGuard`)
1. Monetary calculations **MUST** avoid binary floating-point drift (integer minor units such as BRL cents are **RECOMMENDED**).
2. Routine ride quotes within declared driver policies **SHOULD** execute deterministically without invoking an LLM (`policyAudit.llmTokensUsed = 0`).
3. When an LLM is invoked to evaluate natural-language exceptions or counter-offers, its output **MUST** be treated as untrusted input and **MUST** pass a deterministic `PolicyGuard` validating `minFare`, `minNetPerKm`, `maxDeadheadKm`, and `avoidZones` before emitting an offer.
4. Any violation **MUST** result in `openride.rejection` with code `POLICY_FLOOR_VIOLATION` (or `AVOIDED_ZONE` / `DEADHEAD_EXCEEDED`).

## 7. Federated Peer Handoff Rules (Anti-Loop DAG & Peer Auth)
When a Driver Agent cannot fulfill a request due to a schedule conflict and `allowHandoff` is `true`, it **MAY** delegate an `openride.handoff_request` to trusted peers subject to strict invariants:
1. **Authentication:** Closed-network peers **MUST** authenticate handoff requests using signed credentials (e.g., short-lived JWT Bearer tokens declared under `AgentCard.securitySchemes`). Unauthenticated handoff attempts **MUST** be rejected with `UNAUTHORIZED_PEER`.
2. **Acyclic Graph (Anti-Loop):** Every handoff envelope **MUST** carry `visitedAgentIds`, `hopCount`, `maxHops` (`<= 3`), and `deadlineIso`. A receiving agent **MUST** reject with `HANDOFF_CYCLE_DETECTED` if its own `driverId` is already present in `visitedAgentIds`, with `HANDOFF_MAX_HOPS_EXCEEDED` if `hopCount > maxHops`, and with `HANDOFF_DEADLINE_EXPIRED` if current time exceeds `deadlineIso`.
3. **Provenance Preservation:** When a peer issues an offer for a handoff, both the `openride.quote_offer` and the subsequent `openride.booking_receipt` **MUST** preserve `viaHandoffFromDriverId` and the ordered `handoffChain` (e.g., `["driver-alfa", "driver-beta"]`).
4. **Direct Confirmation:** The Passenger Agent **MUST** send `openride.confirm_booking` directly to `offer.providerUrl` (the fulfilling peer's A2A endpoint).

## 8. Concurrency, Idempotency & Settlement
1. Confirming a booking **MUST** be serialized atomically per `(driverId, timeWindow)` so that no two active (`HELD` or `CONFIRMED`) bookings overlap.
2. Temporary schedule holds (`HELD`) **MUST** enforce a bounded TTL and a per-passenger concurrency cap (`HOLD_LIMIT_EXCEEDED`) to mitigate schedule-locking denial-of-service attacks.
3. `openride.confirm_booking` **MUST** require an `idempotencyKey`. Replaying a confirmed `idempotencyKey` **MUST** return the identical `RideBookingReceipt` without creating duplicate ledger entries.
4. Settlement **SHOULD** remain direct-to-driver (`platformFeeCents = 0`), supporting regional rails such as Brazilian **EMV BR Code Pix** (BCB CRC16-CCITT) and future cryptographic authorization extensions such as **AP2 (Agent Payments Protocol)**.

## 9. Security & Regulatory Considerations
Implementations operating in regulated jurisdictions (such as Brazil under Federal Law nº 13.640/2018 and LGPD Law nº 13.709/2018) **MUST** be deployed by an identifiable operator/controller responsible for user registration, municipal driver compliance (CNH EAR, APP insurance), and data-subject rights. This specification defines a neutral interoperability protocol and imposes no centralized custody of funds or personal data.
