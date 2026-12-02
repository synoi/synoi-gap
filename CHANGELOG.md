# Changelog

All notable changes to `@synoi/gap` are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
Versioning: [Semantic Versioning](https://semver.org/)

## [Unreleased]

### Added

- `approver_ref` in `schemas/canonical-receipt-fields.json` `optional_fields` (E6 / G-11).
  A scalar string (sorted-key compact JSON of `decided_by`, `hitl_id`,
  `parent_receipt_id`, `signer_source`, `signer_device_id`, `signer_key_id`, `v`)
  that puts the human approver of a HITL decision inside the signed receipt
  bytes. Omit-when-absent, so every receipt without it keeps byte-identical
  canonical bytes. synoi-gateway (src/verify-router.ts) and synoi-control
  (src/receipts/verify-signature.ts) vendor the same addition.
- `approver_ref_members` in `schemas/canonical-receipt-fields.json` (E6-03).
  Documents the `approver_ref` member shape, including the v2 members
  `approved_request_sha256` (sha256 over JCS of `{tool, target, arguments,
  scope, expiry, decision_id}`, computed server-side) and, on invoke deny
  receipts, `presented_request_sha256` and `reason`. Documentation only: the
  signed field list (`legacy_required_fields` + `optional_fields`) is
  unchanged, so neither vendored copy needs to change and no receipt's
  canonical bytes move.
- `schemas/receipt-versions.json`: the hosted Decision Receipt version registry
  as data. Per-version signed-field lists for `hosted-v1.0` (no `degraded`),
  `hosted-v1.1` (`degraded` signed, absent = false) and `hosted-v1.2`, plus the
  `degraded_reason` codes with their grades and the `integrity_grade` enum
  (A-D). `hosted-v1.2` signs `schema_version: "hosted-v1.2"`, the computed
  `degraded` (required), `integrity_grade` (required) and `degraded_reason`
  (exactly when degraded), and reserves two optional signed fields for the
  agent registry: `agent_id` and `owner_oid` (absent when unknown, signed when
  present). `canonical-receipt-fields.json` is unchanged; its version-1 lists
  equal `hosted-v1.0` / `hosted-v1.1` here, pinned by
  `test/receipt-versions-schema.test.ts`.
- `schemas/agent.json` + `src/agents.ts` (`AGENT_KINDS`, `AGENT_STATUSES`,
  `AGENT_EVENTS`, `OWNERLESS_REASONS`, `isAgentKind`, and the `Agent`,
  `AgentOwnerEvent`, `OwnerlessAgentFinding` types): the agent + owner
  registry shape. An agent (kind `claude-code`, `cursor`, `sdk`, `openclaw`,
  `hermes` or `other`) names one accountable owner, an operator OID enrolled
  for the same tenant (a person, not a role). Owner events (`owner_assigned`,
  `owner_changed`, `retired`) are each a signed receipt; the "ownerless agent"
  finding is `no_owner` or `owner_not_enrolled`. `agent_id` / `owner_oid`
  stay OPTIONAL signed fields in `hosted-v1.2`. synoi-gateway
  (`src/agents/registry.ts`) drift-tests against this file;
  `test/agent-schema.test.ts` pins it.

### Fixed

- `DecisionStatus` lists reconciled to the eight values of GAP_SPEC 8.4 (`ok`,
  `denied`, `failed`, `deferred`, `timed_out`, `pending`, `rate_limited`,
  `refused_budget`). The TS type lacked `refused_budget`; `validateGapDecisionReceiptBody`
  rejected `rate_limited` and `refused_budget`; `openapi.yaml` and `IMPLEMENTING.md`
  carried shorter lists. The validator only widens, so every receipt that validated
  before still validates; no OID, canonical-byte or `gap_version` change.
- GAP_SPEC 8.4 now defines `pending` (waiting on a person) and `deferred` (a person
  chose to hold).

### Changed

- **Python `canonicalize` rejects integers outside +/-(2^53 - 1)** with a
  `TypeError`, matching the TypeScript side (which re-exports
  `@synoi/sraid/canonicalize`) and synoi-sraid SPEC.md Appendix A, DD-2. Before
  this, Python hashed a large integer exactly while JavaScript rounded it, so
  the two disagreed on the OID. Output for every integer already in range is
  unchanged.
- **`GapDecisionReceiptBody.decided_at_ns` is now a decimal string**, not a
  number, and the body validator requires `^(0|[1-9][0-9]*)$`. A nanosecond
  timestamp (about 1.7e18) cannot be held exactly by a JS number and is rejected
  by the canonicalizer. Type-level breaking for anyone setting it as a number;
  no SynOI code populates the field today.

## [1.1.0] - 2026-07-03

### Added

**`receipt()` one-liner (T22 packaging)**
- `receipt(input, options)`: builds and self-signs a `gap:decision_receipt` CDRO
  with a single call, using the operator's own Ed25519 key. Wraps the existing
  `computeGapOid` / `canonicalize` surface; introduces no second canonicalizer or
  hashing path (same 5-field exclusion set `computeGapOid` already strips).
- `generateReceiptKeyPair(keyId?)`: local-only Ed25519 keypair generation
  (`@noble/curves`, already a declared dependency). No network call.
- `verifyReceiptSignature(envelope, publicKey)`: local signature verification.
- `DEFAULT_VERIFY_URL_BASE`: `'https://oid.synoi.systems'`. Documented as
  PENDING -- `receipt()` never calls this URL; it only formats
  `${base}/r/<oid>` as a string. Configurable via `options.verifyUrlBase`
  (pass `null` to omit `verifyUrl`).
- No network call is made anywhere in this module, by design.

## [0.1.0] - 2026-06-24

### Added

**Core types and utilities**
- `CapabilityDeclaration`, `CapabilityGrant`, `CapabilityInvocation`, `GapDecisionReceipt`, `RevocationEvent`, `WorkflowDefinition`, `WorkflowInstance`, `StageTransition`, `ChannelEvent` CDRO types
- `computeGapOid` content-addressed OID computation (sha256 over canonical JSON)
- `canonicalize` canonical JSON serialization (exported for cross-language implementors)
- `capabilityMatches` dotted-taxonomy pattern matching
- `validateCapabilityDeclaration`, `validateCapabilityGrant`, `validateCapabilityInvocation` validators
- `isGapFailure` type guard

**Protocol fields (physical-safety hardening)**
- `provisional_block_policy` on `RevocationEventBody`: fail-closed expiry semantics for provisional blocks (PC-01)
- `required_from_binding` on `StageListen`: trusted sender validation for workflow signals (PC-02)
- `is_idempotency_replay`, `client_claimed_at_ms`, `max_offline_ttl_ms` on `GapDecisionReceiptBody` (PC-06, PC-13)
- `rate_limited` added to `DecisionStatus` union (PC-10)
- `min_approvers` on `RevocationEventBody`: L3 quorum threshold
- `authorized_approvers` on `WorkflowStage`: two-person integrity enforcement (PC-09)
- `aggregate_limits` on `CapabilityGrantBody.limits`: rolling-window financial controls (PC-24)
- `requires_operator_approval` on `WorkflowDefinitionBody`: operator gate for physical-safety workflow registration (PC-12)
- OID hash exclusion set enumerated in `GapCdroEnvelope` JSDoc (PC-20)

**Protocol rules clarified**
- `capability_declaration_oid` on `GrantedCapabilityScope`: REQUIRED for safety_class C or physical_safety=true (PC-05)
- `max_delegation_depth` default documented as 0 for physical_safety=true grants (PC-23)
- scope_narrowing `min_*` lower-bound rule documented and enforced (PC-08)

**Documentation**
- `IMPLEMENTING.md`: full protocol implementation guide with RFC 2119 conventions, conformance tier matrix, and regulatory appendix (21 CFR Part 11, IEC 62443, SOC 2)
- `USE_CASES.md`: cross-sector scenario reference (gaming, industrial, healthcare, AI pipelines, smart home, physical security)
- `OPTIONAL_CAPABILITIES_SPEC.md`: normative spec for optional ambient effects
- `CAPABILITY_TAXONOMY.md`: canonical dotted-taxonomy names for well-known capabilities across 9 domains
- `openapi.yaml`: OpenAPI 3.1.0 spec for the full GAP HTTP surface
- `ERROR_CODES.md`: machine-readable error code registry with conformance tier annotations
- `THREAT_MODEL.md`: STRIDE threat model across 12 protocol components

**Conformance**
- `test/conformance.test.ts`: 60 protocol conformance vectors (OID computation, scope_narrowing evaluation, delegation subset, idempotency behavior) with pinned cross-run hash assertions

**Python SDK** (`python/`)
- `synoi_gap.oid`: `compute_gap_oid`, `canonicalize` matching TypeScript behavior
- `synoi_gap.validate`: shape validators for CDRO envelopes, declarations, grants, invocations
- `synoi_gap.client`: `GapClient` async HTTP wrapper covering all HTTP surface endpoints

**Security**
- P0 blocker mitigations B1-B8 from cross-sector safety review (ADR-006, filed as GitHub Discussion)
- `SECURITY.md` vulnerability disclosure policy

### Security

- B1: provisional block fail-open: `provisional_block_policy.on_expiry_without_quorum` field added; physical_safety=true grants treated as `'renew'` by default
- B2: workflow signal injection: `required_from_binding` field added for sender identity pinning
- B3: delegation subset undefined: algorithm fully specified in IMPLEMENTING.md Section 5
- B4: declaration supersession downgrade: `supersedes` pointer validation rules documented
- B5: idempotency replay without re-validation: `is_idempotency_replay` field + re-validation rules in IMPLEMENTING.md Section 6
- B6: `granted_by` unbound: binding rules documented in IMPLEMENTING.md Section 4.2
- B7: negative numeric bounds bypass: scope evaluation rule documented; negative values MUST be denied for physical_safety=true
- B8: two-person integrity with no HTTP path: `authorized_approvers` field added; `/revoke/approve` endpoint documented

## C1 (2026-11-01, unreleased): `hosted-v1.4` receipt version

- `schemas/receipt-versions.json`: new entry `hosted-v1.4` (`current`), the approver-bound hosted receipt. It is the `hosted-v1.3` field list plus `approver_oid`, which is required: the enrolled operator OID (`oid-` + 64 lowercase hex) of the human who made the approval decision the receipt records (Desk spec v1 section 9). `grant_oid` is optional in it (ASSUMED). The name `hosted-v1.4` is ASSUMED.
- New top-level `refused_when_unsigned: ["approver_oid"]`. A verifier must FAIL a receipt that carries `approver_oid` under a version that does not sign it (`hosted-v1.0` to `hosted-v1.3`), not just warn. No earlier version's list changes.