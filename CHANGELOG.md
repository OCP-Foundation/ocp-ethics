# Changelog

All notable changes to the OCP Ethics Module. APIs changed incompatibly in 2.1.0
during hardening. There are
no tagged releases of the hardened code yet, so everything below is listed
under "Unreleased (2.1.0 hardening)".

## Unreleased (2.1.0 hardening)

### Breaking changes

Python (`sdk/python/ocp/ethics`)

- `EVL` requires `pur`, `consent_mgr` and `eal`; constructing it without any of
  them raises `ValueError`. A mode that enables `cascade_check` also requires a
  `cascade_breaker`.
- `PUR.scan` returns a `list` of matches (possibly empty), not a single match or
  `None`. All matching patterns are reported, warn-severity ones as warnings.
- `ConsentManager` requires a `verifier` (fn(token) -> bool). Without one every
  token is rejected (fail closed); `insecure_allow_unsigned=True` exists for
  tests only. Tokens must carry `token_id`, `scope`, `basis`, `issued_at`,
  `expires_at`, `issuer` and a non-empty `signature`.
- Consent tokens must carry an `audience` equal to the receiver whenever the
  receiver is known; a token without `audience` no longer satisfies such a
  check. `subject` binding is enforced when the message names a
  `consent_subject`.
- Consent scope matching is on dot boundaries (`healthcare` covers
  `healthcare.oncology`, not `healthcarex`); timestamps without a time zone are
  invalid (expired); revocation is by token id **and** content hash.
  `ConsentToken` gained `k_value`, `subject` and `audience`.
- EAL entries use snake_case field names and the canonical hash/serialisation of
  `specs/CANONICAL.md` (SHA3-256 over canonical JSON including `signature`;
  `null` members omitted; timestamps `YYYY-MM-DDTHH:MM:SS.mmmZ`). Old hashes and
  camelCase entries are not compatible. `verify_chain` checks signatures when a
  verifier is configured and compares against an anchor.
- `EVLCode` serialises as the wire string `EVL-001` (and codes `EVL-013`
  bias disclosure missing in strict mode, `EVL-014` malformed message and
  `EVL-015` internal error were added).
- `HybridSigner` requires an explicit post-quantum provider; no PQ
  implementation ships. The policy option `accept_classical_only` now defaults
  to `False`.
- OAuth PKCE is RFC 7636 compliant (S256, 43-128 character verifiers); verifiers
  and challenges that previously passed may now be rejected.
- `ZKComplianceProver` raises unless constructed with `simulate=True`; it is a
  simulation, not zero-knowledge.
- `TransparencyCard.to_json()` refuses to emit a card that violates the schema;
  `TransparencyCard.minimal(agent_id)` builds a valid minimal card.
- Human approvals must carry both `message_id` and `task_hash`, fresh, signed,
  and from an approver different from the sender; the autonomy gate is derived
  from message domains, not from a sender flag.

Bridges and gateways

- A2A gateway: `handle_a2a_task(request, credentials=...)` takes a credentials
  argument; the constructor requires an `evl` and uses a pluggable
  `authenticator`; sender identity comes only from the authenticated
  credential. Tasks complete only if a `task_handler` is configured.
- MCP bridge: tools return real results or MCP tool errors instead of
  fabricated "queued" statuses; `ocp_share_knowledge` needs `evl` and
  `sender_id`.
- Commerce bridge: paid exchanges stay `pending` until a `SettlementProvider`
  confirms.
- Gateway configs expose an exact-path route allow-list
  ([gateway/ROUTES.md](gateway/ROUTES.md)).

TypeScript / browser

- `EAL.verifyChain()` is now `async` (returns `Promise<boolean>`) and must be
  awaited. EAL entries use snake_case canonical keys.
- `EVL` takes a config object that must include `pur`, `consentMgr` and `eal`;
  `ConsentManager` takes an options object and, without a `verifier`, rejects
  every token.

Go and Rust

- Go: `NewConsentManager(verifier)` and `NewEVL(pur, consent, eal, opts...)`
  return errors and require their components; `NewEAL(nodeID, signer, verifier)`;
  `NewPUR(verifier)`.
- Rust: `ConsentManager::new(Option<Arc<dyn ConsentVerifier>>)`;
  `EVL::new(pur, consent, eal)` returns `Result` and requires its components; `EAL::verify_chain(Option<&Anchor>)`.

### Added

- JSON Schema updates (`schemas/ethics/`): `$id` on every schema, offline-resolvable
  cross-schema `$ref`, `additionalProperties: false` for closed objects, hex
  patterns for hashes, canonical timestamp pattern, `evl_code` pattern, required
  non-empty signatures, `k_value`/`subject`/`audience` on consent tokens.
- `tests/test_schema_ethics.py` (schema conformance, positive and negative) and
  `tests/test_integration_bridges_evl.py` / `tests/test_integration_quickstart.py`
  (A2A gateway and MCP bridge against a real EVL; README Quick Start).
- `specs/CANONICAL.md` (normative canonical serialisation) and cross-language EAL
  test vectors.
- `SECURITY.md`, `docs/KNOWN-LIMITATIONS.md`, `LICENSE`.
- IETF drafts updated: error code table EVL-001..EVL-015, consent token fields,
  binding, scope, expiry, revocation and signature rules.

### Changed

- README rewritten to describe actual status: not audited, feature table
  separating implemented / simulation-only / external-component / unverified;
  test counts come from real runs; the unverifiable "104 tests" badge was
  removed.

### Known unverified

- The Go and Rust SDKs were compiled and tested on 2026-11-07 (Go 1.27.3, rustc 1.99.1). On 2026-11-08 both were re-run, with the Go race detector (`-race`) enabled: no data races reported. Neither SDK has had fuzzing or an external audit. `go.sum` and `Cargo.lock` were generated during these runs.
