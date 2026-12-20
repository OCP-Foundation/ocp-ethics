# Known limitations

Status: reference implementation, not security-audited. This list is
deliberately blunt. See also [SECURITY.md](../SECURITY.md).

## Not verified

- **Go SDK (`sdk/go`) and Rust SDK (`sdk/rust`) were compiled and tested on
  2026-11-07** (Go 1.27.3: `go vet` clean, 89 tests / 395 with subtests; rustc
  1.99.1: 104 tests). They replay the shared vectors in `sdk/test-vectors/`
  (canonical EAL hash, tag normalisation, Ed25519 approval vector). The Go tests
  also pass with the race detector (`-race`, no data races reported). Not done:
  fuzzing and an external review. They have had less review than the
  Python SDK.
- The gateway configs (Envoy, Kong, AWS API Gateway) are only checked for
  consistency with [gateway/ROUTES.md](../gateway/ROUTES.md) by text-level tests.
  They have not been loaded into the real gateways.
- `tools/create-ocp-agent` (scaffolder) has a small test (`test/generate.test.js`); it is not part of the Python suite and was not re-run for this document.
- No independent security review, fuzzing, dependency audit or load testing.
- Regulatory alignment (EU AI Act, OECD, UNESCO, NIST AI RMF) is a design
  mapping, not a legal compliance assessment.

## Simulated or incomplete features

| Feature | Reality |
|---------|---------|
| Zero-knowledge compliance (`ZKComplianceProver`) | Simulation only. Not zero-knowledge, not a proof; refuses to run unless `simulate=True`. A real SNARK/STARK backend is required. |
| Threshold keys (`ThresholdKeyManager`) | Shamir secret sharing. The key is reconstructed in one process to sign; this is **not** distributed or MPC threshold signing. |
| Post-quantum (`HybridSigner`, ML-DSA/ML-KEM) | No PQ implementation ships. Needs an explicit `PQCryptoProvider` backed by e.g. liboqs. `InsecureSimulatedPQProvider` is for tests. `accept_classical_only` defaults to `False`. |
| TEE attestation (`HardwareTrustVerifier`) | Fails closed unless you register a vendor verification callback (Intel DCAP, AMD KDS, Nitro) per TEE type. |
| QKD readiness | Interface only; needs a real QKD key source. |
| Homomorphic encryption, secure MPC, cryptographic accumulators | Listed in the header docstring of `adaptive_security.py` but **not implemented**. |
| Commerce settlement | Pluggable; only an in-memory provider ships. `max_monthly_spend` is informational and not enforced. Payments remain `pending` until a provider confirms. |
| Autonomous policy evolver | Advisory only; proposed rules need human approval. |
| MCP bridge | `ocp_consensus_initiate` always returns a tool error. `ocp_share_knowledge` accepts optional `consent_tokens`, `consent_subject` and `human_approval`, passed through verbatim to the EVL. Discovery/bond need a configured node. |
| A2A gateway | No streaming or push notifications (advertised as `false`). Authenticated callers that are not already a `did:` string appear as `did:a2a:<identity>`; the authenticator must return a `did:ocp:` identity if senders are to be bound by `did:ocp:` consent subjects or audiences. **Physical-actuator tasks (robotics, infrastructure, medical_device, defense) can never be approved over A2A:** an approval must carry both `message_id` and `task_hash`, but the gateway generates a fresh `message_id` per request, so the approver cannot know it and the EVL rejects with `EVL-008`. This fails closed by design; a pre-registration flow (approver obtains a message_id before the task is sent) does not exist yet. Covered by `test_a2a_physical_domain_fails_closed_known_limitation`. |

## Design limitations

- **Heuristic detection.** The Prohibited Use Registry matches on declared tags,
  domains, capabilities and selected payload fields. It cannot detect harm that
  is not declared; a sender that omits or falsifies labels evades it. The ten
  default patterns are local, unsigned configuration.
- **Consent is a signature check.** A valid token shows an issuer you trust
  signed a scoped statement. The module does not verify the underlying consent,
  the real identity of data subjects, or issuer trust beyond the verifier you
  supply. Issuer key distribution is out of scope.
- **Audit log integrity needs an anchor.** The EAL detects interior tampering,
  reordering and (with a verifier) forged entries. Truncating the tail or
  replacing the last entry is only detected against an externally pinned
  `{head, length}`. The reference in-memory storage persists nothing; a
  persistent storage backend must be supplied. Clocks are the local clock;
  timestamps are not trusted time.
- **State is per process.** Cascade counters, PUR observation windows (market
  manipulation, anticompetitive coordination), trust-anti-gaming state and
  consent revocations are in memory, bounded, and not shared between replicas
  or restarts. Revocations are lost on restart unless you persist them or supply
  a `revocation_checker`.
- **Cascade breaker thresholds** (50 agents / 24 h, 60 minute pause) are
  defaults and apply to what this process has seen.
- **Human approval** proves a verifier-trusted key signed a record bound to the
  message and the task content (both `message_id` and `task_hash` are required);
  it does not prove a human was actually involved.
- **Floating point** values are rejected in canonical JSON (EAL, tokens, PUR);
  use integers or strings in signed objects.
- **Schemas are closed.** `additionalProperties: false` means extension fields
  must be added through a schema revision, not ad hoc.
- **Sub-millisecond timestamp precision is truncated** in canonical form.
- **Interoperability.** Only the EAL canonical form and consent signing bytes
  are covered by cross-language vectors (Python/TypeScript verified). Other
  object formats are not vector-tested across languages.
- **Naming.** The `schemas/ethics/*.json` `$id` URLs are identifiers; nothing is
  guaranteed to be served at them. Validators must load the schemas locally.
- **IETF drafts** are individual, unreviewed documents, not adopted standards.

## Licensing

MIT License. © 2026 OCP Foundation. See [LICENSE](../LICENSE).
