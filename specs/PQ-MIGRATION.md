# Post-quantum migration runbook (Python SDK)

> **Default changed (2026-12-24):** new work is hybrid-signed and verifiers default to **phase 3** (legacy Ed25519-only rejected).
> `PostQuantumSuite.create()` and `PQMigrationConfig()` are phase 3; `EAL` requires a signer. Phases 1 and 2 below are now explicit
> opt-ins for deployments that still hold legacy records or partners, and each logs a warning. Historical (legacy) records are
> verified with an archive verifier, not by lowering the live phase.

For operators moving an OCP deployment from Ed25519-only signatures to hybrid Ed25519 + ML-DSA (FIPS 204).
Scope: **signatures** on audit-log entries, consent tokens, PUR updates, human approvals, verifiable credentials and
verifiable-EVL proofs. Transport security (TLS) is out of scope. Background: `specs/CANONICAL.md` section 3.3.1 (format and
phase table) and `specs/PQ-KEY-MANAGEMENT.md` (rotation and revocation).

## What a phase means

Phases are a **verifier policy**. Signers always sign with both algorithms from phase 1 on; the phase only decides what a
verifier accepts.

| Phase | Hybrid signature accepted when | Legacy Ed25519-only signature | Use it for |
|-------|--------------------------------|-------------------------------|------------|
| 0 | Ed25519 half valid | accepted | Today's behaviour. `PostQuantumSuite` refuses it: it is not post-quantum. |
| 1 | BOTH halves valid | accepted | Rollout. Everything new is hybrid; old records and old signers still work. |
| 2 | ML-DSA half valid | accepted | Transition. A hybrid signature must carry a valid PQ half; stripping it fails. |
| 3 (default) | ML-DSA half valid | **rejected** | Default. Only now does a forged classical signature stop verifying. |

Important: in phases 1 and 2, anyone who can forge an Ed25519 signature (a future quantum attacker) can still present a
**legacy-form** signature and have it accepted. The protection against "harvest now, forge later" only becomes complete at
phase 3. `suite.describe()["legacy_ed25519_accepted"]` and `suite.warnings()` report this.

## Steps

### 1. Prepare (no behaviour change)

- Upgrade every node to a build with this feature and `cryptography>=49.0` (`pip install -e "sdk/python[pq]"`; the package is not published on PyPI by this repo).
- Confirm every **verifier** you operate can verify hybrid signatures. Today that means the Python SDK, the TypeScript
  SDK on Node >= 24, the Rust SDK built with `--features pq` and the Go SDK on Go 1.27+ (`ocp/pq`). The browser SDK can only VERIFY hybrid signatures (optional `@ocp/browser/post-quantum` entry point). Do not enable hybrid signing for any signed object that one
  of them must verify.
- Plan key storage (HSM or equivalent). The suite holds secret keys in memory only.

### 2. Phase 1: sign hybrid, accept both (explicit opt-in; only if you have legacy signers or records)

```python
from ocp.ethics import PostQuantumSuite

suite = PostQuantumSuite.create(phase=1)          # explicit downgrade, logs a warning; generates an Ed25519 + ML-DSA-65 identity
eal = suite.eal(node_id="did:ocp:mainnet:node-1")
consent_mgr = suite.consent_manager()
print(suite.describe())
print(*suite.warnings(), sep="\n")
```

- Publish the public key: `suite.did_document("did:ocp:mainnet:node-1")`.
- Existing log segments written with plain Ed25519 keep verifying, and new entries are hybrid. A single chain may mix both.
- Expect larger records: a hybrid signature string is about 4.7 KB (Ed25519 hex is 128 characters); a signed EAL entry grows
  from roughly 0.6 KB to roughly 5 KB. Check storage and any message-size limits (the bundled Kong/Envoy configs allow 1 MB bodies).

### 3. Measure readiness

Advance only when all of the following hold:

1. **Every signer is hybrid.** Over a full retention window, sampling the log shows no new signature starting with a hex digit
   (legacy) instead of `{` (hybrid).
2. **Every verifier is hybrid-capable** (see step 1), including partners that verify your signatures.
3. **Key rotation has been exercised** at least once in a non-production environment (`PQ-KEY-MANAGEMENT.md`).
4. **Alerting exists** for verification failures after the switch.

### 4. Phase 2 (optional stepping stone)

`PostQuantumSuite.create(phase=2, keypair=suite.keypair)` reuses the same identity. It rejects a hybrid signature whose PQ
half is missing or invalid. It still accepts legacy-form signatures, so it mainly protects against stripping attacks.

### 5. Phase 3: reject legacy, require both halves (the default)

```python
suite = PostQuantumSuite.create(keypair=suite.keypair)   # phase 3 is the default
```

Or set a deadline so the switch happens even if nobody remembers to flip it:

```python
suite = PostQuantumSuite.create(phase=1, require_pq_after="2027-06-30T00:00:00Z")
```

After the deadline `effective_phase` becomes 3 automatically. **An unparseable deadline fails closed to phase 3**, so check it
with `suite.describe()["effective_phase"]` when you set it.

## Old records after phase 3

A phase-3 verifier rejects legacy-signed log entries, so `EAL.verify_chain()` on a mixed chain raises. Options:

- **Archive verification (recommended):** verify historical segments with a verifier that explicitly allows legacy signatures,
  independent of the live phase:

  ```python
  from ocp.ethics.pq_signing import hybrid_verifier
  archive_verify = hybrid_verifier(suite.signer, suite.public_key(), accept_legacy_ed25519=True)
  ```

  Treat those segments as **classically protected only**: their signatures could be forged by a future quantum attacker, so rely
  on a pinned anchor (`{head, length}`) or an external timestamp taken while Ed25519 was still trusted.
- **Re-attestation:** sign a fresh hybrid checkpoint over the pinned anchor of the old segment. This does not retroactively
  strengthen the old signatures; it records that the segment was intact when you attested.

Consent tokens are short-lived: let legacy tokens expire rather than migrating them.

## Rollback

Phases are verifier policy, so rolling back means constructing the suite with a lower phase (for example `phase=1`), or
building a verifier with `accept_legacy_ed25519=True`; no code change is needed. A warning is logged each time, and you should
alert on it (an automatic downgrade alert is not built in). Records
already signed as hybrid remain valid. Do not roll back past a point where you have destroyed the Ed25519 key you need to verify
legacy history.

## Incidents

- **A signing key may be compromised:** `registry.revoke(key_id, at=now, compromised=True)`, rotate, republish the DID
  document. Compromised keys are rejected for all times unless a verifier opts in with independent evidence.
- **ML-DSA is found weak:** at phase 1 (both halves required) the Ed25519 half still protects against non-quantum attackers while you
  rotate to another algorithm. At phase 3 (the default) the verifier ALSO requires both halves, so a break of ML-DSA alone does not let forgeries verify. Only phase 2 and the explicit `pq_only=True` opt-in check just the ML-DSA half; if you use either, a break of ML-DSA means
  forgeries verify, so move verifiers back to phase 3 without `pq_only` (or phase 1) immediately while you rotate. Moving to a different PQ algorithm needs a new `signing_algorithm`; there is no automatic fallback
  (the default `fallback_signing` setting, SLH-DSA, is not supported by the current backend).

## What this does not cover

- TLS and any key exchange (the Python SDK performs none).
- Hybrid SIGNING in the browser SDK (its identity keys stay classical and non-extractable by design).
- Independent audit: neither this code nor the underlying `cryptography` ML-DSA backend has been audited by this project.
