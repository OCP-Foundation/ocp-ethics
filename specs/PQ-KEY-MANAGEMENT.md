# Post-quantum key management (hybrid Ed25519 + ML-DSA)

Status: design note for the reference implementation (`sdk/python/ocp/ethics/pq_keys.py`). Not an IETF draft.

## The problem

A hybrid signature (see CANONICAL.md section 3.3.1) carries two signatures and **no key id**. A verifier must therefore
know which public key to use, and that has to keep working after keys are rotated or revoked, because audit-log entries
and consent tokens live for years.

## Decision 1: choose the key by a TRUSTED time, never by `signedAt`

`signedAt` is not covered by the signature, so anyone can rewrite it. Key selection therefore uses a time that **is inside
the signed bytes**:

| Object | Trusted time |
|--------|--------------|
| EAL entry | `timestamp` (part of the canonical signing JSON) |
| Consent token | `issued_at` (part of `signing_bytes()`) |

The registry tries every key that was active at that time. If the time is missing, malformed or naive, verification fails.

## Decision 2: a key has a lifecycle, and it is public data

A key is *active at t* when `valid_from <= t < min(valid_until, revoked_at)`.

- **Rotate**: close the old key (optionally after a grace window so both are accepted while deployments catch up) and open
  the new one. Records signed before the rotation keep verifying; the old key cannot sign for later times.
- **Revoke (decommission)**: the key stops being valid from `revoked_at`; earlier history stays valid.
- **Revoke (compromise)**: a thief can sign with any claimed timestamp, including back-dated ones, so a compromised key is
  rejected for **all** times by default. A caller may pass `allow_compromised_history=True` only after establishing
  out-of-band that specific entries pre-date the compromise (for example, they are covered by a pinned EAL anchor).
- Registration refuses duplicate ids, re-use of a public key under a second id, wrong algorithm or size, and empty windows.
- At most 16 keys may be active at the same instant; beyond that verification fails closed (bounds the cost of a
  misconfigured overlap, since every candidate must be tried).

## Decision 3: publish through the DID document

`HybridKeyRegistry.to_did_document()` emits one `OcpHybridVerificationKey2026` verification method per key, with
`created`, and when relevant `expires`, `revoked`, `compromised` and `revocationReason`. `assertionMethod` lists only the keys
usable for new signatures right now. The document contains public keys only (multibase base58btc).
`from_did_document()` rebuilds a registry and rejects foreign controllers, other methods, algorithm mismatches, bad
multibase and missing timestamps.

## What this does NOT solve

- **Distribution trust.** A verifier must obtain the DID document over a channel it trusts (pinned, or authenticated by
  something outside this repository). The registry does not authenticate where a document came from.
- **Revocation latency.** A verifier with a stale document will not know about a revocation. Pin or refresh documents
  at a cadence that matches your risk.
- **Compromise before detection.** Entries forged with a compromised key before it is revoked cannot be distinguished by
  signature alone. The EAL hash chain plus a pinned anchor limits this: inserting an entry into an anchored history breaks the chain.
- **Private-key storage.** Keys are generated and held by the caller; use an HSM or equivalent for production signing keys.
- **Migration policy for legacy Ed25519-only records** is a separate decision (phase 2 / 3 behaviour in CANONICAL.md).

## Operational checklist

1. Generate a hybrid key pair; add it with `valid_from = now`.
2. Publish the DID document.
3. Rotate on a schedule (and before `valid_until`): `rotate(old, new, new_keypair, at=now, grace=...)`, publish again.
4. On decommission: `revoke(key_id, at=now)`; on suspected compromise: `revoke(..., compromised=True)` and publish immediately.
5. Verifiers: use `registry.eal_verifier()` / `registry.consent_verifier()` so the trusted time comes from the signed bytes.
