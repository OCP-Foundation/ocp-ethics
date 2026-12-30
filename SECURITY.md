# Security Policy

**Status: Reference implementation. This code has NOT been independently
security-audited.** Do not deploy it as the sole control protecting regulated,
safety-critical or high-value workloads.

## Reporting a vulnerability

Please report security issues privately. Do not open a public issue.

- Preferred: use GitHub's "Report a vulnerability" button on this repository
  (Security tab).
- Or email opencognitionprotocol@gmail.com with the subject "SECURITY".
- Encryption: reports through GitHub are encrypted in transit. If you need an
  encrypted channel for email, ask in your first message and we will arrange one.
- Acknowledgement: within 3 business days.
- Disclosure: coordinated disclosure, 90 days from your report by default. We will
  agree an extension with you if a fix is in progress, and will credit you if you wish.
- There is no bug bounty.
- Supported versions: only the current 2.1.x line; no back-ports.

## Threat-model summary

What the system is designed to do:

- Run every message through the Ethics Validation Layer (EVL) and fail closed:
  malformed input is rejected (`EVL-014`), internal errors are rejected
  (`EVL-015`), and mandatory components (PUR, consent manager, audit log) must
  be present.
- Require signed, unexpired, scope-matching, audience/subject-bound consent
  tokens for regulated domains, with revocation by id and content hash. With no
  verifier configured every token is rejected.
- Record every decision in a SHA3-256 hash-chained, optionally Ed25519-signed
  audit log (EAL) with a canonical serialisation shared by all SDKs
  ([specs/CANONICAL.md](specs/CANONICAL.md)); tampering with, reordering or
  dropping interior entries breaks the chain.
- Authenticate callers of the A2A gateway via a pluggable authenticator and take
  the sender identity only from the authenticated credential.

Post-quantum status: "post-quantum ready", with hybrid Ed25519 + ML-DSA signatures as the
default. The Python SDK signs EAL entries, consent tokens, PUR updates, human approvals,
verifiable credentials and verifiable-EVL proofs hybrid, and its verifiers default to phase 3:
legacy Ed25519-only signatures are REJECTED unless the deployer opts in
(`accept_legacy_ed25519=True` or a lower phase, both logged as warnings). `EAL` refuses to run
without a signer. In phases 1 and 2 a verifier still accepts legacy Ed25519-only signatures, so
an attacker who can forge Ed25519 could present a forgery in legacy form; protection against
"harvest now, forge later" holds only at phase 3, which requires BOTH signature halves to verify
(an explicit `pq_only` opt-in accepts ML-DSA alone, and then a break of ML-DSA alone lets forgeries verify). TypeScript (Node >= 24,
`@ocp/ethics/post-quantum`: `createHybridEAL`, `createHybridConsentManager`), Rust (`pq`
feature, opt-in) and Go (1.27+, `ocp/pq`, `DefaultPolicy()`) default to phase 3 when you use
their post-quantum APIs; the plain classes in the TypeScript main package, Rust and Go core
still accept any signer you supply, and the zero Go `Policy{}` is phase 1 for compatibility.
The Prohibited Use Registry protects its three lethal-automation, child-exploitation and
social-scoring rules (`pur-006`, `pur-009`, `pur-010`): a validly signed ordinary update cannot
weaken, replace or remove them; changes verify only under a separate floor key
(`protected_verifier` / `protectedVerifier` / `with_protected_verifier` / `SetProtectedVerifier`)
and are refused when none is configured, even in test mode. Keep the floor key apart from the
day-to-day PUR signing key. This is a floor, not a guarantee: whoever holds the floor key can still
change those rules, and the other seven default rules are not covered.
The browser SDK keeps signing with classical non-extractable WebCrypto keys by design and
offers only hybrid VERIFICATION (default phase 3), built on `@noble/post-quantum` (not
independently audited). Only Python has a key-rotation registry. Transport security (TLS) is
NOT post-quantum. Neither this code nor the ML-DSA implementations it relies on
(`cryptography`, RustCrypto `ml-dsa`, Go `crypto/mldsa`, `@noble/post-quantum`) has been
independently audited. Ed25519 public keys of small order or non-canonical encoding are refused
by every SDK (a trivial forgery verifies under them in some libraries). Do not describe the
system as "quantum-safe" or "fully post-quantum".

Post-quantum backend choice and audit status (as of 2026-12-24):

- **Python backend:** the `cryptography` package (ML-DSA, FIPS 204), floor `cryptography>=49.0`. Versions 46.x have no
  ML-DSA, 47.0.0 has the API but no backend, and 48.x passes NIST sign/verify vectors but its `verify_mu` deviates from
  FIPS 204 (fixed in 49.0), so the provider refuses anything below 49. It was chosen because it is mainstream, actively
  maintained and ships prebuilt wheels. Alternatives considered: `liboqs` (a prototyping library) and `pqcrypto` (thin bindings
  over PQClean reference code, builds C code, less review). `pqcrypto` could later serve as an optional second backend to
  cross-check results; it is not a replacement.
- **What was verified:** ML-DSA-44/65/87 against NIST ACVP vectors where the API allows, and interoperability with independent
  implementations (RustCrypto `ml-dsa`, Go `crypto/mldsa`, Node/OpenSSL, `@noble/post-quantum`) through the shared vectors in
  `sdk/test-vectors/`. Disagreement between backends would show up there.
- **What was NOT verified:** no independent security audit of this code or of any of those ML-DSA implementations by this
  project; constant-time behaviour of ML-DSA signing was not tested; secret keys are held in memory only (use an HSM or managed
  key store in any real deployment). Treat an independent audit as the gate before production use with sensitive records.

Assumptions (the system is NOT secure if these do not hold):

- Signing keys (consent issuers, EAL node key, PUR issuer, human approvers) are
  protected and the verifier callbacks you supply trust the right keys.
- The host process, clock and storage are trusted. The EAL anchor
  (`{head, length}`) is pinned somewhere the attacker who controls the log
  cannot rewrite.
- Transport security (TLS) and authentication are provided by the deployment.

In scope for attackers: malformed or adversarial messages, forged/expired/replayed
consent tokens, EAL tampering, SSRF through the MCP node URL, confusion of
sender identity at the gateway. Out of scope: compromised hosts or keys, side
channels, denial of service by resource exhaustion beyond the bounded caches,
and semantic deception (see below).
