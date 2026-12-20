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
