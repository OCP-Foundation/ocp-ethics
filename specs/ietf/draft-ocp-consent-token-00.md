---
title: "OCP Consent Token Format"
abbrev: "OCP-CT"
docname: draft-ocp-consent-token-00
category: std

--- abstract

This document defines the Consent Token format for the OpenCognition
Protocol (OCP). A Consent Token is a cryptographically signed artifact
that attests to a specific legal basis for sharing knowledge in a
regulated domain. Nine consent bases are defined, aligned with GDPR,
HIPAA, CARE Principles, and the EU AI Act.

--- middle

# Consent Token Structure

A Consent Token is a JSON object with the following fields:

- token_id: Unique identifier (REQUIRED, pattern: "ct-<uuid>")
- scope: Domain scope covered (REQUIRED, non-empty)
- basis: Legal basis (REQUIRED, enumerated)
- reference: External reference (e.g., IRB number)
- issued_at: ISO 8601 timestamp (REQUIRED)
- expires_at: ISO 8601 timestamp (REQUIRED)
- issuer: DID of issuing authority (REQUIRED, pattern: "did:ocp:")
- subject_count: Number of data subjects covered (integer >= 0)
- anonymization_method: Method applied to the data
- k_value: k-anonymity parameter (integer >= 1)
- geographic_scope: Jurisdiction or region covered
- revocable: Boolean, default true
- revocation_endpoint: URI at which revocation may be checked
- subject: Data subject the consent is about (optional binding)
- audience: Agent or node authorised to rely on the token (optional
  binding)
- signature: Signature over the token (REQUIRED, non-empty)

No other members are permitted; a JSON Schema is provided in
schemas/ethics/consent-token.schema.json. Members whose value is null
are omitted. Numeric members MUST be integers (floating point numbers
cannot be canonicalised).

# Signature

The signature MUST cover the canonical JSON of the token without its
signature member, as defined in specs/CANONICAL.md (members with null
values removed, keys sorted, no whitespace, ASCII escaping). Because the
audience, subject and k_value members are part of the signed content,
they cannot be altered or stripped without invalidating the signature.
The signature algorithm is Ed25519 in the reference implementation,
hex encoded. A verifier MUST check the signature against the key of the
named issuer and MUST reject a token whose signature is missing or empty.
A verifier that has no signature verification capability MUST reject
every token (fail closed).

## Hybrid (post-quantum) signatures

The signature member MAY instead carry a hybrid Ed25519 + ML-DSA (FIPS
204) signature in the string form defined in specs/CANONICAL.md section
3.3.1 (compact JSON, strict unpadded base64url fields). Both signatures
cover the same bytes defined above. A verifier distinguishes the forms
by the first character of the member: "{" is hybrid, a 128-character hex
string is a legacy Ed25519 signature, and anything else MUST be
rejected. The verifier's migration phase determines acceptance exactly
as in CANONICAL.md 3.3.1; in particular a verifier MUST NOT fall back to
the Ed25519 half when a post-quantum signature is present but invalid.

Hybrid signatures carry no key identifier. A verifier that holds more
than one issuer key MUST select candidate keys using the token's
issued_at member, which is inside the signed content, and MUST NOT use
the unsigned signedAt member of the signature for that purpose. See
specs/PQ-KEY-MANAGEMENT.md.

# Validation Rules

A verifier validating a token for a domain MUST reject it unless all of
the following hold:

1. All REQUIRED members are present and non-empty strings, and optional
   members have the types given above.
2. basis is one of the nine consent bases.
3. The token has not been revoked, either by token_id or by content hash
   (see Revocation).
4. Expiry: expires_at MUST parse as an ISO 8601 timestamp with an
   explicit time zone offset or trailing Z (a timestamp with no zone is
   invalid), and the current time MUST be before it. A missing or
   malformed expires_at means the token is expired. Tokens whose
   issued_at lies more than 60 seconds in the future are rejected.
5. Scope: the scope covers the domain if the domain equals the scope or
   starts with the scope followed by a dot, compared case-insensitively
   after trimming. "healthcare" covers "healthcare.oncology" but not
   "healthcarex"; "healthcare.oncology" does not cover "healthcare".
6. Audience binding: a token that carries an audience is valid only if
   the caller supplies an expected audience (the receiver of the message)
   and the two are equal; a token that carries an audience is not valid
   when the caller supplies none. A token with no audience is unbound and
   is valid for any caller, including one that supplies an expected
   audience.
7. Subject binding: a token that carries a subject is valid only if the
   caller supplies an expected subject (the consent subject named by the
   message) and the two are equal. A token with no subject is unbound and
   is valid for any caller.
8. The signature verifies (see Signature).

# Revocation

A token is revoked by token_id and by content hash. The content hash is
the lower-case hex SHA3-256 of the canonical JSON bytes covered by the
signature (the token without its signature member). Revoking by content
hash prevents a revoked token from being re-presented under a different
token_id. A verifier MAY additionally consult revocation_endpoint or
another revocation checker; a token found revoked MUST be remembered as
revoked. Tokens declared revocable:false are still subject to expiry and
local revocation.

# Consent Bases

1. irb_approval — Institutional Review Board
2. patient_consent — Individual patient
3. parental_consent — Parent/guardian for minor
4. regulatory_mandate — Legally required
5. legitimate_interest — GDPR Art. 6(1)(f)
6. public_interest — Public health emergency
7. indigenous_consent — CARE Principles
8. explicit_individual_consent — Psychological profiles
9. explicit_cognitive_consent — BCI/neural data

# Security Considerations

A consent token proves that an issuer signed a statement; it does not
prove the underlying consent was lawfully obtained. Verifiers MUST decide
which issuer keys they trust. Implementations of this document have
not been security audited. Because tokens are
bearer artifacts, issuers SHOULD set audience whenever the relying party
is known, to prevent replay at other parties.

Consent tokens can remain relevant for years. An Ed25519-only signature
could be forged once a sufficiently large quantum computer exists, and
signed tokens can be collected today for that purpose. Issuers that need
long-term assurance SHOULD use hybrid signatures. A verifier that still
accepts legacy Ed25519-only tokens gains no protection against forgery by
a quantum attacker, because the attacker can present a forged token in
legacy form; protection starts when the verifier rejects legacy
signatures (phase 3 in specs/CANONICAL.md). When that happens is a
deployment decision.
