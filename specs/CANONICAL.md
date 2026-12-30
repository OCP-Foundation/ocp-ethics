# OCP EAL Canonical Serialisation and Hash (normative)

This document defines the single canonical hash used by every OCP SDK (Python,
Go, Rust, TypeScript, browser) for Ethics Audit Log (EAL) entries. Reference
implementation: `sdk/python/ocp/ethics/eal.py`. Conformance vectors:
`sdk/test-vectors/eal_vectors.json` (regenerate with
`python tests/test_core_eal_vectors.py --write`; replayed by
`tests/test_core_eal_vectors.py`).

## 1. Canonical JSON

Given a JSON value `v`:

1. Remove every object member whose value is `null` (recursively, inside nested
   objects). `null` elements inside **arrays are kept**.
2. Serialise with:
   - object keys sorted ascending by Unicode code point (Python `sort_keys=True`;
     with the ASCII-escaped output below this equals UTF-16/UTF-8 order for BMP
     keys, and keys MUST be strings);
   - separators `,` and `:` with **no whitespace**;
   - `ensure_ascii`: every character outside U+0020..U+007E is escaped. Short
     escapes `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`; everything else (including
     DEL U+007F, other control characters and all non-ASCII) as `\uXXXX` with
     **lowercase hex**; characters above U+FFFF are written as a UTF-16
     surrogate pair (`\ud83d\ude00` for U+1F600). `/` is NOT escaped;
   - integers as plain decimal (no `+`, no leading zeros, no exponent);
     `true`/`false` lowercase;
   - **floating point numbers are forbidden** (reject; use integers or strings;
     integers SHOULD be within +/-(2^53-1) for JS interoperability);
   - `NaN`/`Infinity` forbidden.
3. Encode the resulting string as UTF-8 (it is pure ASCII).

## 2. Hash

`hash(v) = lowercase_hex( SHA3-256( utf8( canonical_json(v) ) ) )` (64 hex chars).

## 3. EAL entry

### 3.1 Field set (fixed, snake_case)

| field | type | notes |
|-------|------|-------|
| `eal_id` | string | `eal-<uuid>` |
| `prev_hash` | string | hash of previous entry; genesis = 64 x `0` |
| `timestamp` | string | see 4 |
| `message_id` | string | |
| `message_type` | string | |
| `sender` | string | agent id |
| `receiver` | string | agent id |
| `evl_checks_performed` | array of string | only steps that actually ran |
| `evl_result` | string | `PASS` or `REJECT` |
| `evl_code` | string | omitted when null |
| `evl_reason` | string | omitted when null |
| `remediation_hint` | string | omitted when null |
| `warnings` | array of string | `[]` when none (kept) |
| `node_id` | string | |
| `cascade_event` | object | omitted when null |
| `sanctions_check` | object | omitted when null |
| `power_dynamics_flag` | bool | default `false` (kept) |
| `notification_required` | bool | default `false` (kept) |
| `generation_count_observed` | integer | omitted when null (`0` is kept) |
| `signature` | string | omitted when null/empty; see 3.3 |

Unknown fields are not permitted in an entry. Keys are snake_case in every
language binding (TypeScript `ealId` etc. are NOT canonical).

### 3.2 Entry hash (chain link)

`entry_hash = hash(entry)` computed over **all** fields present, **including
`signature`**. The next entry's `prev_hash` is this value. The first entry's
`prev_hash` is `0000...0000` (64 zeros).

### 3.3 Signature

`signature = sign( utf8(canonical_json(entry without the signature field)) )`.
The signing input already contains `prev_hash`, so a signature is bound to its
position in the chain; because `entry_hash` covers the signature, signatures
cannot be swapped or stripped without breaking the chain. The signature
algorithm/encoding is opaque to the canonical hash (hex of Ed25519 in the
reference SDK).

#### 3.3.1 Hybrid (post-quantum) signature string

A signature string MAY instead be a hybrid Ed25519 + ML-DSA (FIPS 204) signature:
compact JSON with sorted keys, no whitespace, no more than 65536 characters:

```json
{"classicalAlgorithm":"Ed25519","classicalSignature":"<base64url, 64 bytes>",
 "postQuantumAlgorithm":"ML-DSA-65","postQuantumSignature":"<base64url, 3309 bytes for ML-DSA-65>",
 "signedAt":"<RFC 3339>","transitionMode":"hybrid","type":"OcpHybridSignature2026"}
```

The two signature fields are RFC 4648 section 5 base64url, **unpadded and strict**: a decoder MUST reject
padding (`=`), characters outside `A-Za-z0-9-_`, whitespace, a length of 1 mod 4, and non-canonical
encodings (non-zero unused trailing bits), so every byte string has exactly one valid encoding. An empty
field means "absent", and so does a missing member; a member that is present but not a string (including JSON `null`) makes the
whole signature invalid. Both signatures cover the same bytes (the signing input above), with an empty FIPS 204
context string. A verifier distinguishes the forms by the first character: `{` means hybrid;
a bare 128-character hex string is a legacy Ed25519 signature. Anything else is invalid.

Verification follows the verifier's migration phase and MUST fail closed on any malformed input. **The default phase is 3**
(since 2026-12-24): an implementation's default verification policy MUST reject legacy Ed25519-only signatures, and accepting them
requires an explicit, visible opt-in (a lower phase or an explicit legacy flag). Lower phases exist for migration and archives:

| Phase | Hybrid signature accepted when | Legacy Ed25519 accepted |
|-------|--------------------------------|-------------------------|
| 0 | Ed25519 half valid | yes |
| 1 | BOTH halves valid | yes |
| 2 | ML-DSA half valid (Ed25519-only only if explicitly configured AND the PQ half is absent) | yes |
| 3 | BOTH halves valid (ML-DSA alone only with the explicit `pq_only` opt-in, which never rescues a missing or invalid PQ half) | no |

A verifier MUST reject a hybrid signature whose `postQuantumAlgorithm` or `classicalAlgorithm`
differs from the one it is configured for, and MUST NOT fall back to the classical half when a PQ
signature is present but invalid. Legacy acceptance MAY be overridden by explicit policy. The default phase-3 policy MUST require both halves; accepting the ML-DSA half alone MUST need an explicit, visible opt-in, because with it a break of ML-DSA alone lets forgeries verify. The `transitionMode` label is informational (`strict` for phase 3, `hybrid` otherwise) and is never used for verification.
Conformance vectors: `sdk/test-vectors/hybrid_signature_vectors.json` (signed by Python) plus
`hybrid_signature_vectors_typescript.json`, `hybrid_signature_vectors_rust.json` and `hybrid_signature_vectors_go.json`, which are signed by those SDKs and verified by the others.

A verifier MUST refuse an Ed25519 public key that is a small-order point or a non-canonical encoding (y >= 2^255-19): with
such a key a signature can be forged, and some libraries accept it (Python/OpenSSL and Go's standard library do). The 14
encodings are listed in `sdk/test-vectors/ed25519_weak_key_vectors.json`; every SDK must reject all of them.

### 3.4 Chain verification

A verifier MUST: (a) check each `prev_hash` against the recomputed hash of the
previous entry; (b) verify every signature when a verifier key is configured
(missing signature = failure); (c) compare the recomputed head hash and the
entry count with a pinned/persisted anchor (`{head, length}`), which is what
detects truncation of the tail and modification of the last entry.

## 4. Timestamps

UTC, ISO-8601, **millisecond precision**, trailing `Z`:
`YYYY-MM-DDTHH:MM:SS.mmmZ`, e.g. `2026-11-05T12:00:00.000Z`. Inputs with another
offset are converted to UTC; sub-millisecond digits are **truncated** (not
rounded). Timezone-less inputs are invalid.

## 5. Other signed objects

Consent tokens and PUR patterns use the same canonical JSON rule: the signature
covers `canonical_json` of the object without its `signature` field (see
`ConsentToken.signing_bytes`, `ProhibitedUsePattern.signing_bytes`). Human
approvals are different: they sign a fixed four-member object, see section 9.

## 6. Error codes

EVL codes EVL-001..EVL-012 are as in the specification. Added by this
implementation: `EVL-013` bias disclosure missing (strict mode), `EVL-014`
malformed message, `EVL-015` internal error / plugin failure (fail closed).

## 7. JSON Schemas

Machine-readable schemas for the objects above live in `schemas/ethics/`
(JSON Schema 2020-12, each with an absolute `$id`; the single cross-schema
`$ref` from `ethics-metadata` to `consent-token` is relative to that `$id` and
resolves offline when the schemas are loaded into a registry keyed by `$id`).
`eal-entry.schema.json` encodes this document: 64-hex lowercase `prev_hash`,
the section 4 millisecond-`Z` timestamp pattern, `evl_code` matching
`^EVL-0[0-9][0-9]$`, a required non-empty `signature`, and no members outside
the section 3.1 field set. Conformance of real SDK output is checked by
`tests/test_schema_ethics.py`.

## 8. Tag normalisation (normative)

Every domain, tag, capability and tier string is normalised identically before
any comparison or prefix match:

1. **Strip** from both ends ONLY these six ASCII characters: SPACE (U+0020),
   TAB (U+0009), LF (U+000A), CR (U+000D), FF (U+000C), VT (U+000B). Nothing
   else is stripped. In particular U+001C..U+001F, U+0085 (NEL), U+00A0
   (NBSP), U+2000..U+200A, U+3000 and U+FEFF are part of the tag. (Language
   built-ins such as Python `str.strip()`, Go `strings.TrimSpace`, Rust
   `str::trim` and JS `String.prototype.trim` each strip a *different* set and
   MUST NOT be used; use an explicit strip set.) Interior whitespace is kept.
2. **Lowercase** the result with the full, locale-independent Unicode default
   case conversion (Python `str.lower()`, Rust `str::to_lowercase`, JS
   `toLowerCase()`; in Go use `golang.org/x/text/cases.Lower(language.Und)`,
   not `strings.ToLower`, whose simple mapping differs for e.g. U+0130 and
   final sigma).
3. A non-string input normalises to the empty string; empty results are
   dropped from tag lists, and lists are de-duplicated preserving first
   occurrence.

Domain prefix match: `domain == prefix` or `domain` starts with `prefix + "."`,
both normalised; an empty domain or prefix never matches.

Conformance vectors: `sdk/test-vectors/tag_normalization_vectors.json`
(regenerate with `python tests/test_core_vectors_approval.py --write`).

## 9. Human approval binding (normative)

A `metadata.ethics.human_approval` record authorises ONE specific task. It is
an object with these members (all non-empty strings):

| member | meaning |
|--------|---------|
| `approver_id` | human approver; MUST differ from the sending agent's `agent_id` |
| `approved_at` | canonical timestamp (section 4) |
| `method` | e.g. `mfa_confirmed` (not signed) |
| `message_id` | REQUIRED; MUST equal the message's `message_id` |
| `task_hash` | REQUIRED; MUST equal the task hash below |
| `signature` | signature over the signed bytes below (encoding opaque; hex Ed25519 in the reference SDK) |
| `scope` | optional free text (not signed) |

Both `message_id` AND `task_hash` are required; an approval carrying only one
is rejected.

**Task hash.** `task_hash = lowercase_hex(SHA3-256(utf8(canonical_json(T))))`
where `T = {"message_type": <message.message_type>, "payload": <message.payload or {}>}`
and `canonical_json` is section 1 (so `null` members are dropped and floats in
the payload are not representable: such a task cannot be bound and is rejected;
encode numbers as integers or strings).

**Signed bytes.** The signature covers exactly the UTF-8 bytes of
`canonical_json(S)` with `S` = the four members `approved_at`, `approver_id`,
`message_id`, `task_hash` (and no others; `method`, `scope`, `signature` are
NOT signed). Because keys sort ascending the byte layout is:

    {"approved_at":"<approved_at>","approver_id":"<approver_id>","message_id":"<message_id>","task_hash":"<64 hex>"}

with each value JSON-escaped per section 1 and no whitespace. The verifier is
called with `(signed_bytes, signature, approver_id)` and MUST check that the
key belongs to `approver_id`.

**Validation order** (first failure rejects with `EVL-008`; the failing check
is identifiable from the reason): record present and a task in a physical
actuator domain -> required string members non-empty -> approver differs from
sender -> `message_id` and `task_hash` both present -> `message_id` matches ->
task hash matches (unhashable payload is rejected) -> `approved_at` parses ->
age <= max age (default 900 s) -> not more than 60 s in the future -> not in
the replay cache -> signature verifies -> replay key recorded in the replay cache.

**Replay protection.** The replay cache key is
`replay_key = lowercase_hex(SHA3-256(signed_bytes))`, i.e. the digest of the
exact UTF-8 canonical JSON of `{approved_at, approver_id, message_id,
task_hash}` above. It is NOT the signature string: a verifier may accept
several encodings of one signature (upper-case hex, surrounding whitespace),
so keying on the string lets an approval be replayed. The cache is checked
before signature verification and the key is recorded only after verification
succeeds, in a bounded cache (default 10 000 entries) with expiry
`now + max_age + 60 s`. A second presentation of the same approval (any
signature spelling) before expiry is rejected (`already used (replay)`).
Failed attempts are not recorded. Expired entries are purged lazily; if the
cache is full of unexpired entries new approvals are rejected (fail closed).
The cache is per node/process. The expected key for the main vector is
`replay_key_hex` in the conformance vector. `approval_max_age_seconds` MUST be
a finite number >= 0; implementations reject NaN, infinity, negative and
non-numeric values at construction.

**Consent subject.** `metadata.ethics.consent_subject` is supplied by the
sender. It is only compared against the subject inside the signed consent
token; it is not an authenticated identity and is only as trustworthy as that
token.

Conformance vector: `sdk/test-vectors/approval_vectors.json` (fixed Ed25519
seed `00 01 .. 1f`, message, canonical task JSON, task hash, signed bytes,
signature, and reject cases). Regenerate with
`python tests/test_core_vectors_approval.py --write`.
