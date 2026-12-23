---
title: "OCP Ethics Validation Layer (EVL) Protocol"
abbrev: "OCP-EVL"
docname: draft-ocp-ethics-evl-00
category: std
ipr: trust200902
area: ART
workgroup: TBD
keyword: [AI, ethics, governance, agent, protocol]

author:
  - fullname: OCP Foundation
    organization: OpenCrawl
    email: ietf@opencognitionprotocol.org

--- abstract

This document specifies the Ethics Validation Layer (EVL) for the
OpenCognition Protocol (OCP), a machine-enforceable ethics pipeline
for AI-to-AI communication. The EVL processes every knowledge exchange
through six sequential validation steps: prohibited use scanning,
consent token verification, human-in-the-loop gating, bias disclosure
checking, synthetic content labeling verification, and cascade circuit
breaking. The EVL operates in series with existing privacy validation,
producing an immutable audit record for every decision. This
specification is intended to complement the Model Context Protocol (MCP)
and Agent-to-Agent Protocol (A2A) by providing the governance layer
that both protocols explicitly lack.

--- middle

# Introduction

The rapid adoption of AI agent communication protocols (MCP, A2A) has
created an infrastructure gap: agents can connect to tools and delegate
tasks, but no protocol governs what agents do with the knowledge they
exchange. The EVL fills this gap.

## Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in RFC 2119.

# EVL Pipeline Specification

## Fail-Closed Behaviour

The EVL MUST fail closed. A message that is not an object, or whose
fields have the wrong types (for example a non-string message_id, a
non-list tags field or a non-object payload), MUST be rejected with
EVL-014 before any step runs. Any unexpected error raised while
validating, including a failing plugin, MUST yield a REJECT with
EVL-015. Both outcomes MUST be recorded in the audit log like any other
decision. Validation MUST NOT raise to the caller for bad input.

The EVL requires a Prohibited Use Registry, a consent manager and an
audit log; an implementation MUST refuse to start without them. The
consent manager MUST be configured with a signature verifier; without
one every consent token is rejected.

## Pipeline Position

Outbound: Application -> PVL -> EVL -> Transport
Inbound:  Transport -> PVL -> EVL -> Application

## Step 1: Prohibited Use Scan

The EVL MUST pattern-match every message against the Prohibited Use
Registry (PUR). The PUR contains detection heuristics for ten
prohibited uses defined in the OCP Ethics Bible.

## Step 2: Consent Token Validation

For messages touching regulated domains (healthcare, finance, legal,
education.assessment, and their dot-separated sub-domains), the EVL MUST
verify, for every regulated domain the message touches, at least one
valid, unexpired, correctly-signed consent token whose scope covers that
domain. The domains of a message are derived from its tags, declared
domains and capability namespaces, normalised to lower case. Scope
matching is on dot boundaries: a scope of "healthcare" covers
"healthcare.oncology" but not "healthcarex". A token that carries an
audience is valid only if the receiver is supplied and equals it; a token
that carries a subject is valid only if the message names a consent
subject and the subject equals it; tokens without an audience or subject
are unbound and valid for any caller. A missing or invalid
token is rejected with EVL-007 (token validation rules are in
draft-ocp-consent-token-00).

## Step 3: Autonomy Gate

For task requests targeting physical actuator domains (robotics,
infrastructure, medical_device, defense), or any message declaring
autonomous_execution:true in such a domain, the EVL MUST verify a
human_approval record. The gate is derived from the message's domains,
never from a sender-supplied opt-out flag. The approval MUST carry
approver_id, approved_at, method and signature; the approver MUST differ
from the sending agent; the approval MUST carry BOTH message_id (equal to
the message's message_id) AND task_hash (the SHA3-256 task hash defined
in CANONICAL.md section 9); an approval carrying only one is rejected;
approved_at MUST be recent (default maximum age 15 minutes, 60 seconds of
clock skew tolerated); and the signature MUST verify over the canonical
JSON of exactly four members, {approved_at, approver_id, message_id,
task_hash} (method, scope and signature are not signed). An approval is
single-use: the EVL records each accepted approval, keyed on a digest of
the signing bytes (not the signature string), and rejects a second
presentation. Failure is rejected with EVL-008. The normative definition
is specs/CANONICAL.md section 9.

## Step 4: Bias Disclosure Check

For high-risk knowledge payloads, the EVL SHOULD verify the presence
of a bias_disclosure field. Configurable: warn (default) or reject
(EVL-013 in strict mode). A complete bias_disclosure has a non-empty
known_biases list and a residual_risk of low, medium or high.

## Step 5: Synthetic Content Label

For AI-generated content, the EVL MUST verify a synthetic_content
label with is_synthetic set to true, generation method, generating agent
DID (matching "did:ocp:") and timestamp. A missing, incomplete or
non-true label is rejected with EVL-011.

## Step 6: Cascade Circuit Breaker

When a message has propagated to 50+ agents in 24 hours, the EVL
MUST pause propagation for 60 minutes and alert the originator
(EVL-012). The step is active only when a circuit breaker is configured.

## Modes

An implementation MAY offer modes that disable steps 3 to 6 (minimal:
steps 1-2; standard: steps 1-4; full: all six). Steps 1 and 2 MUST always
run. A message's declared risk tier may only escalate the mode, and an
unknown risk tier MUST resolve to full. The list of checks recorded in
the audit entry MUST contain only the steps that actually ran.

# Error Codes

The wire representation of a code is the string "EVL-NNN" (for example
"EVL-007"), never an implementation enumeration name.

| Code | Meaning | Step |
|------|---------|------|
| EVL-001 | Identity inference without consent | 1 |
| EVL-002 | Market manipulation pattern | 1 |
| EVL-003 | Unauthorized health or genomic data | 1 |
| EVL-004 | Anticompetitive coordination | 1 |
| EVL-005 | Adversarially crafted signal | 1 |
| EVL-006 | Lethal automation without human approval | 1 |
| EVL-007 | Missing or invalid consent token | 2 |
| EVL-008 | Irreversible or physical action requires human approval | 3 |
| EVL-009 | Child or vulnerable-person safeguard missing | 1 |
| EVL-010 | Social scoring pattern | 1 |
| EVL-011 | Synthetic content label missing or invalid | 5 |
| EVL-012 | Cascade circuit breaker triggered | 6 |
| EVL-013 | Bias disclosure missing (strict mode) | 4 |
| EVL-014 | Malformed message (failed type validation) | pre-pipeline |
| EVL-015 | Internal validation error or plugin failure (fail closed) | any |

Codes EVL-001 to EVL-012 come from the OCP Ethics Bible. EVL-013 to
EVL-015 are added by this document. Implementations MUST NOT emit codes
outside this registry. Audit and schema validators SHOULD accept the
pattern "^EVL-0[0-9][0-9]$".

# Audit Record

Every decision, pass or reject, MUST be appended to the Ethics Audit Log.
Entries are hash-chained with SHA3-256 and signed; the canonical JSON,
hash, timestamp format (UTC, millisecond precision, trailing Z) and entry
field set are defined normatively in specs/CANONICAL.md. A JSON Schema is
provided in schemas/ethics/eal-entry.schema.json. A verifier MUST check
chain linkage, every signature (a missing signature is a failure when a
verifier key is configured) and the head and length against a pinned
anchor; without an anchor, truncation of the log tail cannot be detected.

An entry signature MAY be a hybrid Ed25519 + ML-DSA signature as defined
in specs/CANONICAL.md section 3.3.1. When a node rotates its signing key,
a verifier MUST select the candidate keys using the entry's timestamp
(part of the signed content), never the unsigned signedAt member, so that
entries written before a rotation continue to verify. A key reported as
compromised MUST be rejected for all entries unless the verifier has
independent evidence (for example a pinned anchor) that the entries
pre-date the compromise. See specs/PQ-KEY-MANAGEMENT.md.

# Security Considerations

Detection in step 1 is heuristic and operates on what a message declares
(tags, domains, capabilities, payload fields); it does not classify
content. A sender that mislabels a message is not detected by the EVL
alone. Implementations of this document have not
been security audited.

The audit log and consent tokens are long-lived signed records, so they
are exposed to "harvest now, forge later" attacks on Ed25519. Hybrid
signatures (see Audit Record) mitigate this for the signed records only;
they do not make transport security (TLS) post-quantum.

The EVL is a defense-in-depth mechanism. It does not replace transport
security (TLS 1.3), message signing (Ed25519), or privacy validation
(PVL). It adds an ethics enforcement layer that operates on semantic
content rather than transport properties.

# IANA Considerations

This document registers 15 EVL error codes (EVL-001 through EVL-015)
in the OCP Error Code Registry: EVL-001 through EVL-012 as defined in
the OCP Ethics Bible, and EVL-013, EVL-014 and EVL-015 as defined in the
Error Codes section above.
