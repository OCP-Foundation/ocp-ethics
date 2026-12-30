# OCP Ethics Module v2.1.0

[![Tests](https://img.shields.io/badge/python%20tests-1597%20passing-brightgreen)](#testing)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](sdk/python/setup.py)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
![Version](https://img.shields.io/badge/version-2.1.0-purple)

**A governance toolkit for AI-to-AI communication: an Ethics Validation Layer (EVL), a tamper-evident Ethics Audit Log (EAL), a Prohibited Use Registry (PUR) and consent tokens.**

## Quick Start

```bash
pip install -e sdk/python        # from a checkout; not published on PyPI by this repo
```

```python
import asyncio
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocp.ethics import EAL, EVL, PUR, ConsentManager, EVLMode
from ocp.ethics.consent import ConsentToken
from ocp.ethics.constants import format_timestamp

issuer_key = Ed25519PrivateKey.generate()   # signs consent tokens (e.g. an IRB)
node_key = Ed25519PrivateKey.generate()     # signs the audit log


def verify_token(token: ConsentToken) -> bool:
    """ConsentManager fails closed without a verifier; here: one trusted issuer key."""
    try:
        issuer_key.public_key().verify(bytes.fromhex(token.signature), token.signing_bytes())
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_entry(data: bytes, signature: str) -> bool:
    try:
        node_key.public_key().verify(bytes.fromhex(signature), data)
        return True
    except (InvalidSignature, ValueError):
        return False


# pur, consent_mgr and eal are mandatory.
pur = PUR()
pur.load_defaults()
eal = EAL(node_id="did:ocp:testnet:my-node",
          signer=lambda b: node_key.sign(b).hex(), verifier=verify_entry)
consent_mgr = ConsentManager(verifier=verify_token)
evl = EVL(pur=pur, eal=eal, consent_mgr=consent_mgr, mode=EVLMode.standard())

RECEIVER = "did:ocp:testnet:receiver"


def message(msg_id, tags, tokens=None):
    return {"message_id": msg_id, "message_type": "knowledge_share",
            "sender": {"agent_id": "did:ocp:testnet:sender"},
            "receiver": {"agent_id": RECEIVER},
            "payload": {"knowledge_type": "insight", "insight": "..."},
            "metadata": {"tags": tags, "ethics": {"consent_tokens": tokens or []}}}


def consent_token() -> dict:
    token = consent_mgr.issue(
        scope="healthcare", basis="irb_approval", reference="IRB-2026-001",
        expires_at=format_timestamp(datetime.now(timezone.utc) + timedelta(days=30)),
        issuer="did:ocp:testnet:irb", audience=RECEIVER,   # bound to the receiver
        signer=lambda b: issuer_key.sign(b).hex())
    return token.to_dict()


async def main():
    ok = await evl.validate(message("msg-1", ["weather"]))
    no_consent = await evl.validate(message("msg-2", ["healthcare"]))
    with_consent = await evl.validate(message("msg-3", ["healthcare"], [consent_token()]))
    print(ok.status, no_consent.status, no_consent.code.value, with_consent.status)
    print("audit entries:", eal.length, "chain verifies:", await eal.verify_chain())

asyncio.run(main())
```

Expected output:

```
PASS REJECT EVL-003 PASS
audit entries: 3 chain verifies: True
```

`EVL.validate` never raises on bad input: malformed messages become `REJECT`
(`EVL-014`) and internal errors become `REJECT` (`EVL-015`). Every decision, pass
or reject, is appended to the EAL.

## What's Inside

| Area | Modules | Status |
|------|---------|--------|
| Core | EVL (6-step pipeline: prohibited-use scan, consent, autonomy gate, bias, synthetic label, cascade breaker), EAL (SHA3-256 hash chain), PUR (10 default patterns), consent tokens, JSON Schemas | Implemented |
| Subsystems | Cascade breaker, sanctions, dual-use, neurorights, data sovereignty, decommissioning, marketplace, observability, OAuth/PKCE (RFC 7636), verifiable credentials | Implemented; unit-tested |
| Human approval | Autonomy gate with signed, single-use approvals | Implemented |
| Key and threat management | Crypto-agility, key rotation, federated threat intel, verifiable-EVL proofs, Shamir threshold keys | Implemented in-process; threshold keys reconstitute the key to sign |

## Multi-Language SDKs

- **Python**: reference implementation, 1597 tests
- **TypeScript**: 23 source files, 173 tests, interoperates with Python via shared vectors
- **Browser**: identity and EVL subset for in-browser agents, 40 tests; optional verify-only hybrid signature verification at `@ocp/browser/post-quantum`
- **Go**: core EVL/EAL/PUR, 89 tests, race-detector clean; plus 36 tests for `ocp/pq` (hybrid Ed25519 + ML-DSA, standard library only, needs Go 1.27+; older toolchains skip it)
- **Rust**: core EVL/EAL/PUR, 106 tests (140 with the optional `pq` feature: hybrid Ed25519 + ML-DSA signing and verification)

## Protocol Bridges

- **MCP Bridge**: 5 OCP tools for Claude, ChatGPT, Cursor. `ocp_share_knowledge` accepts consent tokens and human approval.
- **A2A Gateway**: EVL wrapping for the Google A2A ecosystem. Requires an authenticator.
- **Commerce**: per-exchange pricing and payment settlement. Payments stay pending until a `SettlementProvider` confirms.

## Enterprise Infrastructure

- Gateway configs for Kong, Envoy and AWS API Gateway, with a route allow-list in [gateway/ROUTES.md](gateway/ROUTES.md)
- `npx create-ocp-agent` CLI scaffolder
- 5 JSON schemas and 2 IETF Internet-Drafts in [specs/](specs/)

## Regulatory Alignment

The design maps to EU AI Act, OECD AI Principles, UNESCO Recommendation on AI Ethics, and NIST AI Risk Management Framework. This is a design mapping, not a compliance certification.

## Testing

| SDK | Command |
|-----|---------|
| Python (incl. README Quick Start) | `PYTHONPATH=sdk/python python -m pytest tests -q` |
| TypeScript | `cd sdk/typescript && npm test` |
| Browser | `cd sdk/browser && npm test` |
| Go | `cd sdk/go && go test ./...` |
| Rust | `cd sdk/rust && cargo test` (add `--features pq` for the post-quantum tests) |

Python test dependencies: `pytest`, `pytest-asyncio`, `cryptography`, and for schema
tests `jsonschema`, `rfc3339-validator`, `rfc3987`.

## Repository Layout

```
sdk/python/        reference implementation (ocp.ethics)
sdk/typescript/    TypeScript SDK        sdk/browser/   browser SDK
sdk/go/, sdk/rust/ Go and Rust SDKs
sdk/test-vectors/  cross-language EAL conformance vectors
bridge/            MCP server, A2A gateway, commerce bridge
gateway/           Envoy / Kong / AWS API Gateway configs + ROUTES.md
schemas/ethics/    JSON Schemas
specs/             CANONICAL.md, IETF drafts, PDFs
tests/             Python tests (unit, schema, integration)
tools/create-ocp-agent/  project scaffolder
```

## Post-Quantum Signing (default)

**Status: post-quantum ready, with post-quantum (hybrid Ed25519 + ML-DSA, FIPS 204) signatures as the default in the Python SDK and in
the post-quantum entry points of the other SDKs.** New records are signed hybrid, and verifiers reject old-style Ed25519-only signatures
unless you opt in. In Python the backend is the `cryptography` package (`pip install -e "sdk/python[pq]"`, needs `cryptography>=49.0`).
This is **not** a claim that the system is quantum-safe: see the limits below.

What "default" means, per SDK:

| SDK | Signing | Verification default |
|-----|---------|----------------------|
| Python | `EAL(...)` requires a signer and refuses to start without one (`insecure_allow_unsigned=True` is a test-only opt-out); `PostQuantumSuite` signs hybrid | phase 3 (legacy Ed25519-only rejected) |
| TypeScript | `createHybridEAL` / `createHybridConsentManager` in `@ocp/ethics/post-quantum` (Node >= 24) require a hybrid key and sign hybrid; the main package's plain `EAL` still takes whatever signer you give it | phase 3 |
| Rust | `pq` feature (opt-in) | `HybridPolicy::default()` is phase 3 |
| Go | `ocp/pq` (Go 1.27+) | `pq.DefaultPolicy()` is phase 3; the zero `Policy{}` is still phase 1 for compatibility, so use `DefaultPolicy()` |
| Browser | identity signing stays classical (non-extractable WebCrypto keys) | `@ocp/browser/post-quantum` verifies at phase 3 |

The quick start above signs with plain Ed25519 for brevity; a verifier at the default policy would reject those signatures.
Use the suite below (or pass `accept_legacy_ed25519=True` / a lower phase explicitly, which logs a warning).

```python
from ocp.ethics import PostQuantumSuite

suite = PostQuantumSuite.create()                         # phase 3 (strict), Ed25519 + ML-DSA-65
eal = suite.eal(node_id="did:ocp:testnet:my-node")        # signs and verifies every entry hybrid
consent_mgr = suite.consent_manager()                     # issue(..., signer=suite.sign)
print(suite.describe())                                   # scheme, phase, sizes, whether legacy is still accepted
print(*suite.warnings(), sep="\n")                        # what is NOT yet protected
```

The suite also wires `suite.pur(issuer, floor_issuer=..., floor_key=...)` (the three rules `pur-006`, `pur-009`, `pur-010` can be changed only with the separate floor key; without one they cannot be updated at all), `suite.approval_verifier({...})` and `suite.verifiable_evl()`. For finer control use
`HybridSigner`, `hybrid_signer` / `hybrid_verifier` and `CryptographyPQProvider` directly.

The hybrid signature string is compact JSON with strict unpadded base64url fields (about 4.7 KB for ML-DSA-65, versus 128 hex characters for
legacy Ed25519). A signed EAL entry grows from about 0.6 KB to about 5 KB.

**Migration phases** (a *verifier* policy; signers always sign both halves):

| Phase | Accepts | Legacy Ed25519-only signatures |
|-------|---------|--------------------------------|
| 1 | hybrid with both halves valid | accepted (explicit opt-in) |
| 2 | hybrid with a valid ML-DSA half | accepted (explicit opt-in) |
| 3 (default) | hybrid with BOTH halves valid (`pq_only` is an explicit opt-in that accepts ML-DSA alone) | **rejected** |

Below phase 3 an attacker who can forge Ed25519 can still present a legacy-form signature, so protection against forged classical signatures exists only at phase 3, the default. Lowering the phase is a visible downgrade and logs a warning.
Step-by-step guidance, readiness criteria and rollback: [specs/PQ-MIGRATION.md](specs/PQ-MIGRATION.md).
Key rotation and revocation use `HybridKeyRegistry`, which picks the key using a timestamp from the signed bytes, never the unsigned
`signedAt`: [specs/PQ-KEY-MANAGEMENT.md](specs/PQ-KEY-MANAGEMENT.md).

| Covered | Not covered |
|---------|-------------|
| EAL entries, consent tokens, PUR updates, human approvals, verifiable credentials (embedded proofs and JWT), verifiable-EVL execution proofs | Browser SDK: identity signing stays classical on purpose (non-extractable WebCrypto keys); it can only VERIFY hybrid signatures, through an optional entry point built on `@noble/post-quantum`, which is not independently audited. Python, TypeScript (Node >= 24), Rust (`pq` feature) and Go (1.27+, `ocp/pq`) sign and verify hybrid signatures; TypeScript's main-package EAL/consent classes use hybrid signing only through the post-quantum entry point, and only Python has a key-rotation registry |
| ML-DSA-44/65/87 and ML-KEM-768/1024, checked against NIST ACVP vectors where the API allows (see `tests/test_pq_nist_kat.py`) | ML-KEM-512, SLH-DSA, FN-DSA (not supported by the backend) |
| Python, TypeScript, Rust and Go interoperability, via shared vectors in `sdk/test-vectors/` (each SDK verifies the others' signatures; the browser verifies all of them) | Transport security (TLS), which the deployment provides |
| | Independent security audit (none yet; this includes the `cryptography` ML-DSA backend) |

Describe the project as "post-quantum ready (hybrid signatures by default)", not "quantum-safe" or "fully post-quantum", until the other SDKs
enforce it everywhere, key rotation exists beyond Python, and an independent review is done. "Post-quantum signatures by default" is accurate for the SDK entry points in the table above.
`InsecureSimulatedPQProvider` is a test stub and must never be used outside tests.

## Security

See [SECURITY.md](SECURITY.md) for how to report vulnerabilities and the threat model.

## License

MIT License. © 2026 OCP Foundation.
