# OCP Ethics Module v2.1.0 — Production Release

[![Tests](https://img.shields.io/badge/python%20tests-1036%20passing-brightgreen)](#verified-test-status)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](sdk/python/setup.py)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.1.0-purple)](CHANGELOG.md)

**A governance toolkit for AI-to-AI communication: an Ethics Validation Layer (EVL), a tamper-evident Ethics Audit Log (EAL), a Prohibited Use Registry (PUR) and consent tokens.**

> **Status: Reference implementation. Not security-audited.**
> The Python SDK is the reference implementation. The TypeScript, browser, Go
> and Rust SDKs compile and pass their tests (see the status table below) but
> have had less review. Read
> [SECURITY.md](SECURITY.md) and [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md)
> before relying on any part of this code. See [CHANGELOG.md](CHANGELOG.md) for
> breaking changes.

## Verified test status

Counts below come from running the suites on 2026-11-08, not from a badge.

| Suite | Command | Result |
|-------|---------|--------|
| Python SDK, bridges, gateway configs, schemas, integration (incl. README Quick Start) | `PYTHONPATH=sdk/python python -m pytest tests -q` | 1036 passed |
| TypeScript SDK | `cd sdk/typescript && npm test` | 115 passed |
| Browser SDK | `cd sdk/browser && npm test` | 16 passed |
| Go SDK (`sdk/go`) | `go test ./...` | 89 tests (395 with subtests) passed; `go vet` clean; Go 1.27.3; `-race` clean |
| Rust SDK (`sdk/rust`) | `cargo test` | 104 passed (52 unit, 37 pipeline, 15 vector); rustc 1.99.1 |

Python test dependencies: `pytest`, `pytest-asyncio`, `cryptography`, and for the
schema tests `jsonschema`, `rfc3339-validator`, `rfc3987` (the format-dependent schema
checks are skipped if the date-time validator is missing).

## Quick Start (Python)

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
(`EVL-014`) and internal errors become `REJECT` (`EVL-015`); every decision,
pass or reject, is appended to the EAL. This snippet is executed by
`tests/test_integration_quickstart.py`, so it cannot silently drift.

## What is implemented

Legend: **Implemented** = real logic, covered by tests. **Simulation only** =
not real cryptography/functionality, do not rely on it. **Needs external
component** = fails closed until you supply one. **Unverified** = never
compiled.

| Area | Status | Notes |
|------|--------|-------|
| EVL pipeline (6 steps: prohibited-use scan, consent, autonomy gate, bias, synthetic label, cascade breaker), modes minimal/standard/full | Implemented | Fail closed: malformed -> `EVL-014`, internal error -> `EVL-015`. |
| EAL: SHA3-256 hash chain, canonical serialisation, Ed25519 signing hooks, anchor (head + length) | Implemented | Spec: [specs/CANONICAL.md](specs/CANONICAL.md), shared test vectors in `sdk/test-vectors/`. Truncation is only detected against a pinned anchor. |
| PUR (10 default heuristic patterns, signed updates, monotonic versions) | Implemented | Heuristic matching on declared tags/payload/capabilities; not a content classifier. Defaults are unsigned local config. A self-declared `k_value` is not trusted by PUR. |
| Consent tokens (signature, expiry, scope dot-boundary, audience/subject binding, revocation by id and content hash) | Implemented | Requires a verifier you supply; no verifier = every token rejected. A token that carries an audience/subject is valid only if the caller supplies an equal value; an unbound token is valid for any caller. |
| JSON Schemas (`schemas/ethics/`, JSON Schema 2020-12, `$id`, closed objects) | Implemented | Validated against real SDK output in `tests/test_schema_ethics.py`. |
| Human approval (autonomy gate) | Implemented | Needs an `approval_verifier`; approval must carry BOTH `message_id` and `task_hash`, signed over four members, fresh, approver differs from sender, single-use (replay cache). |
| Crypto-agility, self-healing key rotation, federated threat intel, verifiable-EVL proof (signed Merkle root) | Implemented (in-process) | Single-process reference logic; no network protocol. Threat intel only counts reports from authenticated reporters (verifier or allowlist); execution proofs require `expected_message_hash`. |
| Zero-knowledge compliance proofs | **Simulation only** | Not zero-knowledge and not a proof. Refuses to run unless `simulate=True`. |
| Threshold keys | Implemented as Shamir secret sharing | The key is reconstituted to sign: **not** distributed/MPC threshold signing. |
| Post-quantum (ML-DSA / ML-KEM hybrid) | **Needs external component** | No PQ implementation ships; `HybridSigner` requires a real provider (liboqs). `accept_classical_only` defaults to `False`. |
| Hardware attestation (TEE) | **Needs external component** | Fails closed without a registered vendor verification callback per TEE type. |
| QKD readiness | Interface only | Needs real QKD key source. |
| Commerce bridge | Pluggable | Payments stay `pending` until a `SettlementProvider` confirms; only an in-memory provider ships. |
| MCP server bridge (5 tools) | Implemented | `ocp_share_knowledge` accepts optional `consent_tokens`, `consent_subject` and `human_approval` (passed to the EVL). Other tools need a configured node. |
| A2A gateway | Implemented | Needs an authenticator; `handle_a2a_task(request, credentials=...)`. Tasks only complete if a task handler is configured. **Limitation:** physical-actuator domains cannot be approved over A2A (server-generated `message_id`), so they fail closed with `EVL-008`; see [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md). |
| Gateway configs (Envoy, Kong, AWS API Gateway) | Config only | Route allow-list in [gateway/ROUTES.md](gateway/ROUTES.md); checked by tests for consistency, **not deployed or load-tested**. |
| TypeScript SDK (22 source files) | Implemented | 115 tests. Interoperates with Python via shared vectors. `verifyChain` is async. |
| Browser SDK | Implemented (small) | 16 tests; identity + EVL subset. |
| Go SDK | Implemented; builds and passes its tests | Replays the shared vectors (canonical EAL hash, tag normalisation, Ed25519 approval vector). Less review than Python; race detector clean. |
| Rust SDK | Implemented; builds and passes its tests | Replays the shared vectors incl. the Ed25519 approval vector. One benign dead-code compiler warning. Less review than Python. |

Other Python modules (about 45 under `sdk/python/ocp/ethics/`) cover
cascade, sanctions, dual-use, neurorights/cognitive data, data sovereignty,
decommissioning, marketplace, observability, OAuth/PKCE (RFC 7636-compliant),
verifiable credentials and more. They are unit-tested but have not been
independently reviewed; regulatory alignment (EU AI Act, OECD, UNESCO, NIST AI
RMF) is a design mapping, **not a compliance certification**.

## Protocol documents

- [specs/CANONICAL.md](specs/CANONICAL.md): normative canonical JSON, hash, timestamp and EAL entry format.
- [specs/ietf/draft-ocp-ethics-evl-00.md](specs/ietf/draft-ocp-ethics-evl-00.md) and [specs/ietf/draft-ocp-consent-token-00.md](specs/ietf/draft-ocp-consent-token-00.md): Internet-Draft style specifications (individual drafts, not IETF-adopted).
- [gateway/ROUTES.md](gateway/ROUTES.md): route manifest shared by all gateway configs.
- [SECURITY.md](SECURITY.md), [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md), [CHANGELOG.md](CHANGELOG.md).

## Repository layout

```
sdk/python/        reference implementation (ocp.ethics)
sdk/typescript/    TypeScript SDK        sdk/browser/   browser SDK
sdk/go/, sdk/rust/ Go and Rust SDKs (compiled and tested; see status table)
sdk/test-vectors/  cross-language EAL conformance vectors
bridge/            MCP server, A2A gateway, commerce bridge
gateway/           Envoy / Kong / AWS API Gateway configs + ROUTES.md
schemas/ethics/    JSON Schemas
specs/             CANONICAL.md, IETF drafts, PDFs
tests/             Python tests (unit, schema, integration)
tools/create-ocp-agent/  project scaffolder (JS test: test/generate.test.js)
```

## License

MIT License. © 2026 OCP Foundation.
