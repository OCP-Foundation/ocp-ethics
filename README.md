# OCP Ethics Module v2.1.0

[![Tests](https://img.shields.io/badge/python%20tests-1036%20passing-brightgreen)](#testing)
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
| Hardware and post-quantum | TEE attestation, ML-DSA / ML-KEM hybrid signing | Needs an external provider; fails closed without one |
| Zero-knowledge proofs | Compliance proofs | Simulation only; requires `simulate=True` |

## Multi-Language SDKs

- **Python**: reference implementation, 1036 tests
- **TypeScript**: 22 source files, 115 tests, interoperates with Python via shared vectors
- **Browser**: identity and EVL subset for in-browser agents, 16 tests
- **Go**: core EVL/EAL/PUR, 89 tests, race-detector clean
- **Rust**: core EVL/EAL/PUR, 104 tests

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
| Rust | `cd sdk/rust && cargo test` |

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

## Security

See [SECURITY.md](SECURITY.md) for how to report vulnerabilities and the threat model.

## License

MIT License. © 2026 OCP Foundation.
