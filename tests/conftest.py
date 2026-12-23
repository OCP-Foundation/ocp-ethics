"""Shared test configuration and fixtures for OCP ethics tests."""
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

# Make the SDK importable even when pytest.ini's pythonpath is not honoured.
_SDK = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sdk", "python")
if _SDK not in sys.path:
    sys.path.insert(0, _SDK)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402


def iso_in(**delta) -> str:
    """Timestamp relative to now, canonical format (e.g. iso_in(days=30), iso_in(minutes=-5))."""
    from ocp.ethics.constants import format_timestamp
    return format_timestamp(datetime.now(timezone.utc) + timedelta(**delta))


class TestKeys:
    """Real Ed25519 signer/verifier used by tests (never use unsigned shortcuts there)."""
    __test__ = False

    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._pk = self._sk.public_key()
        # approver ids whose key is this key (a real verifier maps id -> key)
        self.approvers = {"op-001", "op-002"}

    def sign(self, data: bytes) -> str:
        return self._sk.sign(data).hex()

    def verify(self, data: bytes, signature: str) -> bool:
        try:
            self._pk.verify(bytes.fromhex(signature), data)
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    # adapters for the various pluggable verifier shapes
    async def consent_verifier(self, token) -> bool:
        return self.verify(token.signing_bytes(), token.signature)

    def pur_verifier(self, issued_by, data, signature) -> bool:
        return self.verify(data, signature)

    def approval_verifier(self, data, signature, approver_id) -> bool:
        """Checks the signature AND that approver_id is a known approver."""
        return approver_id in self.approvers and self.verify(data, signature)


@pytest.fixture
def keys():
    return TestKeys()


def make_message(msg_type="knowledge_share", tags=None, ethics=None, payload=None,
                 msg_id="msg-test-0001-0002-0003-0004", sender="did:ocp:testnet:agent-sender01",
                 receiver="did:ocp:testnet:agent-recv01"):
    return {
        "ocp_version": "1.0",
        "message_id": msg_id,
        "timestamp": "2026-06-05T12:00:00Z",
        "sender": {"agent_id": sender, "signature": "test"},
        "receiver": {"agent_id": receiver},
        "message_type": msg_type,
        "payload": payload or {},
        "metadata": {"tags": tags or [], "ethics": ethics or {}},
    }


def make_token(keys, scope="healthcare", expires_at=None, audience="did:ocp:testnet:agent-recv01",
               basis="irb_approval", **overrides):
    """A correctly signed consent token (dict) valid for 30 days by default."""
    from ocp.ethics.consent import ConsentToken
    t = ConsentToken(
        token_id=overrides.pop("token_id", "ct-test-0001"), scope=scope, basis=basis,
        reference="IRB-TEST", issued_at=iso_in(minutes=-5),
        expires_at=expires_at or iso_in(days=30),
        issuer="did:ocp:testnet:agent-irb", audience=audience, **overrides)
    t.signature = keys.sign(t.signing_bytes())
    return t.to_dict()


def make_approval(keys, message, approved_at=None, **overrides):
    """A correctly signed human_approval bound to ``message`` (message_id + task_hash).

    ``overrides`` replace record fields BEFORE signing (e.g. ``message_id="x"``,
    ``task_hash=...``, ``approver_id=...``); pass ``signature=...`` to force one.
    """
    from ocp.ethics.evl import EVL
    forced = overrides.pop("signature", None)
    a = {"approver_id": "op-001", "approved_at": approved_at or iso_in(minutes=-1),
         "method": "mfa_confirmed", "scope": "task-001",
         "message_id": message["message_id"]}
    if "task_hash" not in overrides:
        a["task_hash"] = EVL.task_hash(message)
    a.update(overrides)
    a = {k: v for k, v in a.items() if v is not None}
    a["signature"] = forced or keys.sign(
        EVL.approval_signing_bytes({k: a.get(k) for k in
                                    ("message_id", "task_hash", "approver_id", "approved_at")})
        if all(isinstance(a.get(k), str) and a.get(k) for k in
               ("message_id", "task_hash", "approver_id", "approved_at"))
        else b"unsignable")
    return a


def approved(keys, message, **overrides):
    """Attach a fresh valid approval to ``message`` (in place) and return it."""
    message["metadata"].setdefault("ethics", {})["human_approval"] = make_approval(
        keys, message, **overrides)
    return message


def _ml_dsa_backend_usable() -> bool:
    """True if the installed `cryptography` is accepted by CryptographyPQProvider (needs >= 49.0 and a working backend)."""
    try:
        from ocp.ethics.post_quantum import CryptographyPQProvider
        CryptographyPQProvider()
        return True
    except Exception:
        return False


def pytest_collection_modifyitems(config, items):
    """cryptography 47.x ships the ML-DSA API without a working backend, 48.x is below the validated floor
    (46.x has no module at all and skips on import). Skip the post-quantum suites there instead of erroring; the always-run
    test_pq_backend_fallback.py still checks the failure mode is actionable."""
    if _ml_dsa_backend_usable():
        return
    skip = pytest.mark.skip(reason="ML-DSA backend unavailable (needs cryptography>=49.0)")
    for item in items:
        name = item.path.name
        if name.startswith("test_pq_") and name != "test_pq_backend_fallback.py":
            item.add_marker(skip)
