"""Post-quantum signatures are the default (test plan A1-A6, B1-B8, C1-C3 for Python)."""
import json
import logging

import pytest

from ocp.ethics import EAL
from types import SimpleNamespace
from ocp.ethics.post_quantum import PQMigrationConfig, ed25519_sign
from ocp.ethics.pq_signing import (
    hybrid_pur_verifier, hybrid_verifier, is_legacy_signature,
)
from ocp.ethics.pq_suite import PostQuantumSuite

@pytest.fixture(scope="module")
def suite():
    return PostQuantumSuite.create()


def _legacy_sig(suite, data: bytes) -> str:
    return ed25519_sign(suite.keypair.classical_private_key, data).hex()


def test_config_and_suite_default_to_phase_3(suite):
    assert PQMigrationConfig().phase == 3
    d = suite.describe()
    assert d["configured_phase"] == 3 and d["legacy_ed25519_accepted"] is False


def test_eal_without_signer_is_refused():
    with pytest.raises(ValueError, match="requires a signer"):
        EAL("node")


def test_eal_unsigned_opt_in_is_visible(caplog):
    with caplog.at_level(logging.WARNING):
        EAL("node", insecure_allow_unsigned=True)
    assert "NOT be signed" in caplog.text


def test_a1_suite_eal_entries_are_hybrid_and_chain_verifies(suite):
    import asyncio
    eal = suite.eal("node-1")
    res = SimpleNamespace(status="PASS", code="", checks_performed=[], reason="")

    async def go():
        e = await eal.log("m1", "knowledge_share", "a", "b", res)
        assert e.signature.startswith("{")
        return await eal.verify_chain()
    assert asyncio.run(go())


def test_b1_legacy_signature_rejected_by_default(suite):
    legacy = _legacy_sig(suite, b"data")
    assert is_legacy_signature(legacy)
    assert suite.verify(b"data", legacy) is False


def test_b2_legacy_consent_pur_rejected(suite):
    pur_v = hybrid_pur_verifier(suite.signer, {"issuer": suite.public_key()})
    assert pur_v("issuer", b"d", _legacy_sig(suite, b"d")) is False
    assert pur_v("issuer", b"d", suite.sign(b"d")) is True


def test_b5_pq_half_stripped_rejected(suite):
    import json
    sig = json.loads(suite.sign(b"m"))
    sig["postQuantumSignature"] = ""
    assert suite.verify(b"m", json.dumps(sig)) is False


def test_b7_explicit_legacy_opt_in_accepted_and_logged(suite, caplog):
    with caplog.at_level(logging.WARNING):
        v = hybrid_verifier(suite.signer, suite.public_key(), accept_legacy_ed25519=True)
    assert "legacy Ed25519-only" in caplog.text
    assert v(b"data", _legacy_sig(suite, b"data")) is True


@pytest.mark.parametrize("phase", [1, 2])
def test_b8_lower_phase_is_explicit_and_warns(phase, caplog):
    with caplog.at_level(logging.WARNING):
        s = PostQuantumSuite.create(phase=phase)
    assert "selected explicitly" in caplog.text
    if phase == 1:
        assert s.verify(b"m", _legacy_sig(s, b"m")) is True  # phase 1 still accepts legacy
        assert any("legacy" in w for w in s.warnings())


def test_c3_archive_opt_in_does_not_change_live_default(suite):
    archive = hybrid_verifier(suite.signer, suite.public_key(), accept_legacy_ed25519=True)
    assert archive(b"m", _legacy_sig(suite, b"m")) is True
    assert suite.verify(b"m", _legacy_sig(suite, b"m")) is False
