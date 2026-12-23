"""Hybrid mode of VerifiableEVL (AEGIS execution proofs) -- quantum_testplan.md §5-6."""
import time

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from ocp.ethics.adaptive_security import VerifiableEVL  # noqa: E402
from ocp.ethics.evl_modes import ALL_STEPS  # noqa: E402
from ocp.ethics.post_quantum import (  # noqa: E402
    CryptographyPQProvider, HybridSigner, PQMigrationConfig,
)

MSG = "ab" * 32
STEPS = [{"name": n, "result": "PASS"} for n in ALL_STEPS]


def hybrid(phase=1):
    s = HybridSigner(PQMigrationConfig(phase=phase), CryptographyPQProvider())
    return s, VerifiableEVL(hybrid_signer=s)


def test_hybrid_roundtrip():
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    assert proof["scheme"] == "ed25519+ml-dsa-65"
    assert len(bytes.fromhex(proof["pq_signature"])) == 3309
    assert v.verify_execution_proof(proof, expected_message_hash=MSG) is True


def test_classical_default_unchanged():
    v = VerifiableEVL()
    proof = v.generate_execution_proof(MSG, STEPS)
    assert "scheme" not in proof and "pq_signature" not in proof
    assert v.verify_execution_proof(proof, expected_message_hash=MSG) is True


def test_private_key_and_hybrid_are_exclusive():
    s = HybridSigner(PQMigrationConfig(), CryptographyPQProvider())
    with pytest.raises(ValueError):
        VerifiableEVL(private_key=object(), hybrid_signer=s)


def test_verifier_with_only_public_trust():
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    other = VerifiableEVL(hybrid_signer=s)
    assert other.verify_execution_proof(proof, expected_message_hash=MSG) is False  # untrusted keys
    assert other.verify_execution_proof(
        proof, expected_message_hash=MSG,
        trusted_public_keys=[v.public_key], trusted_pq_public_keys=[v.pq_public_key]) is True


def test_pq_half_removed_rejected():
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    proof["pq_signature"] = ""
    assert v.verify_execution_proof(proof, expected_message_hash=MSG) is False


def test_pq_bitflip_rejected():
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    raw = bytearray(bytes.fromhex(proof["pq_signature"]))
    raw[10] ^= 1
    proof["pq_signature"] = bytes(raw).hex()
    assert v.verify_execution_proof(proof, expected_message_hash=MSG) is False


def test_classical_bitflip_rejected():
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    raw = bytearray(bytes.fromhex(proof["signature"]))
    raw[0] ^= 1
    proof["signature"] = bytes(raw).hex()
    assert v.verify_execution_proof(proof, expected_message_hash=MSG) is False


def test_downgrade_by_stripping_scheme_and_pq_fields_rejected():
    """Dropping scheme/pq_* turns the proof into a 'legacy' one, but the classical
    signature covered the scheme, so it no longer verifies."""
    s, v = hybrid(1)
    proof = v.generate_execution_proof(MSG, STEPS)
    for k in ("scheme", "pq_signature", "pq_public_key"):
        proof.pop(k)
    assert v.verify_execution_proof(proof, expected_message_hash=MSG) is False


def test_scheme_relabel_rejected():
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    proof["scheme"] = "ed25519+ml-dsa-44"
    assert v.verify_execution_proof(proof, expected_message_hash=MSG) is False


def test_hybrid_proof_rejected_by_classical_verifier():
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    classical = VerifiableEVL()
    assert classical.verify_execution_proof(
        proof, expected_message_hash=MSG, trusted_public_keys=[v.public_key]) is False


def test_message_binding_and_freshness_still_enforced():
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    assert v.verify_execution_proof(proof, expected_message_hash="cd" * 32) is False
    assert v.verify_execution_proof(proof, expected_message_hash=MSG,
                                    now=time.time() + 10_000) is False
    assert v.verify_execution_proof(proof, expected_message_hash=None) is False


def test_tampered_step_rejected():
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    proof["steps"][0]["result"] = "FAIL"
    assert v.verify_execution_proof(proof, expected_message_hash=MSG) is False


def test_legacy_classical_proof_phase_policy():
    s1 = HybridSigner(PQMigrationConfig(phase=1), CryptographyPQProvider())
    kp = s1.generate_keypair()
    # a classical proof signed with the same Ed25519 identity
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sk = Ed25519PrivateKey.from_private_bytes(kp.classical_private_key)
    legacy = VerifiableEVL(private_key=sk).generate_execution_proof(MSG, STEPS)
    v1 = VerifiableEVL(hybrid_signer=s1, hybrid_keypair=kp)
    assert v1.verify_execution_proof(legacy, expected_message_hash=MSG) is True
    assert v1.verify_execution_proof(legacy, expected_message_hash=MSG,
                                     accept_legacy_ed25519=False) is False
    s3 = HybridSigner(PQMigrationConfig(phase=3), CryptographyPQProvider())
    v3 = VerifiableEVL(hybrid_signer=s3, hybrid_keypair=kp)
    assert v3.verify_execution_proof(legacy, expected_message_hash=MSG) is False


@pytest.mark.parametrize("field,val", [("pq_public_key", 5), ("pq_public_key", "zz"),
                                       ("pq_signature", "zz"), ("signature", "zz")])
def test_malformed_fields_never_raise(field, val):
    s, v = hybrid()
    proof = v.generate_execution_proof(MSG, STEPS)
    proof[field] = val
    assert v.verify_execution_proof(proof, expected_message_hash=MSG) is False
