"""Small-order / non-canonical Ed25519 public keys must be refused by every verification path.

sdk/test-vectors/ed25519_weak_key_vectors.json is the shared source of truth (all SDKs test against it).
OpenSSL accepts a trivial forgery under some of these keys, so Python rejects them explicitly.
"""
import json
from pathlib import Path

import pytest

from ocp.ethics import post_quantum as pq
from ocp.ethics.post_quantum import (
    HybridSigner, PQMigrationConfig, ed25519_public_key_is_weak, ed25519_sign, ed25519_verify,
)

V = json.loads((Path(__file__).parent.parent / "sdk" / "test-vectors" / "ed25519_weak_key_vectors.json")
               .read_text(encoding="utf-8"))
KEYS = [bytes.fromhex(k) for k in V["public_keys_hex"]]
MSG = bytes.fromhex(V["message_hex"])
FORGED = bytes.fromhex(V["signature_hex"])


def test_vector_file_shape():
    assert len(KEYS) == 14 and len(set(KEYS)) == 14 and all(len(k) == 32 for k in KEYS)


def test_constants_match_the_shared_vector_file():
    assert pq._WEAK_ED25519_KEYS == frozenset(KEYS)


@pytest.mark.parametrize("key", KEYS, ids=lambda k: k.hex()[:12])
def test_every_weak_key_is_refused(key):
    assert ed25519_public_key_is_weak(key)
    assert ed25519_verify(key, MSG, FORGED) is False


def test_the_raw_library_would_have_accepted_the_forgery():
    """Guards the guard: proves the shared forgery is meaningful (OpenSSL accepts it for the identity key)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    identity = bytes([1]) + bytes(31)
    Ed25519PublicKey.from_public_bytes(identity).verify(FORGED, MSG)      # no exception: accepted
    assert ed25519_verify(identity, MSG, FORGED) is False


@pytest.mark.parametrize("y_offset", [0, 1, 5, 18])
def test_non_canonical_y_is_refused_even_for_non_torsion_points(y_offset):
    key = ((2**255 - 19 + y_offset) | 0).to_bytes(32, "little")           # y = p + offset (>= p)
    assert ed25519_public_key_is_weak(key)


def test_wrong_length_keys_are_weak():
    for bad in (b"", b"x" * 31, b"x" * 33):
        assert ed25519_public_key_is_weak(bad) and ed25519_verify(bad, MSG, FORGED) is False


def test_honest_keys_still_verify():
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sk = Ed25519PrivateKey.generate()
    raw_sk = sk.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    raw_pk = sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    assert not ed25519_public_key_is_weak(raw_pk)
    assert ed25519_verify(raw_pk, b"m", ed25519_sign(raw_sk, b"m")) is True
    assert ed25519_verify(raw_pk, b"other", ed25519_sign(raw_sk, b"m")) is False


@pytest.mark.skipif(not hasattr(pq, "CryptographyPQProvider"), reason="needs ML-DSA")
def test_legacy_and_hybrid_paths_refuse_a_weak_classical_key():
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    from ocp.ethics.pq_signing import hybrid_verifier
    s = HybridSigner(PQMigrationConfig(phase=1), pq.CryptographyPQProvider())
    kp = s.generate_keypair()
    identity = bytes([1]) + bytes(31)
    weak = pq.HybridKeyPair(kp.classical_algorithm, kp.pq_algorithm, kp.security_level, identity, b"",
                            kp.pq_public_key, b"")
    legacy_forgery = FORGED.hex()
    assert hybrid_verifier(s, weak)(MSG, legacy_forgery) is False
    assert hybrid_verifier(s, weak, accept_legacy_ed25519=True)(MSG, legacy_forgery) is False
