"""The Python reference implementation must satisfy sdk/test-vectors/hybrid_signature_vectors.json."""
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from ocp.ethics.post_quantum import (  # noqa: E402
    ClassicalAlgorithm, CryptographyPQProvider, HybridKeyPair, HybridSigner, PQAlgorithm,
    PQMigrationConfig, SecurityLevel,
)
from ocp.ethics.pq_signing import hybrid_verifier  # noqa: E402

VEC_DIR = Path(__file__).parent.parent / "sdk" / "test-vectors"
FILES = ["hybrid_signature_vectors.json",               # produced by Python (reference)
         "hybrid_signature_vectors_typescript.json",    # produced by the TypeScript SDK (interop)
         "hybrid_signature_vectors_rust.json",          # produced by the Rust SDK (interop)
         "hybrid_signature_vectors_go.json"]            # produced by the Go SDK (interop)
FILES = [f for f in FILES if (VEC_DIR / f).exists()]


def _load(name):
    return json.loads((VEC_DIR / name).read_text(encoding="utf-8"))


def _public(v):
    return HybridKeyPair(ClassicalAlgorithm.ED25519, PQAlgorithm.ML_DSA_65, SecurityLevel.LEVEL_3,
                         bytes.fromhex(v["key"]["classical_public_key_hex"]), b"",
                         bytes.fromhex(v["key"]["pq_public_key_hex"]), b"")


CASES = [(f, c) for f in FILES for c in _load(f)["cases"]]


def test_both_vector_files_present():
    assert FILES == ["hybrid_signature_vectors.json", "hybrid_signature_vectors_typescript.json",
                     "hybrid_signature_vectors_rust.json", "hybrid_signature_vectors_go.json"]


@pytest.mark.parametrize("name", FILES)
def test_vector_file_shape(name):
    v = _load(name)
    assert v["signature_type"] == "OcpHybridSignature2026"
    assert len(v["key"]["pq_public_key_hex"]) == 1952 * 2
    assert True in {c["expected"] for c in v["cases"]} and False in {c["expected"] for c in v["cases"]}
    assert len({c["id"] for c in v["cases"]}) == len(v["cases"])


@pytest.mark.parametrize("name,c", CASES, ids=lambda x: x if isinstance(x, str) else x["id"])
def test_python_reference_matches_vector(name, c):
    v = _load(name)
    signer = HybridSigner(PQMigrationConfig(phase=c["phase"], pq_only=c.get("pq_only", False)), CryptographyPQProvider())
    verify = hybrid_verifier(signer, _public(v), accept_legacy_ed25519=c["accept_legacy_ed25519"])
    assert verify(bytes.fromhex(c["message_hex"]), c["signature"]) is c["expected"], c["description"]


def test_python_and_typescript_derive_identical_keys_from_seeds():
    """Same 32-byte seeds -> same Ed25519 and ML-DSA-65 public keys in both languages."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric import mldsa
    ts = _load("hybrid_signature_vectors_typescript.json")
    ed_seed, pq_seed = bytes(range(128, 160)), bytes(range(160, 192))   # seeds used by gen-pq-vectors.ts
    ed_pk = Ed25519PrivateKey.from_private_bytes(ed_seed).public_key().public_bytes(
        ser.Encoding.Raw, ser.PublicFormat.Raw)
    pq_pk = mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_seed).public_key().public_bytes_raw()
    assert ed_pk.hex() == ts["key"]["classical_public_key_hex"]
    assert pq_pk.hex() == ts["key"]["pq_public_key_hex"]


def test_wire_format_matches_between_languages():
    """A TypeScript-signed string has exactly the key set and ordering Python emits."""
    ts = _load("hybrid_signature_vectors_typescript.json")
    sig = next(c for c in ts["cases"] if c["id"] == "ts-valid-p1")["signature"]
    d = json.loads(sig)
    assert list(d) == sorted(d)  # sorted keys, like Python's sort_keys=True
    assert set(d) == {"classicalAlgorithm", "classicalSignature", "postQuantumAlgorithm",
                      "postQuantumSignature", "signedAt", "transitionMode", "type"}
    from ocp.ethics.pq_signing import decode_signature
    assert decode_signature(sig) is not None


def test_rust_derives_the_same_keys_from_seeds_and_signs_the_same_format():
    """Seeds 192.. / 224.. are the ones used by the Rust generator (pq_vectors.rs)."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric import mldsa
    rs = _load("hybrid_signature_vectors_rust.json")
    ed_pk = Ed25519PrivateKey.from_private_bytes(bytes(range(192, 224))).public_key().public_bytes(
        ser.Encoding.Raw, ser.PublicFormat.Raw)
    pq_pk = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(range(224, 256))).public_key().public_bytes_raw()
    assert ed_pk.hex() == rs["key"]["classical_public_key_hex"]
    assert pq_pk.hex() == rs["key"]["pq_public_key_hex"]
    sig = json.loads(next(c for c in rs["cases"] if c["id"] == "rs-valid-p1")["signature"])
    assert list(sig) == sorted(sig) and sig["type"] == "OcpHybridSignature2026"


def test_go_derives_the_same_keys_from_seeds_and_signs_the_same_format():
    """Seeds 20.. / 52.. are the ones used by the Go generator (sdk/go/ocp/pq/hybrid_test.go)."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric import mldsa
    go = _load("hybrid_signature_vectors_go.json")
    ed_pk = Ed25519PrivateKey.from_private_bytes(bytes(range(20, 52))).public_key().public_bytes(
        ser.Encoding.Raw, ser.PublicFormat.Raw)
    pq_pk = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(range(52, 84))).public_key().public_bytes_raw()
    assert ed_pk.hex() == go["key"]["classical_public_key_hex"]
    assert pq_pk.hex() == go["key"]["pq_public_key_hex"]
    sig = json.loads(next(c for c in go["cases"] if c["id"] == "go-valid-p1")["signature"])
    assert list(sig) == sorted(sig) and sig["type"] == "OcpHybridSignature2026"


P3_DEFAULT_CASES = [(f, c) for f, c in CASES if c["phase"] == 3 and c["accept_legacy_ed25519"] is None]


def test_default_policy_vectors_exist():
    assert len(P3_DEFAULT_CASES) >= 8 and {c["expected"] for _, c in P3_DEFAULT_CASES} == {True, False}


@pytest.mark.parametrize("name,c", P3_DEFAULT_CASES, ids=lambda x: x if isinstance(x, str) else x["id"])
def test_default_policy_matches_phase_3_vectors(name, c):
    """Test plan B9/D1: the DEFAULT policy (no phase given) gives the phase-3 verdict."""
    v = _load(name)
    verify = hybrid_verifier(HybridSigner(PQMigrationConfig(pq_only=c.get("pq_only", False)), CryptographyPQProvider()), _public(v))
    assert verify(bytes.fromhex(c["message_hex"]), c["signature"]) is c["expected"], c["description"]
