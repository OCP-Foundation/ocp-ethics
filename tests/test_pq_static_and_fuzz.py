"""Static scans and seeded fuzzing for the post-quantum code (quantum_testplan.md §6)."""
import inspect
import json
import random
import re
from pathlib import Path

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from ocp.ethics import post_quantum, pq_signing  # noqa: E402
from ocp.ethics.post_quantum import (  # noqa: E402
    CryptographyPQProvider, HybridSigner, PQMigrationConfig, base58btc_decode, multibase_decode,
)
from ocp.ethics.pq_signing import decode_signature, hybrid_signer, hybrid_verifier  # noqa: E402
from ocp.ethics.verifiable_credentials import (  # noqa: E402
    OCPCredentialTypes, sign_credential_hybrid, to_jwt_hybrid, verify_credential_hybrid,
    verify_jwt_hybrid,
)

SRC = Path(post_quantum.__file__).parent  # sdk/python/ocp/ethics
ROOT = SRC.parents[1]  # sdk/python


# ------------------------------------------------------------------ static scans

def test_insecure_stub_is_never_used_outside_tests():
    """Only its own definition and docs may mention it; no production module may construct it."""
    offenders = []
    files = list((ROOT / "ocp").rglob("*.py"))
    assert len(files) > 20, f"scan root wrong, only {len(files)} files under {ROOT / 'ocp'}"
    for py in files:
        for n, line in enumerate(py.read_text(encoding="utf-8").splitlines(), 1):
            if "InsecureSimulatedPQProvider(" in line and not line.lstrip().startswith(("class ", "#", '"""')):
                offenders.append(f"{py.relative_to(ROOT)}:{n}: {line.strip()}")
    # The only allowed hits are docstring/error-message mentions inside post_quantum.py itself.
    assert all("post_quantum.py" in o for o in offenders), offenders
    assert not any(re.search(r"=\s*InsecureSimulatedPQProvider\(", o) for o in offenders), offenders


def test_verify_paths_do_not_touch_private_key_material():
    for fn in (post_quantum.HybridSigner.verify, post_quantum.CryptographyPQProvider.verify,
               post_quantum.ed25519_verify, pq_signing.hybrid_verifier, pq_signing.decode_signature):
        assert "private" not in inspect.getsource(fn).lower(), fn.__qualname__


def test_private_keys_do_not_appear_in_repr_or_serialisation():
    s = HybridSigner(PQMigrationConfig(), CryptographyPQProvider())
    kp = s.generate_keypair()
    for secret in (kp.classical_private_key, kp.pq_private_key):
        assert secret.hex() not in repr(kp)
    assert kp.classical_private_key.hex() not in json.dumps(kp.to_did_verification_method("did:x"))
    assert kp.pq_private_key.hex() not in json.dumps(kp.to_did_verification_method("did:x"))
    pub = kp.public_only()
    assert pub.classical_private_key == b"" and pub.pq_private_key == b""


def test_no_ml_dsa_expanded_secret_key_or_seed_in_signatures():
    s = HybridSigner(PQMigrationConfig(), CryptographyPQProvider())
    kp = s.generate_keypair()
    sig = hybrid_signer(s, kp)(b"m")
    assert kp.pq_private_key.hex() not in sig and kp.classical_private_key.hex() not in sig


# ------------------------------------------------------------------ fuzzing (seeded, deterministic)

@pytest.fixture(scope="module")
def material():
    s = HybridSigner(PQMigrationConfig(phase=1), CryptographyPQProvider())
    kp = s.generate_keypair()
    return s, kp, hybrid_signer(s, kp)(b"fuzz message")


def _mutations(base: str, rng: random.Random, n: int):
    chars = "0123456789abcdef{}[]\":,\\ \x00 zZ"
    for _ in range(n):
        s = list(base)
        for _ in range(rng.randint(1, 4)):
            op = rng.choice("flip ins del trunc dup".split())
            i = rng.randrange(len(s)) if s else 0
            if op == "flip" and s:
                s[i] = rng.choice(chars)
            elif op == "ins":
                s.insert(i, rng.choice(chars))
            elif op == "del" and s:
                del s[i]
            elif op == "trunc":
                s = s[:i]
            elif op == "dup":
                s = s + s[i:i + 50]
        yield "".join(s)


def test_fuzz_mutated_hybrid_signature_never_raises_and_never_forges(material):
    s, kp, sig = material
    original = decode_signature(sig)
    verify = hybrid_verifier(s, kp.public_only())
    rng = random.Random(1234)
    accepted = 0
    for m in _mutations(sig, rng, 600):
        ok = verify(b"fuzz message", m)  # must never raise
        if ok:
            accepted += 1
            d = decode_signature(m)  # only acceptable if it still decodes to the same signature
            assert d is not None and d.classical_signature == original.classical_signature
            assert d.pq_signature == original.pq_signature
    assert accepted < 30  # semantically-neutral edits (e.g. whitespace/key order) only


def test_fuzz_random_structures_never_raise(material):
    s, kp, _ = material
    verify = hybrid_verifier(s, kp.public_only())
    rng = random.Random(99)

    def rand_val(depth=0):
        k = rng.randint(0, 6 if depth < 3 else 3)
        if k == 0:
            return None
        if k == 1:
            return rng.choice([True, False, 0, -1, 2 ** 70, 1.5])
        if k == 2:
            return "".join(rng.choice("0123456789abcdefz{}\"") for _ in range(rng.randint(0, 300)))
        if k == 3:
            return rng.choice(["Ed25519", "ML-DSA-65", "OcpHybridSignature2026", ""])
        if k == 4:
            return [rand_val(depth + 1) for _ in range(rng.randint(0, 3))]
        return {rng.choice(["type", "classicalAlgorithm", "postQuantumAlgorithm", "classicalSignature",
                            "postQuantumSignature", "signedAt", "x"]): rand_val(depth + 1)
                for _ in range(rng.randint(0, 5))}

    for _ in range(500):
        v = rand_val()
        payload = v if isinstance(v, str) else json.dumps(v, default=str)
        assert verify(b"m", payload) is False
        assert decode_signature(payload) is None or isinstance(payload, str)


def test_fuzz_credentials_never_raise_and_never_accept(material):
    s, kp, _ = material
    vc = OCPCredentialTypes.ethical_compliance("did:a", "did:i")
    doc = sign_credential_hybrid(vc, s, kp, "did:i#k")
    tok = to_jwt_hybrid(vc, s, kp, "k")
    rng = random.Random(7)
    for _ in range(150):
        d = json.loads(json.dumps(doc))
        field = rng.choice(["proofValue", "postQuantumProofValue", "created", "cryptosuite", "verificationMethod"])
        d["proof"][field] = "".join(rng.choice("z123abcXYZ0OIl") for _ in range(rng.randint(0, 40)))
        assert verify_credential_hybrid(d, s, kp.public_only(), "did:i#k")[0] is False
    for m in _mutations(tok, rng, 300):
        if m == tok:
            continue
        ok, _, _ = verify_jwt_hybrid(m, s, kp.public_only())  # must never raise
        assert ok is False


def test_fuzz_encoding_helpers_never_raise_unexpected(material):
    rng = random.Random(5)
    for _ in range(300):
        s = "".join(rng.choice("z123456789ABCabcOIl0+/= \n") for _ in range(rng.randint(0, 60)))
        for fn in (base58btc_decode, multibase_decode):
            try:
                fn(s)
            except ValueError:
                pass
