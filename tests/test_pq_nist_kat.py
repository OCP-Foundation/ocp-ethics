"""NIST ACVP known-answer tests for ML-DSA (FIPS 204) and ML-KEM (FIPS 203).

Vectors: tests/vectors/nist_acvp_pq_subset.json (subset of usnistgov/ACVP-Server; see its
"source"/"note" fields). Unlike round-trip tests, these fail if the backend is
consistently wrong.
"""
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem  # noqa: E402

from ocp.ethics.post_quantum import CryptographyPQProvider, PQAlgorithm  # noqa: E402

V = json.loads((Path(__file__).parent / "vectors" / "nist_acvp_pq_subset.json").read_text(encoding="utf-8"))
try:
    PROV = CryptographyPQProvider()
except RuntimeError as e:  # e.g. cryptography 47.x: API present, backend missing
    pytest.skip(str(e), allow_module_level=True)
DSA = {"ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, PQAlgorithm.ML_DSA_44),
       "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, PQAlgorithm.ML_DSA_65),
       "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, PQAlgorithm.ML_DSA_87)}
KEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}


def _h(x):
    return bytes.fromhex(x)


def test_vector_file_is_populated():
    assert len(V["mldsa_keygen"]) >= 30 and len(V["mldsa_sigver"]) >= 24 and len(V["mlkem_keygen"]) >= 20
    assert {t["valid"] for t in V["mldsa_sigver"]} == {True, False}  # both outcomes covered


@pytest.mark.parametrize("t", V["mldsa_keygen"], ids=lambda t: f"{t['alg']}-{t['tcId']}")
def test_mldsa_keygen_from_seed_matches_nist(t):
    priv_t, _, alg = DSA[t["alg"]]
    assert priv_t.from_seed_bytes(_h(t["seed"])).public_key().public_bytes_raw() == _h(t["pk"])
    # the provider's own sign/verify must work with that seed-derived key
    sig = PROV.sign(_h(t["seed"]), b"kat", alg)
    assert PROV.verify(_h(t["pk"]), b"kat", sig, alg)


@pytest.mark.parametrize("t", V["mldsa_sigver"], ids=lambda t: f"{t['alg']}-{t['tcId']}-{'ok' if t['valid'] else 'bad'}")
def test_mldsa_sigver_backend_matches_nist(t):
    """Backend verify (with NIST's context string) must reproduce NIST's accept/reject."""
    _, pub_t, _ = DSA[t["alg"]]
    ctx = _h(t["context"]) if t["context"] else None
    try:
        pub_t.from_public_bytes(_h(t["pk"])).verify(_h(t["signature"]), _h(t["message"]), ctx)
        got = True
    except Exception:
        got = False
    assert got is t["valid"], t["reason"]


@pytest.mark.parametrize("t", V["mldsa_sigver"], ids=lambda t: f"{t['alg']}-{t['tcId']}-{'ok' if t['valid'] else 'bad'}")
def test_mldsa_sigver_provider_matches_nist(t):
    """The provider (incl. its FIPS 204 context support) must reproduce NIST's accept/reject."""
    _, _, alg = DSA[t["alg"]]
    got = PROV.verify(_h(t["pk"]), _h(t["message"]), _h(t["signature"]), alg, context=_h(t["context"]))
    assert got is t["valid"], t["reason"]


def test_context_is_domain_separation():
    pk, sk = PROV.generate_keypair(PQAlgorithm.ML_DSA_65)
    sig = PROV.sign(sk, b"m", PQAlgorithm.ML_DSA_65, context=b"ocp-eal")
    assert PROV.verify(pk, b"m", sig, PQAlgorithm.ML_DSA_65, context=b"ocp-eal")
    assert not PROV.verify(pk, b"m", sig, PQAlgorithm.ML_DSA_65)                      # no context
    assert not PROV.verify(pk, b"m", sig, PQAlgorithm.ML_DSA_65, context=b"other")    # wrong context
    assert PROV.verify(pk, b"m", PROV.sign(sk, b"m", PQAlgorithm.ML_DSA_65), PQAlgorithm.ML_DSA_65)


def test_overlong_context_rejected_not_raised():
    pk, sk = PROV.generate_keypair(PQAlgorithm.ML_DSA_65)
    sig = PROV.sign(sk, b"m", PQAlgorithm.ML_DSA_65)
    assert PROV.verify(pk, b"m", sig, PQAlgorithm.ML_DSA_65, context=b"x" * 256) is False
    with pytest.raises(Exception):
        PROV.sign(sk, b"m", PQAlgorithm.ML_DSA_65, context=b"x" * 256)


@pytest.mark.parametrize("t", V["mlkem_keygen"], ids=lambda t: f"{t['alg']}-{t['tcId']}")
def test_mlkem_keygen_from_seed_matches_nist(t):
    priv = KEM[t["alg"]].from_seed_bytes(_h(t["d"]) + _h(t["z"]))
    ek = priv.public_key().public_bytes_raw()
    assert ek == _h(t["ek"])
    # provider KEM round trip against the NIST-derived key
    alg = PQAlgorithm(t["alg"])
    ct, ss = PROV.encapsulate(ek, alg)
    assert PROV.decapsulate(_h(t["d"]) + _h(t["z"]), ct, alg) == ss


# ---------------------------------------------------------------------------------------------
# Independent re-implementations of spec steps (so we are not only trusting one library end to end)
# ---------------------------------------------------------------------------------------------
#
# NOT covered, and why (see quantum_testplan.md section 11):
#   * ML-DSA signature GENERATION KATs: NIST's are deterministic, but `sign()` offers no way to fix the
#     randomness, so signature bytes cannot be reproduced. Signing is instead checked below by verifying
#     our signatures through an independently computed message representative (mu).
#   * ML-KEM encapsulate/decapsulate KATs: need NIST's expanded decapsulation key and fixed randomness;
#     the API only loads seeds. No protocol path in the Python SDK uses ML-KEM today.

import hashlib  # noqa: E402


def _mu(pk: bytes, message: bytes, context: bytes) -> bytes:
    """FIPS 204 sec 5.2/6.2 for the external 'pure' interface, computed here without the library:
    tr = SHAKE256(pk, 64);  M' = 0x00 || len(ctx) || ctx || M;  mu = SHAKE256(tr || M', 64)."""
    tr = hashlib.shake_256(pk).digest(64)
    return hashlib.shake_256(tr + b"\x00" + bytes([len(context)]) + context + message).digest(64)


@pytest.mark.parametrize("t", V["mldsa_sigver"], ids=lambda t: f"{t['alg']}-{t['tcId']}-{'ok' if t['valid'] else 'bad'}")
def test_independent_mu_reproduces_nist_accept_reject(t):
    _, pub_t, _ = DSA[t["alg"]]
    mu = _mu(_h(t["pk"]), _h(t["message"]), _h(t["context"]))
    try:
        pub_t.from_public_bytes(_h(t["pk"])).verify_mu(_h(t["signature"]), mu)
        got = True
    except Exception:
        got = False
    assert got is t["valid"], t["reason"]


@pytest.mark.parametrize("alg", [PQAlgorithm.ML_DSA_44, PQAlgorithm.ML_DSA_65, PQAlgorithm.ML_DSA_87])
@pytest.mark.parametrize("ctx", [b"", b"ocp-eal", b"x" * 255])
def test_our_signatures_verify_under_independently_computed_mu(alg, ctx):
    """Checks the provider's signing/context encoding against the spec, not only against itself."""
    _, pub_t, _ = DSA[alg.value]
    pk, sk = PROV.generate_keypair(alg)
    msg = b"audit entry bytes"
    sig = PROV.sign(sk, msg, alg, context=ctx)
    pub_t.from_public_bytes(pk).verify_mu(sig, _mu(pk, msg, ctx))
    with pytest.raises(Exception):
        pub_t.from_public_bytes(pk).verify_mu(sig, _mu(pk, msg + b"!", ctx))


def _ek_coefficients_canonical(ek: bytes, k: int) -> bool:
    """FIPS 203 sec 7.2 input check: every 12-bit coefficient of t (first 384*k bytes) must be < q = 3329."""
    t = ek[:384 * k]
    for i in range(0, len(t), 3):
        a, b, c = t[i], t[i + 1], t[i + 2]
        if (a | ((b & 0x0F) << 8)) >= 3329 or ((b >> 4) | (c << 4)) >= 3329:
            return False
    return True


@pytest.mark.parametrize("alg,k", [(PQAlgorithm.ML_KEM_768, 3), (PQAlgorithm.ML_KEM_1024, 4)])
def test_mlkem_encapsulation_key_input_check(alg, k):
    pk, _ = PROV.generate_keypair(alg)
    assert _ek_coefficients_canonical(pk, k)
    bad = bytearray(pk)
    bad[0], bad[1] = 0xFF, bad[1] | 0x0F            # first coefficient = 4095 >= q
    assert not _ek_coefficients_canonical(bytes(bad), k)
    with pytest.raises(Exception):
        PROV.encapsulate(bytes(bad), alg)            # the backend must enforce the FIPS 203 check
