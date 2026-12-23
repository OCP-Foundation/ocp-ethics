"""Tests for the real ML-DSA / ML-KEM provider and hybrid signing (quantum_testplan.md §3-4)."""
import json

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from ocp.ethics.post_quantum import (  # noqa: E402
    KEY_SIZES, CryptographyPQProvider, HybridSignature, HybridSigner,
    InsecureSimulatedPQProvider, PQAlgorithm, PQMigrationConfig,
    migration_size_impact,
)

DSA = [PQAlgorithm.ML_DSA_44, PQAlgorithm.ML_DSA_65, PQAlgorithm.ML_DSA_87]
KEM = [PQAlgorithm.ML_KEM_768, PQAlgorithm.ML_KEM_1024]


@pytest.fixture(scope="module")
def prov():
    return CryptographyPQProvider()


class TestProviderSignatures:
    @pytest.mark.parametrize("alg", DSA)
    def test_sizes_and_roundtrip(self, prov, alg):
        pk, sk = prov.generate_keypair(alg)
        sig = prov.sign(sk, b"hello", alg)
        assert len(pk) == KEY_SIZES[alg]["pk"]
        assert len(sig) == KEY_SIZES[alg]["sig"]
        assert prov.verify(pk, b"hello", sig, alg) is True

    @pytest.mark.parametrize("alg", DSA)
    def test_tampering_rejected(self, prov, alg):
        pk, sk = prov.generate_keypair(alg)
        sig = prov.sign(sk, b"hello", alg)
        assert not prov.verify(pk, b"hellp", sig, alg)
        flipped = bytes([sig[0] ^ 1]) + sig[1:]
        assert not prov.verify(pk, b"hello", flipped, alg)
        other_pk, _ = prov.generate_keypair(alg)
        assert not prov.verify(other_pk, b"hello", sig, alg)

    @pytest.mark.parametrize("bad", [b"", b"x", b"x" * 3309, None])
    def test_garbage_signature_returns_false(self, prov, bad):
        pk, _ = prov.generate_keypair(PQAlgorithm.ML_DSA_65)
        assert prov.verify(pk, b"m", bad if bad is not None else b"", PQAlgorithm.ML_DSA_65) is False

    def test_garbage_public_key_returns_false(self, prov):
        assert prov.verify(b"short", b"m", b"s" * 3309, PQAlgorithm.ML_DSA_65) is False

    def test_wrong_level_rejected(self, prov):
        pk, sk = prov.generate_keypair(PQAlgorithm.ML_DSA_44)
        sig = prov.sign(sk, b"m", PQAlgorithm.ML_DSA_44)
        assert not prov.verify(pk, b"m", sig, PQAlgorithm.ML_DSA_65)

    @pytest.mark.parametrize("alg", [PQAlgorithm.SLH_DSA_128F, PQAlgorithm.FN_DSA_512,
                                     PQAlgorithm.ML_KEM_768, "nonsense"])
    def test_unsupported_signature_alg_raises(self, prov, alg):
        with pytest.raises(ValueError):
            prov.sign(b"k" * 32, b"m", alg)
        with pytest.raises(ValueError):
            prov.verify(b"k", b"m", b"s", alg)

    def test_deterministic_seed_key(self, prov):
        pk, sk = prov.generate_keypair(PQAlgorithm.ML_DSA_65)
        assert len(sk) == 32
        s1, s2 = prov.sign(sk, b"m", PQAlgorithm.ML_DSA_65), prov.sign(sk, b"m", PQAlgorithm.ML_DSA_65)
        assert prov.verify(pk, b"m", s1, PQAlgorithm.ML_DSA_65)
        assert prov.verify(pk, b"m", s2, PQAlgorithm.ML_DSA_65)


class TestProviderKem:
    @pytest.mark.parametrize("alg", KEM)
    def test_roundtrip(self, prov, alg):
        pk, sk = prov.generate_keypair(alg)
        ct, ss = prov.encapsulate(pk, alg)
        assert len(pk) == KEY_SIZES[alg]["pk"]
        assert len(ct) == KEY_SIZES[alg]["ct"]
        assert len(ss) == 32
        assert prov.decapsulate(sk, ct, alg) == ss

    @pytest.mark.parametrize("alg", KEM)
    def test_wrong_key_or_tampered_ct_does_not_recover_secret(self, prov, alg):
        pk, sk = prov.generate_keypair(alg)
        ct, ss = prov.encapsulate(pk, alg)
        _, other_sk = prov.generate_keypair(alg)
        assert prov.decapsulate(other_sk, ct, alg) != ss
        tampered = bytes([ct[0] ^ 1]) + ct[1:]
        assert prov.decapsulate(sk, tampered, alg) != ss

    def test_unsupported_kem_raises(self, prov):
        with pytest.raises(ValueError):
            prov.encapsulate(b"x" * 800, PQAlgorithm.ML_KEM_512)
        with pytest.raises(ValueError):
            prov.encapsulate(b"x", PQAlgorithm.ML_DSA_65)


class TestStubGuard:
    def test_stub_requires_ack(self):
        with pytest.raises(RuntimeError):
            InsecureSimulatedPQProvider()

    def test_real_provider_not_flagged_insecure(self, prov):
        assert prov.INSECURE is False
        assert InsecureSimulatedPQProvider.INSECURE is True

    def test_stub_cannot_verify_real_signature(self, prov):
        """The stub must not be a drop-in: a real signature is rejected by it."""
        pk, sk = prov.generate_keypair(PQAlgorithm.ML_DSA_65)
        sig = prov.sign(sk, b"m", PQAlgorithm.ML_DSA_65)
        stub = InsecureSimulatedPQProvider(insecure_stub=True)
        assert stub.verify(pk, b"m", sig, PQAlgorithm.ML_DSA_65) is False


def _signer(phase=1, **kw):
    cfg = PQMigrationConfig(phase=phase, **kw)
    return HybridSigner(cfg, CryptographyPQProvider())


class TestHybridWithRealProvider:
    def test_phase1_roundtrip_public_only(self):
        s = _signer(1)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"entry")
        ok, why = s.verify(kp.public_only(), b"entry", sig)
        assert ok, why
        assert len(sig.pq_signature) == KEY_SIZES[PQAlgorithm.ML_DSA_65]["sig"]
        assert len(sig.classical_signature) == 64

    def test_serialization_roundtrip(self):
        s = _signer(1)
        kp = s.generate_keypair()
        sig = HybridSignature.from_dict(s.sign(kp, b"m").to_dict())
        assert s.verify(kp.public_only(), b"m", sig)[0]

    def test_message_tamper_rejected(self):
        s = _signer(1)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        assert not s.verify(kp.public_only(), b"other", sig)[0]

    def test_phase1_strip_pq_rejected(self):
        s = _signer(1)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        sig.pq_signature = b""
        assert not s.verify(kp.public_only(), b"m", sig)[0]

    def test_phase1_strip_classical_rejected(self):
        s = _signer(1)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        sig.classical_signature = b""
        assert not s.verify(kp.public_only(), b"m", sig)[0]

    def test_phase3_requires_pq(self):
        s = _signer(3)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        assert sig.transition_mode == "pq_only"
        assert s.verify(kp.public_only(), b"m", sig)[0]
        classical_only = HybridSignature(sig.classical_algorithm, sig.pq_algorithm,
                                         sig.classical_signature, b"")
        assert not s.verify(kp.public_only(), b"m", classical_only)[0]

    def test_phase2_classical_only_policy(self):
        kp = _signer(2).generate_keypair()
        sig = _signer(2).sign(kp, b"m")
        cl = HybridSignature(sig.classical_algorithm, sig.pq_algorithm, sig.classical_signature, b"")
        assert not _signer(2).verify(kp.public_only(), b"m", cl)[0]
        assert _signer(2, accept_classical_only=True).verify(kp.public_only(), b"m", cl)[0]

    def test_phase2_bad_pq_with_good_classical_is_not_downgraded(self):
        s = _signer(2, accept_classical_only=True)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        sig.pq_signature = bytes([sig.pq_signature[0] ^ 1]) + sig.pq_signature[1:]
        assert not s.verify(kp.public_only(), b"m", sig)[0]

    def test_mixed_keys_rejected(self):
        s = _signer(1)
        a, b = s.generate_keypair(), s.generate_keypair()
        sig = s.sign(a, b"m")
        mixed = a.public_only()
        mixed.pq_public_key = b.pq_public_key
        assert not s.verify(mixed, b"m", sig)[0]

    def test_algorithm_confusion_rejected(self):
        kp44 = HybridSigner(PQMigrationConfig(phase=1, signing_algorithm=PQAlgorithm.ML_DSA_44),
                            CryptographyPQProvider())
        keys = kp44.generate_keypair()
        sig = kp44.sign(keys, b"m")
        assert not _signer(1).verify(keys.public_only(), b"m", sig)[0]  # expects ML-DSA-65

    def test_size_impact_matches_real_signature(self):
        s = _signer(1)
        sig = s.sign(s.generate_keypair(), b"m")
        assert migration_size_impact()["post_quantum_bytes"]["signature"] == len(sig.pq_signature)

    def test_constructor_requires_provider(self):
        with pytest.raises(ValueError):
            HybridSigner(PQMigrationConfig(), None)


class TestUnsupportedBackend:
    """The provider must fail loudly (never fall back to the stub) on an old/limited cryptography."""

    def test_missing_module_gives_clear_error(self, monkeypatch):
        import sys
        import cryptography.hazmat.primitives.asymmetric as asym
        monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.mldsa", None)
        monkeypatch.delattr(asym, "mldsa")
        with pytest.raises(RuntimeError, match="cryptography>=49.0"):
            CryptographyPQProvider()

    def test_backend_without_ml_dsa_gives_clear_error(self, monkeypatch):
        from cryptography.hazmat.primitives.asymmetric import mldsa

        def boom(*a, **k):
            raise RuntimeError("ML-DSA-65 is not supported by this backend.")
        monkeypatch.setattr(mldsa.MLDSA65PrivateKey, "generate", staticmethod(boom))
        with pytest.raises(RuntimeError, match="cryptography>=49.0"):
            CryptographyPQProvider()

    @pytest.mark.parametrize("version", ["46.0.7", "47.0.0", "48.0.0", "48.0.1"])
    def test_versions_below_the_validated_floor_are_refused(self, monkeypatch, version):
        """48.x passes NIST sign/verify vectors but its verify_mu deviates from FIPS 204 (fixed in 49.0)."""
        import cryptography
        monkeypatch.setattr(cryptography, "__version__", version)
        with pytest.raises(RuntimeError, match="cryptography>=49.0"):
            CryptographyPQProvider()

    @pytest.mark.parametrize("version", ["49.0.0", "50.0.1", "51.0.0", "100.0.0"])
    def test_versions_at_or_above_the_floor_are_accepted(self, monkeypatch, version):
        import cryptography
        monkeypatch.setattr(cryptography, "__version__", version)
        CryptographyPQProvider()

    def test_unparseable_version_fails_closed(self, monkeypatch):
        import cryptography
        monkeypatch.setattr(cryptography, "__version__", "weird")
        with pytest.raises(RuntimeError):
            CryptographyPQProvider()

    def test_hybrid_signer_has_no_default_provider(self):
        with pytest.raises(ValueError):
            HybridSigner(PQMigrationConfig(), None)


class TestBase64urlEncoding:
    """Hybrid signature fields use strict unpadded base64url: exactly one encoding per byte string."""

    def test_roundtrip_all_lengths(self):
        from ocp.ethics.post_quantum import b64u_decode, b64u_encode
        for n in range(0, 70):
            raw = bytes((i * 37 + n) % 256 for i in range(n))
            enc = b64u_encode(raw)
            assert "=" not in enc and b64u_decode(enc) == raw

    @pytest.mark.parametrize("bad", ["AAAA=", "AA+/", "AAAAA", "AAB", " AAAA", "AA AA", "AA\n", "é", "AAA="])
    def test_rejects_non_canonical_forms(self, bad):
        from ocp.ethics.post_quantum import b64u_decode
        with pytest.raises(ValueError):
            b64u_decode(bad)

    def test_rejects_non_strings(self):
        from ocp.ethics.post_quantum import b64u_decode
        for bad in (None, 5, b"AAAA", ["A"]):
            with pytest.raises(ValueError):
                b64u_decode(bad)

    def test_wire_form_is_smaller_than_hex(self):
        from ocp.ethics.pq_signing import encode_signature
        s = HybridSigner(PQMigrationConfig(phase=1), CryptographyPQProvider())
        sig = s.sign(s.generate_keypair(), b"m")
        wire = encode_signature(sig)
        raw_len = len(sig.classical_signature) + len(sig.pq_signature)
        assert len(wire) < raw_len * 1.5          # hex-in-JSON was ~2.07x
        assert "=" not in wire

    def test_old_hex_encoding_does_not_verify(self):
        from ocp.ethics.pq_signing import hybrid_verifier
        s = HybridSigner(PQMigrationConfig(phase=1), CryptographyPQProvider())
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        d = sig.to_dict()
        d["classicalSignature"] = sig.classical_signature.hex()
        d["postQuantumSignature"] = sig.pq_signature.hex()
        old = json.dumps(d, separators=(",", ":"), sort_keys=True)
        assert hybrid_verifier(s, kp.public_only())(b"m", old) is False
