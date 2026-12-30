"""Security regression tests: post_quantum, adaptive_security, oauth, verifiable_credentials."""
import base64
import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from ocp.ethics.post_quantum import (
    HybridSignature, HybridSigner, InsecureSimulatedPQProvider, PQAlgorithm, PQCryptoProvider,
    PQMigrationConfig, base58btc_decode, base58btc_encode, ed25519_sign, ed25519_verify,
    multibase_decode,
)
from ocp.ethics.adaptive_security import (
    AdaptiveSecurityController, AlgorithmStatus, CryptoAgilityEngine, FederatedThreatIntelligence,
    HardwareTrustVerifier, TEEAttestation, ThreatReportRateLimited, ThresholdKeyManager, VerifiableEVL,
    ZKComplianceProver, QKDChannel, QKDReadinessLayer,
)
from ocp.ethics.oauth import IDTokenValidator, OAuthConfig, OAuthToDIDMapper, PKCEChallenge
from ocp.ethics.verifiable_credentials import (
    OCPCredentialTypes, VerifiableCredential, sign_credential, to_jwt, verify_credential, verify_jwt,
)


def _provider():
    return InsecureSimulatedPQProvider(insecure_stub=True)


def _signer(phase=1, **kw):
    return HybridSigner(PQMigrationConfig(phase=phase, **kw), _provider())


# ---------------- post_quantum ----------------

class TestProviders:
    def test_base_provider_is_abstract(self):
        p = PQCryptoProvider()
        for call in (lambda: p.generate_keypair(PQAlgorithm.ML_DSA_65),
                     lambda: p.sign(b"k", b"m", PQAlgorithm.ML_DSA_65),
                     lambda: p.verify(b"k", b"m", b"s", PQAlgorithm.ML_DSA_65),
                     lambda: p.encapsulate(b"k", PQAlgorithm.ML_KEM_768),
                     lambda: p.decapsulate(b"k", b"c", PQAlgorithm.ML_KEM_768)):
            with pytest.raises(NotImplementedError):
                call()

    def test_signer_requires_explicit_provider(self):
        with pytest.raises(ValueError):
            HybridSigner(PQMigrationConfig(phase=1))

    def test_insecure_provider_requires_acknowledgement(self):
        with pytest.raises(RuntimeError):
            InsecureSimulatedPQProvider()
        with pytest.raises(RuntimeError):
            InsecureSimulatedPQProvider(insecure_stub=False)

    def test_insecure_provider_rejects_arbitrary_signature(self):
        p = _provider()
        pk, sk = p.generate_keypair(PQAlgorithm.ML_DSA_65)
        assert not p.verify(pk, b"m", b"x" * 3293, PQAlgorithm.ML_DSA_65)
        assert not p.verify(pk, b"m", b"x", PQAlgorithm.ML_DSA_65)
        assert not p.verify(b"unknown-key", b"m", p.sign(sk, b"m", PQAlgorithm.ML_DSA_65), PQAlgorithm.ML_DSA_65)
        assert p.verify(pk, b"m", p.sign(sk, b"m", PQAlgorithm.ML_DSA_65), PQAlgorithm.ML_DSA_65)

    def test_kem_encaps_decaps_agree(self):
        p = _provider()
        pk, sk = p.generate_keypair(PQAlgorithm.ML_KEM_768)
        ct, ss = p.encapsulate(pk, PQAlgorithm.ML_KEM_768)
        assert len(ct) == 1088
        assert p.decapsulate(sk, ct, PQAlgorithm.ML_KEM_768) == ss

    def test_kem_wrong_key_does_not_agree_and_bad_input_raises(self):
        p = _provider()
        pk, sk = p.generate_keypair(PQAlgorithm.ML_KEM_768)
        _, sk2 = p.generate_keypair(PQAlgorithm.ML_KEM_768)
        ct, ss = p.encapsulate(pk, PQAlgorithm.ML_KEM_768)
        assert p.decapsulate(sk2, ct, PQAlgorithm.ML_KEM_768) != ss
        with pytest.raises(ValueError):
            p.encapsulate(b"never-generated", PQAlgorithm.ML_KEM_768)
        with pytest.raises(ValueError):
            p.decapsulate(sk, b"short", PQAlgorithm.ML_KEM_768)


class TestEd25519:
    def test_real_ed25519_roundtrip_and_forgery(self):
        s = _signer()
        kp = s.generate_keypair()
        assert len(kp.classical_public_key) == 32
        sig = ed25519_sign(kp.classical_private_key, b"hello")
        assert len(sig) == 64
        assert ed25519_verify(kp.classical_public_key, b"hello", sig)
        assert not ed25519_verify(kp.classical_public_key, b"hellO", sig)
        assert not ed25519_verify(kp.classical_public_key, b"hello", b"\x00" * 64)
        assert not ed25519_verify(b"short", b"hello", sig)

    def test_verify_uses_public_key_only(self):
        s = _signer()
        kp = s.generate_keypair()
        sig = s.sign(kp, b"msg")
        ok, _ = s.verify(kp.public_only(), b"msg", sig)
        assert ok

    def test_keypair_repr_hides_private(self):
        kp = _signer().generate_keypair()
        assert kp.classical_private_key.hex() not in repr(kp)


class TestHybridPhases:
    def test_phase1_requires_both(self):
        s = _signer(1)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        assert s.verify(kp, b"m", sig)[0]
        # hybrid stripped signature: PQ removed
        stripped = HybridSignature(sig.classical_algorithm, sig.pq_algorithm, sig.classical_signature, b"")
        ok, reason = s.verify(kp, b"m", stripped)
        assert not ok and "both" in reason
        # classical removed
        stripped = HybridSignature(sig.classical_algorithm, sig.pq_algorithm, b"", sig.pq_signature)
        assert not s.verify(kp, b"m", stripped)[0]

    def test_phase1_forged_signature_rejected(self):
        s = _signer(1)
        kp = s.generate_keypair()
        forged = HybridSignature("Ed25519", "ML-DSA-65", b"x" * 64, b"y" * 3293)
        assert not s.verify(kp, b"m", forged)[0]

    def test_phase1_wrong_message_and_tamper(self):
        s = _signer(1)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        assert not s.verify(kp, b"other", sig)[0]
        bad = HybridSignature(sig.classical_algorithm, sig.pq_algorithm,
                              bytes([sig.classical_signature[0] ^ 1]) + sig.classical_signature[1:], sig.pq_signature)
        assert not s.verify(kp, b"m", bad)[0]

    def test_phase2_requires_pq_by_default(self):
        s = _signer(2)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        assert s.verify(kp, b"m", sig)[0]
        classical_only = HybridSignature(sig.classical_algorithm, sig.pq_algorithm, sig.classical_signature, b"")
        assert not s.verify(kp, b"m", classical_only)[0]

    def test_phase2_accept_classical_only_flag_is_consulted(self):
        s = _signer(2, accept_classical_only=True)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        classical_only = HybridSignature(sig.classical_algorithm, sig.pq_algorithm, sig.classical_signature, b"")
        assert s.verify(kp, b"m", classical_only)[0]
        # a forged classical signature is still rejected
        forged = HybridSignature(sig.classical_algorithm, sig.pq_algorithm, b"z" * 64, b"")
        assert not s.verify(kp, b"m", forged)[0]
        # a PRESENT but invalid PQ signature is not rescued by classical
        bad_pq = HybridSignature(sig.classical_algorithm, sig.pq_algorithm, sig.classical_signature, b"q" * 3293)
        assert not s.verify(kp, b"m", bad_pq)[0]

    def test_phase3_requires_both_halves(self):
        s = _signer(3)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        assert sig.transition_mode == "strict"
        assert s.verify(kp, b"m", sig)[0]
        no_classical = HybridSignature(sig.classical_algorithm, sig.pq_algorithm, b"", sig.pq_signature)
        ok, reason = s.verify(kp, b"m", no_classical)
        assert not ok and "both" in reason
        # explicit opt-in: ML-DSA alone is enough, but never without a valid PQ half
        assert HybridSigner(PQMigrationConfig(phase=3, pq_only=True), s.provider).verify(kp, b"m", no_classical)[0]
        no_pq = HybridSignature(sig.classical_algorithm, sig.pq_algorithm, sig.classical_signature, b"")
        ok, reason = s.verify(kp, b"m", no_pq)
        assert not ok and "Phase 3" in reason

    def test_phase0_classical(self):
        s = _signer(0)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        assert s.verify(kp, b"m", sig)[0]
        assert not s.verify(kp, b"x", sig)[0]

    def test_algorithm_mismatch_rejected(self):
        s = _signer(1)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        sig.pq_algorithm = "ML-DSA-44"
        assert not s.verify(kp, b"m", sig)[0]

    def test_require_pq_after_deadline_enforces_phase3(self):
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        assert PQMigrationConfig(phase=1, require_pq_after=past).effective_phase() == 3
        assert PQMigrationConfig(phase=1, require_pq_after=future).effective_phase() == 1

    def test_deadline_compared_as_datetime_not_string(self):
        # '+00:00' vs 'Z' and different offsets break lexicographic comparison
        past_other_tz = (datetime.now(timezone(timedelta(hours=14))) - timedelta(hours=1)).isoformat()
        assert PQMigrationConfig(phase=1, require_pq_after=past_other_tz).effective_phase() == 3
        z_future = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        assert PQMigrationConfig(phase=1, require_pq_after=z_future).effective_phase() == 1

    def test_unparseable_deadline_fails_closed(self):
        assert PQMigrationConfig(phase=1, require_pq_after="not-a-date").effective_phase() == 3

    def test_invalid_phase_rejected(self):
        with pytest.raises(ValueError):
            PQMigrationConfig(phase=7)

    def test_signed_at_in_dict_and_roundtrip(self):
        s = _signer(1)
        kp = s.generate_keypair()
        sig = s.sign(kp, b"m")
        d = sig.to_dict()
        assert d["signedAt"] == sig.signed_at and d["signedAt"]
        back = HybridSignature.from_dict(d)
        assert back.signed_at == sig.signed_at
        assert s.verify(kp, b"m", back)[0]


class TestMultibase:
    def test_base58btc_known_vectors(self):
        assert base58btc_encode(b"Hello World!") == "2NEpo7TZRRrLZSi2U"
        assert base58btc_encode(b"\x00\x00abc") == "11ZiCa"
        assert base58btc_decode("2NEpo7TZRRrLZSi2U") == b"Hello World!"

    def test_did_vm_uses_real_base58btc(self):
        kp = _signer().generate_keypair()
        vm = kp.to_did_verification_method("did:ocp:test:a")
        v = vm["classicalPublicKeyMultibase"]
        assert v[0] == "z"
        assert multibase_decode(v) == kp.classical_public_key
        assert multibase_decode(vm["postQuantumPublicKeyMultibase"]) == kp.pq_public_key
        # hex digits would also be valid base58 chars only sometimes; ensure it is NOT hex
        assert v[1:] != kp.classical_public_key.hex()

    def test_decode_rejects_bad_input(self):
        with pytest.raises(ValueError):
            base58btc_decode("0OIl")
        with pytest.raises(ValueError):
            multibase_decode("f1234")


# ---------------- adaptive_security ----------------

class TestCryptoAgility:
    def test_unknown_algorithms_rejected(self):
        e = CryptoAgilityEngine()
        e.load_nist_timeline()
        assert e.negotiate(["TotallyMadeUp-9000"], ["TotallyMadeUp-9000"]) is None
        assert e.negotiate(["ML-DSA-65", "Mystery"], ["Mystery", "ML-DSA-65"]) == "ML-DSA-65"

    def test_no_policy_means_nothing_negotiable(self):
        assert CryptoAgilityEngine().negotiate(["Ed25519"], ["Ed25519"]) is None

    def test_disallowed_never_chosen(self):
        e = CryptoAgilityEngine()
        e.load_nist_timeline()
        assert e.negotiate(["RSA-2048"], ["RSA-2048"]) is None

    def test_sunset_date_parsed_not_string_compared(self):
        e = CryptoAgilityEngine()
        e.set_policy("OLD", AlgorithmStatus.ACTIVE, sunset_date="2020-01-01")
        e.set_policy("NEW", AlgorithmStatus.ACTIVE, sunset_date="2999-01-01")
        assert e.should_rotate("OLD")
        assert not e.should_rotate("NEW")
        assert e.negotiate(["OLD", "NEW"], ["OLD", "NEW"]) == "NEW"
        e.set_policy("BAD", AlgorithmStatus.ACTIVE, sunset_date="garbage")
        assert e.should_rotate("BAD")  # fail closed


class TestNegotiationStrength:
    def _e(self):
        e = CryptoAgilityEngine()
        e.load_nist_timeline()
        return e

    def test_ties_resolve_to_strongest_not_alphabetical(self):
        e = self._e()
        both = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
        assert e.negotiate(both, both) == "ML-DSA-87"
        assert e.negotiate(both[:2], both[:2]) == "ML-DSA-65"
        assert e.negotiate(["ML-KEM-768", "ML-KEM-1024"], ["ML-KEM-1024", "ML-KEM-768"]) == "ML-KEM-1024"

    def test_same_level_picks_largest_parameter_set(self):
        e = CryptoAgilityEngine()
        e.set_policy("X-128", AlgorithmStatus.ACTIVE, security_level=3)
        e.set_policy("X-256", AlgorithmStatus.ACTIVE, security_level=3)
        assert e.negotiate(["X-128", "X-256"], ["X-128", "X-256"]) == "X-256"

    def test_status_still_outranks_level(self):
        e = self._e()
        assert e.negotiate(["Ed25519", "ML-DSA-44"], ["Ed25519", "ML-DSA-44"]) == "ML-DSA-44"

    def test_min_security_level_honoured(self):
        e = self._e()
        algs = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
        assert e.negotiate(algs[:2], algs[:2], min_security_level=3) == "ML-DSA-65"
        assert e.negotiate(["ML-DSA-44"], ["ML-DSA-44"], min_security_level=3) is None
        e.min_security_level = 5
        assert e.negotiate(algs, algs) == "ML-DSA-87"
        assert e.negotiate(algs[:2], algs[:2]) is None
        e2 = CryptoAgilityEngine()
        e2.set_policy("P", AlgorithmStatus.ACTIVE, security_level=2, min_security_level=3)
        assert e2.negotiate(["P"], ["P"]) is None


class TestZKSimulation:
    def test_verify_raises_without_simulate(self):
        p = ZKComplianceProver()
        with pytest.raises(NotImplementedError):
            p.verify_proof(object())
        with pytest.raises(NotImplementedError):
            p.generate_proof(b"m", {"status": "PASS"})

    def test_simulation_detects_tampering(self):
        p = ZKComplianceProver(simulate=True)
        proof = p.generate_proof(b"m", {"status": "PASS", "checks_performed": ["a"]})
        assert proof.simulated
        assert p.verify_proof(proof)
        proof.evl_steps_passed = ["a", "b"]
        assert not p.verify_proof(proof)

    def test_not_bool_of_fields(self):
        p = ZKComplianceProver(simulate=True)
        proof = p.generate_proof(b"m", {"status": "PASS", "checks_performed": ["a"]})
        proof.commitment = "00" * 32  # non-empty fields, wrong commitment
        assert not p.verify_proof(proof)

    def test_reject_status_never_verifies_as_pass(self):
        p = ZKComplianceProver(simulate=True)
        proof = p.generate_proof(b"m", {"status": "REJECT", "checks_performed": ["a"]})
        assert not p.verify_proof(proof)
        proof = p.generate_proof(b"m", {"checks_performed": ["a"]})  # missing status is not PASS
        assert not p.verify_proof(proof)


class TestShamir:
    KEY = b"super secret key material \x00\x00 with zeros"

    def test_roundtrip_any_k_subset(self):
        m = ThresholdKeyManager()
        shares = m.split_key(self.KEY, threshold=3, total=5)
        import itertools
        for combo in itertools.combinations(shares, 3):
            assert m.reconstruct(list(combo)) == self.KEY

    def test_leading_zero_key_survives(self):
        m = ThresholdKeyManager()
        shares = m.split_key(b"\x00\x00\x01", 2, 3)
        assert m.reconstruct(shares[:2]) == b"\x00\x00\x01"

    def test_below_threshold_rejected(self):
        m = ThresholdKeyManager()
        shares = m.split_key(self.KEY, 3, 5)
        assert not m.can_sign(shares[:2])
        with pytest.raises(ValueError):
            m.reconstruct(shares[:2])
        assert m.threshold_sign(b"msg", shares[:2]) is None

    def test_duplicate_shares_do_not_count(self):
        m = ThresholdKeyManager()
        shares = m.split_key(self.KEY, 3, 5)
        dup = [shares[0], shares[0], shares[0]]
        assert not m.can_sign(dup)
        assert m.threshold_sign(b"msg", dup) is None
        dup2 = [shares[0], shares[1], shares[1]]
        assert not m.can_sign(dup2)
        # same x re-labelled with a new share_id is still a duplicate
        import dataclasses
        relabel = dataclasses.replace(shares[1], share_id="other-id")
        assert not m.can_sign([shares[0], shares[1], relabel])

    def test_conflicting_duplicates_rejected(self):
        import dataclasses
        m = ThresholdKeyManager()
        shares = m.split_key(self.KEY, 2, 3)
        evil = dataclasses.replace(shares[0], share_data=bytes([shares[0].share_data[0] ^ 1]) + shares[0].share_data[1:])
        assert not m.can_sign([shares[0], evil, shares[1]])
        assert m.threshold_sign(b"m", [shares[0], evil, shares[1]]) is None

    def test_mixed_key_ids_rejected(self):
        m = ThresholdKeyManager()
        a = m.split_key(b"key-a", 2, 3)
        b = m.split_key(b"key-b", 2, 3)
        assert not m.can_sign([a[0], b[1]])
        assert m.threshold_sign(b"m", [a[0], b[1]]) is None

    def test_forged_threshold_field_ignored(self):
        import dataclasses
        m = ThresholdKeyManager()
        shares = m.split_key(self.KEY, 3, 5)
        lowered = [dataclasses.replace(s, threshold=1) for s in shares[:2]]
        assert not m.can_sign(lowered)

    def test_tampered_share_fails_verification(self):
        import dataclasses
        m = ThresholdKeyManager()
        shares = m.split_key(self.KEY, 2, 3)
        bad = dataclasses.replace(shares[1], share_data=bytes([shares[1].share_data[5] ^ 1]) if False else
                                  shares[1].share_data[:5] + bytes([shares[1].share_data[5] ^ 0xFF]) + shares[1].share_data[6:])
        with pytest.raises(ValueError):
            m.reconstruct([shares[0], bad])
        assert m.threshold_sign(b"m", [shares[0], bad]) is None

    def test_shares_do_not_leak_key(self):
        m = ThresholdKeyManager()
        shares = m.split_key(self.KEY, 3, 5)
        for s in shares:
            assert self.KEY not in s.share_data

    def test_threshold_sign_consistent_and_message_bound(self):
        m = ThresholdKeyManager()
        shares = m.split_key(b"key", 2, 3)
        s1 = m.threshold_sign(b"message", shares[:2])
        s2 = m.threshold_sign(b"message", shares[1:])
        assert s1 == s2 and len(s1) == 64
        assert m.threshold_sign(b"other", shares[:2]) != s1

    def test_parameter_validation(self):
        m = ThresholdKeyManager()
        with pytest.raises(ValueError):
            m.split_key(b"k", 4, 3)
        with pytest.raises(ValueError):
            m.split_key(b"", 1, 3)
        with pytest.raises(ValueError):
            m.split_key(b"k" * 100, 2, 3)
        with pytest.raises(ValueError):
            m.split_key(b"k", 2, 3, holders=["only-one"])

    def test_unknown_key_id_rejected(self):
        m1, m2 = ThresholdKeyManager(), ThresholdKeyManager()
        shares = m1.split_key(b"k", 2, 3)
        assert not m2.can_sign(shares)


class TestShamirBadShare:
    @staticmethod
    def _corrupt(sh, data=None):
        data = data if data is not None else bytes([sh.share_data[0] ^ 1]) + sh.share_data[1:]
        return type(sh)(share_id=sh.share_id, holder=sh.holder, share_data=data,
                        threshold=sh.threshold, total_shares=sh.total_shares,
                        key_id=sh.key_id, x=sh.x)

    def test_one_bad_share_among_extra_tolerated(self):
        import secrets
        m = ThresholdKeyManager()
        key = secrets.token_bytes(32)
        shares = m.split_key(key, 3, 6)
        corrupted = self._corrupt(shares[0])
        assert m.reconstruct([corrupted] + shares[1:5]) == key
        assert m.reconstruct(shares[1:5] + [corrupted]) == key

    def test_bad_share_exactly_at_threshold_fails_without_leak(self):
        import secrets
        m = ThresholdKeyManager()
        key = secrets.token_bytes(32)
        shares = m.split_key(key, 3, 5)
        corrupted = self._corrupt(shares[0], b"\x00" * len(shares[0].share_data))
        with pytest.raises(ValueError) as ei:
            m.reconstruct([corrupted, shares[1], shares[2]])
        assert key.hex() not in str(ei.value)
        assert m.threshold_sign(b"m", [corrupted, shares[1], shares[2]]) is None

    def test_subset_search_is_bounded(self):
        import secrets
        m = ThresholdKeyManager()
        m.MAX_SUBSET_TRIES = 3
        shares = m.split_key(secrets.token_bytes(16), 4, 10)
        # corrupt 6 shares: the 4 good ones are never reached within 3 tries
        bads = [self._corrupt(s, b"\x01" * len(s.share_data)) for s in shares[:6]]
        with pytest.raises(ValueError):
            m.reconstruct(bads + shares[6:])


class TestHardwareTrust:
    def _att(self, **kw):
        base = dict(tee_type="sgx", measurement="abc", signature=b"nonempty")
        base.update(kw)
        return TEEAttestation(**base)

    def test_requires_vendor_verifier(self):
        v = HardwareTrustVerifier()
        ok, reason = v.verify_attestation(self._att())
        assert not ok and "No vendor verifier" in reason

    def test_non_empty_signature_is_not_enough(self):
        v = HardwareTrustVerifier({"sgx": lambda a: False})
        assert not v.verify_attestation(self._att())[0]

    def test_callback_accepts(self):
        v = HardwareTrustVerifier({"sgx": lambda a: a.measurement == "abc"})
        assert v.verify_attestation(self._att())[0]
        assert not v.verify_attestation(self._att(measurement="evil"))[0]

    def test_callback_error_and_truthy_non_bool_fail_closed(self):
        def boom(a):
            raise RuntimeError("x")
        assert not HardwareTrustVerifier({"sgx": boom}).verify_attestation(self._att())[0]
        assert not HardwareTrustVerifier({"sgx": lambda a: "yes"}).verify_attestation(self._att())[0]

    def test_missing_fields_and_unsupported(self):
        v = HardwareTrustVerifier({"sgx": lambda a: True})
        assert not v.verify_attestation(self._att(signature=b""))[0]
        assert not v.verify_attestation(self._att(measurement=""))[0]
        assert not v.verify_attestation(self._att(tee_type="made_up"))[0]

    def test_bonus_ignores_self_declared_verified_flag(self):
        v = HardwareTrustVerifier()
        assert v.trust_score_bonus(self._att(verified=True)) == 0.0
        v = HardwareTrustVerifier({"sgx": lambda a: True})
        assert v.trust_score_bonus(self._att()) == 0.2

    def test_register_validation(self):
        v = HardwareTrustVerifier()
        with pytest.raises(ValueError):
            v.register_vendor_verifier("nope", lambda a: True)
        with pytest.raises(TypeError):
            v.register_vendor_verifier("sgx", "not callable")


def _ti(**kw):
    """Threat intel whose reporters are authenticated via an allowlist."""
    kw.setdefault("trusted_reporters", {"a", "b", "c", "d", "e", "sybil", "spammer",
                                        "other-reporter", "honest-reporter-1",
                                        "honest-reporter-2", "r1", "r2"})
    return FederatedThreatIntelligence(**kw)


class TestThreatIntel:
    def test_same_reporter_cannot_corroborate_itself(self):
        f = _ti()
        f.CORROBORATION_REQUIRED = 3
        f.ACTIVATION_THRESHOLD = 0.5
        fired = []
        f.on_threat_activated(fired.append)
        for _ in range(10):
            ind = f.report("exploit", "h1", "sybil", 1.0)
        assert ind.corroborations == 1
        assert fired == []
        assert ind.confidence == 1.0

    def test_distinct_reporters_activate_once(self):
        f = _ti()
        f.CORROBORATION_REQUIRED = 3
        f.ACTIVATION_THRESHOLD = 0.7
        fired = []
        f.on_threat_activated(fired.append)
        for r in ("a", "b", "c", "d", "e"):
            f.report("exploit", "h2", r, 0.9, subject_agent="victim")
        assert len(fired) == 1
        assert fired[0].subject_agent == "victim"
        assert fired[0].corroborations >= 3

    def test_rate_limit(self):
        f = _ti()
        f.MAX_REPORTS_PER_WINDOW = 3
        for i in range(3):
            f.report("x", f"h{i}", "spammer")
        with pytest.raises(ThreatReportRateLimited):
            f.report("x", "h-new", "spammer")
        f.report("x", "h-new", "other-reporter")  # others unaffected

    def test_input_validation(self):
        f = _ti()
        with pytest.raises(ValueError):
            f.report("x", "", "a")
        with pytest.raises(ValueError):
            f.report("x", "h", "")
        with pytest.raises(ValueError):
            f.report("x", "h", "a", confidence=float("nan"))
        ind = f.report("x", "h9", "a", confidence=50)
        assert ind.confidence == 1.0

    def test_defense_attributed_to_subject_not_first_reporter(self):
        c = AdaptiveSecurityController(trusted_reporters={"honest-reporter-1", "honest-reporter-2"})
        ti = c.threat_intel
        ti.CORROBORATION_REQUIRED = 2
        ti.ACTIVATION_THRESHOLD = 0.5
        assert c.self_healing.auto_rotate_threshold == 3  # default: activation must still rotate
        ti.report("compromised_agent", "hx", "honest-reporter-1", 0.9, subject_agent="bad-agent")
        ti.report("compromised_agent", "hx", "honest-reporter-2", 0.9, subject_agent="bad-agent")
        agents = {r["agent"] for r in c.self_healing.pending_rotations}
        assert agents == {"bad-agent"}

    def test_no_rotation_without_subject(self):
        c = AdaptiveSecurityController(trusted_reporters={"r1", "r2"})
        ti = c.threat_intel
        ti.CORROBORATION_REQUIRED = 2
        ti.ACTIVATION_THRESHOLD = 0.5
        ti.report("x", "hy", "r1", 0.9)
        ti.report("x", "hy", "r2", 0.9)
        assert c.self_healing.pending_rotations == []

    def test_activation_rotates_once_per_cooldown(self):
        c = AdaptiveSecurityController(trusted_reporters={"r1", "r2", "r3"})
        ti = c.threat_intel
        ti.CORROBORATION_REQUIRED = 2
        ti.ACTIVATION_THRESHOLD = 0.5
        ti.report("compromised_agent", "hc", "r1", 0.9, subject_agent="bad")
        ti.report("compromised_agent", "hc", "r2", 0.9, subject_agent="bad")
        assert len(c.self_healing.pending_rotations) == 1
        # another activation for the same subject inside the cooldown: no second rotation
        ti.report("compromised_agent", "hc2", "r1", 0.9, subject_agent="bad")
        ti.report("compromised_agent", "hc2", "r2", 0.9, subject_agent="bad")
        assert len(c.self_healing.pending_rotations) == 1

    def test_report_about_other_subject_never_corroborates(self):
        f = _ti()
        f.CORROBORATION_REQUIRED = 2
        f.ACTIVATION_THRESHOLD = 0.5
        fired = []
        f.on_threat_activated(fired.append)
        a = f.report("compromised_agent", "hs", "honest-reporter-1", 0.9, subject_agent="A")
        b = f.report("compromised_agent", "hs", "honest-reporter-2", 0.9, subject_agent="B")
        assert fired == []
        assert f._indicators["hs"].subject_agent == "A"
        assert f._indicators["hs"].corroborations == 1 and f._indicators["hs"].reporters == {"honest-reporter-1"}
        assert b.corroborations == 1 and b is not a
        # different indicator_type is also not corroboration
        f.report("other_type", "hs", "r1", 0.9, subject_agent="A")
        assert f._indicators["hs"].corroborations == 1 and fired == []
        # matching subject+type still corroborates
        f.report("compromised_agent", "hs", "r2", 0.9, subject_agent="A")
        assert f._indicators["hs"].corroborations == 2 and len(fired) == 1

    # --- reporter authentication ---
    def test_unauthenticated_reporters_never_corroborate(self):
        f = FederatedThreatIntelligence()  # no verifier, no allowlist
        f.CORROBORATION_REQUIRED = 2
        f.ACTIVATION_THRESHOLD = 0.1
        fired = []
        f.on_threat_activated(fired.append)
        for i in range(20):
            ind = f.report("x", "hz", f"fake-{i}", 1.0, subject_agent="victim")
        assert fired == []
        assert ind.corroborations == 0 and ind.confidence == 0.0
        assert f.get_active_threats(min_confidence=0.01) == []

    def test_allowlist_blocks_outsiders(self):
        f = _ti(trusted_reporters={"a", "b"})
        f.CORROBORATION_REQUIRED = 2
        f.ACTIVATION_THRESHOLD = 0.5
        f.report("x", "h", "a", 0.9)
        ind = f.report("x", "h", "mallory", 0.9)
        assert ind.corroborations == 1 and "mallory" not in ind.reporters
        assert "mallory" in ind.unverified_reporters
        assert f.report("x", "h", "b", 0.9).corroborations == 2

    def test_signature_verifier_required_and_checked(self):
        from ocp.ethics.adaptive_security import threat_report_signing_input
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        keys = {n: Ed25519PrivateKey.generate() for n in ("a", "b")}

        def verifier(rid, msg, sig):
            try:
                keys[rid].public_key().verify(sig, msg)
                return True
            except Exception:
                return False
        f = FederatedThreatIntelligence(reporter_verifier=verifier)
        f.CORROBORATION_REQUIRED = 2
        f.ACTIVATION_THRESHOLD = 0.5
        msg = threat_report_signing_input("x", "hs", "a", 0.9, "", "victim")
        ind = f.report("x", "hs", "a", 0.9, subject_agent="victim", signature=keys["a"].sign(msg))
        assert ind.corroborations == 1
        # no signature / wrong key / signature over different content: unverified
        assert f.report("x", "hs", "b", 0.9, subject_agent="victim").corroborations == 1
        bad = keys["a"].sign(threat_report_signing_input("x", "hs", "b", 0.9, "", "victim"))
        assert f.report("x", "hs", "b", 0.9, subject_agent="victim", signature=bad).corroborations == 1
        good = keys["b"].sign(threat_report_signing_input("x", "hs", "b", 0.9, "", "victim"))
        assert f.report("x", "hs", "b", 0.9, subject_agent="victim", signature=good).corroborations == 2

    def test_verifier_exception_is_unverified(self):
        def boom(*a):
            raise RuntimeError("x")
        f = FederatedThreatIntelligence(reporter_verifier=boom)
        assert f.report("x", "h", "a", 0.9, signature=b"s").corroborations == 0

    def test_verified_reporter_overrides_unverified_claims(self):
        f = _ti(trusted_reporters={"a"})
        f.report("x", "h", "attacker", 1.0, description="evil", subject_agent="innocent")
        ind = f.report("y", "h", "a", 0.6, description="real", subject_agent="culprit")
        assert ind.subject_agent == "culprit" and ind.description == "real"
        assert ind.source_agent == "a" and ind.confidence == 0.6

    # --- rate limiting / memory ---
    def test_new_unverified_ids_do_not_bypass_rate_limit(self):
        f = FederatedThreatIntelligence()
        f.MAX_UNVERIFIED_REPORTS_PER_WINDOW = 5
        for i in range(5):
            f.report("x", f"h{i}", f"id-{i}")
        with pytest.raises(ThreatReportRateLimited):
            f.report("x", "hn", "id-brand-new")

    def test_distinct_unverified_reporter_cap(self):
        f = FederatedThreatIntelligence()
        f.MAX_DISTINCT_UNVERIFIED = 3
        for i in range(3):
            f.report("x", "h", f"id-{i}")
        with pytest.raises(ThreatReportRateLimited):
            f.report("x", "h", "id-extra")
        f.report("x", "h", "id-0")  # existing id still allowed

    def test_global_rate_limit(self):
        f = _ti()
        f.MAX_GLOBAL_REPORTS_PER_WINDOW = 3
        for i, r in enumerate(("a", "b", "c")):
            f.report("x", f"h{i}", r)
        with pytest.raises(ThreatReportRateLimited):
            f.report("x", "h9", "d")

    def test_memory_bounded(self):
        f = FederatedThreatIntelligence()
        f.MAX_INDICATORS = 5
        f.MAX_UNVERIFIED_PER_INDICATOR = 2
        for i in range(30):
            f.report("x", f"h{i}", "u")
        assert len(f._indicators) <= 5
        for i in range(10):
            f.report("x", "same", f"u{i}")
        assert len(f._indicators["same"].unverified_reporters) <= 2
        g = _ti()
        g.MAX_TRACKED_BUCKETS = 2
        g.trusted_reporters = {f"r{i}" for i in range(50)}
        with pytest.raises(ThreatReportRateLimited):
            for i in range(50):
                g.report("x", "h", f"r{i}")
        assert len(g._report_times) <= 5

    def test_authenticated_indicator_not_evicted_before_unverified(self):
        f = _ti(trusted_reporters={"a"})
        f.MAX_INDICATORS = 2
        f.report("x", "good", "a", 0.9)
        f.report("x", "junk1", "anon")
        f.report("x", "junk2", "anon")
        assert "good" in f._indicators


class TestSelfHealingCooldown:
    def test_rotates_once_per_cooldown(self):
        from ocp.ethics.adaptive_security import SelfHealingKeyManager
        m = SelfHealingKeyManager()
        m.auto_rotate_threshold = 2
        assert not m.report_threat_signal("s", "ag")
        assert m.report_threat_signal("s", "ag")
        for _ in range(20):
            assert m.report_threat_signal("s", "ag") is False
        assert len(m.pending_rotations) == 1
        assert len(m._rotation_history) == 1

    def test_rotates_again_after_cooldown(self):
        from ocp.ethics.adaptive_security import SelfHealingKeyManager
        m = SelfHealingKeyManager()
        m.auto_rotate_threshold = 1
        m.ROTATION_COOLDOWN_SECONDS = 0
        assert m.report_threat_signal("s", "ag")
        assert m.report_threat_signal("s", "ag")
        assert len(m._rotation_history) == 2

    def test_history_bounded(self):
        from ocp.ethics.adaptive_security import SelfHealingKeyManager
        m = SelfHealingKeyManager()
        m.auto_rotate_threshold = 1
        m.MAX_HISTORY = 5
        for i in range(20):
            m.report_threat_signal("s", f"ag{i}")
        assert len(m._rotation_history) <= 5
        assert len(m._last_rotation) == 20  # within cooldown, still one per agent


class TestVerifiableEVL:
    MSG = "abc"

    def _steps(self, n=None, result="PASS"):
        from ocp.ethics.evl_modes import ALL_STEPS
        names = list(ALL_STEPS) if n is None else [f"step{i}" for i in range(n)]
        return [{"name": nm, "result": result} for nm in names]

    def _ok(self, v, proof, **kw):
        kw.setdefault("expected_message_hash", self.MSG)
        return v.verify_execution_proof(proof, **kw)

    def test_valid_proof(self):
        v = VerifiableEVL()
        proof = v.generate_execution_proof(self.MSG, self._steps())
        assert self._ok(v, proof)

    def test_message_hash_binding_required(self):
        v = VerifiableEVL()
        proof = v.generate_execution_proof(self.MSG, self._steps())
        assert not v.verify_execution_proof(proof)  # fail closed: no expected hash
        assert not self._ok(v, proof, expected_message_hash="other")
        assert not self._ok(v, proof, expected_message_hash=None)

    def test_step_names_must_match_evl_in_order(self):
        v = VerifiableEVL()
        assert not self._ok(v, v.generate_execution_proof(self.MSG, self._steps(6)))  # made-up names
        steps = self._steps()
        steps[0], steps[1] = steps[1], steps[0]
        assert not self._ok(v, v.generate_execution_proof(self.MSG, steps))
        assert not self._ok(v, v.generate_execution_proof(self.MSG, self._steps()[:-1]))
        # explicit expected names (e.g. minimal mode) are honoured
        sub = self._steps()[:2]
        proof = v.generate_execution_proof(self.MSG, sub)
        assert self._ok(v, proof, expected_step_names=[s["name"] for s in sub])
        assert not self._ok(v, proof, expected_step_names=[s["name"] for s in sub], expected_steps=6)

    def test_freshness_window(self):
        import time as _t
        v = VerifiableEVL()
        proof = v.generate_execution_proof(self.MSG, self._steps())
        assert self._ok(v, proof, now=_t.time() + 10)
        assert not self._ok(v, proof, now=_t.time() + 3600)           # stale
        assert not self._ok(v, proof, now=_t.time() - 3600)           # from the future
        assert self._ok(v, proof, now=_t.time() + 3600, max_age_seconds=None)  # explicit opt-out
        assert not self._ok(v, proof, now=_t.time() + 100, max_age_seconds=10)

    def test_failing_step_rejected(self):
        v = VerifiableEVL()
        steps = self._steps()
        steps[3]["result"] = "REJECT"
        proof = v.generate_execution_proof(self.MSG, steps)
        assert not self._ok(v, proof)

    def test_step_count_mismatch_rejected(self):
        v = VerifiableEVL()
        proof = v.generate_execution_proof(self.MSG, self._steps())
        proof["step_count"] = 7
        assert not self._ok(v, proof, expected_steps=6)
        proof = v.generate_execution_proof(self.MSG, self._steps())
        proof["step_hashes"] = proof["step_hashes"][:-1]
        assert not self._ok(v, proof)

    def test_unsigned_and_forged_signature_rejected(self):
        v = VerifiableEVL()
        proof = v.generate_execution_proof(self.MSG, self._steps())
        no_sig = dict(proof)
        no_sig.pop("signature")
        assert not self._ok(v, no_sig)
        forged = dict(proof, signature="00" * 64)
        assert not self._ok(v, forged)

    def test_tampered_root_or_message_rejected(self):
        v = VerifiableEVL()
        proof = v.generate_execution_proof(self.MSG, self._steps())
        assert not self._ok(v, dict(proof, merkle_root="0" * 64))
        assert not self._ok(v, dict(proof, message_hash="evil"), expected_message_hash="evil")
        assert not self._ok(v, dict(proof, timestamp="2099-01-01T00:00:00Z"))  # signed field

    def test_untrusted_signer_rejected(self):
        a, b = VerifiableEVL(), VerifiableEVL()
        proof = a.generate_execution_proof(self.MSG, self._steps())
        assert not self._ok(b, proof)  # b only trusts itself by default
        assert self._ok(b, proof, trusted_public_keys=[a.public_key])

    def test_attacker_self_signed_proof_rejected(self):
        victim, attacker = VerifiableEVL(), VerifiableEVL()
        proof = attacker.generate_execution_proof(self.MSG, self._steps())
        assert not self._ok(victim, proof, trusted_public_keys=[victim.public_key])

    def test_garbage_input(self):
        v = VerifiableEVL()
        for junk in (None, [], "x", {}, {"step_count": "6"}, {"step_count": True}):
            assert not self._ok(v, junk)


class TestQKD:
    def test_no_fabricated_keys(self):
        q = QKDReadinessLayer()
        q.register_channel(QKDChannel(channel_id="c", node_a="a", node_b="b", active=True))
        assert q.get_key("a", "b") is None

    def test_key_source_used_for_active_channel_only(self):
        q = QKDReadinessLayer(key_source=lambda a, b: b"k" * 32)
        q.register_channel(QKDChannel(channel_id="c", node_a="a", node_b="b", active=True))
        assert q.get_key("b", "a") == b"k" * 32
        assert q.get_key("a", "z") is None


# ---------------- oauth ----------------

class TestPKCE:
    def test_rfc7636_appendix_b_vector(self):
        v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        assert PKCEChallenge.challenge_for(v) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        assert PKCEChallenge.verify(v, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

    def test_generate_properties(self):
        v, c = PKCEChallenge.generate()
        assert 43 <= len(v) <= 128
        assert len(c) == 43 and "=" not in c
        assert c == base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
        assert PKCEChallenge.verify(v, c)
        assert PKCEChallenge.generate()[0] != v

    def test_verify_negative(self):
        v, c = PKCEChallenge.generate()
        assert not PKCEChallenge.verify(v + "x", c)
        assert not PKCEChallenge.verify("short", c)
        assert not PKCEChallenge.verify(v, c[:-1] + ("A" if c[-1] != "A" else "B"))
        assert not PKCEChallenge.verify(None, c)

    def test_state_and_nonce_unique_and_long(self):
        s1, s2 = PKCEChallenge.generate_state(), PKCEChallenge.generate_state()
        assert s1 != s2 and len(s1) >= 43
        assert PKCEChallenge.generate_nonce() != PKCEChallenge.generate_nonce()


class TestDIDMapping:
    def test_no_collision_across_delimiters(self):
        m = OAuthToDIDMapper()
        d1 = m.get_or_create_did("b:c", "a")      # old key: "a:b:c"
        d2 = m.get_or_create_did("c", "a:b")      # old key: "a:b:c"
        assert d1 != d2
        assert m.resolve("b:c", "a") == d1 and m.resolve("c", "a:b") == d2
        assert m.resolve("nobody", "a") is None

    def test_deterministic(self):
        m = OAuthToDIDMapper()
        assert m.get_or_create_did("u", "p") == m.get_or_create_did("u", "p")
        assert m.get_or_create_did("u", "p").startswith("did:ocp:oauth:")

    def test_rejects_empty(self):
        with pytest.raises(ValueError):
            OAuthToDIDMapper().get_or_create_did("", "p")

    def test_client_secret_not_in_repr(self):
        cfg = OAuthConfig("https://a", "https://t", "cid", client_secret="TOPSECRET")
        assert "TOPSECRET" not in repr(cfg)


class TestIDToken:
    NOW = 1_800_000_000

    def _validator(self, **kw):
        return IDTokenValidator("https://idp", "client-1", clock=lambda: self.NOW, **kw)

    def _claims(self, **over):
        c = {"iss": "https://idp", "aud": "client-1", "exp": self.NOW + 300, "sub": "u1", "nonce": "n1"}
        c.update(over)
        return c

    def test_valid(self):
        assert self._validator().check_claims(self._claims(), "n1") == (True, None)

    @pytest.mark.parametrize("over,needle", [
        ({"iss": "https://evil"}, "issuer"),
        ({"aud": "other"}, "audience"),
        ({"aud": ["client-1", "other"]}, "azp"),
        ({"exp": 1}, "expired"),
        ({"nonce": "bad"}, "nonce"),
        ({"exp": "soon"}, "exp"),
        ({"sub": ""}, "sub"),
        ({"nbf": 1_900_000_000}, "future"),
    ])
    def test_rejections(self, over, needle):
        ok, reason = self._validator().check_claims(self._claims(**over), "n1")
        assert not ok and needle in reason

    def test_missing_claims_rejected(self):
        for k in ("iss", "aud", "exp"):
            c = self._claims()
            del c[k]
            assert not self._validator().check_claims(c, "n1")[0]
        assert not self._validator().check_claims(self._claims(nonce=None), "n1")[0]
        assert not self._validator().check_claims("not a dict", "n1")[0]

    def test_multi_aud_with_azp_ok(self):
        c = self._claims(aud=["client-1", "other"], azp="client-1")
        assert self._validator().check_claims(c, "n1")[0]

    @pytest.mark.parametrize("field", ["exp", "nbf", "iat"])
    @pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), "1", True, [1], {}])
    def test_nonfinite_or_nonnumeric_times_rejected(self, field, bad):
        ok, reason = self._validator().check_claims(self._claims(**{field: bad}), "n1")
        assert not ok and field in reason

    def test_token_nonce_without_expected_nonce_not_silently_skipped(self):
        v = self._validator()
        ok, reason = v.check_claims(self._claims())  # token has nonce, none expected
        assert not ok and "nonce" in reason
        assert v.check_claims(self._claims(), allow_unchecked_nonce=True)[0]  # explicit opt-out
        c = self._claims()
        del c["nonce"]
        assert v.check_claims(c)[0]  # no nonce anywhere: nothing to check

    def test_missing_token_nonce_fails_when_expected(self):
        c = self._claims()
        del c["nonce"]
        ok, reason = self._validator().check_claims(c, "n1")
        assert not ok and "nonce" in reason
        v = self._validator(expected_nonce="n1")  # configured on the validator
        assert not v.check_claims(c)[0]
        assert v.check_claims(self._claims())[0]
        assert not v.check_claims(self._claims(nonce="other"))[0]

    def test_fails_closed_without_verifier(self):
        ok, reason, claims = self._validator().validate_token("a.b.c", "n1")
        assert not ok and "verifier" in reason and claims is None

    def test_with_verifier(self):
        v = self._validator(verifier=lambda t: self._claims())
        ok, _, claims = v.validate_token("tok", "n1")
        assert ok and claims["sub"] == "u1"
        assert not v.validate_token("tok", "wrong")[0]
        assert not v.validate_token("tok", "")[0]

    def test_verifier_exception_fails_closed(self):
        def boom(t):
            raise ValueError("bad sig")
        assert not self._validator(verifier=boom).validate_token("tok", "n1")[0]


# ---------------- verifiable_credentials ----------------

class TestVC:
    @pytest.fixture
    def keys(self):
        from ocp.ethics.post_quantum import _ed25519_generate
        return _ed25519_generate()

    def test_expiration_emitted(self):
        vc = OCPCredentialTypes.ethical_compliance("did:ocp:a", "did:ocp:issuer")
        d = vc.to_dict()
        assert "expirationDate" in d
        assert datetime.fromisoformat(d["expirationDate"]) > datetime.now(timezone.utc)

    def test_no_expiration_when_unset(self):
        assert "expirationDate" not in VerifiableCredential(issuer="i", subject="s").to_dict()

    def test_malformed_expiration_rejected(self):
        with pytest.raises(ValueError):
            VerifiableCredential(issuer="i", subject="s", expiration_date="tomorrow-ish")

    def test_subject_id_cannot_be_overridden(self):
        vc = VerifiableCredential(issuer="i", subject="did:ocp:real", credential_subject={"id": "did:ocp:evil", "x": 1})
        assert vc.to_dict()["credentialSubject"]["id"] == "did:ocp:real"
        assert vc.to_dict()["credentialSubject"]["x"] == 1

    def test_sign_and_verify(self, keys):
        pk, sk = keys
        vc = OCPCredentialTypes.ethical_compliance("did:ocp:a", "did:ocp:issuer")
        doc = sign_credential(vc, sk, "did:ocp:issuer#key-1")
        assert doc["proof"]["proofValue"].startswith("z")
        assert verify_credential(doc, pk, "did:ocp:issuer#key-1") == (True, None)

    def test_tampered_credential_rejected(self, keys):
        pk, sk = keys
        doc = sign_credential(OCPCredentialTypes.ethical_compliance("did:ocp:a", "i"), sk, "vm")
        doc["credentialSubject"]["level"] = "ocp_gold"
        ok, reason = verify_credential(doc, pk)
        assert not ok and "signature" in reason

    def test_wrong_key_and_forged_proof_rejected(self, keys):
        from ocp.ethics.post_quantum import _ed25519_generate
        pk, sk = keys
        other_pk, _ = _ed25519_generate()
        doc = sign_credential(OCPCredentialTypes.ethical_compliance("did:ocp:a", "i"), sk, "vm")
        assert not verify_credential(doc, other_pk)[0]
        forged = dict(doc, proof=dict(doc["proof"], proofValue="z" + "1" * 80))
        assert not verify_credential(forged, pk)[0]

    def test_missing_or_malformed_proof_rejected(self, keys):
        pk, sk = keys
        doc = sign_credential(OCPCredentialTypes.ethical_compliance("did:ocp:a", "i"), sk, "vm")
        no_proof = {k: v for k, v in doc.items() if k != "proof"}
        assert not verify_credential(no_proof, pk)[0]
        assert not verify_credential(dict(doc, proof="string"), pk)[0]
        assert not verify_credential("x", pk)[0]
        assert not verify_credential(dict(doc, proof=dict(doc["proof"], cryptosuite="other")), pk)[0]
        assert not verify_credential(doc, pk, "different-vm")[0]

    def test_expired_credential_rejected(self, keys):
        pk, sk = keys
        vc = VerifiableCredential(issuer="i", subject="s",
                                  expiration_date=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
        doc = sign_credential(vc, sk, "vm")
        ok, reason = verify_credential(doc, pk)
        assert not ok and "expired" in reason

    def test_jwt_roundtrip_and_negatives(self, keys):
        pk, sk = keys
        vc = OCPCredentialTypes.ethical_compliance("did:ocp:a", "did:ocp:issuer")
        tok = to_jwt(vc, sk, "kid-1")
        ok, _, claims = verify_jwt(tok, pk)
        assert ok and claims["sub"] == "did:ocp:a"
        h, p, s = tok.split(".")
        # Tamper with the FIRST signature character, always to a different one. (Replacing
        # the tail with a fixed value is a no-op ~7% of the time: Ed25519 signatures very
        # often already end in "AA" in base64url.)
        first = "B" if s[0] == "A" else "A"
        assert first != s[0]
        assert not verify_jwt(f"{h}.{p}.{first}{s[1:]}", pk)[0]
        # alg=none downgrade
        none_hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
        assert not verify_jwt(f"{none_hdr}.{p}.", pk)[0]
        assert not verify_jwt("garbage", pk)[0]
        # expired
        later = datetime.now(timezone.utc) + timedelta(days=4000)
        assert not verify_jwt(tok, pk, now=later)[0]

    def _tok(self, sk, claims, header=None):
        import json
        from ocp.ethics.post_quantum import ed25519_sign
        h = base64.urlsafe_b64encode(json.dumps(header or {"alg": "EdDSA"}).encode()).rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        sig = base64.urlsafe_b64encode(ed25519_sign(sk, f"{h}.{p}".encode())).rstrip(b"=").decode()
        return h, p, sig

    def test_jwt_requires_exp_by_default(self, keys):
        pk, sk = keys
        h, p, s_ = self._tok(sk, {"sub": "x"})
        tok = f"{h}.{p}.{s_}"
        ok, reason, _ = verify_jwt(tok, pk)
        assert not ok and "exp" in reason
        assert verify_jwt(tok, pk, require_exp=False)[0]

    @pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), "soon", True, [1]])
    def test_jwt_rejects_nonfinite_or_nonnumeric_exp(self, keys, bad):
        pk, sk = keys
        h, p, s_ = self._tok(sk, {"sub": "x", "exp": bad})
        assert not verify_jwt(f"{h}.{p}.{s_}", pk)[0]
        assert not verify_jwt(f"{h}.{p}.{s_}", pk, require_exp=False)[0]

    def test_jwt_rejects_nonfinite_nbf(self, keys):
        pk, sk = keys
        h, p, s_ = self._tok(sk, {"sub": "x", "exp": 4102444800, "nbf": float("nan")})
        assert not verify_jwt(f"{h}.{p}.{s_}", pk)[0]
        h, p, s_ = self._tok(sk, {"sub": "x", "exp": 4102444800, "nbf": 0})
        assert verify_jwt(f"{h}.{p}.{s_}", pk)[0]

    def test_jwt_strict_base64url(self, keys):
        pk, sk = keys
        h, p, s_ = self._tok(sk, {"sub": "x", "exp": 4102444800})
        assert verify_jwt(f"{h}.{p}.{s_}", pk)[0]
        # padding appended
        assert not verify_jwt(f"{h}.{p}.{s_}==", pk)[0]
        assert not verify_jwt(f"{h}=.{p}.{s_}", pk)[0]
        # non-canonical trailing bits in the signature (64 bytes -> last char has 4 spare bits)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        last = s_[-1]
        alt = alphabet[(alphabet.index(last) + 1) % 64]
        assert alt != last
        assert not verify_jwt(f"{h}.{p}.{s_[:-1]}{alt}", pk)[0]
        # whitespace / newline
        assert not verify_jwt(f"{h}.{p}.{s_}\n", pk)[0]
        assert not verify_jwt(f" {h}.{p}.{s_}", pk)[0]

    def test_sanctions_credential_does_not_claim_unchecked_lists(self):
        vc = OCPCredentialTypes.sanctions_clearance("did:ocp:a", "i", ["LOCAL_BLOCKLIST"])
        cs = vc.to_dict()["credentialSubject"]
        assert cs["cleared"] is False
        assert set(cs["unchecked_lists"]) == {"OFAC_SDN", "EU_CONSOLIDATED", "UN_SECURITY_COUNCIL"}

    def test_sanctions_credential_full_coverage(self):
        vc = OCPCredentialTypes.sanctions_clearance(
            "did:ocp:a", "i", ["OFAC_SDN", "EU_CONSOLIDATED", "UN_SECURITY_COUNCIL"])
        cs = vc.to_dict()["credentialSubject"]
        assert cs["cleared"] is True and cs["unchecked_lists"] == []

    def test_sanctions_credential_from_result(self):
        import asyncio
        from ocp.ethics.sanctions import SanctionsScreener
        res = asyncio.run(SanctionsScreener().screen("Clean Co"))
        vc = OCPCredentialTypes.sanctions_clearance_from_result("did:ocp:a", "i", res)
        assert vc.to_dict()["credentialSubject"]["cleared"] is False  # only local list checked
