"""PostQuantumSuite: the one-call setup must wire everything correctly and refuse unsafe configs."""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from conftest import make_message  # noqa: E402

from ocp.ethics import (  # noqa: E402
    EAL, EVL, ConsentManager, PostQuantumSuite, ProhibitedUsePattern,
)
from ocp.ethics.cascade import CascadeCircuitBreaker  # noqa: E402
from ocp.ethics.constants import EVLCode, format_timestamp  # noqa: E402
from ocp.ethics.evl import EVLResult  # noqa: E402
from ocp.ethics.post_quantum import (  # noqa: E402
    InsecureSimulatedPQProvider, PQAlgorithm, ed25519_sign,
)
from ocp.ethics.pur import PUR  # noqa: E402

R = EVLResult(status="PASS", checks_performed=["a"])


def run(coro):
    return asyncio.run(coro)


@pytest.fixture(scope="module")
def suite():
    return PostQuantumSuite.create()


class TestConstruction:
    def test_defaults(self, suite):
        d = suite.describe()
        assert d["signature_scheme"] == "Ed25519+ML-DSA-65"
        assert d["configured_phase"] == 3 and d["legacy_ed25519_accepted"] is False
        assert d["provider"] == "CryptographyPQProvider" and d["provider_is_insecure_stub"] is False
        assert d["signature_bytes"] == 3373

    @pytest.mark.parametrize("phase", [0, 4, -1, None, "1"])
    def test_refuses_invalid_or_classical_phase(self, phase):
        with pytest.raises(ValueError):
            PostQuantumSuite.create(phase=phase)

    @pytest.mark.parametrize("alg", [PQAlgorithm.SLH_DSA_128F, PQAlgorithm.ML_KEM_768, PQAlgorithm.FN_DSA_512])
    def test_refuses_unsupported_signing_algorithms(self, alg):
        with pytest.raises(ValueError):
            PostQuantumSuite.create(pq_algorithm=alg)

    @pytest.mark.parametrize("alg", [PQAlgorithm.ML_DSA_44, PQAlgorithm.ML_DSA_65, PQAlgorithm.ML_DSA_87])
    def test_all_ml_dsa_levels(self, alg):
        s = PostQuantumSuite.create(pq_algorithm=alg)
        assert s.verify(b"m", s.sign(b"m")) is True

    def test_phase_changes_describe(self):
        for phase, legacy, required in ((1, True, False), (2, True, False), (3, False, True)):
            d = PostQuantumSuite.create(phase=phase).describe()
            assert (d["legacy_ed25519_accepted"], d["pq_required"]) == (legacy, required), phase

    def test_deadline_forces_phase_3(self):
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        d = PostQuantumSuite.create(phase=1, require_pq_after=past).describe()
        assert d["effective_phase"] == 3 and d["legacy_ed25519_accepted"] is False

    def test_supplied_keypair_must_have_private_keys_and_match(self, suite):
        with pytest.raises(ValueError):
            PostQuantumSuite.create(keypair=suite.public_key())
        with pytest.raises(ValueError):
            PostQuantumSuite.create(pq_algorithm=PQAlgorithm.ML_DSA_44, keypair=suite.keypair)
        again = PostQuantumSuite.create(keypair=suite.keypair)
        assert again.verify(b"m", suite.sign(b"m")) is True

    def test_insecure_stub_only_if_passed_and_flagged(self):
        s = PostQuantumSuite.create(provider=InsecureSimulatedPQProvider(insecure_stub=True))
        assert s.describe()["provider_is_insecure_stub"] is True
        assert any("INSECURE" in w for w in s.warnings())

    def test_warnings_are_honest(self, suite):
        w = " ".join(suite.warnings())
        assert "legacy Ed25519-only" not in w and "TLS" in w
        w1 = " ".join(PostQuantumSuite.create(phase=1).warnings())
        assert "legacy Ed25519-only" in w1 and "TLS" in w1


class TestSecrets:
    def test_repr_and_public_data_leak_nothing(self, suite):
        secrets = [suite.keypair.classical_private_key.hex(), suite.keypair.pq_private_key.hex()]
        blob = repr(suite) + json.dumps(suite.describe()) + " ".join(suite.warnings())
        blob += json.dumps(suite.did_document("did:ocp:testnet:n")) + repr(suite.public_key())
        assert all(s not in blob for s in secrets)
        pub = suite.public_key()
        assert pub.classical_private_key == b"" and pub.pq_private_key == b""


class TestWiredObjects:
    def test_eal_signs_and_verifies_a_chain(self, suite):
        eal = suite.eal("did:ocp:testnet:n")

        async def go():
            for i in range(3):
                await eal.log(f"m{i}", "knowledge_share", "a", "b", R)
            return await eal.verify_chain()
        run(go())
        assert all(e.signature.startswith("{") for e in eal._chain)

    def test_eal_detects_tampering(self, suite):
        eal = suite.eal("did:ocp:testnet:n")

        async def go():
            await eal.log("m", "knowledge_share", "a", "b", R)
            eal._chain[0].evl_result = "REJECT"
            await eal.verify_chain()
        with pytest.raises(Exception):
            run(go())

    def test_another_suites_eal_does_not_verify(self, suite):
        eal_a = suite.eal("did:ocp:testnet:n")
        other = PostQuantumSuite.create()
        eal_b = EAL(node_id="did:ocp:testnet:n", signer=other.sign, verifier=suite.verify)

        async def go():
            await eal_b.log("m", "knowledge_share", "a", "b", R)
            await eal_b.verify_chain()
        with pytest.raises(Exception):
            run(go())
        assert eal_a is not None

    def test_consent_manager_end_to_end(self, suite):
        mgr = suite.consent_manager()
        tok = mgr.issue(scope="healthcare", basis="irb_approval", reference="r",
                        expires_at=format_timestamp(datetime.now(timezone.utc) + timedelta(days=30)),
                        issuer="did:ocp:testnet:irb", signer=suite.sign)
        assert run(mgr.validate_token(tok, "healthcare")) is True
        tok.scope = "finance"
        assert run(mgr.validate_token(tok, "finance")) is False

    def test_pur_accepts_only_this_suites_signed_updates(self, suite):
        pur = suite.pur("did:ocp:eab")
        pur.load_defaults()
        e = ProhibitedUsePattern(pur_id="pur-001", version=2, category="t", evl_code=EVLCode.EVL_001,
                                 description="d", pattern={"type": "cross_correlation"},
                                 issued_by="did:ocp:eab")
        e.signature = suite.sign(e.signing_bytes())
        assert pur.update(e) is True
        forged = ProhibitedUsePattern(pur_id="pur-001", version=3, category="t", evl_code=EVLCode.EVL_001,
                                      description="d", pattern={"type": "cross_correlation"},
                                      issued_by="did:ocp:eab", signature=PostQuantumSuite.create().sign(b"x"))
        assert pur.update(forged) is False

    def test_pur_protected_rules_need_the_separate_floor_key(self, suite):
        floor = PostQuantumSuite.create()

        def downgrade(version):
            return ProhibitedUsePattern(pur_id="pur-006", version=version, category="lethal_automation",
                                        evl_code=EVLCode.EVL_006, description="d", severity="warn",
                                        pattern={"type": "lethal_capability_check"}, issued_by="did:ocp:eab")

        # no floor configured: refused, even though the ordinary key signed it
        pur = suite.pur("did:ocp:eab")
        pur.load_defaults()
        e = downgrade(2)
        e.signature = suite.sign(e.signing_bytes())
        assert pur.update(e) is False and pur._patterns["pur-006"].severity == "block"

        # floor configured: the ordinary key still cannot change it, the floor key can
        pur = suite.pur("did:ocp:eab", floor_issuer="did:ocp:floor", floor_key=floor.public_key())
        pur.load_defaults()
        e = downgrade(2)
        e.signature = suite.sign(e.signing_bytes())
        assert pur.update(e) is False
        e = downgrade(2)
        e.issued_by = "did:ocp:floor"
        e.signature = floor.sign(e.signing_bytes())
        assert pur.update(e) is True and pur._patterns["pur-006"].severity == "warn"

    def test_pur_floor_key_must_differ_from_the_signing_key(self, suite):
        with pytest.raises(ValueError):
            suite.pur("did:ocp:eab", floor_issuer="did:ocp:floor", floor_key=suite.public_key())
        with pytest.raises(ValueError):
            suite.pur("did:ocp:eab", floor_issuer="did:ocp:floor")

    def test_approval_verifier_plugs_into_evl(self, suite):
        verify = suite.approval_verifier({"op-001": suite.public_key()})
        data = (b'{"approved_at":"2026-01-01T00:00:00Z","approver_id":"op-001",'
                b'"message_id":"m","task_hash":"t"}')
        assert verify(data, suite.sign(data), "op-001") is True
        assert verify(data, suite.sign(data), "op-002") is False
        pur = PUR()
        pur.load_defaults()
        evl = EVL(pur=pur, eal=suite.eal("n"), consent_mgr=suite.consent_manager(),
                  cascade_breaker=CascadeCircuitBreaker(), approval_verifier=verify)
        assert evl.approval_verifier is verify

    def test_verifiable_evl_is_hybrid(self, suite):
        v = suite.verifiable_evl()
        from ocp.ethics.evl_modes import ALL_STEPS
        proof = v.generate_execution_proof("ab" * 32, [{"name": n, "result": "PASS"} for n in ALL_STEPS])
        assert proof["scheme"] == "ed25519+ml-dsa-65" and proof["pq_signature"]
        assert v.verify_execution_proof(proof, expected_message_hash="ab" * 32) is True

    def test_registry_and_did_document_contain_the_public_key(self, suite):
        reg = suite.registry("did:ocp:testnet:n")
        assert reg.verify(b"d", suite.sign(b"d"), datetime.now(timezone.utc) + timedelta(seconds=1))[0] is True
        doc = suite.did_document("did:ocp:testnet:n")
        assert doc["assertionMethod"] == ["did:ocp:testnet:n#key-1"]


class TestMigration:
    def test_legacy_signature_accepted_in_phase1_rejected_in_phase3(self):
        s1 = PostQuantumSuite.create(phase=1)
        legacy = ed25519_sign(s1.keypair.classical_private_key, b"m").hex()
        assert s1.verify(b"m", legacy) is True
        s3 = PostQuantumSuite.create(phase=3, keypair=s1.keypair)
        assert s3.verify(b"m", legacy) is False
        assert s3.verify(b"m", s3.sign(b"m")) is True

    def test_signature_from_a_phase1_suite_verifies_under_phase3_with_same_key(self):
        s1 = PostQuantumSuite.create(phase=1)
        s3 = PostQuantumSuite.create(phase=3, keypair=s1.keypair)
        assert s3.verify(b"m", s1.sign(b"m")) is True       # hybrid signatures survive the migration
