"""Hybrid Verifiable Credential proofs (quantum_testplan.md §5-6)."""
import json
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from ocp.ethics.post_quantum import (  # noqa: E402
    CryptographyPQProvider, HybridSigner, PQAlgorithm, PQMigrationConfig,
    base58btc_decode, base58btc_encode,
)
from ocp.ethics.verifiable_credentials import (  # noqa: E402
    CRYPTOSUITE, OCPCredentialTypes, VerifiableCredential, _b64u, _b64u_dec,
    hybrid_cryptosuite, sign_credential, sign_credential_hybrid, to_jwt, to_jwt_hybrid,
    verify_credential, verify_credential_hybrid, verify_jwt, verify_jwt_hybrid,
)

VM = "did:ocp:testnet:issuer#hybrid-key-1"


def make(phase=1, **kw):
    s = HybridSigner(PQMigrationConfig(phase=phase, **kw), CryptographyPQProvider())
    return s, s.generate_keypair()


def vc():
    return OCPCredentialTypes.ethical_compliance("did:ocp:testnet:agent", "did:ocp:testnet:issuer")


class TestEmbeddedProof:
    def test_roundtrip_public_only(self):
        s, kp = make()
        doc = sign_credential_hybrid(vc(), s, kp, VM)
        assert doc["proof"]["cryptosuite"] == hybrid_cryptosuite(PQAlgorithm.ML_DSA_65)
        assert verify_credential_hybrid(doc, s, kp.public_only(), VM) == (True, None)

    def test_tampered_claim_rejected(self):
        s, kp = make()
        doc = sign_credential_hybrid(vc(), s, kp, VM)
        doc["credentialSubject"]["level"] = "forged"
        ok, why = verify_credential_hybrid(doc, s, kp)
        assert not ok and "signature invalid" in why

    def test_tampered_proof_options_rejected(self):
        s, kp = make()
        doc = sign_credential_hybrid(vc(), s, kp, VM)
        doc["proof"]["created"] = "2000-01-01T00:00:00+00:00"
        assert not verify_credential_hybrid(doc, s, kp)[0]

    def test_pq_half_stripped_rejected(self):
        s, kp = make()
        doc = sign_credential_hybrid(vc(), s, kp, VM)
        del doc["proof"]["postQuantumProofValue"]
        assert not verify_credential_hybrid(doc, s, kp)[0]

    def test_classical_half_corrupted_rejected(self):
        s, kp = make()
        doc = sign_credential_hybrid(vc(), s, kp, VM)
        sig = bytearray(base58btc_decode(doc["proof"]["proofValue"][1:]))
        sig[0] ^= 1
        doc["proof"]["proofValue"] = "z" + base58btc_encode(bytes(sig))
        assert not verify_credential_hybrid(doc, s, kp)[0]

    def test_cryptosuite_relabelled_to_legacy_rejected(self):
        """A hybrid proof relabelled as the legacy suite must not verify."""
        s, kp = make()
        doc = sign_credential_hybrid(vc(), s, kp, VM)
        doc["proof"]["cryptosuite"] = CRYPTOSUITE
        assert not verify_credential_hybrid(doc, s, kp)[0]

    def test_legacy_proof_accepted_before_phase3_only(self):
        s1, kp = make(1)
        legacy = sign_credential(vc(), kp.classical_private_key, VM)
        assert verify_credential_hybrid(legacy, s1, kp.public_only(), VM)[0]
        s3 = HybridSigner(PQMigrationConfig(phase=3), s1.provider)
        ok, why = verify_credential_hybrid(legacy, s3, kp.public_only(), VM)
        assert not ok and "legacy" in why
        assert not verify_credential_hybrid(legacy, s1, kp, accept_legacy_ed25519=False)[0]

    def test_wrong_issuer_key_rejected(self):
        s, kp = make()
        _, other = make()
        doc = sign_credential_hybrid(vc(), s, kp, VM)
        assert not verify_credential_hybrid(doc, s, other)[0]

    def test_verification_method_mismatch_rejected(self):
        s, kp = make()
        doc = sign_credential_hybrid(vc(), s, kp, VM)
        assert not verify_credential_hybrid(doc, s, kp, "did:other#k")[0]

    def test_expired_rejected(self):
        s, kp = make()
        v = vc()
        v.expiration_date = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        doc = sign_credential_hybrid(v, s, kp, VM)
        later = datetime.now(timezone.utc) + timedelta(days=2)
        ok, why = verify_credential_hybrid(doc, s, kp, now=later)
        assert not ok and "expired" in why

    def test_phase3_with_classical_only_hybrid_suite_rejected(self):
        s, kp = make(3)
        doc = sign_credential_hybrid(vc(), s, kp, VM)
        doc["proof"]["postQuantumProofValue"] = ""
        assert not verify_credential_hybrid(doc, s, kp)[0]

    def test_other_pq_level_rejected(self):
        s65, kp65 = make(1)
        s44 = HybridSigner(PQMigrationConfig(phase=1, signing_algorithm=PQAlgorithm.ML_DSA_44),
                           CryptographyPQProvider())
        doc = sign_credential_hybrid(vc(), s65, kp65, VM)
        assert not verify_credential_hybrid(doc, s44, kp65)[0]

    @pytest.mark.parametrize("bad", [None, [], "x", {}, {"proof": None}, {"proof": {}},
                                     {"proof": {"cryptosuite": "ocp-jcs-ed25519-ml-dsa-65-2026"}},
                                     {"proof": {"cryptosuite": "ocp-jcs-ed25519-ml-dsa-65-2026",
                                                "type": "DataIntegrityProof",
                                                "proofPurpose": "assertionMethod",
                                                "proofValue": "z0OIl"}}])
    def test_garbage_never_raises(self, bad):
        s, kp = make()
        assert verify_credential_hybrid(bad, s, kp)[0] is False


class TestJwt:
    def test_roundtrip(self):
        s, kp = make()
        tok = to_jwt_hybrid(vc(), s, kp, "k1")
        ok, why, claims = verify_jwt_hybrid(tok, s, kp.public_only())
        assert ok, why
        assert claims["iss"] == "did:ocp:testnet:issuer"
        assert json.loads(_b64u_dec(tok.split(".")[0]))["alg"] == "EdDSA+ML-DSA-65"

    def test_payload_tamper_rejected(self):
        s, kp = make()
        h, p, sig = to_jwt_hybrid(vc(), s, kp, "k1").split(".")
        claims = json.loads(_b64u_dec(p))
        claims["sub"] = "did:ocp:testnet:evil"
        forged = ".".join([h, _b64u(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()), sig])
        assert not verify_jwt_hybrid(forged, s, kp)[0]

    def test_signature_truncated_to_classical_rejected(self):
        s, kp = make()
        h, p, sig = to_jwt_hybrid(vc(), s, kp, "k1").split(".")
        short = _b64u(_b64u_dec(sig)[:64])
        assert not verify_jwt_hybrid(f"{h}.{p}.{short}", s, kp)[0]

    def test_pq_part_bitflip_rejected(self):
        s, kp = make()
        h, p, sig = to_jwt_hybrid(vc(), s, kp, "k1").split(".")
        raw = bytearray(_b64u_dec(sig))
        raw[100] ^= 1
        assert not verify_jwt_hybrid(f"{h}.{p}.{_b64u(bytes(raw))}", s, kp)[0]

    def test_alg_swap_to_eddsa_does_not_bypass_pq(self):
        """Re-labelling a hybrid token as plain EdDSA must fail (signature covers the header)."""
        s, kp = make(1)
        h, p, sig = to_jwt_hybrid(vc(), s, kp, "k1").split(".")
        hdr = json.loads(_b64u_dec(h))
        hdr["alg"] = "EdDSA"
        h2 = _b64u(json.dumps(hdr, sort_keys=True, separators=(",", ":")).encode())
        assert not verify_jwt_hybrid(f"{h2}.{p}.{sig}", s, kp)[0]

    def test_legacy_jwt_phase_policy(self):
        s1, kp = make(1)
        legacy = to_jwt(vc(), kp.classical_private_key, "k1")
        assert verify_jwt_hybrid(legacy, s1, kp.public_only())[0]
        s3 = HybridSigner(PQMigrationConfig(phase=3), s1.provider)
        ok, why, _ = verify_jwt_hybrid(legacy, s3, kp.public_only())
        assert not ok and "legacy" in why

    def test_exp_required_and_enforced(self):
        s, kp = make()
        v = vc()
        v.expiration_date = ""
        tok = to_jwt_hybrid(v, s, kp, "k1")
        assert verify_jwt_hybrid(tok, s, kp)[1] == "missing exp"
        assert verify_jwt_hybrid(tok, s, kp, require_exp=False)[0]
        tok2 = to_jwt_hybrid(vc(), s, kp, "k1")
        later = datetime.now(timezone.utc) + timedelta(days=4000)
        assert verify_jwt_hybrid(tok2, s, kp, now=later)[1] == "credential expired"

    @pytest.mark.parametrize("bad", ["", "a.b", "a.b.c.d", "...", "e30.e30.AAAA"])
    def test_garbage_never_raises(self, bad):
        s, kp = make()
        assert verify_jwt_hybrid(bad, s, kp)[0] is False

    def test_existing_verify_jwt_unchanged(self):
        s, kp = make()
        tok = to_jwt(vc(), kp.classical_private_key, "k1")
        assert verify_jwt(tok, kp.classical_public_key)[0]
        assert verify_credential(sign_credential(vc(), kp.classical_private_key, VM),
                                 kp.classical_public_key)[0]
