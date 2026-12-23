"""Hybrid signing wired into EAL and ConsentManager (quantum_testplan.md §5-6)."""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from ocp.ethics import EAL, EVL, PUR, ConsentManager, EVLMode  # noqa: E402
from ocp.ethics.constants import format_timestamp  # noqa: E402
from ocp.ethics.eal import EALIntegrityError  # noqa: E402
from ocp.ethics.evl import EVLResult  # noqa: E402
from ocp.ethics.post_quantum import (  # noqa: E402
    CryptographyPQProvider, HybridSigner, PQMigrationConfig, ed25519_sign,
)
from ocp.ethics.pq_signing import (  # noqa: E402
    decode_signature, encode_signature, hybrid_consent_verifier, hybrid_signer,
    hybrid_verifier, is_legacy_signature,
)

NODE = "did:ocp:testnet:node"


def run(coro):
    return asyncio.run(coro)


def make(phase=1, **cfg):
    s = HybridSigner(PQMigrationConfig(phase=phase, **cfg), CryptographyPQProvider())
    return s, s.generate_keypair()


R = EVLResult(status="PASS", checks_performed=["prohibited_use_scan"])


def _eal(signer_fn, verifier_fn):
    return EAL(node_id=NODE, signer=signer_fn, verifier=verifier_fn)


async def _append(eal, i):
    return await eal.log(f"msg-{i}", "knowledge_share", "a", "b", R)


class TestSignatureEncoding:
    def test_roundtrip(self):
        s, kp = make()
        sig = s.sign(kp, b"m")
        assert decode_signature(encode_signature(sig)).pq_signature == sig.pq_signature

    @pytest.mark.parametrize("bad", ["", "{", "[]", "{}", '{"type":"other"}', "null",
                                     '{"type":"OcpHybridSignature2026"}', 5, None, b"x"])
    def test_garbage_decodes_to_none(self, bad):
        assert decode_signature(bad) is None

    def test_oversized_rejected(self):
        assert decode_signature("{" + "a" * 70000) is None

    def test_bad_hex_in_hybrid_json(self):
        d = {"type": "OcpHybridSignature2026", "classicalAlgorithm": "Ed25519",
             "postQuantumAlgorithm": "ML-DSA-65", "classicalSignature": "zz", "postQuantumSignature": ""}
        assert decode_signature(json.dumps(d)) is None

    def test_legacy_detection(self):
        assert is_legacy_signature("ab" * 64)
        assert not is_legacy_signature("ab" * 63)
        assert not is_legacy_signature("zz" * 64)
        assert not is_legacy_signature(None)


class TestEalHybrid:
    def test_chain_signs_and_verifies(self):
        s, kp = make(1)
        eal = _eal(hybrid_signer(s, kp), hybrid_verifier(s, kp))

        async def go():
            for i in range(3):
                await _append(eal, i)
            return await eal.verify_chain()
        run(go())
        assert all(e.signature.startswith("{") for e in eal._chain)

    def test_tampered_entry_detected(self):
        s, kp = make(1)
        eal = _eal(hybrid_signer(s, kp), hybrid_verifier(s, kp))

        async def go():
            await _append(eal, 0)
            await _append(eal, 1)
            eal._chain[0].evl_result = "REJECT"
            await eal.verify_chain()
        with pytest.raises(EALIntegrityError):
            run(go())

    def test_stripping_pq_half_detected(self):
        s, kp = make(1)
        eal = _eal(hybrid_signer(s, kp), hybrid_verifier(s, kp))

        async def go():
            await _append(eal, 0)
            d = json.loads(eal._chain[0].signature)
            d["postQuantumSignature"] = ""
            eal._chain[0].signature = json.dumps(d)
            await eal.verify_chain()
        with pytest.raises(EALIntegrityError):
            run(go())

    def test_downgrade_to_legacy_ed25519_blocked_in_phase3(self):
        s, kp = make(3)
        legacy = ed25519_sign(kp.classical_private_key, b"data").hex()
        v = hybrid_verifier(s, kp)
        assert v(b"data", legacy) is False

    def test_legacy_accepted_before_phase3_rejected_when_forced_off(self):
        s, kp = make(1)
        legacy = ed25519_sign(kp.classical_private_key, b"data").hex()
        assert hybrid_verifier(s, kp)(b"data", legacy) is True
        assert hybrid_verifier(s, kp, accept_legacy_ed25519=False)(b"data", legacy) is False
        assert hybrid_verifier(s, kp)(b"other", legacy) is False

    def test_mixed_legacy_then_hybrid_chain_verifies(self):
        s, kp = make(1)
        state = {"legacy": True}
        hyb = hybrid_signer(s, kp)

        def signer(data):
            return ed25519_sign(kp.classical_private_key, data).hex() if state["legacy"] else hyb(data)
        eal = _eal(signer, hybrid_verifier(s, kp))

        async def go():
            await _append(eal, 0)
            await _append(eal, 1)
            state["legacy"] = False
            await _append(eal, 2)
            await _append(eal, 3)
            await eal.verify_chain()
        run(go())
        assert [e.signature.startswith("{") for e in eal._chain] == [False, False, True, True]

    def test_mixed_chain_fails_after_phase3_cutover(self):
        s1, kp = make(1)
        legacy = ed25519_sign(kp.classical_private_key, b"x").hex()
        s3 = HybridSigner(PQMigrationConfig(phase=3), s1.provider)
        assert hybrid_verifier(s3, kp)(b"x", legacy) is False

    def test_wrong_key_rejected(self):
        s, kp = make(1)
        _, other = make(1)
        sign = hybrid_signer(s, kp)
        assert hybrid_verifier(s, other)(b"d", sign(b"d")) is False

    def test_verifier_never_raises_on_garbage(self):
        s, kp = make(1)
        v = hybrid_verifier(s, kp)
        for bad in ["", "{", "not hex", "ab" * 64, "{}", None, 5, "{" + "x" * 100000]:
            assert v(b"d", bad) is False

    def test_signer_requires_private_material(self):
        s, kp = make(1)
        with pytest.raises(ValueError):
            hybrid_signer(s, kp.public_only())

    def test_verifier_does_not_need_private_keys(self):
        s, kp = make(1)
        sig = hybrid_signer(s, kp)(b"d")
        assert hybrid_verifier(s, kp.public_only())(b"d", sig) is True


class TestConsentHybrid:
    def _mgr(self, s, kp, **kw):
        return ConsentManager(verifier=hybrid_consent_verifier(s, kp, **kw))

    def _issue(self, mgr, s, kp, **over):
        args = dict(scope="healthcare", basis="irb_approval", reference="IRB-1",
                    expires_at=format_timestamp(datetime.now(timezone.utc) + timedelta(days=30)),
                    issuer="did:ocp:testnet:irb", audience="did:ocp:testnet:receiver",
                    signer=hybrid_signer(s, kp))
        args.update(over)
        return mgr.issue(**args)

    def test_issue_and_verify(self):
        s, kp = make(1)
        mgr = self._mgr(s, kp)
        tok = self._issue(mgr, s, kp)
        assert tok.signature.startswith("{")
        assert hybrid_consent_verifier(s, kp)(tok) is True

    def test_tampered_scope_rejected(self):
        s, kp = make(1)
        tok = self._issue(self._mgr(s, kp), s, kp)
        tok.scope = "finance"
        assert hybrid_consent_verifier(s, kp)(tok) is False

    def test_legacy_token_accepted_then_rejected_in_phase3(self):
        s1, kp = make(1)
        mgr = self._mgr(s1, kp)
        tok = self._issue(mgr, s1, kp,
                          signer=lambda b: ed25519_sign(kp.classical_private_key, b).hex())
        assert hybrid_consent_verifier(s1, kp)(tok) is True
        s3 = HybridSigner(PQMigrationConfig(phase=3), s1.provider)
        assert hybrid_consent_verifier(s3, kp)(tok) is False

    def test_evl_end_to_end_with_hybrid(self):
        s, kp = make(1)
        pur = PUR()
        pur.load_defaults()
        eal = _eal(hybrid_signer(s, kp), hybrid_verifier(s, kp))
        mgr = self._mgr(s, kp)
        evl = EVL(pur=pur, eal=eal, consent_mgr=mgr, mode=EVLMode.standard())
        receiver = "did:ocp:testnet:receiver"

        def msg(mid, tags, tokens=None):
            return {"message_id": mid, "message_type": "knowledge_share",
                    "sender": {"agent_id": "did:ocp:testnet:sender"},
                    "receiver": {"agent_id": receiver},
                    "payload": {"knowledge_type": "insight", "insight": "..."},
                    "metadata": {"tags": tags, "ethics": {"consent_tokens": tokens or []}}}

        async def go():
            ok = await evl.validate(msg("m1", ["weather"]))
            no = await evl.validate(msg("m2", ["healthcare"]))
            tok = self._issue(mgr, s, kp, audience=receiver).to_dict()
            yes = await evl.validate(msg("m3", ["healthcare"], [tok]))
            await eal.verify_chain()
            return ok, no, yes
        ok, no, yes = run(go())
        assert str(ok.status) == str(yes.status)
        assert str(no.status) != str(yes.status)
