"""Hybrid signatures through the PUR update path and the EVL human-approval gate."""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from conftest import approved, iso_in, make_approval, make_message  # noqa: E402

from ocp.ethics import EAL, EVL, PUR, ConsentManager  # noqa: E402
from ocp.ethics.cascade import CascadeCircuitBreaker  # noqa: E402
from ocp.ethics.constants import EVLCode, format_timestamp  # noqa: E402
from ocp.ethics.pq_keys import HybridKeyRegistry  # noqa: E402
from ocp.ethics.pq_signing import (  # noqa: E402
    hybrid_approval_verifier, hybrid_pur_verifier, hybrid_signer,
)
from ocp.ethics.post_quantum import (  # noqa: E402
    CryptographyPQProvider, HybridSigner, PQMigrationConfig, ed25519_sign,
)
from ocp.ethics.pur import ProhibitedUsePattern  # noqa: E402


def make(phase=1):
    s = HybridSigner(PQMigrationConfig(phase=phase), CryptographyPQProvider())
    return s, s.generate_keypair()


def run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------------------------------ PUR

def pattern(version=2, issuer="did:ocp:eab", **kw):
    return ProhibitedUsePattern(pur_id="pur-001", version=version, category="t", evl_code=EVLCode.EVL_001,
                                description="d", pattern={"type": "cross_correlation"}, severity="block",
                                issued_by=issuer, **kw)


def signed_pattern(sign, version=2, issuer="did:ocp:eab"):
    e = pattern(version, issuer)
    e.signature = sign(e.signing_bytes())
    return e


class TestPurUpdates:
    def test_valid_hybrid_update_accepted(self):
        s, kp = make()
        p = PUR(verifier=hybrid_pur_verifier(s, {"did:ocp:eab": kp}))
        p.load_defaults()
        assert p.update(signed_pattern(hybrid_signer(s, kp))) is True
        assert p.version == 2

    def test_async_update_path(self):
        s, kp = make()
        p = PUR(verifier=hybrid_pur_verifier(s, {"did:ocp:eab": kp}))
        p.load_defaults()
        assert run(p.update_async(signed_pattern(hybrid_signer(s, kp)))) is True

    def test_tampered_pattern_rejected(self):
        s, kp = make()
        p = PUR(verifier=hybrid_pur_verifier(s, {"did:ocp:eab": kp}))
        p.load_defaults()
        e = signed_pattern(hybrid_signer(s, kp))
        e.description = "weakened"
        assert p.update(e) is False and p.version == 1

    def test_wrong_issuer_or_wrong_key_rejected(self):
        s, kp = make()
        _, other = make()
        p = PUR(verifier=hybrid_pur_verifier(s, {"did:ocp:eab": kp}))
        p.load_defaults()
        assert p.update(signed_pattern(hybrid_signer(s, other))) is False        # signed by a stranger
        assert p.update(signed_pattern(hybrid_signer(s, kp), issuer="did:evil")) is False  # unknown issuer

    def test_pq_half_stripped_rejected(self):
        import json
        s, kp = make()
        p = PUR(verifier=hybrid_pur_verifier(s, {"did:ocp:eab": kp}))
        p.load_defaults()
        e = signed_pattern(hybrid_signer(s, kp))
        d = json.loads(e.signature)
        d["postQuantumSignature"] = ""
        e.signature = json.dumps(d, separators=(",", ":"), sort_keys=True)
        assert p.update(e) is False

    def test_legacy_ed25519_update_follows_phase_policy(self):
        s1, kp = make(1)
        legacy = signed_pattern(lambda b: ed25519_sign(kp.classical_private_key, b).hex())
        p1 = PUR(verifier=hybrid_pur_verifier(s1, {"did:ocp:eab": kp}))
        p1.load_defaults()
        assert p1.update(legacy) is True
        s3 = HybridSigner(PQMigrationConfig(phase=3), s1.provider)
        p3 = PUR(verifier=hybrid_pur_verifier(s3, {"did:ocp:eab": kp}))
        p3.load_defaults()
        assert p3.update(legacy) is False

    def test_issuer_key_rotation_by_key_list(self):
        s, old = make()
        _, new = make()
        sign_old, sign_new = hybrid_signer(s, old), hybrid_signer(s, new)
        both = PUR(verifier=hybrid_pur_verifier(s, {"did:ocp:eab": [old, new]}))
        both.load_defaults()
        assert both.update(signed_pattern(sign_old, 2)) is True
        assert both.update(signed_pattern(sign_new, 3)) is True
        only_new = PUR(verifier=hybrid_pur_verifier(s, {"did:ocp:eab": [new]}))   # old key retired
        only_new.load_defaults()
        assert only_new.update(signed_pattern(sign_old, 2)) is False
        assert only_new.update(signed_pattern(sign_new, 2)) is True

    def test_verifier_fails_closed_on_bad_input(self):
        s, kp = make()
        v = hybrid_pur_verifier(s, {"did:ocp:eab": kp, "empty": []})
        assert v("empty", b"d", hybrid_signer(s, kp)(b"d")) is False
        assert v(None, b"d", "x") is False
        assert v("did:ocp:eab", b"d", None) is False
        assert v("did:ocp:eab", b"d", "{") is False


# ------------------------------------------------------------------------------------ approvals

def robotics_msg():
    return make_message(msg_type="task_request", ethics=None, tags=None,
                        payload={"constraints": {"required_capabilities": ["cap:robotics:control"],
                                                 "ethics": {"autonomous_execution": True}}})


def build(approval_verifier):
    pur = PUR()
    pur.load_defaults()
    return EVL(pur=pur, eal=EAL("node-t", insecure_allow_unsigned=True),
               consent_mgr=ConsentManager(verifier=lambda t: False),
               cascade_breaker=CascadeCircuitBreaker(), approval_verifier=approval_verifier)


class _Stub:
    """make_approval needs an object with .sign; the signature is replaced by the hybrid one."""
    def sign(self, data):
        return "00" * 64


def hybrid_approved(msg, sign, **overrides):
    """Attach a human_approval whose signature is the hybrid signature over the real signing bytes."""
    a = make_approval(_Stub(), msg, **overrides)
    a["signature"] = sign(EVL.approval_signing_bytes(a))
    msg["metadata"]["ethics"]["human_approval"] = a
    return msg


class TestHumanApprovals:
    def test_valid_hybrid_approval_passes(self):
        s, kp = make()
        evl = build(hybrid_approval_verifier(s, {"op-001": kp}))
        r = run(evl.validate(hybrid_approved(robotics_msg(), hybrid_signer(s, kp))))
        assert r.status == "PASS" and "autonomy_gate" in r.checks_performed

    def test_forged_and_wrong_key_rejected(self):
        s, kp = make()
        _, other = make()
        evl = build(hybrid_approval_verifier(s, {"op-001": kp}))
        r = run(evl.validate(hybrid_approved(robotics_msg(), hybrid_signer(s, other))))
        assert r.status == "REJECT" and r.code == EVLCode.EVL_008 and "signature invalid" in r.reason
        r = run(evl.validate(hybrid_approved(robotics_msg(), lambda b: "00" * 64)))
        assert r.status == "REJECT" and "signature invalid" in r.reason

    def test_tampered_approver_after_signing_rejected(self):
        s, kp = make()
        evl = build(hybrid_approval_verifier(s, {"op-001": kp, "op-002": kp}))
        msg = hybrid_approved(robotics_msg(), hybrid_signer(s, kp))
        msg["metadata"]["ethics"]["human_approval"]["approver_id"] = "op-002"
        r = run(evl.validate(msg))
        assert r.status == "REJECT" and "signature invalid" in r.reason

    def test_unknown_approver_rejected(self):
        s, kp = make()
        evl = build(hybrid_approval_verifier(s, {"someone-else": kp}))
        r = run(evl.validate(hybrid_approved(robotics_msg(), hybrid_signer(s, kp))))
        assert r.status == "REJECT"

    def test_resigning_the_same_approval_is_still_a_replay(self):
        """ML-DSA signing is randomised: the same approval signed twice has two DIFFERENT valid signatures.
        The replay cache must key on the signed bytes, not the signature string."""
        s, kp = make()
        verify = hybrid_approval_verifier(s, {"op-001": kp})
        evl = build(verify)
        sign = hybrid_signer(s, kp)
        msg = hybrid_approved(robotics_msg(), sign)
        first = dict(msg["metadata"]["ethics"]["human_approval"])
        assert run(evl.validate(msg)).status == "PASS"
        # a second signature over the very same approval content
        again = dict(first)
        again["signature"] = sign(EVL.approval_signing_bytes(first))
        assert again["signature"] != first["signature"]
        assert verify(EVL.approval_signing_bytes(again), again["signature"], "op-001") is True
        msg2 = robotics_msg()
        msg2["metadata"]["ethics"]["human_approval"] = again
        replayed = run(evl.validate(msg2))
        assert replayed.status == "REJECT" and "replay" in replayed.reason

    def test_registry_selects_the_approver_key_by_approved_at(self):
        s, old = make()
        _, new = make()
        now = datetime.now(timezone.utc)
        reg = HybridKeyRegistry("did:ocp:testnet:approvers", s)
        reg.add("k1", old, now - timedelta(days=10))
        reg.rotate("k1", "k2", new, now - timedelta(minutes=30))
        evl = build(hybrid_approval_verifier(s, {"op-001": reg}))
        # Give each approval its own approved_at. Two approvals with identical signed bytes are, correctly,
        # one approval: the second would be refused as a replay, not reach the key check. Coarse clocks
        # (Windows) can give two calls the same millisecond, so the timestamps must be explicit.
        # Both are after the rotation, so the NEW key is the one that was active.
        ok = run(evl.validate(hybrid_approved(robotics_msg(), hybrid_signer(s, new), approved_at=iso_in(minutes=-2))))
        assert ok.status == "PASS"
        # the retired key signing an approval dated after the rotation is rejected
        bad = run(evl.validate(hybrid_approved(robotics_msg(), hybrid_signer(s, old), approved_at=iso_in(minutes=-1))))
        assert bad.status == "REJECT" and "signature invalid" in bad.reason

    def test_verifier_fails_closed_on_malformed_input(self):
        s, kp = make()
        v = hybrid_approval_verifier(s, {"op-001": kp})
        sign = hybrid_signer(s, kp)
        for data in (b"not json", b"{}", b"[]", bytes([255]), b"null", b'{"approver_id":5}'):
            assert v(data, sign(data), "op-001") is False
        good = b'{"approved_at":"2026-01-01T00:00:00Z","approver_id":"op-001","message_id":"m","task_hash":"t"}'
        assert v(good, sign(good), "op-001") is True
        assert v(good, sign(good), "op-002") is False          # signed bytes name op-001
        assert v(good, None, "op-001") is False
