"""Hybrid key registry: distribution, rotation, revocation (sdk/python/ocp/ethics/pq_keys.py)."""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from ocp.ethics import EAL, ConsentManager  # noqa: E402
from ocp.ethics.constants import format_timestamp  # noqa: E402
from ocp.ethics.eal import EALIntegrityError  # noqa: E402
from ocp.ethics.evl import EVLResult  # noqa: E402
from ocp.ethics.pq_keys import MAX_ACTIVE_CANDIDATES, HybridKeyRegistry  # noqa: E402
from ocp.ethics.pq_signing import hybrid_signer  # noqa: E402
from ocp.ethics.post_quantum import (  # noqa: E402
    CryptographyPQProvider, HybridSigner, PQAlgorithm, PQMigrationConfig,
)

DID = "did:ocp:testnet:issuer"
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def hrs(n):
    return T0 + timedelta(hours=n)


def entry(t):
    """Stand-in for EAL signing bytes: canonical JSON carrying a signed timestamp."""
    return json.dumps({"timestamp": format_timestamp(t), "x": 1}, sort_keys=True, separators=(",", ":")).encode()


@pytest.fixture(scope="module")
def signer():
    return HybridSigner(PQMigrationConfig(phase=1), CryptographyPQProvider())


@pytest.fixture()
def reg(signer):
    return HybridKeyRegistry(DID, signer)


def keys(signer, n):
    return [signer.generate_keypair() for _ in range(n)]


class TestLifecycle:
    def test_active_window(self, signer, reg):
        k, = keys(signer, 1)
        reg.add("k1", k, hrs(0), hrs(10))
        sig = hybrid_signer(signer, k)(entry(hrs(5)))
        assert reg.verify(entry(hrs(5)), sig, hrs(5)) == (True, "k1")
        assert reg.verify(entry(hrs(5)), sig, hrs(-1))[0] is False      # before valid_from
        assert reg.verify(entry(hrs(5)), sig, hrs(10))[0] is False      # valid_until is exclusive
        assert reg.verify(entry(hrs(5)), sig, hrs(0))[0] is True        # valid_from is inclusive

    def test_rotation_keeps_old_records_valid(self, signer, reg):
        old, new = keys(signer, 2)
        reg.add("k1", old, hrs(0))
        reg.rotate("k1", "k2", new, hrs(10))
        sign_old, sign_new = hybrid_signer(signer, old), hybrid_signer(signer, new)
        assert reg.verify(entry(hrs(5)), sign_old(entry(hrs(5))), hrs(5)) == (True, "k1")
        assert reg.verify(entry(hrs(11)), sign_new(entry(hrs(11))), hrs(11)) == (True, "k2")
        # the old key can no longer sign for times after the rotation
        assert reg.verify(entry(hrs(11)), sign_old(entry(hrs(11))), hrs(11))[0] is False
        # and the new key cannot claim a time before it existed
        assert reg.verify(entry(hrs(5)), sign_new(entry(hrs(5))), hrs(5))[0] is False

    def test_rotation_grace_window_accepts_both(self, signer, reg):
        old, new = keys(signer, 2)
        reg.add("k1", old, hrs(0))
        reg.rotate("k1", "k2", new, hrs(10), grace=timedelta(hours=2))
        assert {r.key_id for r in reg.active_keys(hrs(11))} == {"k1", "k2"}
        assert {r.key_id for r in reg.active_keys(hrs(12))} == {"k2"}
        assert reg.verify(entry(hrs(11)), hybrid_signer(signer, old)(entry(hrs(11))), hrs(11)) == (True, "k1")

    def test_revocation_rejects_from_the_revocation_time(self, signer, reg):
        k, = keys(signer, 1)
        reg.add("k1", k, hrs(0))
        reg.revoke("k1", hrs(10), reason="decommissioned")
        sign = hybrid_signer(signer, k)
        assert reg.verify(entry(hrs(9)), sign(entry(hrs(9))), hrs(9))[0] is True      # earlier history stays valid
        assert reg.verify(entry(hrs(10)), sign(entry(hrs(10))), hrs(10))[0] is False

    def test_compromised_key_rejected_for_all_times_by_default(self, signer, reg):
        k, = keys(signer, 1)
        reg.add("k1", k, hrs(0))
        reg.revoke("k1", hrs(10), compromised=True, reason="leaked")
        sig = hybrid_signer(signer, k)(entry(hrs(5)))
        assert reg.verify(entry(hrs(5)), sig, hrs(5))[0] is False                      # a thief can back-date
        assert reg.verify(entry(hrs(5)), sig, hrs(5), allow_compromised_history=True)[0] is True
        assert reg.verify(entry(hrs(11)), sig, hrs(11), allow_compromised_history=True)[0] is False

    def test_no_active_key_means_failure(self, signer, reg):
        k, = keys(signer, 1)
        assert reg.verify(entry(hrs(1)), hybrid_signer(signer, k)(entry(hrs(1))), hrs(1)) == (False, None)

    def test_signature_by_unregistered_key_rejected(self, signer, reg):
        known, stranger = keys(signer, 2)
        reg.add("k1", known, hrs(0))
        assert reg.verify(entry(hrs(1)), hybrid_signer(signer, stranger)(entry(hrs(1))), hrs(1))[0] is False

    def test_signed_at_field_cannot_select_a_key(self, signer, reg):
        """`signedAt` is unsigned; back-dating it must not resurrect a revoked key."""
        k, = keys(signer, 1)
        reg.add("k1", k, hrs(0))
        reg.revoke("k1", hrs(10))
        sig = json.loads(hybrid_signer(signer, k)(entry(hrs(11))))
        sig["signedAt"] = format_timestamp(hrs(1))
        forged = json.dumps(sig, separators=(",", ":"), sort_keys=True)
        assert reg.verify(entry(hrs(11)), forged, hrs(11))[0] is False

    def test_overlap_cap(self, signer, reg):
        ks = keys(signer, MAX_ACTIVE_CANDIDATES + 1)
        for i, k in enumerate(ks):
            reg.add(f"k{i}", k, hrs(0))
        assert reg.verify(entry(hrs(1)), hybrid_signer(signer, ks[0])(entry(hrs(1))), hrs(1))[0] is False


class TestValidation:
    def test_rejects_bad_registrations(self, signer, reg):
        a, b = keys(signer, 2)
        reg.add("k1", a, hrs(0))
        with pytest.raises(ValueError):
            reg.add("k1", b, hrs(0))                                   # duplicate id
        with pytest.raises(ValueError):
            reg.add("k2", a, hrs(0))                                   # same public keys under a new id
        with pytest.raises(ValueError):
            reg.add("bad#id", b, hrs(0))
        with pytest.raises(ValueError):
            reg.add("", b, hrs(0))
        with pytest.raises(ValueError):
            reg.add("k3", b, hrs(5), hrs(5))                           # empty window
        with pytest.raises(ValueError):
            reg.add("k3", b, datetime(2026, 1, 1))                     # naive datetime
        wrong = HybridSigner(PQMigrationConfig(signing_algorithm=PQAlgorithm.ML_DSA_44), CryptographyPQProvider())
        with pytest.raises(ValueError):
            reg.add("k4", wrong.generate_keypair(), hrs(0))            # algorithm mismatch

    def test_rotate_and_revoke_guards(self, signer, reg):
        a, b, c = keys(signer, 3)
        reg.add("k1", a, hrs(0))
        with pytest.raises(KeyError):
            reg.rotate("nope", "k2", b, hrs(1))
        with pytest.raises(ValueError):
            reg.rotate("k1", "k2", b, hrs(-5))                         # before the old key existed
        reg.revoke("k1", hrs(10))
        with pytest.raises(ValueError):
            reg.rotate("k1", "k2", b, hrs(11))                         # cannot rotate a revoked key
        with pytest.raises(ValueError):
            reg.revoke("k1", hrs(12))                                  # already revoked
        with pytest.raises(KeyError):
            reg.revoke("missing", hrs(1))

    def test_stores_public_material_only(self, signer, reg):
        k, = keys(signer, 1)
        rec = reg.add("k1", k, hrs(0))
        assert rec.public.classical_private_key == b"" and rec.public.pq_private_key == b""

    @pytest.mark.parametrize("bad_at", [None, "garbage", 5, datetime(2026, 1, 1)])
    def test_verify_never_raises_on_bad_time(self, signer, reg, bad_at):
        k, = keys(signer, 1)
        reg.add("k1", k, hrs(0))
        assert reg.verify(b"d", hybrid_signer(signer, k)(b"d"), bad_at)[0] is False

    def test_verify_never_raises_on_bad_signature(self, signer, reg):
        k, = keys(signer, 1)
        reg.add("k1", k, hrs(0))
        for bad in ("", "{", None, 5, "ab" * 64, "{" + "x" * 70000):
            assert reg.verify(b"d", bad, hrs(1))[0] is False


class TestEalIntegration:
    def test_chain_survives_rotation(self, signer, reg, monkeypatch):
        old, new = keys(signer, 2)
        reg.add("k1", old, hrs(0))
        reg.rotate("k1", "k2", new, hrs(10))
        clock = {"t": hrs(1)}
        monkeypatch.setattr("ocp.ethics.eal.utc_now_timestamp", lambda: format_timestamp(clock["t"]))
        sign_old, sign_new = hybrid_signer(signer, old), hybrid_signer(signer, new)

        def sign(data):  # the node signs with whichever key is current at its clock
            return (sign_old if clock["t"] < hrs(10) else sign_new)(data)
        eal = EAL(node_id="did:ocp:testnet:n", signer=sign, verifier=reg.eal_verifier())
        R = EVLResult(status="PASS", checks_performed=["a"])

        async def go():
            for i, h in enumerate([1, 2, 9, 11, 12]):
                clock["t"] = hrs(h)
                await eal.log(f"m{i}", "knowledge_share", "a", "b", R)
            return await eal.verify_chain()
        asyncio.run(go())
        assert [e.signature is not None for e in eal._chain] == [True] * 5

    def test_entry_signed_by_revoked_key_after_revocation_is_detected(self, signer, reg, monkeypatch):
        k, = keys(signer, 1)
        reg.add("k1", k, hrs(0))
        reg.revoke("k1", hrs(10))
        clock = {"t": hrs(11)}
        monkeypatch.setattr("ocp.ethics.eal.utc_now_timestamp", lambda: format_timestamp(clock["t"]))
        eal = EAL(node_id="did:ocp:testnet:n", signer=hybrid_signer(signer, k), verifier=reg.eal_verifier())

        async def go():
            await eal.log("m", "knowledge_share", "a", "b", EVLResult(status="PASS", checks_performed=["a"]))
            await eal.verify_chain()
        with pytest.raises(EALIntegrityError):
            asyncio.run(go())

    def test_eal_verifier_fails_closed_on_non_json_or_missing_timestamp(self, signer, reg):
        k, = keys(signer, 1)
        reg.add("k1", k, hrs(0))
        sign, verify = hybrid_signer(signer, k), reg.eal_verifier()
        for data in (b"not json", b"{}", b'{"timestamp":"nope"}', b'{"timestamp":5}', b"\xff\xfe"):
            assert verify(data, sign(data)) is False


class TestConsentIntegration:
    def _token(self, mgr, signer_fn, issued_at):
        return mgr.issue(scope="healthcare", basis="irb_approval", reference="r",
                         expires_at=format_timestamp(datetime.now(timezone.utc) + timedelta(days=30)),
                         issuer=DID, signer=signer_fn, issued_at=format_timestamp(issued_at))

    def test_token_uses_its_issued_at_to_pick_the_key(self, signer, reg):
        old, new = keys(signer, 2)
        t_old, t_new = datetime.now(timezone.utc) - timedelta(hours=5), datetime.now(timezone.utc) - timedelta(hours=1)
        reg.add("k1", old, t_old - timedelta(hours=1))
        reg.rotate("k1", "k2", new, t_new - timedelta(hours=1))
        verify = reg.consent_verifier()
        mgr = ConsentManager(verifier=verify)
        assert verify(self._token(mgr, hybrid_signer(signer, old), t_old)) is True
        assert verify(self._token(mgr, hybrid_signer(signer, new), t_new)) is True
        # a token issued after the rotation but signed by the retired key is rejected
        assert verify(self._token(mgr, hybrid_signer(signer, old), t_new)) is False

    def test_garbage_token_rejected(self, signer, reg):
        k, = keys(signer, 1)
        reg.add("k1", k, hrs(0))
        verify = reg.consent_verifier()

        class Bad:
            issued_at = "not a time"
            signature = "x"

            def signing_bytes(self):
                return b"x"
        assert verify(Bad()) is False
        assert verify(object()) is False


class TestDidDocument:
    def _populated(self, signer, reg):
        a, b, c = keys(signer, 3)
        reg.add("k1", a, hrs(0))
        reg.rotate("k1", "k2", b, hrs(10), grace=timedelta(hours=1))
        reg.add("k3", c, hrs(0))
        reg.revoke("k3", hrs(20), compromised=True, reason="leaked")
        return a, b, c

    def test_document_shape_and_assertion_methods(self, signer, reg):
        self._populated(signer, reg)
        doc = reg.to_did_document(now=hrs(15))
        assert doc["id"] == DID
        assert {v["id"] for v in doc["verificationMethod"]} == {f"{DID}#k1", f"{DID}#k2", f"{DID}#k3"}
        assert doc["assertionMethod"] == [f"{DID}#k2"]              # k1 expired; k3 is compromised, so it is never an assertion method
        k3 = next(v for v in doc["verificationMethod"] if v["id"].endswith("#k3"))
        assert k3["revoked"] and k3["compromised"] is True and k3["revocationReason"] == "leaked"

    def test_document_contains_no_secret_material(self, signer, reg):
        a, b, c = self._populated(signer, reg)
        blob = json.dumps(reg.to_did_document())
        for k in (a, b, c):
            assert k.classical_private_key.hex() not in blob and k.pq_private_key.hex() not in blob

    def test_round_trip_preserves_behaviour(self, signer, reg):
        a, b, c = self._populated(signer, reg)
        rebuilt = HybridKeyRegistry.from_did_document(json.loads(json.dumps(reg.to_did_document())), signer)
        assert [(r.key_id, r.valid_from, r.valid_until, r.revoked_at, r.compromised) for r in rebuilt.records()] == \
               [(r.key_id, r.valid_from, r.valid_until, r.revoked_at, r.compromised) for r in reg.records()]
        sig = hybrid_signer(signer, a)(entry(hrs(5)))
        assert rebuilt.verify(entry(hrs(5)), sig, hrs(5)) == (True, "k1")
        csig = hybrid_signer(signer, c)(entry(hrs(5)))
        assert rebuilt.verify(entry(hrs(5)), csig, hrs(5))[0] is False   # compromise flag survived

    @pytest.mark.parametrize("mutate", [
        lambda d: d.update(id=5),
        lambda d: d["verificationMethod"][0].update(type="Other"),
        lambda d: d["verificationMethod"][0].update(controller="did:evil"),
        lambda d: d["verificationMethod"][0].update(id="did:evil#k1"),
        lambda d: d["verificationMethod"][0].update(postQuantumAlgorithm="ML-DSA-44"),
        lambda d: d["verificationMethod"][0].update(classicalPublicKeyMultibase="zzz!"),
        lambda d: d["verificationMethod"][0].update(postQuantumPublicKeyMultibase="z1"),
        lambda d: d["verificationMethod"][0].pop("created"),
    ])
    def test_malformed_documents_are_rejected(self, signer, reg, mutate):
        a, = keys(signer, 1)
        reg.add("k1", a, hrs(0))
        doc = json.loads(json.dumps(reg.to_did_document()))
        mutate(doc)
        with pytest.raises((ValueError, KeyError, TypeError)):
            HybridKeyRegistry.from_did_document(doc, signer)

    def test_not_a_dict(self, signer):
        for bad in (None, [], "x"):
            with pytest.raises(ValueError):
                HybridKeyRegistry.from_did_document(bad, signer)
