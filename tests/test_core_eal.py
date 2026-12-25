"""EAL integrity tests: signatures, tamper/truncation detection, concurrency, persistence."""
import asyncio

import pytest

from ocp.ethics.eal import EAL, EALEntry, InMemoryEALStorage, GENESIS_HASH
from ocp.ethics.evl import EVLResult
from ocp.ethics.exceptions import EALIntegrityError

R = EVLResult(status="PASS", checks_performed=["prohibited_use_scan"], warnings=["w1"])


def make_eal(keys=None, storage=None):
    if keys:
        return EAL("node-1", signer=keys.sign, verifier=keys.verify, storage=storage)
    return EAL("node-1", storage=storage, insecure_allow_unsigned=True)


async def fill(eal, n=3):
    for i in range(n):
        await eal.log(f"msg-{i}", "knowledge_share", "a", "b", R)


@pytest.mark.asyncio
async def test_clean_chain_verifies_signed(keys):
    eal = make_eal(keys)
    await fill(eal)
    assert await eal.verify_chain() is True
    assert eal.last_entry.signature
    assert eal._chain[0].prev_hash == GENESIS_HASH


@pytest.mark.asyncio
async def test_timestamp_format_is_canonical():
    eal = make_eal()
    e = await eal.log("m", "t", "a", "b", R)
    import re
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", e.timestamp)


@pytest.mark.asyncio
async def test_tampered_last_entry_detected():
    eal = make_eal()
    await fill(eal)
    eal._chain[-1].evl_result = "REJECT"   # last entry has no successor: only the head check sees it
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain()


@pytest.mark.asyncio
async def test_tampered_middle_entry_detected():
    eal = make_eal()
    await fill(eal)
    eal._chain[1].sender = "mallory"
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain()


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [{}, [], "", 0, "head", ["head"]])
async def test_verify_chain_rejects_explicit_empty_or_malformed_anchor(bad):
    """An explicitly empty anchor must not silently fall back to the tracked anchor."""
    eal = make_eal()
    await fill(eal, 2)
    with pytest.raises(ValueError):
        await eal.verify_chain(anchor=bad)
    assert await eal.verify_chain() is True          # None => tracked anchor
    assert await eal.verify_chain(anchor=eal.anchor()) is True


@pytest.mark.asyncio
async def test_verify_chain_explicit_anchor_is_enforced():
    eal = make_eal()
    await fill(eal, 3)
    good = eal.anchor()
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain(anchor={"head": "f" * 64, "length": 3})
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain(anchor={"head": good["head"], "length": 4})
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain(anchor={"head": good["head"]})        # malformed (no length)
    assert await eal.verify_chain(anchor=good) is True


@pytest.mark.asyncio
async def test_truncated_tail_detected():
    eal = make_eal()
    await fill(eal, 4)
    pinned = eal.anchor()
    del eal._chain[-1]
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain()
    # even if the attacker also rewrites the internal head, the pinned anchor catches it
    eal._last_hash = eal._chain[-1].compute_hash()
    eal._anchor = {"head": eal._last_hash, "length": len(eal._chain)}
    assert await eal.verify_chain() is True            # internally consistent...
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain(anchor=pinned)          # ...but not against the pinned anchor


@pytest.mark.asyncio
async def test_forged_signature_detected(keys):
    eal = make_eal(keys)
    await fill(eal)
    other = type(keys)()
    eal._chain[1].signature = other.sign(eal._chain[1].signing_bytes())
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain()


@pytest.mark.asyncio
async def test_stripped_signature_detected(keys):
    eal = make_eal(keys)
    await fill(eal)
    eal._chain[0].signature = None
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain()


@pytest.mark.asyncio
async def test_signature_is_covered_by_chain_hash(keys):
    """Without a verifier, swapping a signature must still break the hash chain."""
    eal = EAL("node-1", signer=keys.sign)  # no verifier
    await fill(eal)
    eal._chain[0].signature = "00" * 64
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain()


@pytest.mark.asyncio
async def test_concurrent_log_produces_valid_chain(keys):
    class SlowSigner:
        async def __call__(self, data):
            await asyncio.sleep(0.001)
            return keys.sign(data)
    eal = EAL("node-1", signer=SlowSigner(), verifier=keys.verify)
    entries = await asyncio.gather(*[
        eal.log(f"msg-{i}", "t", "a", "b", R) for i in range(40)])
    assert eal.length == 40
    assert await eal.verify_chain() is True
    assert len({e.prev_hash for e in entries}) == 40   # no forks
    hashes = [e.compute_hash() for e in eal._chain]
    assert [e.prev_hash for e in eal._chain][1:] == hashes[:-1]


@pytest.mark.asyncio
async def test_extra_fields_cannot_override_reserved():
    eal = make_eal()
    for bad in ("eal_id", "timestamp", "signature", "prev_hash", "node_id", "evl_result_x", "bogus"):
        with pytest.raises(ValueError):
            await eal.log("m", "t", "a", "b", R, **{bad: "x"})
    e = await eal.log("m", "t", "a", "b", R, power_dynamics_flag=True, cascade_event={"n": 1})
    assert e.power_dynamics_flag is True and eal.length == 1


@pytest.mark.asyncio
async def test_lists_are_copied():
    r = EVLResult(status="PASS", checks_performed=["a"], warnings=["w"])
    eal = make_eal()
    e = await eal.log("m", "t", "a", "b", r)
    r.checks_performed.append("evil")
    r.warnings.append("evil")
    assert e.evl_checks_performed == ["a"] and e.warnings == ["w"]
    assert await eal.verify_chain() is True


@pytest.mark.asyncio
async def test_float_in_extra_field_rejected_and_log_unchanged():
    eal = make_eal()
    with pytest.raises(ValueError):
        await eal.log("m", "t", "a", "b", R, cascade_event={"ratio": 0.5})
    assert eal.length == 0


@pytest.mark.asyncio
async def test_resume_from_storage_instead_of_genesis(keys):
    store = InMemoryEALStorage()
    eal1 = make_eal(keys, store)
    await fill(eal1, 3)
    head = eal1.last_entry.compute_hash()

    eal2 = make_eal(keys, store)              # "restart"
    e = await eal2.log("after-restart", "t", "a", "b", R)
    assert e.prev_hash == head                # not genesis
    assert eal2.length == 4
    assert await eal2.verify_chain() is True


@pytest.mark.asyncio
async def test_storage_tail_truncation_detected_on_load(keys):
    store = InMemoryEALStorage()
    eal1 = make_eal(keys, store)
    await fill(eal1, 3)
    store.entries.pop()                        # attacker deletes the last stored entry
    eal2 = make_eal(keys, store)
    with pytest.raises(EALIntegrityError):
        await eal2.load()


@pytest.mark.asyncio
async def test_storage_last_entry_tamper_detected_on_load(keys):
    store = InMemoryEALStorage()
    eal1 = make_eal(keys, store)
    await fill(eal1, 3)
    store.entries[-1]["evl_result"] = "REJECT"
    eal2 = make_eal(keys, store)
    with pytest.raises(EALIntegrityError):
        await eal2.load()


@pytest.mark.asyncio
async def test_failed_storage_append_does_not_advance_head():
    class Broken(InMemoryEALStorage):
        async def append(self, entry):
            raise RuntimeError("disk full")
    eal = make_eal(storage=Broken())
    with pytest.raises(RuntimeError):
        await eal.log("m", "t", "a", "b", R)
    assert eal.length == 0 and eal._last_hash == GENESIS_HASH


@pytest.mark.asyncio
async def test_query_returns_copies_and_filters():
    eal = make_eal()
    await eal.log("m1", "t", "alice", "b", R)
    await eal.log("m2", "t", "bob", "b", R)
    res = await eal.query(sender="alice")
    assert [e.message_id for e in res] == ["m1"]
    res[0].sender = "evil"
    assert await eal.verify_chain() is True
    assert await eal.query(limit=0) == []


def test_entry_roundtrip():
    e = EALEntry(message_id="x", evl_result="PASS", cascade_event={"a": [1, None]})
    assert EALEntry.from_dict(e.to_dict()).compute_hash() == e.compute_hash()
    with pytest.raises(ValueError):
        EALEntry.from_dict({"bogus": 1})


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["", None, b"sig", 5])
async def test_signer_returning_nothing_never_writes_an_unsigned_entry(bad):
    eal = EAL("n", signer=lambda b: bad)
    with pytest.raises(ValueError, match="empty or non-string signature"):
        await eal.log("m", "knowledge_share", "a", "b", "PASS")
    assert eal.length == 0


@pytest.mark.asyncio
async def test_async_signer_empty_is_refused_and_a_good_signer_still_works():
    async def empty(b):
        return ""
    with pytest.raises(ValueError):
        await EAL("n", signer=empty).log("m", "t", "a", "b", "PASS")
    e = await EAL("n", signer=lambda b: "ab" * 64).log("m", "t", "a", "b", "PASS")
    assert e.signature == "ab" * 64
