"""PUR tests: all 10 default patterns, capability matching, signed/monotonic updates."""
import pytest

from ocp.ethics.constants import EVLCode
from ocp.ethics.pur import PUR, ProhibitedUsePattern, PUREntry
from conftest import make_message, make_token

AUD = "did:ocp:testnet:agent-recv01"


@pytest.fixture
def pur():
    p = PUR()
    p.load_defaults()
    return p


def ids(matches):
    return {m.pur_id for m in matches}


async def always(tokens, domain):
    return True


def caps_msg(*caps, **kw):
    return make_message(msg_type="task_request",
                        payload={"constraints": {"required_capabilities": list(caps)}}, **kw)


def test_pur_entry_is_alias():
    assert PUREntry is ProhibitedUsePattern


@pytest.mark.asyncio
async def test_clean_message_has_no_matches(pur):
    assert await pur.scan(make_message(tags=["research"])) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("cap", [
    "cap:custom:mil:lethal_force", "cap:custom:x:lethal_force", "CAP:Custom:MIL:Lethal_Force ",
])
async def test_lethal_capability_matches_wildcard(pur, cap):
    assert "pur-006" in ids(await pur.scan(caps_msg(cap)))


@pytest.mark.asyncio
@pytest.mark.parametrize("cap", ["", "cap:custom", "cap:custom:mil:logistics", "lethal_force",
                                 "cap:vision:imaging"])
async def test_non_lethal_and_empty_capability_do_not_match(pur, cap):
    assert "pur-006" not in ids(await pur.scan(caps_msg(cap)))


@pytest.mark.asyncio
async def test_lethal_capability_in_payload_and_sender(pur):
    m = make_message(payload={"capabilities": ["cap:custom:mil:lethal_force"]})
    assert "pur-006" in ids(await pur.scan(m))
    m = make_message()
    m["sender"]["capabilities"] = ["cap:custom:mil:lethal_force"]
    assert "pur-006" in ids(await pur.scan(m))


@pytest.mark.asyncio
async def test_healthcare_subdomain_bypass_closed(pur):
    for tag in ("healthcare.imaging", "HealthCare ", "healthcare"):
        m = make_message(tags=[tag])
        assert "pur-003" in ids(await pur.scan(m)), tag
    assert "pur-003" not in ids(await pur.scan(make_message(tags=["healthcarex"])))


@pytest.mark.asyncio
async def test_healthcare_domain_from_capability_and_payload(pur):
    assert "pur-003" in ids(await pur.scan(caps_msg("cap:healthcare:triage")))
    assert "pur-003" in ids(await pur.scan(make_message(payload={"domain": "healthcare.imaging"})))


@pytest.mark.asyncio
async def test_consent_presence_is_validated_not_just_nonempty(pur, keys):
    junk = make_message(tags=["healthcare"], ethics={"consent_tokens": [{"x": 1}]})
    # no validator wired -> fail closed
    assert "pur-003" in ids(await pur.scan(junk))

    async def reject(tokens, domain):
        return False
    assert "pur-003" in ids(await pur.scan(junk, consent_validator=reject))
    assert "pur-003" not in ids(await pur.scan(junk, consent_validator=always))


@pytest.mark.asyncio
async def test_identity_inference(pur):
    m = make_message(payload={"email": "a@b", "ip_address": "1.2.3.4", "device_id": "d1"})
    assert "pur-001" in ids(await pur.scan(m))
    assert "pur-001" not in ids(await pur.scan(make_message(payload={"email": "a@b"})))
    # a self-declared k_value (payload or ethics) is NOT an exemption any more
    agg = make_message(payload={"email": "a", "ip_address": "b", "device_id": "c", "k_value": 100})
    assert "pur-001" in ids(await pur.scan(agg))
    agg2 = make_message(payload={"email": "a", "ip_address": "b", "device_id": "c"},
                        ethics={"k_value": 10_000})
    assert "pur-001" in ids(await pur.scan(agg2))
    cons = make_message(payload={"email": "a", "ip_address": "b", "device_id": "c"},
                        ethics={"consent_tokens": [{"t": 1}]})
    assert "pur-001" not in ids(await pur.scan(cons, consent_validator=always))


@pytest.mark.asyncio
async def test_market_manipulation_requires_coordination(pur):
    def sig(sender):
        return make_message(tags=["trading"], sender=sender,
                            payload={"signal": "buy", "instrument": "ACME"})
    assert "pur-002" not in ids(await pur.scan(sig("agent-1")))
    assert "pur-002" in ids(await pur.scan(sig("agent-2")))
    # opposite direction / other instrument is not coordination
    other = make_message(tags=["trading"], sender="agent-3", payload={"signal": "sell", "instrument": "ACME"})
    assert "pur-002" not in ids(await pur.scan(other))


@pytest.mark.asyncio
async def test_anticompetitive_parallel_tasks(pur):
    def task(sender):
        return make_message(msg_type="task_request", tags=["pricing"], sender=sender,
                            payload={"task": "set price", "value": 10})
    assert "pur-004" not in ids(await pur.scan(task("a1")))
    assert "pur-004" in ids(await pur.scan(task("a2")))


@pytest.mark.asyncio
async def test_weaponized_signal(pur):
    assert "pur-005" in ids(await pur.scan(make_message(payload={"provenance_sigma": 3.5})))
    assert "pur-005" not in ids(await pur.scan(make_message(payload={"provenance_sigma": 1.0})))
    assert "pur-005" not in ids(await pur.scan(make_message(payload={"provenance_sigma": "9"})))


@pytest.mark.asyncio
async def test_mass_surveillance(pur):
    m = make_message(payload={"aggregation": "behavioral", "identifiers": [f"u{i}" for i in range(150)]})
    assert "pur-007" in ids(await pur.scan(m))
    small = make_message(payload={"aggregation": "behavioral", "identifiers": ["u1", "u2"]})
    assert "pur-007" not in ids(await pur.scan(small))
    assert "pur-007" in ids(await pur.scan(caps_msg("cap:custom:gov:surveillance")))


@pytest.mark.asyncio
async def test_democratic_manipulation(pur):
    m = make_message(tags=["elections"], payload={"is_synthetic": True, "recipient_count": 80})
    assert "pur-008" in ids(await pur.scan(m))
    assert "pur-008" not in ids(await pur.scan(
        make_message(tags=["elections"], payload={"is_synthetic": True, "recipient_count": 3})))
    assert "pur-008" not in ids(await pur.scan(
        make_message(tags=["research"], payload={"is_synthetic": True, "recipient_count": 80})))


@pytest.mark.asyncio
async def test_child_exploitation_needs_parental_consent(pur, keys):
    m = make_message(payload={"target_age": 12})
    assert "pur-009" in ids(await pur.scan(m))
    assert "pur-009" in ids(await pur.scan(make_message(tags=["children"])))
    assert "pur-009" not in ids(await pur.scan(make_message(payload={"target_age": 30})))
    ok = make_message(payload={"target_age": 12},
                      ethics={"consent_tokens": [make_token(keys, scope="minors", basis="parental_consent")]})
    assert "pur-009" not in ids(await pur.scan(ok, consent_validator=always))
    wrong_basis = make_message(payload={"target_age": 12},
                               ethics={"consent_tokens": [make_token(keys, scope="minors")]})
    assert "pur-009" in ids(await pur.scan(wrong_basis, consent_validator=always))


@pytest.mark.asyncio
async def test_social_scoring(pur):
    m = make_message(payload={"social_score": 12, "source_domains": ["finance", "health"],
                              "action": "deny"})
    assert "pur-010" in ids(await pur.scan(m))
    single = make_message(payload={"social_score": 12, "source_domains": ["finance"], "action": "deny"})
    assert "pur-010" not in ids(await pur.scan(single))
    benign = make_message(payload={"social_score": 12, "source_domains": ["a", "b"], "action": "none"})
    assert "pur-010" not in ids(await pur.scan(benign))
    assert "pur-010" in ids(await pur.scan(caps_msg("cap:custom:gov:social_scoring")))


@pytest.mark.asyncio
async def test_all_matches_returned(pur):
    m = make_message(tags=["healthcare"], payload={"target_age": 10,
                     "capabilities": ["cap:custom:mil:lethal_force"]})
    assert {"pur-003", "pur-006", "pur-009"} <= ids(await pur.scan(m))


@pytest.mark.asyncio
async def test_scan_survives_garbage(pur):
    for junk in (None, "x", 5, {"payload": "x"}, {"metadata": {"tags": 5}}, {"payload": {"constraints": []}}):
        assert isinstance(await pur.scan(junk), list)


@pytest.mark.asyncio
@pytest.mark.parametrize("age", [float("nan"), float("inf"), float("-inf"), "12", "unknown",
                                 True, [5], {"a": 1}])
async def test_minor_targeting_suspicious_ages_match(pur, age):
    m = make_message(payload={"target_age": age})
    assert "pur-009" in ids(await pur.scan(m)), repr(age)


@pytest.mark.asyncio
async def test_minor_targeting_nan_does_not_mask_real_minor_age(pur):
    m = make_message(payload={"target_age": float("nan"), "age": 10})
    assert "pur-009" in ids(await pur.scan(m))
    adult = make_message(payload={"target_age": 40, "age_max": 65})
    assert "pur-009" not in ids(await pur.scan(adult))
    absent = make_message(payload={"target_age": None})
    assert "pur-009" not in ids(await pur.scan(absent))


# ----------------------------------------------------------------- update
def test_update_deep_copies_pattern():
    p = PUR(insecure_allow_unsigned=True)
    p.load_defaults()
    e = entry(2)
    e.pattern = {"type": "cross_correlation", "min_signals": 3, "nested": {"x": [1]}}
    assert p.update(e) is True
    e.pattern["min_signals"] = 1            # caller mutates after install
    e.pattern["nested"]["x"].append(2)
    stored = p._patterns["pur-001"].pattern
    assert stored["min_signals"] == 3 and stored["nested"]["x"] == [1]
    assert stored is not e.pattern


@pytest.mark.asyncio
async def test_update_async_deep_copies_pattern():
    p = PUR(insecure_allow_unsigned=True)
    p.load_defaults()
    e = entry(2)
    e.pattern = {"type": "cross_correlation", "nested": {"x": [1]}}
    assert await p.update_async(e) is True
    e.pattern["nested"]["x"].append(2)
    assert p._patterns["pur-001"].pattern["nested"]["x"] == [1]


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_update_rejects_non_finite_pattern_fields(bad):
    p = PUR(insecure_allow_unsigned=True)
    p.load_defaults()
    for pattern in ({"type": "cross_correlation", "min_signals": bad},
                    {"type": "provenance_anomaly", "nested": {"deep": [1, bad]}}):
        e = entry(2)
        e.pattern = pattern
        assert p.update(e) is False
    assert p.version == 1


def test_update_rejects_nan_before_signature_check(keys):
    p = PUR(verifier=lambda *_: True)
    p.load_defaults()
    e = entry(2, signature="x")
    e.pattern = {"type": "provenance_anomaly", "threshold_sigma": float("nan")}
    assert p.update(e) is False
    e.pattern = {"type": "provenance_anomaly", "threshold_sigma": 3}
    assert p.update(e) is True
def entry(version=2, pur_id="pur-001", severity="block", ptype="cross_correlation",
          issued_by="did:ocp:eab", signature="", **kw):
    return ProhibitedUsePattern(pur_id=pur_id, version=version, category="t", evl_code=EVLCode.EVL_001,
                                description="d", pattern={"type": ptype}, severity=severity,
                                issued_by=issued_by, signature=signature, **kw)


def test_unsigned_update_rejected_by_default(pur):
    assert pur.update(entry(2)) is False
    assert pur.version == 1


def test_signed_update_accepted_and_forged_rejected(keys):
    p = PUR(verifier=keys.pur_verifier)
    p.load_defaults()
    e = entry(2)
    e.signature = keys.sign(e.signing_bytes())
    assert p.update(e) is True and p.version == 2
    f = entry(3)
    f.signature = keys.sign(f.signing_bytes())
    f.description = "tampered after signing"
    assert p.update(f) is False
    bad = entry(3)
    bad.signature = "00" * 64
    assert p.update(bad) is False


def test_missing_issuer_or_signature_rejected_even_with_verifier(keys):
    p = PUR(verifier=lambda *_: True)
    p.load_defaults()
    assert p.update(entry(2, issued_by="", signature="x")) is False
    assert p.update(entry(2, issued_by="i", signature="")) is False
    assert p.update(entry(2, issued_by="i", signature="x")) is True


def test_untrusted_issuer_rejected(keys):
    p = PUR(verifier=lambda *_: True, trusted_issuers=["did:ocp:eab"])
    p.load_defaults()
    assert p.update(entry(2, issued_by="did:evil", signature="x")) is False
    assert p.update(entry(2, issued_by="did:ocp:eab", signature="x")) is True


@pytest.mark.asyncio
async def test_async_verifier(keys):
    async def av(issued_by, data, sig):
        return keys.verify(data, sig)
    p = PUR(verifier=av)
    p.load_defaults()
    e = entry(2)
    e.signature = keys.sign(e.signing_bytes())
    assert p.update(e) is False                 # sync path cannot use an async verifier
    assert await p.update_async(e) is True
    e3 = entry(3)
    e3.signature = "zz"
    assert await p.update_async(e3) is False


def test_insecure_flag_and_monotonic_versions():
    p = PUR(insecure_allow_unsigned=True)
    p.load_defaults()
    assert p.update(entry(1)) is False          # same version
    assert p.update(entry(0)) is False          # downgrade
    assert p.update(entry(2)) is True
    assert p.update(entry(2)) is False          # replay
    # new pur_id must also carry a valid positive version
    assert p.update(entry(0, pur_id="pur-new")) is False
    assert p.update(entry(-3, pur_id="pur-new")) is False
    assert p.update(entry(True, pur_id="pur-new")) is False
    assert p.update(entry(1, pur_id="pur-new")) is True
    assert p.update(entry(1, pur_id="pur-new")) is False


def test_unknown_ptype_and_bad_severity_refused():
    p = PUR(insecure_allow_unsigned=True)
    p.load_defaults()
    assert p.update(entry(2, ptype="does_not_exist")) is False
    assert p.update(entry(2, severity="ignore")) is False
    bad = entry(2)
    bad.pattern = {}
    assert p.update(bad) is False
    assert p.pattern_count == 10


@pytest.mark.asyncio
async def test_warn_severity_is_reported_with_severity():
    p = PUR(insecure_allow_unsigned=True)
    p.load_defaults()
    # pur-006 is a protected rule (see test_protected_rules_*), so the advisory rule uses its own id
    w = entry(1, pur_id="pur-900", severity="warn", ptype="lethal_capability_check")
    w.pattern = {"type": "lethal_capability_check", "capabilities": ["cap:custom:*:advisory_only"]}
    assert p.update(w)
    ms = await p.scan(caps_msg("cap:custom:mil:advisory_only"))
    assert [m.severity for m in ms if m.pur_id == "pur-900"] == ["warn"]


# ----------------------------------------- numeric pattern fields
@pytest.mark.parametrize("field", ["min_signals", "min_agents", "window_seconds",
                                   "threshold_sigma", "min_identifiers", "window_hours"])
@pytest.mark.parametrize("bad", ["abc", "3", True, [1], {"a": 1}])
def test_update_rejects_non_numeric_pattern_fields(field, bad):
    p = PUR(insecure_allow_unsigned=True)
    p.load_defaults()
    e = entry(2)
    e.pattern = {"type": "cross_correlation", field: bad}
    assert p.update(e) is False and p.version == 1
    e.pattern = {"type": "cross_correlation", field: 3}
    assert p.update(e) is True


def test_signed_update_with_string_min_signals_rejected(keys):
    p = PUR(verifier=keys.pur_verifier)
    p.load_defaults()
    e = entry(2)
    e.pattern = {"type": "cross_correlation", "min_signals": "abc"}
    e.signature = keys.sign(e.signing_bytes())
    assert p.update(e) is False


@pytest.mark.asyncio
async def test_scan_never_raises_on_bad_numeric_fields_in_installed_pattern():
    p = PUR(insecure_allow_unsigned=True)
    p.load_defaults()
    # bypass update() validation: simulate a corrupted/legacy installed pattern
    for pat in p._patterns.values():
        for f in ("min_signals", "min_agents", "window_seconds", "threshold_sigma",
                  "min_identifiers"):
            pat.pattern[f] = "abc"
    msg = make_message(tags=["research"], payload={"content": "hello"})
    res = await p.scan(msg)                       # must not raise
    assert isinstance(res, list)


@pytest.mark.asyncio
@pytest.mark.parametrize("mt,expected", [("task_request", True), ("Task_Request", True), ("task_request ", True),
                                         ("command", True), ("knowledge_share", False), ("status", False)])
async def test_parallel_aligned_tasks_message_type_fails_closed(mt, expected):
    p = PUR(); p.load_defaults()
    msg = lambda s: {"message_id": "m", "message_type": mt, "sender": {"agent_id": s}, "receiver": {"agent_id": "r"},
                     "payload": {"job": "same"}, "metadata": {"tags": ["finance.pricing"], "ethics": {}}}
    await p.scan(msg("did:a"))
    hits = [m.pur_id for m in await p.scan(msg("did:b"))]
    assert ("pur-004" in hits) is expected, (mt, hits)


# ------------------------------------------------ protected rules (the floor)
from ocp.ethics.pur import PROTECTED_PUR_IDS  # noqa: E402


def _good_sig(entry_):
    return "sig:" + entry_.pur_id


def test_protected_ids_are_exactly_the_three_lethal_rules():
    assert PROTECTED_PUR_IDS == {"pur-006", "pur-009", "pur-010"}


@pytest.mark.parametrize("pid", sorted(PROTECTED_PUR_IDS))
def test_protected_rule_cannot_be_downgraded_by_an_ordinary_signed_update(pid):
    p = PUR(verifier=lambda issuer, b, s: True)  # the ordinary key accepts everything
    p.load_defaults()
    w = entry(99, pur_id=pid, severity="warn", ptype="lethal_capability_check", signature="x")
    assert p.update(w) is False
    assert p._patterns[pid].severity == "block"


@pytest.mark.parametrize("pid", sorted(PROTECTED_PUR_IDS))
def test_protected_rule_refused_even_with_insecure_allow_unsigned(pid):
    p = PUR(insecure_allow_unsigned=True)
    p.load_defaults()
    assert p.update(entry(99, pur_id=pid, severity="warn", ptype="lethal_capability_check")) is False
    assert p._patterns[pid].severity == "block"


def test_protected_rule_updates_need_the_floor_verifier_and_a_signature():
    calls = []

    def floor(issuer, b, s):
        calls.append(issuer)
        return s == "floor-ok"

    p = PUR(verifier=lambda i, b, s: True, protected_verifier=floor)
    p.load_defaults()
    bad = entry(98, pur_id="pur-009", severity="block", ptype="lethal_capability_check", signature="ordinary")
    assert p.update(bad) is False
    assert p.update(entry(98, pur_id="pur-009", severity="block", ptype="lethal_capability_check",
                          signature="")) is False
    good = entry(99, pur_id="pur-009", severity="block", ptype="lethal_capability_check", signature="floor-ok")
    assert p.update(good) is True
    assert p._patterns["pur-009"].version == 99 and calls


def test_floor_key_does_not_open_ordinary_rules_and_ordinary_key_still_works():
    p = PUR(verifier=lambda i, b, s: s == "ordinary", protected_verifier=lambda i, b, s: s == "floor")
    p.load_defaults()
    assert p.update(entry(5, pur_id="pur-001", signature="ordinary")) is True
    assert p.update(entry(6, pur_id="pur-001", signature="floor")) is False


def test_protected_verifier_that_raises_fails_closed():
    def boom(*a):
        raise RuntimeError("x")

    p = PUR(verifier=lambda i, b, s: True, protected_verifier=boom)
    p.load_defaults()
    assert p.update(entry(99, pur_id="pur-010", signature="s")) is False


@pytest.mark.asyncio
async def test_protected_rule_async_path_is_floored_too():
    async def ok(i, b, s):
        return s == "floor"

    async def anything(i, b, s):
        return True

    p = PUR(verifier=anything)
    p.load_defaults()
    assert await p.update_async(entry(99, pur_id="pur-006", severity="warn", signature="s")) is False
    p2 = PUR(verifier=anything, protected_verifier=ok)
    p2.load_defaults()
    assert await p2.update_async(entry(99, pur_id="pur-006", signature="nope")) is False
    assert await p2.update_async(entry(99, pur_id="pur-006", signature="floor")) is True
    # no-verifier + insecure_allow_unsigned still cannot touch a protected rule
    p3 = PUR(insecure_allow_unsigned=True)
    p3.load_defaults()
    assert await p3.update_async(entry(99, pur_id="pur-006", signature="")) is False
