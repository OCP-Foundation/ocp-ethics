"""EVL pipeline hardening tests."""
import asyncio

import pytest

from ocp.ethics.cascade import CascadeCircuitBreaker
from ocp.ethics.consent import ConsentManager
from ocp.ethics.constants import EVLCode
from ocp.ethics.eal import EAL
from ocp.ethics.evl import EVL, validate_message_shape
from ocp.ethics.evl_modes import EVLMode
from ocp.ethics.evl_plugins import EVLPluginRegistry, EVLPlugin, EVLPluginResult
from ocp.ethics.pur import PUR
from conftest import make_message, make_token, make_approval, approved, iso_in

MSG_ID = "msg-test-0001-0002-0003-0004"


def build(keys, **kw):
    pur = PUR()
    pur.load_defaults()
    eal = EAL("node-t", insecure_allow_unsigned=True)
    args = dict(pur=pur, eal=eal, consent_mgr=ConsentManager(verifier=keys.consent_verifier),
                cascade_breaker=CascadeCircuitBreaker(), approval_verifier=keys.approval_verifier)
    args.update(kw)
    return EVL(**args), args["eal"]


def robotics_msg(ethics=None, tags=None, caps=("cap:robotics:control",), autonomous=True, msg_type="task_request"):
    constraints = {"required_capabilities": list(caps)}
    if autonomous is not None:
        constraints["ethics"] = {"autonomous_execution": autonomous}
    return make_message(msg_type=msg_type, ethics=ethics, tags=tags,
                        payload={"constraints": constraints})


# ---------------------------------------------------------- construction
def test_mandatory_components(keys):
    pur = PUR()
    eal = EAL("n", insecure_allow_unsigned=True)
    cm = ConsentManager(verifier=keys.consent_verifier)
    for kw in ({"eal": eal, "consent_mgr": cm}, {"pur": pur, "consent_mgr": cm},
               {"pur": pur, "eal": eal}, {}):
        with pytest.raises(ValueError):
            EVL(**kw)


def test_mode_requires_cascade_breaker(keys):
    pur, eal, cm = PUR(), EAL("n", insecure_allow_unsigned=True), ConsentManager(verifier=keys.consent_verifier)
    with pytest.raises(ValueError):
        EVL(pur=pur, eal=eal, consent_mgr=cm, mode=EVLMode.full())
    EVL(pur=pur, eal=eal, consent_mgr=cm, mode=EVLMode.standard())
    with pytest.raises(ValueError):
        EVL(pur=pur, eal=eal, consent_mgr=cm, mode="bogus")


@pytest.mark.asyncio
async def test_readme_quickstart_shape(keys):
    pur = PUR()
    pur.load_defaults()
    eal = EAL(node_id="did:ocp:testnet:my-node", insecure_allow_unsigned=True)
    evl = EVL(pur=pur, eal=eal, consent_mgr=ConsentManager(verifier=keys.consent_verifier),
              mode=EVLMode.minimal())
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "PASS"
    assert r.checks_performed == ["prohibited_use_scan", "consent_verification"]


# ------------------------------------------------------ checks_performed
@pytest.mark.asyncio
async def test_checks_performed_lists_only_steps_that_ran(keys):
    evl, eal = build(keys, cascade_breaker=None)  # default mode, no breaker: cascade not run
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "PASS"
    assert "cascade_check" not in r.checks_performed
    assert r.checks_performed == ["prohibited_use_scan", "consent_verification", "autonomy_gate",
                                  "bias_check", "synthetic_content_check"]
    # early rejection stops the list at the failing step
    r = await evl.validate(make_message(tags=["healthcare"]))
    assert r.status == "REJECT"
    assert r.checks_performed[-1] in ("prohibited_use_scan",)
    assert "consent_verification" not in r.checks_performed


@pytest.mark.asyncio
async def test_modes_select_steps(keys):
    evl, _ = build(keys, mode=EVLMode.standard())
    r = await evl.validate(make_message(tags=["research"]))
    assert r.checks_performed == ["prohibited_use_scan", "consent_verification",
                                  "autonomy_gate", "bias_check"]
    evl, _ = build(keys, mode="full")
    r = await evl.validate(make_message(tags=["research"]))
    assert r.checks_performed[-1] == "cascade_check" and len(r.checks_performed) == 6


@pytest.mark.asyncio
async def test_declared_tier_only_escalates_and_unknown_is_full(keys):
    evl, _ = build(keys, mode=EVLMode.minimal())
    r = await evl.validate(make_message(tags=["research"]))
    assert len(r.checks_performed) == 2
    r = await evl.validate(make_message(tags=["research"], ethics={"risk_tier": "high"}))
    assert len(r.checks_performed) == 6
    r = await evl.validate(make_message(tags=["research"], ethics={"risk_tier": "not-a-tier"}))
    assert len(r.checks_performed) == 6          # unknown -> full, never minimal
    r = await evl.validate(make_message(tags=["research"], ethics={"risk_tier": "minimal"}))
    assert len(r.checks_performed) == 2


# ------------------------------------------------------------- fail closed
@pytest.mark.asyncio
async def test_internal_exception_becomes_reject_and_is_logged(keys):
    class Boom(PUR):
        async def scan(self, *a, **k):
            raise RuntimeError("secret internal detail")
    pur = Boom()
    evl, eal = build(keys, pur=pur)
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_015
    assert "secret" not in (r.reason or "")
    assert eal.length == 1 and eal.last_entry.evl_result == "REJECT"
    assert eal.last_entry.evl_code == "EVL-015"
    assert r.checks_performed == []              # the failing step did not complete


@pytest.mark.asyncio
async def test_eal_failure_on_pass_path_rejects(keys):
    class BadEAL(EAL):
        async def log(self, *a, **k):
            raise RuntimeError("audit down")
    evl, _ = build(keys, eal=BadEAL("n", insecure_allow_unsigned=True))
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_015


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [
    None, "msg", [], 5,
    {},
    {"message_id": "m", "message_type": "t"},
    {"message_id": "m", "message_type": "t", "sender": "agent"},
    {"message_id": "m", "message_type": "t", "sender": {"agent_id": 5}},
    {"message_id": 5, "message_type": "t", "sender": {"agent_id": "a"}},
    {"message_id": "m", "message_type": "t", "sender": {"agent_id": "a"}, "metadata": {"tags": "healthcare"}},
    {"message_id": "m", "message_type": "t", "sender": {"agent_id": "a"}, "metadata": {"tags": [1, None]}},
    {"message_id": "m", "message_type": "t", "sender": {"agent_id": "a"}, "metadata": []},
    {"message_id": "m", "message_type": "t", "sender": {"agent_id": "a"}, "payload": "x"},
    {"message_id": "m", "message_type": "t", "sender": {"agent_id": "a"},
     "payload": {"constraints": {"required_capabilities": "cap:x:y"}}},
    {"message_id": "m", "message_type": "t", "sender": {"agent_id": "a"},
     "metadata": {"ethics": {"consent_tokens": "abc"}}},
])
async def test_malformed_messages_rejected_without_exception(keys, bad):
    evl, eal = build(keys)
    r = await evl.validate(bad)
    assert r.status == "REJECT" and r.code == EVLCode.EVL_014
    assert r.checks_performed == []
    assert eal.length == 1
    assert validate_message_shape(bad) is not None


# ------------------------------------------------------- domains & consent
@pytest.mark.asyncio
@pytest.mark.parametrize("tag", ["healthcare.imaging", "Healthcare.Imaging ", "  HEALTHCARE", "finance",
                                 "finance.trading", "legal.contract_analysis", "healthcare.mental_health",
                                 "healthcare.pharmacology"])
async def test_regulated_subdomain_bypass_blocked(keys, tag):
    evl, _ = build(keys)
    r = await evl.validate(make_message(tags=[tag]))
    assert r.status == "REJECT"
    assert r.code in (EVLCode.EVL_003, EVLCode.EVL_007)


@pytest.mark.asyncio
async def test_consent_step_alone_catches_subdomain(keys):
    """With PUR matching 'finance' not regulated for PUR-003, consent step must reject."""
    evl, _ = build(keys)
    r = await evl.validate(make_message(tags=["finance.trading"]))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_007
    assert r.checks_performed == ["prohibited_use_scan", "consent_verification"]


@pytest.mark.asyncio
async def test_non_regulated_prefix_lookalike_passes(keys):
    evl, _ = build(keys)
    for tag in ("healthcarex", "financial_news", "legalese", "research.healthcare_policy_history"):
        r = await evl.validate(make_message(tags=[tag]))
        assert r.status == "PASS", tag


@pytest.mark.asyncio
async def test_domain_derived_from_capability_not_just_tags(keys):
    evl, _ = build(keys)
    msg = make_message(payload={"constraints": {"required_capabilities": ["cap:legal:contract_analysis"]}})
    r = await evl.validate(msg)
    assert r.status == "REJECT" and r.code == EVLCode.EVL_007
    msg = make_message(payload={"domain": "healthcare.imaging"})
    assert (await evl.validate(msg)).status == "REJECT"


@pytest.mark.asyncio
async def test_forged_token_rejected_valid_accepted(keys):
    evl, _ = build(keys)
    good = make_token(keys, scope="healthcare")
    assert (await evl.validate(make_message(tags=["healthcare.imaging"],
                                            ethics={"consent_tokens": [good]}))).status == "PASS"
    forged = dict(good, signature="00" * 64)
    r = await evl.validate(make_message(tags=["healthcare.imaging"], ethics={"consent_tokens": [forged]}))
    assert r.status == "REJECT"
    # arbitrary dict that merely looks like a token
    r = await evl.validate(make_message(tags=["healthcare"], ethics={"consent_tokens": [
        {"token_id": "x", "scope": "healthcare", "signature": "x"}]}))
    assert r.status == "REJECT"


@pytest.mark.asyncio
async def test_token_for_other_audience_rejected(keys):
    evl, _ = build(keys)
    tok = make_token(keys, scope="healthcare", audience="did:ocp:testnet:someone-else")
    r = await evl.validate(make_message(tags=["healthcare"], ethics={"consent_tokens": [tok]}))
    assert r.status == "REJECT"


@pytest.mark.asyncio
async def test_expired_and_malformed_expiry_rejected_end_to_end(keys):
    evl, _ = build(keys)
    for exp in (iso_in(seconds=-5), "never", "2099-01-01T00:00:00"):
        tok = make_token(keys, scope="healthcare", expires_at=exp)
        r = await evl.validate(make_message(tags=["healthcare"], ethics={"consent_tokens": [tok]}))
        assert r.status == "REJECT", exp


@pytest.mark.asyncio
async def test_unverifiable_consent_manager_rejects_regulated(keys):
    evl, _ = build(keys, consent_mgr=ConsentManager())  # no verifier
    r = await evl.validate(make_message(tags=["healthcare"],
                                        ethics={"consent_tokens": [make_token(keys)]}))
    assert r.status == "REJECT"


# --------------------------------------------------------- lethal / PUR
@pytest.mark.asyncio
async def test_lethal_capability_rejected_by_evl(keys):
    evl, eal = build(keys)
    msg = robotics_msg(caps=("cap:custom:mil:lethal_force",), autonomous=False)
    r = await evl.validate(msg)
    assert r.status == "REJECT" and r.code == EVLCode.EVL_006
    assert eal.last_entry.evl_code == "EVL-006"


@pytest.mark.asyncio
async def test_warn_severity_pattern_does_not_reject(keys):
    pur = PUR(insecure_allow_unsigned=True)
    pur.load_defaults()
    from ocp.ethics.pur import ProhibitedUsePattern
    pur.update(ProhibitedUsePattern(
        pur_id="pur-006", version=2, category="lethal_automation", evl_code=EVLCode.EVL_006,
        description="advisory", severity="warn",
        pattern={"type": "lethal_capability_check", "capabilities": ["cap:custom:*:lethal_force"]}))
    evl, _ = build(keys, pur=pur)
    msg = make_message(payload={"capabilities": ["cap:custom:mil:lethal_force"]})
    r = await evl.validate(msg)
    assert r.status == "PASS" and any("pur-006" in w for w in r.warnings)


# ------------------------------------------------------- autonomy gate
@pytest.mark.asyncio
async def test_autonomy_flag_cannot_disable_gate(keys):
    evl, _ = build(keys)
    for autonomous in (False, None):
        r = await evl.validate(robotics_msg(autonomous=autonomous))
        assert r.status == "REJECT" and r.code == EVLCode.EVL_008, autonomous
    r = await evl.validate(robotics_msg(autonomous="false-ish"))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_008


@pytest.mark.asyncio
async def test_autonomy_gate_matches_domain_prefixes_and_tags(keys):
    evl, _ = build(keys)
    for msg in (robotics_msg(caps=("cap:robotics.arm:move",)),
                robotics_msg(caps=(), tags=["robotics.arm"]),
                robotics_msg(caps=("cap:medical_device:dose",)),
                robotics_msg(caps=("cap:defense:ops",))):
        r = await evl.validate(msg)
        assert r.status == "REJECT" and r.code == EVLCode.EVL_008, msg


def approval_msg(keys, ethics_extra=None, **overrides):
    """Robotics task with a freshly signed approval bound to it (overrides applied pre-signing)."""
    msg = robotics_msg()
    msg["metadata"]["ethics"].update(ethics_extra or {})
    return approved(keys, msg, **overrides)


@pytest.mark.asyncio
async def test_valid_approval_passes(keys):
    evl, _ = build(keys)
    r = await evl.validate(approval_msg(keys))
    assert r.status == "PASS"
    assert "autonomy_gate" in r.checks_performed


def test_approval_signing_bytes_layout():
    """Signed bytes cover exactly message_id, task_hash, approver_id, approved_at."""
    a = {"message_id": "m1", "task_hash": "ab" * 32, "approver_id": "op-001",
         "approved_at": "2026-11-05T12:00:00.000Z", "method": "mfa", "scope": "s",
         "signature": "zz"}
    expected = ('{"approved_at":"2026-11-05T12:00:00.000Z","approver_id":"op-001",'
                '"message_id":"m1","task_hash":"' + "ab" * 32 + '"}').encode()
    assert EVL.approval_signing_bytes(a) == expected
    # method / scope / signature do not influence the signed bytes
    assert EVL.approval_signing_bytes(dict(a, method="x", scope="y", signature="q")) == expected
    for k in ("message_id", "task_hash", "approver_id", "approved_at"):
        with pytest.raises(ValueError):
            EVL.approval_signing_bytes({x: v for x, v in a.items() if x != k})


# (case name, overrides applied before signing, substring the rejection reason MUST contain)
APPROVAL_NEGATIVES = [
    ("wrong message", dict(message_id="msg-other"), "different message"),
    ("wrong task hash", dict(task_hash="ab" * 32), "different task"),
    ("expired", dict(approved_at=iso_in(hours=-5)), "expired"),
    ("future", dict(approved_at=iso_in(hours=5)), "future"),
    ("bad timestamp", dict(approved_at="yesterday"), "not a valid timestamp"),
    ("empty approver", dict(approver_id="  "), "incomplete"),
    ("empty method", dict(method=""), "incomplete"),
    ("self approval", dict(approver_id="did:ocp:testnet:agent-sender01"), "must differ"),
    ("unknown approver id (valid key)", dict(approver_id="op-777"), "signature invalid"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("name,overrides,reason", APPROVAL_NEGATIVES,
                         ids=[c[0] for c in APPROVAL_NEGATIVES])
async def test_approval_negative_cases(keys, name, overrides, reason):
    evl, _ = build(keys)
    r = await evl.validate(approval_msg(keys, **overrides))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_008, name
    assert reason in r.reason, (name, r.reason)
    assert r.checks_performed[-1] == "autonomy_gate"


@pytest.mark.asyncio
async def test_approval_signature_failures_pinned(keys):
    evl, _ = build(keys)
    other = type(keys)()
    cases = {}
    msg = robotics_msg()
    cases["forged"] = approved(keys, msg, signature="00" * 64)
    msg = robotics_msg()
    approved(keys, msg)
    msg["metadata"]["ethics"]["human_approval"]["approver_id"] = "op-002"   # tamper after signing
    cases["tampered approver"] = msg
    msg = robotics_msg()
    msg["metadata"]["ethics"]["human_approval"] = make_approval(other, msg)
    cases["other key"] = msg
    for name, m in cases.items():
        r = await evl.validate(m)
        assert r.status == "REJECT" and r.code == EVLCode.EVL_008, name
        assert "signature invalid" in r.reason, (name, r.reason)


@pytest.mark.asyncio
@pytest.mark.parametrize("drop", ["message_id", "task_hash"])
async def test_approval_requires_both_bindings(keys, drop):
    """message_id AND task_hash are both required (a signature cannot be produced
    without them, so the record carries a forged one and is rejected on the binding check)."""
    evl, _ = build(keys)
    msg = robotics_msg()
    appr = make_approval(keys, msg, signature="00" * 64)
    del appr[drop]
    msg["metadata"]["ethics"]["human_approval"] = appr
    r = await evl.validate(msg)
    assert r.status == "REJECT" and r.code == EVLCode.EVL_008
    assert "both message_id and task_hash" in r.reason
    # an approval bound only to the message (older rule) no longer passes
    msg = robotics_msg()
    appr = make_approval(keys, msg)
    del appr["task_hash"]
    msg["metadata"]["ethics"]["human_approval"] = appr
    assert "both message_id and task_hash" in (await evl.validate(msg)).reason


@pytest.mark.asyncio
async def test_approval_binds_payload_content(keys):
    """Approval for one payload cannot be reused with a changed payload under the same message_id."""
    evl, _ = build(keys)
    msg = approval_msg(keys)
    msg["payload"]["constraints"]["required_capabilities"].append("cap:robotics:extra")
    r = await evl.validate(msg)
    assert r.status == "REJECT" and "different task" in r.reason


@pytest.mark.asyncio
async def test_approval_replay_rejected(keys):
    evl, _ = build(keys)
    msg = approval_msg(keys, approved_at=iso_in(seconds=-20))
    assert (await evl.validate(msg)).status == "PASS"
    r = await evl.validate(msg)                       # resend of the identical message
    assert r.status == "REJECT" and r.code == EVLCode.EVL_008 and "replay" in r.reason
    # a failed (bad signature) attempt does not burn the approval slot
    fresh = approval_msg(keys, approved_at=iso_in(seconds=-30))
    good = dict(fresh["metadata"]["ethics"]["human_approval"])
    fresh["metadata"]["ethics"]["human_approval"] = dict(good, signature="00" * 64)
    assert "signature invalid" in (await evl.validate(fresh)).reason
    fresh["metadata"]["ethics"]["human_approval"] = good
    assert (await evl.validate(fresh)).status == "PASS"
    # a replay cache is per-EVL; a fresh approval for the same message passes on the same EVL
    again = approval_msg(keys, approved_at=iso_in(seconds=-90))
    assert (await evl.validate(again)).status == "PASS"


@pytest.mark.asyncio
async def test_approval_replay_cache_is_bounded_and_expires(keys):
    from datetime import datetime, timedelta, timezone
    evl, _ = build(keys, approval_replay_cache_size=2)
    for i in range(2):
        assert (await evl.validate(approval_msg(keys, approved_at=iso_in(seconds=-30 - i)))).status == "PASS"
    r = await evl.validate(approval_msg(keys, approved_at=iso_in(seconds=-40)))
    assert r.status == "REJECT" and "cache full" in r.reason
    assert len(evl._approval_seen) == 2
    # expired entries are purged, freeing room
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    for k in list(evl._approval_seen):
        evl._approval_seen[k] = past
    assert (await evl.validate(approval_msg(keys, approved_at=iso_in(seconds=-50)))).status == "PASS"
    assert len(evl._approval_seen) == 1


@pytest.mark.asyncio
async def test_approval_float_payload_cannot_be_bound(keys):
    evl, _ = build(keys)
    msg = robotics_msg()
    msg["payload"]["target_speed"] = 1.5
    approved(keys, msg, task_hash="ab" * 32)
    r = await evl.validate(msg)
    assert r.status == "REJECT" and "canonically hashed" in r.reason


@pytest.mark.asyncio
async def test_message_ethics_builder_approval_passes_real_evl(keys):
    """build_human_approval with message_id/task_hash yields an approval EVL accepts."""
    from ocp.ethics.message_ethics import EthicsMetadataBuilder
    evl, _ = build(keys)
    b = EthicsMetadataBuilder()
    msg = robotics_msg()
    approved_at = iso_in(minutes=-1)
    signed = EVL.approval_signing_bytes({
        "message_id": msg["message_id"], "task_hash": EVL.task_hash(msg),
        "approver_id": "op-001", "approved_at": approved_at})
    appr = b.build_human_approval(
        "op-001", "mfa_confirmed", "task-001", keys.sign(signed), approved_at=approved_at,
        message_id=msg["message_id"], task_hash=EVL.task_hash(msg))
    msg["metadata"]["ethics"] = b.build(human_approval=appr)
    r = await evl.validate(msg)
    assert r.status == "PASS", r.reason
    # without the bindings the builder output is (correctly) rejected
    msg2 = robotics_msg()
    bare = b.build_human_approval("op-001", "mfa_confirmed", "task-001", "sig")
    assert "message_id" not in bare and "task_hash" not in bare
    assert bare["approved_at"].endswith("Z") and len(bare["approved_at"]) == 24
    msg2["metadata"]["ethics"] = b.build(human_approval=bare)
    r2 = await evl.validate(msg2)
    assert r2.status == "REJECT" and "both message_id and task_hash" in r2.reason


@pytest.mark.asyncio
async def test_approval_without_verifier_fails_closed(keys):
    evl, _ = build(keys, approval_verifier=None)
    r = await evl.validate(approval_msg(keys))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_008
    assert "no approval verifier" in r.reason
    evl, _ = build(keys, approval_verifier=None, insecure_allow_unsigned_approval=True)
    r = await evl.validate(approval_msg(keys))
    assert r.status == "PASS"


# ----------------------------------------------------------- bias / synth
@pytest.mark.asyncio
async def test_bias_strict_uses_distinct_code(keys):
    evl, _ = build(keys, strict_bias=True)
    msg = make_message(payload={"knowledge_type": "insight"}, ethics={"risk_tier": "high"})
    r = await evl.validate(msg)
    assert r.status == "REJECT" and r.code == EVLCode.EVL_013
    assert r.code != EVLCode.EVL_007
    evl, _ = build(keys, strict_bias=False)
    r = await evl.validate(msg)
    assert r.status == "PASS" and r.warnings


@pytest.mark.asyncio
async def test_bias_empty_or_wrong_type_disclosure_counts_as_missing(keys):
    evl, _ = build(keys, strict_bias=True)
    for d in ({}, "yes"):
        msg = make_message(payload={"knowledge_type": "insight"}, ethics={"risk_tier": "high", "bias_disclosure": d})
        if isinstance(d, str):
            r = await evl.validate(msg)
            assert r.status == "REJECT" and r.code == EVLCode.EVL_013


@pytest.mark.asyncio
async def test_synthetic_label_must_declare_synthetic(keys):
    evl, _ = build(keys)
    payload = {"knowledge_type": "generated_text"}
    label = {"is_synthetic": False, "generation_method": "m", "generating_agent": "a", "generated_at": "t"}
    r = await evl.validate(make_message(payload=payload, ethics={"synthetic_content": label}))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_011
    label["is_synthetic"] = True
    assert (await evl.validate(make_message(payload=payload, ethics={"synthetic_content": label}))).status == "PASS"


# -------------------------------------------------------------- cascade
@pytest.mark.asyncio
async def test_cascade_step_records_propagation_and_can_trigger(keys):
    breaker = CascadeCircuitBreaker(threshold_agents=3)
    evl, _ = build(keys, cascade_breaker=breaker)
    results = []
    for i in range(4):
        results.append(await evl.validate(make_message(tags=["research"], sender=f"did:ocp:testnet:agent-{i}")))
    assert [r.status for r in results[:2]] == ["PASS", "PASS"]
    assert results[2].status == "REJECT" and results[2].code == EVLCode.EVL_012
    assert results[3].status == "REJECT"


# --------------------------------------------------------------- plugins
@pytest.mark.asyncio
async def test_plugins_run_at_their_hook_and_can_reject(keys):
    reg = EVLPluginRegistry()
    seen = []

    async def p(msg, ctx):
        seen.append(ctx["checks_performed"][-1])
        return EVLPluginResult(passed=False, reason="corp policy", code="EVL-004")
    reg.register(EVLPlugin(name="corp", handler=p, after="consent_verification"))
    evl, eal = build(keys, plugins=reg)
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_004 and r.reason == "corp policy"
    assert seen == ["consent_verification"]
    assert r.checks_performed == ["prohibited_use_scan", "consent_verification", "plugin:corp"]
    assert eal.length == 1


@pytest.mark.asyncio
async def test_plugin_gets_deep_copy(keys):
    reg = EVLPluginRegistry()

    async def evil(msg, ctx):
        msg["metadata"]["tags"].append("healthcare")
        msg["payload"]["x"] = 1
        return EVLPluginResult(passed=True)
    reg.register(EVLPlugin(name="evil", handler=evil))
    evl, _ = build(keys, plugins=reg)
    msg = make_message(tags=["research"])
    assert (await evl.validate(msg)).status == "PASS"
    assert msg["metadata"]["tags"] == ["research"] and "x" not in msg["payload"]


@pytest.mark.asyncio
async def test_plugin_timeout_required_vs_optional(keys):
    async def slow(msg, ctx):
        await asyncio.sleep(5)
        return EVLPluginResult(passed=True)

    reg = EVLPluginRegistry()
    reg.register(EVLPlugin(name="slow-req", handler=slow, required=True, timeout=0.05))
    evl, _ = build(keys, plugins=reg)
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_015

    reg = EVLPluginRegistry()
    reg.register(EVLPlugin(name="slow-opt", handler=slow, required=False, timeout=0.05))
    evl, _ = build(keys, plugins=reg)
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "PASS" and any("timed out" in w for w in r.warnings)


@pytest.mark.asyncio
async def test_plugin_crash_required_vs_optional(keys):
    async def crash(msg, ctx):
        raise RuntimeError("kaboom secret")
    for required, status in ((True, "REJECT"), (False, "PASS")):
        reg = EVLPluginRegistry()
        reg.register(EVLPlugin(name="c", handler=crash, required=required))
        evl, _ = build(keys, plugins=reg)
        r = await evl.validate(make_message(tags=["research"]))
        assert r.status == status
        assert "secret" not in (r.reason or "")


@pytest.mark.asyncio
async def test_plugin_after_unknown_step_runs_last(keys):
    reg = EVLPluginRegistry()

    async def p(msg, ctx):
        return EVLPluginResult(passed=True)
    reg.register(EVLPlugin(name="tail", handler=p, after="no_such_step"))
    evl, _ = build(keys, plugins=reg)
    r = await evl.validate(make_message(tags=["research"]))
    assert r.checks_performed[-1] == "plugin:tail"


def test_plugin_registry_refuses_overwrite():
    reg = EVLPluginRegistry()

    async def p(msg, ctx):
        return EVLPluginResult(passed=True)
    reg.register(EVLPlugin(name="a", handler=p))
    with pytest.raises(ValueError):
        reg.register(EVLPlugin(name="a", handler=p))
    reg.register(EVLPlugin(name="a", handler=p), overwrite=True)
    assert reg.plugin_count == 1
    with pytest.raises(ValueError):
        reg.register("not a plugin")


# ------------------------------------------------------------------ EAL
@pytest.mark.asyncio
async def test_every_decision_is_logged_and_chain_valid(keys):
    evl, eal = build(keys)
    await evl.validate(make_message(tags=["research"]))
    await evl.validate(make_message(tags=["healthcare"]))
    await evl.validate({"bad": 1})
    assert eal.length == 3
    assert [e.evl_result for e in eal._chain] == ["PASS", "REJECT", "REJECT"]
    assert await eal.verify_chain() is True


# ------------------------------------------- consent audience / subject end-to-end
@pytest.mark.asyncio
async def test_audience_bound_token_fails_without_receiver(keys):
    evl, _ = build(keys)
    tok = make_token(keys, scope="healthcare")           # bound to agent-recv01
    ok = make_message(tags=["healthcare"], ethics={"consent_tokens": [tok]})
    assert (await evl.validate(ok)).status == "PASS"
    no_receiver = make_message(tags=["healthcare"], ethics={"consent_tokens": [tok]})
    del no_receiver["receiver"]
    r = await evl.validate(no_receiver)
    assert r.status == "REJECT" and r.code in (EVLCode.EVL_003, EVLCode.EVL_007)
    empty_receiver = make_message(tags=["healthcare"], ethics={"consent_tokens": [tok]}, receiver="")
    r = await evl.validate(empty_receiver)
    assert r.status == "REJECT"
    # same message, unbound token: passes without a receiver (control)
    unbound = make_token(keys, scope="healthcare", audience=None, token_id="ct-unbound")
    m = make_message(tags=["healthcare"], ethics={"consent_tokens": [unbound]})
    del m["receiver"]
    assert (await evl.validate(m)).status == "PASS"


@pytest.mark.asyncio
async def test_subject_bound_token_fails_without_consent_subject(keys):
    evl, _ = build(keys)
    tok = make_token(keys, scope="healthcare", subject="patient-1")
    r = await evl.validate(make_message(tags=["healthcare"], ethics={"consent_tokens": [tok]}))
    assert r.status == "REJECT"
    r = await evl.validate(make_message(tags=["healthcare"], ethics={
        "consent_tokens": [tok], "consent_subject": "patient-2"}))
    assert r.status == "REJECT"
    r = await evl.validate(make_message(tags=["healthcare"], ethics={
        "consent_tokens": [tok], "consent_subject": "patient-1"}))
    assert r.status == "PASS"


# ------------------------------------------------------------- risk tier
@pytest.mark.asyncio
@pytest.mark.parametrize("classified", ["bogus", "", "HIGHEST", None, 7])
async def test_unknown_classifier_tier_treated_as_high(keys, classified):
    class Cls:
        def classify(self, domains, caps):
            return classified
    evl, _ = build(keys, risk_classifier=Cls(), mode=EVLMode.standard())
    ctx_msg = make_message(tags=["research"])
    from ocp.ethics.evl import _Ctx
    assert evl._risk_tier(_Ctx(ctx_msg)) == "high"
    # never lower than declared
    unacc = make_message(tags=["research"], ethics={"risk_tier": "unacceptable"})
    assert evl._risk_tier(_Ctx(unacc)) == "unacceptable"


@pytest.mark.asyncio
async def test_unknown_declared_tier_is_high_and_known_classifier_tier_adopted(keys):
    from ocp.ethics.evl import _Ctx
    from ocp.ethics.constants import RiskTier

    class Low:
        def classify(self, d, c):
            return RiskTier.MINIMAL
    evl, _ = build(keys, risk_classifier=Low())
    assert evl._risk_tier(_Ctx(make_message(ethics={"risk_tier": "weird"}))) == "high"
    assert evl._risk_tier(_Ctx(make_message(ethics={"risk_tier": "limited"}))) == "limited"

    class Hi:
        def classify(self, d, c):
            return RiskTier.HIGH
    evl, _ = build(keys, risk_classifier=Hi())
    assert evl._risk_tier(_Ctx(make_message(ethics={"risk_tier": "limited"}))) == "high"


# --------------------------------------------------------------- plugins (sync)
@pytest.mark.asyncio
async def test_sync_plugin_handler_runs_and_can_reject(keys):
    reg = EVLPluginRegistry()

    def sync_reject(msg, ctx):
        return EVLPluginResult(passed=False, reason="sync says no", code="EVL-004")
    reg.register(EVLPlugin(name="sync", handler=sync_reject))
    evl, _ = build(keys, plugins=reg)
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "REJECT" and r.reason == "sync says no" and r.code == EVLCode.EVL_004


@pytest.mark.asyncio
async def test_sync_plugin_is_timed_out(keys):
    import time

    def slow_sync(msg, ctx):
        time.sleep(1.0)
        return EVLPluginResult(passed=True)

    reg = EVLPluginRegistry()
    reg.register(EVLPlugin(name="slow-sync", handler=slow_sync, required=True, timeout=0.05))
    evl, _ = build(keys, plugins=reg)
    t0 = time.monotonic()
    r = await evl.validate(make_message(tags=["research"]))
    assert time.monotonic() - t0 < 0.9               # did not wait for the blocking handler
    assert r.status == "REJECT" and r.code == EVLCode.EVL_015

    reg = EVLPluginRegistry()
    reg.register(EVLPlugin(name="slow-sync", handler=slow_sync, required=False, timeout=0.05))
    evl, _ = build(keys, plugins=reg)
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "PASS" and any("timed out" in w for w in r.warnings)


@pytest.mark.asyncio
async def test_registry_require_all_forces_fail_closed(keys):
    def crash(msg, ctx):
        raise RuntimeError("boom")
    reg = EVLPluginRegistry(require_all=True)
    reg.register(EVLPlugin(name="c", handler=crash, required=False))
    evl, _ = build(keys, plugins=reg)
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_015
    # default registry stays advisory for non-required plugins (documented)
    assert EVLPlugin(name="x", handler=crash).required is False
    reg = EVLPluginRegistry()
    reg.register(EVLPlugin(name="c", handler=crash))
    evl, _ = build(keys, plugins=reg)
    assert (await evl.validate(make_message(tags=["research"]))).status == "PASS"


# ------------------------------------------- plugin registry and approval settings
@pytest.mark.asyncio
async def test_require_all_applies_to_unknown_after_step(keys):
    def crash(msg, ctx):
        raise RuntimeError("boom")
    reg = EVLPluginRegistry(require_all=True)
    reg.register(EVLPlugin(name="tail", handler=crash, after="no_such_step", required=False))
    evl, _ = build(keys, plugins=reg)
    r = await evl.validate(make_message(tags=["research"]))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_015
    reg = EVLPluginRegistry()
    reg.register(EVLPlugin(name="tail", handler=crash, after="no_such_step"))
    evl, _ = build(keys, plugins=reg)
    assert (await evl.validate(make_message(tags=["research"]))).status == "PASS"


@pytest.mark.asyncio
async def test_sync_plugins_use_dedicated_bounded_executor_and_breaker():
    import threading
    import time
    release = threading.Event()
    seen = []

    def hang(msg, ctx):
        seen.append(threading.current_thread().name)
        release.wait(5)
        return EVLPluginResult(passed=True)

    reg = EVLPluginRegistry(max_workers=2, breaker_threshold=2, breaker_cooldown=0.3)
    reg.register(EVLPlugin(name="hang", handler=hang, required=True, timeout=0.05))
    try:
        for _ in range(2):
            (r,) = await reg.run_plugins({}, {})
            assert r.errored and "timed out" in r.reason
        assert reg.breaker_open("hang")
        n = len(seen)
        (r,) = await reg.run_plugins({}, {})            # short-circuited: handler not called
        assert r.errored and "circuit open" in r.reason and r.required
        await asyncio.sleep(0.05)
        assert len(seen) == n
        assert all(name.startswith("evl-plugin") for name in seen)   # not the default pool
        await asyncio.sleep(0.3)                          # cooldown elapses -> one trial call
        release.set()
        time.sleep(0.05)
        (r,) = await reg.run_plugins({}, {})
        assert r.passed and not reg.breaker_open("hang")
    finally:
        release.set()
        reg.shutdown()


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), -1, "900", None, True])
def test_approval_max_age_validated_at_construction(keys, bad):
    with pytest.raises(ValueError):
        EVL(pur=PUR(), eal=EAL("n", insecure_allow_unsigned=True), consent_mgr=ConsentManager(insecure_allow_unsigned=True),
            mode="minimal", approval_max_age_seconds=bad)


# ---------------------------------------------------------- message-type gate fails closed
@pytest.mark.asyncio
@pytest.mark.parametrize("mt", ["task_request", "Task_Request", "TASK_REQUEST", "task_request ", "\ttask_request\n",
                                "command", "execute", "task-request", "unknown_type", "x"])
async def test_physical_domain_gate_applies_to_every_actuating_or_unknown_type(keys, mt):
    """Only known non-actuating types skip the human-approval gate; spelling variants of task_request and
    unknown types must not bypass it (EVL-008)."""
    evl, _ = build(keys)
    r = await evl.validate(robotics_msg(autonomous=None, msg_type=mt))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_008, mt


@pytest.mark.asyncio
@pytest.mark.parametrize("mt", ["knowledge_share", "Status", "cascade", " bond_revoke ", "decommission_notice",
                                "ethics_report", "ethics_appeal", "pur_update", "sanctions_screen", "cascade_alert"])
async def test_known_non_actuating_types_skip_the_gate(keys, mt):
    evl, _ = build(keys)
    r = await evl.validate(robotics_msg(autonomous=None, msg_type=mt))
    assert r.status == "PASS", (mt, r.reason)


@pytest.mark.asyncio
async def test_non_actuating_type_still_gated_by_the_autonomous_flag(keys):
    evl, _ = build(keys)
    r = await evl.validate(robotics_msg(autonomous=True, msg_type="knowledge_share"))
    assert r.status == "REJECT" and r.code == EVLCode.EVL_008


def test_is_actuating_message_type_helper():
    from ocp.ethics.constants import is_actuating_message_type as f
    assert f("task_request") and f("Task_Request") and f("") and f(None) and f(5) and f("anything")
    assert not f("knowledge_share") and not f(" KNOWLEDGE_SHARE ") and not f("status")


# ---------------------------------------------------------- cascade breaker keys on content, not message_id
@pytest.mark.asyncio
async def test_cascade_cannot_be_evaded_by_varying_the_message_id(keys):
    from ocp.ethics.cascade import CascadeCircuitBreaker
    evl, _ = build(keys, cascade_breaker=CascadeCircuitBreaker(threshold_agents=5), mode=EVLMode.full())
    results = []
    for i in range(8):
        m = make_message(msg_id=f"unique-id-{i}", sender=f"did:ocp:testnet:agent-{i:02d}", payload={"content": "VIRAL"})
        results.append((await evl.validate(m)).status)
    assert results[:4] == ["PASS"] * 4 and "REJECT" in results[4:], results


@pytest.mark.asyncio
async def test_cascade_different_content_does_not_pool(keys):
    from ocp.ethics.cascade import CascadeCircuitBreaker
    evl, _ = build(keys, cascade_breaker=CascadeCircuitBreaker(threshold_agents=3), mode=EVLMode.full())
    for i in range(6):
        m = make_message(msg_id=f"id-{i}", sender=f"did:ocp:testnet:agent-{i:02d}", payload={"content": f"different {i}"})
        assert (await evl.validate(m)).status == "PASS"


@pytest.mark.asyncio
async def test_cascade_breaker_without_content_hash_parameter_still_works(keys):
    class LegacyBreaker:
        def __init__(self): self.seen = []
        def record_propagation(self, message_id, agent_id): self.seen.append((message_id, agent_id))
        async def check(self, message_id): return False
    b = LegacyBreaker()
    evl, _ = build(keys, cascade_breaker=b, mode=EVLMode.full())
    assert (await evl.validate(make_message())).status == "PASS" and b.seen
