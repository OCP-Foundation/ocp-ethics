"""Config, exceptions, events, modes, shared helpers."""
import copy
import pickle

import pytest

from ocp.ethics import exceptions as ex
from ocp.ethics.config import OCPAgentConfig
from ocp.ethics.constants import (
    EVLCode, RiskTier, REGULATED_DOMAINS, domain_matches, format_timestamp,
    normalize_tags, parse_timestamp, regulated_domains_in,
)
from ocp.ethics.events import EventBus, OCPEvent
from ocp.ethics.evl_modes import EVLMode


# ----------------------------------------------------------------- config
def test_config_empty_yaml_gives_defaults(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "c.yml"
    p.write_text("", encoding="utf-8")
    assert OCPAgentConfig.load(str(p)) == OCPAgentConfig()
    p.write_text("# only a comment\n", encoding="utf-8")
    assert OCPAgentConfig.load(str(p)) == OCPAgentConfig()


def test_config_roundtrip(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "c.yml"
    c = OCPAgentConfig(agent_name="a", ethics_contact="e@x", evl_mode="full", domains=["x"])
    c.save(str(p))
    assert OCPAgentConfig.load(str(p)) == c


def test_config_unknown_keys_error():
    with pytest.raises(ex.ConfigError, match="unknown"):
        OCPAgentConfig.from_dict({"agent_name": "a", "evl_modee": "full"})


@pytest.mark.parametrize("d", [{"listen_port": "8420"}, {"strict_bias": "yes"}, {"domains": "x"},
                               {"eal_retention_days": True}, {"agent_name": 5}])
def test_config_type_errors(d):
    with pytest.raises(ex.ConfigError):
        OCPAgentConfig.from_dict(d)


@pytest.mark.parametrize("mode", ["", "FULLISH", "custom", None, 3])
def test_config_invalid_mode(mode):
    with pytest.raises(ex.ConfigError):
        OCPAgentConfig.from_dict({"evl_mode": mode})


def test_config_non_mapping_and_validate():
    with pytest.raises(ex.ConfigError):
        OCPAgentConfig.from_dict(["a"])
    ok, issues = OCPAgentConfig(agent_name="a", ethics_contact="e").validate()
    assert ok and not issues
    c = OCPAgentConfig(agent_name="a", ethics_contact="e")
    c.evl_mode = "bogus"
    c.listen_port = 70000
    ok, issues = c.validate()
    assert not ok and len(issues) == 2
    c.listen_port = "x"
    assert c.validate()[0] is False


# ------------------------------------------------------------- exceptions
@pytest.mark.parametrize("e", [
    ex.EthicsError("m", code=EVLCode.EVL_001),
    ex.EVLRejection(EVLCode.EVL_007, "reason", message_id="m1", remediation="fix"),
    ex.ProhibitedUseViolation(EVLCode.EVL_006, "bad"),
    ex.ConsentError("no consent", message_id="m"),
    ex.HITLRequired("need human"),
    ex.CascadeTriggered("msg-1", 51),
    ex.SanctionsViolation("sanctioned"),
    ex.ModelCollapseRisk("collapse"),
    ex.EALIntegrityError("broken"),
])
def test_exceptions_pickle_and_copy(e):
    for clone in (pickle.loads(pickle.dumps(e)), copy.deepcopy(e), copy.copy(e)):
        assert type(clone) is type(e)
        assert str(clone) == str(e)
        assert clone.code == e.code and clone.severity == e.severity
        assert getattr(clone, "message_id", None) == getattr(e, "message_id", None)
        assert getattr(clone, "remediation", None) == getattr(e, "remediation", None)
        assert getattr(clone, "agent_count", None) == getattr(e, "agent_count", None)


# ------------------------------------------------------------------ events
@pytest.mark.asyncio
async def test_handler_called_once_per_event_with_many_subscriptions():
    bus = EventBus()
    for i in range(3):
        bus.subscribe(f"s{i}", ["knowledge.shared"])
    calls = []
    bus.on("knowledge.shared", lambda e, s: calls.append(e.event_id))
    await bus.publish(OCPEvent("knowledge.shared", "src"))
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_handler_failure_isolated():
    bus = EventBus()
    bus.subscribe("s", ["x"])
    seen = []

    async def bad(e, s):
        raise RuntimeError("boom")

    async def good(e, s):
        seen.append(e)
    bus.on("x", bad)
    bus.on("x", good)
    await bus.publish(OCPEvent("x", "src"))
    assert len(seen) == 1 and len(bus.handler_errors) == 1


@pytest.mark.asyncio
async def test_handler_may_modify_subscriptions_and_handlers_while_publishing():
    bus = EventBus()
    bus.subscribe("s", ["x"])
    seen = []

    def h(e, s):
        bus.subscribe("late", ["x"])
        bus.on("x", lambda *_: seen.append("late-handler"))
        seen.append("h")
    bus.on("x", h)
    await bus.publish(OCPEvent("x", "src"))
    assert seen == ["h"]


@pytest.mark.asyncio
async def test_filters_unsubscribe_and_bounded_log():
    bus = EventBus(max_log=5)
    s = bus.subscribe("s", ["x"], filters={"d": 1})
    got = []
    bus.on("x", lambda e, sub: got.append(e))
    await bus.publish(OCPEvent("x", "a", {"d": 2}))
    await bus.publish(OCPEvent("x", "a", {"d": 1}))
    assert len(got) == 1
    bus.unsubscribe(s.subscription_id)
    await bus.publish(OCPEvent("x", "a", {"d": 1}))
    assert len(got) == 1
    for i in range(20):
        await bus.publish(OCPEvent("y", "a", {"i": i}))
    assert len(bus._log) == 5
    assert bus.get_events(limit=0) == []
    assert len(bus.get_events("y", limit=2)) == 2


# ------------------------------------------------------------------- modes
def test_mode_from_risk_tier_unknown_is_full():
    assert EVLMode.from_risk_tier("garbage").name == "full"
    assert EVLMode.from_risk_tier(None).name == "full"
    assert EVLMode.from_risk_tier(42).name == "full"
    assert EVLMode.from_risk_tier("HIGH ").name == "full"
    assert EVLMode.from_risk_tier("limited").name == "standard"
    assert EVLMode.from_risk_tier(RiskTier.LIMITED).name == "standard"
    assert EVLMode.from_risk_tier("minimal").name == "minimal"
    assert EVLMode.from_risk_tier(RiskTier.UNACCEPTABLE).name == "full"


def test_mode_custom_and_unknown_steps():
    m = EVLMode.custom(cascade_check=True, prohibited_use_scan=False, consent_verification=False)
    assert m.is_step_enabled("prohibited_use_scan") and m.is_step_enabled("consent_verification")
    assert m.is_step_enabled("cascade_check") and not m.is_step_enabled("bias_check")
    assert not m.is_step_enabled("nonexistent")
    with pytest.raises(ValueError):
        EVLMode.custom(bogus=True)
    with pytest.raises(ValueError):
        EVLMode.from_name("nope")


# --------------------------------------------------------- shared helpers
def test_domain_matching_helpers():
    assert domain_matches("healthcare.imaging", "healthcare")
    assert domain_matches("healthcare", "healthcare")
    assert not domain_matches("healthcarex", "healthcare")
    assert not domain_matches("", "healthcare") and not domain_matches("healthcare", "")
    assert normalize_tags([" A ", "a", "", None, 5, "B"]) == ["a", "b"]
    assert normalize_tags("healthcare") == []
    assert regulated_domains_in(["Healthcare.Imaging", "finance", "research"]) == {"healthcare.imaging", "finance"}
    assert {"healthcare.pharmacology", "healthcare.mental_health",
            "legal.contract_analysis", "finance"} <= REGULATED_DOMAINS


def test_eal_codes_are_unique_and_formatted():
    values = [c.value for c in EVLCode]
    assert len(values) == len(set(values))
    assert all(v.startswith("EVL-") and len(v) == 7 for v in values)
    assert {"EVL-013", "EVL-014", "EVL-015"} <= set(values)


def test_timestamp_helpers():
    assert parse_timestamp("2026-11-05T12:00:00") is None        # naive
    assert parse_timestamp("nope") is None and parse_timestamp(None) is None
    assert format_timestamp(parse_timestamp("2026-11-05T12:00:00z")) == "2026-11-05T12:00:00.000Z"


def test_default_evl_mode_includes_the_human_approval_gate():
    """The default must not turn the autonomy gate off ("minimal" disables it)."""
    from ocp.ethics.evl_modes import EVLMode
    cfg = OCPAgentConfig()
    assert cfg.evl_mode == "standard"
    assert EVLMode.from_name(cfg.evl_mode).is_step_enabled("autonomy_gate")
