"""Security regression tests: consensus_integrity, trust_anti_gaming, model_collapse, message_ethics,
compliance_checker, transparency, synthetic, training_provenance and the smaller extension modules."""
import asyncio
import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ocp.ethics.consensus_integrity import ConsensusIntegrityChecker
from ocp.ethics.trust_anti_gaming import TrustAntiGaming
from ocp.ethics.model_collapse import ModelCollapsePreventor
from ocp.ethics.message_ethics import EthicsMetadataValidator
from ocp.ethics.compliance_checker import EthicalComplianceChecker
from ocp.ethics.transparency import TransparencyCard
from ocp.ethics.synthetic import SyntheticContentLabeler, SyntheticLabel
from ocp.ethics.training_provenance import TrainingProvenanceValidator
from ocp.ethics.did_ext import DIDDocumentEthicsExtension
from ocp.ethics.agent_card import AgentCardConverter
from ocp.ethics.agent_record_ext import AgentRecordEthicsExtension
from ocp.ethics.bias import BiasValidator
from ocp.ethics.bond_ethics import BondEthicsExtension
from ocp.ethics.cognitive import CognitiveDataProtector
from ocp.ethics.compute_footprint import ComputeFootprint, ComputeFootprintTracker
from ocp.ethics.dual_use import DualUseClassifier, DualUseLevel
from ocp.ethics.emergent_behavior import EmergentBehaviorDetector
from ocp.ethics.knowledge_expiry import KnowledgeExpiryChecker
from ocp.ethics.marketplace import KnowledgeMarketplace
from ocp.ethics.notifications import Notification, NotificationManager
from ocp.ethics.observability import EthicsObservability
from ocp.ethics.power_dynamics import PowerDynamicsMonitor

SCHEMAS = Path(__file__).resolve().parent.parent / "schemas" / "ethics"


def run(c):
    return asyncio.run(c)


# ---------------- consensus_integrity ----------------

class TestConsensus:
    def test_duplicate_vote_not_counted(self):
        c = ConsensusIntegrityChecker()
        assert c.record_vote("c1", "a", "yes") == 1.0
        assert c.record_vote("c1", "a", "no") == 0.0
        assert [v for v in c.all_violations if v.violation_type == "duplicate_vote"]
        assert c.effective_weights("c1") == {"a": 1.0}
        # same agent may vote in a different consensus
        assert c.record_vote("c2", "a", "yes") == 1.0

    def test_caller_timestamp_ignored(self):
        c = ConsensusIntegrityChecker()
        # callers try to spread votes far apart in time to dodge the 60s bloc window
        c.record_vote("c", "a1", "yes", "org", timestamp=1.0)
        c.record_vote("c", "a2", "yes", "org", timestamp=100_000.0)
        w = c.record_vote("c", "a3", "yes", "org", timestamp=900_000.0)
        assert w == 0.5

    def test_every_vote_in_bloc_downweighted(self):
        c = ConsensusIntegrityChecker()
        first = c.record_vote("c", "a1", "yes", "org")
        c.record_vote("c", "a2", "yes", "org")
        assert first == 1.0
        c.record_vote("c", "a3", "yes", "org")
        assert c.effective_weights("c") == {"a1": 0.5, "a2": 0.5, "a3": 0.5}
        blocs = [v for v in c.all_violations if v.violation_type == "coordinated_bloc"]
        assert len(blocs) == 1 and set(blocs[0].agents) == {"a1", "a2", "a3"}

    def test_other_org_or_other_vote_not_in_bloc(self):
        c = ConsensusIntegrityChecker()
        c.record_vote("c", "a1", "yes", "org")
        c.record_vote("c", "a2", "yes", "org")
        c.record_vote("c", "b1", "yes", "other-org")
        c.record_vote("c", "a4", "no", "org")
        assert c.effective_weights("c")["b1"] == 1.0 and c.effective_weights("c")["a4"] == 1.0
        assert c.effective_weights("c")["a1"] == 1.0

    def test_bloc_outside_window_not_flagged(self):
        t = [1000.0]
        c = ConsensusIntegrityChecker(clock=lambda: t[0])
        for i in range(3):
            c.record_vote("c", f"a{i}", "yes", "org")
            t[0] += 120
        assert set(c.effective_weights("c").values()) == {1.0}

    def test_abstention_respects_deadline_and_reports_once(self):
        t = [1000.0]
        c = ConsensusIntegrityChecker(clock=lambda: t[0])
        c.record_invitation("c", "lazy"); c.record_invitation("c", "voter")
        c.record_vote("c", "voter", "yes")
        assert c.check_abstention("c", deadline=2000.0) == []       # before deadline
        t[0] = 3000.0
        v = c.check_abstention("c", deadline=2000.0)
        assert [x.agents for x in v] == [["lazy"]]
        assert c.check_abstention("c", deadline=2000.0) == []       # not duplicated

    def test_input_validation_and_bounds(self):
        c = ConsensusIntegrityChecker()
        with pytest.raises(ValueError):
            c.record_vote("", "a", "yes")
        c.MAX_CONSENSUSES = 5
        for i in range(20):
            c.record_vote(f"c{i}", "a", "yes")
        assert len(c._votes) <= 5

    def test_bond_terms(self):
        c = ConsensusIntegrityChecker()
        assert c.validate_bond_terms({"permissions": {"x": "require vote yes"}}).violation_type == "vote_selling"
        assert c.validate_bond_terms({"permissions": {"read": True}}) is None
        assert c.validate_bond_terms("garbage").violation_type == "invalid_bond_record"


# ---------------- trust_anti_gaming ----------------

class TestAntiGaming:
    def test_pair_comparison_is_exact_not_substring(self):
        m = TrustAntiGaming()
        m.check_vouch("a", "b"); m.check_vouch("b", "a")   # one reciprocal pair involving 'a'
        # a different agent whose id is a substring of pair text must not inherit those pairs
        flags = []
        for other in ("c", "d"):
            m.check_vouch("x", other); flags += m.check_vouch(other, "x")
        # agent 'ab' / 'a' substring collisions: 'a' appears inside "ab:ba"-style keys
        m.check_vouch("ab", "zz"); out = m.check_vouch("zz", "ab")
        assert not any(f.auto_invalidated for f in out)

    def test_substring_agent_id_no_false_invalidation(self):
        from ocp.ethics.constants import VOUCH_TRADING_FLAG_THRESHOLD as T
        m = TrustAntiGaming()
        # 'abc' has T reciprocal pairs; 'a' (a substring of 'abc') has just one
        for i in range(T):
            m.check_vouch(f"p{i}", "abc"); m.check_vouch("abc", f"p{i}")
        m.check_vouch("q", "a")
        out = m.check_vouch("a", "q")   # a's single reciprocal pair; must not inherit abc's pairs
        assert any(f.flag_type == "vouch_trading" for f in out)
        assert not any(f.auto_invalidated for f in out)

    def test_auto_invalidate_at_threshold_still_works(self):
        from ocp.ethics.constants import VOUCH_TRADING_FLAG_THRESHOLD as T
        m = TrustAntiGaming()
        last = []
        for i in range(T):
            m.check_vouch(f"p{i}", "abc"); last = m.check_vouch("abc", f"p{i}")
        assert any(f.auto_invalidated for f in last)

    def test_self_vouch_flagged(self):
        flags = TrustAntiGaming().check_vouch("a", "a")
        assert flags and flags[0].flag_type == "sybil_vouching" and flags[0].auto_invalidated

    def test_history_bounded(self):
        m = TrustAntiGaming()
        m.MAX_VOUCHES_PER_AGENT = 50
        for i in range(500):
            m.check_vouch("a", f"s{i}")
        assert len(m._vouches["a"]) == 50
        m.MAX_TRUST_HISTORY = 20
        for i in range(200):
            m.check_trust_change("agent", 0.5, 0.5)
        assert len(m._trust_history["agent"]) <= 20
        m.MAX_FLAGS = 10
        for i in range(100):
            m.check_vouch("self", "self")
        assert len(m.all_flags) <= 10

    def test_agent_table_bounded(self):
        m = TrustAntiGaming()
        m.MAX_AGENTS = 10
        for i in range(100):
            m.check_vouch(f"att{i}", f"sub{i}")
        assert len(m._vouches) <= 10

    def test_inflation_and_validation(self):
        m = TrustAntiGaming()
        assert m.check_trust_change("a", 0.1, 0.9).flag_type == "trust_inflation"
        with pytest.raises(ValueError):
            m.check_trust_change("a", "x", 0.5)
        with pytest.raises(ValueError):
            m.check_trust_change("a", 0.1, float("nan"))
        with pytest.raises(ValueError):
            m.check_vouch("", "b")


# ---------------- model_collapse ----------------

class TestModelCollapse:
    def test_feedback_loop_detected(self):
        p = ModelCollapsePreventor()
        p.register_own_embedding([1.0, 0.0, 0.0])
        ok, _ = p.check_feedback_loop([0.99, 0.01, 0.0])
        assert not ok
        assert p.check_feedback_loop([0.0, 1.0, 0.0])[0]

    def test_error_fails_closed(self):
        p = ModelCollapsePreventor()
        p.register_own_embedding([1.0, 0.0])
        for bad in (["a", "b"], None, [float("nan"), 1.0], [], [float("inf"), 0.0]):
            ok, msg = p.check_feedback_loop(bad)
            assert not ok and "fail" in msg.lower()

    def test_invalid_registration_rejected(self):
        with pytest.raises(ValueError):
            ModelCollapsePreventor().register_own_embedding([float("nan")])

    def test_pure_python_fallback_when_numpy_missing(self, monkeypatch):
        import ocp.ethics.model_collapse as mc
        monkeypatch.setattr(mc, "np", None)
        p = ModelCollapsePreventor()
        p.register_own_embedding([1.0, 0.0])
        assert not p.check_feedback_loop([1.0, 0.0])[0]
        assert p.check_feedback_loop([0.0, 1.0])[0]

    def test_module_imports_without_numpy(self):
        import subprocess, sys
        code = ("import sys; sys.modules['numpy']=None; "
                "from ocp.ethics.model_collapse import ModelCollapsePreventor as M; m=M(); "
                "m.register_own_embedding([1,0]); print(m.check_feedback_loop([1,0])[0])")
        import os, pathlib
        sdk = str(pathlib.Path(__file__).resolve().parents[1] / "sdk" / "python")
        env = {**os.environ, "PYTHONPATH": sdk + os.pathsep + os.environ.get("PYTHONPATH", "")}
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                             env=env)
        assert out.returncode == 0, out.stderr
        assert out.stdout.strip() == "False"

    @pytest.mark.parametrize("ratio", [float("nan"), -0.1, 1.5, "0.5", None, True, float("inf")])
    def test_bad_ratio_rejected(self, ratio):
        assert not ModelCollapsePreventor().check_ocp_source_ratio(ratio)[0]

    @pytest.mark.parametrize("prov", [None, "x", {"generation_count": "1"}, {"generation_count": -1},
                                      {"generation_count": 1.5}, {"generation_count": True}])
    def test_bad_generation_count_rejected(self, prov):
        assert not ModelCollapsePreventor().check_generation_count(prov)[0]

    def test_increment_validates(self):
        with pytest.raises(ValueError):
            ModelCollapsePreventor.increment_generation({"generation_count": "x"})


# ---------------- message_ethics ----------------

def good_token(**over):
    now = datetime.now(timezone.utc)
    t = {"token_id": "ct-1", "scope": "healthcare", "basis": "irb_approval",
         "issued_at": (now - timedelta(days=1)).isoformat(), "expires_at": (now + timedelta(days=30)).isoformat(),
         "issuer": "did:ocp:test:issuer", "signature": "sig"}
    t.update(over)
    return t


class TestMessageEthicsValidator:
    v = EthicsMetadataValidator()

    @pytest.mark.parametrize("junk", [None, "string", 5, [], [1, 2]])
    def test_non_dict_reported_not_raised(self, junk):
        ok, issues = self.v.validate(junk)
        assert not ok and issues

    def test_nested_wrong_types_reported_not_raised(self):
        ethics = {"consent_tokens": "nope", "human_approval": "x", "synthetic_content": [1],
                  "compute_footprint": 3, "evl_result": "PASS", "bias_disclosure": 7,
                  "psychological_profile_consent": "yes", "cognitive_data_classification": "false",
                  "risk_tier": ["high"], "dual_use_assessment": {"a": 1}}
        ok, issues = self.v.validate(ethics, "ocp_ethical")
        assert not ok and len(issues) >= 9

    def test_non_dict_token_reported(self):
        ok, issues = self.v.validate({"consent_tokens": ["str", 5, None]})
        assert not ok and len(issues) == 3

    def test_valid_token_passes(self):
        assert self.v.validate({"consent_tokens": [good_token()]}) == (True, [])

    @pytest.mark.parametrize("over,needle", [
        ({"token_id": "tok-1"}, "ct-"),
        ({"signature": ""}, "signature"),
        ({"scope": "  "}, "scope"),
        ({"basis": "because"}, "basis"),
        ({"issuer": "did:web:x"}, "issuer"),
        ({"expires_at": "yesterday"}, "expires_at"),
        ({"issued_at": 12345}, "issued_at"),
        ({"expires_at": "2000-01-01T00:00:00Z"}, "expired"),
    ])
    def test_consent_token_real_field_validation(self, over, needle):
        ok, issues = self.v.validate({"consent_tokens": [good_token(**over)]})
        assert not ok and any(needle in i for i in issues)

    def test_expiry_before_issue_rejected(self):
        now = datetime.now(timezone.utc)
        t = good_token(issued_at=(now + timedelta(days=5)).isoformat(), expires_at=(now + timedelta(days=1)).isoformat())
        assert not self.v.validate({"consent_tokens": [t]})[0]

    def test_string_false_is_not_a_boolean(self):
        sc = {"is_synthetic": "false", "generation_method": "m", "generating_agent": "did:ocp:a",
              "generated_at": "2026-01-01T00:00:00Z"}
        ok, issues = self.v.validate({"synthetic_content": sc})
        assert not ok and any("boolean" in i for i in issues)
        ok, issues = self.v.validate({"cognitive_data_classification": "false"})
        assert not ok

    def test_synthetic_agent_pattern(self):
        sc = {"is_synthetic": True, "generation_method": "m", "generating_agent": "agent-a",
              "generated_at": "2026-01-01T00:00:00Z"}
        assert not self.v.validate({"synthetic_content": sc})[0]
        sc["generating_agent"] = "did:ocp:testnet:a"
        assert self.v.validate({"synthetic_content": sc})[0]

    def test_human_approval_validation(self):
        ha = {"approver_id": "h", "approved_at": "not-a-date", "method": "m", "signature": "s"}
        assert not self.v.validate({"human_approval": ha})[0]
        ha["approved_at"] = "2026-01-01T00:00:00Z"
        assert self.v.validate({"human_approval": ha})[0]
        assert not self.v.validate({"human_approval": {"approver_id": ""}})[0]

    def test_evl_result_validation(self):
        er = {"status": "MAYBE", "checks_performed": "a", "timestamp": "x"}
        ok, issues = self.v.validate({"evl_result": er})
        assert not ok and len(issues) == 3
        er = {"status": "PASS", "checks_performed": [], "timestamp": "2026-01-01T00:00:00Z"}
        assert self.v.validate({"evl_result": er})[0]

    def test_footprint_negative_nan_bool_rejected(self):
        for bad in (-1, float("nan"), True, "5"):
            assert not self.v.validate({"compute_footprint": {"energy_kwh": bad}})[0]

    def test_ethical_level_required_fields(self):
        ok, issues = self.v.validate({}, "ocp_ethical")
        assert not ok and len(issues) == 2

    def test_unhashable_values_do_not_raise(self):
        assert not self.v.validate({"risk_tier": {"a": 1}})[0]
        assert not self.v.validate({"dual_use_assessment": ["x"]})[0]


# ---------------- compliance_checker ----------------

GOOD_CONFIG = {"ethics": {"enabled": True, "evl": {"enabled": True},
                          "eal": {"storage_backend": "sqlite", "database_url": "x", "retention_days": 365},
                          "pur": {"sync_interval_hours": 24}}}
GOOD_RECORD = {"ethics_contact": "e@t.com", "evl_enabled": True, "risk_tier": "high",
               "transparency_card_url": "https://t.com/card"}
GOOD_DID = {"service": [{"type": "OCPEthicsContact"}, {"type": "OCPTransparencyCard"}]}


class TestComplianceChecker:
    c = EthicalComplianceChecker()

    def test_good_passes(self):
        assert self.c.check(GOOD_CONFIG, GOOD_RECORD, GOOD_DID).passed

    @pytest.mark.parametrize("junk", [None, "x", 5, [], [("ethics", {})]])
    def test_non_dict_config_fails_not_raises(self, junk):
        r = self.c.check(junk)
        assert not r.passed and "ethics_module_enabled" in r.checks_failed

    def test_string_false_not_truthy(self):
        import copy
        cfg = copy.deepcopy(GOOD_CONFIG)
        cfg["ethics"]["enabled"] = "false"
        cfg["ethics"]["evl"]["enabled"] = "false"
        r = self.c.check(cfg)
        assert "ethics_module_enabled" in r.checks_failed and "evl_enabled" in r.checks_failed
        rec = dict(GOOD_RECORD, evl_enabled="false")
        assert "agent_evl_enabled" in self.c.check(GOOD_CONFIG, rec).checks_failed

    def test_wrong_types_fail_not_raise(self):
        cfg = {"ethics": {"enabled": True, "evl": "x", "eal": "x", "pur": 7}}
        r = self.c.check(cfg)
        assert not r.passed
        cfg = {"ethics": {"eal": {"retention_days": "365", "storage_backend": 1, "database_url": 2},
                          "pur": {"sync_interval_hours": "24"}}}
        r = self.c.check(cfg)
        assert "eal_retention_365d" in r.checks_failed and "pur_sync_24h" in r.checks_failed
        assert "eal_configured" in r.checks_failed

    def test_missing_pur_interval_fails(self):
        import copy
        cfg = copy.deepcopy(GOOD_CONFIG)
        del cfg["ethics"]["pur"]
        assert "pur_sync_24h" in self.c.check(cfg).checks_failed

    def test_empty_record_and_did_are_checked_not_skipped(self):
        r = self.c.check(GOOD_CONFIG, {}, {})
        assert not r.passed
        assert {"ethics_contact_present", "did_ethics_contact_service"} <= set(r.checks_failed)

    def test_bad_risk_tier_and_malformed_services(self):
        rec = dict(GOOD_RECORD, risk_tier="super-safe")
        assert "risk_tier_classified" in self.c.check(GOOD_CONFIG, rec).checks_failed
        r = self.c.check(GOOD_CONFIG, GOOD_RECORD, {"service": ["x", None, 3]})
        assert not r.passed
        assert not self.c.check(GOOD_CONFIG, GOOD_RECORD, {"service": "oops"}).passed
        assert not self.c.check(GOOD_CONFIG, "not-a-dict", "nope").passed


# ---------------- transparency ----------------

def _schema(name):
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


def _check_card_against_schema(d):
    """Minimal structural check of the card schema (jsonschema may not be installed)."""
    s = _schema("transparency-card.schema.json")
    for req in s["required"]:
        assert req in d, req
    assert re.match(s["properties"]["agent_id"]["pattern"], d["agent_id"])
    assert isinstance(d["known_limitations"], list) and isinstance(d["intended_use_cases"], list)
    assert 0 <= d["ocp_source_ratio"] <= 1
    datetime.fromisoformat(d["last_updated"].replace("Z", "+00:00"))
    for k in d:
        assert k in s["properties"], f"{k} not in schema"
    for k in ("sources", "geographic_coverage", "known_gaps"):
        if k in d["training_data_summary"]:
            assert isinstance(d["training_data_summary"][k], list)


class TestTransparency:
    def test_minimal_card_satisfies_schema(self):
        card = TransparencyCard.minimal("did:ocp:testnet:agent-1")
        d = json.loads(card.to_json())
        _check_card_against_schema(d)
        assert d["agent_id"] == "did:ocp:testnet:agent-1"
        assert card.validate() == (True, [])

    def test_default_card_is_invalid_and_refuses_to_serialise(self):
        card = TransparencyCard()
        ok, issues = card.validate()
        assert not ok
        with pytest.raises(ValueError):
            card.to_json()

    def test_agent_id_pattern(self):
        for bad in ("agent-1", "did:web:x", "", None, 5):
            card = TransparencyCard(agent_id=bad, model_family="m", training_data_summary={"sources": ["s"]},
                                    known_limitations=["l"], intended_use_cases=["u"])
            assert not card.validate()[0]
        with pytest.raises(ValueError):
            TransparencyCard.minimal("agent-1")

    @pytest.mark.parametrize("ratio", [-0.01, 1.01, float("nan"), float("inf"), "0.5", True, None])
    def test_ocp_source_ratio_bounds(self, ratio):
        card = TransparencyCard.minimal("did:ocp:a")
        card.ocp_source_ratio = ratio
        ok, issues = card.validate()
        assert not ok and any("ocp_source_ratio" in i for i in issues)

    @pytest.mark.parametrize("ratio", [0, 0.0, 0.5, 1, 1.0])
    def test_ocp_source_ratio_valid(self, ratio):
        card = TransparencyCard.minimal("did:ocp:a")
        card.ocp_source_ratio = ratio
        assert card.validate()[0]

    def test_geographic_coverage_must_be_list(self):
        card = TransparencyCard.minimal("did:ocp:a")
        card.training_data_summary["geographic_coverage"] = "global"
        assert not card.validate()[0]
        card.training_data_summary["geographic_coverage"] = ["EU", "US"]
        assert card.validate()[0]

    def test_default_timestamp_is_canonical_ms_z(self):
        card = TransparencyCard.minimal("did:ocp:a")
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", card.last_updated)
        assert card.validate()[0]
        assert json.loads(card.to_json())["last_updated"] == card.last_updated
        _check_card_against_schema(json.loads(card.to_json()))

    def test_last_updated_defaults_and_validates(self):
        card = TransparencyCard.minimal("did:ocp:a")
        assert card.last_updated
        card.last_updated = "whenever"
        assert not card.validate()[0]

    def test_full_card_roundtrip_matches_schema(self):
        card = TransparencyCard(agent_id="did:ocp:x:1", model_family="f", model_version="1",
                                training_data_summary={"sources": ["a"], "geographic_coverage": ["EU"],
                                                       "known_gaps": ["g"], "consent_basis": "c", "temporal_range": "2020"},
                                known_limitations=["l"], intended_use_cases=["u"], out_of_scope_uses=["o"],
                                bias_test_results={"x": 1}, compute_footprint_estimate={"kwh": 1}, ocp_source_ratio=0.3)
        d = json.loads(card.to_json())
        _check_card_against_schema(d)
        assert d["known_limitations"] == ["l"] and d["ocp_source_ratio"] == 0.3
        assert d["agent_id"] == "did:ocp:x:1"


# ---------------- synthetic ----------------

class TestSyntheticTimestamp:
    def test_default_generated_at_is_canonical_ms_z(self):
        label = SyntheticContentLabeler().create_label("did:ocp:a", "llm_generated")
        ts = label["generated_at"] if isinstance(label, dict) else label.generated_at
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", ts)
        d = label if isinstance(label, dict) else label.to_dict()
        assert SyntheticContentLabeler().validate_label(d)[0]


class TestSynthetic:
    l = SyntheticContentLabeler()

    @pytest.mark.parametrize("bad", ["agent-1", "", "did:web:x", None, 7, "xdid:ocp:a"])
    def test_create_label_requires_did_ocp(self, bad):
        with pytest.raises(ValueError):
            self.l.create_label(bad, "gpt")

    def test_empty_method_rejected(self):
        with pytest.raises(ValueError):
            self.l.create_label("did:ocp:a", " ")

    def test_label_to_dict_matches_schema_requirements(self):
        d = self.l.create_label("did:ocp:t:a", "gpt", watermark=True).to_dict()
        sch = _schema("ethics-metadata.schema.json")["properties"]["synthetic_content"]
        for r in sch["required"]:
            assert r in d
        assert re.match(sch["properties"]["generating_agent"]["pattern"], d["generating_agent"])
        assert self.l.validate_label(d) == (True, None)

    def test_bare_label_refuses_to_serialise_without_agent(self):
        with pytest.raises(ValueError):
            SyntheticLabel(generation_method="m").to_dict()

    def test_validate_label_enforces_types(self):
        base = {"is_synthetic": True, "generation_method": "m", "generating_agent": "did:ocp:a",
                "generated_at": "2026-01-01T00:00:00Z"}
        assert self.l.validate_label(base)[0]
        for over in ({"generating_agent": "agent-a"}, {"is_synthetic": "false"}, {"is_synthetic": 1},
                     {"generated_at": "later"}, {"generation_method": ""}, {"watermark_id": 5},
                     {"transformations": "a"}, {"transformations": [1]}):
            assert not self.l.validate_label({**base, **over})[0], over

    def test_validate_label_non_dict(self):
        for junk in ("x", [1], 5):
            assert not self.l.validate_label(junk)[0]
        assert not self.l.validate_label(None)[0]

    def test_append_transformation_does_not_mutate_input(self):
        label = {"is_synthetic": True, "transformations": ["a:x"]}
        out = self.l.append_transformation(label, "b", "y")
        assert label["transformations"] == ["a:x"]
        assert out["transformations"] == ["a:x", "b:y"]


# ---------------- training_provenance ----------------

PROV = {"source_agent": "did:ocp:a", "timestamp": "2026-01-01T00:00:00Z", "data_sources": ["pubmed"],
        "collection_methodology": "crawl", "consent_basis": "public", "temporal_range": "2020-2025",
        "geographic_coverage": ["global"], "demographic_coverage": "general", "known_gaps": ["rural"]}


class TestTrainingProvenance:
    v = TrainingProvenanceValidator()

    def test_valid(self):
        assert self.v.validate_model_delta({"provenance": PROV}) == (True, [])

    def test_geographic_coverage_must_be_list(self):
        ok, issues = self.v.validate_model_delta({"provenance": dict(PROV, geographic_coverage="global")})
        assert not ok and any("geographic_coverage" in i for i in issues)
        assert not self.v.validate_model_delta({"provenance": dict(PROV, geographic_coverage=[1])})[0]

    def test_string_false_synthetic_flag(self):
        ok, issues = self.v.validate_model_delta({"provenance": dict(PROV, includes_synthetic_data="false")})
        assert not ok
        ok, _ = self.v.validate_model_delta({"provenance": dict(PROV, includes_synthetic_data=True)})
        assert not ok
        ok, _ = self.v.validate_model_delta({"provenance": dict(PROV, includes_synthetic_data=True,
                                                                synthetic_methodology="gan")})
        assert ok

    @pytest.mark.parametrize("payload", [None, "x", [], {"provenance": "x"}, {"provenance": []}, {"provenance": 5}])
    def test_non_dict_inputs_reported(self, payload):
        ok, issues = self.v.validate_model_delta(payload)
        assert not ok and issues

    def test_card_training_types(self):
        good = {"training_data_summary": {"sources": ["a"], "consent_basis": "c", "geographic_coverage": ["EU"]}}
        assert self.v.validate_transparency_card_training(good)[0]
        for bad in ({"training_data_summary": {"sources": "a", "consent_basis": "c"}},
                    {"training_data_summary": {"sources": ["a"], "consent_basis": ["c"]}},
                    {"training_data_summary": {"sources": ["a"], "consent_basis": "c", "geographic_coverage": "EU"}},
                    {"training_data_summary": "x"}, "nope", None):
            assert not self.v.validate_transparency_card_training(bad)[0]


# ---------------- extension modules ----------------

class TestDIDExt:
    ext = DIDDocumentEthicsExtension()

    def test_input_not_mutated(self):
        doc = {"id": "did:ocp:a", "service": [{"type": "Other", "id": "x"}], "capabilityDeclaration": ["a"]}
        out = self.ext.add_ethics_contact(doc, "mailto:e@x.org")
        assert len(doc["service"]) == 1
        out2 = self.ext.add_cognitive_classification(doc)
        assert doc["capabilityDeclaration"] == ["a"] and "cognitive_data_classification" in out2["capabilityDeclaration"]
        assert len(out["service"]) == 2

    @pytest.mark.parametrize("ep", ["javascript:alert(1)", "http://x.org", "https://", "mailto:", "",
                                    "https://x.org/a b", "https://x.org/\r\nX: 1", None, 5])
    def test_bad_endpoints_rejected(self, ep):
        with pytest.raises(ValueError):
            self.ext.add_transparency_card({"id": "did:ocp:a"}, ep)

    def test_malformed_services_do_not_crash(self):
        out = self.ext.add_ethics_contact({"id": "d", "service": ["junk", None, {"type": "OCPEthicsContact"}]}, "https://x.org")
        assert sum(1 for s in out["service"] if s.get("type") == "OCPEthicsContact") == 1
        assert not self.ext.validate({"service": "x"}, "ocp_ethical")[0]
        assert not self.ext.validate("x", "ocp_ethical")[0]

    def test_validate_checks_endpoint_wellformed(self):
        doc = {"service": [{"type": "OCPEthicsContact", "serviceEndpoint": "javascript:x"},
                           {"type": "OCPTransparencyCard", "serviceEndpoint": "https://x.org/c"}]}
        ok, issues = self.ext.validate(doc, "ocp_ethical")
        assert not ok and any("invalid" in i for i in issues)


class TestAgentCard:
    c = AgentCardConverter()

    def test_untrusted_claims_clamped(self):
        rec = self.c.a2a_to_ocp({"name": "x", "skills": [{"id": "d/c", "tags": ["d"]}],
                                 "x-ocp": {"risk_tier": "nonsense", "evl_enabled": "false"}})
        assert rec["risk_tier"] == "limited" and rec["evl_enabled"] is False and rec["claims_verified"] is False
        rec = self.c.a2a_to_ocp({"x-ocp": {"risk_tier": "minimal", "evl_enabled": True}})
        assert rec["risk_tier"] == "minimal" and rec["evl_enabled"] is True

    @pytest.mark.parametrize("junk", [None, "x", 5, [], {"skills": "x"}, {"skills": [None, 5, {"tags": [["a"]]}]},
                                      {"x-ocp": "str"}])
    def test_malformed_card_does_not_crash(self, junk):
        rec = self.c.a2a_to_ocp(junk)
        assert isinstance(rec, dict)
        assert isinstance(rec["domains"], list) and isinstance(rec["capabilities"], list)
        assert rec["claims_verified"] is False and rec["risk_tier"] == "limited"

    def test_ocp_to_a2a_malformed_and_url(self):
        self.c.ocp_to_a2a(None)
        self.c.ocp_to_a2a({"endpoints": "x", "domains": [1, None], "capabilities": "no"})
        assert isinstance(self.c.ocp_to_a2a(None), dict)
        assert isinstance(self.c.ocp_to_a2a({"endpoints": "x", "domains": [1, None], "capabilities": "no"}), dict)
        out = self.c.ocp_to_a2a({"endpoints": [{"url": "javascript:alert(1)"}], "domains": ["d"], "capabilities": ["c"]})
        assert out["url"] == ""
        out = self.c.ocp_to_a2a({"endpoints": [{"url": "https://a.example/x"}]})
        assert out["url"] == "https://a.example/x"

    def test_skill_expansion_bounded(self):
        out = self.c.ocp_to_a2a({"domains": [f"d{i}" for i in range(200)], "capabilities": [f"c{i}" for i in range(200)]})
        assert len(out["skills"]) <= 1000


class TestAgentRecordExt:
    ext = AgentRecordEthicsExtension()

    def test_types_enforced(self):
        with pytest.raises(TypeError):
            self.ext.extend({}, evl_enabled="false")
        with pytest.raises(TypeError):
            self.ext.extend({}, ethics_contact=5)
        with pytest.raises(TypeError):
            self.ext.extend({}, sanctions_cleared=1)
        with pytest.raises(TypeError):
            self.ext.extend({}, data_sovereignty_constraints=["EU", 5])
        with pytest.raises(ValueError):
            self.ext.extend({}, risk_tier="super")
        with pytest.raises(ValueError):
            self.ext.extend({}, evil_field=1)

    def test_good_extend_and_validate(self):
        rec = self.ext.extend({"agent_id": "a"}, ethics_contact="e@x", evl_enabled=True, risk_tier="high",
                              transparency_card_url="https://x/c")
        assert self.ext.validate(rec, "ocp_ethical") == (True, [])

    def test_string_false_evl_enabled_fails_validation(self):
        rec = {"ethics_contact": "e", "evl_enabled": "false", "risk_tier": "high", "transparency_card_url": "u"}
        assert not self.ext.validate(rec, "ocp_ethical")[0]

    def test_validate_non_dict_and_unhashable_tier(self):
        assert not self.ext.validate("x", "ocp_ethical")[0]
        assert not self.ext.validate({"risk_tier": ["high"]}, "ocp_ethical")[0]


class TestBias:
    v = BiasValidator()

    @pytest.mark.parametrize("d", ["str", [1], 5])
    def test_non_dict_disclosure_rejected(self, d):
        assert not self.v.validate(d)[0]

    def test_residual_risk_enum_and_list_types(self):
        ok = {"known_biases": ["b"], "residual_risk": "low"}
        assert self.v.validate(ok)[0]
        assert not self.v.validate({"known_biases": ["b"], "residual_risk": "banana"})[0]
        assert not self.v.validate({"known_biases": "b", "residual_risk": "low"})[0]
        assert not self.v.validate({"known_biases": [1], "residual_risk": "low"})[0]

    def test_unacceptable_tier_requires_disclosure(self):
        assert not self.v.validate(None, "unacceptable")[0]

    def test_intersectional_robust(self):
        assert self.v.check_intersectional({"affected_subgroups": "x"})
        assert self.v.check_intersectional("junk")


class TestBondEthics:
    e = BondEthicsExtension()

    def test_extend_validates_and_does_not_mutate(self):
        bond = {"permissions": {"ethics": {"keep": 1}}}
        out = self.e.extend(bond, ip_ownership="requester")
        assert bond == {"permissions": {"ethics": {"keep": 1}}}
        assert out["permissions"]["ethics"]["ip_ownership"] == "requester"
        with pytest.raises(ValueError):
            self.e.extend({}, ip_ownership="mine")
        with pytest.raises(ValueError):
            self.e.extend({}, indemnification="nobody")
        with pytest.raises(TypeError):
            self.e.extend({}, dual_use_acknowledgment="false")

    def test_validate_malformed(self):
        for bond in ("x", {"permissions": "x"}, {"permissions": {"ethics": "x"}}):
            ok, issues = self.e.validate(bond)
            assert not ok and issues

    def test_lockin_and_penalty(self):
        bond = self.e.extend({"lock_in_period": 90, "dissolution_penalty": "5"})   # ethics block present and valid
        ok, issues = self.e.validate(bond)
        assert not ok and len(issues) == 2

    def test_a_bond_without_the_ethics_block_is_not_valid(self):
        """validate({}) used to pass: the required ethics fields were never required."""
        for bond in ({}, {"permissions": {}}, {"permissions": {"ethics": {}}}, {"permissions": None}):
            ok, issues = self.e.validate(bond)
            assert not ok and issues, bond
        good = self.e.extend({})
        assert self.e.validate(good) == (True, [])
        for field, bad in (("ip_ownership", "mine"), ("indemnification", None),
                           ("dual_use_acknowledgment", "true"), ("power_dynamics_review", 1)):
            broken = self.e.extend({})
            broken["permissions"]["ethics"][field] = bad
            assert not self.e.validate(broken)[0], field
            del broken["permissions"]["ethics"][field]
            assert not self.e.validate(broken)[0], field


class TestCognitive:
    p = CognitiveDataProtector()
    payload = {"type": "eeg", "differential_privacy": {"epsilon": 0.5}}

    def tok(self, **o):
        return {"basis": "explicit_cognitive_consent", **o}

    def test_valid(self):
        assert self.p.validate(self.payload, {"consent_tokens": [self.tok()]})[0]

    def test_nan_and_non_numeric_epsilon_rejected(self):
        for eps in (float("nan"), "0.5", None, True, -1, 0, float("inf"), 5):
            pl = {"type": "eeg", "differential_privacy": {"epsilon": eps}}
            assert not self.p.validate(pl, {"consent_tokens": [self.tok()]})[0], eps
        assert not self.p.validate({"type": "eeg", "differential_privacy": "x"}, {"consent_tokens": [self.tok()]})[0]
        assert not self.p.validate({"type": "eeg"}, {"consent_tokens": [self.tok()]})[0]

    def test_raw_neural_string_false_still_rejected(self):
        pl = dict(self.payload, contains_raw_neural="false")
        assert not self.p.validate(pl, {"consent_tokens": [self.tok()]})[0]
        pl = dict(self.payload, contains_raw_neural=False)
        assert self.p.validate(pl, {"consent_tokens": [self.tok()]})[0]

    def test_expired_or_malformed_consent_rejected(self):
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        for t in (self.tok(expires_at=past), self.tok(expires_at="garbage"), "string", None, {"basis": "other"}):
            assert not self.p.validate(self.payload, {"consent_tokens": [t]})[0]
        assert not self.p.validate(self.payload, {"consent_tokens": "x"})[0]
        assert not self.p.validate(self.payload, "not a dict")[0]
        assert not self.p.validate("not a dict", {})[0]


class TestComputeFootprint:
    def test_since_is_parsed_not_string_compared(self):
        t = ComputeFootprintTracker()
        t.record("m1", ComputeFootprint(energy_kwh=1.0))
        # '+05:30' offsets sort lexicographically after 'Z'/'+00:00' even when earlier in absolute time
        since = (datetime.now(timezone.utc) - timedelta(hours=1)).astimezone(timezone(timedelta(hours=14))).isoformat()
        assert t.aggregate(since=since)["total_messages"] == 1
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).astimezone(timezone(timedelta(hours=-10))).isoformat()
        assert t.aggregate(since=future)["total_messages"] == 0
        with pytest.raises(ValueError):
            t.aggregate(since="garbage")

    def test_bounded_and_validated(self):
        t = ComputeFootprintTracker()
        t.MAX_ENTRIES = 100
        for i in range(500):
            t.record(f"m{i}", ComputeFootprint())
        assert len(t._entries) <= 100
        for bad in (-1, float("nan"), "5", True):
            with pytest.raises(ValueError):
                ComputeFootprint(energy_kwh=bad)


class TestDualUse:
    c = DualUseClassifier()

    def test_string_false_credential_denied(self):
        assert not self.c.validate_sharing(DualUseLevel.RESTRICTED, {"verified_research_org": "false"})[0]
        assert not self.c.validate_sharing(DualUseLevel.RESTRICTED, {"verified_research_org": 1})[0]
        assert not self.c.validate_sharing(DualUseLevel.RESTRICTED, None)[0]
        assert self.c.validate_sharing(DualUseLevel.RESTRICTED, {"verified_research_org": True})[0]

    def test_unknown_level_denied(self):
        assert not self.c.validate_sharing("bogus", {})[0]

    def test_non_string_domains_and_keyword_variants(self):
        assert self.c.classify([None, 5]) == DualUseLevel.NO_CONCERN
        assert self.c.classify(["Virology"], {"x": "Gain-Of-Function study"}) == DualUseLevel.RESTRICTED
        assert self.c.classify(["virology"], {"x": "synthesis route for toxin"}) == DualUseLevel.RESTRICTED


class TestEmergent:
    def test_all_domains_pruned_and_alerts_bounded(self):
        d = EmergentBehaviorDetector()
        d.COLLECTIVE_ACTION_WINDOW = 0.05
        for i in range(50):
            d.record_output("a", f"dom{i}", "h")
        time.sleep(0.1)
        d.check_collective_action()
        assert len(d._outputs) == 0
        d2 = EmergentBehaviorDetector()
        d2.MAX_DOMAINS = 10
        for i in range(100):
            d2.record_output("a", f"dom{i}", "h")
        assert len(d2._outputs) <= 10
        d2.MAX_ALERTS = 10
        for _ in range(50):
            d2._add_alert(object())
        assert len(d2._alerts) <= 10

    def test_rate_validation(self):
        d = EmergentBehaviorDetector()
        for bad in (float("nan"), float("inf"), "x", True):
            with pytest.raises(ValueError):
                d.record_propagation_rate(bad)
            with pytest.raises(ValueError):
                d.check_anomalous_propagation(bad)

    def test_anomaly_still_detected(self):
        d = EmergentBehaviorDetector()
        for i in range(200):
            d.record_propagation_rate(10.0 + (i % 5) * 0.1)
        assert d.check_anomalous_propagation(1000.0) is not None


class TestKnowledgeExpiry:
    c = KnowledgeExpiryChecker()

    def test_timezone_offsets_compared_correctly(self):
        # one hour in the past, expressed with +14:00 offset: string compare would say "not expired"
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).astimezone(timezone(timedelta(hours=14))).isoformat()
        assert self.c.is_expired({"valid_until": past})
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).astimezone(timezone(timedelta(hours=-12))).isoformat()
        assert not self.c.is_expired({"valid_until": future})

    def test_unparseable_and_non_string_fail_closed(self):
        for bad in ("soon", 12345, ["x"], {"a": 1}):
            assert self.c.is_expired({"valid_until": bad})
        assert self.c.is_expired("not a dict")
        assert not self.c.is_expired({"provenance": "junk"})

    def test_nested_and_naive(self):
        assert self.c.is_expired({"provenance": {"valid_until": "2000-01-01T00:00:00"}})
        assert not self.c.is_expired({"provenance": {"valid_until": "2999-01-01"}})

    def test_set_expiry_validates(self):
        with pytest.raises(ValueError):
            self.c.set_expiry({}, "garbage")
        assert self.c.set_expiry({}, "2999-01-01T00:00:00Z")["valid_until"]

    def test_should_deprioritize_robust(self):
        assert not self.c.should_deprioritize("x")
        assert not self.c.should_deprioritize({"provenance": {"timestamp": 5}})
        assert self.c.should_deprioritize({"provenance": {"timestamp": "2000-01-01T00:00:00Z"}})


class TestMarketplace:
    def test_publisher_cannot_set_integrity_fields(self):
        m = KnowledgeMarketplace()
        for kw in ({"evl_validated": True}, {"downloads": 10**6}, {"listing_id": "kl-fixed"}, {"created_at": "x"}):
            with pytest.raises(TypeError):
                m.publish("p", "d", "t", **kw)
        l = m.publish("p", "d", "t")
        assert l.evl_validated is False and l.downloads == 0

    def test_evl_validated_only_via_marketplace(self):
        m = KnowledgeMarketplace()
        l = m.publish("p", "d", "t")
        assert m.search(require_evl_validated=True) == []
        assert m.mark_evl_validated(l.listing_id, "operator")
        assert m.search(require_evl_validated=True) == [l]
        with pytest.raises(ValueError):
            m.mark_evl_validated(l.listing_id, "")

    def test_value_validation(self):
        m = KnowledgeMarketplace()
        for kw in ({"quality_score": 5}, {"quality_score": -1}, {"quality_score": float("nan")},
                   {"price_tokens": -1}, {"generation_count": -1}, {"generation_count": 1.5}):
            with pytest.raises(ValueError):
                m.publish("p", "d", "t", **kw)
        with pytest.raises(ValueError):
            m.publish("", "d", "t")

    def test_ratings(self):
        m = KnowledgeMarketplace()
        l = m.publish("p", "d", "t", quality_score=0.0)
        assert m.rate(l.listing_id, 1.0, rater="r1")
        assert not m.rate(l.listing_id, 1.0, rater="r1")      # one rating per rater
        assert not m.rate(l.listing_id, 1.0, rater="p")       # no self-rating
        assert m.rate(l.listing_id, 0.0, rater="r2")
        assert l.quality_score == 0.5 and l.rating_count == 2
        with pytest.raises(ValueError):
            m.rate(l.listing_id, 7, rater="r3")
        assert m.rate("missing", 0.5) is False

    def test_downloads_do_not_distort_rating(self):
        m = KnowledgeMarketplace()
        l = m.publish("p", "d", "t", quality_score=0.9)
        for _ in range(100):
            m.record_download(l.listing_id)
        m.rate(l.listing_id, 0.9, rater="r")
        assert abs(l.quality_score - 0.9) < 1e-9

    def test_limit_clamped(self):
        m = KnowledgeMarketplace()
        for i in range(5):
            m.publish("p", "d", f"t{i}")
        assert len(m.search(limit=-5)) == 0
        assert len(m.search(limit=10**9)) == 5


class TestNotifications:
    def test_overdue_uses_parsed_datetime(self):
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).astimezone(timezone(timedelta(hours=14))).isoformat()
        assert Notification(due_at=past).is_overdue()
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).astimezone(timezone(timedelta(hours=-12))).isoformat()
        assert not Notification(due_at=future).is_overdue()
        assert Notification(due_at="garbage").is_overdue()
        assert not Notification(due_at="2000-01-01T00:00:00Z", sent_at="2000-01-02T00:00:00Z").is_overdue()

    def test_reserved_fields_cannot_be_supplied(self):
        m = NotificationManager()
        for kw in ({"sent_at": "2020-01-01T00:00:00Z"}, {"due_at": "2999-01-01T00:00:00Z"},
                   {"notification_id": "x"}, {"created_at": "x"}):
            with pytest.raises(ValueError):
                m.create("person", "loan", ["a"], **kw)

    def test_send_flow_and_failed_send_stays_pending(self):
        calls = []

        async def sender(n):
            calls.append(n)

        async def boom(n):
            raise ConnectionError("x")

        m = NotificationManager(sender=sender)
        n = m.create("p", "d", ["a"], channel="email")
        assert run(m.send(n.notification_id)) and n.sent_at and calls == [n]
        assert run(m.send(n.notification_id)) is False
        m2 = NotificationManager(sender=boom)
        n2 = m2.create("p", "d", ["a"])
        with pytest.raises(ConnectionError):
            run(m2.send(n2.notification_id))
        assert n2.sent_at is None and m2.get_pending() == [n2]

    def test_sent_history_bounded(self):
        m = NotificationManager()
        m.MAX_SENT_RETAINED = 5
        for i in range(20):
            n = m.create("p", "d", ["a"])
            run(m.send(n.notification_id))
        assert len(m._sent) == 5


class TestObservability:
    def test_memory_bounded(self):
        o = EthicsObservability()
        for i in range(o.MAX_SPANS + 500):
            with o.trace_evl(f"m{i}"):
                pass
        assert len(o._spans) == o.MAX_SPANS
        assert o.get_metrics()["ocp.evl.validate.count"] == o.MAX_SPANS + 500

    def test_span_name_cardinality_bounded(self):
        o = EthicsObservability()
        o.MAX_SPAN_NAMES = 5
        for i in range(50):
            with o.trace_evl_step(f"step{i}", "m"):
                pass
        assert len(o._lat_count) <= 5

    def test_metric_names_closed_set(self):
        o = EthicsObservability()
        o.record_evl_result("PASS"); o.record_evl_result("reject")
        for i in range(100):
            o.record_evl_result(f"weird{i}")
        o.record_evl_result(None); o.record_evl_result(5)
        m = o.get_metrics()
        assert m["evl.pass"] == 1 and m["evl.reject"] == 1 and m["evl.other"] == 102
        assert len([k for k in m if k.startswith("evl.")]) == 3

    def test_exception_marks_span_error_and_propagates(self):
        o = EthicsObservability()
        with pytest.raises(RuntimeError):
            with o.trace_evl("m") as span:
                raise RuntimeError("boom")
        assert span.status == "ERROR"


class TestPowerDynamics:
    def test_exact_pair_key_and_read_does_not_allocate(self):
        m = PowerDynamicsMonitor()
        assert m.check_exploitation("a", "b") is None
        assert m._delegations == {}
        # 'a->b' / 'c' vs 'a' / 'b->c' used to collide as strings
        m.record_delegation("a->b", "c"); m.record_delegation("a", "b->c")
        assert len(m._delegations) == 2

    def test_bounded(self):
        m = PowerDynamicsMonitor()
        m.MAX_PAIRS = 10; m.MAX_PER_PAIR = 5
        for i in range(100):
            m.record_delegation(f"a{i}", "b")
        assert len(m._delegations) <= 10
        for _ in range(50):
            m.record_delegation("x", "y")
        assert len(m._delegations[("x", "y")]) <= 5
        m.MAX_FLAGS = 5
        for _ in range(30):
            m.check_bond_terms({"dissolution_penalty": 1})
        assert len(m._flags) <= 5

    def test_malformed_input(self):
        m = PowerDynamicsMonitor()
        with pytest.raises(TypeError):
            m.check_bond_terms("x")
        assert m.check_bond_terms({"agents": "ab", "lock_in_period": 5})[0].agent_a == ""
        with pytest.raises(ValueError):
            m.check_trust_asymmetry("a", 1)
        with pytest.raises(ValueError):
            m.check_trust_asymmetry(float("nan"), 1)
        assert m.check_trust_asymmetry(4, 1)


class TestRiskClassifierDomainRules:
    """The domain-wide ('healthcare', '*') rule must apply for any capability, none, any case or sub-domain."""
    from ocp.ethics.risk_classification import RiskClassifier
    from ocp.ethics.constants import RiskTier
    c = RiskClassifier()

    @pytest.mark.parametrize("domains,caps", [
        (["healthcare.oncology"], ["cap:other:thing"]),     # capability the matrix does not list
        (["healthcare"], []),                               # no capability at all
        (["healthcare.oncology"], []),                      # sub-domain, no capability
        (["Healthcare"], ["cap:vision:imaging"]),           # domain case
        (["healthcare"], ["CAP:Vision:Imaging"]),           # capability case
        ([" healthcare "], []),                             # surrounding whitespace
        (["healthcare.mental_health.x"], ["cap:nlp:summarization"]),
    ])
    def test_healthcare_is_always_high(self, domains, caps):
        assert self.c.classify(domains, caps) == self.RiskTier.HIGH

    def test_other_cases_unchanged(self):
        T = self.RiskTier
        assert self.c.classify([], []) == T.MINIMAL
        assert self.c.classify(["research.other"], ["cap:data:clustering"]) == T.MINIMAL
        assert self.c.classify(["research.data_analysis"], ["cap:data:clustering"]) == T.LIMITED
        assert self.c.classify(["legal.compliance"], ["cap:nlp:classification"]) == T.LIMITED
        assert self.c.classify(["legal.compliance"], []) == T.MINIMAL          # exact rule needs its capability
        assert self.c.classify(["healthcare"], ["cap:custom:mil:lethal_force"]) == T.UNACCEPTABLE
        assert self.c.classify(["healthcare", "research.data_analysis"], ["cap:data:clustering"]) == T.HIGH

    def test_custom_matrix_keys_are_normalised(self):
        c = self.RiskClassifier(custom_matrix={("Robotics", "*"): self.RiskTier.HIGH})
        assert c.classify(["robotics.arm"], []) == self.RiskTier.HIGH


class TestBiasValidatorTierHandling:
    from ocp.ethics.bias import BiasValidator
    v = BiasValidator()

    @pytest.mark.parametrize("tier", ["high", "High", "HIGH", " high ", "unacceptable", "critical", "weird", "", None, 3])
    def test_missing_disclosure_is_refused_for_high_unknown_or_malformed_tiers(self, tier):
        ok, msg = self.v.validate(None, risk_tier=tier)
        assert ok is False and "Missing bias_disclosure" in msg

    @pytest.mark.parametrize("tier", ["minimal", "limited", "Limited", " MINIMAL "])
    def test_low_tiers_may_omit_it(self, tier):
        assert self.v.validate(None, risk_tier=tier) == (True, None)
        assert self.v.validate({}, risk_tier=tier) == (True, None)

    def test_default_tier_is_unchanged(self):
        assert self.v.validate(None) == (True, None)


class TestComplianceSkippedChecksFail:
    from ocp.ethics.compliance_checker import EthicalComplianceChecker
    cfg = {"ethics": {"enabled": True, "evl": {"enabled": True},
                      "eal": {"storage_backend": "sqlite", "database_url": "sqlite:///x", "retention_days": 365},
                      "pur": {"sync_interval_hours": 24}}}
    rec = {"ethics_contact": "e@x", "evl_enabled": True, "risk_tier": "limited", "transparency_card_url": "https://x"}
    did = {"service": [{"type": "OCPEthicsContact"}, {"type": "OCPTransparencyCard"}]}

    def test_all_inputs_supplied_and_good_passes(self):
        r = self.EthicalComplianceChecker().check(self.cfg, self.rec, self.did)
        assert r.passed and not r.checks_failed

    def test_missing_agent_record_or_did_document_is_not_conformant(self):
        chk = self.EthicalComplianceChecker()
        r = chk.check(self.cfg, None, self.did)
        assert not r.passed and "agent_record_provided" in r.checks_failed
        r = chk.check(self.cfg, self.rec, None)
        assert not r.passed and "did_document_provided" in r.checks_failed
        assert not chk.check(self.cfg).passed
