"""Tests for the 12 v2.0 modules that were missing."""
import pytest
import time
from ocp.ethics.trust_anti_gaming import TrustAntiGaming
from ocp.ethics.consensus_integrity import ConsensusIntegrityChecker
from ocp.ethics.message_ethics import EthicsMetadataBuilder, EthicsMetadataValidator
from ocp.ethics.agent_record_ext import AgentRecordEthicsExtension
from ocp.ethics.did_ext import DIDDocumentEthicsExtension
from ocp.ethics.compute_footprint import ComputeFootprint, ComputeFootprintTracker
from ocp.ethics.data_sovereignty import DataSovereigntyEnforcer
from ocp.ethics.knowledge_expiry import KnowledgeExpiryChecker
from ocp.ethics.training_provenance import TrainingProvenanceValidator
from ocp.ethics.compliance_checker import EthicalComplianceChecker
from ocp.ethics.emergent_behavior import EmergentBehaviorDetector
from ocp.ethics.bond_ethics import BondEthicsExtension


class TestTrustAntiGaming:
    def test_reciprocal_vouch_flagged(self):
        m = TrustAntiGaming()
        m.check_vouch("agent-a", "agent-b")
        flags = m.check_vouch("agent-b", "agent-a")
        assert any(f.flag_type == "vouch_trading" for f in flags)

    def test_same_ip_weighted(self):
        m = TrustAntiGaming()
        w = m.get_vouch_weight("a", "b", attester_ip="10.0.0.1", subject_ip="10.0.0.1")
        assert w == 0.1

    def test_different_ip_normal(self):
        m = TrustAntiGaming()
        w = m.get_vouch_weight("a", "b", attester_ip="10.0.0.1", subject_ip="10.0.0.2")
        assert w == 1.0

    def test_trust_inflation_flagged(self):
        m = TrustAntiGaming()
        flag = m.check_trust_change("agent-a", 0.3, 0.7)
        assert flag is not None
        assert flag.flag_type == "trust_inflation"

    def test_normal_trust_change_ok(self):
        m = TrustAntiGaming()
        flag = m.check_trust_change("agent-a", 0.5, 0.6)
        assert flag is None


class TestConsensusIntegrity:
    def test_bloc_detection(self):
        c = ConsensusIntegrityChecker()
        now = time.time()
        c.record_vote("con-1", "a1", "confirm", org_id="orgX", timestamp=now)
        c.record_vote("con-1", "a2", "confirm", org_id="orgX", timestamp=now+1)
        w = c.record_vote("con-1", "a3", "confirm", org_id="orgX", timestamp=now+2)
        assert w == 0.5  # bloc detected

    def test_different_orgs_ok(self):
        c = ConsensusIntegrityChecker()
        now = time.time()
        c.record_vote("con-1", "a1", "confirm", org_id="orgA", timestamp=now)
        c.record_vote("con-1", "a2", "confirm", org_id="orgB", timestamp=now+1)
        w = c.record_vote("con-1", "a3", "confirm", org_id="orgC", timestamp=now+2)
        assert w == 1.0

    def test_vote_selling_detected(self):
        c = ConsensusIntegrityChecker()
        bond = {"agents": ["a", "b"], "permissions": {"vote_require": "confirm"}}
        v = c.validate_bond_terms(bond)
        assert v is not None
        assert v.violation_type == "vote_selling"

    def test_abstention_detected(self):
        c = ConsensusIntegrityChecker()
        c.record_invitation("con-1", "agent-a")
        c.record_invitation("con-1", "agent-b")
        c.record_vote("con-1", "agent-a", "confirm")
        violations = c.check_abstention("con-1", time.time())
        assert len(violations) == 1
        assert violations[0].agents == ["agent-b"]


class TestMessageEthics:
    def test_build_metadata(self):
        builder = EthicsMetadataBuilder()
        ethics = builder.build(risk_tier="high", dual_use_assessment="dual_use_aware")
        assert ethics["risk_tier"] == "high"
        assert ethics["dual_use_assessment"] == "dual_use_aware"

    def test_validate_ethical_missing_fields(self):
        validator = EthicsMetadataValidator()
        valid, issues = validator.validate({}, conformance_level="ocp_ethical")
        assert not valid
        assert len(issues) > 0

    def test_validate_core_permissive(self):
        validator = EthicsMetadataValidator()
        valid, issues = validator.validate({}, conformance_level="ocp_core")
        assert valid


class TestAgentRecordExt:
    def test_extend_record(self):
        ext = AgentRecordEthicsExtension()
        record = {"agent_id": "test", "capabilities": []}
        updated = ext.extend(record, ethics_contact="ethics@test.com", evl_enabled=True)
        assert updated["ethics_contact"] == "ethics@test.com"
        assert updated["evl_enabled"] is True

    def test_validate_ethical_missing(self):
        ext = AgentRecordEthicsExtension()
        valid, issues = ext.validate({}, conformance_level="ocp_ethical")
        assert not valid

    def test_validate_core_ok(self):
        ext = AgentRecordEthicsExtension()
        valid, issues = ext.validate({}, conformance_level="ocp_core")
        assert valid


class TestDIDExt:
    def test_add_ethics_contact(self):
        ext = DIDDocumentEthicsExtension()
        doc = {"id": "did:ocp:testnet:agent-001", "service": []}
        updated = ext.add_ethics_contact(doc, "mailto:ethics@test.com")
        assert any(s["type"] == "OCPEthicsContact" for s in updated["service"])

    def test_add_transparency_card(self):
        ext = DIDDocumentEthicsExtension()
        doc = {"id": "did:ocp:testnet:agent-001", "service": []}
        updated = ext.add_transparency_card(doc, "https://test.com/card.json")
        assert any(s["type"] == "OCPTransparencyCard" for s in updated["service"])

    def test_validate_ethical_missing(self):
        ext = DIDDocumentEthicsExtension()
        valid, issues = ext.validate({"service": []}, conformance_level="ocp_ethical")
        assert not valid


class TestComputeFootprint:
    def test_aggregate(self):
        tracker = ComputeFootprintTracker()
        tracker.record("msg-1", ComputeFootprint(energy_kwh=1.0, carbon_gco2e=400))
        tracker.record("msg-2", ComputeFootprint(energy_kwh=2.0, carbon_gco2e=800))
        agg = tracker.aggregate()
        assert agg["total_energy_kwh"] == 3.0
        assert agg["total_carbon_gco2e"] == 1200


class TestDataSovereignty:
    def test_block_restricted_routing(self):
        e = DataSovereigntyEnforcer()
        e.register_agent("agent-a", "EU", constraints=["EU"])
        e.register_agent("agent-b", "US")
        allowed, reason = e.check_routing("agent-a", "agent-b")
        assert not allowed

    def test_allow_same_jurisdiction(self):
        e = DataSovereigntyEnforcer()
        e.register_agent("agent-a", "EU", constraints=["EU"])
        e.register_agent("agent-b", "EU")
        allowed, reason = e.check_routing("agent-a", "agent-b")
        assert allowed


class TestKnowledgeExpiry:
    def test_not_expired(self):
        c = KnowledgeExpiryChecker()
        assert not c.is_expired({"valid_until": "2099-01-01T00:00:00Z"})

    def test_expired(self):
        c = KnowledgeExpiryChecker()
        assert c.is_expired({"valid_until": "2020-01-01T00:00:00Z"})

    def test_no_expiry(self):
        c = KnowledgeExpiryChecker()
        assert not c.is_expired({})


class TestTrainingProvenance:
    def test_missing_provenance(self):
        v = TrainingProvenanceValidator()
        valid, issues = v.validate_model_delta({})
        assert not valid

    def test_complete_provenance(self):
        v = TrainingProvenanceValidator()
        payload = {"provenance": {
            "source_agent": "agent-a", "timestamp": "2026-01-01T00:00:00Z",
            "data_sources": ["pubmed"], "collection_methodology": "crawl",
            "consent_basis": "public", "temporal_range": "2020-2025",
            "geographic_coverage": ["global"], "demographic_coverage": "general",
            "known_gaps": ["underrepresented: rural"]
        }}
        valid, issues = v.validate_model_delta(payload)
        assert valid


class TestComplianceChecker:
    def test_fully_compliant(self):
        c = EthicalComplianceChecker()
        config = {"ethics": {"enabled": True, "evl": {"enabled": True},
                  "eal": {"storage_backend": "sqlite", "database_url": "test", "retention_days": 365},
                  "pur": {"sync_interval_hours": 24}}}
        record = {"ethics_contact": "e@t.com", "evl_enabled": True, "risk_tier": "high",
                  "transparency_card_url": "https://t.com/card"}
        did = {"service": [{"type": "OCPEthicsContact"}, {"type": "OCPTransparencyCard"}]}
        result = c.check(config, record, did)
        assert result.passed

    def test_non_compliant(self):
        c = EthicalComplianceChecker()
        result = c.check({"ethics": {}})
        assert not result.passed


class TestEmergentBehavior:
    def test_collective_action_below_threshold(self):
        d = EmergentBehaviorDetector()
        d.COLLECTIVE_ACTION_THRESHOLD = 5
        for i in range(3):
            d.record_output(f"agent-{i}", "finance", "hash-same")
        alerts = d.check_collective_action()
        assert len(alerts) == 0

    def test_collective_action_above_threshold(self):
        d = EmergentBehaviorDetector()
        d.COLLECTIVE_ACTION_THRESHOLD = 3
        for i in range(4):
            d.record_output(f"agent-{i}", "finance", "hash-same")
        alerts = d.check_collective_action()
        assert len(alerts) == 1
        assert alerts[0].alert_type == "collective_action"


class TestBondEthics:
    def test_extend_bond(self):
        ext = BondEthicsExtension()
        bond = {"agents": ["a", "b"], "permissions": {}}
        updated = ext.extend(bond, ip_ownership="joint", dual_use_acknowledgment=True)
        assert updated["permissions"]["ethics"]["ip_ownership"] == "joint"
        assert updated["permissions"]["ethics"]["dual_use_acknowledgment"] is True

    def test_dissolution_penalty_rejected(self):
        ext = BondEthicsExtension()
        bond = {"permissions": {"ethics": {}}, "dissolution_penalty": 100}
        valid, issues = ext.validate(bond)
        assert not valid
        assert any("Dissolution" in i for i in issues)


# ═══════ Enhancement Module Tests ═══════

class TestEVLModes:
    def test_minimal_mode(self):
        from ocp.ethics.evl_modes import EVLMode
        m = EVLMode.minimal()
        assert m.is_step_enabled("prohibited_use_scan")
        assert m.is_step_enabled("consent_verification")
        assert not m.is_step_enabled("cascade_check")

    def test_steps_1_2_always_on(self):
        from ocp.ethics.evl_modes import EVLMode
        m = EVLMode.custom(cascade_check=True, prohibited_use_scan=False)  # Try to disable
        assert m.is_step_enabled("prohibited_use_scan")  # Still on

    def test_from_risk_tier(self):
        from ocp.ethics.evl_modes import EVLMode
        from ocp.ethics.constants import RiskTier
        assert EVLMode.from_risk_tier(RiskTier.HIGH).name == "full"
        assert EVLMode.from_risk_tier(RiskTier.MINIMAL).name == "minimal"


class TestEVLPlugins:
    @pytest.mark.asyncio
    async def test_register_and_run(self):
        from ocp.ethics.evl_plugins import EVLPluginRegistry, EVLPlugin, EVLPluginResult
        reg = EVLPluginRegistry()
        async def my_check(msg, ctx):
            return EVLPluginResult(passed=True)
        reg.register(EVLPlugin(name="test", handler=my_check))
        results = await reg.run_plugins({})
        assert len(results) == 1
        assert results[0].passed


class TestAgentCard:
    def test_ocp_to_a2a(self):
        from ocp.ethics.agent_card import AgentCardConverter
        c = AgentCardConverter()
        rec = {"display_name":"TestAgent","domains":["healthcare"],"capabilities":["cap:vision:imaging"],
               "agent_id":"did:ocp:test","risk_tier":"high","evl_enabled":True,"ethics_contact":"e@t.com"}
        card = c.ocp_to_a2a(rec)
        assert card["name"] == "TestAgent"
        assert card["x-ocp"]["risk_tier"] == "high"
        assert len(card["skills"]) == 1

    def test_a2a_to_ocp(self):
        from ocp.ethics.agent_card import AgentCardConverter
        c = AgentCardConverter()
        card = {"name":"A2AAgent","skills":[{"id":"finance/analysis","tags":["finance","analysis"]}],"x-ocp":{"risk_tier":"high"}}
        rec = c.a2a_to_ocp(card)
        assert "finance" in rec["domains"]


class TestOAuth:
    def test_did_mapping(self):
        from ocp.ethics.oauth import OAuthToDIDMapper
        m = OAuthToDIDMapper()
        did = m.get_or_create_did("user@org.com", "azure_ad")
        assert did.startswith("did:ocp:oauth:")
        assert m.get_or_create_did("user@org.com", "azure_ad") == did  # Deterministic

    def test_pkce(self):
        from ocp.ethics.oauth import PKCEChallenge
        v, c = PKCEChallenge.generate()
        assert len(v) > 40
        assert len(c) == 43  # RFC 7636 S256: base64url(sha256), no padding


class TestObservability:
    def test_trace_evl(self):
        from ocp.ethics.observability import EthicsObservability
        obs = EthicsObservability()
        with obs.trace_evl("msg-1") as span:
            span.attributes["result"] = "PASS"
        assert span.duration_ms >= 0
        obs.record_evl_result("PASS")
        m = obs.get_metrics()
        assert m["evl.pass"] == 1


class TestAuthorization:
    def test_grant_and_check(self):
        from ocp.ethics.authorization import AuthorizationManager
        mgr = AuthorizationManager(root_authorities=["agent-b"])
        mgr.grant_lease("share:healthcare", "agent-a", "agent-b")
        ok, _ = mgr.check_permission("agent-a", "share:healthcare")
        assert ok

    def test_no_lease(self):
        from ocp.ethics.authorization import AuthorizationManager
        mgr = AuthorizationManager()
        ok, reason = mgr.check_permission("agent-x", "share:finance")
        assert not ok


class TestMultitenancy:
    def test_tenant_isolation(self):
        from ocp.ethics.multitenancy import TenantManager
        tm = TenantManager()
        tm.create_tenant("t1", "Org A")
        tm.create_tenant("t2", "Org B")
        tm.assign_agent("a1", "t1")
        tm.assign_agent("a2", "t2")
        ok, _ = tm.check_cross_tenant("a1", "a2")
        assert not ok  # Cross-tenant blocked

    def test_same_tenant_ok(self):
        from ocp.ethics.multitenancy import TenantManager
        tm = TenantManager()
        tm.create_tenant("t1", "Org A")
        tm.assign_agent("a1", "t1")
        tm.assign_agent("a2", "t1")
        ok, _ = tm.check_cross_tenant("a1", "a2")
        assert ok


class TestEvents:
    @pytest.mark.asyncio
    async def test_pub_sub(self):
        from ocp.ethics.events import EventBus, OCPEvent
        bus = EventBus()
        received = []
        bus.subscribe("agent-a", ["knowledge.shared"])
        async def handler(e, s): received.append(e)
        bus.on("knowledge.shared", handler)
        await bus.publish(OCPEvent("knowledge.shared", "agent-b", {"domain": "healthcare"}))
        assert len(received) == 1


class TestSelectiveDisclosure:
    def test_redact_methodology(self):
        from ocp.ethics.selective_disclosure import SelectiveDisclosureEngine, DisclosurePolicy
        eng = SelectiveDisclosureEngine()
        knowledge = {"conclusions": "positive", "methodology": "secret", "confidence": 0.95}
        policy = DisclosurePolicy(share_methodology=False)
        partial = eng.disclose(knowledge, policy)
        assert "methodology" not in partial.disclosed
        assert "conclusions" in partial.disclosed
        assert partial.redacted_count == 1


class TestMarketplace:
    def test_publish_and_search(self):
        from ocp.ethics.marketplace import KnowledgeMarketplace
        mkt = KnowledgeMarketplace()
        mkt.publish("agent-a", "healthcare.oncology", "Lung cancer insights", quality_score=0.9)
        mkt.publish("agent-b", "finance", "Market trends", quality_score=0.7)
        results = mkt.search(domain="healthcare")
        assert len(results) == 1
        assert results[0].title == "Lung cancer insights"


class TestVerifiableCredentials:
    def test_create_compliance_vc(self):
        from ocp.ethics.verifiable_credentials import OCPCredentialTypes
        vc = OCPCredentialTypes.ethical_compliance("did:ocp:agent-1", "did:ocp:eab")
        d = vc.to_dict()
        assert "OCPEthicalCompliance" in d["type"]
        assert d["credentialSubject"]["id"] == "did:ocp:agent-1"


def _pq_test_provider():
    from ocp.ethics.post_quantum import InsecureSimulatedPQProvider
    return InsecureSimulatedPQProvider(insecure_stub=True)


class TestPostQuantum:
    def test_generate_hybrid_keypair(self):
        from ocp.ethics.post_quantum import HybridSigner, PQMigrationConfig
        signer = HybridSigner(PQMigrationConfig(phase=1), provider=_pq_test_provider())
        kp = signer.generate_keypair()
        assert len(kp.pq_public_key) == 1952
        assert len(kp.classical_public_key) == 32

    def test_hybrid_sign_verify(self):
        from ocp.ethics.post_quantum import HybridSigner, PQMigrationConfig
        signer = HybridSigner(PQMigrationConfig(phase=1), provider=_pq_test_provider())
        kp = signer.generate_keypair()
        sig = signer.sign(kp, b"test message")
        valid, reason = signer.verify(kp, b"test message", sig)
        assert valid

    def test_phase3_rejects_classical(self):
        from ocp.ethics.post_quantum import HybridSigner, PQMigrationConfig, HybridSignature
        signer = HybridSigner(PQMigrationConfig(phase=3), provider=_pq_test_provider())
        kp = signer.generate_keypair()
        fake = HybridSignature("Ed25519", "ML-DSA-65", b"x"*64, b"")
        valid, reason = signer.verify(kp, b"test", fake)
        assert not valid
        assert "Phase 3" in reason

    def test_size_impact(self):
        from ocp.ethics.post_quantum import migration_size_impact
        impact = migration_size_impact()
        assert impact["classical_bytes"]["signature"] == 64
        assert impact["post_quantum_bytes"]["signature"] == 3293

    def test_did_method(self):
        from ocp.ethics.post_quantum import HybridSigner
        kp = HybridSigner(provider=_pq_test_provider()).generate_keypair()
        vm = kp.to_did_verification_method("did:ocp:test:agent-1")
        assert vm["type"] == "OcpHybridVerificationKey2026"
        assert vm["postQuantumAlgorithm"] == "ML-DSA-65"


class TestAdaptiveSecurity:
    def test_crypto_agility_negotiate(self):
        from ocp.ethics.adaptive_security import CryptoAgilityEngine, AlgorithmStatus
        e = CryptoAgilityEngine()
        e.load_nist_timeline()
        result = e.negotiate(["Ed25519", "ML-DSA-65"], ["ML-DSA-65", "RSA-2048"])
        assert result == "ML-DSA-65"

    def test_should_rotate_deprecated(self):
        from ocp.ethics.adaptive_security import CryptoAgilityEngine
        e = CryptoAgilityEngine()
        e.load_nist_timeline()
        assert e.should_rotate("Ed25519")
        assert not e.should_rotate("ML-DSA-65")

    def test_zk_compliance_proof(self):
        from ocp.ethics.adaptive_security import ZKComplianceProver
        prover = ZKComplianceProver(simulate=True)  # NON-SECURE simulation, tests only
        proof = prover.generate_proof(b"secret message", {"status": "PASS", "checks_performed": ["step1","step2"]})
        assert prover.verify_proof(proof)
        assert proof.evl_steps_passed == ["step1", "step2"]

    def test_threshold_key_split(self):
        from ocp.ethics.adaptive_security import ThresholdKeyManager
        mgr = ThresholdKeyManager()
        shares = mgr.split_key(b"secret_key_material", threshold=3, total=5)
        assert len(shares) == 5
        assert mgr.can_sign(shares[:3])
        assert not mgr.can_sign(shares[:2])

    def test_threshold_sign(self):
        from ocp.ethics.adaptive_security import ThresholdKeyManager
        mgr = ThresholdKeyManager()
        shares = mgr.split_key(b"key", threshold=2, total=3)
        sig = mgr.threshold_sign(b"message", shares[:2])
        assert sig is not None
        assert len(sig) == 64

    def test_self_healing_rotation(self):
        from ocp.ethics.adaptive_security import SelfHealingKeyManager
        mgr = SelfHealingKeyManager()
        mgr.auto_rotate_threshold = 2
        mgr.report_threat_signal("anomaly", "agent-1")
        triggered = mgr.report_threat_signal("anomaly", "agent-1")
        assert triggered
        assert len(mgr.pending_rotations) == 1

    def test_federated_threat_corroboration(self):
        from ocp.ethics.adaptive_security import FederatedThreatIntelligence
        fti = FederatedThreatIntelligence(trusted_reporters={"agent-a", "agent-b"})
        fti.CORROBORATION_REQUIRED = 2
        fti.ACTIVATION_THRESHOLD = 0.7
        fti.report("exploit", "hash123", "agent-a", 0.5)
        fti.report("exploit", "hash123", "agent-b", 0.5)
        threats = fti.get_active_threats(min_confidence=0.6)
        assert len(threats) >= 1
        assert threats[0].corroborations == 2
        # unauthenticated network of reporters cannot do the same
        weak = FederatedThreatIntelligence()
        weak.report("exploit", "hash123", "agent-a", 0.9)
        weak.report("exploit", "hash123", "agent-b", 0.9)
        assert weak.get_active_threats(min_confidence=0.01) == []

    def test_verifiable_evl_proof(self):
        from ocp.ethics.adaptive_security import VerifiableEVL
        v = VerifiableEVL()
        from ocp.ethics.evl_modes import ALL_STEPS
        steps = [{"name": n, "result": "PASS"} for n in ALL_STEPS]
        proof = v.generate_execution_proof("abc123", steps)
        assert v.verify_execution_proof(proof, expected_steps=6, expected_message_hash="abc123")
        assert not v.verify_execution_proof(proof, expected_steps=6)  # unbound: fail closed
        assert not v.verify_execution_proof(proof, expected_message_hash="other")
        assert not v.verify_execution_proof({"step_count": 3, "merkle_root": "", "step_hashes": []},
                                            expected_message_hash="abc123")

    def test_adaptive_controller(self):
        from ocp.ethics.adaptive_security import AdaptiveSecurityController
        ctrl = AdaptiveSecurityController()
        status = ctrl.security_status()
        assert status["crypto_agility"]["active_algorithms"] >= 5
        assert status["qkd_available"] is False

    def test_qkd_readiness(self):
        from ocp.ethics.adaptive_security import QKDReadinessLayer, QKDChannel
        qkd = QKDReadinessLayer()
        assert qkd.preferred_key_exchange() == "ML-KEM-768"
        qkd.register_channel(QKDChannel(channel_id="ch1", node_a="a", node_b="b", active=True))
        assert qkd.preferred_key_exchange() == "QKD"
