"""
OCP Ethics Module v2.1.0 — Production Release
Complete ethics enforcement + adaptive security for the OpenCognition Protocol.

46 modules | 5 language SDKs | MIT License

Architecture:
  Core (5)        — EVL pipeline, EAL audit log, PUR registry, constants, exceptions
  v2.0 (17)       — All 38 integration changes (INT-001 through INT-038)
  v2.1 (9)        — Advanced governance (INT-039 through INT-052)
  Enhancements (13) — All 25 roadmap improvements
  Security (2)    — Post-quantum crypto + adaptive security engine
"""
__version__ = "2.1.0"
__release__ = "production"

# ── Core infrastructure ──
from ocp.ethics.evl import EVL, EVLResult
from ocp.ethics.eal import EAL, EALEntry, InMemoryEALStorage, canonical_json, canonical_hash
from ocp.ethics.pur import PUR, PUREntry, ProhibitedUsePattern, PURMatch
from ocp.ethics.constants import RiskTier, EVLCode
from ocp.ethics.exceptions import *

# ── v2.0 subsystems ──
from ocp.ethics.consent import ConsentManager, ConsentToken
from ocp.ethics.risk_classification import RiskClassifier
from ocp.ethics.bias import BiasValidator, BiasDisclosure
from ocp.ethics.transparency import TransparencyCard
from ocp.ethics.decommission import DecommissionManager
from ocp.ethics.trust_anti_gaming import TrustAntiGaming
from ocp.ethics.consensus_integrity import ConsensusIntegrityChecker
from ocp.ethics.message_ethics import EthicsMetadataBuilder, EthicsMetadataValidator
from ocp.ethics.agent_record_ext import AgentRecordEthicsExtension
from ocp.ethics.did_ext import DIDDocumentEthicsExtension
from ocp.ethics.compute_footprint import ComputeFootprint, ComputeFootprintTracker
from ocp.ethics.data_sovereignty import DataSovereigntyEnforcer
from ocp.ethics.knowledge_expiry import KnowledgeExpiryChecker
from ocp.ethics.training_provenance import TrainingProvenanceValidator
from ocp.ethics.compliance_checker import EthicalComplianceChecker, ComplianceResult
from ocp.ethics.bond_ethics import BondEthicsExtension
from ocp.ethics.emergent_behavior import EmergentBehaviorDetector

# ── v2.1 advanced governance ──
from ocp.ethics.synthetic import SyntheticContentLabeler, SyntheticLabel
from ocp.ethics.cascade import CascadeCircuitBreaker, CascadeEvent
from ocp.ethics.sanctions import SanctionsScreener, SanctionsResult
from ocp.ethics.notifications import NotificationManager, Notification
from ocp.ethics.dual_use import DualUseClassifier, DualUseLevel
from ocp.ethics.power_dynamics import PowerDynamicsMonitor
from ocp.ethics.cognitive import CognitiveDataProtector
from ocp.ethics.model_collapse import ModelCollapsePreventor

# ── Roadmap enhancements ──
from ocp.ethics.evl_modes import EVLMode
from ocp.ethics.evl_plugins import EVLPluginRegistry, EVLPlugin, EVLPluginResult
from ocp.ethics.agent_card import AgentCardConverter
from ocp.ethics.oauth import OAuthToDIDMapper, PKCEChallenge
from ocp.ethics.observability import EthicsObservability
from ocp.ethics.authorization import AuthorizationManager, CapabilityLease, Role
from ocp.ethics.transport_http import StreamableHTTPTransport
from ocp.ethics.config import OCPAgentConfig
from ocp.ethics.multitenancy import TenantManager, Tenant
from ocp.ethics.verifiable_credentials import VerifiableCredential, OCPCredentialTypes
from ocp.ethics.events import EventBus, OCPEvent, EventType
from ocp.ethics.selective_disclosure import SelectiveDisclosureEngine, DisclosurePolicy
from ocp.ethics.marketplace import KnowledgeMarketplace, KnowledgeListing

# ── Security ──
from ocp.ethics.post_quantum import (
    HybridSigner, HybridKeyPair, HybridSignature,
    PQMigrationConfig, PQCryptoProvider, PQAlgorithm,
    SecurityLevel, migration_size_impact, CryptographyPQProvider
)
from ocp.ethics.pq_signing import (
    hybrid_signer, hybrid_verifier, hybrid_consent_verifier,
    hybrid_pur_verifier, hybrid_approval_verifier,
)
from ocp.ethics.pq_keys import HybridKeyRegistry, KeyRecord
from ocp.ethics.pq_suite import PostQuantumSuite
from ocp.ethics.adaptive_security import (
    AdaptiveSecurityController,
    CryptoAgilityEngine, AlgorithmStatus,
    ZKComplianceProver, ZKComplianceProof,
    ThresholdKeyManager, ThresholdKeyShare,
    HardwareTrustVerifier, TEEAttestation,
    SelfHealingKeyManager,
    FederatedThreatIntelligence, ThreatIndicator,
    AutonomousPolicyEvolver,
    VerifiableEVL,
    QKDReadinessLayer, QKDChannel,
)
