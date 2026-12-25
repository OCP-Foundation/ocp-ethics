"""
OCP Ethical Conformance Checker.
Ref: Integration Spec INT-032, Ethics Bible §13 (Conformance)

Validates that a node meets OCP Ethical requirements.
"""
from __future__ import annotations
from dataclasses import dataclass, field


@dataclass
class ComplianceResult:
    level: str  # "ocp_core", "ocp_knowledge", "ocp_full", "ocp_ethical"
    passed: bool
    checks_passed: list[str] = field(default_factory=list)
    checks_failed: list[str] = field(default_factory=list)

    @property
    def score(self) -> float:
        total = len(self.checks_passed) + len(self.checks_failed)
        return len(self.checks_passed) / total if total > 0 else 0.0


def _d(v) -> dict:
    """Return v if it is a dict, else an empty dict (so malformed input fails checks, not code)."""
    return v if isinstance(v, dict) else {}


def _str(v) -> bool:
    return isinstance(v, str) and bool(v.strip())


def _num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == v


class EthicalComplianceChecker:
    """
    Checks whether a node meets OCP Ethical conformance requirements.

    Type-safe and fail-closed: non-dict inputs, wrong types and string
    booleans like "false" never count as passing.

    Usage:
        checker = EthicalComplianceChecker()
        result = checker.check(node_config, agent_record, did_document)
    """

    def check(self, config: dict, agent_record: dict = None,
              did_document: dict = None) -> ComplianceResult:
        """Run all OCP Ethical compliance checks."""
        passed = []
        failed = []

        def record(name, ok):
            (passed if ok else failed).append(name)

        ethics = _d(_d(config).get("ethics"))

        # Ethics module enabled (must be the boolean True)
        record("ethics_module_enabled", ethics.get("enabled") is True)

        # EVL enabled
        record("evl_enabled", _d(ethics.get("evl")).get("enabled") is True)

        # EAL configured
        eal = _d(ethics.get("eal"))
        record("eal_configured", _str(eal.get("storage_backend")) and _str(eal.get("database_url")))
        days = eal.get("retention_days")
        record("eal_retention_365d", _num(days) and days >= 365)

        # PUR sync (missing or malformed interval fails)
        interval = _d(ethics.get("pur")).get("sync_interval_hours")
        record("pur_sync_24h", _num(interval) and 0 < interval <= 24)

        # Agent Record checks (an empty / malformed record still FAILS the checks). A record that was not
        # supplied is NOT verified, so it fails too: skipped checks must never count as passed.
        record("agent_record_provided", agent_record is not None)
        if agent_record is not None:
            rec = _d(agent_record)
            record("ethics_contact_present", _str(rec.get("ethics_contact")))
            record("agent_evl_enabled", rec.get("evl_enabled") is True)
            from ocp.ethics.constants import RiskTier
            record("risk_tier_classified",
                   isinstance(rec.get("risk_tier"), str)
                   and rec.get("risk_tier") in {t.value for t in RiskTier})
            record("transparency_card_published", _str(rec.get("transparency_card_url")))

        # DID Document checks (not supplied = not verified = failed)
        record("did_document_provided", did_document is not None)
        if did_document is not None:
            services = _d(did_document).get("service")
            services = services if isinstance(services, list) else []
            types = {s.get("type") for s in services if isinstance(s, dict)}
            record("did_ethics_contact_service", "OCPEthicsContact" in types)
            record("did_transparency_card_service", "OCPTransparencyCard" in types)

        all_passed = len(failed) == 0
        return ComplianceResult(
            level="ocp_ethical",
            passed=all_passed,
            checks_passed=passed,
            checks_failed=failed
        )
