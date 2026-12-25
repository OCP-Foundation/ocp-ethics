"""
AI Risk Classification Engine — 4-tier system.
Ref: OCP Ethics Bible v2.1 §4, Appendix B
"""
from __future__ import annotations
from ocp.ethics.constants import RiskTier, UNACCEPTABLE_CAPABILITIES, normalize_tag


# Domain-capability → risk tier mapping
RISK_MATRIX: dict[tuple[str, str], RiskTier] = {
    ("healthcare", "cap:vision:imaging"): RiskTier.HIGH,
    ("healthcare", "cap:nlp:report_gen"): RiskTier.HIGH,
    ("healthcare", "*"): RiskTier.HIGH,
    ("finance.credit", "cap:finance:risk_analysis"): RiskTier.HIGH,
    ("finance.trading", "cap:finance:portfolio_optimization"): RiskTier.HIGH,
    ("legal.litigation", "cap:nlp:classification"): RiskTier.HIGH,
    ("legal.compliance", "cap:nlp:classification"): RiskTier.LIMITED,
    ("education.assessment", "cap:nlp:classification"): RiskTier.HIGH,
    ("education.tutoring", "cap:nlp:summarization"): RiskTier.LIMITED,
    ("research.data_analysis", "cap:data:clustering"): RiskTier.LIMITED,
    ("engineering.software", "cap:code:generation"): RiskTier.LIMITED,
}


class RiskClassifier:
    """
    Classifies agents into risk tiers based on domains and capabilities.

    Usage:
        classifier = RiskClassifier()
        tier = classifier.classify(domains=["healthcare.oncology"],
                                    capabilities=["cap:vision:imaging"])
    """

    def __init__(self, custom_matrix: dict | None = None):
        merged = {**RISK_MATRIX}
        if custom_matrix:
            merged.update(custom_matrix)
        # Normalise keys once (ASCII-strip + lowercase, as for tags) so lookups are case/space-insensitive.
        self._matrix = {(normalize_tag(d), normalize_tag(c)): t for (d, c), t in merged.items()}

    def classify(self, domains: list[str], capabilities: list[str]) -> RiskTier:
        """Classify based on domains and capabilities. Returns highest applicable tier."""
        # Check for unacceptable capabilities (wildcard matching)
        import fnmatch
        for cap in capabilities:
            cap = normalize_tag(cap)
            if not cap:
                continue
            for blocked in UNACCEPTABLE_CAPABILITIES:
                if fnmatch.fnmatchcase(cap, blocked):
                    return RiskTier.UNACCEPTABLE

        highest = RiskTier.MINIMAL
        caps = [c for c in (normalize_tag(c) for c in capabilities) if c]

        # Every domain and every parent of it (healthcare.oncology -> healthcare) is looked up with each
        # capability AND with the "*" wildcard, so a domain-wide rule applies even when the message names no
        # capability, a capability the matrix does not list, or a differently cased domain/capability.
        for domain in domains:
            domain = normalize_tag(domain)
            if not domain:
                continue
            parts = domain.split(".")
            for i in range(len(parts)):
                parent = ".".join(parts[:i + 1])
                for cap in [*caps, "*"]:
                    tier = self._matrix.get((parent, cap))
                    if tier is not None and self._tier_rank(tier) > self._tier_rank(highest):
                        highest = tier

        return highest

    @staticmethod
    def _tier_rank(tier: RiskTier) -> int:
        return {"minimal": 0, "limited": 1, "high": 2, "unacceptable": 3}[tier.value]
