"""EVL Mode Presets — minimal/standard/full/custom. Enhancement #4.

Steps 1 (prohibited_use_scan) and 2 (consent_verification) are always enabled.
Any unknown risk tier or mode name resolves to ``full`` (never ``minimal``).
"""
from dataclasses import dataclass, field
from ocp.ethics.constants import RiskTier, normalize_tag

ALL_STEPS = ("prohibited_use_scan", "consent_verification", "autonomy_gate",
             "bias_check", "synthetic_content_check", "cascade_check")
ALWAYS_ON = ("prohibited_use_scan", "consent_verification")


@dataclass
class EVLMode:
    name: str
    steps: dict = field(default_factory=dict)

    @classmethod
    def minimal(cls):
        return cls("minimal", {"prohibited_use_scan": True, "consent_verification": True,
                               "autonomy_gate": False, "bias_check": False,
                               "synthetic_content_check": False, "cascade_check": False})

    @classmethod
    def standard(cls):
        return cls("standard", {"prohibited_use_scan": True, "consent_verification": True,
                                "autonomy_gate": True, "bias_check": True,
                                "synthetic_content_check": False, "cascade_check": False})

    @classmethod
    def full(cls):
        return cls("full", {s: True for s in ALL_STEPS})

    @classmethod
    def from_name(cls, name):
        """Resolve a mode name. Raises ValueError for unknown names."""
        if isinstance(name, cls):
            return name
        table = {"minimal": cls.minimal, "standard": cls.standard, "full": cls.full}
        key = normalize_tag(name) if isinstance(name, str) else None
        if key not in table:
            raise ValueError(f"unknown EVL mode {name!r}; expected one of {sorted(table)}")
        return table[key]()

    @classmethod
    def from_risk_tier(cls, tier):
        """HIGH/UNACCEPTABLE -> full, LIMITED -> standard, MINIMAL -> minimal;
        anything else (unknown/None/garbage) -> full."""
        if isinstance(tier, str):
            tier = normalize_tag(tier)
        try:
            tier = RiskTier(tier)
        except ValueError:
            return cls.full()
        if tier in (RiskTier.HIGH, RiskTier.UNACCEPTABLE):
            return cls.full()
        if tier == RiskTier.LIMITED:
            return cls.standard()
        return cls.minimal()

    @classmethod
    def custom(cls, **steps):
        unknown = set(steps) - set(ALL_STEPS)
        if unknown:
            raise ValueError(f"unknown EVL steps: {sorted(unknown)}")
        for s in ALWAYS_ON:
            steps[s] = True
        return cls("custom", {s: bool(steps.get(s, False)) for s in ALL_STEPS})

    def is_step_enabled(self, step):
        if step in ALWAYS_ON:
            return True
        return bool(self.steps.get(step, False))

    def merged_with(self, other: "EVLMode") -> "EVLMode":
        """Union of enabled steps (used to escalate, never relax)."""
        return EVLMode(f"{self.name}+{other.name}",
                       {s: self.is_step_enabled(s) or other.is_step_enabled(s) for s in ALL_STEPS})
