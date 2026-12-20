"""
Transparency Card — agent self-disclosure document.
Ref: OCP Ethics Bible v2.1 §14 TR-002

Schema: schemas/ethics/transparency-card.schema.json
"""
from __future__ import annotations
import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone


def _now_ms_z() -> str:
    """Canonical UTC timestamp: YYYY-MM-DDTHH:MM:SS.mmmZ."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _is_str_list(v) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _valid_datetime(v) -> bool:
    if not isinstance(v, str) or not v.strip():
        return False
    try:
        datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


@dataclass
class TransparencyCard:
    """Agent transparency card published in DID Document."""
    agent_id: str = ""
    model_family: str = ""
    model_version: str = ""
    training_data_summary: dict = field(default_factory=dict)
    known_limitations: list[str] = field(default_factory=list)
    bias_test_results: dict = field(default_factory=dict)
    intended_use_cases: list[str] = field(default_factory=list)
    out_of_scope_uses: list[str] = field(default_factory=list)
    compute_footprint_estimate: dict = field(default_factory=dict)
    ocp_source_ratio: float = 0.0
    last_updated: str = ""

    def __post_init__(self):
        if not self.last_updated:
            self.last_updated = _now_ms_z()

    @classmethod
    def minimal(cls, agent_id: str, model_family: str = "unspecified") -> "TransparencyCard":
        """Smallest card that satisfies the JSON schema (explicit 'unspecified' placeholders).

        Raises ValueError if the agent_id is not a did:ocp: identifier.
        """
        card = cls(
            agent_id=agent_id, model_family=model_family,
            training_data_summary={"sources": ["unspecified"], "consent_basis": "unspecified"},
            known_limitations=["not yet documented"],
            intended_use_cases=["unspecified"])
        ok, issues = card.validate()
        if not ok:
            raise ValueError("; ".join(issues))
        return card

    def to_dict(self) -> dict:
        """Schema-shaped dict (optional empty fields omitted so they cannot violate the schema)."""
        d = {
            "agent_id": self.agent_id,
            "model_family": self.model_family,
            "training_data_summary": self.training_data_summary,
            "known_limitations": self.known_limitations,
            "intended_use_cases": self.intended_use_cases,
            "ocp_source_ratio": self.ocp_source_ratio,
            "last_updated": self.last_updated,
        }
        if self.model_version:
            d["model_version"] = self.model_version
        if self.bias_test_results:
            d["bias_test_results"] = self.bias_test_results
        if self.out_of_scope_uses:
            d["out_of_scope_uses"] = self.out_of_scope_uses
        if self.compute_footprint_estimate:
            d["compute_footprint_estimate"] = self.compute_footprint_estimate
        return d

    def to_json(self) -> str:
        """Serialise for publication; refuses to emit a card that violates the schema."""
        ok, issues = self.validate()
        if not ok:
            raise ValueError("transparency card invalid: " + "; ".join(issues))
        return json.dumps(self.to_dict(), indent=2, default=str)

    def validate(self) -> tuple[bool, list[str]]:
        """Check the card against the schema plus OCP minimum-content requirements."""
        issues = []
        if not isinstance(self.agent_id, str) or not self.agent_id.startswith("did:ocp:"):
            issues.append("agent_id must match ^did:ocp:")
        if not isinstance(self.model_family, str) or not self.model_family:
            issues.append("model_family is required")
        if not isinstance(self.model_version, str):
            issues.append("model_version must be a string")
        if not isinstance(self.training_data_summary, dict) or not self.training_data_summary:
            issues.append("training_data_summary is required")
        else:
            t = self.training_data_summary
            for f in ("sources", "geographic_coverage", "known_gaps"):
                if f in t and not _is_str_list(t[f]):
                    issues.append(f"training_data_summary.{f} must be an array of strings")
            for f in ("temporal_range", "consent_basis"):
                if f in t and not isinstance(t[f], str):
                    issues.append(f"training_data_summary.{f} must be a string")
        if not _is_str_list(self.intended_use_cases) or not self.intended_use_cases:
            issues.append("intended_use_cases is required (non-empty array of strings)")
        if not _is_str_list(self.known_limitations) or not self.known_limitations:
            issues.append("known_limitations is required (non-empty array of strings)")
        if not _is_str_list(self.out_of_scope_uses):
            issues.append("out_of_scope_uses must be an array of strings")
        for f in ("bias_test_results", "compute_footprint_estimate"):
            if not isinstance(getattr(self, f), dict):
                issues.append(f"{f} must be an object")
        r = self.ocp_source_ratio
        if isinstance(r, bool) or not isinstance(r, (int, float)) or not math.isfinite(r) or not 0 <= r <= 1:
            issues.append("ocp_source_ratio must be a number in [0, 1]")
        if not _valid_datetime(self.last_updated):
            issues.append("last_updated must be an ISO-8601 date-time")
        return len(issues) == 0, issues
