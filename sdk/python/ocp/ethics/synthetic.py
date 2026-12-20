"""
Synthetic Content Labeling Engine.
Ref: OCP Ethics Bible v2.1 §26
"""
from __future__ import annotations
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone


_DID_RE = re.compile(r"^did:ocp:")


def _now_ms_z() -> str:
    """Canonical UTC timestamp: YYYY-MM-DDTHH:MM:SS.mmmZ."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _valid_dt(v) -> bool:
    if not isinstance(v, str) or not v.strip():
        return False
    try:
        datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


@dataclass
class SyntheticLabel:
    """Label for AI-generated or substantially modified content.

    Schema: schemas/ethics/ethics-metadata.schema.json (synthetic_content);
    generating_agent must match ^did:ocp:.
    """
    is_synthetic: bool = True
    generation_method: str = ""
    generating_agent: str = ""
    generated_at: str = ""
    watermark_id: str | None = None
    transformations: list[str] | None = None

    def __post_init__(self):
        if not self.generated_at:
            self.generated_at = _now_ms_z()

    def to_dict(self) -> dict:
        if not isinstance(self.generating_agent, str) or not _DID_RE.match(self.generating_agent):
            raise ValueError("generating_agent must match ^did:ocp:")
        d = {
            "is_synthetic": self.is_synthetic,
            "generation_method": self.generation_method,
            "generating_agent": self.generating_agent,
            "generated_at": self.generated_at,
        }
        if self.watermark_id:
            d["watermark_id"] = self.watermark_id
        if self.transformations:
            d["transformations"] = self.transformations
        return d


class SyntheticContentLabeler:
    """Creates and validates synthetic content labels."""

    def create_label(self, agent_id: str, method: str,
                     watermark: bool = False) -> SyntheticLabel:
        if not isinstance(agent_id, str) or not _DID_RE.match(agent_id):
            raise ValueError("generating_agent must match ^did:ocp:")
        if not isinstance(method, str) or not method.strip():
            raise ValueError("generation_method is required")
        label = SyntheticLabel(
            generation_method=method,
            generating_agent=agent_id,
        )
        if watermark:
            label.watermark_id = f"wm-{uuid.uuid4()}"
        return label

    def validate_label(self, label_dict: dict | None) -> tuple[bool, str | None]:
        """Validate a synthetic content label against the schema (never raises)."""
        if not label_dict:
            return False, "Missing synthetic_content label"
        if not isinstance(label_dict, dict):
            return False, "synthetic_content label must be an object"
        required = {"is_synthetic", "generation_method", "generating_agent", "generated_at"}
        missing = required - label_dict.keys()
        if missing:
            return False, f"Incomplete label, missing: {sorted(missing)}"
        if not isinstance(label_dict["is_synthetic"], bool):
            return False, "is_synthetic must be a boolean"
        if not isinstance(label_dict["generation_method"], str) or not label_dict["generation_method"].strip():
            return False, "generation_method must be a non-empty string"
        ga = label_dict["generating_agent"]
        if not isinstance(ga, str) or not _DID_RE.match(ga):
            return False, "generating_agent must match ^did:ocp:"
        if not _valid_dt(label_dict["generated_at"]):
            return False, "generated_at must be an ISO-8601 date-time"
        wm = label_dict.get("watermark_id")
        if wm is not None and not isinstance(wm, str):
            return False, "watermark_id must be a string"
        tr = label_dict.get("transformations")
        if tr is not None and not (isinstance(tr, list) and all(isinstance(t, str) for t in tr)):
            return False, "transformations must be an array of strings"
        return True, None

    def append_transformation(self, label_dict: dict, agent_id: str,
                               transformation: str) -> dict:
        """Append a transformation to an existing label (for re-sharing chains).

        The input label (and its transformations list) is never mutated.
        """
        label_dict = dict(label_dict)
        transforms = list(label_dict.get("transformations") or [])
        transforms.append(f"{agent_id}:{transformation}")
        label_dict["transformations"] = transforms
        return label_dict
