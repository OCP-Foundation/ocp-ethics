"""
Agent Record Ethics Field Extensions.
Ref: Integration Spec INT-005,006,036,046

Helpers for adding ethics fields to Agent Records.
"""
from __future__ import annotations
from ocp.ethics.constants import RiskTier


ETHICS_FIELDS = {
    "ethics_contact": str,
    "pur_version": str,
    "evl_enabled": bool,
    "risk_tier": str,
    "transparency_card_url": str,
    "data_sovereignty_constraints": list,
    "sanctions_cleared": bool,
    "export_control_program": bool,
}


class AgentRecordEthicsExtension:
    """
    Extends an Agent Record with ethics fields.

    Field types in ETHICS_FIELDS are ENFORCED (a string "false" is not a bool).
    Unknown field names raise instead of being silently dropped.

    Usage:
        ext = AgentRecordEthicsExtension()
        record = ext.extend(existing_record,
            ethics_contact="ethics@org.com",
            evl_enabled=True, ...)
    """

    def extend(self, record: dict, **ethics_fields) -> dict:
        """Add ethics fields to an existing Agent Record."""
        if not isinstance(record, dict):
            raise TypeError("record must be a dict")
        record = dict(record)
        for key, value in ethics_fields.items():
            if key not in ETHICS_FIELDS:
                raise ValueError(f"unknown ethics field: {key}")
            expected = ETHICS_FIELDS[key]
            if not isinstance(value, expected) or (expected is not bool and isinstance(value, bool)):
                raise TypeError(f"{key} must be {expected.__name__}")
            if key == "risk_tier" and value not in {t.value for t in RiskTier}:
                raise ValueError(f"Invalid risk_tier: {value}")
            if key == "data_sovereignty_constraints" and not all(isinstance(v, str) for v in value):
                raise TypeError("data_sovereignty_constraints must be a list of strings")
            record[key] = list(value) if isinstance(value, list) else value
        return record

    def validate(self, record: dict, conformance_level: str = "ocp_core") -> tuple[bool, list[str]]:
        """Validate ethics fields in an Agent Record (never raises on bad types)."""
        issues = []
        if conformance_level != "ocp_ethical":
            return True, []
        if not isinstance(record, dict):
            return False, ["Agent record must be an object"]

        contact = record.get("ethics_contact")
        if not (isinstance(contact, str) and contact.strip()):
            issues.append("ethics_contact is required for OCP Ethical")
        if record.get("evl_enabled") is not True:
            issues.append("evl_enabled must be true for OCP Ethical")
        rt = record.get("risk_tier")
        if not rt:
            issues.append("risk_tier is required for OCP Ethical")
        elif not isinstance(rt, str) or rt not in {t.value for t in RiskTier}:
            issues.append(f"Invalid risk_tier: {rt!r}")
        url = record.get("transparency_card_url")
        if not (isinstance(url, str) and url.strip()):
            issues.append("transparency_card_url is required for OCP Ethical")

        return len(issues) == 0, issues

    def strip_ethics(self, record: dict) -> dict:
        """Remove all ethics fields (for backward compat with Core agents)."""
        return {k: v for k, v in record.items() if k not in ETHICS_FIELDS}
