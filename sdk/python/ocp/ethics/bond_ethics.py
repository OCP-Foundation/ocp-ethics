"""
Bond Record Ethics Extensions.
Ref: Integration Spec INT-034,035,052

IP ownership, indemnification, dual-use acknowledgment, power dynamics.
"""
from __future__ import annotations


_IP_VALUES = ("joint", "requester", "responder", "custom")
_INDEMNITY_VALUES = ("executing_party", "requesting_party", "shared", "custom")


class BondEthicsExtension:
    """
    Extends Bond Records with ethics fields.

    Usage:
        ext = BondEthicsExtension()
        bond = ext.extend(bond_record,
            ip_ownership="joint", indemnification="executing_party")
    """

    def extend(self, bond_record: dict,
               ip_ownership: str = "joint",
               indemnification: str = "executing_party",
               dual_use_acknowledgment: bool = False,
               power_dynamics_review: bool = False) -> dict:
        """Add ethics fields to a Bond Record."""
        if not isinstance(bond_record, dict):
            raise TypeError("bond_record must be a dict")
        if ip_ownership not in _IP_VALUES:
            raise ValueError(f"Invalid ip_ownership: {ip_ownership}")
        if indemnification not in _INDEMNITY_VALUES:
            raise ValueError(f"Invalid indemnification: {indemnification}")
        if not isinstance(dual_use_acknowledgment, bool) or not isinstance(power_dynamics_review, bool):
            raise TypeError("dual_use_acknowledgment and power_dynamics_review must be booleans")
        bond_record = dict(bond_record)
        perms = bond_record.get("permissions")
        perms = dict(perms) if isinstance(perms, dict) else {}   # copy: do not mutate caller's nested dicts
        eth = perms.get("ethics")
        ethics = dict(eth) if isinstance(eth, dict) else {}
        perms["ethics"] = ethics
        bond_record["permissions"] = perms

        ethics["ip_ownership"] = ip_ownership
        ethics["indemnification"] = indemnification
        ethics["dual_use_acknowledgment"] = dual_use_acknowledgment
        ethics["power_dynamics_review"] = power_dynamics_review

        return bond_record

    def validate(self, bond_record: dict) -> tuple[bool, list[str]]:
        """Validate bond ethics fields."""
        issues = []
        if not isinstance(bond_record, dict):
            return False, ["Bond record must be an object"]
        perms = bond_record.get("permissions", {})
        if perms is not None and not isinstance(perms, dict):
            return False, ["permissions must be an object"]
        ethics = (perms or {}).get("ethics", {})
        if not isinstance(ethics, dict):
            return False, ["permissions.ethics must be an object"]

        # The ethics block is REQUIRED: a bond without it (including `{}`) is not valid.
        ip = ethics.get("ip_ownership")
        if ip not in _IP_VALUES:
            issues.append(f"Missing or invalid ip_ownership: {ip!r}")

        ind = ethics.get("indemnification")
        if ind not in _INDEMNITY_VALUES:
            issues.append(f"Missing or invalid indemnification: {ind!r}")

        for flag in ("dual_use_acknowledgment", "power_dynamics_review"):
            if not isinstance(ethics.get(flag), bool):
                issues.append(f"Missing or non-boolean {flag}")

        # Check for dissolution penalties (prohibited)
        if bond_record.get("dissolution_penalty"):
            issues.append("Dissolution penalties are prohibited")

        # Check for lock-in periods
        if bond_record.get("lock_in_period"):
            issues.append("Lock-in periods exceeding natural expiry are prohibited")

        return len(issues) == 0, issues
