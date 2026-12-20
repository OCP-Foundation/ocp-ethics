"""
Knowledge Expiry (valid_until) Checking.
Ref: Integration Spec INT-038, Ethics Bible §24 DC-002

Handles temporal relevance of knowledge payloads. Timestamps are PARSED, never
string-compared; an unparseable valid_until is treated as expired (fail closed).
"""
from __future__ import annotations
from datetime import datetime, timezone


def _parse(value) -> datetime:
    """Parse an ISO-8601 timestamp; naive values are UTC. Raises ValueError/TypeError."""
    if not isinstance(value, str):
        raise TypeError("timestamp must be a string")
    dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class KnowledgeExpiryChecker:
    """
    Checks and manages knowledge payload expiry.

    Usage:
        checker = KnowledgeExpiryChecker()
        expired = checker.is_expired(payload)
    """

    def is_expired(self, payload: dict) -> bool:
        """Check if a knowledge payload has expired."""
        if not isinstance(payload, dict):
            return True  # fail closed
        prov = payload.get("provenance", {})
        valid_until = payload.get("valid_until") or (prov.get("valid_until") if isinstance(prov, dict) else None)
        if not valid_until:
            return False  # No expiry = valid indefinitely
        try:
            return datetime.now(timezone.utc) > _parse(valid_until)
        except (ValueError, TypeError):
            return True  # unparseable expiry: fail closed

    def should_deprioritize(self, payload: dict, staleness_days: int = 90) -> bool:
        """Check if knowledge is stale (no expiry but old)."""
        if not isinstance(payload, dict):
            return False
        prov = payload.get("provenance", {})
        ts = prov.get("timestamp") if isinstance(prov, dict) else None
        if not ts:
            return False
        try:
            age = (datetime.now(timezone.utc) - _parse(ts)).days
            return age > staleness_days
        except (ValueError, TypeError):
            return False

    def set_expiry(self, payload: dict, valid_until: str) -> dict:
        """Set valid_until on a payload (must be a parseable ISO-8601 timestamp)."""
        _parse(valid_until)
        payload = dict(payload)
        payload["valid_until"] = valid_until
        return payload
