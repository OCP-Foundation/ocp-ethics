"""
Dual-Use Classification Engine.
Ref: OCP Ethics Bible v2.1 §31
"""
from __future__ import annotations
import re
from ocp.ethics.constants import DualUseLevel, DUAL_USE_DOMAINS

_RESTRICTED_KEYWORDS = (
    "weaponization", "synthesis_route", "exploit_code",
    "enrichment", "gain_of_function", "offensive",
)


def _norm(text: str) -> str:
    """Lowercase and unify separators so 'Synthesis Route' and 'synthesis-route' both match."""
    return re.sub(r"[\s\-]+", "_", text.lower())


class DualUseClassifier:
    """Classifies knowledge payloads for dual-use potential."""

    def classify(self, domains: list[str], payload: dict = None) -> DualUseLevel:
        """Determine dual-use level based on domains and payload content."""
        doms = [d.lower() for d in (domains or []) if isinstance(d, str)]
        is_dual_use_domain = any(
            d in DUAL_USE_DOMAINS or any(d.startswith(dd) for dd in DUAL_USE_DOMAINS)
            for d in doms
        )
        if not is_dual_use_domain:
            return DualUseLevel.NO_CONCERN

        # Check payload for restricted indicators
        if payload:
            payload_str = _norm(str(payload))
            if any(kw in payload_str for kw in _RESTRICTED_KEYWORDS):
                return DualUseLevel.RESTRICTED

        return DualUseLevel.AWARE

    def validate_sharing(self, level: DualUseLevel, peer_credentials: dict) -> tuple[bool, str | None]:
        """Check if sharing is permitted given dual-use level and peer credentials.

        Fail closed: unknown levels are denied, and the credential must be the
        literal boolean True (the string "false" is not a credential).
        """
        if level == DualUseLevel.NO_CONCERN:
            return True, None
        if level == DualUseLevel.AWARE:
            return True, None  # Sharing permitted with acknowledgment
        if level == DualUseLevel.RESTRICTED:
            if isinstance(peer_credentials, dict) and peer_credentials.get("verified_research_org") is True:
                return True, None
            return False, "dual_use_restricted: peer lacks verified research credentials"
        return False, f"unknown dual-use level {level!r}: denied"
