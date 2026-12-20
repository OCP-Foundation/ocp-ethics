"""
Cognitive Data Protection Layer.
Ref: OCP Ethics Bible v2.1 §34
"""
from __future__ import annotations
import math
from datetime import datetime, timezone
from ocp.ethics.constants import COGNITIVE_DATA_EPSILON, RiskTier


class CognitiveDataProtector:
    """
    Protects cognitive data (BCI, neural recordings, mental state inference).
    Auto-elevates to High risk. Enforces epsilon <= 1.0.
    """

    COGNITIVE_INDICATORS = frozenset([
        "bci", "neural", "eeg", "fmri", "cognitive_assessment",
        "mental_state", "brain_computer_interface", "eye_tracking",
        "emotion_detection", "thought_inference",
    ])

    @staticmethod
    def _is_live_cognitive_token(t) -> bool:
        if not isinstance(t, dict) or t.get("basis") != "explicit_cognitive_consent":
            return False
        exp = t.get("expires_at")
        if exp is None:
            return True
        try:
            dt = datetime.fromisoformat(str(exp).strip().replace("Z", "+00:00"))
        except ValueError:
            return False
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt > datetime.now(timezone.utc)

    def is_cognitive_data(self, payload: dict) -> bool:
        """Detect if payload contains cognitive data."""
        payload_str = str(payload).lower()
        return any(ind in payload_str for ind in self.COGNITIVE_INDICATORS)

    def validate(self, payload: dict, ethics: dict) -> tuple[bool, str | None]:
        """Validate cognitive data protections are in place."""
        if not isinstance(payload, dict):
            return False, "payload must be an object (fail closed)"
        if not self.is_cognitive_data(payload):
            return True, None

        if not isinstance(ethics, dict):
            return False, "Cognitive data requires ethics metadata (fail closed)"
        # Reject raw neural data (any value other than a literal False is refused)
        if payload.get("contains_raw_neural", False) is not False:
            return False, "Raw neural data must not be shared over OCP"

        # Check consent: token must be an object with the right basis and not be expired
        tokens = ethics.get("consent_tokens", [])
        if not isinstance(tokens, list):
            tokens = []
        has_cognitive_consent = any(self._is_live_cognitive_token(t) for t in tokens)
        if not has_cognitive_consent:
            return False, "Cognitive data requires explicit_cognitive_consent token"

        # Check epsilon (must be a real, finite, positive number)
        dp = payload.get("differential_privacy", {})
        epsilon = dp.get("epsilon") if isinstance(dp, dict) else None
        if (isinstance(epsilon, bool) or not isinstance(epsilon, (int, float))
                or not math.isfinite(epsilon) or epsilon <= 0):
            return False, "Cognitive data requires a valid differential_privacy.epsilon"
        if epsilon > COGNITIVE_DATA_EPSILON:
            return False, f"Cognitive data epsilon must be <= {COGNITIVE_DATA_EPSILON}, got {epsilon}"

        return True, None

    def auto_classify_risk(self, payload: dict) -> RiskTier | None:
        """If cognitive data detected, force High risk."""
        if self.is_cognitive_data(payload):
            return RiskTier.HIGH
        return None
