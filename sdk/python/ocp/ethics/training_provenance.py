"""
Training Data Provenance Validation.
Ref: Integration Spec INT-015, Ethics Bible §23

Validates training data documentation for model deltas.
"""
from __future__ import annotations


class TrainingProvenanceValidator:
    """
    Validates training data provenance in model deltas and transparency cards.

    Usage:
        validator = TrainingProvenanceValidator()
        valid, issues = validator.validate_model_delta(delta_payload)
    """

    REQUIRED_PROVENANCE_FIELDS = {"source_agent", "timestamp"}
    RECOMMENDED_TRAINING_FIELDS = {
        "data_sources", "collection_methodology", "consent_basis",
        "temporal_range", "geographic_coverage", "demographic_coverage",
        "known_gaps"
    }

    _LIST_FIELDS = ("data_sources", "geographic_coverage", "known_gaps")

    @staticmethod
    def _is_str_list(v) -> bool:
        return isinstance(v, list) and all(isinstance(x, str) for x in v)

    def validate_model_delta(self, payload: dict) -> tuple[bool, list[str]]:
        """Validate provenance in a model delta payload (never raises on bad types)."""
        issues = []
        if not isinstance(payload, dict):
            return False, ["Model delta payload must be an object"]
        provenance = payload.get("provenance", {})

        if not provenance:
            issues.append("Model delta missing provenance field entirely")
            return False, issues
        if not isinstance(provenance, dict):
            return False, ["Model delta provenance must be an object"]

        for field in sorted(self.REQUIRED_PROVENANCE_FIELDS):
            if field not in provenance:
                issues.append(f"Provenance missing required field: {field}")

        # Check training-specific fields
        for field in sorted(self.RECOMMENDED_TRAINING_FIELDS):
            if field not in provenance:
                issues.append(f"Provenance missing recommended field: {field}")

        # geographic_coverage (and other coverage lists) must be arrays per the schema
        for field in self._LIST_FIELDS:
            if field in provenance and not self._is_str_list(provenance[field]):
                issues.append(f"Provenance {field} must be an array of strings")

        # Check for synthetic data disclosure (real boolean only: "false" is not False)
        synth = provenance.get("includes_synthetic_data")
        if synth is not None and not isinstance(synth, bool):
            issues.append("includes_synthetic_data must be a boolean")
        elif synth and not provenance.get("synthetic_methodology"):
            issues.append("Synthetic training data must disclose generation methodology")

        return len(issues) == 0, issues

    def validate_transparency_card_training(self, card: dict) -> tuple[bool, list[str]]:
        """Validate training data section of a transparency card."""
        issues = []
        if not isinstance(card, dict):
            return False, ["Transparency card must be an object"]
        training = card.get("training_data_summary", {})

        if not training:
            issues.append("Transparency card missing training_data_summary")
            return False, issues
        if not isinstance(training, dict):
            return False, ["training_data_summary must be an object"]

        if not training.get("sources"):
            issues.append("training_data_summary missing sources")
        elif not self._is_str_list(training["sources"]):
            issues.append("training_data_summary.sources must be an array of strings")
        if not training.get("consent_basis"):
            issues.append("training_data_summary missing consent_basis")
        elif not isinstance(training["consent_basis"], str):
            issues.append("training_data_summary.consent_basis must be a string")
        for field in ("geographic_coverage", "known_gaps"):
            if field in training and not self._is_str_list(training[field]):
                issues.append(f"training_data_summary.{field} must be an array of strings")
        if "temporal_range" in training and not isinstance(training["temporal_range"], str):
            issues.append("training_data_summary.temporal_range must be a string")

        return len(issues) == 0, issues
