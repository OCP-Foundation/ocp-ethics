"""
Model Collapse Prevention Engine.
Ref: OCP Ethics Bible v2.1 §28
"""
from __future__ import annotations
import math
try:  # numpy is optional; a pure-python fallback is used when it is missing
    import numpy as np
except ImportError:  # pragma: no cover - depends on environment
    np = None
from ocp.ethics.constants import (
    MODEL_COLLAPSE_MAX_GENERATION, OCP_SOURCE_RATIO_MAX,
    FEEDBACK_SIMILARITY_THRESHOLD
)


class ModelCollapsePreventor:
    """
    Prevents model collapse from recursive training on OCP-shared knowledge.

    Tracks generation_count, enforces OCP source ratio, detects feedback loops.
    """

    def __init__(self):
        self._own_embeddings: list = []  # recent own-generated embeddings

    def check_generation_count(self, provenance: dict) -> tuple[bool, str | None]:
        """Check if knowledge has been re-derived too many times."""
        if not isinstance(provenance, dict):
            return False, "Invalid provenance: expected an object (fail closed)"
        gen = provenance.get("generation_count", 0)
        if isinstance(gen, bool) or not isinstance(gen, int) or gen < 0:
            return False, f"Invalid generation_count {gen!r} (fail closed)"
        if gen >= MODEL_COLLAPSE_MAX_GENERATION:
            return False, (
                f"High recursion risk: generation_count={gen} "
                f"(threshold={MODEL_COLLAPSE_MAX_GENERATION}). "
                "Do not use as training input without independent validation."
            )
        return True, None

    def check_ocp_source_ratio(self, ratio: float) -> tuple[bool, str | None]:
        """Check if agent relies too heavily on OCP-sourced knowledge."""
        if (isinstance(ratio, bool) or not isinstance(ratio, (int, float))
                or not math.isfinite(ratio) or not 0.0 <= ratio <= 1.0):
            return False, f"Invalid OCP source ratio {ratio!r}; must be a number in [0, 1] (fail closed)"
        if ratio > OCP_SOURCE_RATIO_MAX:
            return False, (
                f"OCP source ratio {ratio:.0%} exceeds maximum "
                f"{OCP_SOURCE_RATIO_MAX:.0%}. At least "
                f"{1-OCP_SOURCE_RATIO_MAX:.0%} of training must come "
                "from independent non-OCP sources."
            )
        return True, None

    def register_own_embedding(self, embedding: list[float]):
        """Register an embedding this agent has generated (for feedback detection)."""
        self._own_embeddings.append(self._clean(embedding))
        if len(self._own_embeddings) > 1000:
            self._own_embeddings = self._own_embeddings[-500:]

    @staticmethod
    def _clean(embedding) -> list[float]:
        vec = [float(x) for x in embedding]
        if not vec or not all(math.isfinite(x) for x in vec):
            raise ValueError("embedding must be a non-empty vector of finite numbers")
        return vec

    @staticmethod
    def _cosine(a: list[float], b: list[float]) -> float:
        if np is not None:
            x, y = np.asarray(a, dtype=float), np.asarray(b, dtype=float)
            return float(np.dot(x, y) / (np.linalg.norm(x) * np.linalg.norm(y) + 1e-10))
        dot = sum(p * q for p, q in zip(a, b))
        na = math.sqrt(sum(p * p for p in a)); nb = math.sqrt(sum(q * q for q in b))
        return dot / (na * nb + 1e-10)

    def check_feedback_loop(self, incoming_embedding: list[float]) -> tuple[bool, str | None]:
        """Detect if incoming embedding is too similar to own recent outputs.

        Fails CLOSED: any error evaluating the check is reported as a failure.
        """
        if not self._own_embeddings:
            return True, None

        try:
            incoming = self._clean(incoming_embedding)
            for own in self._own_embeddings[-100:]:
                if len(incoming) != len(own):
                    continue
                similarity = self._cosine(incoming, own)
                if similarity > FEEDBACK_SIMILARITY_THRESHOLD:
                    return False, (
                        f"Feedback loop detected: cosine similarity "
                        f"{similarity:.3f} > {FEEDBACK_SIMILARITY_THRESHOLD}. "
                        "Do not incorporate into model updates."
                    )
        except Exception as e:
            return False, f"Feedback-loop check failed ({type(e).__name__}); rejecting (fail closed)"

        return True, None

    @staticmethod
    def increment_generation(provenance: dict) -> dict:
        """Increment generation_count before re-sharing."""
        provenance = dict(provenance)
        gen = provenance.get("generation_count", 0)
        if isinstance(gen, bool) or not isinstance(gen, int) or gen < 0:
            raise ValueError("invalid generation_count")
        provenance["generation_count"] = gen + 1
        return provenance
