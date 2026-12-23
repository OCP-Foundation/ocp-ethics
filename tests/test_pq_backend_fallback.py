"""Always-run checks that the post-quantum code degrades safely on ANY `cryptography` version.

On cryptography < 49 (46.x has no ML-DSA module, 47.x has the API but no backend, 48.x is below the validated floor) the other
test_pq_*.py suites skip. This file runs everywhere and asserts the failure is loud and actionable,
and that the rest of the package keeps working without ML-DSA.
"""
import pytest

from ocp.ethics.post_quantum import (
    CryptographyPQProvider, HybridSigner, InsecureSimulatedPQProvider, PQMigrationConfig,
)


def test_provider_either_works_or_fails_with_actionable_error():
    try:
        CryptographyPQProvider()
    except RuntimeError as e:
        assert "cryptography>=49.0" in str(e)


def test_never_silently_falls_back_to_the_insecure_stub():
    with pytest.raises((ValueError, RuntimeError)):
        InsecureSimulatedPQProvider()          # needs an explicit acknowledgement
    with pytest.raises(ValueError):
        HybridSigner(PQMigrationConfig(), None)  # and no implicit default provider


def test_classical_paths_do_not_need_ml_dsa():
    """Importing the package and verifying classical Ed25519 must not touch the PQ backend."""
    from ocp.ethics.post_quantum import _ed25519_generate, ed25519_sign, ed25519_verify
    pk, sk = _ed25519_generate()
    assert ed25519_verify(pk, b"m", ed25519_sign(sk, b"m"))
    import ocp.ethics  # noqa: F401  (exports hybrid helpers lazily-safe)
