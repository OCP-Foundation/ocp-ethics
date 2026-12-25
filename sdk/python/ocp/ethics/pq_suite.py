"""One-call setup for post-quantum (hybrid Ed25519 + ML-DSA) signing.

    suite = PostQuantumSuite.create()                 # phase 3 (strict): legacy Ed25519-only rejected
    eal = suite.eal(node_id="did:ocp:mainnet:node-1")
    consent_mgr = suite.consent_manager()
    token = consent_mgr.issue(..., signer=suite.sign)

The suite owns ONE hybrid identity (a key pair that holds secrets) and hands out correctly wired
EAL / ConsentManager / PUR / approval-verifier / VerifiableEVL objects, so callers do not assemble the
signer, verifier and policy by hand. It refuses unsafe configurations (phase 0 is classical-only, the
insecure test stub is never a default) and fails loudly if ML-DSA is unavailable.

Scope: this makes SIGNATURES post-quantum ready. It does not secure transport (TLS), and legacy
Ed25519-only signatures are rejected by default (phase 3) and acceptable only below it -- see :meth:`describe` / :meth:`warnings`.
The key pair holds secret material: do not log or serialise the suite; use :meth:`public_key`,
:meth:`registry` or :meth:`did_document` to share only public data.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional

from ocp.ethics.post_quantum import (
    CryptographyPQProvider, HybridKeyPair, HybridSigner, KEY_SIZES, PQAlgorithm, PQCryptoProvider,
    PQMigrationConfig,
)
from ocp.ethics.pq_keys import HybridKeyRegistry
from ocp.ethics.pq_signing import (
    hybrid_approval_verifier, hybrid_consent_verifier, hybrid_pur_verifier, hybrid_signer,
    hybrid_verifier,
)

_SIGNING_ALGS = (PQAlgorithm.ML_DSA_44, PQAlgorithm.ML_DSA_65, PQAlgorithm.ML_DSA_87)


@dataclass
class PostQuantumSuite:
    signer: HybridSigner
    keypair: HybridKeyPair = field(repr=False)

    # ------------------------------------------------------------------ construction

    @classmethod
    def create(cls, *, phase: int = 3, pq_algorithm: PQAlgorithm = PQAlgorithm.ML_DSA_65,
               require_pq_after: str = "", provider: Optional[PQCryptoProvider] = None,
               keypair: Optional[HybridKeyPair] = None) -> "PostQuantumSuite":
        """Create a suite (generating a key pair unless one is supplied).

        ``phase``: 3 = PQ required, legacy Ed25519-only rejected (default); 2 = PQ required; 1 = both
        signatures required, legacy Ed25519-only still accepted (explicit opt-in, logs a warning). Phase 0 (classical only) is refused: it is not post-quantum.
        ``require_pq_after``: ISO-8601 deadline after which the effective phase is forced to 3.
        ``provider``: defaults to the real ML-DSA provider; supply another only deliberately.
        """
        if phase not in (1, 2, 3):
            raise ValueError("phase must be 1, 2 or 3 (phase 0 is classical-only and not post-quantum)")
        if pq_algorithm not in _SIGNING_ALGS:
            raise ValueError(f"unsupported signing algorithm {pq_algorithm!r}; use one of "
                             f"{[a.value for a in _SIGNING_ALGS]}")
        provider = provider or CryptographyPQProvider()
        cfg = PQMigrationConfig(phase=phase, signing_algorithm=pq_algorithm, require_pq_after=require_pq_after)
        signer = HybridSigner(cfg, provider)
        if keypair is None:
            keypair = signer.generate_keypair()
        elif keypair.pq_algorithm != pq_algorithm or not keypair.classical_private_key or not keypair.pq_private_key:
            raise ValueError("keypair must contain private keys for the configured algorithm")
        return cls(signer, keypair)

    # ------------------------------------------------------------------ callables

    @property
    def sign(self) -> Callable[[bytes], str]:
        """``signer(bytes) -> str`` for EAL, consent tokens, PUR entries, approvals."""
        return hybrid_signer(self.signer, self.keypair)

    @property
    def verify(self) -> Callable[[bytes, str], bool]:
        """``verifier(bytes, signature) -> bool`` for EAL (public keys only)."""
        return hybrid_verifier(self.signer, self.keypair.public_only())

    @property
    def consent_verifier(self) -> Callable[[object], bool]:
        return hybrid_consent_verifier(self.signer, self.keypair.public_only())

    # ------------------------------------------------------------------ wired objects

    def eal(self, node_id: str, **kwargs):
        from ocp.ethics import EAL
        return EAL(node_id=node_id, signer=self.sign, verifier=self.verify, **kwargs)

    def consent_manager(self, **kwargs):
        from ocp.ethics import ConsentManager
        return ConsentManager(verifier=self.consent_verifier, **kwargs)

    def pur(self, issuer: str, **kwargs):
        """A PUR that accepts updates signed by this suite's key as ``issuer``."""
        from ocp.ethics import PUR
        return PUR(verifier=hybrid_pur_verifier(self.signer, {issuer: self.keypair.public_only()}), **kwargs)

    def approval_verifier(self, approvers) -> Callable[[bytes, str, str], bool]:
        """Verifier for ``EVL(approval_verifier=...)``. ``approvers`` maps approver id -> HybridKeyPair
        or HybridKeyRegistry (use ``{"op-001": suite.public_key()}`` for this suite's own key)."""
        return hybrid_approval_verifier(self.signer, approvers)

    def verifiable_evl(self):
        from ocp.ethics import VerifiableEVL
        return VerifiableEVL(hybrid_signer=self.signer, hybrid_keypair=self.keypair)

    # ------------------------------------------------------------------ public data / keys

    def public_key(self) -> HybridKeyPair:
        """The public half only (safe to share)."""
        return self.keypair.public_only()

    def registry(self, did: str, key_id: str = "key-1", valid_from=None) -> HybridKeyRegistry:
        """A key registry (rotation/revocation) holding this suite's public key."""
        reg = HybridKeyRegistry(did, self.signer)
        reg.add(key_id, self.keypair, valid_from or datetime.now(timezone.utc))
        return reg

    def did_document(self, did: str, **kwargs) -> dict:
        return self.registry(did, **kwargs).to_did_document()

    # ------------------------------------------------------------------ introspection

    def describe(self) -> dict:
        cfg = self.signer.config
        alg = cfg.signing_algorithm
        eff = cfg.effective_phase()
        return {
            "signature_scheme": f"{cfg.classical_signing.value}+{alg.value}",
            "configured_phase": cfg.phase,
            "effective_phase": eff,
            "legacy_ed25519_accepted": eff < 3,
            # True only when a signature must carry a valid PQ half to be accepted at all (phase 3).
            # Below that, hybrid signatures still need their PQ half, but classical-only ones pass.
            "pq_required": eff >= 3,
            "signature_bytes": 64 + KEY_SIZES[alg]["sig"],
            "public_key_bytes": 32 + KEY_SIZES[alg]["pk"],
            "provider": type(self.signer.provider).__name__,
            "provider_is_insecure_stub": bool(getattr(self.signer.provider, "INSECURE", False)),
        }

    def warnings(self) -> list[str]:
        d = self.describe()
        out = []
        if d["provider_is_insecure_stub"]:
            out.append("INSECURE test stub provider in use: signatures are NOT post-quantum")
        if d["legacy_ed25519_accepted"]:
            out.append("legacy Ed25519-only signatures are still accepted (phase < 3): "
                       "a forged classical signature would verify; move to phase 3 to reject them")
        out.append("transport security (TLS) is outside this suite and is not post-quantum")
        return out
