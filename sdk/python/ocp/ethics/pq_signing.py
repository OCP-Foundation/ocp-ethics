"""Adapters that plug hybrid (Ed25519 + ML-DSA) signing into EAL and ConsentManager.

EAL expects   signer(bytes) -> str   and   verifier(bytes, signature: str) -> bool.
ConsentManager expects   signer(bytes) -> str   and   verifier(token) -> bool.

Wire format of a signature string:
  * new:    compact JSON of ``HybridSignature.to_dict()`` (type "OcpHybridSignature2026");
            the two signature fields are strict unpadded base64url
  * legacy: bare hex Ed25519 signature (written before the PQ migration)

Legacy signatures are accepted only while the effective migration phase is below 3
(or when ``accept_legacy_ed25519`` is set explicitly). Verifiers never raise on
malformed input and use PUBLIC key material only.
"""
from __future__ import annotations

import json
import logging
from typing import Callable, Optional

from ocp.ethics.post_quantum import (
    HybridKeyPair, HybridSignature, HybridSigner, ed25519_verify,
)

_log = logging.getLogger(__name__)

HYBRID_TYPE = "OcpHybridSignature2026"
MAX_SIGNATURE_CHARS = 64 * 1024  # largest ML-DSA-87 hybrid is ~10 KB of hex/JSON


def encode_signature(sig: HybridSignature) -> str:
    return json.dumps(sig.to_dict(), separators=(",", ":"), sort_keys=True)


def decode_signature(value: str) -> Optional[HybridSignature]:
    """Parse a hybrid signature string; None if it is not a well-formed hybrid signature."""
    if not isinstance(value, str) or not value.startswith("{") or len(value) > MAX_SIGNATURE_CHARS:
        return None
    try:
        d = json.loads(value)
        if not isinstance(d, dict) or d.get("type") != HYBRID_TYPE:
            return None
        return HybridSignature.from_dict(d)
    except (ValueError, KeyError, TypeError):
        return None


def is_legacy_signature(value: str) -> bool:
    """True for a bare-hex Ed25519 signature (64 bytes)."""
    if not isinstance(value, str) or len(value) != 128:
        return False
    try:
        bytes.fromhex(value)
        return True
    except ValueError:
        return False


def hybrid_signer(signer: HybridSigner, keypair: HybridKeyPair) -> Callable[[bytes], str]:
    """Return a ``signer(bytes) -> str`` for EAL / ConsentManager."""
    if not keypair.classical_private_key or not keypair.pq_private_key:
        raise ValueError("hybrid_signer needs a keypair with private key material")

    def sign(data: bytes) -> str:
        return encode_signature(signer.sign(keypair, data))
    return sign


def hybrid_verifier(signer: HybridSigner, keypair: HybridKeyPair, *,
                    accept_legacy_ed25519: Optional[bool] = None) -> Callable[[bytes, str], bool]:
    """Return a ``verifier(bytes, signature) -> bool`` for EAL.

    ``accept_legacy_ed25519``: None (default) accepts legacy bare-hex Ed25519 signatures
    only while the effective phase is < 3 (the default phase is 3, so they are rejected);
    True/False forces the policy. True is an explicit opt-in and logs a warning.
    """
    if accept_legacy_ed25519:
        _log.warning("hybrid verifier accepts legacy Ed25519-only signatures (accept_legacy_ed25519=True)")
    public = keypair.public_only()

    def verify(data: bytes, signature: str) -> bool:
        hybrid = decode_signature(signature)
        if hybrid is not None:
            ok, _ = signer.verify(public, data, hybrid)
            return bool(ok)
        allow = (signer.config.effective_phase() < 3
                 if accept_legacy_ed25519 is None else accept_legacy_ed25519)
        if allow and is_legacy_signature(signature):
            return ed25519_verify(public.classical_public_key, data, bytes.fromhex(signature))
        return False
    return verify


def hybrid_consent_verifier(signer: HybridSigner, keypair: HybridKeyPair, *,
                            accept_legacy_ed25519: Optional[bool] = None) -> Callable[[object], bool]:
    """Return a ``verifier(token) -> bool`` for ConsentManager (single trusted issuer key)."""
    inner = hybrid_verifier(signer, keypair, accept_legacy_ed25519=accept_legacy_ed25519)

    def verify(token) -> bool:
        return inner(token.signing_bytes(), token.signature)
    return verify


# ---------------------------------------------------------------------------------------------
# PUR pattern updates and human approvals
# ---------------------------------------------------------------------------------------------

def _as_key_list(value) -> list[HybridKeyPair]:
    if isinstance(value, HybridKeyPair):
        return [value]
    return [k for k in value if isinstance(k, HybridKeyPair)]


def hybrid_pur_verifier(signer: HybridSigner, keys_by_issuer, *,
                        accept_legacy_ed25519: Optional[bool] = None) -> Callable[[str, bytes, str], bool]:
    """Return a ``verifier(issued_by, signing_bytes, signature) -> bool`` for ``PUR(verifier=...)``.

    ``keys_by_issuer`` maps an issuer id to one HybridKeyPair or a list of them. A list is how a PUR
    issuer key is rotated: every listed key is accepted, so REMOVE a retired key from the list. PUR
    patterns carry no signed timestamp, so (unlike EAL entries and approvals) a retired key cannot be
    bounded by time. An unknown issuer, an empty list or malformed input verifies as False.
    """
    verifiers = {
        issuer: [hybrid_verifier(signer, k, accept_legacy_ed25519=accept_legacy_ed25519) for k in _as_key_list(ks)]
        for issuer, ks in dict(keys_by_issuer).items()
    }

    def verify(issued_by: str, data: bytes, signature: str) -> bool:
        if not isinstance(issued_by, str):
            return False
        return any(v(data, signature) for v in verifiers.get(issued_by, ()))
    return verify


def hybrid_approval_verifier(signer: HybridSigner, keys_by_approver, *,
                             accept_legacy_ed25519: Optional[bool] = None) -> Callable[[bytes, str, str], bool]:
    """Return a ``verifier(signing_bytes, signature, approver_id) -> bool`` for ``EVL(approval_verifier=...)``.

    ``keys_by_approver`` maps an approver id to a HybridKeyPair (fixed key) or a HybridKeyRegistry
    (rotation/revocation; the key is chosen by the signed ``approved_at``). The verifier also requires
    the approver id inside the signed bytes to equal the one it is asked about, so a signature cannot be
    presented under another approver's name. Unknown approvers and malformed input verify as False.
    """
    from ocp.ethics.pq_keys import HybridKeyRegistry, _aware

    fixed = {a: hybrid_verifier(signer, k, accept_legacy_ed25519=accept_legacy_ed25519)
             for a, k in dict(keys_by_approver).items() if isinstance(k, HybridKeyPair)}
    registries = {a: r for a, r in dict(keys_by_approver).items() if isinstance(r, HybridKeyRegistry)}

    def verify(data: bytes, signature: str, approver_id: str) -> bool:
        try:
            signed = json.loads(data.decode("utf-8"))
            if not isinstance(signed, dict) or signed.get("approver_id") != approver_id:
                return False
            if approver_id in fixed:
                return fixed[approver_id](data, signature)
            if approver_id in registries:
                return registries[approver_id].verify(data, signature, _aware(signed["approved_at"]))[0]
        except (ValueError, KeyError, TypeError, AttributeError, UnicodeError):
            return False
        return False
    return verify
