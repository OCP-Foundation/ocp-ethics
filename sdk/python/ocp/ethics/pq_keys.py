"""Hybrid key distribution and rotation: a registry of time-bounded verification keys.

Why this exists: hybrid signatures carry no key id, and the optional ``signedAt`` field is NOT covered
by the signature, so it must never decide which key was valid. Instead the verifier supplies a
*trusted time* taken from the signed bytes themselves (an EAL entry's ``timestamp``, a consent token's
``issued_at``) and the registry tries every key that was active at that time.

Lifecycle of a key:  add -> (rotate | revoke).  A key is active at time ``t`` when
``valid_from <= t < min(valid_until, revoked_at)``.  Rotation closes the old key (optionally after a
grace window) and opens the new one, so records signed before the rotation keep verifying.

Compromise: a key that leaked can sign records with any claimed timestamp, including back-dated ones.
``revoke(..., compromised=True)`` therefore rejects ALL signatures from that key unless the caller
passes ``allow_compromised_history=True`` after establishing out-of-band (for example, via a pinned EAL
anchor) that the entries pre-date the compromise.

The registry stores PUBLIC keys only and fails closed: unknown time, no active key, malformed input and
duplicate or ambiguous keys all verify as False / raise.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from ocp.ethics.post_quantum import (
    ClassicalAlgorithm, HybridKeyPair, HybridSigner, KEY_SIZES, SecurityLevel,
    _parse_ts, multibase_decode, multibase_encode,
)
from ocp.ethics.pq_signing import hybrid_verifier

VM_TYPE = "OcpHybridVerificationKey2026"
MAX_ACTIVE_CANDIDATES = 16  # bound verification cost if a registry is misconfigured with overlaps


def _aware(value) -> datetime:
    dt = _parse_ts(value) if isinstance(value, str) else value
    if not isinstance(dt, datetime) or dt.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware datetimes or ISO-8601 strings")
    return dt.astimezone(timezone.utc)


@dataclass
class KeyRecord:
    key_id: str
    public: HybridKeyPair
    valid_from: datetime
    valid_until: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    compromised: bool = False
    reason: str = ""

    def active_at(self, t: datetime, allow_compromised_history: bool = False) -> bool:
        if t < self.valid_from:
            return False
        if self.valid_until is not None and t >= self.valid_until:
            return False
        if self.revoked_at is not None:
            if t >= self.revoked_at:
                return False
            if self.compromised and not allow_compromised_history:
                return False
        return True


class HybridKeyRegistry:
    def __init__(self, did: str, signer: HybridSigner):
        if not did or not isinstance(did, str):
            raise ValueError("did is required")
        self.did = did
        self.signer = signer
        self._keys: dict[str, KeyRecord] = {}

    # ---------------------------------------------------------------- lifecycle

    def add(self, key_id: str, keypair: HybridKeyPair, valid_from, valid_until=None) -> KeyRecord:
        if not key_id or not isinstance(key_id, str) or "#" in key_id:
            raise ValueError("key_id must be a non-empty string without '#'")
        if key_id in self._keys:
            raise ValueError(f"duplicate key id: {key_id}")
        pub = keypair.public_only()
        alg = self.signer.config.signing_algorithm
        if pub.pq_algorithm != alg or len(pub.pq_public_key) != KEY_SIZES[alg]["pk"] \
                or len(pub.classical_public_key) != 32:
            raise ValueError("key does not match the registry's algorithms / sizes")
        for rec in self._keys.values():  # one key, one identity: ambiguous reuse is refused
            if rec.public.pq_public_key == pub.pq_public_key or rec.public.classical_public_key == pub.classical_public_key:
                raise ValueError(f"public key already registered as {rec.key_id}")
        start = _aware(valid_from)
        end = _aware(valid_until) if valid_until is not None else None
        if end is not None and end <= start:
            raise ValueError("valid_until must be after valid_from")
        rec = KeyRecord(key_id, pub, start, end)
        self._keys[key_id] = rec
        return rec

    def rotate(self, old_id: str, new_id: str, new_keypair: HybridKeyPair, at, grace: timedelta = timedelta(0)) -> KeyRecord:
        """Close ``old_id`` at ``at + grace`` and start ``new_id`` at ``at``."""
        old = self._get(old_id)
        t = _aware(at)
        if old.revoked_at is not None:
            raise ValueError("cannot rotate a revoked key")
        if grace < timedelta(0):
            raise ValueError("grace must not be negative")
        if t < old.valid_from:
            raise ValueError("rotation time precedes the old key's start")
        new = self.add(new_id, new_keypair, t)
        old.valid_until = t + grace if old.valid_until is None else min(old.valid_until, t + grace)
        return new

    def revoke(self, key_id: str, at, *, compromised: bool = False, reason: str = "") -> KeyRecord:
        rec = self._get(key_id)
        t = _aware(at)
        if rec.revoked_at is not None and t >= rec.revoked_at:
            raise ValueError("key already revoked")
        rec.revoked_at = t
        rec.compromised = bool(compromised)
        rec.reason = reason
        return rec

    def _get(self, key_id: str) -> KeyRecord:
        try:
            return self._keys[key_id]
        except KeyError:
            raise KeyError(f"unknown key id: {key_id}") from None

    # ---------------------------------------------------------------- lookup / verification

    def records(self) -> list[KeyRecord]:
        return list(self._keys.values())

    def active_keys(self, at, allow_compromised_history: bool = False) -> list[KeyRecord]:
        t = _aware(at)
        return [r for r in self._keys.values() if r.active_at(t, allow_compromised_history)]

    def verify(self, data: bytes, signature: str, at, *, allow_compromised_history: bool = False
               ) -> tuple[bool, Optional[str]]:
        """Verify under any key active at the TRUSTED time ``at``. Returns (ok, key_id). Never raises."""
        try:
            candidates = self.active_keys(at, allow_compromised_history)
        except (ValueError, TypeError, AttributeError):
            return False, None
        if not candidates or len(candidates) > MAX_ACTIVE_CANDIDATES:
            return False, None
        for rec in candidates:
            if hybrid_verifier(self.signer, rec.public)(data, signature):
                return True, rec.key_id
        return False, None

    def eal_verifier(self, time_of: Optional[Callable[[bytes], datetime]] = None,
                     allow_compromised_history: bool = False) -> Callable[[bytes, str], bool]:
        """``verifier(bytes, signature)`` for EAL; the trusted time is the entry's signed ``timestamp``."""
        extract = time_of or _eal_entry_time

        def verify(data: bytes, signature: str) -> bool:
            try:
                at = extract(data)
            except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
                return False
            return self.verify(data, signature, at, allow_compromised_history=allow_compromised_history)[0]
        return verify

    def consent_verifier(self, allow_compromised_history: bool = False) -> Callable[[object], bool]:
        """``verifier(token)`` for ConsentManager; the trusted time is the token's signed ``issued_at``."""
        def verify(token) -> bool:
            try:
                at = _aware(token.issued_at)
            except (ValueError, TypeError, AttributeError):
                return False
            return self.verify(token.signing_bytes(), token.signature, at,
                               allow_compromised_history=allow_compromised_history)[0]
        return verify

    # ---------------------------------------------------------------- DID document

    def to_did_document(self, now=None) -> dict:
        t = _aware(now) if now is not None else datetime.now(timezone.utc)
        methods, assertion = [], []
        for rec in self._keys.values():
            vm_id = f"{self.did}#{rec.key_id}"
            vm = {"id": vm_id, "type": VM_TYPE, "controller": self.did,
                  "classicalAlgorithm": rec.public.classical_algorithm.value,
                  "postQuantumAlgorithm": rec.public.pq_algorithm.value,
                  "securityLevel": rec.public.security_level.value,
                  "classicalPublicKeyMultibase": multibase_encode(rec.public.classical_public_key),
                  "postQuantumPublicKeyMultibase": multibase_encode(rec.public.pq_public_key),
                  "created": rec.valid_from.isoformat()}
            if rec.valid_until is not None:
                vm["expires"] = rec.valid_until.isoformat()
            if rec.revoked_at is not None:
                vm["revoked"] = rec.revoked_at.isoformat()
                vm["compromised"] = rec.compromised
                if rec.reason:
                    vm["revocationReason"] = rec.reason
            methods.append(vm)
            if rec.active_at(t):
                assertion.append(vm_id)
        return {"id": self.did, "verificationMethod": methods, "assertionMethod": assertion}

    @classmethod
    def from_did_document(cls, doc: dict, signer: HybridSigner) -> "HybridKeyRegistry":
        """Rebuild a registry from a DID document (public data only). Raises ValueError on malformed input."""
        if not isinstance(doc, dict) or not isinstance(doc.get("id"), str):
            raise ValueError("malformed DID document")
        reg = cls(doc["id"], signer)
        for vm in doc.get("verificationMethod", []):
            if not isinstance(vm, dict) or vm.get("type") != VM_TYPE or vm.get("controller") != reg.did:
                raise ValueError("unsupported or foreign verification method")
            vm_id = vm.get("id", "")
            if not vm_id.startswith(reg.did + "#"):
                raise ValueError("verification method id must be '<did>#<key id>'")
            if (vm.get("postQuantumAlgorithm") != signer.config.signing_algorithm.value
                    or vm.get("classicalAlgorithm") != signer.config.classical_signing.value):
                raise ValueError("verification method algorithm mismatch")
            kp = HybridKeyPair(signer.config.classical_signing, signer.config.signing_algorithm,
                               SecurityLevel(vm.get("securityLevel", signer.config.security_level.value)),
                               multibase_decode(vm["classicalPublicKeyMultibase"]), b"",
                               multibase_decode(vm["postQuantumPublicKeyMultibase"]), b"")
            rec = reg.add(vm_id[len(reg.did) + 1:], kp, vm["created"], vm.get("expires"))
            if "revoked" in vm:
                rec.revoked_at = _aware(vm["revoked"])
                rec.compromised = bool(vm.get("compromised", False))
                rec.reason = str(vm.get("revocationReason", ""))
        return reg


def _eal_entry_time(data: bytes) -> datetime:
    """The signed ``timestamp`` of an EAL entry (the signing bytes are canonical JSON of the entry)."""
    ts = json.loads(data.decode("utf-8"))["timestamp"]
    return _aware(ts)
