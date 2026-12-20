"""
Consent Token subsystem — issue, validate, revoke, propagate.
Ref: OCP Ethics Bible v2.1 §11

Security properties:
  * Fail closed: without a signature verifier no token validates (unless the
    manager is created with the explicit ``insecure_allow_unsigned=True``
    test flag).
  * Required fields: token_id, scope, basis, issuer, issued_at, expires_at, signature.
  * Scope coverage is ``domain == scope`` or ``domain.startswith(scope + '.')``.
  * Tokens may be bound to a subject and/or audience; the binding is part of
    the signed content. A token with an audience/subject is valid ONLY if the
    caller supplies an equal expected audience/subject (absent => rejected).
    Unbound tokens are valid for any caller.
  * Revocation is by token_id AND by content hash of the signed content.
"""
from __future__ import annotations
import inspect
import logging
import uuid
from dataclasses import dataclass, fields
from datetime import datetime, timezone
from typing import Any
from ocp.ethics.constants import (
    ConsentBasis, ascii_strip, normalize_tag, parse_timestamp, utc_now_timestamp,
)

logger = logging.getLogger(__name__)

_VALID_BASES = frozenset(b.value for b in ConsentBasis)
_STR_FIELDS = ("token_id", "scope", "basis", "reference", "issued_at",
               "expires_at", "issuer", "signature")
_OPT_STR_FIELDS = ("anonymization_method", "geographic_scope",
                   "revocation_endpoint", "subject", "audience")
_REQUIRED_NONEMPTY = ("token_id", "scope", "basis", "issued_at",
                      "expires_at", "issuer", "signature")
_CLOCK_SKEW_SECONDS = 60


@dataclass
class ConsentToken:
    """A cryptographically signed consent artifact."""
    token_id: str = ""
    scope: str = ""
    basis: str = ""
    reference: str = ""
    issued_at: str = ""
    expires_at: str = ""
    issuer: str = ""
    subject_count: int | None = None
    anonymization_method: str | None = None
    k_value: int | None = None
    geographic_scope: str | None = None
    revocable: bool = True
    revocation_endpoint: str | None = None
    signature: str = ""
    subject: str | None = None      # data subject the consent is about (optional binding)
    audience: str | None = None     # agent/node authorised to rely on the token

    def __post_init__(self):
        if not self.token_id:
            self.token_id = f"ct-{uuid.uuid4()}"
        if not self.issued_at:
            self.issued_at = utc_now_timestamp()

    # -- parsing ------------------------------------------------------------
    @classmethod
    def from_dict(cls, d: Any) -> "ConsentToken":
        """Strictly parse a token dict. Raises ValueError on any problem."""
        if not isinstance(d, dict):
            raise ValueError("token must be an object")
        for name in _REQUIRED_NONEMPTY:
            v = d.get(name)
            if not isinstance(v, str) or not ascii_strip(v):
                raise ValueError(f"token field {name!r} missing or empty")
        for name in _STR_FIELDS:
            if name in d and not isinstance(d[name], str):
                raise ValueError(f"token field {name!r} must be a string")
        for name in _OPT_STR_FIELDS:
            if d.get(name) is not None and not isinstance(d[name], str):
                raise ValueError(f"token field {name!r} must be a string")
        for name in ("subject_count", "k_value"):
            v = d.get(name)
            if v is not None and (isinstance(v, bool) or not isinstance(v, int)):
                raise ValueError(f"token field {name!r} must be an integer")
        if "revocable" in d and not isinstance(d["revocable"], bool):
            raise ValueError("token field 'revocable' must be a boolean")
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})

    # -- time ---------------------------------------------------------------
    def expiry(self) -> datetime | None:
        return parse_timestamp(self.expires_at)

    def is_expired(self, now: datetime | None = None) -> bool:
        """True if expired, missing or malformed (fail closed)."""
        exp = self.expiry()
        if exp is None:
            return True
        now = now or datetime.now(timezone.utc)
        return now >= exp

    def issued_in_future(self, now: datetime | None = None) -> bool:
        iss = parse_timestamp(self.issued_at)
        if iss is None:
            return True
        now = now or datetime.now(timezone.utc)
        return (iss - now).total_seconds() > _CLOCK_SKEW_SECONDS

    # -- scope --------------------------------------------------------------
    def covers_domain(self, domain: str) -> bool:
        """scope covers domain iff domain == scope or domain is a dotted child."""
        scope, domain = normalize_tag(self.scope), normalize_tag(domain)
        if not scope or not domain:
            return False
        return domain == scope or domain.startswith(scope + ".")

    # -- serialisation ------------------------------------------------------
    def to_dict(self) -> dict:
        d = {
            "token_id": self.token_id, "scope": self.scope,
            "basis": self.basis, "reference": self.reference,
            "issued_at": self.issued_at, "expires_at": self.expires_at,
            "issuer": self.issuer, "revocable": self.revocable,
            "signature": self.signature,
        }
        for name in ("subject_count", "k_value"):
            if getattr(self, name) is not None:
                d[name] = getattr(self, name)
        for name in ("anonymization_method", "geographic_scope",
                     "revocation_endpoint", "subject", "audience"):
            if getattr(self, name):
                d[name] = getattr(self, name)
        return d

    def signing_bytes(self) -> bytes:
        """Canonical bytes covered by the signature (everything but ``signature``)."""
        from ocp.ethics.eal import canonical_json
        d = self.to_dict()
        d.pop("signature", None)
        return canonical_json(d).encode("utf-8")

    def content_hash(self) -> str:
        """SHA3-256 of the signed content; used as the revocation key."""
        import hashlib
        return hashlib.sha3_256(self.signing_bytes()).hexdigest()


async def _maybe_await(v):
    return await v if inspect.isawaitable(v) else v


class ConsentManager:
    """
    Manages consent token lifecycle.

    Usage:
        mgr = ConsentManager(verifier=verify_fn, revocation_checker=check_fn)
        token = mgr.issue(scope="healthcare.oncology", basis="irb_approval", ...)
        valid = await mgr.validate_for_domain(tokens, "healthcare.oncology")

    ``verifier``: fn(ConsentToken) -> bool (sync or async); should verify
    ``token.signature`` over ``token.signing_bytes()`` against ``token.issuer``'s key.
    Without a verifier every token is rejected unless ``insecure_allow_unsigned=True``
    (for tests only).
    """

    def __init__(self, verifier=None, revocation_checker=None, *,
                 insecure_allow_unsigned: bool = False):
        self.verifier = verifier
        self.revocation_checker = revocation_checker
        self.insecure_allow_unsigned = insecure_allow_unsigned
        self._issued: dict[str, ConsentToken] = {}
        self._revoked: set[str] = set()          # token ids
        self._revoked_hashes: set[str] = set()   # content hashes
        if verifier is None and not insecure_allow_unsigned:
            logger.warning("ConsentManager has no verifier: all consent tokens "
                           "will be rejected (fail closed)")

    @property
    def is_operational(self) -> bool:
        return self.verifier is not None or self.insecure_allow_unsigned

    def issue(self, scope: str, basis: str, reference: str,
              expires_at: str, issuer: str, signer=None, **kwargs) -> ConsentToken:
        """Issue a token. ``signer`` is called with ``token.signing_bytes()``."""
        if basis not in _VALID_BASES:
            raise ValueError(f"invalid consent basis: {basis!r}")
        if not normalize_tag(scope):
            raise ValueError("scope must be non-empty")
        if parse_timestamp(expires_at) is None:
            raise ValueError("expires_at must be timezone-aware ISO-8601")
        token = ConsentToken(
            scope=scope, basis=basis, reference=reference,
            expires_at=expires_at, issuer=issuer, **kwargs
        )
        if signer:
            token.signature = signer(token.signing_bytes())
        self._issued[token.token_id] = token
        return token

    async def validate_token(self, t: Any, domain: str, *,
                             subject: str | None = None,
                             audience: str | None = None) -> bool:
        """Validate one token dict/ConsentToken for ``domain``. Never raises."""
        try:
            if isinstance(t, ConsentToken):
                t = t.to_dict()
            token = ConsentToken.from_dict(t)
            if token.basis not in _VALID_BASES:
                return False
            if token.token_id in self._revoked or token.content_hash() in self._revoked_hashes:
                return False
            if token.is_expired() or token.issued_in_future():
                return False
            if not token.covers_domain(domain):
                return False
            # A token bound to an audience/subject is only valid when the caller
            # supplies the SAME expected value (a missing expectation fails).
            if token.audience and audience != token.audience:
                return False
            if token.subject and subject != token.subject:
                return False
            if self.verifier is not None:
                if not await _maybe_await(self.verifier(token)):
                    return False
            elif not self.insecure_allow_unsigned:
                return False
            if self.revocation_checker and await _maybe_await(self.revocation_checker(token)):
                self._revoked.add(token.token_id)
                self._revoked_hashes.add(token.content_hash())
                return False
            return True
        except Exception:
            logger.debug("consent token rejected due to error", exc_info=True)
            return False

    async def validate_for_domain(self, tokens: list[dict], domain: str, *,
                                  subject: str | None = None,
                                  audience: str | None = None) -> bool:
        """Check if at least one valid token covers the domain."""
        if not isinstance(tokens, (list, tuple)) or not normalize_tag(domain):
            return False
        for t in tokens:
            if await self.validate_token(t, domain, subject=subject, audience=audience):
                return True
        return False

    def revoke(self, token_id: str):
        """Revoke by id; if the token was issued here its content hash is revoked too."""
        self._revoked.add(token_id)
        issued = self._issued.get(token_id)
        if issued is not None:
            self._revoked_hashes.add(issued.content_hash())

    def revoke_token(self, token: dict | ConsentToken):
        """Revoke a presented token by id and by hash of its signed content."""
        if isinstance(token, dict):
            token = ConsentToken.from_dict(token)
        self._revoked.add(token.token_id)
        self._revoked_hashes.add(token.content_hash())

    def is_revoked(self, token_id: str) -> bool:
        return token_id in self._revoked
