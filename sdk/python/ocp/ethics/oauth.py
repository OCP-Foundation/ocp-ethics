"""OAuth 2.1 Authentication — Enterprise SSO on-ramp. Enhancement #6."""
import base64, hashlib, hmac, json, math, secrets, time
from dataclasses import dataclass, field


@dataclass
class OAuthConfig:
    authorization_endpoint: str; token_endpoint: str; client_id: str
    client_secret: str = field(default=None, repr=False)
    scopes: list = None; redirect_uri: str = "http://localhost:8423/oauth/callback"


class OAuthToDIDMapper:
    def __init__(self): self._map = {}
    @staticmethod
    def _key(subject, provider):
        # JSON tuple: unambiguous even if provider/subject contain ':' or other separators
        return json.dumps([provider, subject], separators=(",", ":"), ensure_ascii=True)
    def get_or_create_did(self, subject, provider):
        if not isinstance(subject, str) or not subject or not isinstance(provider, str) or not provider:
            raise ValueError("subject and provider must be non-empty strings")
        k = self._key(subject, provider)
        if k not in self._map:
            self._map[k] = f"did:ocp:oauth:{hashlib.sha256(k.encode()).hexdigest()[:32]}"
        return self._map[k]
    def resolve(self, subject, provider): return self._map.get(self._key(subject, provider))


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


class PKCEChallenge:
    """PKCE (RFC 7636) with the S256 method."""

    @staticmethod
    def challenge_for(verifier: str) -> str:
        """S256: BASE64URL-ENCODE(SHA256(ASCII(code_verifier))) without padding (43 chars)."""
        return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())

    @staticmethod
    def generate():
        """Return (code_verifier, code_challenge). Verifier is 86 chars of 64 random bytes."""
        v = secrets.token_urlsafe(64)  # 86 chars, within the RFC 43..128 range
        return v, PKCEChallenge.challenge_for(v)

    @staticmethod
    def verify(verifier: str, challenge: str) -> bool:
        if not isinstance(verifier, str) or not isinstance(challenge, str):
            return False
        if not (43 <= len(verifier) <= 128):
            return False
        try:
            expected = PKCEChallenge.challenge_for(verifier)
        except UnicodeEncodeError:
            return False
        return hmac.compare_digest(expected, challenge)

    @staticmethod
    def generate_state() -> str:
        """Unguessable `state` value for CSRF protection (256 bits)."""
        return secrets.token_urlsafe(32)

    @staticmethod
    def generate_nonce() -> str:
        return secrets.token_urlsafe(32)


class IDTokenValidator:
    """Validate OIDC ID-token claims (iss, aud, exp, nonce, nbf/iat). Fails closed.

    Signature verification is delegated to a REQUIRED `verifier` callable
    (``verifier(token) -> dict`` of claims; must raise on a bad signature). With
    no verifier, `validate_token` always rejects.
    """

    def __init__(self, issuer: str, audience: str, verifier=None, leeway: int = 60,
                 clock=time.time, expected_nonce: str = None):
        self.issuer = issuer
        self.audience = audience
        self.verifier = verifier
        self.leeway = leeway
        self._clock = clock
        self.expected_nonce = expected_nonce  # default when none is passed per call

    @staticmethod
    def _num(v) -> bool:
        """True for a finite real number (rejects bool, NaN, +/-inf, non-numeric)."""
        return (not isinstance(v, bool) and isinstance(v, (int, float))
                and math.isfinite(v))

    def check_claims(self, claims, expected_nonce: str = None,
                     allow_unchecked_nonce: bool = False):
        """Claims-only checks (caller is responsible for signature verification).

        Nonce handling: `expected_nonce` (argument, else the constructor's) is
        compared in constant time; a token WITHOUT a nonce then fails. If no
        expected nonce is available but the token carries one, the check fails
        ("unexpected nonce") rather than silently skipping replay protection;
        pass `allow_unchecked_nonce=True` to explicitly opt out.
        exp/nbf/iat must be finite numbers; NaN/inf are rejected.
        """
        if expected_nonce is None:
            expected_nonce = self.expected_nonce
        if not isinstance(claims, dict):
            return False, "claims must be an object"
        iss = claims.get("iss")
        if not isinstance(iss, str) or not hmac.compare_digest(iss.encode(), self.issuer.encode()):
            return False, "issuer mismatch"
        aud = claims.get("aud")
        auds = [aud] if isinstance(aud, str) else aud
        if not isinstance(auds, list) or not auds or not all(isinstance(a, str) for a in auds):
            return False, "missing or malformed aud"
        if self.audience not in auds:
            return False, "audience mismatch"
        if len(auds) > 1 and claims.get("azp") != self.audience:
            return False, "azp must equal client_id when aud has multiple values"
        now = self._clock()
        exp = claims.get("exp")
        if not self._num(exp):
            return False, "missing or malformed exp"
        if now > exp + self.leeway:
            return False, "token expired"
        for name in ("nbf", "iat"):
            v = claims.get(name)
            if v is not None:
                if not self._num(v):
                    return False, f"malformed {name}"
                if v > now + self.leeway:
                    return False, f"{name} in the future"
        if not isinstance(claims.get("sub"), str) or not claims.get("sub"):
            return False, "missing sub"
        if expected_nonce is not None:
            n = claims.get("nonce")
            if not isinstance(n, str) or not hmac.compare_digest(n.encode(), expected_nonce.encode()):
                return False, "nonce mismatch"
        elif "nonce" in claims and not allow_unchecked_nonce:
            return False, "token carries a nonce but no expected nonce was supplied"
        return True, None

    def validate_token(self, token: str, expected_nonce: str):
        """Verify signature via the verifier and check claims. Returns (ok, reason, claims)."""
        if self.verifier is None:
            return False, "no signature verifier configured (fail closed)", None
        if not expected_nonce:
            return False, "expected_nonce is required", None
        try:
            claims = self.verifier(token)
        except Exception:
            return False, "signature verification failed", None
        ok, reason = self.check_claims(claims, expected_nonce)
        return ok, reason, (claims if ok else None)
