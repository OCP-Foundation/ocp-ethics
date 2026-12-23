"""W3C Verifiable Credentials — Compliance proof. Enhancement #13.

Signing uses real Ed25519 (`cryptography`). Two proof styles are provided:

  * Data-Integrity-style embedded proof (`sign_credential` / `verify_credential`).
    NOTE: canonicalisation is sorted-key compact JSON (JCS-like), NOT RDF
    Dataset Canonicalisation, so the cryptosuite is the OCP-specific
    ``ocp-jcs-ed25519-2026`` rather than a W3C-registered suite.
  * JWT-style compact JWS with alg=EdDSA (`to_jwt` / `verify_jwt`).
"""
import base64, json, math, re, uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from ocp.ethics.post_quantum import (
    base58btc_decode, base58btc_encode, ed25519_sign, ed25519_verify,
)

CRYPTOSUITE = "ocp-jcs-ed25519-2026"


def _parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


_B64U = re.compile(r"[A-Za-z0-9_-]*")


def _b64u_dec(s: str) -> bytes:
    """Strict unpadded base64url: rejects padding, other alphabets, whitespace
    and non-canonical encodings (non-zero trailing bits), so each byte string
    has exactly one accepted encoding (no signature malleability)."""
    if not isinstance(s, str) or not _B64U.fullmatch(s) or len(s) % 4 == 1:
        raise ValueError("invalid base64url")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if _b64u(raw) != s:
        raise ValueError("non-canonical base64url")
    return raw


@dataclass
class VerifiableCredential:
    id:str=""; type:list=field(default_factory=lambda:["VerifiableCredential"]); issuer:str=""
    subject:str=""; issuance_date:str=""; expiration_date:str=""
    credential_subject:dict=field(default_factory=dict); proof:dict=field(default_factory=dict)
    def __post_init__(self):
        if not self.id: self.id=f"urn:uuid:{uuid.uuid4()}"
        if not self.issuance_date: self.issuance_date=datetime.now(timezone.utc).isoformat()
        if self.expiration_date:
            _parse_ts(self.expiration_date)  # ValueError if malformed
    def is_expired(self, now: datetime = None) -> bool:
        if not self.expiration_date: return False
        return (now or datetime.now(timezone.utc)) > _parse_ts(self.expiration_date)
    def to_dict(self):
        d={"@context":["https://www.w3.org/2018/credentials/v1"],"id":self.id,"type":self.type,
            "issuer":self.issuer,"issuanceDate":self.issuance_date,
            # subject id is placed LAST so credential_subject can never override it
            "credentialSubject":{**self.credential_subject,"id":self.subject}}
        if self.expiration_date: d["expirationDate"]=self.expiration_date
        if self.proof: d["proof"]=self.proof
        return d


def sign_credential(vc: VerifiableCredential, private_key: bytes, verification_method: str,
                    created: str = None) -> dict:
    """Return the credential dict with an embedded Ed25519 Data-Integrity-style proof."""
    doc = vc.to_dict()
    doc.pop("proof", None)
    options = {"type": "DataIntegrityProof", "cryptosuite": CRYPTOSUITE,
               "created": created or datetime.now(timezone.utc).isoformat(),
               "verificationMethod": verification_method, "proofPurpose": "assertionMethod"}
    sig = ed25519_sign(private_key, _canon(options) + b"\n" + _canon(doc))
    doc["proof"] = {**options, "proofValue": "z" + base58btc_encode(sig)}
    return doc


def verify_credential(doc: dict, public_key: bytes, expected_verification_method: str = None,
                      now: datetime = None):
    """Verify an embedded proof. Returns (ok, reason). Fails closed on any anomaly."""
    try:
        if not isinstance(doc, dict):
            return False, "credential must be an object"
        proof = doc.get("proof")
        if not isinstance(proof, dict):
            return False, "missing proof"
        if proof.get("type") != "DataIntegrityProof" or proof.get("cryptosuite") != CRYPTOSUITE:
            return False, "unsupported proof type/cryptosuite"
        if proof.get("proofPurpose") != "assertionMethod":
            return False, "unexpected proofPurpose"
        if expected_verification_method is not None and proof.get("verificationMethod") != expected_verification_method:
            return False, "verificationMethod mismatch"
        value = proof.get("proofValue")
        if not isinstance(value, str) or not value.startswith("z"):
            return False, "malformed proofValue"
        sig = base58btc_decode(value[1:])
        options = {k: v for k, v in proof.items() if k != "proofValue"}
        body = {k: v for k, v in doc.items() if k != "proof"}
        if not ed25519_verify(public_key, _canon(options) + b"\n" + _canon(body), sig):
            return False, "signature invalid"
        exp = doc.get("expirationDate")
        if exp and (now or datetime.now(timezone.utc)) > _parse_ts(exp):
            return False, "credential expired"
        return True, None
    except (ValueError, TypeError, KeyError):
        return False, "malformed credential"


def to_jwt(vc: VerifiableCredential, private_key: bytes, kid: str) -> str:
    """JWT-style (compact JWS, alg=EdDSA) representation of the credential."""
    header = {"alg": "EdDSA", "typ": "JWT", "kid": kid}
    claims = {"iss": vc.issuer, "sub": vc.subject, "jti": vc.id,
              "nbf": int(_parse_ts(vc.issuance_date).timestamp()),
              "vc": {k: v for k, v in vc.to_dict().items() if k not in ("proof",)}}
    if vc.expiration_date:
        claims["exp"] = int(_parse_ts(vc.expiration_date).timestamp())
    signing_input = _b64u(_canon(header)) + "." + _b64u(_canon(claims))
    return signing_input + "." + _b64u(ed25519_sign(private_key, signing_input.encode("ascii")))


def _finite(v) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v)


def _check_claims(claims, now, require_exp):
    """Shared exp/nbf validation for JWT credentials. Returns an error string or None."""
    t = (now or datetime.now(timezone.utc)).timestamp()
    if not isinstance(claims, dict):
        return "malformed token"
    exp, nbf = claims.get("exp"), claims.get("nbf")
    if exp is None:
        if require_exp:
            return "missing exp"
    elif not _finite(exp):
        return "malformed exp"
    elif t > exp:
        return "credential expired"
    if nbf is not None:
        if not _finite(nbf):
            return "malformed nbf"
        if t < nbf - 60:
            return "credential not yet valid"
    return None


def verify_jwt(token: str, public_key: bytes, now: datetime = None,
               require_exp: bool = True):
    """Verify an EdDSA JWT credential. Returns (ok, reason, claims).

    Rejects any other alg, non-canonical base64url, and non-finite/non-numeric
    exp/nbf. `exp` is REQUIRED by default (tokens that never expire are
    rejected); pass ``require_exp=False`` to opt out explicitly.
    """
    try:
        h, p, s = token.split(".")
        header = json.loads(_b64u_dec(h))
        if header.get("alg") != "EdDSA":
            return False, "unsupported alg", None
        if not ed25519_verify(public_key, f"{h}.{p}".encode("ascii"), _b64u_dec(s)):
            return False, "signature invalid", None
        claims = json.loads(_b64u_dec(p))
        bad = _check_claims(claims, now, require_exp)
        if bad:
            return False, bad, None
        return True, None, claims
    except (ValueError, TypeError, AttributeError, UnicodeError):
        return False, "malformed token", None


# ---------------------------------------------------------------------------
# Hybrid (Ed25519 + ML-DSA) proofs -- post-quantum migration
# ---------------------------------------------------------------------------
# The hybrid cryptosuite / JWT alg names differ from the legacy ones, so a legacy
# Ed25519-only proof can never be passed off as hybrid (and vice versa). Both
# signatures cover the same bytes, which include the cryptosuite and PQ algorithm.

def hybrid_cryptosuite(pq_algorithm) -> str:
    name = getattr(pq_algorithm, "value", pq_algorithm)
    return f"ocp-jcs-ed25519-{str(name).lower()}-2026"


def hybrid_jwt_alg(pq_algorithm) -> str:
    return f"EdDSA+{getattr(pq_algorithm, 'value', pq_algorithm)}"


def sign_credential_hybrid(vc: VerifiableCredential, signer, keypair, verification_method: str,
                           created: str = None) -> dict:
    """Embedded proof signed with Ed25519 AND ML-DSA (``signer`` is a HybridSigner)."""
    doc = vc.to_dict()
    doc.pop("proof", None)
    options = {"type": "DataIntegrityProof",
               "cryptosuite": hybrid_cryptosuite(signer.config.signing_algorithm),
               "created": created or datetime.now(timezone.utc).isoformat(),
               "verificationMethod": verification_method, "proofPurpose": "assertionMethod"}
    sig = signer.sign(keypair, _canon(options) + b"\n" + _canon(doc))
    doc["proof"] = {**options,
                    "proofValue": "z" + base58btc_encode(sig.classical_signature),
                    "postQuantumProofValue": "z" + base58btc_encode(sig.pq_signature)}
    return doc


def verify_credential_hybrid(doc: dict, signer, keypair, expected_verification_method: str = None,
                             now: datetime = None, accept_legacy_ed25519: bool = None):
    """Verify a hybrid proof under the signer's migration phase (public keys only).

    Legacy Ed25519-only credentials (cryptosuite ``ocp-jcs-ed25519-2026``) are accepted
    only while the effective phase is < 3, or as forced by ``accept_legacy_ed25519``.
    Returns (ok, reason); fails closed on any anomaly.
    """
    from ocp.ethics.post_quantum import HybridSignature
    try:
        if not isinstance(doc, dict):
            return False, "credential must be an object"
        proof = doc.get("proof")
        if not isinstance(proof, dict):
            return False, "missing proof"
        suite = proof.get("cryptosuite")
        if suite == CRYPTOSUITE:
            allow = (signer.config.effective_phase() < 3
                     if accept_legacy_ed25519 is None else accept_legacy_ed25519)
            if not allow:
                return False, "legacy Ed25519-only credential not accepted"
            return verify_credential(doc, keypair.classical_public_key,
                                     expected_verification_method, now)
        if suite != hybrid_cryptosuite(signer.config.signing_algorithm):
            return False, "unsupported proof type/cryptosuite"
        if proof.get("type") != "DataIntegrityProof" or proof.get("proofPurpose") != "assertionMethod":
            return False, "unexpected proof type/purpose"
        if expected_verification_method is not None and proof.get("verificationMethod") != expected_verification_method:
            return False, "verificationMethod mismatch"
        cv, pv = proof.get("proofValue"), proof.get("postQuantumProofValue")
        if not isinstance(cv, str) or not cv.startswith("z"):
            return False, "malformed proofValue"
        pq = b""
        if pv not in (None, ""):
            if not isinstance(pv, str) or not pv.startswith("z"):
                return False, "malformed postQuantumProofValue"
            pq = base58btc_decode(pv[1:])
        options = {k: v for k, v in proof.items() if k not in ("proofValue", "postQuantumProofValue")}
        body = {k: v for k, v in doc.items() if k != "proof"}
        sig = HybridSignature(signer.config.classical_signing.value, signer.config.signing_algorithm.value,
                              base58btc_decode(cv[1:]), pq)
        ok, why = signer.verify(keypair.public_only(), _canon(options) + b"\n" + _canon(body), sig)
        if not ok:
            return False, f"signature invalid: {why}"
        exp = doc.get("expirationDate")
        if exp and (now or datetime.now(timezone.utc)) > _parse_ts(exp):
            return False, "credential expired"
        return True, None
    except (ValueError, TypeError, KeyError, AttributeError):
        return False, "malformed credential"


def to_jwt_hybrid(vc: VerifiableCredential, signer, keypair, kid: str) -> str:
    """Compact JWS whose signature segment is Ed25519 (64 bytes) || ML-DSA signature."""
    alg = hybrid_jwt_alg(signer.config.signing_algorithm)
    header = {"alg": alg, "typ": "JWT", "kid": kid}
    claims = {"iss": vc.issuer, "sub": vc.subject, "jti": vc.id,
              "nbf": int(_parse_ts(vc.issuance_date).timestamp()),
              "vc": {k: v for k, v in vc.to_dict().items() if k not in ("proof",)}}
    if vc.expiration_date:
        claims["exp"] = int(_parse_ts(vc.expiration_date).timestamp())
    signing_input = _b64u(_canon(header)) + "." + _b64u(_canon(claims))
    sig = signer.sign(keypair, signing_input.encode("ascii"))
    return signing_input + "." + _b64u(sig.classical_signature + sig.pq_signature)


def verify_jwt_hybrid(token: str, signer, keypair, now: datetime = None,
                      require_exp: bool = True, accept_legacy_ed25519: bool = None):
    """Verify a hybrid JWT credential. Returns (ok, reason, claims).

    Legacy ``alg=EdDSA`` tokens follow the same phase policy as legacy embedded proofs.
    """
    from ocp.ethics.post_quantum import HybridSignature
    try:
        h, p, s = token.split(".")
        header = json.loads(_b64u_dec(h))
        alg = header.get("alg")
        if alg == "EdDSA":
            allow = (signer.config.effective_phase() < 3
                     if accept_legacy_ed25519 is None else accept_legacy_ed25519)
            if not allow:
                return False, "legacy Ed25519-only credential not accepted", None
            return verify_jwt(token, keypair.classical_public_key, now, require_exp)
        if alg != hybrid_jwt_alg(signer.config.signing_algorithm):
            return False, "unsupported alg", None
        raw = _b64u_dec(s)
        if len(raw) < 64:
            return False, "malformed token", None
        sig = HybridSignature(signer.config.classical_signing.value, signer.config.signing_algorithm.value,
                              raw[:64], raw[64:])
        ok, why = signer.verify(keypair.public_only(), f"{h}.{p}".encode("ascii"), sig)
        if not ok:
            return False, f"signature invalid: {why}", None
        claims = json.loads(_b64u_dec(p))
        bad = _check_claims(claims, now, require_exp)
        if bad:
            return False, bad, None
        return True, None, claims
    except (ValueError, TypeError, AttributeError, UnicodeError):
        return False, "malformed token", None


class OCPCredentialTypes:
    @staticmethod
    def ethical_compliance(agent_id, issuer, level="ocp_ethical", checks=None, valid_days=365):
        exp = (datetime.now(timezone.utc) + timedelta(days=valid_days)).isoformat() if valid_days else ""
        return VerifiableCredential(type=["VerifiableCredential","OCPEthicalCompliance"],issuer=issuer,subject=agent_id,
                                    expiration_date=exp,
                                    credential_subject={"level":level,"checks":checks or []})
    @staticmethod
    def sanctions_clearance(agent_id, issuer, lists_checked, valid_hours=48):
        """`cleared` is asserted True ONLY if every standard sanctions list was checked.

        Credentials for partial coverage are still issued but say cleared=False and
        enumerate the unchecked lists, so they cannot be mistaken for full clearance.
        """
        from ocp.ethics.sanctions import SanctionsScreener
        lists_checked = list(lists_checked or [])
        unchecked = [l for l in SanctionsScreener.LISTS if l not in lists_checked]
        exp = (datetime.now(timezone.utc) + timedelta(hours=valid_hours)).isoformat() if valid_hours else ""
        return VerifiableCredential(type=["VerifiableCredential","OCPSanctionsClearance"],issuer=issuer,subject=agent_id,
                                    expiration_date=exp,
                                    credential_subject={"lists":lists_checked,"unchecked_lists":unchecked,
                                                        "cleared":not unchecked})
    @staticmethod
    def sanctions_clearance_from_result(agent_id, issuer, result, valid_hours=48):
        """Build from a SanctionsResult; cleared only if the screening itself was cleared AND complete."""
        vc = OCPCredentialTypes.sanctions_clearance(agent_id, issuer, result.lists_checked, valid_hours)
        vc.credential_subject["cleared"] = bool(result.cleared and result.complete and not result.matches)
        return vc
