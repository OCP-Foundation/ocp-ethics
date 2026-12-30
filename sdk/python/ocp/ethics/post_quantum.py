"""
Post-Quantum Cryptographic Migration for OCP. Roadmap #25.

Hybrid (classical + PQ) crypto for all OCP signing and key exchange.
Aligned with NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA).

Migration phases:
  0: Classical only (Ed25519 + X25519) -- current OCP
  1: Hybrid (BOTH classical and PQ signatures must verify)
  2: Prefer PQ (PQ required unless policy accept_classical_only=True, in which
     case a classical-only signature -- with NO PQ signature present -- is accepted)
  3: Strict (BOTH signatures must verify; legacy classical-only rejected; pq_only=True is an
     explicit opt-in that accepts the PQ half alone)

SECURITY NOTE: this module ships NO real post-quantum implementation. A real
PQCryptoProvider (liboqs / pqcrypto) must be supplied explicitly. The classical
half uses real Ed25519 from the `cryptography` package.

Intended for (callers must wire it in; not automatic) 8 OCP crypto operations: message signing, EAL signing,
PUR signing, consent token signing, human approval signing,
bond signatures, DID key material, key exchange.
"""
from __future__ import annotations
import hashlib, hmac, logging, os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

_log = logging.getLogger(__name__)

class PQAlgorithm(str, Enum):
    ML_KEM_512="ML-KEM-512"; ML_KEM_768="ML-KEM-768"; ML_KEM_1024="ML-KEM-1024"
    ML_DSA_44="ML-DSA-44"; ML_DSA_65="ML-DSA-65"; ML_DSA_87="ML-DSA-87"
    SLH_DSA_128F="SLH-DSA-SHA2-128f"; SLH_DSA_128S="SLH-DSA-SHA2-128s"
    SLH_DSA_256F="SLH-DSA-SHA2-256f"
    FN_DSA_512="FN-DSA-512"; FN_DSA_1024="FN-DSA-1024"

class ClassicalAlgorithm(str, Enum):
    ED25519="Ed25519"; X25519="X25519"

class SecurityLevel(int, Enum):
    LEVEL_1=1; LEVEL_3=3; LEVEL_5=5

KEY_SIZES = {
    PQAlgorithm.ML_KEM_512:{"pk":800,"sk":1632,"ct":768},
    PQAlgorithm.ML_KEM_768:{"pk":1184,"sk":2400,"ct":1088},
    PQAlgorithm.ML_KEM_1024:{"pk":1568,"sk":3168,"ct":1568},
    PQAlgorithm.ML_DSA_44:{"pk":1312,"sk":2560,"sig":2420},
    PQAlgorithm.ML_DSA_65:{"pk":1952,"sk":4032,"sig":3309},
    PQAlgorithm.ML_DSA_87:{"pk":2592,"sk":4896,"sig":4627},
    PQAlgorithm.SLH_DSA_128F:{"pk":32,"sk":64,"sig":17088},
    PQAlgorithm.SLH_DSA_128S:{"pk":32,"sk":64,"sig":7856},
    PQAlgorithm.SLH_DSA_256F:{"pk":64,"sk":128,"sig":49856},
    PQAlgorithm.FN_DSA_512:{"pk":897,"sk":1281,"sig":666},
    PQAlgorithm.FN_DSA_1024:{"pk":1793,"sk":2305,"sig":1280},
}


# --- multibase (base58btc, prefix 'z') ---

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58)}

def base58btc_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = len(data) - len(data.lstrip(b"\0"))
    return "1" * pad + out

def base58btc_decode(s: str) -> bytes:
    n = 0
    for ch in s:
        if ch not in _B58_INDEX:
            raise ValueError(f"invalid base58btc character: {ch!r}")
        n = n * 58 + _B58_INDEX[ch]
    pad = len(s) - len(s.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * pad + body

def multibase_encode(data: bytes) -> str:
    """Multibase base58btc: 'z' prefix + base58btc."""
    return "z" + base58btc_encode(data)

def multibase_decode(s: str) -> bytes:
    if not s or s[0] != "z":
        raise ValueError("only multibase base58btc ('z' prefix) is supported")
    return base58btc_decode(s[1:])


# --- strict unpadded base64url (RFC 4648 section 5) ---

_B64U_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

def b64u_encode(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b"=").decode("ascii")

def b64u_decode(s: str) -> bytes:
    """Strict decode: rejects padding, other alphabets, whitespace and non-canonical
    encodings (non-zero trailing bits), so each byte string has exactly one encoding."""
    import base64
    if not isinstance(s, str) or not all(c in _B64U_CHARS for c in s) or len(s) % 4 == 1:
        raise ValueError("invalid base64url")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u_encode(raw) != s:
        raise ValueError("non-canonical base64url")
    return raw


@dataclass
class HybridKeyPair:
    classical_algorithm: ClassicalAlgorithm
    pq_algorithm: PQAlgorithm
    security_level: SecurityLevel
    classical_public_key: bytes = b""
    classical_private_key: bytes = field(default=b"", repr=False)
    pq_public_key: bytes = b""
    pq_private_key: bytes = field(default=b"", repr=False)
    def public_only(self) -> "HybridKeyPair":
        return HybridKeyPair(self.classical_algorithm, self.pq_algorithm, self.security_level,
                             self.classical_public_key, b"", self.pq_public_key, b"")
    def to_did_verification_method(self, did):
        return {"id":f"{did}#hybrid-key-1","type":"OcpHybridVerificationKey2026","controller":did,
            "classicalAlgorithm":self.classical_algorithm.value,
            "postQuantumAlgorithm":self.pq_algorithm.value,
            "securityLevel":self.security_level.value,
            "classicalPublicKeyMultibase":multibase_encode(self.classical_public_key),
            "postQuantumPublicKeyMultibase":multibase_encode(self.pq_public_key)}

@dataclass
class HybridSignature:
    classical_algorithm: str; pq_algorithm: str
    classical_signature: bytes = b""; pq_signature: bytes = b""
    signed_at: str = ""; transition_mode: str = "hybrid"
    def to_dict(self):
        return {"type":"OcpHybridSignature2026","classicalAlgorithm":self.classical_algorithm,
            "postQuantumAlgorithm":self.pq_algorithm,
            "classicalSignature":b64u_encode(self.classical_signature),
            "postQuantumSignature":b64u_encode(self.pq_signature),
            "signedAt":self.signed_at,
            "transitionMode":self.transition_mode}
    @classmethod
    def from_dict(cls, d: dict) -> "HybridSignature":
        return cls(d["classicalAlgorithm"], d["postQuantumAlgorithm"],
                   b64u_decode(d.get("classicalSignature", "")),
                   b64u_decode(d.get("postQuantumSignature", "")),
                   d.get("signedAt", ""), d.get("transitionMode", "hybrid"))

def _parse_ts(value: str) -> datetime:
    """Parse an ISO-8601 timestamp (naive values are treated as UTC)."""
    dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt

@dataclass
class PQMigrationConfig:
    # Strict by default (phase 3): BOTH the Ed25519 and the ML-DSA half must verify, and legacy Ed25519-only
    # signatures are rejected. A hybrid signature is only as strong as the weaker half if either may be skipped,
    # and no ML-DSA implementation in use has been independently audited, so requiring both is the safe default.
    phase: int = 3
    signing_algorithm: PQAlgorithm = PQAlgorithm.ML_DSA_65
    fallback_signing: PQAlgorithm = PQAlgorithm.SLH_DSA_128F
    classical_signing: ClassicalAlgorithm = ClassicalAlgorithm.ED25519
    kem_algorithm: PQAlgorithm = PQAlgorithm.ML_KEM_768
    classical_kem: ClassicalAlgorithm = ClassicalAlgorithm.X25519
    security_level: SecurityLevel = SecurityLevel.LEVEL_3
    accept_classical_only: bool = False  # phase 2 only; secure default
    # Explicit opt-in, phase 3 only: accept a signature whose ML-DSA half verifies even if the Ed25519 half is
    # missing or invalid. With this on, a break of ML-DSA alone lets forgeries verify. Default False.
    pq_only: bool = False
    require_pq_after: str = ""
    def __post_init__(self):
        if self.phase not in (0, 1, 2, 3):
            raise ValueError(f"invalid migration phase: {self.phase!r}")
        if self.phase < 3:
            _log.warning("post-quantum migration phase %d selected explicitly: legacy/forged classical "
                         "signatures are NOT fully rejected (strict default is phase 3)", self.phase)
        if self.pq_only:
            _log.warning("pq_only=True: the Ed25519 half is NOT checked; a break of ML-DSA alone would let "
                         "forged signatures verify (strict default requires both halves)")
    def effective_phase(self):
        if self.require_pq_after:
            try:
                deadline = _parse_ts(self.require_pq_after)
            except (ValueError, AttributeError):
                return 3  # unparseable deadline: fail closed
            if datetime.now(timezone.utc) > deadline:
                return max(self.phase, 3)
        return self.phase

class PQCryptoProvider:
    """Abstract provider. Subclass with liboqs/pqcrypto for real PQ operations.

    The base class deliberately implements nothing: it must never be usable as
    a signer/verifier by accident.
    """
    def generate_keypair(self, alg):
        raise NotImplementedError("PQCryptoProvider is abstract; supply a real provider")
    def sign(self, sk, message, alg):
        raise NotImplementedError("PQCryptoProvider is abstract; supply a real provider")
    def verify(self, pk, message, signature, alg):
        raise NotImplementedError("PQCryptoProvider is abstract; supply a real provider")
    def encapsulate(self, pk, alg):
        raise NotImplementedError("PQCryptoProvider is abstract; supply a real provider")
    def decapsulate(self, sk, ct, alg):
        raise NotImplementedError("PQCryptoProvider is abstract; supply a real provider")


class InsecureSimulatedPQProvider(PQCryptoProvider):
    """!!! INSECURE TEST DOUBLE -- NOT POST-QUANTUM, NOT A SIGNATURE SCHEME !!!

    Produces correctly-sized values so wire formats can be exercised in tests.
    Verification works only because this object remembers every keypair it
    generated (public->secret registry), i.e. it is a symmetric oracle. Never
    use outside tests. Refuses to construct unless insecure_stub=True.
    """
    INSECURE = True

    def __init__(self, insecure_stub: bool = False):
        if insecure_stub is not True:
            raise RuntimeError(
                "InsecureSimulatedPQProvider is an insecure test stub; "
                "pass insecure_stub=True to acknowledge")
        self._registry: dict[bytes, bytes] = {}

    def generate_keypair(self, alg):
        s = KEY_SIZES.get(alg)
        if not s:
            raise ValueError(f"unknown algorithm {alg!r}")
        sk = os.urandom(s["sk"])
        seed = hashlib.sha3_256(b"pk" + sk).digest()
        pk = (seed * (s["pk"] // 32 + 1))[:s["pk"]]
        self._registry[pk] = sk
        return pk, sk

    @staticmethod
    def _sig(sk, message, alg):
        sz = KEY_SIZES[alg]["sig"]
        h = hashlib.sha3_256(sk + message).digest()
        return (h * (sz // 32 + 1))[:sz]

    def sign(self, sk, message, alg):
        if alg not in KEY_SIZES or "sig" not in KEY_SIZES[alg]:
            raise ValueError(f"not a signature algorithm: {alg!r}")
        return self._sig(sk, message, alg)

    def verify(self, pk, message, signature, alg):
        sk = self._registry.get(bytes(pk))
        if sk is None or alg not in KEY_SIZES or "sig" not in KEY_SIZES[alg]:
            return False
        return hmac.compare_digest(self._sig(sk, message, alg), bytes(signature))

    def encapsulate(self, pk, alg):
        s = KEY_SIZES.get(alg)
        if not s or "ct" not in s:
            raise ValueError(f"not a KEM algorithm: {alg!r}")
        sk = self._registry.get(bytes(pk))
        if sk is None:
            raise ValueError("unknown public key")
        ct = os.urandom(s["ct"])
        return ct, hashlib.sha3_256(b"ss" + sk + ct).digest()

    def decapsulate(self, sk, ct, alg):
        s = KEY_SIZES.get(alg)
        if not s or "ct" not in s or len(ct) != s["ct"]:
            raise ValueError("invalid ciphertext")
        return hashlib.sha3_256(b"ss" + sk + ct).digest()


MIN_CRYPTOGRAPHY_MAJOR = 49


class CryptographyPQProvider(PQCryptoProvider):
    """Real FIPS 204 (ML-DSA) / FIPS 203 (ML-KEM) provider backed by `cryptography`.

    Requires cryptography >= 49.0 built against an OpenSSL with ML-DSA/ML-KEM.
    Supported: ML-DSA-44/65/87 and ML-KEM-768/1024. Anything else (ML-KEM-512,
    SLH-DSA, FN-DSA) raises ValueError -- there is no silent fallback.

    Private keys are the compact seed form (32 bytes for ML-DSA, 64 for ML-KEM),
    not the expanded FIPS key encoding listed in KEY_SIZES["sk"].
    """
    INSECURE = False

    def __init__(self):
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
        except ImportError as e:
            raise RuntimeError(
                "CryptographyPQProvider needs cryptography with ML-DSA/ML-KEM "
                "support (pip install -U 'cryptography>=49.0')") from e
        import cryptography
        try:
            major = int(cryptography.__version__.split(".")[0])
        except ValueError:
            major = 0
        if major < MIN_CRYPTOGRAPHY_MAJOR:
            # 46.x has no ML-DSA; 47.x has the API but no backend; 48.x ML-DSA verify/sign pass NIST vectors but
            # its verify_mu does not follow FIPS 204 (fixed in 49.0), so 49.0 is the first version validated here.
            raise RuntimeError(
                f"cryptography {cryptography.__version__} is too old for ML-DSA/ML-KEM here "
                f"(pip install -U 'cryptography>=49.0')")
        try:  # a build can ship the API without a working backend
            mldsa.MLDSA65PrivateKey.generate()
            mlkem.MLKEM768PrivateKey.generate()
        except Exception as e:
            raise RuntimeError(
                "this cryptography build lacks ML-DSA/ML-KEM support "
                "(need cryptography>=49.0: pip install -U 'cryptography>=49.0')") from e
        self._dsa = {
            PQAlgorithm.ML_DSA_44: (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
            PQAlgorithm.ML_DSA_65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
            PQAlgorithm.ML_DSA_87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
        }
        self._kem = {
            PQAlgorithm.ML_KEM_768: (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
            PQAlgorithm.ML_KEM_1024: (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey),
        }

    def _dsa_types(self, alg):
        try:
            return self._dsa[PQAlgorithm(alg)]
        except (KeyError, ValueError):
            raise ValueError(f"unsupported signature algorithm: {alg!r}") from None

    def _kem_types(self, alg):
        try:
            return self._kem[PQAlgorithm(alg)]
        except (KeyError, ValueError):
            raise ValueError(f"unsupported KEM algorithm: {alg!r}") from None

    def generate_keypair(self, alg):
        try:
            priv_t, _ = self._dsa_types(alg)
        except ValueError:
            priv_t, _ = self._kem_types(alg)
        k = priv_t.generate()
        return k.public_key().public_bytes_raw(), k.private_bytes_raw()

    def sign(self, sk, message, alg, context: bytes = b""):
        """``context`` is the optional FIPS 204 context string (<= 255 bytes) for domain separation."""
        priv_t, _ = self._dsa_types(alg)
        return priv_t.from_seed_bytes(bytes(sk)).sign(bytes(message), bytes(context) or None)

    def verify(self, pk, message, signature, alg, context: bytes = b""):
        _, pub_t = self._dsa_types(alg)
        try:
            pub_t.from_public_bytes(bytes(pk)).verify(bytes(signature), bytes(message),
                                                      bytes(context) or None)
            return True
        except Exception:
            return False

    def encapsulate(self, pk, alg):
        _, pub_t = self._kem_types(alg)
        shared, ct = pub_t.from_public_bytes(bytes(pk)).encapsulate()
        return ct, shared

    def decapsulate(self, sk, ct, alg):
        priv_t, _ = self._kem_types(alg)
        return priv_t.from_seed_bytes(bytes(sk)).decapsulate(bytes(ct))


def _ed25519_generate():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as ser
    k = Ed25519PrivateKey.generate()
    sk = k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    pk = k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    return pk, sk

def ed25519_sign(sk: bytes, message: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(sk).sign(message)

# Every Ed25519 public-key encoding of a SMALL-ORDER point (the 8-torsion subgroup plus non-canonical aliases),
# computed by sdk/test-vectors/generate_ed25519_weak_keys.py. With such a key a signature can be forged, and
# OpenSSL (used here) accepts some of them, so they are refused explicitly. tests/test_pq_ed25519_weak_keys.py
# checks this list against the shared vector file so the two cannot drift apart.
_WEAK_ED25519_KEYS = frozenset(bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
))
_ED25519_P = 2**255 - 19


def ed25519_public_key_is_weak(pk: bytes) -> bool:
    """True for a public key that must never be trusted: wrong length, a small-order point, or a
    non-canonical encoding (y >= p)."""
    pk = bytes(pk)
    if len(pk) != 32 or pk in _WEAK_ED25519_KEYS:
        return True
    return (int.from_bytes(pk, "little") & ((1 << 255) - 1)) >= _ED25519_P


def ed25519_verify(pk: bytes, message: bytes, signature: bytes) -> bool:
    """Verify with the PUBLIC key only. Never raises on bad input. Weak (small-order or non-canonical)
    public keys are always refused."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    try:
        if ed25519_public_key_is_weak(pk):
            return False
        Ed25519PublicKey.from_public_bytes(bytes(pk)).verify(bytes(signature), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


class HybridSigner:
    def __init__(self, config=None, provider=None):
        if provider is None:
            raise ValueError(
                "HybridSigner requires an explicit PQCryptoProvider (a real liboqs-backed "
                "provider; InsecureSimulatedPQProvider(insecure_stub=True) for tests only)")
        self.config = config or PQMigrationConfig()
        self.provider = provider
    def generate_keypair(self):
        c_pk, c_sk = _ed25519_generate()
        pq_pk, pq_sk = self.provider.generate_keypair(self.config.signing_algorithm)
        return HybridKeyPair(self.config.classical_signing, self.config.signing_algorithm,
            self.config.security_level, c_pk, c_sk, pq_pk, pq_sk)
    def sign(self, keypair, message):
        c_sig = ed25519_sign(keypair.classical_private_key, message)
        pq_sig = self.provider.sign(keypair.pq_private_key, message, self.config.signing_algorithm)
        return HybridSignature(keypair.classical_algorithm.value, keypair.pq_algorithm.value,
            c_sig, pq_sig, datetime.now(timezone.utc).isoformat(),
            "hybrid" if self.config.effective_phase() < 3 else "strict")
    def verify(self, keypair, message, signature):
        """Verify using PUBLIC key material only. Returns (ok, reason)."""
        phase = self.config.effective_phase()
        if signature.pq_algorithm != self.config.signing_algorithm.value:
            return False, "PQ algorithm mismatch"
        if signature.classical_algorithm != self.config.classical_signing.value:
            return False, "Classical algorithm mismatch"
        try:
            pq_ok = bool(signature.pq_signature) and bool(self.provider.verify(
                keypair.pq_public_key, message, signature.pq_signature, self.config.signing_algorithm))
        except NotImplementedError:
            raise
        except Exception:
            pq_ok = False
        c_ok = bool(signature.classical_signature) and ed25519_verify(
            keypair.classical_public_key, message, signature.classical_signature)
        if phase >= 3:
            if pq_ok and c_ok:
                return True, "Verified: PQ+classical (Phase 3: strict)"
            if pq_ok and self.config.pq_only:
                return True, "PQ verified (Phase 3, pq_only opt-in: Ed25519 half not required)"
            missing = [n for n, ok in (("PQ", pq_ok), ("classical", c_ok)) if not ok]
            return False, f"Phase 3 requires both signatures; failed: {', '.join(missing)}"
        if phase == 2:
            if pq_ok:
                return True, "PQ verified (Phase 2)"
            if self.config.accept_classical_only and c_ok and not signature.pq_signature:
                return True, "Classical verified (Phase 2: accept_classical_only warning)"
            return False, "PQ invalid/missing (Phase 2: PQ required)"
        if phase == 1:
            if pq_ok and c_ok:
                return True, "Verified: PQ+classical (Phase 1: hybrid)"
            missing = [n for n, ok in (("PQ", pq_ok), ("classical", c_ok)) if not ok]
            return False, f"Phase 1 requires both signatures; failed: {', '.join(missing)}"
        return (True, "Classical verified (Phase 0)") if c_ok else (False, "Classical invalid/missing (Phase 0)")

def migration_size_impact(config=None):
    config = config or PQMigrationConfig()
    pq_sig = KEY_SIZES.get(config.signing_algorithm, {})
    pq_kem = KEY_SIZES.get(config.kem_algorithm, {})
    c = {"public_key":32,"signature":64,"key_exchange":32}
    p = {"public_key":pq_sig.get("pk",0),"signature":pq_sig.get("sig",0),"kem_pk":pq_kem.get("pk",0),"kem_ct":pq_kem.get("ct",0)}
    h = {"public_key":c["public_key"]+p["public_key"],"signature":c["signature"]+p["signature"]}
    return {"algorithms":{"signing":config.signing_algorithm.value,"kem":config.kem_algorithm.value,"level":config.security_level.value},
        "classical_bytes":c,"post_quantum_bytes":p,"hybrid_bytes":h,
        "overhead_factor":{"public_key":f"{h['public_key']/c['public_key']:.1f}x","signature":f"{h['signature']/c['signature']:.1f}x"},
        "recommendation":f"Hybrid sigs add {p['signature']} bytes ({h['signature']} total vs {c['signature']} classical). ~{p['signature']/5000*100:.0f}% overhead on 5KB message."}
