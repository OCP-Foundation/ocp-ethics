"""
Adaptive Security Engine for OCP.
Beyond post-quantum: a self-evolving security system.

Implemented components:

1.  Crypto-agility engine — policy-driven algorithm negotiation + rotation hints
2.  Compliance proof SIMULATION only (ZKComplianceProver is NOT zero-knowledge
    and verify raises unless simulate=True)
3.  Threshold key splitting — Shamir secret sharing (reconstruct-then-sign)
4.  Hardware-rooted trust — TEE attestation checks via vendor verifiers
5.  Self-healing key rotation — rotation records on threat signals
6.  Federated threat intelligence — authenticated, corroborated reports
7.  Autonomous policy evolution — heuristic rule proposals (human approval)
8.  Verifiable EVL execution proofs — signed Merkle root over step results
9.  Quantum key distribution readiness — hooks only; needs real QKD hardware

NOT implemented (listed in earlier drafts, intentionally absent):
homomorphic knowledge exchange, secure multi-party computation, and
cryptographic accumulators.
"""
from __future__ import annotations
import hashlib, hmac, json, os, re, secrets, time, uuid
import itertools
from datetime import datetime, timezone
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable
from collections import defaultdict


def _date_passed(value: str) -> bool:
    """True if the ISO date/datetime `value` is in the past. Empty -> False.
    Unparseable values fail closed (treated as passed)."""
    if not value:
        return False
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return True
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) > dt


# ─── 1. Crypto-Agility Engine ───

class AlgorithmStatus(str, Enum):
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    DISALLOWED = "disallowed"
    EXPERIMENTAL = "experimental"

@dataclass
class AlgorithmPolicy:
    algorithm: str
    status: AlgorithmStatus
    sunset_date: str = ""       # ISO date when status transitions
    min_security_level: int = 1  # algorithm usable only if security_level >= this
    nist_reference: str = ""
    successor: str = ""         # What to migrate to
    security_level: int = 1     # NIST category 1-5 (higher = stronger)

# NIST security categories for known algorithms (unknown -> 1, the weakest).
_DEFAULT_LEVELS = {
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5,
    "SLH-DSA-SHA2-128f": 1, "SLH-DSA-SHA2-192f": 3, "SLH-DSA-SHA2-256f": 5,
    "Ed25519": 1, "X25519": 1, "RSA-2048": 1,
}

class CryptoAgilityEngine:
    """
    Automatic algorithm negotiation, rotation, and sunset.
    Aligned with NIST CSWP 39 (June 2026).

    Usage:
        engine = CryptoAgilityEngine()
        engine.load_policy(nist_timeline)
        best = engine.negotiate(my_algorithms, peer_algorithms)
        if engine.should_rotate("Ed25519"):
            new_key = engine.rotate(agent_id, "ML-DSA-65")
    """
    def __init__(self, min_security_level: int = 1):
        self._policies: dict[str, AlgorithmPolicy] = {}
        self._rotation_log: list[dict] = []
        self.min_security_level = min_security_level

    def set_policy(self, algorithm: str, status: AlgorithmStatus,
                   sunset_date: str = "", successor: str = "",
                   security_level: int | None = None, min_security_level: int = 1):
        """Register a policy. `security_level` is the NIST category (1-5);
        defaults to the built-in table, else 1 (weakest)."""
        level = security_level if security_level is not None else _DEFAULT_LEVELS.get(algorithm, 1)
        self._policies[algorithm] = AlgorithmPolicy(
            algorithm=algorithm, status=status,
            sunset_date=sunset_date, successor=successor,
            min_security_level=min_security_level, security_level=level)

    def load_nist_timeline(self):
        """Load NIST SP 800-131A + CSWP 39 recommended timelines."""
        defaults = [
            ("Ed25519", AlgorithmStatus.DEPRECATED, "2030-12-31", "ML-DSA-65"),
            ("X25519", AlgorithmStatus.DEPRECATED, "2030-12-31", "ML-KEM-768"),
            ("RSA-2048", AlgorithmStatus.DISALLOWED, "2026-12-31", "ML-DSA-65"),
            ("ML-DSA-44", AlgorithmStatus.ACTIVE, "", ""),
            ("ML-DSA-65", AlgorithmStatus.ACTIVE, "", ""),
            ("ML-DSA-87", AlgorithmStatus.ACTIVE, "", ""),
            ("ML-KEM-768", AlgorithmStatus.ACTIVE, "", ""),
            ("ML-KEM-1024", AlgorithmStatus.ACTIVE, "", ""),
            ("SLH-DSA-SHA2-128f", AlgorithmStatus.ACTIVE, "", ""),
        ]
        for alg, status, sunset, succ in defaults:
            self.set_policy(alg, status, sunset, succ)

    @staticmethod
    def _param_size(alg: str) -> int:
        """Largest-parameter-set tie-breaker: the last integer in the name."""
        nums = re.findall(r"\d+", alg)
        return int(nums[-1]) if nums else 0

    def negotiate(self, my_algs: list[str], peer_algs: list[str],
                  min_security_level: int | None = None) -> str | None:
        """Negotiate the strongest mutually-supported algorithm.

        Order: status (active > experimental > deprecated), then security
        level, then parameter-set size, then name (only to be deterministic).
        Never disallowed; no-policy and sunset-passed algorithms are rejected;
        algorithms below the required minimum security level (the larger of
        the argument, the engine-wide `min_security_level`, and the policy's
        own `min_security_level`) are rejected.
        """
        required = max(self.min_security_level, min_security_level or 1)
        mutual = set(my_algs) & set(peer_algs)
        scored = []
        for alg in mutual:
            policy = self._policies.get(alg)
            if policy is None or policy.status == AlgorithmStatus.DISALLOWED:
                continue
            if _date_passed(policy.sunset_date):
                continue
            if policy.security_level < max(required, policy.min_security_level):
                continue
            score = {"active": 3, "experimental": 2, "deprecated": 1}.get(
                policy.status.value, 0)
            if score:
                scored.append((score, policy.security_level, self._param_size(alg), alg))
        if not scored:
            return None
        return max(scored)[3]

    def should_rotate(self, algorithm: str) -> bool:
        """Check if an algorithm should be rotated based on policy."""
        policy = self._policies.get(algorithm)
        if not policy:
            return False
        if policy.status in (AlgorithmStatus.DEPRECATED, AlgorithmStatus.DISALLOWED):
            return True
        return _date_passed(policy.sunset_date)

    def get_successor(self, algorithm: str) -> str | None:
        policy = self._policies.get(algorithm)
        return policy.successor if policy else None

    def record_rotation(self, agent_id: str, old_alg: str, new_alg: str):
        self._rotation_log.append({
            "agent_id": agent_id, "old": old_alg, "new": new_alg,
            "timestamp": time.time()})


# ─── 2. Zero-Knowledge Compliance (SIMULATION ONLY) ───

@dataclass
class ZKComplianceProof:
    """
    SIMULATED proof that a message passed EVL without revealing the message.

    !!! This is NOT zero-knowledge and NOT a proof. !!!
    It is a salted hash commitment placeholder. A real deployment needs a
    ZK-SNARK/STARK backend (Groth16, PLONK, ...). Do not rely on it for any
    security decision.
    """
    proof_id: str = ""
    message_hash: str = ""          # SHA-3 of the original message
    evl_steps_passed: list[str] = field(default_factory=list)
    commitment: str = ""            # hash commitment to EVL result
    proof_data: bytes = b""         # nonce in this simulation (SNARK/STARK in production)
    verifier_public: bytes = b""
    timestamp: str = ""
    simulated: bool = True

    def __post_init__(self):
        if not self.proof_id:
            self.proof_id = f"zkp-{uuid.uuid4().hex[:12]}"

class ZKComplianceProver:
    """
    Zero-knowledge compliance prover -- SIMULATION, NOT REAL CRYPTOGRAPHY.

    LOUD WARNING: `generate_proof` / `verify_proof` here do not provide any
    zero-knowledge or soundness guarantee. `verify_proof` raises
    NotImplementedError unless the prover was constructed with
    ``simulate=True`` (tests/demos only). When simulating, the verifier can
    only check that the commitment recomputes from the message hash, status
    and nonce -- which requires the nonce, i.e. it is not zero-knowledge, and
    anyone can forge a proof for a status of their choosing.
    """
    SIMULATION = True

    def __init__(self, simulate: bool = False):
        self.simulate = simulate

    @staticmethod
    def _commitment(msg_hash: str, status: str, steps: list, nonce: bytes) -> str:
        data = json.dumps([msg_hash, status, list(steps)], separators=(",", ":")).encode()
        return hashlib.sha3_256(data + nonce).hexdigest()

    def generate_proof(self, message: bytes, evl_result: dict) -> ZKComplianceProof:
        if not self.simulate:
            raise NotImplementedError(
                "ZKComplianceProver has no real ZK backend; construct with simulate=True "
                "for a NON-SECURE simulation")
        msg_hash = hashlib.sha3_256(message).hexdigest()
        status = str(evl_result.get("status", "REJECT"))  # missing status is not PASS
        steps = list(evl_result.get("checks_performed", []))
        nonce = os.urandom(32)
        return ZKComplianceProof(
            message_hash=msg_hash,
            evl_steps_passed=steps,
            commitment=self._commitment(msg_hash, status, steps, nonce),
            proof_data=nonce,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            simulated=True)

    def verify_proof(self, proof: ZKComplianceProof) -> bool:
        """Simulation-only check; raises NotImplementedError without simulate=True."""
        if not self.simulate:
            raise NotImplementedError(
                "ZK proof verification is not implemented; a real SNARK/STARK verifier is required")
        if not (proof.commitment and proof.evl_steps_passed and proof.proof_data and proof.message_hash):
            return False
        expected = self._commitment(proof.message_hash, "PASS", proof.evl_steps_passed, proof.proof_data)
        return hmac.compare_digest(expected, proof.commitment)


# ─── 3. Threshold Cryptography ───

# Shamir secret sharing over GF(p), p = 2**521 - 1 (a Mersenne prime).
_SHAMIR_PRIME = (1 << 521) - 1
_SHAMIR_BYTES = 66            # ceil(521 / 8): serialised field element size
_SHAMIR_MAX_SECRET = 64       # secret bytes (+ length-prefix trick not needed; < p guaranteed)


@dataclass
class ThresholdKeyShare:
    """One share of a threshold-distributed key (Shamir point (x, y) over GF(p))."""
    share_id: str
    holder: str       # Agent DID
    share_data: bytes # y value, big-endian, _SHAMIR_BYTES long
    threshold: int    # k of n required
    total_shares: int # n
    key_id: str       # Identifies the distributed key
    x: int = 0        # evaluation point (1..n)

class ThresholdKeyManager:
    """
    Distributed key management using real Shamir secret sharing over GF(p).

    A key is split into n shares; any k reconstruct it, k-1 reveal nothing
    (information-theoretically). Share inputs are untrusted: the manager uses
    its OWN record of threshold/key length/commitment, de-duplicates shares by
    share_id and by x, rejects conflicting duplicates, and verifies the
    reconstructed key against a salted commitment.

    `threshold_sign` is RECONSTRUCT-THEN-SIGN (HMAC-SHA512 under the
    reconstructed key): the combining party momentarily sees the whole key.
    It is NOT a distributed/MPC threshold signature.
    """
    def __init__(self):
        self._keys: dict[str, list[ThresholdKeyShare]] = {}
        self._meta: dict[str, dict] = {}

    def split_key(self, key: bytes, threshold: int, total: int,
                  holders: list[str] = None) -> list[ThresholdKeyShare]:
        """Split a key into n shares using Shamir's Secret Sharing over GF(p)."""
        if not isinstance(key, (bytes, bytearray)) or not key:
            raise ValueError("key must be non-empty bytes")
        if len(key) > _SHAMIR_MAX_SECRET:
            raise ValueError(f"key too long (max {_SHAMIR_MAX_SECRET} bytes)")
        if not (1 <= threshold <= total <= 255):
            raise ValueError("need 1 <= threshold <= total <= 255")
        if holders is not None and len(holders) != total:
            raise ValueError("holders length must equal total")
        # prefix 0x01 so leading zero bytes survive the integer round-trip
        secret = int.from_bytes(b"\x01" + bytes(key), "big")
        p = _SHAMIR_PRIME
        coeffs = [secret] + [secrets.randbelow(p) for _ in range(threshold - 1)]
        key_id = f"tkey-{uuid.uuid4().hex}"
        shares = []
        for x in range(1, total + 1):
            y = 0
            for c in reversed(coeffs):
                y = (y * x + c) % p
            shares.append(ThresholdKeyShare(
                share_id=f"{key_id}:share-{x}", holder=holders[x - 1] if holders else f"agent-{x}",
                share_data=y.to_bytes(_SHAMIR_BYTES, "big"), threshold=threshold,
                total_shares=total, key_id=key_id, x=x))
        salt = os.urandom(16)
        self._meta[key_id] = {
            "threshold": threshold, "total": total, "salt": salt,
            "commit": hmac.new(salt, bytes(key), hashlib.sha3_256).digest()}
        self._keys[key_id] = list(shares)
        return shares

    def _distinct(self, shares) -> list[ThresholdKeyShare] | None:
        """De-duplicate by share_id and x; None if shares conflict or are malformed."""
        if not shares:
            return None
        key_id = shares[0].key_id
        by_id: dict[str, ThresholdKeyShare] = {}
        by_x: dict[int, ThresholdKeyShare] = {}
        for s in shares:
            if s.key_id != key_id or not isinstance(s.share_data, (bytes, bytearray)):
                return None
            if len(s.share_data) != _SHAMIR_BYTES or not (1 <= s.x <= 255):
                return None
            prev = by_id.get(s.share_id)
            if prev is not None and (prev.x != s.x or prev.share_data != s.share_data):
                return None
            prevx = by_x.get(s.x)
            if prevx is not None and prevx.share_data != s.share_data:
                return None
            by_id[s.share_id] = s
            by_x[s.x] = s
        return list(by_x.values())

    def can_sign(self, shares: list[ThresholdKeyShare]) -> bool:
        """True only if enough DISTINCT, consistent shares of one known key are present."""
        d = self._distinct(shares)
        if not d:
            return False
        meta = self._meta.get(d[0].key_id)
        return bool(meta) and len(d) >= meta["threshold"]

    MAX_SUBSET_TRIES = 500

    def _combine(self, pts, meta) -> bytes | None:
        """Lagrange-interpolate at 0 and verify against the commitment; None on failure."""
        p = _SHAMIR_PRIME
        secret = 0
        for i, (xi, yi) in enumerate(pts):
            num, den = 1, 1
            for j, (xj, _) in enumerate(pts):
                if i != j:
                    num = (num * (-xj)) % p
                    den = (den * (xi - xj)) % p
            secret = (secret + yi * num * pow(den, -1, p)) % p
        raw = secret.to_bytes(_SHAMIR_BYTES, "big").lstrip(b"\x00")
        if not raw or raw[0] != 1:
            return None
        key = raw[1:]
        check = hmac.new(meta["salt"], key, hashlib.sha3_256).digest()
        if not hmac.compare_digest(check, meta["commit"]):
            return None
        return key

    def reconstruct(self, shares: list[ThresholdKeyShare]) -> bytes:
        """Reconstruct and verify the key. Raises ValueError on any problem.

        With more than `threshold` distinct shares, a bad share is tolerated:
        subsets of size `threshold` are tried (at most MAX_SUBSET_TRIES) until
        one verifies against the commitment. Errors never include key material.
        """
        d = self._distinct(shares)
        if not d:
            raise ValueError("no usable shares (empty, mixed keys, malformed or conflicting)")
        meta = self._meta.get(d[0].key_id)
        if not meta:
            raise ValueError("unknown key_id")
        k = meta["threshold"]
        p = _SHAMIR_PRIME
        pts = [(s.x, int.from_bytes(s.share_data, "big")) for s in d]
        pts = [pt for pt in pts if pt[1] < p]  # out-of-field shares are bad shares
        if len(pts) < k:
            raise ValueError("insufficient distinct shares")
        for n, subset in enumerate(itertools.combinations(pts, k)):
            if n >= self.MAX_SUBSET_TRIES:
                break
            key = self._combine(list(subset), meta)
            if key is not None:
                return key
        raise ValueError("reconstruction failed verification")

    def threshold_sign(self, message: bytes,
                       shares: list[ThresholdKeyShare]) -> bytes | None:
        """Reconstruct-then-sign (HMAC-SHA512). Returns None if shares are insufficient/invalid."""
        if not self.can_sign(shares):
            return None
        try:
            key = self.reconstruct(shares)
        except ValueError:
            return None
        return hmac.new(key, message, hashlib.sha512).digest()


# ─── 4. Hardware-Rooted Trust ───

@dataclass
class TEEAttestation:
    """Trusted Execution Environment attestation report."""
    tee_type: str         # "sgx", "tdx", "arm_cca", "sev_snp"
    measurement: str      # Hash of code running in enclave
    platform_info: dict = field(default_factory=dict)
    timestamp: str = ""
    signature: bytes = b""
    verified: bool = False   # IGNORED for trust decisions (attacker-controlled)

class HardwareTrustVerifier:
    """
    Verifies that an OCP node runs in a trusted hardware enclave.

    Fail closed: a pluggable vendor verifier callback per TEE type
    (``callback(attestation) -> bool``, wrapping Intel DCAP / AMD KDS / Nitro
    COSE verification) is REQUIRED. Without one, attestations are rejected.
    The attestation's own ``verified`` flag is never trusted.
    """
    SUPPORTED_TEES = {"sgx", "tdx", "arm_cca", "sev_snp", "nitro"}

    def __init__(self, vendor_verifiers: dict | None = None):
        self._verifiers = dict(vendor_verifiers or {})

    def register_vendor_verifier(self, tee_type: str, callback):
        if tee_type not in self.SUPPORTED_TEES:
            raise ValueError(f"Unsupported TEE: {tee_type}")
        if not callable(callback):
            raise TypeError("callback must be callable")
        self._verifiers[tee_type] = callback

    def verify_attestation(self, attestation: TEEAttestation) -> tuple[bool, str]:
        if attestation.tee_type not in self.SUPPORTED_TEES:
            return False, f"Unsupported TEE: {attestation.tee_type}"
        if not attestation.measurement:
            return False, "Missing measurement hash"
        if not attestation.signature:
            return False, "Missing attestation signature"
        cb = self._verifiers.get(attestation.tee_type)
        if cb is None:
            return False, f"No vendor verifier configured for {attestation.tee_type}"
        try:
            ok = cb(attestation) is True
        except Exception as e:  # verifier errors fail closed
            return False, f"Vendor verification error: {type(e).__name__}"
        if not ok:
            return False, f"TEE attestation rejected by vendor verifier: {attestation.tee_type}"
        return True, f"TEE attestation verified: {attestation.tee_type}"

    def trust_score_bonus(self, attestation: TEEAttestation) -> float:
        """Additional trust score for hardware-attested agents (re-verifies; ignores .verified)."""
        ok, _ = self.verify_attestation(attestation)
        return 0.2 if ok else 0.0


# ─── 5. Self-Healing Key Rotation ───

class SelfHealingKeyManager:
    """
    Automatic key rotation triggered by threat detection.

    When the system detects a potential compromise (anomalous
    signing patterns, failed verifications, threat intelligence),
    it automatically rotates keys without human intervention.
    """
    ROTATION_COOLDOWN_SECONDS = 3600
    MAX_HISTORY = 10000

    def __init__(self, agility_engine: CryptoAgilityEngine = None):
        self.engine = agility_engine or CryptoAgilityEngine()
        self._threat_signals: list[dict] = []
        self._rotation_history: list[dict] = []
        self._last_rotation: dict[str, float] = {}
        self.auto_rotate_threshold = 3  # Signals before auto-rotation

    def report_threat_signal(self, signal_type: str, agent_id: str,
                             details: str = "") -> bool:
        """Report a threat signal. Returns True only if a NEW rotation was
        initiated (at most one per agent per ROTATION_COOLDOWN_SECONDS)."""
        now = time.time()
        # Bound memory: drop signals older than the 1h window
        self._threat_signals = [s for s in self._threat_signals
                                if now - s["timestamp"] < 3600][-10000:]
        self._threat_signals.append({
            "type": signal_type, "agent": agent_id,
            "details": details, "timestamp": now})

        # Count recent signals for this agent
        recent = [s for s in self._threat_signals
                  if s["agent"] == agent_id
                  and now - s["timestamp"] < 3600]

        if len(recent) >= self.auto_rotate_threshold:
            last = self._last_rotation.get(agent_id)
            if last is not None and now - last < self.ROTATION_COOLDOWN_SECONDS:
                return False  # already rotating/rotated within the cooldown
            self._trigger_rotation(agent_id, f"Auto-rotation: {len(recent)} threat signals in 1h")
            return True
        return False

    def initiate_rotation(self, agent_id: str, reason: str) -> bool:
        """Start a rotation directly (e.g. on a corroborated threat-intel
        activation) regardless of the signal threshold. At most one per agent
        per ROTATION_COOLDOWN_SECONDS; returns True if a NEW rotation started."""
        if not agent_id:
            return False
        now = time.time()
        last = self._last_rotation.get(agent_id)
        if last is not None and now - last < self.ROTATION_COOLDOWN_SECONDS:
            return False
        self._trigger_rotation(agent_id, reason)
        return True

    def _trigger_rotation(self, agent_id: str, reason: str):
        now = time.time()
        self._last_rotation = {a: t for a, t in self._last_rotation.items()
                               if now - t < self.ROTATION_COOLDOWN_SECONDS}
        self._last_rotation[agent_id] = now
        self._rotation_history.append({
            "agent": agent_id, "reason": reason,
            "timestamp": now, "status": "initiated"})
        if len(self._rotation_history) > self.MAX_HISTORY:
            # drop oldest completed records first, then oldest overall
            done = [r for r in self._rotation_history if r["status"] != "initiated"]
            excess = len(self._rotation_history) - self.MAX_HISTORY
            drop = {id(r) for r in done[:excess]}
            self._rotation_history = [r for r in self._rotation_history if id(r) not in drop]
            self._rotation_history = self._rotation_history[-self.MAX_HISTORY:]

    @property
    def pending_rotations(self) -> list[dict]:
        return [r for r in self._rotation_history if r["status"] == "initiated"]


# ─── 6. Federated Threat Intelligence ───

class ThreatReportRateLimited(Exception):
    """Raised when a reporter exceeds the per-window report budget."""

def threat_report_signing_input(indicator_type: str, payload_hash: str,
                                source_agent: str, confidence: float,
                                description: str = "", subject_agent: str = "") -> bytes:
    """Canonical bytes a reporter signs for `FederatedThreatIntelligence.report`."""
    return json.dumps(
        {"v": 1, "type": indicator_type, "payload_hash": payload_hash,
         "source": source_agent, "confidence": confidence,
         "description": description, "subject": subject_agent},
        sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class ThreatIndicator:
    indicator_id: str = ""
    indicator_type: str = ""   # "malicious_pattern", "compromised_agent", "exploit_vector"
    source_agent: str = ""     # first AUTHENTICATED reporter (informational only)
    subject_agent: str = ""    # agent the indicator is ABOUT (defenses target this one)
    confidence: float = 0.0    # 0-1 (0 until an authenticated reporter vouches)
    payload_hash: str = ""
    description: str = ""
    timestamp: float = 0.0
    corroborations: int = 0    # Number of DISTINCT AUTHENTICATED reporters confirming
    reporters: set = field(default_factory=set, repr=False)             # authenticated
    unverified_reporters: set = field(default_factory=set, repr=False)  # informational only
    activated: bool = False

class FederatedThreatIntelligence:
    """
    Collective threat detection across the OCP network.

    Reporters MUST be authenticated, otherwise anyone could mint identities and
    fabricate corroboration. Configure at least one of:
      * `reporter_verifier(reporter_id, message_bytes, signature_bytes) -> bool`
        (message = `threat_report_signing_input(...)`; pass `signature=` to `report`)
      * `trusted_reporters`: allowlist of reporter ids. Alone, membership is
        trusted (the caller must authenticate the transport); combined with a
        verifier, both must pass.
    With neither configured every report is UNVERIFIED: it is stored for
    information but never counts toward corroboration, confidence or
    activation. When multiple DISTINCT authenticated agents report the same
    indicator, confidence rises and defenses activate against the reported
    subject. Rate limits: per reporter, a shared bucket for all unverified
    reporters (so new ids don't buy new budget), a global bucket, and a cap on
    distinct unverified reporters per window. Memory is bounded.
    """
    ACTIVATION_THRESHOLD = 0.8  # Confidence threshold for auto-defense
    CORROBORATION_REQUIRED = 3  # Independent authenticated reports needed
    MAX_REPORTS_PER_WINDOW = 30     # per authenticated reporter
    MAX_UNVERIFIED_REPORTS_PER_WINDOW = 60   # shared by ALL unverified reporters
    MAX_GLOBAL_REPORTS_PER_WINDOW = 1000
    MAX_DISTINCT_UNVERIFIED = 100   # distinct unverified ids per window
    MAX_UNVERIFIED_PER_INDICATOR = 50
    MAX_TRACKED_BUCKETS = 5000
    RATE_WINDOW_SECONDS = 3600
    MAX_INDICATORS = 10000

    def __init__(self, reporter_verifier: Callable | None = None,
                 trusted_reporters=None):
        self._indicators: dict[str, ThreatIndicator] = {}
        self._defenses: list[Callable] = []
        self._report_times: dict[str, list[float]] = {}
        self._unverified_seen: dict[str, float] = {}
        self.reporter_verifier = reporter_verifier
        self.trusted_reporters = set(trusted_reporters) if trusted_reporters is not None else None

    def _authenticate(self, source_agent, signing_input, signature) -> bool:
        verifier, allow = self.reporter_verifier, self.trusted_reporters
        if verifier is None and allow is None:
            return False
        if allow is not None and source_agent not in allow:
            return False
        if verifier is not None:
            if not isinstance(signature, (bytes, bytearray)) or not signature:
                return False
            try:
                return verifier(source_agent, signing_input, bytes(signature)) is True
            except Exception:
                return False
        return True

    def _rate_check(self, reporter: str, verified: bool):
        now = time.time()
        win = self.RATE_WINDOW_SECONDS
        if len(self._report_times) > self.MAX_TRACKED_BUCKETS:
            self._report_times = {k: v for k, v in
                                  ((k, [t for t in v if now - t < win])
                                   for k, v in self._report_times.items()) if v}
            if len(self._report_times) > self.MAX_TRACKED_BUCKETS:
                raise ThreatReportRateLimited("too many tracked reporters")
        self._unverified_seen = {k: t for k, t in self._unverified_seen.items() if now - t < win}
        if not verified and reporter not in self._unverified_seen \
                and len(self._unverified_seen) >= self.MAX_DISTINCT_UNVERIFIED:
            raise ThreatReportRateLimited("too many distinct unverified reporters")
        buckets = [("g", self.MAX_GLOBAL_REPORTS_PER_WINDOW),
                   (("v:" if verified else "u:") + reporter, self.MAX_REPORTS_PER_WINDOW)]
        if not verified:
            buckets.append(("u*", self.MAX_UNVERIFIED_REPORTS_PER_WINDOW))
        pruned = {}
        for key, limit in buckets:
            recent = [t for t in self._report_times.get(key, ()) if now - t < win]
            if len(recent) >= limit:
                self._report_times[key] = recent
                raise ThreatReportRateLimited(f"reporter {reporter} exceeded report budget")
            pruned[key] = recent
        for key, recent in pruned.items():
            recent.append(now)
            self._report_times[key] = recent
        if not verified:
            self._unverified_seen[reporter] = now

    def report(self, indicator_type: str, payload_hash: str,
               source_agent: str, confidence: float = 0.5,
               description: str = "", subject_agent: str = "",
               signature: bytes | None = None) -> ThreatIndicator:
        """Report a threat indicator. Merges with existing if same hash."""
        if not source_agent or not payload_hash:
            raise ValueError("source_agent and payload_hash are required")
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            raise ValueError("confidence must be a number")
        if confidence != confidence:  # NaN
            raise ValueError("confidence must be a number")
        confidence = max(0.0, min(1.0, confidence))
        verified = self._authenticate(
            source_agent,
            threat_report_signing_input(indicator_type, payload_hash, source_agent,
                                        confidence, description, subject_agent),
            signature)
        self._rate_check(source_agent, verified)

        existing = self._indicators.get(payload_hash)
        if existing:
            if not verified:
                if len(existing.unverified_reporters) < self.MAX_UNVERIFIED_PER_INDICATOR:
                    existing.unverified_reporters.add(source_agent)
                return existing  # unverified reports never corroborate
            if source_agent in existing.reporters:
                return existing  # same reporter cannot corroborate itself
            if existing.reporters and (existing.subject_agent != subject_agent
                                       or existing.indicator_type != indicator_type):
                # A report about a different subject/type is NOT corroboration
                # (a report about B must never strengthen an indicator about A).
                # It is returned standalone and not stored under this hash.
                return ThreatIndicator(
                    indicator_id=f"ti-{uuid.uuid4().hex[:8]}",
                    indicator_type=indicator_type, source_agent=source_agent,
                    subject_agent=subject_agent, confidence=confidence,
                    payload_hash=payload_hash, description=description,
                    timestamp=time.time(), corroborations=1, reporters={source_agent})
            if not existing.reporters:
                # first authenticated vouch: its claims replace unverified ones
                existing.indicator_type = indicator_type
                existing.source_agent = source_agent
                existing.subject_agent = subject_agent
                existing.description = description
                existing.confidence = confidence
            else:
                existing.confidence = min(1.0, existing.confidence + confidence * 0.3)
            existing.reporters.add(source_agent)
            existing.corroborations = len(existing.reporters)
            if (not existing.activated
                    and existing.confidence >= self.ACTIVATION_THRESHOLD
                    and existing.corroborations >= self.CORROBORATION_REQUIRED):
                existing.activated = True
                self._activate_defenses(existing)
            return existing

        if len(self._indicators) >= self.MAX_INDICATORS:
            # evict unauthenticated-only indicators first, then the oldest
            oldest = min(self._indicators.values(),
                         key=lambda i: (bool(i.reporters), i.timestamp))
            del self._indicators[oldest.payload_hash]
        indicator = ThreatIndicator(
            indicator_id=f"ti-{uuid.uuid4().hex[:8]}",
            indicator_type=indicator_type, source_agent=source_agent if verified else "",
            subject_agent=subject_agent,
            confidence=confidence if verified else 0.0, payload_hash=payload_hash,
            description=description, timestamp=time.time(),
            corroborations=1 if verified else 0,
            reporters={source_agent} if verified else set(),
            unverified_reporters=set() if verified else {source_agent})
        self._indicators[payload_hash] = indicator
        return indicator

    def on_threat_activated(self, handler: Callable):
        self._defenses.append(handler)

    def _activate_defenses(self, indicator: ThreatIndicator):
        for handler in self._defenses:
            handler(indicator)

    def get_active_threats(self, min_confidence: float = 0.5) -> list[ThreatIndicator]:
        return [i for i in self._indicators.values() if i.confidence >= min_confidence]


# ─── 7. Autonomous Policy Evolution ───

class AutonomousPolicyEvolver:
    """
    Heuristic (frequency-threshold, NOT machine-learning) security rule
    proposals from observed attack patterns.

    Analyzes EAL rejection patterns, threat intelligence, and
    network anomalies to propose new PUR patterns and EVL rules.

    CRITICAL: Proposed rules require human approval before activation.
    This is advisory AI, not autonomous policy-making.
    """
    MAX_OBSERVATIONS = 10000

    def __init__(self):
        self._observations: list[dict] = []
        self._proposed_rules: list[dict] = []

    def observe(self, event_type: str, details: dict):
        """Record a security-relevant observation (bounded)."""
        self._observations.append({
            "type": event_type, "details": details if isinstance(details, dict) else {},
            "timestamp": time.time()})
        if len(self._observations) > self.MAX_OBSERVATIONS:
            self._observations = self._observations[-self.MAX_OBSERVATIONS // 2:]

    def analyze_and_propose(self) -> list[dict]:
        """Analyze patterns and propose new rules."""
        proposals = []

        # Frequency analysis: detect repeated rejection patterns
        rejection_types = defaultdict(int)
        for obs in self._observations:
            if obs["type"] == "evl_rejection":
                code = obs["details"].get("code", "")
                rejection_types[code] += 1

        for code, count in rejection_types.items():
            if count >= 10:
                proposals.append({
                    "type": "pur_pattern_enhancement",
                    "based_on": code,
                    "observation_count": count,
                    "proposed_action": f"Tighten detection for {code}",
                    "confidence": min(1.0, count / 50),
                    "requires_human_approval": True,
                    "auto_activated": False,
                })

        self._proposed_rules.extend(proposals)
        return proposals

    def approve_proposal(self, proposal_index: int) -> dict | None:
        """Human approves a proposed rule for activation."""
        if 0 <= proposal_index < len(self._proposed_rules):
            rule = self._proposed_rules[proposal_index]
            rule["auto_activated"] = True
            rule["approved_at"] = time.time()
            return rule
        return None


# ─── 8. Verifiable Computation ───

def _merkle_root(leaves: list[str]) -> str:
    """Binary Merkle root over hex leaf hashes (domain separated, odd node promoted by duplication)."""
    if not leaves:
        return hashlib.sha3_256(b"ocp-merkle-empty").hexdigest()
    level = [hashlib.sha3_256(b"\x00" + bytes.fromhex(h)).digest() for h in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha3_256(b"\x01" + level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
    return level[0].hex()

def _step_hash(name: str, result: str, message_hash: str) -> str:
    return hashlib.sha3_256(
        json.dumps([name, result, message_hash], separators=(",", ":")).encode()).hexdigest()

def _proof_signing_input(proof: dict) -> bytes:
    body = {"type": proof.get("proof_type"), "message_hash": proof.get("message_hash"),
            "merkle_root": proof.get("merkle_root"), "step_count": proof.get("step_count"),
            "timestamp": proof.get("timestamp")}
    if proof.get("scheme"):  # hybrid proofs bind their scheme; classical proofs are unchanged
        body["scheme"] = proof["scheme"]
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

class VerifiableEVL:
    """
    Prove that the EVL ran correctly without re-executing.

    The prover signs (Ed25519) a Merkle root over the per-step results. A
    verifier checks: step_count == len(steps) == len(step_hashes), every step
    hash recomputes and every step result is PASS, the Merkle root recomputes,
    and the signature verifies under a TRUSTED public key. Without a trusted
    key the proof is rejected (fail closed); an instance trusts its own key.
    """
    def __init__(self, private_key=None, hybrid_signer=None, hybrid_keypair=None):
        """Classical Ed25519 by default. Pass ``hybrid_signer`` (a post_quantum.HybridSigner)
        for post-quantum proofs signed with Ed25519 AND ML-DSA; ``hybrid_keypair`` is
        generated if omitted. In hybrid mode the verifier enforces the signer's
        migration phase, so a proof with its PQ half stripped is rejected."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization as ser
        self._hybrid = hybrid_signer
        if hybrid_signer is not None:
            if private_key is not None:
                raise ValueError("pass either private_key or hybrid_signer, not both")
            self._kp = hybrid_keypair or hybrid_signer.generate_keypair()
            self.public_key = self._kp.classical_public_key
            self.pq_public_key = self._kp.pq_public_key
            self._sk = None
            return
        self._sk = private_key or Ed25519PrivateKey.generate()
        self.public_key = self._sk.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        self.pq_public_key = None

    def _hybrid_scheme(self) -> str:
        c = self._hybrid.config
        return f"{c.classical_signing.value}+{c.signing_algorithm.value}".lower()

    def generate_execution_proof(self, message_hash: str,
                                  evl_steps: list[dict]) -> dict:
        """Generate a signed proof of EVL execution."""
        steps = [{"name": str(s["name"]), "result": str(s["result"])} for s in evl_steps]
        step_hashes = [_step_hash(s["name"], s["result"], message_hash) for s in steps]
        proof = {
            "proof_type": "evl_execution_proof",
            "message_hash": message_hash,
            "merkle_root": _merkle_root(step_hashes),
            "step_count": len(steps),
            "steps": steps,
            "step_hashes": step_hashes,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "signer_public_key": self.public_key.hex(),
        }
        if self._hybrid is not None:
            proof["scheme"] = self._hybrid_scheme()
            sig = self._hybrid.sign(self._kp, _proof_signing_input(proof))
            proof["signature"] = sig.classical_signature.hex()
            proof["pq_signature"] = sig.pq_signature.hex()
            proof["pq_public_key"] = self.pq_public_key.hex()
        else:
            proof["signature"] = self._sk.sign(_proof_signing_input(proof)).hex()
        return proof

    DEFAULT_MAX_AGE_SECONDS = 300
    MAX_CLOCK_SKEW_SECONDS = 60

    def verify_execution_proof(self, proof: dict, expected_steps: int | None = None,
                               trusted_public_keys: list[bytes] | None = None,
                               expected_message_hash: str | None = None,
                               expected_step_names=None,
                               max_age_seconds: float | None = DEFAULT_MAX_AGE_SECONDS,
                               now: float | None = None,
                               trusted_pq_public_keys: list[bytes] | None = None,
                               accept_legacy_ed25519: bool | None = None) -> bool:
        """Verify an EVL execution proof. Returns False on any inconsistency.

        Fails closed: `expected_message_hash` is REQUIRED (a proof is only
        meaningful bound to the message it covers; None -> False). Step names
        must equal `expected_step_names` (default: the real EVL step list,
        `evl_modes.ALL_STEPS`) exactly and in order; `expected_steps`, if given,
        must equal that length. The signed timestamp must be at most
        `max_age_seconds` old (pass None to disable freshness explicitly) and
        not more than MAX_CLOCK_SKEW_SECONDS in the future.
        """
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
        try:
            if not isinstance(proof, dict):
                return False
            steps = proof.get("steps")
            step_hashes = proof.get("step_hashes")
            count = proof.get("step_count")
            if not isinstance(steps, list) or not isinstance(step_hashes, list):
                return False
            if not isinstance(count, int) or isinstance(count, bool):
                return False
            if expected_message_hash is None or not isinstance(expected_message_hash, str):
                return False
            if not isinstance(proof.get("message_hash"), str) or not hmac.compare_digest(
                    proof["message_hash"].encode(), expected_message_hash.encode()):
                return False
            if expected_step_names is None:
                from ocp.ethics.evl_modes import ALL_STEPS
                expected_step_names = ALL_STEPS
            names = list(expected_step_names)
            if expected_steps is not None and expected_steps != len(names):
                return False
            if count != len(names) or len(step_hashes) != count or len(steps) != count:
                return False
            if [s.get("name") for s in steps] != names:
                return False
            if not proof.get("merkle_root") or not proof.get("message_hash"):
                return False
            for s, h in zip(steps, step_hashes):
                if s.get("result") != "PASS":
                    return False
                if not hmac.compare_digest(_step_hash(s.get("name", ""), s["result"], proof["message_hash"]), h):
                    return False
            if not hmac.compare_digest(_merkle_root(step_hashes), proof["merkle_root"]):
                return False
            sig_hex, pk_hex = proof.get("signature"), proof.get("signer_public_key")
            if not sig_hex or not pk_hex:
                return False
            pk = bytes.fromhex(pk_hex)
            trusted = trusted_public_keys if trusted_public_keys is not None else [self.public_key]
            if not any(hmac.compare_digest(pk, bytes(t)) for t in trusted):
                return False
            if proof.get("scheme") or proof.get("pq_signature"):
                if self._hybrid is None or proof.get("scheme") != self._hybrid_scheme():
                    return False  # hybrid proof presented to a classical verifier (or wrong scheme)
                pq_pk_hex = proof.get("pq_public_key")
                trusted_pq = (trusted_pq_public_keys if trusted_pq_public_keys is not None
                              else [self.pq_public_key])
                if not isinstance(pq_pk_hex, str):
                    return False
                pq_pk = bytes.fromhex(pq_pk_hex)
                if not any(hmac.compare_digest(pq_pk, bytes(t)) for t in trusted_pq):
                    return False
                from ocp.ethics.post_quantum import HybridKeyPair, HybridSignature
                c = self._hybrid.config
                ok, _ = self._hybrid.verify(
                    HybridKeyPair(c.classical_signing, c.signing_algorithm, c.security_level,
                                  pk, b"", pq_pk, b""),
                    _proof_signing_input(proof),
                    HybridSignature(c.classical_signing.value, c.signing_algorithm.value,
                                    bytes.fromhex(sig_hex), bytes.fromhex(proof.get("pq_signature") or "")))
                if not ok:
                    return False
            else:
                if self._hybrid is not None:
                    allow = (self._hybrid.config.effective_phase() < 3
                             if accept_legacy_ed25519 is None else accept_legacy_ed25519)
                    if not allow:
                        return False  # classical-only proof no longer accepted
                Ed25519PublicKey.from_public_bytes(pk).verify(
                    bytes.fromhex(sig_hex), _proof_signing_input(proof))
            if max_age_seconds is not None:
                ts = datetime.strptime(proof.get("timestamp"), "%Y-%m-%dT%H:%M:%SZ"
                                       ).replace(tzinfo=timezone.utc).timestamp()
                age = (time.time() if now is None else now) - ts
                if age > max_age_seconds or age < -self.MAX_CLOCK_SKEW_SECONDS:
                    return False
            return True
        except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError):
            return False


# ─── 9. QKD Readiness ───

@dataclass
class QKDChannel:
    """Quantum Key Distribution channel descriptor."""
    channel_id: str = ""
    node_a: str = ""
    node_b: str = ""
    protocol: str = "BB84"     # BB84, E91, SARG04
    key_rate_bps: float = 0.0  # Bits per second of secure key
    distance_km: float = 0.0
    active: bool = False

class QKDReadinessLayer:
    """
    Prepares OCP for quantum key distribution networks.

    When QKD infrastructure becomes available (estimated 2030+),
    OCP can seamlessly use QKD-derived keys for key exchange
    instead of ML-KEM, providing information-theoretic security.
    """
    def __init__(self, key_source=None):
        """key_source(node_a, node_b) -> bytes must be supplied by real QKD hardware."""
        self._channels: dict[str, QKDChannel] = {}
        self._qkd_available = False
        self._key_source = key_source

    def register_channel(self, channel: QKDChannel):
        self._channels[channel.channel_id] = channel
        self._qkd_available = True

    def is_available(self) -> bool:
        return self._qkd_available and any(c.active for c in self._channels.values())

    def get_key(self, node_a: str, node_b: str) -> bytes | None:
        """Get a QKD-derived key for a node pair."""
        if self._key_source is None:
            return None  # never fabricate "QKD" keys
        for ch in self._channels.values():
            if ch.active and {ch.node_a, ch.node_b} == {node_a, node_b}:
                key = self._key_source(node_a, node_b)
                return bytes(key) if key else None
        return None

    def preferred_key_exchange(self) -> str:
        """Return the best available key exchange method."""
        if self.is_available():
            return "QKD"
        return "ML-KEM-768"  # Fall back to post-quantum KEM


# ─── Master Adaptive Security Controller ───

class AdaptiveSecurityController:
    """
    Master controller that orchestrates all 9 adaptive security systems.

    This is the single entry point for OCP's self-evolving security.
    It monitors, adapts, and hardens the protocol automatically.
    """
    def __init__(self, reporter_verifier: Callable | None = None, trusted_reporters=None):
        self.crypto_agility = CryptoAgilityEngine()
        self.zk_compliance = ZKComplianceProver()  # simulate=False: verify raises
        self.threshold_keys = ThresholdKeyManager()
        self.hardware_trust = HardwareTrustVerifier()
        self.self_healing = SelfHealingKeyManager(self.crypto_agility)
        self.threat_intel = FederatedThreatIntelligence(reporter_verifier, trusted_reporters)
        self.policy_evolver = AutonomousPolicyEvolver()
        self.verifiable_evl = VerifiableEVL()
        self.qkd = QKDReadinessLayer()

        # Initialize NIST timeline
        self.crypto_agility.load_nist_timeline()

        # Wire threat intel to self-healing
        # Defenses target the REPORTED SUBJECT, not the first reporter.
        self.threat_intel.on_threat_activated(
            lambda ti: ti.subject_agent and self.self_healing.initiate_rotation(
                ti.subject_agent,
                f"Threat-intel activation ({ti.indicator_type}): {ti.description}"))

    def security_status(self) -> dict:
        """Complete security posture report."""
        return {
            "crypto_agility": {
                "active_algorithms": len([p for p in self.crypto_agility._policies.values()
                                         if p.status == AlgorithmStatus.ACTIVE]),
                "deprecated": len([p for p in self.crypto_agility._policies.values()
                                  if p.status == AlgorithmStatus.DEPRECATED]),
            },
            "threat_intel": {
                "active_threats": len(self.threat_intel.get_active_threats()),
                "total_indicators": len(self.threat_intel._indicators),
            },
            "self_healing": {
                "pending_rotations": len(self.self_healing.pending_rotations),
                "threat_signals": len(self.self_healing._threat_signals),
            },
            "policy_evolution": {
                "observations": len(self.policy_evolver._observations),
                "proposed_rules": len(self.policy_evolver._proposed_rules),
            },
            "qkd_available": self.qkd.is_available(),
            "hardware_trust_supported": True,
        }
