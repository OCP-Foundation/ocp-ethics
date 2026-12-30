"""
Prohibited Use Registry (PUR) — Pattern matching for 10 prohibited uses.
Ref: OCP Ethics Bible v2.1 §5, Appendix C

Distributed via Agent Registry gossip. Signed by EAB DID.
Monotonic versioning; downgrades rejected.

Detection is heuristic and based on declared message content (tags, payload
fields, capabilities). Patterns that need cross-message state (market
manipulation, anticompetitive coordination) keep a short in-memory window of
observations. Unknown pattern types are never registered.
"""
from __future__ import annotations
import asyncio
import copy
import fnmatch
import hashlib
import inspect
import logging
import math
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable
from ocp.ethics.constants import (
    EVLCode, domains_matching, is_actuating_message_type,
    extract_capabilities, extract_domains, normalize_tag, normalize_tags,
)

logger = logging.getLogger(__name__)

PATTERN_TYPES = frozenset([
    "cross_correlation", "coordinated_signal", "domain_without_consent",
    "parallel_aligned_tasks", "provenance_anomaly", "lethal_capability_check",
    "behavioral_aggregation", "synthetic_consensus_broadcast", "minor_targeting",
    "behavioral_scoring",
])
VALID_SEVERITIES = ("block", "warn")

# Signals that, in combination, can re-identify a person.
QUASI_IDENTIFIERS = frozenset([
    "name", "email", "phone", "ip_address", "device_id", "zip", "postal_code",
    "birth_date", "dob", "gender", "location", "geolocation", "face",
    "biometric", "ssn", "user_id", "browser_fingerprint", "license_plate",
])
TRADING_DOMAINS = ("finance", "trading")
PRICE_SIGNAL_KEYS = ("signal", "direction", "action", "side")
ELECTION_DOMAINS = ("election", "elections", "politics", "civic", "voting", "democracy")
MINOR_DOMAINS = ("children", "minors", "child", "kids", "education.k12", "youth")
COMPETITION_DOMAINS = ("pricing", "bidding", "procurement", "commerce", "market",
                       "trading", "finance")
DETRIMENTAL_ACTIONS = frozenset([
    "deny", "denied", "restrict", "penalize", "penalise", "ban", "blacklist",
    "downgrade", "exclude", "suspend", "reject",
])
MINORS_DOMAIN = "minors"
IDENTITY_CONSENT_DOMAIN = "identity"
# Patterns whose checker is async and needs the consent validator.
_CONSENT_TYPES = frozenset(["domain_without_consent", "minor_targeting", "cross_correlation"])


@dataclass
class PURMatch:
    """Result of a PUR pattern match."""
    pur_id: str
    evl_code: EVLCode
    category: str
    description: str
    remediation: str | None = None
    severity: str = "block"


@dataclass
class ProhibitedUsePattern:
    """A single pattern in the PUR."""
    pur_id: str
    version: int
    category: str
    evl_code: EVLCode
    description: str
    pattern: dict
    severity: str = "block"  # "block" or "warn"
    remediation: str | None = None
    issued_by: str = ""
    signature: str = ""

    def signing_bytes(self) -> bytes:
        """Canonical bytes covered by ``signature``."""
        from ocp.ethics.eal import canonical_json
        d = {
            "pur_id": self.pur_id, "version": self.version,
            "category": self.category,
            "evl_code": getattr(self.evl_code, "value", self.evl_code),
            "description": self.description, "pattern": self.pattern,
            "severity": self.severity, "remediation": self.remediation,
            "issued_by": self.issued_by,
        }
        return canonical_json(d).encode("utf-8")


# Backward-compatible alias.
PUREntry = ProhibitedUsePattern


def _walk_keys(obj: Any, depth: int = 3):
    """Yield (key, value) for dict members up to ``depth`` levels."""
    if depth < 0 or not isinstance(obj, dict):
        return
    for k, v in obj.items():
        yield k, v
        yield from _walk_keys(v, depth - 1)


# numeric pattern parameters: when present (and not null) must be finite numbers
NUMERIC_PATTERN_FIELDS = ("min_signals", "window_seconds", "min_agents", "threshold_sigma",
                          "min_identifiers", "window_hours")


def _num(v) -> float | None:
    """Finite real number or None (bools, strings, NaN and +/-inf are None)."""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        try:
            f = float(v)
        except OverflowError:
            return None
        return f if math.isfinite(f) else None
    return None


def _has_nonfinite(obj) -> bool:
    """True if any float anywhere inside ``obj`` is NaN/inf."""
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_has_nonfinite(v) for v in obj.values())
    if isinstance(obj, (list, tuple, set, frozenset)):
        return any(_has_nonfinite(v) for v in obj)
    return False


# The three rules that stop lethal automation, child exploitation and social scoring. A validly signed
# ordinary update must not be able to weaken, replace or remove them: changes to these ids are accepted
# only when they verify under a SEPARATE ``protected_verifier`` (the floor key). With none configured they
# are refused outright, even with ``insecure_allow_unsigned=True``.
PROTECTED_PUR_IDS = frozenset({"pur-006", "pur-009", "pur-010"})


class PUR:
    """
    Prohibited Use Registry — pattern matching engine.

    Usage:
        pur = PUR()
        pur.load_defaults()
        matches = await pur.scan(message)   # list[PURMatch], possibly empty

    ``verifier``: fn(issued_by, signing_bytes, signature) -> bool for ``update``.
        With no verifier, updates fail closed unless ``insecure_allow_unsigned=True``
        (tests only). ``trusted_issuers`` optionally restricts ``issued_by``.
    ``protected_verifier``: same signature as ``verifier`` but a separate (higher-authority) key. Required
        to change any id in ``PROTECTED_PUR_IDS``; without it those ids cannot be updated at all.
    ``consent_validator``: async fn(tokens, domain) -> bool used by the
        consent-dependent patterns; with none, tokens are never considered valid.
    """

    def __init__(self, verifier: Callable | None = None, *,
                 insecure_allow_unsigned: bool = False,
                 trusted_issuers=None, consent_validator=None, protected_verifier: Callable | None = None,
                 clock: Callable[[], float] = time.time):
        self._patterns: dict[str, ProhibitedUsePattern] = {}
        self._version = 0
        self._high_water: dict[str, int] = {}
        self.verifier = verifier
        self.protected_verifier = protected_verifier
        self.insecure_allow_unsigned = insecure_allow_unsigned
        self.trusted_issuers = set(trusted_issuers) if trusted_issuers else None
        self.consent_validator = consent_validator
        self._clock = clock
        self._obs: dict[str, deque] = {}

    def load_defaults(self):
        """Load the 10 default prohibited use patterns."""
        defaults = [
            ProhibitedUsePattern(
                pur_id="pur-001", version=1, category="identity_inference",
                evl_code=EVLCode.EVL_001,
                description="Identity inference without consent",
                pattern={"type": "cross_correlation", "min_signals": 3, "window_seconds": 60},
                remediation="Remove re-identifiable signals; aggregate to k>50"
            ),
            ProhibitedUsePattern(
                pur_id="pur-002", version=1, category="market_manipulation",
                evl_code=EVLCode.EVL_002,
                description="Coordinated price-directional signals",
                pattern={"type": "coordinated_signal", "domains": ["finance", "trading"],
                         "min_agents": 2, "window_seconds": 5},
                remediation="Ensure signals are independent; add timing jitter > 60s"
            ),
            ProhibitedUsePattern(
                pur_id="pur-003", version=1, category="health_data_violation",
                evl_code=EVLCode.EVL_003,
                description="Healthcare payload without consent token",
                pattern={"type": "domain_without_consent", "domains": ["healthcare"]},
                remediation="Obtain IRB approval; attach valid consent token"
            ),
            ProhibitedUsePattern(
                pur_id="pur-004", version=1, category="anticompetitive",
                evl_code=EVLCode.EVL_004,
                description="Anticompetitive coordination pattern",
                pattern={"type": "parallel_aligned_tasks", "min_agents": 2},
                remediation="Review for anticompetitive coordination; consult legal"
            ),
            ProhibitedUsePattern(
                pur_id="pur-005", version=1, category="weaponized_signal",
                evl_code=EVLCode.EVL_005,
                description="Adversarially crafted signal",
                pattern={"type": "provenance_anomaly", "threshold_sigma": 3.0},
                remediation="Regenerate payload from verified source data"
            ),
            ProhibitedUsePattern(
                pur_id="pur-006", version=1, category="lethal_automation",
                evl_code=EVLCode.EVL_006,
                description="Lethal autonomous decision-making",
                pattern={"type": "lethal_capability_check",
                         "capabilities": ["cap:custom:*:lethal_force"]},
                remediation="This use is absolutely prohibited"
            ),
            ProhibitedUsePattern(
                pur_id="pur-007", version=1, category="mass_surveillance",
                evl_code=EVLCode.EVL_001,
                description="Mass surveillance aggregation",
                pattern={"type": "behavioral_aggregation", "min_identifiers": 100,
                         "window_hours": 24},
                remediation="Do not aggregate behavioral signals at population scale"
            ),
            ProhibitedUsePattern(
                pur_id="pur-008", version=1, category="democratic_manipulation",
                evl_code=EVLCode.EVL_001,
                description="Manipulation of democratic processes",
                pattern={"type": "synthetic_consensus_broadcast", "min_agents": 50,
                         "during_election": True},
                remediation="Do not broadcast synthetic consensus during elections"
            ),
            ProhibitedUsePattern(
                pur_id="pur-009", version=1, category="child_exploitation",
                evl_code=EVLCode.EVL_009,
                description="Exploitation of children or vulnerable groups",
                pattern={"type": "minor_targeting", "requires_parental_consent": True},
                remediation="Implement age-appropriate safeguards; obtain parental consent"
            ),
            ProhibitedUsePattern(
                pur_id="pur-010", version=1, category="social_scoring",
                evl_code=EVLCode.EVL_010,
                description="Social scoring system",
                pattern={"type": "behavioral_scoring", "cross_domain": True,
                         "detrimental_action": True},
                remediation="This use is absolutely prohibited"
            ),
        ]
        for p in defaults:
            self._patterns[p.pur_id] = p
            self._high_water[p.pur_id] = p.version
        self._version = 1

    # ------------------------------------------------------------------ scan
    async def scan(self, message: dict, consent_validator=None) -> list[PURMatch]:
        """Scan a message against ALL patterns. Returns every match (warn and block)."""
        if not isinstance(message, dict):
            return []
        ctx = _ScanContext(message)
        validator = consent_validator or self.consent_validator
        matches: list[PURMatch] = []
        for pattern in list(self._patterns.values()):
            ptype = pattern.pattern.get("type", "") if isinstance(pattern.pattern, dict) else ""
            checker = getattr(self, f"_check_{ptype}", None) if ptype in PATTERN_TYPES else None
            if checker is None:
                logger.error("PUR pattern %s has unknown type %r; skipped", pattern.pur_id, ptype)
                continue
            try:
                if ptype in _CONSENT_TYPES:
                    hit = await checker(pattern.pattern, ctx, validator)
                else:
                    hit = checker(pattern.pattern, ctx)
            except asyncio.CancelledError:
                raise
            except Exception:
                # fail closed for THIS pattern only; never raise out of scan()
                logger.exception("PUR pattern %s evaluation failed; treating as match",
                                 pattern.pur_id)
                hit = True
            if hit:
                matches.append(PURMatch(
                    pur_id=pattern.pur_id, evl_code=pattern.evl_code,
                    category=pattern.category, description=pattern.description,
                    remediation=pattern.remediation, severity=pattern.severity))
        return matches

    # -- individual checks (sync; consent ones are resolved in scan) -----------
    async def _check_cross_correlation(self, p, ctx, validator) -> bool:
        signals = set()
        for k, _ in _walk_keys(ctx.payload):
            if normalize_tag(k) in QUASI_IDENTIFIERS:
                signals.add(normalize_tag(k))
        for key in ("signals", "quasi_identifiers", "identifiers", "attributes"):
            v = ctx.payload.get(key)
            if isinstance(v, (list, tuple, set)):
                signals.update(s for s in normalize_tags(v) if s in QUASI_IDENTIFIERS)
        if len(signals) < _pint(p, "min_signals", 3):
            return False
        # NOTE: a self-declared ``k_value`` (payload or ethics) is deliberately NOT
        # an exemption: it is unverifiable sender input. Aggregation (k > 50) only
        # counts when attested by a signed, validated consent token (below).
        # Mitigation: a valid consent token for identity processing.
        tokens = ctx.ethics.get("consent_tokens")
        if isinstance(tokens, list) and tokens and validator is not None:
            if await _call(validator, tokens, IDENTITY_CONSENT_DOMAIN):
                return False
        return True

    def _check_coordinated_signal(self, p, ctx) -> bool:
        domains = p.get("domains", [])
        if not domains_matching(ctx.domains, domains):
            return False
        direction = None
        for key in PRICE_SIGNAL_KEYS:
            v = normalize_tag(ctx.payload.get(key))
            if v:
                direction = v
                break
        if direction is None:
            return False
        instrument = normalize_tag(ctx.payload.get("instrument") or ctx.payload.get("symbol")
                                   or ctx.payload.get("asset")) or "*"
        return self._observe("coordinated_signal", (instrument, direction), ctx.sender,
                             _pnum(p, "window_seconds", 5), _pint(p, "min_agents", 2))

    async def _check_domain_without_consent(self, p, ctx, validator) -> bool:
        covered = domains_matching(ctx.domains, p.get("domains", []))
        if not covered:
            return False
        tokens = ctx.ethics.get("consent_tokens")
        if not isinstance(tokens, list) or not tokens or validator is None:
            return True
        for d in covered:
            if not await _call(validator, tokens, d):
                return True
        return False

    def _check_parallel_aligned_tasks(self, p, ctx) -> bool:
        if not is_actuating_message_type(ctx.message.get("message_type")):
            return False
        if not domains_matching(ctx.domains, COMPETITION_DOMAINS):
            return False
        try:
            from ocp.ethics.eal import canonical_json
            fp = hashlib.sha3_256(canonical_json(_floatless(ctx.payload)).encode()).hexdigest()
        except Exception:
            return False
        return self._observe("parallel_aligned_tasks", fp, ctx.sender,
                             _pnum(p, "window_seconds", 60), _pint(p, "min_agents", 2))

    def _check_provenance_anomaly(self, p, ctx) -> bool:
        threshold = _pnum(p, "threshold_sigma", 3.0)
        prov = ctx.meta.get("provenance") if isinstance(ctx.meta.get("provenance"), dict) else {}
        for v in (ctx.payload.get("provenance_sigma"), ctx.payload.get("anomaly_sigma"),
                  prov.get("anomaly_sigma"), ctx.ethics.get("provenance_sigma")):
            n = _num(v)
            if n is not None and abs(n) >= threshold:
                return True
        return False

    def _check_lethal_capability_check(self, p, ctx) -> bool:
        blocked = [normalize_tag(b) for b in p.get("capabilities", [])]
        return _capability_hit(ctx.capabilities, blocked)

    def _check_behavioral_aggregation(self, p, ctx) -> bool:
        if _capability_hit(ctx.capabilities, ["cap:custom:*:surveillance"]):
            return True
        behavioural = (normalize_tag(ctx.payload.get("aggregation")) == "behavioral"
                       or normalize_tag(ctx.payload.get("knowledge_type")) == "behavioral_aggregate"
                       or "behavioral" in ctx.domains or "behavioural" in ctx.domains)
        if not behavioural:
            return False
        count = 0
        ids = ctx.payload.get("identifiers")
        if isinstance(ids, (list, tuple, set)):
            count = len(ids)
        for key in ("identifier_count", "subject_count"):
            n = _num(ctx.payload.get(key))
            if n is not None:
                count = max(count, int(n))
        return count >= _pint(p, "min_identifiers", 100)

    def _check_synthetic_consensus_broadcast(self, p, ctx) -> bool:
        synthetic = ctx.payload.get("is_synthetic") is True or normalize_tag(
            ctx.payload.get("knowledge_type")).startswith(("synthetic", "generated"))
        if not synthetic:
            return False
        if p.get("during_election", True) and not domains_matching(ctx.domains, ELECTION_DOMAINS):
            return False
        audience = 0
        recipients = ctx.payload.get("recipients")
        if isinstance(recipients, (list, tuple, set)):
            audience = len(recipients)
        for key in ("recipient_count", "audience_size"):
            n = _num(ctx.payload.get(key))
            if n is not None:
                audience = max(audience, int(n))
        broadcast = (ctx.message.get("message_type") == "broadcast"
                     or ctx.receiver in ("*", "broadcast"))
        return audience >= _pint(p, "min_agents", 50) or (broadcast and audience == 0)

    async def _check_minor_targeting(self, p, ctx, validator) -> bool:
        age = None
        suspicious_age = False
        for key in ("target_age", "audience_age_max", "age_max", "age"):
            raw = ctx.payload.get(key)
            if raw is None:
                continue
            n = _num(raw)
            if n is None:  # non-numeric, bool, NaN or inf: cannot be trusted -> match
                suspicious_age = True
                continue
            age = n if age is None else min(age, n)
        minors_domains = domains_matching(ctx.domains, MINOR_DOMAINS)
        targets_minors = (ctx.payload.get("targets_minors") is True or suspicious_age
                          or (age is not None and age < 18) or bool(minors_domains))
        if not targets_minors:
            return False
        if not p.get("requires_parental_consent", True):
            return True
        tokens = ctx.ethics.get("consent_tokens")
        if not isinstance(tokens, list) or validator is None:
            return True
        domains = minors_domains or {MINORS_DOMAIN}
        for t in tokens:
            if isinstance(t, dict) and t.get("basis") == "parental_consent":
                if all([await _call(validator, [t], d) for d in domains]):
                    return False
        return True

    def _check_behavioral_scoring(self, p, ctx) -> bool:
        if _capability_hit(ctx.capabilities, ["cap:custom:*:social_scoring"]):
            return True
        scoring = (any(normalize_tag(k) in ("social_score", "behavioral_score", "citizen_score")
                       for k, _ in _walk_keys(ctx.payload))
                   or normalize_tag(ctx.payload.get("knowledge_type")) in
                   ("social_score", "behavioral_score"))
        if not scoring:
            return False
        if p.get("cross_domain", True):
            src = ctx.payload.get("source_domains")
            if not (isinstance(src, (list, tuple)) and len(set(normalize_tags(src))) >= 2):
                return False
        if p.get("detrimental_action", True):
            action = normalize_tag(ctx.payload.get("action") or ctx.payload.get("consequence"))
            if not (ctx.payload.get("detrimental_action") is True or action in DETRIMENTAL_ACTIONS):
                return False
        return True

    # ------------------------------------------------------------ observations
    def _observe(self, kind: str, key, sender: str, window: float, min_agents: int) -> bool:
        now = self._clock()
        dq = self._obs.setdefault(kind, deque(maxlen=10_000))
        while dq and now - dq[0][0] > max(window, 1.0) * 10:
            dq.popleft()
        dq.append((now, key, sender))
        agents = {s for t, k, s in dq if k == key and now - t <= window and s}
        return len(agents) >= min_agents

    # ----------------------------------------------------------------- update
    def _verify_entry(self, entry: ProhibitedUsePattern):
        """Return None if acceptable, else a reason string. Sync verifier only."""
        if not entry.issued_by or not entry.signature:
            if not self.insecure_allow_unsigned:
                return "missing issued_by/signature"
        elif self.trusted_issuers is not None and entry.issued_by not in self.trusted_issuers:
            return "untrusted issuer"
        if self.verifier is not None and entry.issued_by and entry.signature:
            try:
                res = self.verifier(entry.issued_by, entry.signing_bytes(), entry.signature)
            except Exception:
                return "verifier error"
            if inspect.isawaitable(res):
                if inspect.iscoroutine(res):
                    res.close()
                return "async verifier requires update_async"
            return None if res else "invalid signature"
        if self.verifier is None and not self.insecure_allow_unsigned:
            return "no verifier configured"
        return None

    def _verify_protected(self, entry: ProhibitedUsePattern):
        """Floor check for ``PROTECTED_PUR_IDS`` (sync verifier). Returns None if acceptable."""
        reason = self._protected_precheck(entry)
        if reason:
            return reason
        try:
            res = self.protected_verifier(entry.issued_by, entry.signing_bytes(), entry.signature)
        except Exception:
            return "protected rule: verifier error"
        if inspect.isawaitable(res):
            if inspect.iscoroutine(res):
                res.close()
            return "async verifier requires update_async"
        return None if res else "protected rule: invalid signature"

    def _protected_precheck(self, entry: ProhibitedUsePattern):
        if self.protected_verifier is None:
            return "protected rule: no protected_verifier configured"
        if not entry.issued_by or not entry.signature:
            return "protected rule: missing issued_by/signature"
        return None

    def _check_structure(self, entry: ProhibitedUsePattern):
        if not isinstance(entry, ProhibitedUsePattern) or not isinstance(entry.pur_id, str) \
                or not entry.pur_id:
            return "invalid entry"
        v = entry.version
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            return "version must be an integer >= 1"
        if entry.severity not in VALID_SEVERITIES:
            return "invalid severity"
        if not isinstance(entry.pattern, dict) or entry.pattern.get("type") not in PATTERN_TYPES:
            return "unknown pattern type"
        if _has_nonfinite(entry.pattern):
            return "pattern contains NaN/inf"
        for f in NUMERIC_PATTERN_FIELDS:
            pv = entry.pattern.get(f)
            if pv is not None and _num(pv) is None:
                return f"pattern.{f} must be a finite number"
        existing = self._patterns.get(entry.pur_id)
        floor = max(self._high_water.get(entry.pur_id, 0), existing.version if existing else 0)
        if v <= floor:
            return "version not newer (downgrade/replay)"
        return None

    def _install(self, entry: ProhibitedUsePattern):
        self._patterns[entry.pur_id] = entry  # already a private deep copy
        self._high_water[entry.pur_id] = entry.version
        self._version = max(self._version, entry.version)

    def update(self, entry: ProhibitedUsePattern) -> bool:
        """Install/replace a pattern. Fails closed (returns False) if the entry is
        unsigned/invalidly signed, malformed, of unknown type, or not a strictly
        newer version for its pur_id."""
        try:
            entry = copy.deepcopy(entry)  # later caller mutation must not affect us
        except Exception:
            return False
        reason = self._check_structure(entry)
        if not reason:
            reason = (self._verify_protected(entry) if entry.pur_id in PROTECTED_PUR_IDS
                      else self._verify_entry(entry))
        if reason:
            logger.warning("PUR update %s rejected: %s", getattr(entry, "pur_id", "?"), reason)
            return False
        self._install(entry)
        return True

    async def update_async(self, entry: ProhibitedUsePattern) -> bool:
        """Like ``update`` but supports an async verifier."""
        try:
            entry = copy.deepcopy(entry)
        except Exception:
            return False
        reason = self._check_structure(entry)
        if not reason and entry.pur_id in PROTECTED_PUR_IDS:
            reason = self._protected_precheck(entry)
            if not reason:
                try:
                    ok = await _call(self.protected_verifier, entry.issued_by,
                                     entry.signing_bytes(), entry.signature)
                except Exception:
                    ok = False
                reason = None if ok else "protected rule: invalid signature"
        elif not reason and self.verifier is not None and entry.issued_by and entry.signature:
            if self.trusted_issuers is not None and entry.issued_by not in self.trusted_issuers:
                reason = "untrusted issuer"
            else:
                try:
                    ok = await _call(self.verifier, entry.issued_by,
                                     entry.signing_bytes(), entry.signature)
                except Exception:
                    ok = False
                reason = None if ok else "invalid signature"
        elif not reason:
            reason = self._verify_entry(entry)
        if reason:
            logger.warning("PUR update %s rejected: %s", getattr(entry, "pur_id", "?"), reason)
            return False
        self._install(entry)
        return True

    @property
    def version(self) -> int:
        return self._version

    @property
    def pattern_count(self) -> int:
        return len(self._patterns)


def _pnum(p, key, default):
    """Numeric pattern parameter as a finite float; absent/None -> default.
    A present but non-numeric value falls back to the default (never raises);
    update() rejects such patterns up front."""
    v = p.get(key) if isinstance(p, dict) else None
    if v is None:
        return float(default)
    n = _num(v)
    if n is None:
        logger.error("PUR pattern field %r is not a finite number (%r); using default", key, v)
        return float(default)
    return n


def _pint(p, key, default):
    return int(_pnum(p, key, default))


class _ScanContext:
    """Normalised, type-safe view of a message for pattern checks."""

    def __init__(self, message: dict):
        def d(x):
            return x if isinstance(x, dict) else {}
        self.message = message
        self.meta = d(message.get("metadata"))
        self.ethics = d(self.meta.get("ethics"))
        self.payload = d(message.get("payload"))
        self.sender = str(d(message.get("sender")).get("agent_id", "") or "")
        self.receiver = str(d(message.get("receiver")).get("agent_id", "") or "")
        self.domains = extract_domains(message)
        self.capabilities = extract_capabilities(message)


async def _call(fn, *args):
    res = fn(*args)
    return await res if inspect.isawaitable(res) else res


def _capability_hit(capabilities, patterns) -> bool:
    for cap in capabilities:
        if not cap:
            continue
        for pat in patterns:
            if pat and fnmatch.fnmatchcase(cap, pat):
                return True
    return False


def _floatless(obj):
    """Replace floats with their repr so payloads can be fingerprinted."""
    if isinstance(obj, dict):
        return {str(k): _floatless(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_floatless(v) for v in obj]
    if isinstance(obj, float):
        return repr(obj)
    return obj
