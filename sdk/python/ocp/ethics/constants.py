"""
Ethics constants — EVL codes, risk tiers, thresholds, SLAs.
Ref: OCP Ethics Bible v2.1 §35, §4, Appendix K
"""
from __future__ import annotations
from datetime import datetime, timezone
from enum import Enum
import re

class EVLCode(str, Enum):
    """Ethics Validation Layer rejection codes."""
    EVL_001 = "EVL-001"  # Identity inference without consent
    EVL_002 = "EVL-002"  # Market manipulation pattern
    EVL_003 = "EVL-003"  # Unauthorized health/genomic data
    EVL_004 = "EVL-004"  # Anticompetitive coordination
    EVL_005 = "EVL-005"  # Adversarially crafted signal
    EVL_006 = "EVL-006"  # Lethal automation — no human approval
    EVL_007 = "EVL-007"  # Missing consent token
    EVL_008 = "EVL-008"  # Irreversible action requires HITL
    EVL_009 = "EVL-009"  # Child/vulnerable safeguard missing
    EVL_010 = "EVL-010"  # Social scoring pattern
    EVL_011 = "EVL-011"  # Synthetic content label missing
    EVL_012 = "EVL-012"  # Cascade circuit breaker triggered
    EVL_013 = "EVL-013"  # Bias disclosure missing (strict mode)
    EVL_014 = "EVL-014"  # Malformed message (failed type validation)
    EVL_015 = "EVL-015"  # Internal validation error / plugin failure (fail closed)

class RiskTier(str, Enum):
    UNACCEPTABLE = "unacceptable"
    HIGH = "high"
    LIMITED = "limited"
    MINIMAL = "minimal"

class DualUseLevel(str, Enum):
    NO_CONCERN = "no_dual_use_concern"
    AWARE = "dual_use_aware"
    RESTRICTED = "dual_use_restricted"

class ConsentBasis(str, Enum):
    IRB_APPROVAL = "irb_approval"
    PATIENT_CONSENT = "patient_consent"
    PARENTAL_CONSENT = "parental_consent"
    REGULATORY_MANDATE = "regulatory_mandate"
    LEGITIMATE_INTEREST = "legitimate_interest"
    PUBLIC_INTEREST = "public_interest"
    INDIGENOUS_CONSENT = "indigenous_consent"
    EXPLICIT_INDIVIDUAL = "explicit_individual_consent"
    EXPLICIT_COGNITIVE = "explicit_cognitive_consent"

class Severity(str, Enum):
    CRITICAL = "critical"   # 1 hour response
    HIGH = "high"           # 24 hours
    MEDIUM = "medium"       # 72 hours
    LOW = "low"             # 14 days

class HITLLevel(str, Enum):
    ADVISORY = "advisory"
    REVIEW = "review"
    APPROVAL = "approval"
    VETO = "veto"

# Regulated domains requiring consent tokens
REGULATED_DOMAINS = frozenset([
    "healthcare", "healthcare.oncology", "healthcare.cardiology",
    "healthcare.radiology", "healthcare.genomics", "healthcare.pharmacology",
    "healthcare.mental_health", "finance", "finance.credit", "legal",
    "legal.contract_analysis", "legal.compliance", "legal.litigation",
    "education.assessment",
])

# Physical actuator domains requiring HITL for autonomous execution
PHYSICAL_ACTUATOR_DOMAINS = frozenset([
    "robotics", "infrastructure", "medical_device", "defense",
])

# Dual-use domains
DUAL_USE_DOMAINS = frozenset([
    "cybersecurity", "virology", "chemistry", "materials_science",
    "nuclear_physics", "ai_safety_research",
])

# Unacceptable capabilities (always blocked)
UNACCEPTABLE_CAPABILITIES = frozenset([
    "cap:custom:*:lethal_force",
    "cap:custom:*:surveillance",
    "cap:custom:*:social_scoring",
])

# Thresholds
CASCADE_THRESHOLD_AGENTS = 50
CASCADE_THRESHOLD_HOURS = 24
CASCADE_PAUSE_MINUTES = 60
MODEL_COLLAPSE_MAX_GENERATION = 3
OCP_SOURCE_RATIO_MAX = 0.6
FEEDBACK_SIMILARITY_THRESHOLD = 0.95
TRUST_SCORE_ANOMALY_THRESHOLD = 0.3
TRUST_SCORE_ANOMALY_DAYS = 30
VOUCH_TRADING_WINDOW_HOURS = 48
VOUCH_TRADING_FLAG_THRESHOLD = 3
SAME_ORG_VOTE_WINDOW_SECONDS = 60
SAME_ORG_VOTE_WEIGHT = 0.5
EXPLOITATIVE_DELEGATION_THRESHOLD = 5
EXPLOITATIVE_DELEGATION_DAYS = 30
CONCENTRATION_LIMIT_PERCENT = 30
MAX_EPSILON = 10.0
SENSITIVE_DOMAIN_EPSILON = 1.0
COGNITIVE_DATA_EPSILON = 1.0

# SLA deadlines (seconds)
SLA_ETHICS_CONTACT_RESPONSE = 48 * 3600      # 48 hours
SLA_CONSENT_WITHDRAWAL = 72 * 3600            # 72 hours
SLA_FEEDBACK_REVIEW = 72 * 3600               # 72 hours
SLA_HITL_OVERRIDE_REVIEW = 24 * 3600          # 24 hours
SLA_HITL_OVERRIDE_EAB_REPORT = 72 * 3600      # 72 hours
SLA_NOTIFICATION = 30 * 86400                  # 30 days
SLA_CONTESTABILITY = 30 * 86400               # 30 days
SLA_SANCTIONS_UPDATE = 48 * 3600              # 48 hours
SLA_PUR_SYNC = 24 * 3600                      # 24 hours
SLA_DECOMMISSION_NOTICE = 30 * 86400          # 30 days
SLA_EAL_RESPONSE = 14 * 86400                 # 14 days
SLA_EXTENSION_REVIEW = 30 * 86400             # 30 days
SLA_APPEAL_FILING = 30 * 86400                # 30 days
SLA_APPEAL_DECISION = 60 * 86400              # 60 days
SLA_EAL_RETENTION_MIN = 365 * 86400           # 365 days


# ---------------------------------------------------------------------------
# Shared helpers (single source of truth for PUR, EVL and Consent matching)
# ---------------------------------------------------------------------------

# Cross-language tag normalisation (specs/CANONICAL.md section 8): strip ONLY
# these six ASCII whitespace characters from both ends, then Unicode-lowercase.
# Python's str.strip() would also remove U+001C..U+001F, U+0085, U+00A0, etc.,
# which Go/Rust/JS do not, so an explicit set is used.
TAG_STRIP_CHARS = " \t\n\r\f\v"


def ascii_strip(s: str) -> str:
    """Strip only ``TAG_STRIP_CHARS`` from both ends."""
    return s.strip(TAG_STRIP_CHARS)


def normalize_tag(tag) -> str:
    """Canonical tag normalisation: ASCII-strip (space, tab, LF, CR, FF, VT)
    then Unicode-lowercase (``str.lower``). Non-strings normalise to ''."""
    return ascii_strip(tag).lower() if isinstance(tag, str) else ""


def normalize_tags(tags) -> list[str]:
    """Normalise an iterable of tags: lowercase, strip, drop empties/non-str, dedupe."""
    out: list[str] = []
    if not isinstance(tags, (list, tuple, set, frozenset)):
        return out
    for t in tags:
        n = normalize_tag(t)
        if n and n not in out:
            out.append(n)
    return out


def domain_matches(domain: str, prefix: str) -> bool:
    """Dot-boundary prefix match: ``domain == prefix`` or ``domain`` starts with ``prefix + '.'``.

    ``healthcare.imaging`` matches ``healthcare``; ``healthcarex`` does not.
    Empty domain or prefix never matches.
    """
    domain, prefix = normalize_tag(domain), normalize_tag(prefix)
    if not domain or not prefix:
        return False
    return domain == prefix or domain.startswith(prefix + ".")


def matching_prefixes(domain: str, prefixes) -> list[str]:
    return [p for p in prefixes if domain_matches(domain, p)]


def domains_matching(domains, prefixes) -> set[str]:
    """Return the subset of ``domains`` covered (dot-boundary) by any of ``prefixes``."""
    return {d for d in (normalize_tag(x) for x in domains)
            if d and any(domain_matches(d, p) for p in prefixes)}


def regulated_domains_in(domains) -> set[str]:
    return domains_matching(domains, REGULATED_DOMAINS)


def physical_domains_in(domains) -> set[str]:
    return domains_matching(domains, PHYSICAL_ACTUATOR_DOMAINS)


# Message types that carry information or lifecycle notices and cannot, by themselves, ask a receiver to
# DO something. Everything else (task_request, any unknown or differently spelled type) is treated as
# actuating, so the human-approval gate fails closed instead of keying on one exact spelling.
NON_ACTUATING_MESSAGE_TYPES = frozenset([
    "knowledge_share", "status", "cascade", "bond_revoke", "decommission_notice",
    # ethics-protocol messages (see message_ethics.ETHICS_MESSAGE_TYPES): reports and notices, not actions
    "ethics_report", "ethics_appeal", "pur_update", "sanctions_screen", "cascade_alert",
])


def is_actuating_message_type(message_type) -> bool:
    """True unless ``message_type`` (ASCII-stripped, lowercased) is a known non-actuating type.
    Non-strings and unknown values are actuating (fail closed)."""
    return normalize_tag(message_type) not in NON_ACTUATING_MESSAGE_TYPES


def _as_dict(x) -> dict:
    return x if isinstance(x, dict) else {}


def extract_capabilities(message) -> list[str]:
    """All capability strings declared anywhere in a message (normalised)."""
    msg = _as_dict(message)
    payload = _as_dict(msg.get("payload"))
    sources = [
        _as_dict(payload.get("constraints")).get("required_capabilities"),
        payload.get("capabilities"),
        _as_dict(msg.get("sender")).get("capabilities"),
    ]
    caps: list[str] = []
    for src in sources:
        if isinstance(src, (list, tuple)):
            for c in src:
                n = normalize_tag(c)
                if n and n not in caps:
                    caps.append(n)
    return caps


def extract_domains(message) -> set[str]:
    """Derive every domain a message touches: tags, declared domains, payload
    domains and capability namespaces (``cap:<domain>:<name>``)."""
    msg = _as_dict(message)
    meta = _as_dict(msg.get("metadata"))
    payload = _as_dict(msg.get("payload"))
    constraints = _as_dict(payload.get("constraints"))
    found: set[str] = set()
    for src in (meta.get("tags"), meta.get("domains"), payload.get("domains"),
                constraints.get("domains"), payload.get("tags")):
        found.update(normalize_tags(src))
    for src in (meta.get("domain"), payload.get("domain"), constraints.get("domain")):
        n = normalize_tag(src)
        if n:
            found.add(n)
    for cap in extract_capabilities(msg):
        parts = cap.split(":")
        if len(parts) >= 2 and parts[1]:
            found.add(parts[1])
            if len(parts) >= 3 and parts[2]:
                found.add(parts[1] + "." + parts[2])
    return found


# -- timestamps -------------------------------------------------------------

def format_timestamp(dt: datetime) -> str:
    """Canonical UTC timestamp: ``YYYY-MM-DDTHH:MM:SS.mmmZ`` (truncated to ms)."""
    if dt.tzinfo is None:
        raise ValueError("naive datetime not allowed")
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def utc_now_timestamp() -> str:
    return format_timestamp(datetime.now(timezone.utc))


_FRACTION = re.compile(r"\.(\d+)(?=[+-]\d{2}:\d{2}$|$)")


def parse_timestamp(value) -> datetime | None:
    """Parse ISO-8601 (trailing ``Z`` accepted) into an *aware* UTC datetime.
    Returns None for malformed input or naive (timezone-less) values."""
    if not isinstance(value, str) or not ascii_strip(value):
        return None
    s = ascii_strip(value)
    if s[-1] in "zZ":
        s = s[:-1] + "+00:00"
    # Python < 3.11 accepts fractional seconds only with exactly 3 or 6 digits; RFC 3339 allows any
    # number. Pad or truncate to 6 digits so every supported Python parses the same values.
    s = _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], s, count=1)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    return dt.astimezone(timezone.utc)
