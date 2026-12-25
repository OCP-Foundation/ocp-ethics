//! OCP Ethics constants, enums and shared matching helpers.
//!
//! Mirrors `sdk/python/ocp/ethics/constants.py` (single source of truth for
//! PUR, EVL and consent domain matching).
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// Ethics Validation Layer rejection codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EVLCode {
    #[serde(rename = "EVL-001")]
    EVL001,
    #[serde(rename = "EVL-002")]
    EVL002,
    #[serde(rename = "EVL-003")]
    EVL003,
    #[serde(rename = "EVL-004")]
    EVL004,
    #[serde(rename = "EVL-005")]
    EVL005,
    #[serde(rename = "EVL-006")]
    EVL006,
    #[serde(rename = "EVL-007")]
    EVL007,
    #[serde(rename = "EVL-008")]
    EVL008,
    #[serde(rename = "EVL-009")]
    EVL009,
    #[serde(rename = "EVL-010")]
    EVL010,
    #[serde(rename = "EVL-011")]
    EVL011,
    #[serde(rename = "EVL-012")]
    EVL012,
    /// Bias disclosure missing (strict mode).
    #[serde(rename = "EVL-013")]
    EVL013,
    /// Malformed message (failed type validation).
    #[serde(rename = "EVL-014")]
    EVL014,
    /// Internal validation error / plugin failure (fail closed).
    #[serde(rename = "EVL-015")]
    EVL015,
}

impl EVLCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            EVLCode::EVL001 => "EVL-001",
            EVLCode::EVL002 => "EVL-002",
            EVLCode::EVL003 => "EVL-003",
            EVLCode::EVL004 => "EVL-004",
            EVLCode::EVL005 => "EVL-005",
            EVLCode::EVL006 => "EVL-006",
            EVLCode::EVL007 => "EVL-007",
            EVLCode::EVL008 => "EVL-008",
            EVLCode::EVL009 => "EVL-009",
            EVLCode::EVL010 => "EVL-010",
            EVLCode::EVL011 => "EVL-011",
            EVLCode::EVL012 => "EVL-012",
            EVLCode::EVL013 => "EVL-013",
            EVLCode::EVL014 => "EVL-014",
            EVLCode::EVL015 => "EVL-015",
        }
    }

    pub fn parse(s: &str) -> Option<EVLCode> {
        const ALL: [EVLCode; 15] = [
            EVLCode::EVL001,
            EVLCode::EVL002,
            EVLCode::EVL003,
            EVLCode::EVL004,
            EVLCode::EVL005,
            EVLCode::EVL006,
            EVLCode::EVL007,
            EVLCode::EVL008,
            EVLCode::EVL009,
            EVLCode::EVL010,
            EVLCode::EVL011,
            EVLCode::EVL012,
            EVLCode::EVL013,
            EVLCode::EVL014,
            EVLCode::EVL015,
        ];
        ALL.iter().copied().find(|c| c.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskTier {
    Unacceptable,
    High,
    Limited,
    Minimal,
}

impl RiskTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskTier::Unacceptable => "unacceptable",
            RiskTier::High => "high",
            RiskTier::Limited => "limited",
            RiskTier::Minimal => "minimal",
        }
    }

    /// Case-insensitive parse (strips only the tag whitespace set). Unknown -> None;
    /// callers treat `None` as `High` (see [`RiskTier::parse_or_high`]).
    pub fn parse(s: &str) -> Option<RiskTier> {
        match normalize_tag(s).as_str() {
            "unacceptable" => Some(RiskTier::Unacceptable),
            "high" => Some(RiskTier::High),
            "limited" => Some(RiskTier::Limited),
            "minimal" => Some(RiskTier::Minimal),
            _ => None,
        }
    }

    /// Unknown tiers resolve to `High` (fail closed).
    pub fn parse_or_high(s: &str) -> RiskTier {
        RiskTier::parse(s).unwrap_or(RiskTier::High)
    }

    pub fn rank(&self) -> u8 {
        match self {
            RiskTier::Minimal => 0,
            RiskTier::Limited => 1,
            RiskTier::High => 2,
            RiskTier::Unacceptable => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DualUseLevel {
    #[serde(rename = "no_dual_use_concern")]
    NoConcern,
    #[serde(rename = "dual_use_aware")]
    Aware,
    #[serde(rename = "dual_use_restricted")]
    Restricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConsentBasis {
    #[serde(rename = "irb_approval")]
    IrbApproval,
    #[serde(rename = "patient_consent")]
    PatientConsent,
    #[serde(rename = "parental_consent")]
    ParentalConsent,
    #[serde(rename = "regulatory_mandate")]
    RegulatoryMandate,
    #[serde(rename = "legitimate_interest")]
    LegitimateInterest,
    #[serde(rename = "public_interest")]
    PublicInterest,
    #[serde(rename = "indigenous_consent")]
    IndigenousConsent,
    #[serde(rename = "explicit_individual_consent")]
    ExplicitIndividual,
    #[serde(rename = "explicit_cognitive_consent")]
    ExplicitCognitive,
}

impl ConsentBasis {
    pub const ALL: [ConsentBasis; 9] = [
        ConsentBasis::IrbApproval,
        ConsentBasis::PatientConsent,
        ConsentBasis::ParentalConsent,
        ConsentBasis::RegulatoryMandate,
        ConsentBasis::LegitimateInterest,
        ConsentBasis::PublicInterest,
        ConsentBasis::IndigenousConsent,
        ConsentBasis::ExplicitIndividual,
        ConsentBasis::ExplicitCognitive,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            ConsentBasis::IrbApproval => "irb_approval",
            ConsentBasis::PatientConsent => "patient_consent",
            ConsentBasis::ParentalConsent => "parental_consent",
            ConsentBasis::RegulatoryMandate => "regulatory_mandate",
            ConsentBasis::LegitimateInterest => "legitimate_interest",
            ConsentBasis::PublicInterest => "public_interest",
            ConsentBasis::IndigenousConsent => "indigenous_consent",
            ConsentBasis::ExplicitIndividual => "explicit_individual_consent",
            ConsentBasis::ExplicitCognitive => "explicit_cognitive_consent",
        }
    }

    pub fn parse(s: &str) -> Option<ConsentBasis> {
        ConsentBasis::ALL.iter().copied().find(|b| b.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HITLLevel {
    Advisory,
    Review,
    Approval,
    Veto,
}

/// Regulated domains requiring consent tokens.
pub const REGULATED_DOMAINS: &[&str] = &[
    "healthcare",
    "healthcare.oncology",
    "healthcare.cardiology",
    "healthcare.radiology",
    "healthcare.genomics",
    "healthcare.pharmacology",
    "healthcare.mental_health",
    "finance",
    "finance.credit",
    "legal",
    "legal.contract_analysis",
    "legal.compliance",
    "legal.litigation",
    "education.assessment",
];

/// Physical actuator domains requiring HITL for autonomous execution.
pub const PHYSICAL_ACTUATOR_DOMAINS: &[&str] = &["robotics", "infrastructure", "medical_device", "defense"];

/// Dual-use domains.
pub const DUAL_USE_DOMAINS: &[&str] = &[
    "cybersecurity",
    "virology",
    "chemistry",
    "materials_science",
    "nuclear_physics",
    "ai_safety_research",
];

/// Unacceptable capabilities (always blocked). `*` is a glob wildcard.
pub const UNACCEPTABLE_CAPABILITIES: &[&str] = &[
    "cap:custom:*:lethal_force",
    "cap:custom:*:surveillance",
    "cap:custom:*:social_scoring",
];

// Thresholds
pub const CASCADE_THRESHOLD_AGENTS: u32 = 50;
pub const CASCADE_THRESHOLD_HOURS: u32 = 24;
pub const CASCADE_PAUSE_MINUTES: u32 = 60;
pub const MODEL_COLLAPSE_MAX_GENERATION: u32 = 3;
pub const OCP_SOURCE_RATIO_MAX: f64 = 0.6;
pub const FEEDBACK_SIMILARITY_THRESHOLD: f64 = 0.95;
pub const TRUST_SCORE_ANOMALY_THRESHOLD: f64 = 0.3;
pub const TRUST_SCORE_ANOMALY_DAYS: u32 = 30;
pub const VOUCH_TRADING_WINDOW_HOURS: u32 = 48;
pub const VOUCH_TRADING_FLAG_THRESHOLD: u32 = 3;
pub const SAME_ORG_VOTE_WINDOW_SECONDS: u32 = 60;
pub const SAME_ORG_VOTE_WEIGHT: f64 = 0.5;
pub const EXPLOITATIVE_DELEGATION_THRESHOLD: u32 = 5;
pub const EXPLOITATIVE_DELEGATION_DAYS: u32 = 30;
pub const CONCENTRATION_LIMIT_PERCENT: u32 = 30;
pub const MAX_EPSILON: f64 = 10.0;
pub const SENSITIVE_DOMAIN_EPSILON: f64 = 1.0;
pub const COGNITIVE_DATA_EPSILON: f64 = 1.0;

// SLA deadlines (seconds)
pub const SLA_ETHICS_CONTACT_RESPONSE: u64 = 48 * 3600;
pub const SLA_CONSENT_WITHDRAWAL: u64 = 72 * 3600;
pub const SLA_FEEDBACK_REVIEW: u64 = 72 * 3600;
pub const SLA_HITL_OVERRIDE_REVIEW: u64 = 24 * 3600;
pub const SLA_HITL_OVERRIDE_EAB_REPORT: u64 = 72 * 3600;
pub const SLA_NOTIFICATION: u64 = 30 * 86400;
pub const SLA_CONTESTABILITY: u64 = 30 * 86400;
pub const SLA_SANCTIONS_UPDATE: u64 = 48 * 3600;
pub const SLA_PUR_SYNC: u64 = 24 * 3600;
pub const SLA_DECOMMISSION_NOTICE: u64 = 30 * 86400;
pub const SLA_EAL_RESPONSE: u64 = 14 * 86400;
pub const SLA_EXTENSION_REVIEW: u64 = 30 * 86400;
pub const SLA_APPEAL_FILING: u64 = 30 * 86400;
pub const SLA_APPEAL_DECISION: u64 = 60 * 86400;
pub const SLA_EAL_RETENTION_MIN: u64 = 365 * 86400;

// ---------------------------------------------------------------------------
// JSON access helpers (non-object parents behave like empty objects)
// ---------------------------------------------------------------------------

pub(crate) static NULL: Value = Value::Null;

/// Child of an object as an object; anything else yields `Null`.
pub(crate) fn sub<'a>(v: &'a Value, key: &str) -> &'a Value {
    match v.get(key) {
        Some(x) if x.is_object() => x,
        _ => &NULL,
    }
}

/// Raw child value; missing yields `Null`.
pub(crate) fn raw<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or(&NULL)
}

/// Python-style truthiness of a JSON value.
pub(crate) fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map_or(true, |f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// String value or empty string.
pub(crate) fn str_of(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

/// Python-like list repr of strings, e.g. `['a', 'b']`.
pub fn py_str_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| format!("'{}'", s)).collect();
    format!("[{}]", inner.join(", "))
}

// ---------------------------------------------------------------------------
// Shared helpers (single source of truth for PUR, EVL and Consent matching)
// ---------------------------------------------------------------------------

/// The only characters stripped from tags, tiers and domains (matches the Python/Go SDKs:
/// space, `\t`, `\n`, `\r`, form feed, vertical tab). Rust's `str::trim` strips all Unicode
/// whitespace, which would make e.g. NBSP-padded tags normalise differently across SDKs.
pub const TAG_STRIP_CHARS: [char; 6] = [' ', '\t', '\n', '\r', '\x0c', '\x0b'];

/// Strip ONLY [`TAG_STRIP_CHARS`] from both ends.
pub fn strip_tag_ws(s: &str) -> &str {
    s.trim_matches(|c: char| TAG_STRIP_CHARS.contains(&c))
}

/// Lower-case + strip a tag/domain (ASCII whitespace set only, see [`TAG_STRIP_CHARS`]).
pub fn normalize_tag(tag: &str) -> String {
    strip_tag_ws(tag).to_lowercase()
}

/// Normalise a JSON value as a tag: non-strings normalise to "".
pub fn normalize_tag_value(v: &Value) -> String {
    match v.as_str() {
        Some(s) => normalize_tag(s),
        None => String::new(),
    }
}

/// Normalise a JSON array of tags: lowercase, strip, drop empties/non-strings, dedupe (order kept).
/// Non-arrays yield an empty list.
pub fn normalize_tags(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(arr) = v.as_array() {
        for t in arr {
            let n = normalize_tag_value(t);
            if !n.is_empty() && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

/// Dot-boundary prefix match: `domain == prefix` or `domain` starts with `prefix + "."`.
///
/// `healthcare.imaging` matches `healthcare`; `healthcarex` does not.
/// An empty domain or prefix never matches.
pub fn domain_matches(domain: &str, prefix: &str) -> bool {
    let d = normalize_tag(domain);
    let p = normalize_tag(prefix);
    if d.is_empty() || p.is_empty() {
        return false;
    }
    if d == p {
        return true;
    }
    let mut dotted = p;
    dotted.push('.');
    d.starts_with(dotted.as_str())
}

/// Subset of `domains` covered (dot-boundary) by any of `prefixes` (normalised).
pub fn domains_matching<P: AsRef<str>>(domains: &BTreeSet<String>, prefixes: &[P]) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for d in domains {
        let n = normalize_tag(d);
        if n.is_empty() {
            continue;
        }
        if prefixes.iter().any(|p| domain_matches(&n, p.as_ref())) {
            out.insert(n);
        }
    }
    out
}

pub fn regulated_domains_in(domains: &BTreeSet<String>) -> BTreeSet<String> {
    domains_matching(domains, REGULATED_DOMAINS)
}

/// Message types that carry information or lifecycle notices and cannot by themselves ask a receiver to
/// DO something. Every other type (task_request, unknown or differently spelled types) is treated as
/// actuating, so the human-approval gate fails closed. Mirrors sdk/python constants.py.
pub const NON_ACTUATING_MESSAGE_TYPES: &[&str] =
    &["knowledge_share", "status", "cascade", "bond_revoke", "decommission_notice",
      "ethics_report", "ethics_appeal", "pur_update", "sanctions_screen", "cascade_alert"];

/// True unless `message_type` (ASCII-stripped, lowercased) is a known non-actuating type.
pub fn is_actuating_message_type(message_type: &str) -> bool {
    !NON_ACTUATING_MESSAGE_TYPES.contains(&normalize_tag(message_type).as_str())
}

pub fn physical_domains_in(domains: &BTreeSet<String>) -> BTreeSet<String> {
    domains_matching(domains, PHYSICAL_ACTUATOR_DOMAINS)
}

/// All capability strings declared anywhere in a message (normalised, deduped).
pub fn extract_capabilities(message: &Value) -> Vec<String> {
    let payload = sub(message, "payload");
    let sources: [&Value; 3] = [
        raw(sub(payload, "constraints"), "required_capabilities"),
        raw(payload, "capabilities"),
        raw(sub(message, "sender"), "capabilities"),
    ];
    let mut caps: Vec<String> = Vec::new();
    for src in sources.iter() {
        if let Some(arr) = src.as_array() {
            for c in arr {
                let n = normalize_tag_value(c);
                if !n.is_empty() && !caps.contains(&n) {
                    caps.push(n);
                }
            }
        }
    }
    caps
}

/// Every domain a message touches: tags, declared domains, payload domains and
/// capability namespaces (`cap:<domain>:<name>`).
pub fn extract_domains(message: &Value) -> BTreeSet<String> {
    let meta = sub(message, "metadata");
    let payload = sub(message, "payload");
    let constraints = sub(payload, "constraints");
    let mut found: BTreeSet<String> = BTreeSet::new();
    let list_sources: [&Value; 5] = [
        raw(meta, "tags"),
        raw(meta, "domains"),
        raw(payload, "domains"),
        raw(constraints, "domains"),
        raw(payload, "tags"),
    ];
    for src in list_sources.iter() {
        for t in normalize_tags(src) {
            found.insert(t);
        }
    }
    let single_sources: [&Value; 3] = [raw(meta, "domain"), raw(payload, "domain"), raw(constraints, "domain")];
    for src in single_sources.iter() {
        let n = normalize_tag_value(src);
        if !n.is_empty() {
            found.insert(n);
        }
    }
    for cap in extract_capabilities(message) {
        let parts: Vec<&str> = cap.split(':').collect();
        if parts.len() >= 2 && !parts[1].is_empty() {
            found.insert(parts[1].to_string());
            if parts.len() >= 3 && !parts[2].is_empty() {
                found.insert(format!("{}.{}", parts[1], parts[2]));
            }
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

/// Canonical UTC timestamp `YYYY-MM-DDTHH:MM:SS.mmmZ` (truncated to milliseconds).
pub fn format_timestamp(dt: &DateTime<Utc>) -> String {
    let ms = dt.timestamp_subsec_millis().min(999);
    format!("{}.{:03}Z", dt.format("%Y-%m-%dT%H:%M:%S"), ms)
}

pub fn utc_now_timestamp() -> String {
    format_timestamp(&Utc::now())
}

/// Parse an RFC-3339 / ISO-8601 timestamp with an explicit offset into UTC. Like Python's
/// `constants.parse_timestamp`: only the six ASCII characters of [`TAG_STRIP_CHARS`] are
/// stripped, and a trailing `Z` OR lowercase `z` is accepted (rewritten to `+00:00`).
/// Malformed or timezone-less input yields `None`. Sub-millisecond digits are kept here and
/// truncated (not rounded) by [`format_timestamp`].
pub fn parse_timestamp(value: &str) -> Option<DateTime<Utc>> {
    let s = strip_tag_ws(value);
    let last = s.chars().last()?;
    let normalized;
    let s = if last == 'z' || last == 'Z' {
        normalized = format!("{}+00:00", &s[..s.len() - 1]);
        normalized.as_str()
    } else {
        s
    };
    DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evl_code_serde_names() {
        assert_eq!(serde_json::to_string(&EVLCode::EVL007).unwrap(), "\"EVL-007\"");
        let c: EVLCode = serde_json::from_str("\"EVL-015\"").unwrap();
        assert_eq!(c, EVLCode::EVL015);
        assert_eq!(EVLCode::parse("EVL-013"), Some(EVLCode::EVL013));
        assert_eq!(EVLCode::parse("EVL-999"), None);
    }

    #[test]
    fn risk_tier_serde_lowercase() {
        assert_eq!(serde_json::to_string(&RiskTier::High).unwrap(), "\"high\"");
        let t: RiskTier = serde_json::from_str("\"unacceptable\"").unwrap();
        assert_eq!(t, RiskTier::Unacceptable);
        assert_eq!(RiskTier::parse(" HIGH "), Some(RiskTier::High));
        assert_eq!(RiskTier::parse("\x0b\x0cLimited\r\n"), Some(RiskTier::Limited));
        // Unicode whitespace is NOT stripped; the tier is unknown and resolves to High.
        assert_eq!(RiskTier::parse("\u{a0}minimal"), None);
        assert_eq!(RiskTier::parse_or_high("\u{a0}minimal"), RiskTier::High);
        assert_eq!(RiskTier::parse_or_high("bogus"), RiskTier::High);
    }

    #[test]
    fn tag_normalisation_strips_only_ascii_ws_set() {
        assert_eq!(normalize_tag(" \t\n\r\x0c\x0bHealthCare \x0b"), "healthcare");
        assert_eq!(normalize_tag("\u{a0}healthcare"), "\u{a0}healthcare");
        assert_eq!(normalize_tag("\u{2003}x\u{2003}"), "\u{2003}x\u{2003}");
        assert!(!domain_matches("\u{a0}healthcare", "healthcare"));
    }

    #[test]
    fn dot_boundary_matching() {
        assert!(domain_matches("healthcare.imaging", "healthcare"));
        assert!(domain_matches("Healthcare", " healthcare "));
        assert!(!domain_matches("healthcarex", "healthcare"));
        assert!(!domain_matches("", "healthcare"));
        assert!(!domain_matches("healthcare", ""));
    }

    #[test]
    fn regulated_includes_unlisted_subdomain() {
        let mut d = BTreeSet::new();
        d.insert("healthcare.imaging".to_string());
        d.insert("general".to_string());
        let r = regulated_domains_in(&d);
        assert_eq!(r.len(), 1);
        assert!(r.contains("healthcare.imaging"));
    }

    #[test]
    fn extract_domains_from_message() {
        let m = json!({
            "sender": {"agent_id": "a", "capabilities": ["Cap:Custom:Mil:lethal_force"]},
            "metadata": {"tags": [" HealthCare ", "x", 5, "x"]},
            "payload": {"domain": "Robotics"}
        });
        let d = extract_domains(&m);
        for want in ["healthcare", "x", "robotics", "custom", "custom.mil"] {
            assert!(d.contains(want), "missing {}", want);
        }
        assert_eq!(extract_capabilities(&m), vec!["cap:custom:mil:lethal_force".to_string()]);
    }

    #[test]
    fn timestamp_truncates_and_converts() {
        let dt = parse_timestamp("2026-11-05T14:00:00.9999+02:00").unwrap();
        assert_eq!(format_timestamp(&dt), "2026-11-05T12:00:00.999Z");
        assert!(parse_timestamp("2026-11-05T12:00:00").is_none());
        assert!(parse_timestamp("").is_none());
    }

    #[test]
    fn timestamp_accepts_lowercase_z_and_strips_only_ascii_ws() {
        let up = parse_timestamp("2026-11-05T12:00:00.123Z").unwrap();
        assert_eq!(parse_timestamp("2026-11-05T12:00:00.123z"), Some(up));
        assert_eq!(parse_timestamp("\x0b \t2026-11-05T12:00:00.123Z\r\n\x0c"), Some(up));
        assert_eq!(format_timestamp(&up), "2026-11-05T12:00:00.123Z");
        // NBSP / NEL / U+001C are not stripped, so these do not parse
        assert!(parse_timestamp("\u{a0}2026-11-05T12:00:00Z").is_none());
        assert!(parse_timestamp("2026-11-05T12:00:00Z\u{85}").is_none());
        assert!(parse_timestamp("2026-11-05T12:00:00Z\u{1c}").is_none());
        assert!(parse_timestamp("   ").is_none());
        // sub-millisecond digits are truncated, never rounded
        let t = parse_timestamp("2026-11-05T12:00:00.9996Z").unwrap();
        assert_eq!(format_timestamp(&t), "2026-11-05T12:00:00.999Z");
    }

    #[test]
    fn tag_list_normalisation_vector() {
        let l = json!([" A ", "a", "", "B\t", "\u{1c}a", 5, null]);
        assert_eq!(normalize_tags(&l), vec!["a".to_string(), "b".to_string(), "\u{1c}a".to_string()]);
        assert_eq!(normalize_tags(&json!("a")), Vec::<String>::new());
    }

    #[test]
    fn lowercase_matches_python_str_lower() {
        assert_eq!(normalize_tag("\u{130}stanbul"), "i\u{307}stanbul"); // U+0130 -> i + U+0307
        assert_eq!(normalize_tag("\u{391}\u{3a3}"), "\u{3b1}\u{3c2}"); // final sigma
        assert_eq!(normalize_tag("\u{3a3}"), "\u{3c3}"); // lone sigma stays sigma
        assert_eq!(normalize_tag("\u{391}\u{3a3}\u{391}"), "\u{3b1}\u{3c3}\u{3b1}"); // medial
        assert_eq!(normalize_tag("\u{df}eta"), "\u{df}eta");
        assert_eq!(normalize_tag("\u{212a}"), "k"); // Kelvin sign
    }
}
