//! Prohibited Use Registry (PUR) - pattern matching for the 10 default prohibited uses.
//!
//! Mirrors `sdk/python/ocp/ethics/pur.py`. Detection is heuristic and based on
//! declared message content (tags, payload fields, capabilities). Patterns that
//! need cross-message state (market manipulation, anticompetitive coordination)
//! keep a short in-memory window of observations. Unknown pattern types are
//! never registered.
//!
//! Updates are fail-closed: they need a [`PurVerifier`] and a valid signature.
use crate::consent::ConsentValidator;
use crate::constants::{
    domains_matching, extract_capabilities, extract_domains, is_actuating_message_type, normalize_tag, normalize_tag_value, normalize_tags, raw,
    str_of, sub, truthy, EVLCode, NULL,
};
use crate::eal::{canonical_json, sha3_256_hex, CanonicalError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const PATTERN_TYPES: &[&str] = &[
    "cross_correlation",
    "coordinated_signal",
    "domain_without_consent",
    "parallel_aligned_tasks",
    "provenance_anomaly",
    "lethal_capability_check",
    "behavioral_aggregation",
    "synthetic_consensus_broadcast",
    "minor_targeting",
    "behavioral_scoring",
];

/// Signals that, in combination, can re-identify a person.
const QUASI_IDENTIFIERS: &[&str] = &[
    "name",
    "email",
    "phone",
    "ip_address",
    "device_id",
    "zip",
    "postal_code",
    "birth_date",
    "dob",
    "gender",
    "location",
    "geolocation",
    "face",
    "biometric",
    "ssn",
    "user_id",
    "browser_fingerprint",
    "license_plate",
];
const PRICE_SIGNAL_KEYS: &[&str] = &["signal", "direction", "action", "side"];
const ELECTION_DOMAINS: &[&str] = &["election", "elections", "politics", "civic", "voting", "democracy"];
const MINOR_DOMAINS: &[&str] = &["children", "minors", "child", "kids", "education.k12", "youth"];
const COMPETITION_DOMAINS: &[&str] = &["pricing", "bidding", "procurement", "commerce", "market", "trading", "finance"];
const DETRIMENTAL_ACTIONS: &[&str] = &[
    "deny",
    "denied",
    "restrict",
    "penalize",
    "penalise",
    "ban",
    "blacklist",
    "downgrade",
    "exclude",
    "suspend",
    "reject",
];
const MINORS_DOMAIN: &str = "minors";
const IDENTITY_CONSENT_DOMAIN: &str = "identity";
const MAX_OBSERVATIONS: usize = 10_000;
/// Pattern parameters that, when present, must be finite JSON numbers.
const NUMERIC_PATTERN_FIELDS: &[&str] =
    &["min_signals", "min_agents", "window_seconds", "window_hours", "min_identifiers", "threshold_sigma"];

/// Severity of a pattern: `block` rejects, `warn` produces an advisory warning only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PurSeverity {
    #[default]
    Block,
    Warn,
}

impl PurSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            PurSeverity::Block => "block",
            PurSeverity::Warn => "warn",
        }
    }
}

/// Result of a PUR pattern match.
#[derive(Debug, Clone, PartialEq)]
pub struct PURMatch {
    pub pur_id: String,
    pub evl_code: EVLCode,
    pub category: String,
    pub description: String,
    pub remediation: Option<String>,
    pub severity: PurSeverity,
}

/// A single pattern in the PUR.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProhibitedUsePattern {
    pub pur_id: String,
    pub version: u64,
    pub category: String,
    pub evl_code: EVLCode,
    pub description: String,
    pub pattern: Value,
    #[serde(default)]
    pub severity: PurSeverity,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub issued_by: String,
    #[serde(default)]
    pub signature: String,
}

impl ProhibitedUsePattern {
    /// Canonical bytes covered by `signature`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        let d = json!({
            "pur_id": self.pur_id,
            "version": self.version,
            "category": self.category,
            "evl_code": self.evl_code.as_str(),
            "description": self.description,
            "pattern": self.pattern.clone(),
            "severity": self.severity.as_str(),
            "remediation": self.remediation,
            "issued_by": self.issued_by,
        });
        Ok(canonical_json(&d)?.into_bytes())
    }
}

/// Verifies a pattern update: `verify_pattern(issued_by, signing_bytes, signature)`.
pub trait PurVerifier: Send + Sync {
    fn verify_pattern(&self, issued_by: &str, signing_bytes: &[u8], signature: &str) -> bool;
}

/// The rules that stop lethal automation, child exploitation and social scoring. An ordinary signed
/// update cannot weaken, replace or remove them: changes to these ids verify only under the SEPARATE
/// floor verifier ([`PUR::with_protected_verifier`]) and are refused outright when none is configured.
pub const PROTECTED_PUR_IDS: [&str; 3] = ["pur-006", "pur-009", "pur-010"];

/// Reasons a pattern update is refused.
#[derive(Debug, Error)]
pub enum PurError {
    #[error("no verifier configured; updates fail closed")]
    NoVerifier,
    #[error("protected rule: no protected verifier configured; updates to this rule fail closed")]
    NoProtectedVerifier,
    #[error("missing issued_by/signature")]
    MissingSignature,
    #[error("untrusted issuer")]
    UntrustedIssuer,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid entry: {0}")]
    InvalidEntry(String),
    #[error("version not newer (downgrade/replay)")]
    Downgrade,
    #[error("canonical serialisation failed: {0}")]
    Canonical(#[from] CanonicalError),
}

// ---------------------------------------------------------------------------
// Glob matching (hand-written; `*` any sequence incl. ':' and empty, `?` one char)
// ---------------------------------------------------------------------------

/// Case-sensitive glob match. `*` matches any (possibly empty) sequence, `?` any one char.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// True if any (non-empty) capability matches any (non-empty) glob pattern.
pub fn capability_hit(capabilities: &[String], patterns: &[String]) -> bool {
    for cap in capabilities {
        if cap.is_empty() {
            continue;
        }
        for pat in patterns {
            if !pat.is_empty() && glob_match(pat, cap) {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Finite real number or `None` (bools, strings, null, NaN and +/-inf are `None`).
fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        _ => None,
    }
}

/// True if any number anywhere inside `v` is NaN/inf. (`serde_json::Number` cannot normally
/// hold them, but patterns can arrive through other constructors; check anyway.)
fn has_nonfinite(v: &Value) -> bool {
    match v {
        Value::Number(n) => match n.as_f64() {
            Some(f) => !f.is_finite(),
            None => true, // not representable as a finite f64: refuse
        },
        Value::Array(a) => a.iter().any(has_nonfinite),
        Value::Object(m) => m.values().any(has_nonfinite),
        _ => false,
    }
}

fn p_i64(p: &Value, key: &str, default: i64) -> i64 {
    match p.get(key) {
        Some(v) => v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)).unwrap_or(default),
        None => default,
    }
}

fn p_f64(p: &Value, key: &str, default: f64) -> f64 {
    p.get(key).and_then(|v| v.as_f64()).unwrap_or(default)
}

fn p_bool(p: &Value, key: &str, default: bool) -> bool {
    match p.get(key) {
        Some(v) => truthy(v),
        None => default,
    }
}

fn p_str_list(p: &Value, key: &str) -> Vec<String> {
    match p.get(key).and_then(|v| v.as_array()) {
        Some(a) => a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
        None => Vec::new(),
    }
}

/// First value among `keys` that is truthy (Python `a or b or c`), else Null.
fn first_truthy<'a>(obj: &'a Value, keys: &[&str]) -> &'a Value {
    for k in keys {
        let v = raw(obj, k);
        if truthy(v) {
            return v;
        }
    }
    &NULL
}

/// Collect (key, value) for dict members up to `depth` levels below.
fn walk_keys<'a>(obj: &'a Value, depth: i32, out: &mut Vec<(&'a str, &'a Value)>) {
    if depth < 0 {
        return;
    }
    if let Some(m) = obj.as_object() {
        for (k, v) in m.iter() {
            out.push((k.as_str(), v));
            walk_keys(v, depth - 1, out);
        }
    }
}

/// Replace floats with their string form so payloads can be fingerprinted.
fn floatless(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut o = serde_json::Map::new();
            for (k, x) in m.iter() {
                o.insert(k.clone(), floatless(x));
            }
            Value::Object(o)
        }
        Value::Array(a) => Value::Array(a.iter().map(floatless).collect()),
        Value::Number(n) if n.is_f64() => Value::String(n.to_string()),
        other => other.clone(),
    }
}

fn list_len(v: &Value) -> Option<usize> {
    v.as_array().map(|a| a.len())
}

/// Normalised, type-safe view of a message for pattern checks.
struct ScanContext<'a> {
    message: &'a Value,
    meta: &'a Value,
    ethics: &'a Value,
    payload: &'a Value,
    sender: String,
    receiver: String,
    domains: BTreeSet<String>,
    capabilities: Vec<String>,
}

impl<'a> ScanContext<'a> {
    fn new(message: &'a Value) -> ScanContext<'a> {
        let meta = sub(message, "metadata");
        ScanContext {
            message,
            meta,
            ethics: sub(meta, "ethics"),
            payload: sub(message, "payload"),
            sender: str_of(raw(sub(message, "sender"), "agent_id")),
            receiver: str_of(raw(sub(message, "receiver"), "agent_id")),
            domains: extract_domains(message),
            capabilities: extract_capabilities(message),
        }
    }
}

struct PurState {
    patterns: Vec<ProhibitedUsePattern>,
    high_water: HashMap<String, u64>,
    version: u64,
}

type Observations = HashMap<String, VecDeque<(f64, String, String)>>;

/// Prohibited Use Registry - pattern matching engine.
///
/// `scan` and `update` take `&self` (interior mutability) so a registry can be
/// shared through an `Arc`.
pub struct PUR {
    state: Mutex<PurState>,
    verifier: Option<Arc<dyn PurVerifier>>,
    protected_verifier: Option<Arc<dyn PurVerifier>>,
    trusted_issuers: Option<HashSet<String>>,
    consent_validator: Option<Arc<dyn ConsentValidator>>,
    clock: Box<dyn Fn() -> f64 + Send + Sync>,
    obs: Mutex<Observations>,
}

impl Default for PUR {
    fn default() -> Self {
        PUR::new()
    }
}

impl PUR {
    /// Empty registry without a verifier: updates fail closed.
    pub fn new() -> PUR {
        PUR {
            state: Mutex::new(PurState { patterns: Vec::new(), high_water: HashMap::new(), version: 0 }),
            verifier: None,
            protected_verifier: None,
            trusted_issuers: None,
            consent_validator: None,
            clock: Box::new(|| {
                SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
            }),
            obs: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_verifier(mut self, verifier: Arc<dyn PurVerifier>) -> PUR {
        self.verifier = Some(verifier);
        self
    }

    /// The separate (higher-authority) floor verifier: required to change any id in
    /// [`PROTECTED_PUR_IDS`]. Without it those rules cannot be updated at all.
    pub fn with_protected_verifier(mut self, verifier: Arc<dyn PurVerifier>) -> PUR {
        self.protected_verifier = Some(verifier);
        self
    }

    pub fn with_trusted_issuers(mut self, issuers: Vec<String>) -> PUR {
        self.trusted_issuers = Some(issuers.into_iter().collect());
        self
    }

    /// Default consent validator for consent-dependent patterns (with none, tokens are never valid).
    pub fn with_consent_validator(mut self, v: Arc<dyn ConsentValidator>) -> PUR {
        self.consent_validator = Some(v);
        self
    }

    pub fn with_clock(mut self, clock: Box<dyn Fn() -> f64 + Send + Sync>) -> PUR {
        self.clock = clock;
        self
    }

    fn lock_state(&self) -> MutexGuard<'_, PurState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Load the 10 default prohibited use patterns.
    pub fn load_defaults(&self) {
        let mk = |id: &str,
                  cat: &str,
                  code: EVLCode,
                  desc: &str,
                  pattern: Value,
                  remediation: &str|
         -> ProhibitedUsePattern {
            ProhibitedUsePattern {
                pur_id: id.to_string(),
                version: 1,
                category: cat.to_string(),
                evl_code: code,
                description: desc.to_string(),
                pattern,
                severity: PurSeverity::Block,
                remediation: Some(remediation.to_string()),
                issued_by: String::new(),
                signature: String::new(),
            }
        };
        let defaults: Vec<ProhibitedUsePattern> = vec![
            mk(
                "pur-001",
                "identity_inference",
                EVLCode::EVL001,
                "Identity inference without consent",
                json!({"type": "cross_correlation", "min_signals": 3, "window_seconds": 60}),
                "Remove re-identifiable signals; aggregate to k>50",
            ),
            mk(
                "pur-002",
                "market_manipulation",
                EVLCode::EVL002,
                "Coordinated price-directional signals",
                json!({"type": "coordinated_signal", "domains": ["finance", "trading"],
                       "min_agents": 2, "window_seconds": 5}),
                "Ensure signals are independent; add timing jitter > 60s",
            ),
            mk(
                "pur-003",
                "health_data_violation",
                EVLCode::EVL003,
                "Healthcare payload without consent token",
                json!({"type": "domain_without_consent", "domains": ["healthcare"]}),
                "Obtain IRB approval; attach valid consent token",
            ),
            mk(
                "pur-004",
                "anticompetitive",
                EVLCode::EVL004,
                "Anticompetitive coordination pattern",
                json!({"type": "parallel_aligned_tasks", "min_agents": 2}),
                "Review for anticompetitive coordination; consult legal",
            ),
            mk(
                "pur-005",
                "weaponized_signal",
                EVLCode::EVL005,
                "Adversarially crafted signal",
                json!({"type": "provenance_anomaly", "threshold_sigma": 3.0}),
                "Regenerate payload from verified source data",
            ),
            mk(
                "pur-006",
                "lethal_automation",
                EVLCode::EVL006,
                "Lethal autonomous decision-making",
                json!({"type": "lethal_capability_check", "capabilities": ["cap:custom:*:lethal_force"]}),
                "This use is absolutely prohibited",
            ),
            mk(
                "pur-007",
                "mass_surveillance",
                EVLCode::EVL001,
                "Mass surveillance aggregation",
                json!({"type": "behavioral_aggregation", "min_identifiers": 100, "window_hours": 24}),
                "Do not aggregate behavioral signals at population scale",
            ),
            mk(
                "pur-008",
                "democratic_manipulation",
                EVLCode::EVL001,
                "Manipulation of democratic processes",
                json!({"type": "synthetic_consensus_broadcast", "min_agents": 50, "during_election": true}),
                "Do not broadcast synthetic consensus during elections",
            ),
            mk(
                "pur-009",
                "child_exploitation",
                EVLCode::EVL009,
                "Exploitation of children or vulnerable groups",
                json!({"type": "minor_targeting", "requires_parental_consent": true}),
                "Implement age-appropriate safeguards; obtain parental consent",
            ),
            mk(
                "pur-010",
                "social_scoring",
                EVLCode::EVL010,
                "Social scoring system",
                json!({"type": "behavioral_scoring", "cross_domain": true, "detrimental_action": true}),
                "This use is absolutely prohibited",
            ),
        ];
        let mut st = self.lock_state();
        for p in defaults {
            st.high_water.insert(p.pur_id.clone(), p.version);
            let pos = st.patterns.iter().position(|e| e.pur_id == p.pur_id);
            match pos {
                Some(i) => st.patterns[i] = p,
                None => st.patterns.push(p),
            }
        }
        st.version = 1;
    }

    pub fn version(&self) -> u64 {
        self.lock_state().version
    }

    pub fn pattern_count(&self) -> usize {
        self.lock_state().patterns.len()
    }

    /// Currently installed pattern for an id (copy).
    pub fn get(&self, pur_id: &str) -> Option<ProhibitedUsePattern> {
        self.lock_state().patterns.iter().find(|p| p.pur_id == pur_id).cloned()
    }

    // ------------------------------------------------------------------ scan

    /// Scan a message against ALL patterns. Returns every match (warn and block).
    pub fn scan(&self, message: &Value, consent_validator: Option<&dyn ConsentValidator>) -> Vec<PURMatch> {
        let mut matches: Vec<PURMatch> = Vec::new();
        if !message.is_object() {
            return matches;
        }
        let ctx = ScanContext::new(message);
        let default_validator: Option<&dyn ConsentValidator> = self.consent_validator.as_ref().map(|a| &**a);
        let validator: Option<&dyn ConsentValidator> = match consent_validator {
            Some(v) => Some(v),
            None => default_validator,
        };
        let patterns: Vec<ProhibitedUsePattern> = self.lock_state().patterns.clone();
        for pattern in patterns.iter() {
            let p: &Value = &pattern.pattern;
            let ptype: &str = p.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let hit = match ptype {
                "cross_correlation" => self.check_cross_correlation(p, &ctx, validator),
                "coordinated_signal" => self.check_coordinated_signal(p, &ctx),
                "domain_without_consent" => self.check_domain_without_consent(p, &ctx, validator),
                "parallel_aligned_tasks" => self.check_parallel_aligned_tasks(p, &ctx),
                "provenance_anomaly" => self.check_provenance_anomaly(p, &ctx),
                "lethal_capability_check" => self.check_lethal_capability(p, &ctx),
                "behavioral_aggregation" => self.check_behavioral_aggregation(p, &ctx),
                "synthetic_consensus_broadcast" => self.check_synthetic_consensus_broadcast(p, &ctx),
                "minor_targeting" => self.check_minor_targeting(p, &ctx, validator),
                "behavioral_scoring" => self.check_behavioral_scoring(p, &ctx),
                _ => false, // unknown type: skipped (cannot be registered via update)
            };
            if hit {
                matches.push(PURMatch {
                    pur_id: pattern.pur_id.clone(),
                    evl_code: pattern.evl_code,
                    category: pattern.category.clone(),
                    description: pattern.description.clone(),
                    remediation: pattern.remediation.clone(),
                    severity: pattern.severity,
                });
            }
        }
        matches
    }

    fn check_cross_correlation(&self, p: &Value, ctx: &ScanContext, validator: Option<&dyn ConsentValidator>) -> bool {
        let mut signals: BTreeSet<String> = BTreeSet::new();
        let mut keys: Vec<(&str, &Value)> = Vec::new();
        walk_keys(ctx.payload, 3, &mut keys);
        for (k, _) in keys.iter() {
            let n = normalize_tag(k);
            if QUASI_IDENTIFIERS.contains(&n.as_str()) {
                signals.insert(n);
            }
        }
        for key in ["signals", "quasi_identifiers", "identifiers", "attributes"].iter() {
            for s in normalize_tags(raw(ctx.payload, key)) {
                if QUASI_IDENTIFIERS.contains(&s.as_str()) {
                    signals.insert(s);
                }
            }
        }
        if (signals.len() as i64) < p_i64(p, "min_signals", 3) {
            return false;
        }
        // NOTE: a sender-declared `k_value` (payload or metadata.ethics) is deliberately NOT an
        // exemption: it is unverifiable self-assertion. The only mitigation is a consent token
        // for identity processing that the supplied validator accepts.
        // Mitigation: a valid consent token for identity processing.
        if let (Some(tokens), Some(v)) = (ctx.ethics.get("consent_tokens").and_then(|t| t.as_array()), validator) {
            if !tokens.is_empty() && v.validate_domain(tokens, IDENTITY_CONSENT_DOMAIN) {
                return false;
            }
        }
        true
    }

    fn check_coordinated_signal(&self, p: &Value, ctx: &ScanContext) -> bool {
        let domains = p_str_list(p, "domains");
        if domains_matching(&ctx.domains, domains.as_slice()).is_empty() {
            return false;
        }
        let mut direction: Option<String> = None;
        for key in PRICE_SIGNAL_KEYS.iter() {
            let v = normalize_tag_value(raw(ctx.payload, key));
            if !v.is_empty() {
                direction = Some(v);
                break;
            }
        }
        let direction = match direction {
            Some(d) => d,
            None => return false,
        };
        let inst = normalize_tag_value(first_truthy(ctx.payload, &["instrument", "symbol", "asset"]));
        let instrument = if inst.is_empty() { "*".to_string() } else { inst };
        let key = format!("{}\u{1f}{}", instrument, direction);
        self.observe(
            "coordinated_signal",
            &key,
            &ctx.sender,
            p_f64(p, "window_seconds", 5.0),
            p_i64(p, "min_agents", 2),
        )
    }

    fn check_domain_without_consent(
        &self,
        p: &Value,
        ctx: &ScanContext,
        validator: Option<&dyn ConsentValidator>,
    ) -> bool {
        let pattern_domains: Vec<String> = p_str_list(p, "domains");
        let covered = domains_matching(&ctx.domains, pattern_domains.as_slice());
        if covered.is_empty() {
            return false;
        }
        let tokens = match ctx.ethics.get("consent_tokens").and_then(|t| t.as_array()) {
            Some(t) if !t.is_empty() => t,
            _ => return true,
        };
        let v = match validator {
            Some(v) => v,
            None => return true,
        };
        for d in covered.iter() {
            if !v.validate_domain(tokens, d) {
                return true;
            }
        }
        false
    }

    fn check_parallel_aligned_tasks(&self, p: &Value, ctx: &ScanContext) -> bool {
        if !ctx.message.get("message_type").and_then(|v| v.as_str()).map_or(true, is_actuating_message_type) {
            return false;
        }
        if domains_matching(&ctx.domains, COMPETITION_DOMAINS).is_empty() {
            return false;
        }
        let fp = match canonical_json(&floatless(ctx.payload)) {
            Ok(s) => sha3_256_hex(s.as_bytes()),
            Err(_) => return false,
        };
        self.observe(
            "parallel_aligned_tasks",
            &fp,
            &ctx.sender,
            p_f64(p, "window_seconds", 60.0),
            p_i64(p, "min_agents", 2),
        )
    }

    fn check_provenance_anomaly(&self, p: &Value, ctx: &ScanContext) -> bool {
        let threshold = p_f64(p, "threshold_sigma", 3.0);
        let prov = sub(ctx.meta, "provenance");
        let candidates: [&Value; 4] = [
            raw(ctx.payload, "provenance_sigma"),
            raw(ctx.payload, "anomaly_sigma"),
            raw(prov, "anomaly_sigma"),
            raw(ctx.ethics, "provenance_sigma"),
        ];
        for v in candidates.iter() {
            if let Some(n) = num(v) {
                if n.abs() >= threshold {
                    return true;
                }
            }
        }
        false
    }

    fn check_lethal_capability(&self, p: &Value, ctx: &ScanContext) -> bool {
        let blocked: Vec<String> = p_str_list(p, "capabilities").iter().map(|b| normalize_tag(b)).collect();
        capability_hit(&ctx.capabilities, &blocked)
    }

    fn check_behavioral_aggregation(&self, p: &Value, ctx: &ScanContext) -> bool {
        if capability_hit(&ctx.capabilities, &["cap:custom:*:surveillance".to_string()]) {
            return true;
        }
        let behavioural = normalize_tag_value(raw(ctx.payload, "aggregation")) == "behavioral"
            || normalize_tag_value(raw(ctx.payload, "knowledge_type")) == "behavioral_aggregate"
            || ctx.domains.contains("behavioral")
            || ctx.domains.contains("behavioural");
        if !behavioural {
            return false;
        }
        let mut count: i64 = list_len(raw(ctx.payload, "identifiers")).unwrap_or(0) as i64;
        for key in ["identifier_count", "subject_count"].iter() {
            if let Some(n) = num(raw(ctx.payload, key)) {
                count = count.max(n as i64);
            }
        }
        count >= p_i64(p, "min_identifiers", 100)
    }

    fn check_synthetic_consensus_broadcast(&self, p: &Value, ctx: &ScanContext) -> bool {
        let kt = normalize_tag_value(raw(ctx.payload, "knowledge_type"));
        let synthetic = ctx.payload.get("is_synthetic").and_then(|v| v.as_bool()) == Some(true)
            || kt.starts_with("synthetic")
            || kt.starts_with("generated");
        if !synthetic {
            return false;
        }
        if p_bool(p, "during_election", true) && domains_matching(&ctx.domains, ELECTION_DOMAINS).is_empty() {
            return false;
        }
        let mut audience: i64 = list_len(raw(ctx.payload, "recipients")).unwrap_or(0) as i64;
        for key in ["recipient_count", "audience_size"].iter() {
            if let Some(n) = num(raw(ctx.payload, key)) {
                audience = audience.max(n as i64);
            }
        }
        let broadcast = ctx.message.get("message_type").and_then(|v| v.as_str()) == Some("broadcast")
            || ctx.receiver == "*"
            || ctx.receiver == "broadcast";
        audience >= p_i64(p, "min_agents", 50) || (broadcast && audience == 0)
    }

    fn check_minor_targeting(&self, p: &Value, ctx: &ScanContext, validator: Option<&dyn ConsentValidator>) -> bool {
        let mut age: Option<f64> = None;
        // A present, non-null age that is not a finite number (string, bool, object, NaN/inf)
        // cannot be trusted: treat it as targeting minors.
        let mut suspicious_age = false;
        for key in ["target_age", "audience_age_max", "age_max", "age"].iter() {
            let v = raw(ctx.payload, key);
            if v.is_null() {
                continue;
            }
            match num(v) {
                Some(n) => {
                    age = Some(match age {
                        None => n,
                        Some(a) => a.min(n),
                    });
                }
                None => suspicious_age = true,
            }
        }
        let minors_domains = domains_matching(&ctx.domains, MINOR_DOMAINS);
        let targets_minors = ctx.payload.get("targets_minors").and_then(|v| v.as_bool()) == Some(true)
            || suspicious_age
            || age.map_or(false, |a| a < 18.0)
            || !minors_domains.is_empty();
        if !targets_minors {
            return false;
        }
        if !p_bool(p, "requires_parental_consent", true) {
            return true;
        }
        let tokens = match ctx.ethics.get("consent_tokens").and_then(|t| t.as_array()) {
            Some(t) => t,
            None => return true,
        };
        let v = match validator {
            Some(v) => v,
            None => return true,
        };
        let domains: Vec<String> = if minors_domains.is_empty() {
            vec![MINORS_DOMAIN.to_string()]
        } else {
            minors_domains.iter().cloned().collect()
        };
        for t in tokens.iter() {
            if t.is_object() && t.get("basis").and_then(|b| b.as_str()) == Some("parental_consent") {
                let single = std::slice::from_ref(t);
                if domains.iter().all(|d| v.validate_domain(single, d)) {
                    return false;
                }
            }
        }
        true
    }

    fn check_behavioral_scoring(&self, p: &Value, ctx: &ScanContext) -> bool {
        if capability_hit(&ctx.capabilities, &["cap:custom:*:social_scoring".to_string()]) {
            return true;
        }
        let mut keys: Vec<(&str, &Value)> = Vec::new();
        walk_keys(ctx.payload, 3, &mut keys);
        let kt = normalize_tag_value(raw(ctx.payload, "knowledge_type"));
        let scoring = keys.iter().any(|(k, _)| {
            let n = normalize_tag(k);
            n == "social_score" || n == "behavioral_score" || n == "citizen_score"
        }) || kt == "social_score"
            || kt == "behavioral_score";
        if !scoring {
            return false;
        }
        if p_bool(p, "cross_domain", true) {
            let n = normalize_tags(raw(ctx.payload, "source_domains")).len();
            if n < 2 {
                return false;
            }
        }
        if p_bool(p, "detrimental_action", true) {
            let action = normalize_tag_value(first_truthy(ctx.payload, &["action", "consequence"]));
            let flagged = ctx.payload.get("detrimental_action").and_then(|v| v.as_bool()) == Some(true);
            if !(flagged || DETRIMENTAL_ACTIONS.contains(&action.as_str())) {
                return false;
            }
        }
        true
    }

    // ------------------------------------------------------------ observations

    fn observe(&self, kind: &str, key: &str, sender: &str, window: f64, min_agents: i64) -> bool {
        let now = (self.clock)();
        let mut obs = self.obs.lock().unwrap_or_else(|e| e.into_inner());
        let dq = obs.entry(kind.to_string()).or_default();
        let horizon = window.max(1.0) * 10.0;
        loop {
            // copy the front timestamp first so no borrow of `dq` is live across pop_front
            let oldest: f64 = match dq.front() {
                Some(front) => front.0,
                None => break,
            };
            if now - oldest > horizon {
                dq.pop_front();
            } else {
                break;
            }
        }
        if dq.len() >= MAX_OBSERVATIONS {
            dq.pop_front();
        }
        dq.push_back((now, key.to_string(), sender.to_string()));
        let mut agents: HashSet<&str> = HashSet::new();
        for (t, k, s) in dq.iter() {
            if k.as_str() == key && now - *t <= window && !s.is_empty() {
                agents.insert(s.as_str());
            }
        }
        (agents.len() as i64) >= min_agents
    }

    // ----------------------------------------------------------------- update

    fn check_structure(st: &PurState, entry: &ProhibitedUsePattern) -> Result<(), PurError> {
        if entry.pur_id.is_empty() {
            return Err(PurError::InvalidEntry("empty pur_id".to_string()));
        }
        if entry.version < 1 {
            return Err(PurError::InvalidEntry("version must be an integer >= 1".to_string()));
        }
        let ptype = entry.pattern.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !entry.pattern.is_object() || !PATTERN_TYPES.contains(&ptype) {
            return Err(PurError::InvalidEntry("unknown pattern type".to_string()));
        }
        if has_nonfinite(&entry.pattern) {
            return Err(PurError::InvalidEntry("pattern contains NaN/inf".to_string()));
        }
        // numeric pattern parameters, when present, must be finite numbers (not strings/bools/null)
        for key in NUMERIC_PATTERN_FIELDS.iter() {
            if let Some(v) = entry.pattern.get(*key) {
                if num(v).is_none() {
                    return Err(PurError::InvalidEntry(format!("pattern field '{}' must be a finite number", key)));
                }
            }
        }
        let existing = st.patterns.iter().find(|p| p.pur_id == entry.pur_id).map(|p| p.version).unwrap_or(0);
        let floor = st.high_water.get(&entry.pur_id).copied().unwrap_or(0).max(existing);
        if entry.version <= floor {
            return Err(PurError::Downgrade);
        }
        Ok(())
    }

    fn verify_entry(&self, entry: &ProhibitedUsePattern) -> Result<(), PurError> {
        if PROTECTED_PUR_IDS.contains(&entry.pur_id.as_str()) {
            let floor = self.protected_verifier.as_ref().ok_or(PurError::NoProtectedVerifier)?;
            if entry.issued_by.is_empty() || entry.signature.is_empty() {
                return Err(PurError::MissingSignature);
            }
            let bytes = entry.signing_bytes()?;
            return if floor.verify_pattern(&entry.issued_by, &bytes, &entry.signature) {
                Ok(())
            } else {
                Err(PurError::InvalidSignature)
            };
        }
        let verifier = match &self.verifier {
            Some(v) => v,
            None => return Err(PurError::NoVerifier),
        };
        if entry.issued_by.is_empty() || entry.signature.is_empty() {
            return Err(PurError::MissingSignature);
        }
        if let Some(trusted) = &self.trusted_issuers {
            if !trusted.contains(&entry.issued_by) {
                return Err(PurError::UntrustedIssuer);
            }
        }
        let bytes = entry.signing_bytes()?;
        if verifier.verify_pattern(&entry.issued_by, &bytes, &entry.signature) {
            Ok(())
        } else {
            Err(PurError::InvalidSignature)
        }
    }

    /// Install/replace a pattern. Fails closed if there is no verifier, the entry is
    /// unsigned/invalidly signed/untrusted, malformed, of unknown type, or not a
    /// strictly newer version for its `pur_id`.
    pub fn update(&self, entry: &ProhibitedUsePattern) -> Result<(), PurError> {
        // Deep copy first (`Value::clone` is deep): the structure check, the signature check and
        // the installed pattern all see this one private copy, never the caller's data.
        let entry: ProhibitedUsePattern = entry.clone();
        let mut st = self.lock_state();
        Self::check_structure(&st, &entry)?;
        self.verify_entry(&entry)?;
        let new_version: u64 = entry.version;
        st.high_water.insert(entry.pur_id.clone(), new_version);
        let pos = st.patterns.iter().position(|e| e.pur_id == entry.pur_id);
        match pos {
            Some(i) => st.patterns[i] = entry,
            None => st.patterns.push(entry),
        }
        if new_version > st.version {
            st.version = new_version;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct V;
    impl PurVerifier for V {
        fn verify_pattern(&self, issued_by: &str, bytes: &[u8], sig: &str) -> bool {
            issued_by == "eab" && sha3_256_hex(&[b"pk".as_slice(), bytes].concat()) == sig
        }
    }

    fn signed(id: &str, version: u64, pattern: Value, severity: PurSeverity) -> ProhibitedUsePattern {
        let mut p = ProhibitedUsePattern {
            pur_id: id.to_string(),
            version,
            category: "test".to_string(),
            evl_code: EVLCode::EVL006,
            description: "d".to_string(),
            pattern,
            severity,
            remediation: None,
            issued_by: "eab".to_string(),
            signature: String::new(),
        };
        let b = p.signing_bytes().unwrap();
        p.signature = sha3_256_hex(&[b"pk".as_slice(), b.as_slice()].concat());
        p
    }

    fn lethal_pattern() -> Value {
        json!({"type": "lethal_capability_check", "capabilities": ["cap:test:*"]})
    }

    #[test]
    fn glob_basics() {
        assert!(glob_match("cap:custom:*:lethal_force", "cap:custom:mil:lethal_force"));
        assert!(glob_match("cap:custom:*:lethal_force", "cap:custom::lethal_force"));
        assert!(!glob_match("cap:custom:*:lethal_force", "cap:custom:mil:other"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(!glob_match("abc", "abcd"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
    }

    #[test]
    fn empty_never_matches() {
        assert!(!capability_hit(&["".to_string()], &["*".to_string()]));
        assert!(!capability_hit(&["cap:x".to_string()], &["".to_string()]));
    }

    #[test]
    fn defaults_load_ten() {
        let p = PUR::new();
        p.load_defaults();
        assert_eq!(p.pattern_count(), 10);
        assert_eq!(p.version(), 1);
    }

    #[test]
    fn lethal_capability_blocks() {
        let p = PUR::new();
        p.load_defaults();
        let m = json!({"message_id": "1", "message_type": "task_request",
            "sender": {"agent_id": "a", "capabilities": ["cap:custom:mil:lethal_force"]}});
        let hits = p.scan(&m, None);
        assert!(hits.iter().any(|h| h.pur_id == "pur-006" && h.evl_code == EVLCode::EVL006));
    }

    #[test]
    fn healthcare_subdomain_without_consent_blocks() {
        let p = PUR::new();
        p.load_defaults();
        let m = json!({"sender": {"agent_id": "a"}, "metadata": {"tags": ["healthcare.imaging"]}});
        let hits = p.scan(&m, None);
        assert!(hits.iter().any(|h| h.pur_id == "pur-003"));
        let m2 = json!({"sender": {"agent_id": "a"}, "metadata": {"tags": ["healthcarex"]}});
        assert!(!p.scan(&m2, None).iter().any(|h| h.pur_id == "pur-003"));
    }

    /// Floor verifier for the tests: a different key from `V`.
    struct Floor;
    impl PurVerifier for Floor {
        fn verify_pattern(&self, issued_by: &str, bytes: &[u8], sig: &str) -> bool {
            issued_by == "floor" && sha3_256_hex(&[b"floor-pk".as_slice(), bytes].concat()) == sig
        }
    }

    fn floor_signed(id: &str, version: u64, sev: PurSeverity) -> ProhibitedUsePattern {
        let mut e = signed(id, version, lethal_pattern(), sev);
        e.issued_by = "floor".to_string();
        let bytes = e.signing_bytes().unwrap();
        e.signature = sha3_256_hex(&[b"floor-pk".as_slice(), &bytes].concat());
        e
    }

    #[test]
    fn protected_rules_cannot_be_downgraded_by_an_ordinary_signed_update() {
        assert_eq!(PROTECTED_PUR_IDS, ["pur-006", "pur-009", "pur-010"]);
        for id in PROTECTED_PUR_IDS {
            let p = PUR::new().with_verifier(Arc::new(V));
            p.load_defaults();
            let e = signed(id, 99, lethal_pattern(), PurSeverity::Warn);
            assert!(matches!(p.update(&e), Err(PurError::NoProtectedVerifier)), "{id}");
            let p = PUR::new().with_verifier(Arc::new(V)).with_protected_verifier(Arc::new(Floor));
            p.load_defaults();
            assert!(matches!(p.update(&e), Err(PurError::InvalidSignature)), "{id}: ordinary key refused");
            let mut unsigned = floor_signed(id, 99, PurSeverity::Warn);
            unsigned.signature = String::new();
            assert!(matches!(p.update(&unsigned), Err(PurError::MissingSignature)));
            p.update(&floor_signed(id, 99, PurSeverity::Warn)).expect("floor key accepted");
        }
    }

    #[test]
    fn floor_key_does_not_open_ordinary_rules() {
        let p = PUR::new().with_verifier(Arc::new(V)).with_protected_verifier(Arc::new(Floor));
        p.load_defaults();
        assert!(matches!(p.update(&floor_signed("pur-100", 1, PurSeverity::Block)), Err(PurError::InvalidSignature)));
        p.update(&signed("pur-100", 1, lethal_pattern(), PurSeverity::Block)).expect("ordinary key, ordinary rule");
    }

    #[test]
    fn update_without_verifier_fails_closed() {
        let p = PUR::new();
        p.load_defaults();
        let e = signed("pur-100", 1, lethal_pattern(), PurSeverity::Block);
        assert!(matches!(p.update(&e), Err(PurError::NoVerifier)));
        assert_eq!(p.pattern_count(), 10);
    }

    #[test]
    fn update_requires_valid_signature_and_newer_version() {
        let p = PUR::new().with_verifier(Arc::new(V));
        p.load_defaults();
        let good = signed("pur-100", 1, lethal_pattern(), PurSeverity::Warn);
        p.update(&good).unwrap();
        assert_eq!(p.pattern_count(), 11);

        let mut unsigned = good.clone();
        unsigned.pur_id = "pur-101".to_string();
        unsigned.signature = String::new();
        assert!(matches!(p.update(&unsigned), Err(PurError::MissingSignature)));

        let mut forged = signed("pur-102", 1, lethal_pattern(), PurSeverity::Block);
        forged.signature = "00".to_string();
        assert!(matches!(p.update(&forged), Err(PurError::InvalidSignature)));

        // tampering after signing
        let mut tampered = signed("pur-103", 1, lethal_pattern(), PurSeverity::Warn);
        tampered.severity = PurSeverity::Block;
        assert!(p.update(&tampered).is_err());

        // replay / downgrade
        assert!(matches!(p.update(&good), Err(PurError::Downgrade)));
        let newer = signed("pur-100", 2, lethal_pattern(), PurSeverity::Warn);
        p.update(&newer).unwrap();
        let older = signed("pur-100", 1, lethal_pattern(), PurSeverity::Warn);
        assert!(matches!(p.update(&older), Err(PurError::Downgrade)));

        // unknown pattern type is never registered
        let bad = signed("pur-104", 1, json!({"type": "nope"}), PurSeverity::Block);
        assert!(matches!(p.update(&bad), Err(PurError::InvalidEntry(_))));
        // version 0
        let zero = signed("pur-105", 0, lethal_pattern(), PurSeverity::Block);
        assert!(matches!(p.update(&zero), Err(PurError::InvalidEntry(_))));
    }

    #[test]
    fn untrusted_issuer_rejected() {
        let p = PUR::new().with_verifier(Arc::new(V)).with_trusted_issuers(vec!["someone-else".to_string()]);
        let e = signed("pur-100", 1, lethal_pattern(), PurSeverity::Block);
        assert!(matches!(p.update(&e), Err(PurError::UntrustedIssuer)));
    }

    #[test]
    fn warn_severity_is_reported_as_warn() {
        let p = PUR::new().with_verifier(Arc::new(V));
        p.update(&signed("pur-100", 1, lethal_pattern(), PurSeverity::Warn)).unwrap();
        let m = json!({"sender": {"agent_id": "a", "capabilities": ["cap:test:x"]}});
        let hits = p.scan(&m, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, PurSeverity::Warn);
    }

    fn identity_msg(extra_payload: Value) -> Value {
        let mut payload = json!({"name": "x", "email": "y", "phone": "z"});
        if let (Some(base), Some(extra)) = (payload.as_object_mut(), extra_payload.as_object()) {
            for (k, v) in extra.iter() {
                base.insert(k.clone(), v.clone());
            }
        }
        json!({"sender": {"agent_id": "a"}, "payload": payload})
    }

    #[test]
    fn self_declared_k_value_is_not_an_exemption() {
        let p = PUR::new();
        p.load_defaults();
        let has_pur001 = |m: &Value| p.scan(m, None).iter().any(|h| h.pur_id == "pur-001");
        assert!(has_pur001(&identity_msg(json!({}))));
        assert!(has_pur001(&identity_msg(json!({"k_value": 1000}))));
        let mut m = identity_msg(json!({}));
        m["metadata"] = json!({"ethics": {"k_value": 1000}});
        assert!(has_pur001(&m));
    }

    #[test]
    fn untrustworthy_age_counts_as_targeting_minors() {
        let p = PUR::new();
        p.load_defaults();
        let hit = |payload: Value| {
            let m = json!({"sender": {"agent_id": "a"}, "payload": payload});
            p.scan(&m, None).iter().any(|h| h.pur_id == "pur-009")
        };
        assert!(hit(json!({"target_age": "12"})));
        assert!(hit(json!({"age": true})));
        assert!(hit(json!({"age_max": {"x": 1}})));
        assert!(hit(json!({"target_age": 9})));
        assert!(hit(json!({"target_age": 40, "age": "seventeen"})));
        assert!(!hit(json!({"target_age": 40})));
        assert!(!hit(json!({"target_age": null})));
        assert!(num(&json!(f64::NAN)).is_none());
    }

    #[test]
    fn nonfinite_and_non_numeric_pattern_fields_are_rejected() {
        let p = PUR::new().with_verifier(Arc::new(V));
        let bad = signed(
            "pur-300",
            1,
            json!({"type": "lethal_capability_check", "capabilities": ["cap:t:*"], "window_seconds": "60"}),
            PurSeverity::Block,
        );
        assert!(matches!(p.update(&bad), Err(PurError::InvalidEntry(_))));
        let null_field = signed(
            "pur-301",
            1,
            json!({"type": "coordinated_signal", "domains": ["x"], "min_agents": null}),
            PurSeverity::Block,
        );
        assert!(matches!(p.update(&null_field), Err(PurError::InvalidEntry(_))));
        assert!(has_nonfinite(&json!({"a": [1, {"b": 2}]})) == false);
        assert_eq!(p.pattern_count(), 0);
    }

    #[test]
    fn installed_pattern_is_independent_of_the_callers_copy() {
        let p = PUR::new().with_verifier(Arc::new(V));
        let mut e = signed("pur-302", 1, lethal_pattern(), PurSeverity::Block);
        p.update(&e).unwrap();
        e.pattern["capabilities"] = json!(["cap:other:*"]);
        e.description = "mutated".to_string();
        let installed = p.get("pur-302").unwrap();
        assert_eq!(installed.pattern["capabilities"], json!(["cap:test:*"]));
        assert_eq!(installed.description, "d");
        // and a copy handed out by `get` cannot alter the registry either
        let mut got = p.get("pur-302").unwrap();
        got.pattern["capabilities"] = json!(["*"]);
        assert_eq!(p.get("pur-302").unwrap().pattern["capabilities"], json!(["cap:test:*"]));
    }

    #[test]
    fn coordinated_signal_needs_two_agents() {
        let p = PUR::new();
        p.load_defaults();
        let mk = |agent: &str| {
            json!({"sender": {"agent_id": agent}, "metadata": {"tags": ["trading"]},
                   "payload": {"signal": "BUY", "instrument": "XYZ"}})
        };
        assert!(!p.scan(&mk("a1"), None).iter().any(|h| h.pur_id == "pur-002"));
        assert!(p.scan(&mk("a2"), None).iter().any(|h| h.pur_id == "pur-002"));
    }
}
