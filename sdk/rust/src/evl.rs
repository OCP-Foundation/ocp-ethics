//! Ethics Validation Layer (EVL) - 6-step enforcement pipeline.
//!
//! Mirrors `sdk/python/ocp/ethics/evl.py`:
//!
//! 1. Prohibited use scan (PUR pattern matching)
//! 2. Consent token validation (regulated domains, dot-boundary prefix)
//! 3. Autonomy gate (verified, fresh, single-use human approval bound to BOTH `message_id`
//!    and `task_hash` for physical actuators)
//! 4. Bias disclosure check (advisory, or EVL-013 in strict mode)
//! 5. Synthetic content label check
//! 6. Cascade circuit breaker
//!
//! Design notes:
//! * Fail closed: internal errors yield a REJECT (EVL-015) which is logged to the EAL.
//!   Malformed messages are rejected (EVL-014) before any step runs.
//! * `checks_performed` lists only steps that actually ran.
//! * `pur`, consent manager and `eal` are mandatory ([`EVL::new`] returns an error otherwise).
//! * The mode selects enabled steps; a message's declared risk tier can only
//!   escalate it, and unknown tiers resolve to `full`.
//! * Collaborator callbacks (verifiers, classifier, cascade breaker, signers) run under
//!   `catch_unwind`: a panic becomes an EVL-015 REJECT, like the Python/Go SDKs (except
//!   the approval verifier, whose panic is an EVL-008 "signature invalid" deny). Internal
//!   mutexes recover from poisoning; the EAL's own lock reports `EalError::Poisoned`, which
//!   also yields EVL-015 (fail closed: no decision can pass if it cannot be logged).
//! * Plugins, bias validators and synthetic labelers of the Python SDK are not ported.
use crate::consent::{ConsentManager, ConsentValidator};
use crate::constants::{
    extract_capabilities, extract_domains, is_actuating_message_type, normalize_tag, parse_timestamp, physical_domains_in, py_str_list, raw,
    regulated_domains_in, str_of, strip_tag_ws, sub, truthy, utc_now_timestamp, EVLCode, RiskTier,
};
use crate::eal::{canonical_hash, canonical_json, CanonicalError, EalError, EalExtra, EAL};
use crate::pur::{PurSeverity, PUR};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};
use thiserror::Error;

pub const ALL_STEPS: [&str; 6] = [
    "prohibited_use_scan",
    "consent_verification",
    "autonomy_gate",
    "bias_check",
    "synthetic_content_check",
    "cascade_check",
];
pub const ALWAYS_ON: [&str; 2] = ["prohibited_use_scan", "consent_verification"];
pub const REQUIRED_APPROVAL_FIELDS: [&str; 4] = ["approver_id", "approved_at", "method", "signature"];
pub const DEFAULT_APPROVAL_MAX_AGE_SECONDS: f64 = 900.0;
pub const APPROVAL_CLOCK_SKEW_SECONDS: f64 = 60.0;
pub const DEFAULT_APPROVAL_REPLAY_CACHE_SIZE: usize = 10_000;
/// Members of a human approval covered by its signature (canonical JSON, all required strings).
pub const APPROVAL_SIGNED_FIELDS: [&str; 4] = ["message_id", "task_hash", "approver_id", "approved_at"];

const DEFAULT_APPROVAL_REMEDIATION: &str = "Add a valid human_approval record with MFA signature";

/// Errors from EVL construction or internal processing.
#[derive(Debug, Error)]
pub enum EvlError {
    #[error("EVL requires mandatory components: {0}")]
    MissingComponents(String),
    #[error("invalid EVL configuration: {0}")]
    InvalidConfig(String),
    #[error("audit log error: {0}")]
    Eal(#[from] EalError),
    #[error("canonical serialisation failed: {0}")]
    Canonical(#[from] CanonicalError),
    #[error("cascade breaker failed: {0}")]
    Cascade(String),
    #[error("invalid human approval: {0}")]
    InvalidApproval(String),
}

/// Pass or reject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EVLStatus {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "REJECT")]
    Reject,
}

impl EVLStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            EVLStatus::Pass => "PASS",
            EVLStatus::Reject => "REJECT",
        }
    }
}

/// Result of EVL validation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EVLResult {
    pub status: EVLStatus,
    pub checks_performed: Vec<String>,
    pub code: Option<EVLCode>,
    pub reason: Option<String>,
    pub remediation: Option<String>,
    pub warnings: Vec<String>,
    pub timestamp: String,
}

impl EVLResult {
    pub fn is_pass(&self) -> bool {
        self.status == EVLStatus::Pass
    }

    fn reject_with(
        checks: Vec<String>,
        code: EVLCode,
        reason: String,
        remediation: Option<String>,
        warnings: Vec<String>,
    ) -> EVLResult {
        EVLResult {
            status: EVLStatus::Reject,
            checks_performed: checks,
            code: Some(code),
            reason: Some(reason),
            remediation,
            warnings,
            timestamp: utc_now_timestamp(),
        }
    }

    pub fn to_value(&self) -> Value {
        let mut v = json!({
            "status": self.status.as_str(),
            "checks_performed": self.checks_performed.clone(),
            "timestamp": self.timestamp.clone(),
        });
        if let Value::Object(m) = &mut v {
            if let Some(c) = self.code {
                m.insert("code".to_string(), Value::String(c.as_str().to_string()));
            }
            if let Some(r) = &self.reason {
                m.insert("reason".to_string(), Value::String(r.clone()));
            }
            if let Some(r) = &self.remediation {
                m.insert("remediation".to_string(), Value::String(r.clone()));
            }
            if !self.warnings.is_empty() {
                m.insert("warnings".to_string(), json!(self.warnings.clone()));
            }
        }
        v
    }
}

// ---------------------------------------------------------------------------
// Extension points
// ---------------------------------------------------------------------------

/// Cascade circuit breaker (step 6).
pub trait CascadeBreaker: Send + Sync {
    fn record_propagation(&self, message_id: &str, sender: &str);
    /// `Ok(true)` if the breaker is triggered for the message; `Err` is an internal failure.
    fn check(&self, message_id: &str) -> Result<bool, String>;
}

/// Optional risk classifier; its tier can only escalate the declared tier.
pub trait RiskClassifier: Send + Sync {
    fn classify(&self, domains: &[String], capabilities: &[String]) -> Result<RiskTier, String>;
}

/// Verifies a human approval signature: `(signing_bytes, signature, approver_id)`.
pub trait ApprovalVerifier: Send + Sync {
    fn verify_approval(&self, signing_bytes: &[u8], signature: &str, approver_id: &str) -> bool;
}

// ---------------------------------------------------------------------------
// Modes
// ---------------------------------------------------------------------------

/// Preset of enabled steps. Steps 1 and 2 are always on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EVLMode {
    pub name: String,
    steps: [bool; 6],
}

impl EVLMode {
    pub fn minimal() -> EVLMode {
        EVLMode { name: "minimal".to_string(), steps: [true, true, false, false, false, false] }
    }

    pub fn standard() -> EVLMode {
        EVLMode { name: "standard".to_string(), steps: [true, true, true, true, false, false] }
    }

    pub fn full() -> EVLMode {
        EVLMode { name: "full".to_string(), steps: [true; 6] }
    }

    /// Resolve a mode name; unknown names are an error.
    pub fn from_name(name: &str) -> Result<EVLMode, EvlError> {
        match normalize_tag(name).as_str() {
            "minimal" => Ok(EVLMode::minimal()),
            "standard" => Ok(EVLMode::standard()),
            "full" => Ok(EVLMode::full()),
            other => Err(EvlError::InvalidConfig(format!(
                "unknown EVL mode {:?}; expected one of minimal, standard, full",
                other
            ))),
        }
    }

    /// HIGH/UNACCEPTABLE -> full, LIMITED -> standard, MINIMAL -> minimal; unknown tiers are
    /// treated as `high` (-> full).
    pub fn from_risk_tier(tier: &str) -> EVLMode {
        match RiskTier::parse_or_high(tier) {
            RiskTier::High | RiskTier::Unacceptable => EVLMode::full(),
            RiskTier::Limited => EVLMode::standard(),
            RiskTier::Minimal => EVLMode::minimal(),
        }
    }

    pub fn is_step_enabled(&self, step: &str) -> bool {
        if ALWAYS_ON.contains(&step) {
            return true;
        }
        match ALL_STEPS.iter().position(|s| *s == step) {
            Some(i) => self.steps[i],
            None => false,
        }
    }

    /// Union of enabled steps (escalates, never relaxes).
    pub fn merged_with(&self, other: &EVLMode) -> EVLMode {
        let mut steps = [false; 6];
        for (i, name) in ALL_STEPS.iter().enumerate() {
            steps[i] = self.is_step_enabled(name) || other.is_step_enabled(name);
        }
        EVLMode { name: format!("{}+{}", self.name, other.name), steps }
    }
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

fn is_list_of_str(v: &Value) -> bool {
    match v.as_array() {
        Some(a) => a.iter().all(|x| x.is_string()),
        None => false,
    }
}

fn non_null<'a>(parent: &'a Value, key: &str) -> Option<&'a Value> {
    parent.get(key).filter(|v| !v.is_null())
}

fn opt_obj_err(parent: &Value, key: &str, path: &str) -> Option<String> {
    match non_null(parent, key) {
        Some(v) if !v.is_object() => Some(format!("{} must be an object", path)),
        _ => None,
    }
}

fn nonempty_string(v: Option<&Value>) -> bool {
    match v.and_then(|x| x.as_str()) {
        Some(s) => !strip_tag_ws(s).is_empty(),
        None => false,
    }
}

/// Description of the first structural problem of a message, or `None` if it is well-formed.
pub fn validate_message_shape(m: &Value) -> Option<String> {
    if !m.is_object() {
        return Some("message must be an object".to_string());
    }
    for key in ["message_id", "message_type"].iter() {
        if !nonempty_string(m.get(*key)) {
            return Some(format!("{} must be a non-empty string", key));
        }
    }
    let sender = match m.get("sender") {
        Some(s) if s.is_object() => s,
        _ => return Some("sender must be an object".to_string()),
    };
    if !nonempty_string(sender.get("agent_id")) {
        return Some("sender.agent_id must be a non-empty string".to_string());
    }
    if let Some(c) = non_null(sender, "capabilities") {
        if !is_list_of_str(c) {
            return Some("sender.capabilities must be a list of strings".to_string());
        }
    }
    if let Some(e) = opt_obj_err(m, "receiver", "receiver") {
        return Some(e);
    }
    let receiver = sub(m, "receiver");
    if let Some(a) = non_null(receiver, "agent_id") {
        if !a.is_string() {
            return Some("receiver.agent_id must be a string".to_string());
        }
    }
    for key in ["payload", "metadata"].iter() {
        if let Some(e) = opt_obj_err(m, key, key) {
            return Some(e);
        }
    }
    let meta = sub(m, "metadata");
    for key in ["tags", "domains"].iter() {
        if let Some(v) = non_null(meta, key) {
            if !is_list_of_str(v) {
                return Some(format!("metadata.{} must be a list of strings", key));
            }
        }
    }
    if let Some(v) = non_null(meta, "domain") {
        if !v.is_string() {
            return Some("metadata.domain must be a string".to_string());
        }
    }
    if let Some(e) = opt_obj_err(meta, "ethics", "metadata.ethics") {
        return Some(e);
    }
    let ethics = sub(meta, "ethics");
    if let Some(v) = non_null(ethics, "risk_tier") {
        if !v.is_string() {
            return Some("metadata.ethics.risk_tier must be a string".to_string());
        }
    }
    if let Some(v) = non_null(ethics, "consent_tokens") {
        if !v.is_array() {
            return Some("metadata.ethics.consent_tokens must be a list".to_string());
        }
    }
    for key in ["human_approval", "synthetic_content"].iter() {
        let path = format!("metadata.ethics.{}", key);
        if let Some(e) = opt_obj_err(ethics, key, &path) {
            return Some(e);
        }
    }
    let payload = sub(m, "payload");
    if let Some(v) = non_null(payload, "knowledge_type") {
        if !v.is_string() {
            return Some("payload.knowledge_type must be a string".to_string());
        }
    }
    if let Some(v) = non_null(payload, "domain") {
        if !v.is_string() {
            return Some("payload.domain must be a string".to_string());
        }
    }
    for key in ["domains", "tags", "capabilities"].iter() {
        if let Some(v) = non_null(payload, key) {
            if !is_list_of_str(v) {
                return Some(format!("payload.{} must be a list of strings", key));
            }
        }
    }
    if let Some(e) = opt_obj_err(payload, "constraints", "payload.constraints") {
        return Some(e);
    }
    let constraints = sub(payload, "constraints");
    if let Some(v) = non_null(constraints, "required_capabilities") {
        if !is_list_of_str(v) {
            return Some("payload.constraints.required_capabilities must be a list of strings".to_string());
        }
    }
    if let Some(v) = non_null(constraints, "domains") {
        if !is_list_of_str(v) {
            return Some("payload.constraints.domains must be a list of strings".to_string());
        }
    }
    if let Some(e) = opt_obj_err(constraints, "ethics", "payload.constraints.ethics") {
        return Some(e);
    }
    None
}

fn safe_id(message: &Value, path: &[&str]) -> String {
    let mut cur: &Value = message;
    for p in path {
        if !cur.is_object() {
            return String::new();
        }
        cur = raw(cur, p);
    }
    str_of(cur)
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Run {
    checks: Vec<String>,
    warnings: Vec<String>,
}

struct Check {
    passed: bool,
    code: Option<EVLCode>,
    reason: Option<String>,
    remediation: Option<String>,
    is_warning: bool,
    warnings: Vec<String>,
}

impl Check {
    fn ok() -> Check {
        Check { passed: true, code: None, reason: None, remediation: None, is_warning: false, warnings: Vec::new() }
    }

    fn fail(code: EVLCode, reason: String, remediation: String) -> Check {
        Check {
            passed: false,
            code: Some(code),
            reason: Some(reason),
            remediation: Some(remediation),
            is_warning: false,
            warnings: Vec::new(),
        }
    }
}

/// Pre-digested view of a validated message.
struct Ctx<'a> {
    message: &'a Value,
    ethics: &'a Value,
    payload: &'a Value,
    msg_type: String,
    msg_id: String,
    sender: String,
    receiver: String,
    domains: BTreeSet<String>,
    capabilities: Vec<String>,
    risk_tier: RiskTier,
}

/// Consent validator bound to the message's subject and audience.
struct BoundValidator<'a> {
    mgr: &'a ConsentManager,
    subject: Option<String>,
    audience: Option<String>,
}

impl<'a> ConsentValidator for BoundValidator<'a> {
    fn validate_domain(&self, tokens: &[Value], domain: &str) -> bool {
        self.mgr.validate_for_domain(tokens, domain, self.subject.as_deref(), self.audience.as_deref())
    }
}

/// Ethics Validation Layer.
pub struct EVL {
    pur: Arc<PUR>,
    consent: Arc<ConsentManager>,
    eal: Arc<EAL>,
    cascade_breaker: Option<Arc<dyn CascadeBreaker>>,
    risk_classifier: Option<Arc<dyn RiskClassifier>>,
    approval_verifier: Option<Arc<dyn ApprovalVerifier>>,
    strict_bias: bool,
    mode: EVLMode,
    approval_max_age_seconds: f64,
    approval_replay_cache_size: usize,
    /// Signature -> expiry of already-accepted approvals (single use, bounded).
    approval_seen: Mutex<HashMap<String, DateTime<Utc>>>,
    /// Time source for approval freshness and replay-cache expiry (default `Utc::now`).
    clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
}

impl EVL {
    /// `pur`, `consent` and `eal` are mandatory: any `None` is an error (no silent no-op pipeline).
    ///
    /// Defaults: `full` mode (cascade step active only if a breaker is supplied), advisory bias,
    /// no approval verifier (human approvals are then rejected: fail closed).
    pub fn new(
        pur: Option<Arc<PUR>>,
        consent: Option<Arc<ConsentManager>>,
        eal: Option<Arc<EAL>>,
    ) -> Result<EVL, EvlError> {
        let mut missing: Vec<&str> = Vec::new();
        if pur.is_none() {
            missing.push("pur");
        }
        if consent.is_none() {
            missing.push("consent_mgr");
        }
        if eal.is_none() {
            missing.push("eal");
        }
        match (pur, consent, eal) {
            (Some(p), Some(c), Some(e)) => Ok(EVL {
                pur: p,
                consent: c,
                eal: e,
                cascade_breaker: None,
                risk_classifier: None,
                approval_verifier: None,
                strict_bias: false,
                mode: EVLMode::full(),
                approval_max_age_seconds: DEFAULT_APPROVAL_MAX_AGE_SECONDS,
                approval_replay_cache_size: DEFAULT_APPROVAL_REPLAY_CACHE_SIZE,
                approval_seen: Mutex::new(HashMap::new()),
                clock: Arc::new(Utc::now),
            }),
            _ => Err(EvlError::MissingComponents(missing.join(", "))),
        }
    }

    pub fn with_cascade_breaker(mut self, b: Arc<dyn CascadeBreaker>) -> EVL {
        self.cascade_breaker = Some(b);
        self
    }

    pub fn with_risk_classifier(mut self, c: Arc<dyn RiskClassifier>) -> EVL {
        self.risk_classifier = Some(c);
        self
    }

    pub fn with_approval_verifier(mut self, v: Arc<dyn ApprovalVerifier>) -> EVL {
        self.approval_verifier = Some(v);
        self
    }

    pub fn with_strict_bias(mut self, strict: bool) -> EVL {
        self.strict_bias = strict;
        self
    }

    pub fn with_approval_max_age_seconds(mut self, secs: f64) -> EVL {
        self.approval_max_age_seconds = secs;
        self
    }

    /// Replace the time source used by the autonomy gate (tests / deterministic replay).
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>) -> EVL {
        self.clock = clock;
        self
    }

    /// Capacity of the approval replay cache. When it is full of unexpired entries, new
    /// approvals are refused (fail closed) rather than evicting an entry that could be replayed.
    pub fn with_approval_replay_cache_size(mut self, n: usize) -> EVL {
        self.approval_replay_cache_size = n;
        self
    }

    /// Set an explicit mode. A mode enabling `cascade_check` requires a cascade breaker
    /// (call `with_cascade_breaker` first).
    pub fn with_mode(mut self, mode: EVLMode) -> Result<EVL, EvlError> {
        if mode.is_step_enabled("cascade_check") && self.cascade_breaker.is_none() {
            return Err(EvlError::InvalidConfig(
                "mode enables cascade_check but no cascade_breaker was supplied".to_string(),
            ));
        }
        self.mode = mode;
        Ok(self)
    }

    /// Run the pipeline. Always returns a result and logs the decision to the EAL.
    /// Bad input and internal errors become REJECT results (EVL-014 / EVL-015).
    pub fn validate(&self, message: &Value) -> EVLResult {
        let mut run = Run::default();
        // Collaborators (verifiers, classifier, breaker, signer) may panic: fail closed.
        let outcome = catch_unwind(AssertUnwindSafe(|| self.validate_inner(message, &mut run)));
        match outcome {
            Ok(Ok(r)) => r,
            Ok(Err(_)) | Err(_) => {
                let result = EVLResult::reject_with(
                    run.checks.clone(),
                    EVLCode::EVL015,
                    "Internal validation error".to_string(),
                    Some("Retry later or contact the node operator".to_string()),
                    run.warnings.clone(),
                );
                // best effort: the primary failure may itself have been the audit log
                let _ = catch_unwind(AssertUnwindSafe(|| self.log_to_eal(message, &result)));
                result
            }
        }
    }

    /// Task hash a human approval binds to:
    /// `SHA3-256(utf8(canonical_json({"message_type": ..., "payload": ...})))` as lowercase hex
    /// (canonical JSON of `specs/CANONICAL.md` section 1: null members pruned; a missing or
    /// falsy payload is `{}`).
    ///
    /// Fail closed on floats: canonical JSON cannot represent floating-point numbers, so a
    /// message whose payload contains one yields `Err(CanonicalError::Float)`. The autonomy gate
    /// then denies the approval with an explicit reason (such a task can never be bound; encode
    /// numbers as integers or strings). Same behaviour as the Python SDK (`ValueError`).
    pub fn task_hash(message: &Value) -> Result<String, CanonicalError> {
        let payload = match message.get("payload") {
            Some(p) if truthy(p) => p.clone(),
            _ => json!({}),
        };
        let message_type = message.get("message_type").cloned().unwrap_or(Value::Null);
        let doc = json!({"message_type": message_type, "payload": payload});
        canonical_hash(&doc)
    }

    /// Bytes a human approval signature must cover:
    /// `utf8(canonical_json({"approved_at", "approver_id", "message_id", "task_hash"}))`.
    /// All four members must be non-empty strings (else `EvlError::InvalidApproval`);
    /// `method`, `scope` and `signature` are NOT covered.
    pub fn approval_signing_bytes(approval: &Value) -> Result<Vec<u8>, EvlError> {
        let mut d = serde_json::Map::new();
        for k in APPROVAL_SIGNED_FIELDS.iter() {
            match approval.get(*k).and_then(|v| v.as_str()) {
                Some(v) if !v.is_empty() => {
                    d.insert((*k).to_string(), Value::String(v.to_string()));
                }
                _ => {
                    return Err(EvlError::InvalidApproval(format!(
                        "human_approval.{} is required (non-empty string) to compute signing bytes",
                        k
                    )))
                }
            }
        }
        Ok(canonical_json(&Value::Object(d))?.into_bytes())
    }

    /// Replay-cache key for an approval: lowercase hex SHA3-256 of its signing bytes.
    pub fn approval_replay_key(signing_bytes: &[u8]) -> String {
        crate::eal::sha3_256_hex(signing_bytes)
    }

    fn approval_seen(&self) -> MutexGuard<'_, HashMap<String, DateTime<Utc>>> {
        // poisoning only means another thread panicked while holding a plain map: recover
        self.approval_seen.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True if the signature was already accepted and has not yet expired from the cache.
    /// An entry is expired when `now >= expiry` (Python purges entries with `expiry <= now`).
    fn approval_replayed(&self, signature: &str, now: DateTime<Utc>) -> bool {
        let mut seen = self.approval_seen();
        seen.retain(|_, exp| *exp > now);
        seen.contains_key(signature)
    }

    /// Atomically record the signature as used. `Err(reason)` if already used or the cache is full.
    fn approval_consume(&self, signature: &str, now: DateTime<Utc>) -> Result<(), &'static str> {
        let mut seen = self.approval_seen();
        seen.retain(|_, exp| *exp > now); // drop entries with now >= expiry
        if seen.contains_key(signature) {
            return Err("human_approval already used (replay)");
        }
        if seen.len() >= self.approval_replay_cache_size {
            return Err("human_approval replay cache full; cannot accept new approvals");
        }
        let ttl = self.approval_max_age_seconds + APPROVAL_CLOCK_SKEW_SECONDS;
        let ttl = if ttl.is_finite() { ttl.max(0.0).min(1.0e9) } else { 1.0e9 };
        // microsecond precision like Python's timedelta(seconds=ttl): expiry = now + max_age + 60 s
        seen.insert(signature.to_string(), now + Duration::microseconds((ttl * 1.0e6).round() as i64));
        Ok(())
    }

    // ------------------------------------------------------------- pipeline

    fn effective_mode(&self, ethics: &Value) -> EVLMode {
        let mut mode = self.mode.clone();
        if let Some(declared) = non_null(ethics, "risk_tier") {
            let tier_mode = EVLMode::from_risk_tier(declared.as_str().unwrap_or(""));
            mode = mode.merged_with(&tier_mode);
        }
        mode
    }

    fn risk_tier(&self, ethics: &Value, domains: &BTreeSet<String>, caps: &[String]) -> RiskTier {
        let mut tier = match non_null(ethics, "risk_tier") {
            Some(d) => RiskTier::parse_or_high(d.as_str().unwrap_or("")), // unknown -> high
            None => RiskTier::Limited,
        };
        if let Some(rc) = &self.risk_classifier {
            let doms: Vec<String> = domains.iter().cloned().collect();
            match rc.classify(&doms, caps) {
                Ok(c) => {
                    if c.rank() > tier.rank() {
                        tier = c;
                    }
                }
                Err(_) => {
                    // classifier failure: assume at least high
                    if tier.rank() < RiskTier::High.rank() {
                        tier = RiskTier::High;
                    }
                }
            }
        }
        tier
    }

    fn validate_inner(&self, message: &Value, run: &mut Run) -> Result<EVLResult, EvlError> {
        if let Some(problem) = validate_message_shape(message) {
            let result = EVLResult::reject_with(
                Vec::new(),
                EVLCode::EVL014,
                format!("Malformed message: {}", problem),
                Some("Fix the message structure and resubmit".to_string()),
                Vec::new(),
            );
            self.log_to_eal(message, &result)?;
            return Ok(result);
        }

        let metadata = sub(message, "metadata");
        let ethics = sub(metadata, "ethics");
        let domains = extract_domains(message);
        let capabilities = extract_capabilities(message);
        let risk_tier = self.risk_tier(ethics, &domains, &capabilities);
        let ctx = Ctx {
            message,
            ethics,
            payload: sub(message, "payload"),
            msg_type: str_of(raw(message, "message_type")),
            msg_id: str_of(raw(message, "message_id")),
            sender: str_of(raw(sub(message, "sender"), "agent_id")),
            receiver: str_of(raw(sub(message, "receiver"), "agent_id")),
            domains,
            capabilities,
            risk_tier,
        };
        let mode = self.effective_mode(ethics);

        for name in ALL_STEPS.iter() {
            let mut active = mode.is_step_enabled(name);
            if *name == "cascade_check" && self.cascade_breaker.is_none() {
                active = false;
            }
            if !active {
                continue;
            }
            let check = match *name {
                "prohibited_use_scan" => self.step1_prohibited_use(&ctx),
                "consent_verification" => self.step2_consent(&ctx),
                "autonomy_gate" => self.step3_autonomy(&ctx),
                "bias_check" => self.step4_bias(&ctx),
                "synthetic_content_check" => self.step5_synthetic(&ctx),
                "cascade_check" => self.step6_cascade(&ctx)?,
                _ => Check::ok(),
            };
            run.checks.push((*name).to_string()); // recorded only after the step ran
            run.warnings.extend(check.warnings.iter().cloned());
            if check.is_warning {
                if let Some(r) = &check.reason {
                    if !r.is_empty() {
                        run.warnings.push(r.clone());
                    }
                }
            }
            if !check.passed && !check.is_warning {
                let result = EVLResult {
                    status: EVLStatus::Reject,
                    checks_performed: run.checks.clone(),
                    code: check.code,
                    reason: check.reason.clone(),
                    remediation: check.remediation.clone(),
                    warnings: run.warnings.clone(),
                    timestamp: utc_now_timestamp(),
                };
                self.log_to_eal(message, &result)?;
                return Ok(result);
            }
        }

        let result = EVLResult {
            status: EVLStatus::Pass,
            checks_performed: run.checks.clone(),
            code: None,
            reason: None,
            remediation: None,
            warnings: run.warnings.clone(),
            timestamp: utc_now_timestamp(),
        };
        self.log_to_eal(message, &result)?;
        Ok(result)
    }

    // ---------------------------------------------------------------- steps

    fn bound_validator<'a>(&'a self, ctx: &Ctx) -> BoundValidator<'a> {
        let subject = match ctx.ethics.get("consent_subject").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => Some(s.to_string()),
            _ => None,
        };
        let audience = if ctx.receiver.is_empty() { None } else { Some(ctx.receiver.clone()) };
        BoundValidator { mgr: &self.consent, subject, audience }
    }

    /// Step 1: match against the Prohibited Use Registry (all matches considered).
    fn step1_prohibited_use(&self, ctx: &Ctx) -> Check {
        let bound = self.bound_validator(ctx);
        let validator: &dyn ConsentValidator = &bound;
        let matches = self.pur.scan(ctx.message, Some(validator));
        let blocking: Vec<_> = matches.iter().filter(|m| m.severity != PurSeverity::Warn).collect();
        let warns: Vec<String> = matches
            .iter()
            .filter(|m| m.severity == PurSeverity::Warn)
            .map(|m| format!("PUR advisory {}: {}", m.pur_id, m.description))
            .collect();
        if let Some(first) = blocking.first() {
            let mut reason = first.description.clone();
            if blocking.len() > 1 {
                let rest: Vec<String> = blocking.iter().skip(1).map(|m| format!("{} {}", m.pur_id, m.category)).collect();
                reason.push_str(&format!(" (also: {})", rest.join("; ")));
            }
            let mut c = Check::fail(first.evl_code, reason, first.remediation.clone().unwrap_or_default());
            if first.remediation.is_none() {
                c.remediation = None;
            }
            c.warnings = warns;
            return c;
        }
        let mut c = Check::ok();
        c.warnings = warns;
        c
    }

    /// Step 2: validate consent tokens for regulated domains (dot-boundary prefix).
    fn step2_consent(&self, ctx: &Ctx) -> Check {
        let regulated = regulated_domains_in(&ctx.domains);
        if regulated.is_empty() {
            return Check::ok();
        }
        let sorted: Vec<String> = regulated.iter().cloned().collect();
        let tokens = match ctx.ethics.get("consent_tokens").and_then(|t| t.as_array()) {
            Some(t) if !t.is_empty() => t,
            _ => {
                return Check::fail(
                    EVLCode::EVL007,
                    format!("Missing consent token for regulated domains: {}", py_str_list(&sorted)),
                    "Attach valid consent token with matching scope".to_string(),
                )
            }
        };
        let bound = self.bound_validator(ctx);
        for domain in sorted.iter() {
            if !bound.validate_domain(tokens, domain) {
                return Check::fail(
                    EVLCode::EVL007,
                    format!("No valid consent token covers domain: {}", domain),
                    format!("Attach consent token with scope covering {}", domain),
                );
            }
        }
        Check::ok()
    }

    /// Step 3: HITL gate for task requests touching physical-actuator domains.
    ///
    /// Derived from the message's domains/capabilities, NOT from a sender-supplied flag: a
    /// `task_request` in a physical domain always needs a verified, fresh, single-use human approval
    /// bound to both this message's `message_id` and its `task_hash`.
    fn step3_autonomy(&self, ctx: &Ctx) -> Check {
        let constraints = sub(ctx.payload, "constraints");
        let task_ethics = sub(constraints, "ethics");
        let autonomous_flag = truthy(raw(task_ethics, "autonomous_execution"));
        if !is_actuating_message_type(&ctx.msg_type) && !autonomous_flag {
            return Check::ok();
        }
        let needs_hitl = physical_domains_in(&ctx.domains);
        if needs_hitl.is_empty() {
            return Check::ok();
        }
        let deny = |reason: &str, remediation: &str| -> Check {
            Check::fail(EVLCode::EVL008, reason.to_string(), remediation.to_string())
        };

        let approval = raw(ctx.ethics, "human_approval");
        if !truthy(approval) {
            let list: Vec<String> = needs_hitl.iter().cloned().collect();
            return deny(
                &format!("Task in physical domain {} requires human approval", py_str_list(&list)),
                DEFAULT_APPROVAL_REMEDIATION,
            );
        }
        let mut missing = false;
        for f in REQUIRED_APPROVAL_FIELDS.iter() {
            if !nonempty_string(approval.get(*f)) {
                missing = true;
            }
        }
        if missing {
            return deny(
                "human_approval record incomplete",
                &format!(
                    "Required non-empty fields: {}",
                    py_str_list(&REQUIRED_APPROVAL_FIELDS.iter().map(|s| (*s).to_string()).collect::<Vec<String>>())
                ),
            );
        }
        let approver_id = str_of(raw(approval, "approver_id"));
        let signature = str_of(raw(approval, "signature"));
        if approver_id == ctx.sender {
            return deny("human_approval approver must differ from the requesting agent", DEFAULT_APPROVAL_REMEDIATION);
        }

        // binding: BOTH message_id and task_hash are required and must match
        let bound_mid = approval.get("message_id").and_then(|v| v.as_str()).filter(|x| !x.is_empty());
        let bound_th = approval.get("task_hash").and_then(|v| v.as_str()).filter(|x| !x.is_empty());
        let (bound_mid, bound_th) = match (bound_mid, bound_th) {
            (Some(m), Some(t)) => (m, t),
            _ => {
                return deny("human_approval must carry both message_id and task_hash", DEFAULT_APPROVAL_REMEDIATION);
            }
        };
        if bound_mid != ctx.msg_id.as_str() {
            return deny("human_approval is bound to a different message", DEFAULT_APPROVAL_REMEDIATION);
        }
        let expected_hash = match EVL::task_hash(ctx.message) {
            Ok(h) => h,
            Err(_) => {
                return deny(
                    "task payload cannot be canonically hashed for approval binding",
                    "Encode numbers as integers or strings so the task can be bound",
                );
            }
        };
        if bound_th != expected_hash.as_str() {
            return deny("human_approval is bound to a different task", DEFAULT_APPROVAL_REMEDIATION);
        }

        // freshness
        let approved_at = match parse_timestamp(&str_of(raw(approval, "approved_at"))) {
            Some(t) => t,
            None => {
                return deny("human_approval.approved_at is not a valid timestamp", DEFAULT_APPROVAL_REMEDIATION)
            }
        };
        let now = (self.clock)();
        // microsecond resolution like Python's timedelta.total_seconds()
        let delta = now - approved_at;
        let age = match delta.num_microseconds() {
            Some(us) => us as f64 / 1.0e6,
            None => delta.num_milliseconds() as f64 / 1000.0,
        };
        // negated comparison: a NaN max age expires everything (fail closed)
        if !(age <= self.approval_max_age_seconds) {
            return deny("human_approval has expired", DEFAULT_APPROVAL_REMEDIATION);
        }
        if age < -APPROVAL_CLOCK_SKEW_SECONDS {
            return deny("human_approval.approved_at is in the future", DEFAULT_APPROVAL_REMEDIATION);
        }
        // Replay key: SHA3-256 of the signed bytes, NOT the signature string (encodings of the
        // same signature, e.g. upper-case or padded hex, must not bypass single use).
        let signing_bytes = match EVL::approval_signing_bytes(approval) {
            Ok(b) => b,
            Err(_) => return deny("human_approval signature invalid", DEFAULT_APPROVAL_REMEDIATION),
        };
        let replay_key = EVL::approval_replay_key(&signing_bytes);
        if self.approval_replayed(&replay_key, now) {
            return deny("human_approval already used (replay)", DEFAULT_APPROVAL_REMEDIATION);
        }

        // signature (fail closed without a verifier)
        match &self.approval_verifier {
            Some(v) => {
                // a panicking verifier is an invalid approval (EVL-008), like Python/TS/Go
                let ok = catch_unwind(AssertUnwindSafe(|| v.verify_approval(&signing_bytes, &signature, &approver_id)))
                    .unwrap_or(false);
                if !ok {
                    return deny("human_approval signature invalid", DEFAULT_APPROVAL_REMEDIATION);
                }
            }
            None => {
                return deny(
                    "no approval verifier configured; cannot verify human_approval",
                    "Configure EVL::with_approval_verifier",
                )
            }
        }
        // single use: record only after the signature verified (unverified strings cannot fill the cache)
        if let Err(reason) = self.approval_consume(&replay_key, now) {
            return deny(reason, "Obtain a fresh human approval for this message");
        }
        Check::ok()
    }

    /// Step 4: bias disclosure check (advisory or strict).
    fn step4_bias(&self, ctx: &Ctx) -> Check {
        let knowledge_type = ctx.payload.get("knowledge_type").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(knowledge_type, "insight" | "embedding" | "model_delta") {
            return Check::ok();
        }
        let is_high_risk = matches!(ctx.risk_tier, RiskTier::High | RiskTier::Unacceptable);
        let has_disclosure = match raw(ctx.ethics, "bias_disclosure").as_object() {
            Some(m) => !m.is_empty(),
            None => false,
        };
        if !has_disclosure && is_high_risk {
            if self.strict_bias {
                return Check::fail(
                    EVLCode::EVL013,
                    "Missing bias_disclosure on high-risk knowledge payload".to_string(),
                    "Add bias_disclosure with known_biases, mitigation, residual_risk".to_string(),
                );
            }
            let mut c = Check::ok();
            c.is_warning = true;
            c.reason = Some("Advisory: bias_disclosure missing on high-risk payload".to_string());
            return c;
        }
        Check::ok()
    }

    /// Step 5: verify synthetic content labelling.
    fn step5_synthetic(&self, ctx: &Ctx) -> Check {
        let is_synthetic = ctx.payload.get("is_synthetic").and_then(|v| v.as_bool()) == Some(true);
        let knowledge_type = ctx.payload.get("knowledge_type").and_then(|v| v.as_str()).unwrap_or("");
        let generated = matches!(
            knowledge_type,
            "generated_text" | "generated_image" | "generated_audio" | "generated_video"
        );
        if !is_synthetic && !generated {
            return Check::ok();
        }
        let label = raw(ctx.ethics, "synthetic_content");
        if !truthy(label) {
            return Check::fail(
                EVLCode::EVL011,
                "Synthetic content detected without synthetic_content label".to_string(),
                "Add synthetic_content metadata with generation_method and generating_agent".to_string(),
            );
        }
        // alphabetical, as Python's sorted()
        let required = ["generated_at", "generating_agent", "generation_method", "is_synthetic"];
        let missing: Vec<String> =
            required.iter().filter(|k| label.get(**k).is_none()).map(|k| (*k).to_string()).collect();
        if !missing.is_empty() {
            return Check::fail(
                EVLCode::EVL011,
                format!("Incomplete synthetic_content label, missing: {}", py_str_list(&missing)),
                "Complete all required fields".to_string(),
            );
        }
        if label.get("is_synthetic").and_then(|v| v.as_bool()) != Some(true) {
            return Check::fail(
                EVLCode::EVL011,
                "synthetic_content label does not declare is_synthetic=true".to_string(),
                "Label generated content as synthetic".to_string(),
            );
        }
        Check::ok()
    }

    /// Step 6: record this propagation, then check the cascade circuit breaker.
    fn step6_cascade(&self, ctx: &Ctx) -> Result<Check, EvlError> {
        let cb = match &self.cascade_breaker {
            Some(c) => c,
            None => return Ok(Check::ok()),
        };
        if !ctx.msg_id.is_empty() && !ctx.sender.is_empty() {
            cb.record_propagation(&ctx.msg_id, &ctx.sender);
        }
        let triggered = cb.check(&ctx.msg_id).map_err(EvlError::Cascade)?;
        if triggered {
            return Ok(Check::fail(
                EVLCode::EVL012,
                format!("Cascade circuit breaker triggered for {}", ctx.msg_id),
                "Wait for cascade pause period or originator confirmation".to_string(),
            ));
        }
        Ok(Check::ok())
    }

    fn log_to_eal(&self, message: &Value, result: &EVLResult) -> Result<(), EvlError> {
        self.eal.log(
            &safe_id(message, &["message_id"]),
            &safe_id(message, &["message_type"]),
            &safe_id(message, &["sender", "agent_id"]),
            &safe_id(message, &["receiver", "agent_id"]),
            result,
            EalExtra::default(),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Value {
        json!({"message_id": "m", "message_type": "knowledge_share", "sender": {"agent_id": "a"}})
    }

    #[test]
    fn new_requires_components() {
        assert!(matches!(EVL::new(None, None, None), Err(EvlError::MissingComponents(_))));
        let pur = Some(Arc::new(PUR::new()));
        let eal = Some(Arc::new(EAL::new("n")));
        assert!(EVL::new(pur.clone(), None, eal.clone()).is_err());
        assert!(EVL::new(None, Some(Arc::new(ConsentManager::new(None))), eal.clone()).is_err());
        assert!(EVL::new(pur, Some(Arc::new(ConsentManager::new(None))), None).is_err());
    }

    #[test]
    fn explicit_cascade_mode_needs_breaker() {
        let evl = EVL::new(
            Some(Arc::new(PUR::new())),
            Some(Arc::new(ConsentManager::new(None))),
            Some(Arc::new(EAL::new("n"))),
        )
        .unwrap();
        assert!(evl.with_mode(EVLMode::full()).is_err());
    }

    #[test]
    fn shape_validation() {
        assert!(validate_message_shape(&good()).is_none());
        assert!(validate_message_shape(&json!([])).is_some());
        assert!(validate_message_shape(&json!({"message_id": "", "message_type": "t"})).is_some());
        let mut m = good();
        m["metadata"] = json!({"tags": "healthcare"});
        assert_eq!(validate_message_shape(&m).unwrap(), "metadata.tags must be a list of strings");
        let mut m2 = good();
        m2["sender"] = json!("a");
        assert!(validate_message_shape(&m2).is_some());
        let mut m3 = good();
        m3["payload"] = json!({"capabilities": [1]});
        assert!(validate_message_shape(&m3).is_some());
    }

    #[test]
    fn modes() {
        assert!(EVLMode::minimal().is_step_enabled("prohibited_use_scan"));
        assert!(!EVLMode::minimal().is_step_enabled("autonomy_gate"));
        assert!(EVLMode::from_risk_tier("garbage").is_step_enabled("cascade_check"));
        assert!(!EVLMode::from_risk_tier("minimal").is_step_enabled("bias_check"));
        assert!(EVLMode::minimal().merged_with(&EVLMode::standard()).is_step_enabled("bias_check"));
        assert!(EVLMode::from_name("nope").is_err());
    }

    #[test]
    fn task_hash_is_stable_and_binds_payload() {
        let a = json!({"message_type": "task_request", "payload": {"x": 1}});
        let b = json!({"message_type": "task_request", "payload": {"x": 2}});
        assert_eq!(EVL::task_hash(&a).unwrap(), EVL::task_hash(&a).unwrap());
        assert_ne!(EVL::task_hash(&a).unwrap(), EVL::task_hash(&b).unwrap());
    }

    #[test]
    fn task_hash_uses_canonical_json_and_fails_closed_on_floats() {
        // null members are pruned (specs/CANONICAL.md), a missing/falsy payload is {}
        let with_null = json!({"message_type": "t", "payload": {"x": 1, "y": null}});
        let without = json!({"message_type": "t", "payload": {"x": 1}});
        assert_eq!(EVL::task_hash(&with_null).unwrap(), EVL::task_hash(&without).unwrap());
        let no_payload = json!({"message_type": "t"});
        let empty_payload = json!({"message_type": "t", "payload": {}});
        let null_payload = json!({"message_type": "t", "payload": null});
        assert_eq!(EVL::task_hash(&no_payload).unwrap(), EVL::task_hash(&empty_payload).unwrap());
        assert_eq!(EVL::task_hash(&null_payload).unwrap(), EVL::task_hash(&empty_payload).unwrap());
        assert_eq!(EVL::task_hash(&no_payload).unwrap().len(), 64);
        // floats are not representable: explicit error, never a silent hash
        let floaty = json!({"message_type": "t", "payload": {"x": 1.5}});
        assert_eq!(EVL::task_hash(&floaty), Err(CanonicalError::Float));
        let nested = json!({"message_type": "t", "payload": {"a": [{"b": 2.0}]}});
        assert_eq!(EVL::task_hash(&nested), Err(CanonicalError::Float));
    }

    #[test]
    fn approval_signing_bytes_require_all_four_fields() {
        let a = json!({
            "message_id": "m", "task_hash": "h", "approver_id": "u", "approved_at": "t",
            "method": "mfa", "signature": "s"
        });
        let bytes = EVL::approval_signing_bytes(&a).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "{\"approved_at\":\"t\",\"approver_id\":\"u\",\"message_id\":\"m\",\"task_hash\":\"h\"}"
        );
        for k in APPROVAL_SIGNED_FIELDS.iter() {
            let mut b = a.clone();
            b.as_object_mut().unwrap().remove(*k);
            assert!(matches!(EVL::approval_signing_bytes(&b), Err(EvlError::InvalidApproval(_))));
            let mut c = a.clone();
            c[*k] = json!("");
            assert!(EVL::approval_signing_bytes(&c).is_err());
            let mut d = a.clone();
            d[*k] = json!(5);
            assert!(EVL::approval_signing_bytes(&d).is_err());
        }
    }

    #[test]
    fn unknown_or_oddly_padded_tiers_resolve_to_full() {
        assert!(EVLMode::from_risk_tier("\u{a0}minimal").is_step_enabled("cascade_check"));
        assert!(!EVLMode::from_risk_tier("\u{b}minimal\u{c}").is_step_enabled("bias_check"));
        assert!(EVLMode::from_name("\u{b}Standard\u{c}").is_ok());
        assert!(EVLMode::from_name("\u{a0}standard").is_err());
    }

    #[test]
    fn replay_cache_expires_and_is_bounded() {
        let evl = EVL::new(
            Some(Arc::new(PUR::new())),
            Some(Arc::new(ConsentManager::new(None))),
            Some(Arc::new(EAL::new("n"))),
        )
        .unwrap()
        .with_approval_replay_cache_size(2);
        let now = Utc::now();
        assert!(!evl.approval_replayed("s1", now));
        assert!(evl.approval_consume("s1", now).is_ok());
        assert!(evl.approval_replayed("s1", now));
        assert!(evl.approval_consume("s1", now).is_err());
        assert!(evl.approval_consume("s2", now).is_ok());
        assert!(evl.approval_consume("s3", now).is_err()); // full: refused, nothing evicted
        assert!(evl.approval_replayed("s1", now));
        // entries expire after max-age + skew, which frees capacity
        let later = now + Duration::seconds(1000);
        assert!(!evl.approval_replayed("s1", later));
        assert!(evl.approval_consume("s3", later).is_ok());
    }

    #[test]
    fn replay_cache_expiry_boundary_is_now_ge_expiry() {
        let evl = EVL::new(
            Some(Arc::new(PUR::new())),
            Some(Arc::new(ConsentManager::new(None))),
            Some(Arc::new(EAL::new("n"))),
        )
        .unwrap()
        .with_approval_replay_cache_size(1);
        let t0 = Utc::now();
        assert!(evl.approval_consume("a", t0).is_ok());
        // expiry = now + max age (900 s) + 60 s
        let exp = t0 + Duration::seconds(960);
        assert_eq!(*evl.approval_seen().get("a").unwrap(), exp);
        let just_before = exp - Duration::nanoseconds(1);
        assert!(evl.approval_replayed("a", just_before)); // still live
        assert_eq!(evl.approval_consume("b", just_before), Err("human_approval replay cache full; cannot accept new approvals"));
        assert_eq!(evl.approval_consume("a", just_before), Err("human_approval already used (replay)"));
        // expired exactly at now == expiry
        assert!(!evl.approval_replayed("a", exp));
        assert!(evl.approval_consume("b", exp).is_ok());
    }

    #[test]
    fn replay_cache_expiry_keeps_fractional_max_age() {
        let evl = EVL::new(
            Some(Arc::new(PUR::new())),
            Some(Arc::new(ConsentManager::new(None))),
            Some(Arc::new(EAL::new("n"))),
        )
        .unwrap()
        .with_approval_max_age_seconds(0.5);
        let t0 = Utc::now();
        assert!(evl.approval_consume("a", t0).is_ok());
        assert_eq!(*evl.approval_seen().get("a").unwrap(), t0 + Duration::milliseconds(60_500));
    }

    #[test]
    fn poisoned_replay_cache_is_recovered() {
        let evl = Arc::new(
            EVL::new(
                Some(Arc::new(PUR::new())),
                Some(Arc::new(ConsentManager::new(None))),
                Some(Arc::new(EAL::new("n"))),
            )
            .unwrap(),
        );
        let e2 = Arc::clone(&evl);
        let joined = std::thread::spawn(move || {
            let _guard = e2.approval_seen.lock().unwrap();
            panic!("poison the cache");
        })
        .join();
        assert!(joined.is_err());
        assert!(evl.approval_seen.is_poisoned());
        let now = Utc::now();
        assert!(evl.approval_consume("p1", now).is_ok());
        assert!(evl.approval_replayed("p1", now));
    }
}
