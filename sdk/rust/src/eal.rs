//! Ethics Audit Log - append-only, SHA3-256 chained, signed log.
//!
//! Canonical serialisation and hash: `specs/CANONICAL.md`. Reference
//! implementation: `sdk/python/ocp/ethics/eal.py`.
//!
//! * `entry_hash` = SHA3-256 over the canonical JSON of ALL entry fields,
//!   including `signature`.
//! * `signature` covers the canonical JSON of every field except `signature`.
//! * `verify_chain` checks linkage, signatures (when a verifier is configured)
//!   and the head/length against an anchor.
use crate::constants::{format_timestamp, parse_timestamp, utc_now_timestamp};
use crate::evl::EVLResult;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha3::{Digest, Sha3_256};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use uuid::Uuid;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Errors from canonical serialisation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    #[error("floating point numbers are not permitted in canonical JSON")]
    Float,
}

/// Errors from the audit log.
#[derive(Debug, Error)]
pub enum EalError {
    #[error("canonical serialisation failed: {0}")]
    Canonical(#[from] CanonicalError),
    #[error("signing failed: {0}")]
    Sign(String),
    #[error("chain break at {id}: expected prev_hash {expected}, got {got}")]
    ChainBreak { id: String, expected: String, got: String },
    #[error("invalid or missing signature at {0}")]
    InvalidSignature(String),
    #[error("chain head mismatch: last entry altered or tail truncated")]
    HeadMismatch,
    #[error("chain truncated: {have} entries, anchor expects {want}")]
    Truncated { have: usize, want: usize },
    #[error("chain head does not match anchor (last entry altered)")]
    AnchorHeadMismatch,
    #[error("chain does not extend anchored head")]
    NotExtendingAnchor,
    #[error("invalid entry: {0}")]
    InvalidEntry(String),
    #[error("audit log lock poisoned")]
    Poisoned,
}

/// Signs the signing bytes of an entry. The result is an opaque string
/// (hex of Ed25519 in the reference SDK).
pub trait Signer: Send + Sync {
    fn sign(&self, message: &[u8]) -> Result<String, String>;
}

/// Verifies a signature over `message`.
pub trait Verifier: Send + Sync {
    fn verify(&self, message: &[u8], signature: &str) -> bool;
}

// ---------------------------------------------------------------------------
// Canonical serialisation
// ---------------------------------------------------------------------------

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                let units: &[u16] = c.encode_utf16(&mut buf);
                for u in units.iter() {
                    out.push_str(&format!("\\u{:04x}", *u));
                }
            }
        }
    }
    out.push('"');
}

fn write_value(v: &Value, prune: bool, out: &mut String) -> Result<(), CanonicalError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(CanonicalError::Float);
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(x, prune, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut items: Vec<(&String, &Value)> = m.iter().filter(|(_, x)| !(prune && x.is_null())).collect();
            // String ordering is by UTF-8 bytes == Unicode code point order.
            items.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
            out.push('{');
            for (i, (k, x)) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(x, prune, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Canonical JSON (specs/CANONICAL.md section 1): null object members removed,
/// sorted keys, no whitespace, ASCII-only output, floats rejected.
pub fn canonical_json(v: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_value(v, true, &mut out)?;
    Ok(out)
}

/// Same serialisation but keeps null object members. No longer used by `EVL::task_hash`
/// (which, like Python, hashes the pruned canonical form); kept for callers needing it.
pub fn canonical_json_keep_nulls(v: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_value(v, false, &mut out)?;
    Ok(out)
}

/// Lowercase hex SHA3-256 of raw bytes.
pub fn sha3_256_hex(data: &[u8]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in digest.iter() {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// `lowercase_hex(SHA3-256(utf8(canonical_json(v))))`.
pub fn canonical_hash(v: &Value) -> Result<String, CanonicalError> {
    Ok(sha3_256_hex(canonical_json(v)?.as_bytes()))
}

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------

/// A single entry in the Ethics Audit Log (fixed field set, snake_case).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EALEntry {
    pub eal_id: String,
    pub prev_hash: String,
    pub timestamp: String,
    pub message_id: String,
    pub message_type: String,
    pub sender: String,
    pub receiver: String,
    pub evl_checks_performed: Vec<String>,
    pub evl_result: String,
    pub evl_code: Option<String>,
    pub evl_reason: Option<String>,
    pub remediation_hint: Option<String>,
    pub warnings: Vec<String>,
    pub node_id: String,
    pub cascade_event: Option<Value>,
    pub sanctions_check: Option<Value>,
    pub power_dynamics_flag: bool,
    pub notification_required: bool,
    pub generation_count_observed: Option<i64>,
    pub signature: Option<String>,
}

impl EALEntry {
    /// Parse an entry from JSON; unknown fields are rejected, the timestamp is
    /// normalised to the canonical form when parseable, empty signature -> None.
    pub fn from_value(v: &Value) -> Result<EALEntry, EalError> {
        let mut e: EALEntry =
            serde_json::from_value(v.clone()).map_err(|err| EalError::InvalidEntry(err.to_string()))?;
        if let Some(dt) = parse_timestamp(&e.timestamp) {
            e.timestamp = format_timestamp(&dt);
        }
        if e.signature.as_deref() == Some("") {
            e.signature = None;
        }
        Ok(e)
    }

    /// All fields as JSON, `None` omitted (includes `signature` when set).
    pub fn to_value(&self) -> Value {
        let mut m: Map<String, Value> = Map::new();
        let s = |x: &String| Value::String(x.clone());
        m.insert("eal_id".to_string(), s(&self.eal_id));
        m.insert("prev_hash".to_string(), s(&self.prev_hash));
        m.insert("timestamp".to_string(), s(&self.timestamp));
        m.insert("message_id".to_string(), s(&self.message_id));
        m.insert("message_type".to_string(), s(&self.message_type));
        m.insert("sender".to_string(), s(&self.sender));
        m.insert("receiver".to_string(), s(&self.receiver));
        m.insert(
            "evl_checks_performed".to_string(),
            Value::Array(self.evl_checks_performed.iter().map(|c| Value::String(c.clone())).collect()),
        );
        m.insert("evl_result".to_string(), s(&self.evl_result));
        if let Some(c) = &self.evl_code {
            m.insert("evl_code".to_string(), s(c));
        }
        if let Some(c) = &self.evl_reason {
            m.insert("evl_reason".to_string(), s(c));
        }
        if let Some(c) = &self.remediation_hint {
            m.insert("remediation_hint".to_string(), s(c));
        }
        m.insert(
            "warnings".to_string(),
            Value::Array(self.warnings.iter().map(|c| Value::String(c.clone())).collect()),
        );
        m.insert("node_id".to_string(), s(&self.node_id));
        if let Some(c) = &self.cascade_event {
            if !c.is_null() {
                m.insert("cascade_event".to_string(), c.clone());
            }
        }
        if let Some(c) = &self.sanctions_check {
            if !c.is_null() {
                m.insert("sanctions_check".to_string(), c.clone());
            }
        }
        m.insert("power_dynamics_flag".to_string(), Value::Bool(self.power_dynamics_flag));
        m.insert("notification_required".to_string(), Value::Bool(self.notification_required));
        if let Some(n) = self.generation_count_observed {
            m.insert("generation_count_observed".to_string(), Value::from(n));
        }
        if let Some(sig) = &self.signature {
            if !sig.is_empty() {
                m.insert("signature".to_string(), s(sig));
            }
        }
        Value::Object(m)
    }

    pub fn canonical_json(&self) -> Result<String, CanonicalError> {
        canonical_json(&self.to_value())
    }

    /// Bytes covered by `signature`: canonical JSON without the signature field.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        let mut v = self.to_value();
        if let Value::Object(m) = &mut v {
            m.remove("signature");
        }
        Ok(canonical_json(&v)?.into_bytes())
    }

    /// Entry hash (chain link): SHA3-256 of the canonical JSON including the signature.
    pub fn compute_hash(&self) -> Result<String, CanonicalError> {
        canonical_hash(&self.to_value())
    }
}

/// Chain head hash and entry count; pin externally to detect truncation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub head: String,
    pub length: usize,
}

/// Optional extra fields callers may supply to `EAL::log`.
#[derive(Debug, Clone, Default)]
pub struct EalExtra {
    pub cascade_event: Option<Value>,
    pub sanctions_check: Option<Value>,
    pub power_dynamics_flag: bool,
    pub notification_required: bool,
    pub generation_count_observed: Option<i64>,
}

/// Verify linkage (and signatures when `verifier` is given) of a list of entries.
/// Returns the recomputed head hash.
pub fn verify_entries(entries: &[EALEntry], verifier: Option<&dyn Verifier>) -> Result<String, EalError> {
    let mut prev = GENESIS_HASH.to_string();
    for e in entries {
        if e.prev_hash != prev {
            return Err(EalError::ChainBreak {
                id: e.eal_id.clone(),
                expected: prev.chars().take(16).collect(),
                got: e.prev_hash.chars().take(16).collect(),
            });
        }
        if let Some(v) = verifier {
            let ok = match &e.signature {
                Some(sig) if !sig.is_empty() => {
                    let bytes = e.signing_bytes()?;
                    v.verify(&bytes, sig)
                }
                _ => false,
            };
            if !ok {
                return Err(EalError::InvalidSignature(e.eal_id.clone()));
            }
        }
        prev = e.compute_hash()?;
    }
    Ok(prev)
}

/// Compare a chain with an anchor (detects tail truncation and last-entry edits).
pub fn check_against_anchor(chain: &[EALEntry], anchor: &Anchor) -> Result<(), EalError> {
    let actual_head = match chain.last() {
        Some(e) => e.compute_hash()?,
        None => GENESIS_HASH.to_string(),
    };
    if chain.len() < anchor.length {
        return Err(EalError::Truncated { have: chain.len(), want: anchor.length });
    }
    if chain.len() == anchor.length && actual_head != anchor.head {
        return Err(EalError::AnchorHeadMismatch);
    }
    if chain.len() > anchor.length && chain[anchor.length].prev_hash != anchor.head {
        return Err(EalError::NotExtendingAnchor);
    }
    Ok(())
}

/// Full external verification: linkage, signatures (if `verifier`), anchor.
pub fn verify_entries_against(
    entries: &[EALEntry],
    verifier: Option<&dyn Verifier>,
    anchor: &Anchor,
) -> Result<(), EalError> {
    verify_entries(entries, verifier)?;
    check_against_anchor(entries, anchor)
}

struct EalState {
    chain: Vec<EALEntry>,
    last_hash: String,
    anchor: Anchor,
}

/// Ethics Audit Log - append-only, chained, signed. `log` is serialised by a mutex.
pub struct EAL {
    node_id: String,
    signer: Option<Arc<dyn Signer>>,
    verifier: Option<Arc<dyn Verifier>>,
    state: Mutex<EalState>,
}

impl EAL {
    pub fn new(node_id: &str) -> EAL {
        EAL {
            node_id: node_id.to_string(),
            signer: None,
            verifier: None,
            state: Mutex::new(EalState {
                chain: Vec::new(),
                last_hash: GENESIS_HASH.to_string(),
                anchor: Anchor { head: GENESIS_HASH.to_string(), length: 0 },
            }),
        }
    }

    pub fn with_signer(mut self, signer: Arc<dyn Signer>) -> EAL {
        self.signer = Some(signer);
        self
    }

    /// When set, `verify_chain` requires every entry to carry a valid signature.
    pub fn with_verifier(mut self, verifier: Arc<dyn Verifier>) -> EAL {
        self.verifier = Some(verifier);
        self
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, EalState>, EalError> {
        self.state.lock().map_err(|_| EalError::Poisoned)
    }

    /// Append an entry recording an EVL decision. Nothing changes on error.
    pub fn log(
        &self,
        message_id: &str,
        message_type: &str,
        sender: &str,
        receiver: &str,
        result: &EVLResult,
        extra: EalExtra,
    ) -> Result<EALEntry, EalError> {
        let mut st = self.lock()?;
        let mut entry = EALEntry {
            eal_id: format!("eal-{}", Uuid::new_v4()),
            prev_hash: st.last_hash.clone(),
            timestamp: utc_now_timestamp(),
            message_id: message_id.to_string(),
            message_type: message_type.to_string(),
            sender: sender.to_string(),
            receiver: receiver.to_string(),
            evl_checks_performed: result.checks_performed.clone(),
            evl_result: result.status.as_str().to_string(),
            evl_code: result.code.map(|c| c.as_str().to_string()),
            evl_reason: result.reason.clone(),
            remediation_hint: result.remediation.clone(),
            warnings: result.warnings.clone(),
            node_id: self.node_id.clone(),
            cascade_event: extra.cascade_event,
            sanctions_check: extra.sanctions_check,
            power_dynamics_flag: extra.power_dynamics_flag,
            notification_required: extra.notification_required,
            generation_count_observed: extra.generation_count_observed,
            signature: None,
        };
        if let Some(signer) = &self.signer {
            let bytes = entry.signing_bytes()?;
            let sig = signer.sign(&bytes).map_err(EalError::Sign)?;
            if sig.is_empty() {
                // A signer that "succeeds" with nothing must not silently produce an unsigned entry.
                return Err(EalError::Sign("signer returned an empty signature; entry not written".to_string()));
            }
            entry.signature = Some(sig);
        }
        let new_hash = entry.compute_hash()?; // also validates canonical types
        st.chain.push(entry.clone());
        st.last_hash = new_hash.clone();
        let length = st.chain.len();
        st.anchor = Anchor { head: new_hash, length };
        Ok(entry)
    }

    /// Current (head hash, length) - pin this externally.
    pub fn anchor(&self) -> Result<Anchor, EalError> {
        Ok(self.lock()?.anchor.clone())
    }

    /// Verify linkage, signatures (if a verifier is configured) and the head.
    /// `anchor` optionally overrides the tracked anchor with an externally pinned one.
    pub fn verify_chain(&self, anchor: Option<&Anchor>) -> Result<(), EalError> {
        let st = self.lock()?;
        let verifier: Option<&dyn Verifier> = self.verifier.as_ref().map(|v| &**v);
        let head = verify_entries(&st.chain, verifier)?;
        if head != st.last_hash {
            return Err(EalError::HeadMismatch);
        }
        let use_anchor: &Anchor = match anchor {
            Some(a) => a,
            None => &st.anchor,
        };
        check_against_anchor(&st.chain, use_anchor)
    }

    /// Copy of all entries in order.
    pub fn entries(&self) -> Result<Vec<EALEntry>, EalError> {
        Ok(self.lock()?.chain.clone())
    }

    /// Query (newest first). Returns copies.
    pub fn query(
        &self,
        sender: Option<&str>,
        receiver: Option<&str>,
        evl_result: Option<&str>,
        limit: usize,
        since: Option<&str>,
    ) -> Result<Vec<EALEntry>, EalError> {
        let mut results: Vec<EALEntry> = Vec::new();
        if limit == 0 {
            return Ok(results);
        }
        let st = self.lock()?;
        let since_dt = since.and_then(parse_timestamp);
        for entry in st.chain.iter().rev() {
            if let Some(s) = sender {
                if entry.sender != s {
                    continue;
                }
            }
            if let Some(r) = receiver {
                if entry.receiver != r {
                    continue;
                }
            }
            if let Some(r) = evl_result {
                if entry.evl_result != r {
                    continue;
                }
            }
            if let Some(since_raw) = since {
                let ts = parse_timestamp(&entry.timestamp);
                match (since_dt, ts) {
                    (Some(sd), Some(t)) => {
                        if t < sd {
                            break;
                        }
                    }
                    _ => {
                        if entry.timestamp.as_str() < since_raw {
                            break;
                        }
                    }
                }
            }
            results.push(entry.clone());
            if results.len() >= limit {
                break;
            }
        }
        Ok(results)
    }

    pub fn len(&self) -> usize {
        self.state.lock().map(|s| s.chain.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::EVLCode;
    use crate::evl::EVLStatus;
    use serde_json::json;

    struct K;
    impl Signer for K {
        fn sign(&self, m: &[u8]) -> Result<String, String> {
            Ok(sha3_256_hex(&[b"k".as_slice(), m].concat()))
        }
    }
    impl Verifier for K {
        fn verify(&self, m: &[u8], s: &str) -> bool {
            sha3_256_hex(&[b"k".as_slice(), m].concat()) == s
        }
    }

    fn pass() -> EVLResult {
        EVLResult {
            status: EVLStatus::Pass,
            checks_performed: vec!["prohibited_use_scan".to_string()],
            code: None,
            reason: None,
            remediation: None,
            warnings: vec![],
            timestamp: utc_now_timestamp(),
        }
    }

    fn reject() -> EVLResult {
        EVLResult {
            status: EVLStatus::Reject,
            checks_performed: vec![],
            code: Some(EVLCode::EVL007),
            reason: Some("r".to_string()),
            remediation: Some("h".to_string()),
            warnings: vec![],
            timestamp: utc_now_timestamp(),
        }
    }

    fn log_n(eal: &EAL, n: usize) {
        for i in 0..n {
            let r = if i % 2 == 0 { pass() } else { reject() };
            eal.log(&format!("m{}", i), "t", "a", "b", &r, EalExtra::default()).unwrap();
        }
    }

    #[test]
    fn genesis_is_64_zeros() {
        assert_eq!(GENESIS_HASH.len(), 64);
        assert!(GENESIS_HASH.chars().all(|c| c == '0'));
    }

    #[test]
    fn canonical_basic_rules() {
        let v = json!({"b": 1, "a": null, "c": [null, {"x": null, "y": "\u{e9}\u{1F600}/"}]});
        assert_eq!(
            canonical_json(&v).unwrap(),
            "{\"b\":1,\"c\":[null,{\"y\":\"\\u00e9\\ud83d\\ude00/\"}]}"
        );
        assert_eq!(canonical_json(&json!({"f": 1.5})), Err(CanonicalError::Float));
        assert_eq!(canonical_json(&json!({"f": 3.0})), Err(CanonicalError::Float));
    }

    #[test]
    fn chain_signed_and_verified() {
        let eal = EAL::new("n").with_signer(Arc::new(K)).with_verifier(Arc::new(K));
        log_n(&eal, 4);
        assert_eq!(eal.len(), 4);
        eal.verify_chain(None).unwrap();
    }

    #[test]
    fn tampering_is_detected() {
        let eal = EAL::new("n").with_signer(Arc::new(K)).with_verifier(Arc::new(K));
        log_n(&eal, 4);
        eal.state.lock().unwrap().chain[1].evl_reason = Some("edited".to_string());
        assert!(eal.verify_chain(None).is_err());
    }

    #[test]
    fn tail_truncation_is_detected_with_pinned_anchor() {
        let eal = EAL::new("n").with_signer(Arc::new(K)).with_verifier(Arc::new(K));
        log_n(&eal, 4);
        let pinned = eal.anchor().unwrap();
        // simulate an attacker truncating the in-memory chain and its bookkeeping
        {
            let mut st = eal.state.lock().unwrap();
            st.chain.truncate(2);
            let head = st.chain[1].compute_hash().unwrap();
            st.last_hash = head.clone();
            st.anchor = Anchor { head, length: 2 };
        }
        eal.verify_chain(None).unwrap(); // self-consistent
        assert!(matches!(eal.verify_chain(Some(&pinned)), Err(EalError::Truncated { .. })));
    }

    #[test]
    fn stripped_signature_is_detected() {
        let eal = EAL::new("n").with_signer(Arc::new(K)).with_verifier(Arc::new(K));
        log_n(&eal, 2);
        eal.state.lock().unwrap().chain[0].signature = None;
        assert!(eal.verify_chain(None).is_err());
    }

    #[test]
    fn unknown_entry_fields_rejected() {
        let v = json!({"eal_id": "x", "bogus": 1});
        assert!(EALEntry::from_value(&v).is_err());
    }
}
