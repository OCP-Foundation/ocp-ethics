//! Consent token subsystem - issue, validate, revoke.
//!
//! Security properties (mirrors `sdk/python/ocp/ethics/consent.py`):
//! * Fail closed: without a [`ConsentVerifier`] no token validates.
//! * Required fields: token_id, scope, basis, issuer, issued_at, expires_at, signature.
//! * Scope coverage is `domain == scope` or `domain` starts with `scope + "."`;
//!   an empty scope covers nothing.
//! * Tokens may be bound to a subject and/or audience; the binding is part of the
//!   signed content. A token that carries an audience/subject is rejected unless the caller
//!   supplies an equal expected value (missing or different => reject). An unbound token (no
//!   audience/subject) is valid for any caller, including callers that supply an expected
//!   value. Consequently the plain `ConsentValidator for ConsentManager` impl (no expected
//!   values) only accepts unbound tokens.
//! * Revocation is by token id AND by content hash of the signed content.
use crate::constants::{domain_matches, normalize_tag, parse_timestamp, strip_tag_ws, utc_now_timestamp, ConsentBasis};
use crate::eal::{canonical_json, sha3_256_hex, CanonicalError, Signer};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use thiserror::Error;
use uuid::Uuid;

const STR_FIELDS: [&str; 8] = [
    "token_id",
    "scope",
    "basis",
    "reference",
    "issued_at",
    "expires_at",
    "issuer",
    "signature",
];
const OPT_STR_FIELDS: [&str; 5] = ["anonymization_method", "geographic_scope", "revocation_endpoint", "subject", "audience"];
const REQUIRED_NONEMPTY: [&str; 7] = ["token_id", "scope", "basis", "issued_at", "expires_at", "issuer", "signature"];
const CLOCK_SKEW_SECONDS: i64 = 60;

#[derive(Debug, Error)]
pub enum ConsentError {
    #[error("invalid consent token: {0}")]
    Invalid(String),
    #[error("canonical serialisation failed: {0}")]
    Canonical(#[from] CanonicalError),
    #[error("signing failed: {0}")]
    Sign(String),
}

/// Verifies a token's signature (over `token.signing_bytes()`) against its issuer's key.
pub trait ConsentVerifier: Send + Sync {
    fn verify_token(&self, token: &ConsentToken) -> bool;
}

/// External revocation lookup.
pub trait RevocationChecker: Send + Sync {
    fn is_revoked(&self, token: &ConsentToken) -> bool;
}

/// Anything that can say whether some token in a list covers a domain.
/// Used by the PUR consent-dependent patterns.
pub trait ConsentValidator: Send + Sync {
    fn validate_domain(&self, tokens: &[Value], domain: &str) -> bool;
}

/// A cryptographically signed consent artifact.
#[derive(Debug, Clone, PartialEq)]
pub struct ConsentToken {
    pub token_id: String,
    pub scope: String,
    pub basis: String,
    pub reference: String,
    pub issued_at: String,
    pub expires_at: String,
    pub issuer: String,
    pub subject_count: Option<i64>,
    pub anonymization_method: Option<String>,
    pub k_value: Option<i64>,
    pub geographic_scope: Option<String>,
    pub revocable: bool,
    pub revocation_endpoint: Option<String>,
    pub signature: String,
    pub subject: Option<String>,
    pub audience: Option<String>,
}

fn nonempty_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    match obj.get(key).and_then(|v| v.as_str()) {
        Some(s) if !strip_tag_ws(s).is_empty() => Some(s.to_string()),
        _ => None,
    }
}

fn opt_int(obj: &Map<String, Value>, key: &str) -> Result<Option<i64>, ConsentError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_i64() {
            Some(i) => Ok(Some(i)),
            None => Err(ConsentError::Invalid(format!("token field '{}' must be an integer", key))),
        },
    }
}

fn opt_string(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

/// Audience/subject binding check, exactly Python's
/// `if token.audience and audience != token.audience: reject`.
/// `token_value` is what the token carries (absent or empty = unbound), `expected` what the
/// caller supplies. A bound token is valid only if the caller supplies an equal value; an
/// unbound token is valid for any caller, including callers that supply an expected value.
fn binding_ok(token_value: Option<&str>, expected: Option<&str>) -> bool {
    match token_value {
        Some(t) if !t.is_empty() => expected == Some(t),
        _ => true,
    }
}

impl ConsentToken {
    /// New unsigned token with a fresh id and `issued_at = now`.
    pub fn new(scope: &str, basis: ConsentBasis, reference: &str, expires_at: &str, issuer: &str) -> ConsentToken {
        ConsentToken {
            token_id: format!("ct-{}", Uuid::new_v4()),
            scope: scope.to_string(),
            basis: basis.as_str().to_string(),
            reference: reference.to_string(),
            issued_at: utc_now_timestamp(),
            expires_at: expires_at.to_string(),
            issuer: issuer.to_string(),
            subject_count: None,
            anonymization_method: None,
            k_value: None,
            geographic_scope: None,
            revocable: true,
            revocation_endpoint: None,
            signature: String::new(),
            subject: None,
            audience: None,
        }
    }

    /// Strictly parse a token object. Errors on any structural problem.
    pub fn from_value(d: &Value) -> Result<ConsentToken, ConsentError> {
        let obj = d
            .as_object()
            .ok_or_else(|| ConsentError::Invalid("token must be an object".to_string()))?;
        for name in REQUIRED_NONEMPTY.iter() {
            if nonempty_str(obj, name).is_none() {
                return Err(ConsentError::Invalid(format!("token field '{}' missing or empty", name)));
            }
        }
        for name in STR_FIELDS.iter() {
            if let Some(v) = obj.get(*name) {
                if !v.is_string() {
                    return Err(ConsentError::Invalid(format!("token field '{}' must be a string", name)));
                }
            }
        }
        for name in OPT_STR_FIELDS.iter() {
            if let Some(v) = obj.get(*name) {
                if !v.is_null() && !v.is_string() {
                    return Err(ConsentError::Invalid(format!("token field '{}' must be a string", name)));
                }
            }
        }
        let subject_count = opt_int(obj, "subject_count")?;
        let k_value = opt_int(obj, "k_value")?;
        let revocable = match obj.get("revocable") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(ConsentError::Invalid("token field 'revocable' must be a boolean".to_string())),
        };
        Ok(ConsentToken {
            token_id: opt_string(obj, "token_id").unwrap_or_default(),
            scope: opt_string(obj, "scope").unwrap_or_default(),
            basis: opt_string(obj, "basis").unwrap_or_default(),
            reference: opt_string(obj, "reference").unwrap_or_default(),
            issued_at: opt_string(obj, "issued_at").unwrap_or_default(),
            expires_at: opt_string(obj, "expires_at").unwrap_or_default(),
            issuer: opt_string(obj, "issuer").unwrap_or_default(),
            subject_count,
            anonymization_method: opt_string(obj, "anonymization_method"),
            k_value,
            geographic_scope: opt_string(obj, "geographic_scope"),
            revocable,
            revocation_endpoint: opt_string(obj, "revocation_endpoint"),
            signature: opt_string(obj, "signature").unwrap_or_default(),
            subject: opt_string(obj, "subject"),
            audience: opt_string(obj, "audience"),
        })
    }

    pub fn expiry(&self) -> Option<DateTime<Utc>> {
        parse_timestamp(&self.expires_at)
    }

    /// True if expired, missing or malformed (fail closed).
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        match self.expiry() {
            None => true,
            Some(exp) => now >= exp,
        }
    }

    /// True if `issued_at` is malformed or more than the clock skew in the future.
    pub fn issued_in_future(&self, now: DateTime<Utc>) -> bool {
        match parse_timestamp(&self.issued_at) {
            None => true,
            Some(iss) => (iss - now) > chrono::Duration::seconds(CLOCK_SKEW_SECONDS), // sub-second precision
        }
    }

    /// Scope covers `domain` iff `domain == scope` or `domain` is a dotted child. Empty never matches.
    pub fn covers_domain(&self, domain: &str) -> bool {
        domain_matches(domain, &self.scope)
    }

    /// Serialised form (optional fields omitted when absent or empty).
    pub fn to_value(&self) -> Value {
        let mut m: Map<String, Value> = Map::new();
        m.insert("token_id".to_string(), Value::String(self.token_id.clone()));
        m.insert("scope".to_string(), Value::String(self.scope.clone()));
        m.insert("basis".to_string(), Value::String(self.basis.clone()));
        m.insert("reference".to_string(), Value::String(self.reference.clone()));
        m.insert("issued_at".to_string(), Value::String(self.issued_at.clone()));
        m.insert("expires_at".to_string(), Value::String(self.expires_at.clone()));
        m.insert("issuer".to_string(), Value::String(self.issuer.clone()));
        m.insert("revocable".to_string(), Value::Bool(self.revocable));
        m.insert("signature".to_string(), Value::String(self.signature.clone()));
        if let Some(n) = self.subject_count {
            m.insert("subject_count".to_string(), Value::from(n));
        }
        if let Some(n) = self.k_value {
            m.insert("k_value".to_string(), Value::from(n));
        }
        let opts: [(&str, &Option<String>); 5] = [
            ("anonymization_method", &self.anonymization_method),
            ("geographic_scope", &self.geographic_scope),
            ("revocation_endpoint", &self.revocation_endpoint),
            ("subject", &self.subject),
            ("audience", &self.audience),
        ];
        for (name, val) in opts.iter() {
            if let Some(s) = val {
                if !s.is_empty() {
                    m.insert((*name).to_string(), Value::String(s.clone()));
                }
            }
        }
        Value::Object(m)
    }

    /// Canonical bytes covered by the signature (everything but `signature`).
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        let mut v = self.to_value();
        if let Value::Object(m) = &mut v {
            m.remove("signature");
        }
        Ok(canonical_json(&v)?.into_bytes())
    }

    /// SHA3-256 of the signed content; the revocation key.
    pub fn content_hash(&self) -> Result<String, CanonicalError> {
        Ok(sha3_256_hex(&self.signing_bytes()?))
    }
}

#[derive(Default)]
struct ConsentState {
    issued: HashMap<String, ConsentToken>,
    revoked: HashSet<String>,
    revoked_hashes: HashSet<String>,
}

/// Manages the consent token lifecycle.
pub struct ConsentManager {
    verifier: Option<Arc<dyn ConsentVerifier>>,
    revocation_checker: Option<Arc<dyn RevocationChecker>>,
    state: Mutex<ConsentState>,
}

impl ConsentManager {
    /// A manager without a verifier rejects every token (fail closed).
    pub fn new(verifier: Option<Arc<dyn ConsentVerifier>>) -> ConsentManager {
        ConsentManager { verifier, revocation_checker: None, state: Mutex::new(ConsentState::default()) }
    }

    pub fn with_revocation_checker(mut self, checker: Arc<dyn RevocationChecker>) -> ConsentManager {
        self.revocation_checker = Some(checker);
        self
    }

    pub fn is_operational(&self) -> bool {
        self.verifier.is_some()
    }

    fn lock(&self) -> MutexGuard<'_, ConsentState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Validate and (optionally) sign a token, remembering it as issued here.
    pub fn issue(&self, mut token: ConsentToken, signer: Option<&dyn Signer>) -> Result<ConsentToken, ConsentError> {
        if ConsentBasis::parse(&token.basis).is_none() {
            return Err(ConsentError::Invalid(format!("invalid consent basis: {:?}", token.basis)));
        }
        if normalize_tag(&token.scope).is_empty() {
            return Err(ConsentError::Invalid("scope must be non-empty".to_string()));
        }
        if parse_timestamp(&token.expires_at).is_none() {
            return Err(ConsentError::Invalid("expires_at must be timezone-aware ISO-8601".to_string()));
        }
        if token.token_id.is_empty() {
            token.token_id = format!("ct-{}", Uuid::new_v4());
        }
        if token.issued_at.is_empty() {
            token.issued_at = utc_now_timestamp();
        }
        if let Some(s) = signer {
            let bytes = token.signing_bytes()?;
            token.signature = s.sign(&bytes).map_err(ConsentError::Sign)?;
        }
        self.lock().issued.insert(token.token_id.clone(), token.clone());
        Ok(token)
    }

    /// Validate one token (a JSON object) for `domain` at the current time. Never panics.
    pub fn validate_token(&self, t: &Value, domain: &str, subject: Option<&str>, audience: Option<&str>) -> bool {
        self.validate_token_at(t, domain, subject, audience, Utc::now())
    }

    /// As `validate_token` with an explicit clock (for tests).
    pub fn validate_token_at(
        &self,
        t: &Value,
        domain: &str,
        subject: Option<&str>,
        audience: Option<&str>,
        now: DateTime<Utc>,
    ) -> bool {
        let token = match ConsentToken::from_value(t) {
            Ok(tok) => tok,
            Err(_) => return false,
        };
        if ConsentBasis::parse(&token.basis).is_none() {
            return false;
        }
        let hash = match token.content_hash() {
            Ok(h) => h,
            Err(_) => return false,
        };
        {
            let st = self.lock();
            if st.revoked.contains(&token.token_id) || st.revoked_hashes.contains(&hash) {
                return false;
            }
        }
        if token.is_expired(now) || token.issued_in_future(now) {
            return false;
        }
        if !token.covers_domain(domain) {
            return false;
        }
        // Binding rule (fail closed): a token that carries an audience/subject is only valid
        // when the caller supplies the expected value AND it is equal. Unbound tokens pass.
        if !binding_ok(token.audience.as_deref(), audience) || !binding_ok(token.subject.as_deref(), subject) {
            return false;
        }
        match &self.verifier {
            Some(v) => {
                if !v.verify_token(&token) {
                    return false;
                }
            }
            None => return false, // fail closed
        }
        if let Some(rc) = &self.revocation_checker {
            if rc.is_revoked(&token) {
                let mut st = self.lock();
                st.revoked.insert(token.token_id.clone());
                st.revoked_hashes.insert(hash);
                return false;
            }
        }
        true
    }

    /// True if at least one token validates for `domain`.
    pub fn validate_for_domain(
        &self,
        tokens: &[Value],
        domain: &str,
        subject: Option<&str>,
        audience: Option<&str>,
    ) -> bool {
        if normalize_tag(domain).is_empty() {
            return false;
        }
        tokens.iter().any(|t| self.validate_token(t, domain, subject, audience))
    }

    /// Revoke by id; if the token was issued here its content hash is revoked too.
    pub fn revoke(&self, token_id: &str) {
        let mut st = self.lock();
        st.revoked.insert(token_id.to_string());
        let hash = st.issued.get(token_id).and_then(|t| t.content_hash().ok());
        if let Some(h) = hash {
            st.revoked_hashes.insert(h);
        }
    }

    /// Revoke a presented token by id and by hash of its signed content.
    pub fn revoke_token(&self, token: &Value) -> Result<(), ConsentError> {
        let t = ConsentToken::from_value(token)?;
        let h = t.content_hash()?;
        let mut st = self.lock();
        st.revoked.insert(t.token_id);
        st.revoked_hashes.insert(h);
        Ok(())
    }

    pub fn is_revoked(&self, token_id: &str) -> bool {
        self.lock().revoked.contains(token_id)
    }
}

impl ConsentValidator for ConsentManager {
    fn validate_domain(&self, tokens: &[Value], domain: &str) -> bool {
        self.validate_for_domain(tokens, domain, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eal::sha3_256_hex;
    use chrono::Duration;

    struct Key;
    impl Key {
        fn mac(b: &[u8]) -> String {
            sha3_256_hex(&[b"ck".as_slice(), b].concat())
        }
    }
    impl Signer for Key {
        fn sign(&self, m: &[u8]) -> Result<String, String> {
            Ok(Key::mac(m))
        }
    }
    impl ConsentVerifier for Key {
        fn verify_token(&self, t: &ConsentToken) -> bool {
            match t.signing_bytes() {
                Ok(b) => Key::mac(&b) == t.signature,
                Err(_) => false,
            }
        }
    }

    fn mgr() -> ConsentManager {
        ConsentManager::new(Some(Arc::new(Key)))
    }

    fn future() -> String {
        crate::constants::format_timestamp(&(Utc::now() + Duration::hours(1)))
    }

    fn token(m: &ConsentManager, scope: &str) -> Value {
        let t = ConsentToken::new(scope, ConsentBasis::IrbApproval, "ref", &future(), "issuer");
        m.issue(t, Some(&Key as &dyn Signer)).unwrap().to_value()
    }

    #[test]
    fn valid_token_covers_scope_and_children_only() {
        let m = mgr();
        let t = token(&m, "healthcare");
        assert!(m.validate_token(&t, "healthcare", None, None));
        assert!(m.validate_token(&t, "healthcare.imaging", None, None));
        assert!(!m.validate_token(&t, "healthcarex", None, None));
        assert!(!m.validate_token(&t, "finance", None, None));
        assert!(!m.validate_token(&t, "", None, None));
    }

    #[test]
    fn no_verifier_fails_closed() {
        let m = mgr();
        let t = token(&m, "healthcare");
        let closed = ConsentManager::new(None);
        assert!(!closed.validate_token(&t, "healthcare", None, None));
        assert!(!closed.is_operational());
    }

    #[test]
    fn forged_or_modified_token_rejected() {
        let m = mgr();
        let mut t = token(&m, "healthcare.oncology");
        t["signature"] = Value::String("forged".to_string());
        assert!(!m.validate_token(&t, "healthcare.oncology", None, None));
        let mut t2 = token(&m, "healthcare.oncology");
        t2["scope"] = Value::String("healthcare".to_string()); // scope widening after signing
        assert!(!m.validate_token(&t2, "healthcare.imaging", None, None));
    }

    #[test]
    fn empty_scope_covers_nothing() {
        let t = ConsentToken::new("", ConsentBasis::IrbApproval, "r", &future(), "i");
        assert!(!t.covers_domain("healthcare"));
        assert!(mgr().issue(t, Some(&Key as &dyn Signer)).is_err());
    }

    #[test]
    fn expiry_and_malformed_expiry() {
        let m = mgr();
        let t = token(&m, "legal");
        let later = Utc::now() + Duration::hours(2);
        assert!(!m.validate_token_at(&t, "legal", None, None, later));
        let t2 = ConsentToken::new("legal", ConsentBasis::IrbApproval, "r", "not-a-date", "i");
        assert!(t2.is_expired(Utc::now()));
        assert!(m.issue(t2, Some(&Key as &dyn Signer)).is_err());
        let naive = ConsentToken::new("legal", ConsentBasis::IrbApproval, "r", "2099-01-01T00:00:00", "i");
        assert!(naive.is_expired(Utc::now()));
    }

    #[test]
    fn revocation_by_id_and_hash() {
        let m = mgr();
        let t = token(&m, "finance");
        assert!(m.validate_token(&t, "finance", None, None));
        m.revoke(t["token_id"].as_str().unwrap());
        assert!(!m.validate_token(&t, "finance", None, None));

        // hash revocation: same content under another id is still a different hash, but a
        // presented token revoked by content stays revoked even if the id check is bypassed.
        let m2 = mgr();
        let t2 = token(&m2, "finance");
        m2.revoke_token(&t2).unwrap();
        assert!(!m2.validate_token(&t2, "finance", None, None));
        assert!(m2.is_revoked(t2["token_id"].as_str().unwrap()));
    }

    #[test]
    fn subject_and_audience_binding() {
        let m = mgr();
        let mut tok = ConsentToken::new("legal", ConsentBasis::PatientConsent, "r", &future(), "i");
        tok.subject = Some("subj-1".to_string());
        tok.audience = Some("agent-b".to_string());
        let t = m.issue(tok, Some(&Key as &dyn Signer)).unwrap().to_value();
        assert!(m.validate_token(&t, "legal", Some("subj-1"), Some("agent-b")));
        assert!(!m.validate_token(&t, "legal", Some("subj-2"), Some("agent-b")));
        assert!(!m.validate_token(&t, "legal", Some("subj-1"), Some("agent-c")));
        // a token with an audience/subject is NOT valid when the caller supplies no expected value
        assert!(!m.validate_token(&t, "legal", None, None));
        assert!(!m.validate_token(&t, "legal", Some("subj-1"), None));
        assert!(!m.validate_token(&t, "legal", None, Some("agent-b")));
        // an unbound token is valid for any caller, including callers supplying expected values
        let unbound = token(&m, "legal");
        assert!(m.validate_token(&unbound, "legal", None, Some("agent-b")));
        assert!(m.validate_token(&unbound, "legal", Some("subj-1"), None));
        assert!(m.validate_token(&unbound, "legal", Some("subj-1"), Some("agent-b")));
        assert!(m.validate_token(&unbound, "legal", None, None));
        // an empty audience/subject string counts as unbound (Python truthiness)
        assert!(binding_ok(Some(""), Some("x")));
        assert!(binding_ok(None, Some("x")));
        assert!(!binding_ok(Some("a"), None));
        assert!(!binding_ok(Some("a"), Some("b")));
        assert!(binding_ok(Some("a"), Some("a")));
    }

    #[test]
    fn audience_only_and_subject_only_tokens_require_expected_values() {
        let m = mgr();
        let mut aud = ConsentToken::new("legal", ConsentBasis::PatientConsent, "r", &future(), "i");
        aud.audience = Some("agent-b".to_string());
        let aud = m.issue(aud, Some(&Key as &dyn Signer)).unwrap().to_value();
        assert!(!m.validate_token(&aud, "legal", None, None));
        assert!(!m.validate_token(&aud, "legal", Some("anyone"), None));
        assert!(m.validate_token(&aud, "legal", None, Some("agent-b")));
        assert!(!m.validate_token(&aud, "legal", None, Some("agent-c")));

        let mut subj = ConsentToken::new("legal", ConsentBasis::PatientConsent, "r", &future(), "i");
        subj.subject = Some("subj-1".to_string());
        let subj = m.issue(subj, Some(&Key as &dyn Signer)).unwrap().to_value();
        assert!(!m.validate_token(&subj, "legal", None, None));
        assert!(!m.validate_token(&subj, "legal", None, Some("agent-b")));
        assert!(m.validate_token(&subj, "legal", Some("subj-1"), None));
        assert!(!m.validate_token(&subj, "legal", Some("subj-2"), None));
    }

    #[test]
    fn missing_required_fields_rejected() {
        let m = mgr();
        let mut t = token(&m, "legal");
        t.as_object_mut().unwrap().remove("issuer");
        assert!(!m.validate_token(&t, "legal", None, None));
    }
}
