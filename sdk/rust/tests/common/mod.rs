#![allow(dead_code)]
//! Shared helpers for the integration tests. The "signature" scheme here is a toy keyed
//! SHA3 MAC, only for exercising the verification plumbing.
use chrono::{Duration, Utc};
use ocp_ethics::*;
use serde_json::{json, Value};
use std::sync::Arc;

pub const SECRET: &str = "test-secret";

pub struct TestKey(pub &'static str);

impl TestKey {
    pub fn mac(&self, bytes: &[u8]) -> String {
        let mut data: Vec<u8> = self.0.as_bytes().to_vec();
        data.extend_from_slice(bytes);
        sha3_256_hex(&data)
    }
}

impl Signer for TestKey {
    fn sign(&self, message: &[u8]) -> Result<String, String> {
        Ok(self.mac(message))
    }
}

impl Verifier for TestKey {
    fn verify(&self, message: &[u8], signature: &str) -> bool {
        self.mac(message) == signature
    }
}

impl ConsentVerifier for TestKey {
    fn verify_token(&self, token: &ConsentToken) -> bool {
        match token.signing_bytes() {
            Ok(b) => self.mac(&b) == token.signature,
            Err(_) => false,
        }
    }
}

impl PurVerifier for TestKey {
    fn verify_pattern(&self, issued_by: &str, signing_bytes: &[u8], signature: &str) -> bool {
        issued_by == "eab" && self.mac(signing_bytes) == signature
    }
}

impl ApprovalVerifier for TestKey {
    fn verify_approval(&self, signing_bytes: &[u8], signature: &str, approver_id: &str) -> bool {
        approver_id.starts_with("human") && self.mac(signing_bytes) == signature
    }
}

pub fn key() -> Arc<TestKey> {
    Arc::new(TestKey(SECRET))
}

pub struct Harness {
    pub pur: Arc<PUR>,
    pub consent: Arc<ConsentManager>,
    pub eal: Arc<EAL>,
    pub evl: EVL,
}

pub fn build_parts() -> (Arc<PUR>, Arc<ConsentManager>, Arc<EAL>) {
    let pv: Arc<dyn PurVerifier> = key();
    let pur = Arc::new(PUR::new().with_verifier(pv));
    pur.load_defaults();
    let cv: Arc<dyn ConsentVerifier> = key();
    let consent = Arc::new(ConsentManager::new(Some(cv)));
    let signer: Arc<dyn Signer> = key();
    let verifier: Arc<dyn Verifier> = key();
    let eal = Arc::new(EAL::new("did:ocp:testnet:node-1").with_signer(signer).with_verifier(verifier));
    (pur, consent, eal)
}

/// Full harness with an approval verifier configured.
pub fn harness() -> Harness {
    let (pur, consent, eal) = build_parts();
    let av: Arc<dyn ApprovalVerifier> = key();
    let evl = EVL::new(Some(pur.clone()), Some(consent.clone()), Some(eal.clone()))
        .expect("components supplied")
        .with_approval_verifier(av);
    Harness { pur, consent, eal, evl }
}

pub fn ts_in(hours: i64) -> String {
    format_timestamp(&(Utc::now() + Duration::hours(hours)))
}

pub fn ts_in_seconds(secs: i64) -> String {
    format_timestamp(&(Utc::now() + Duration::seconds(secs)))
}

/// A signed token for `scope`, bound to `audience` when given.
pub fn signed_token(h: &Harness, scope: &str, audience: Option<&str>) -> Value {
    let mut t = ConsentToken::new(scope, ConsentBasis::IrbApproval, "ref-1", &ts_in(1), "did:issuer");
    t.audience = audience.map(|a| a.to_string());
    let signer = TestKey(SECRET);
    h.consent.issue(t, Some(&signer as &dyn Signer)).expect("issue").to_value()
}

/// A signed token with explicit (optional) audience and subject bindings.
pub fn signed_token_bound(h: &Harness, scope: &str, audience: Option<&str>, subject: Option<&str>) -> Value {
    let mut t = ConsentToken::new(scope, ConsentBasis::IrbApproval, "ref-1", &ts_in(1), "did:issuer");
    t.audience = audience.map(|a| a.to_string());
    t.subject = subject.map(|s| s.to_string());
    let signer = TestKey(SECRET);
    h.consent.issue(t, Some(&signer as &dyn Signer)).expect("issue").to_value()
}

pub fn base_message(id: &str) -> Value {
    json!({
        "message_id": id,
        "message_type": "knowledge_share",
        "sender": {"agent_id": "did:a"},
        "receiver": {"agent_id": "did:b"},
        "metadata": {"tags": ["general"]},
        "payload": {}
    })
}

/// Sign an approval object in place: the signature covers message_id, task_hash,
/// approver_id and approved_at (all four must already be present).
pub fn sign_approval(key: &TestKey, a: &mut Value) {
    let bytes = EVL::approval_signing_bytes(a).expect("approval has all signed fields");
    a["signature"] = Value::String(key.mac(&bytes));
}

/// A correctly bound approval for `msg`: carries BOTH its message_id and its task_hash.
pub fn approval(key: &TestKey, msg: &Value, approver: &str, approved_at: &str) -> Value {
    let msg_id: String = msg["message_id"].as_str().expect("message_id").to_string();
    let task_hash: String = EVL::task_hash(msg).expect("task hash");
    let mut a = json!({
        "approver_id": approver,
        "approved_at": approved_at,
        "method": "mfa",
        "message_id": msg_id,
        "task_hash": task_hash
    });
    sign_approval(key, &mut a);
    a
}
