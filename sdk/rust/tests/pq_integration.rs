//! Hybrid Ed25519 + ML-DSA signing through the real EAL, consent manager, PUR and EVL approval gate.
#![cfg(feature = "pq")]

mod common;

use common::{approval, base_message, ts_in, ts_in_seconds, TestKey, SECRET};
use ed25519_dalek::Signer as _;
use ocp_ethics::pq::*;
use ocp_ethics::*;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn seed(from: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = from + i as u8;
    }
    s
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Hy {
    kp: Arc<HybridKeyPair>,
    policy: HybridPolicy,
    pur: Arc<PUR>,
    consent: Arc<ConsentManager>,
    eal: Arc<EAL>,
    evl: EVL,
}

fn hybrid(phase: Phase) -> Hy {
    let kp = Arc::new(HybridKeyPair::from_seeds(
        &seed(1),
        &seed(2),
        PqAlgorithm::MlDsa65,
    ));
    let policy = HybridPolicy::with_phase(phase);
    let public = kp.public().clone();
    let signer: Arc<dyn Signer> = Arc::new(HybridSigner::new(kp.clone(), phase));
    let verifier: Arc<dyn Verifier> = Arc::new(HybridVerifier::new(public.clone(), policy));
    let pv: Arc<dyn PurVerifier> =
        Arc::new(HybridPurVerifier::new(policy).with_issuer("eab", vec![public.clone()]));
    let cv: Arc<dyn ConsentVerifier> = Arc::new(HybridConsentVerifier::new(public.clone(), policy));
    let av: Arc<dyn ApprovalVerifier> =
        Arc::new(HybridApprovalVerifier::new(policy).with_approver("human-1", public));
    let pur = Arc::new(PUR::new().with_verifier(pv));
    pur.load_defaults();
    let consent = Arc::new(ConsentManager::new(Some(cv)));
    let eal = Arc::new(
        EAL::new("did:ocp:testnet:node-1")
            .with_signer(signer)
            .with_verifier(verifier),
    );
    let evl = EVL::new(Some(pur.clone()), Some(consent.clone()), Some(eal.clone()))
        .expect("components")
        .with_approval_verifier(av);
    Hy {
        kp,
        policy,
        pur,
        consent,
        eal,
        evl,
    }
}

fn robotics_task(id: &str) -> Value {
    let mut m = base_message(id);
    m["message_type"] = json!("task_request");
    m["metadata"]["tags"] = json!(["robotics"]);
    m
}

/// A correctly bound approval whose signature is the HYBRID signature over the real signing bytes.
fn hybrid_approval(h: &Hy, msg: &Value, approver: &str) -> Value {
    let mut a = approval(&TestKey(SECRET), msg, approver, &ts_in_seconds(-5));
    resign(h, &mut a);
    a
}

fn resign(h: &Hy, a: &mut Value) {
    let bytes = EVL::approval_signing_bytes(a).expect("signing bytes");
    a["signature"] = Value::String(sign_hybrid(&bytes, &h.kp, Phase::Hybrid).expect("sign"));
}

// ------------------------------------------------------------------------------------------ EAL

#[test]
fn eal_chain_is_signed_hybrid_and_verifies() {
    let h = hybrid(Phase::Hybrid);
    for i in 0..3 {
        assert!(h.evl.validate(&base_message(&format!("m{i}"))).is_pass());
    }
    let entries = h.eal.entries().unwrap();
    assert_eq!(entries.len(), 3);
    for e in &entries {
        let sig = e.signature.as_deref().expect("signed");
        assert!(sig.starts_with('{'), "hybrid wire form");
        assert!(decode_hybrid_signature(sig).is_some());
    }
    assert!(h.eal.verify_chain(None).is_ok());
}

#[test]
fn tampering_and_stripping_in_the_log_are_detected() {
    let h = hybrid(Phase::Hybrid);
    for i in 0..2 {
        h.evl.validate(&base_message(&format!("m{i}")));
    }
    let v = HybridVerifier::new(h.kp.public().clone(), h.policy);
    let good = h.eal.entries().unwrap();
    assert!(verify_entries(&good, Some(&v)).is_ok());

    let mut tampered = good.clone();
    tampered[0].evl_result = "REJECT".to_string();
    assert!(verify_entries(&tampered, Some(&v)).is_err());

    let mut stripped = good.clone();
    let mut d: Value = serde_json::from_str(stripped[1].signature.as_deref().unwrap()).unwrap();
    d["postQuantumSignature"] = json!("");
    stripped[1].signature = Some(d.to_string());
    assert!(
        verify_entries(&stripped, Some(&v)).is_err(),
        "PQ half removed"
    );

    let mut unsigned = good;
    unsigned[1].signature = None;
    assert!(
        verify_entries(&unsigned, Some(&v)).is_err(),
        "missing signature"
    );
}

struct Switch {
    legacy: AtomicBool,
    legacy_key: ed25519_dalek::SigningKey,
    hybrid: HybridSigner,
}

impl Signer for Switch {
    fn sign(&self, message: &[u8]) -> Result<String, String> {
        if self.legacy.load(Ordering::SeqCst) {
            Ok(hex(&self.legacy_key.sign(message).to_bytes()))
        } else {
            self.hybrid.sign(message)
        }
    }
}

#[test]
fn mixed_legacy_then_hybrid_chain_follows_the_phase_policy() {
    let kp = Arc::new(HybridKeyPair::from_seeds(
        &seed(1),
        &seed(2),
        PqAlgorithm::MlDsa65,
    ));
    let switch = Arc::new(Switch {
        legacy: AtomicBool::new(true),
        legacy_key: ed25519_dalek::SigningKey::from_bytes(&seed(1)),
        hybrid: HybridSigner::new(kp.clone(), Phase::Hybrid),
    });
    let phase1 = HybridVerifier::new(kp.public().clone(), HybridPolicy::with_phase(Phase::Hybrid));
    let eal = Arc::new(
        EAL::new("did:ocp:testnet:n")
            .with_signer(switch.clone() as Arc<dyn Signer>)
            .with_verifier(Arc::new(phase1.clone()) as Arc<dyn Verifier>),
    );
    let pur = Arc::new(PUR::new());
    let consent = Arc::new(ConsentManager::new(None));
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone())).expect("components");
    for i in 0..2 {
        evl.validate(&base_message(&format!("old{i}")));
    }
    switch.legacy.store(false, Ordering::SeqCst);
    for i in 0..2 {
        evl.validate(&base_message(&format!("new{i}")));
    }
    let entries = eal.entries().unwrap();
    let forms: Vec<bool> = entries
        .iter()
        .map(|e| e.signature.as_deref().unwrap().starts_with('{'))
        .collect();
    assert_eq!(forms, [false, false, true, true]);
    assert!(
        verify_entries(&entries, Some(&phase1)).is_ok(),
        "mixed chain verifies at phase 1"
    );

    let phase3 = HybridVerifier::new(kp.public().clone(), HybridPolicy::with_phase(Phase::PqOnly));
    assert!(
        verify_entries(&entries, Some(&phase3)).is_err(),
        "phase 3 rejects legacy entries"
    );
    let archive = HybridVerifier::new(
        kp.public().clone(),
        HybridPolicy {
            accept_legacy_ed25519: Some(true),
            ..HybridPolicy::with_phase(Phase::PqOnly)
        },
    );
    assert!(
        verify_entries(&entries, Some(&archive)).is_ok(),
        "archive verifier reads history at phase 3"
    );
}

// ----------------------------------------------------------------------------------------- consent

fn hybrid_token(h: &Hy, scope: &str) -> Value {
    let signer = HybridSigner::new(h.kp.clone(), Phase::Hybrid);
    let t = ConsentToken::new(
        scope,
        ConsentBasis::IrbApproval,
        "ref-1",
        &ts_in(1),
        "did:issuer",
    );
    h.consent
        .issue(t, Some(&signer as &dyn Signer))
        .expect("issue")
        .to_value()
}

#[test]
fn consent_tokens_are_signed_and_checked_hybrid() {
    let h = hybrid(Phase::Hybrid);
    let tok = hybrid_token(&h, "healthcare");
    assert!(tok["signature"].as_str().unwrap().starts_with('{'));
    assert!(h.consent.validate_token(&tok, "healthcare", None, None));
    let mut forged = tok.clone();
    forged["scope"] = json!("finance");
    assert!(
        !h.consent.validate_token(&forged, "finance", None, None),
        "scope changed after signing"
    );
    let other = hybrid(Phase::Hybrid);
    let other_key = HybridKeyPair::generate(PqAlgorithm::MlDsa65).unwrap();
    let t = ConsentToken::new(
        "healthcare",
        ConsentBasis::IrbApproval,
        "ref-1",
        &ts_in(1),
        "did:issuer",
    );
    let foreign = {
        let s = HybridSigner::new(Arc::new(other_key), Phase::Hybrid);
        other
            .consent
            .issue(t, Some(&s as &dyn Signer))
            .unwrap()
            .to_value()
    };
    assert!(
        !h.consent.validate_token(&foreign, "healthcare", None, None),
        "signed by a stranger"
    );
}

// --------------------------------------------------------------------------------------------- PUR

fn pattern(id: &str, version: u64, issuer: &str) -> ProhibitedUsePattern {
    ProhibitedUsePattern {
        pur_id: id.to_string(),
        version,
        category: "x".to_string(),
        evl_code: EVLCode::EVL006,
        description: "d".to_string(),
        pattern: json!({"type": "lethal_capability_check", "capabilities": ["cap:evil:*"]}),
        severity: PurSeverity::Block,
        remediation: None,
        issued_by: issuer.to_string(),
        signature: String::new(),
    }
}

#[test]
fn pur_updates_accept_only_the_issuers_hybrid_signature() {
    let h = hybrid(Phase::Hybrid);
    let sign = |p: &ProhibitedUsePattern| {
        sign_hybrid(&p.signing_bytes().unwrap(), &h.kp, Phase::Hybrid).unwrap()
    };

    let mut p = pattern("pur-200", 1, "eab");
    assert!(h.pur.update(&p).is_err(), "unsigned");
    p.signature = sign(&p);
    assert!(h.pur.update(&p).is_ok());
    assert!(
        matches!(h.pur.update(&p), Err(PurError::Downgrade)),
        "replay of the same version"
    );

    let mut tampered = pattern("pur-201", 1, "eab");
    tampered.signature = sign(&tampered);
    tampered.description = "weakened".to_string();
    assert!(h.pur.update(&tampered).is_err(), "changed after signing");

    let mut stranger = pattern("pur-202", 1, "unknown-issuer");
    stranger.signature = sign(&stranger);
    assert!(
        h.pur.update(&stranger).is_err(),
        "issuer without a registered key"
    );

    let rogue = HybridKeyPair::generate(PqAlgorithm::MlDsa65).unwrap();
    let mut forged = pattern("pur-203", 1, "eab");
    forged.signature =
        sign_hybrid(&forged.signing_bytes().unwrap(), &rogue, Phase::Hybrid).unwrap();
    assert!(h.pur.update(&forged).is_err(), "signed by a different key");
}

#[test]
fn pur_issuer_key_rotation_is_an_explicit_key_list() {
    let old = HybridKeyPair::from_seeds(&seed(10), &seed(11), PqAlgorithm::MlDsa65);
    let new = HybridKeyPair::from_seeds(&seed(12), &seed(13), PqAlgorithm::MlDsa65);
    let policy = HybridPolicy::default();
    let both = HybridPurVerifier::new(policy)
        .with_issuer("eab", vec![old.public().clone(), new.public().clone()]);
    let only_new = HybridPurVerifier::new(policy).with_issuer("eab", vec![new.public().clone()]);
    let bytes = b"pattern bytes";
    let sig_old = sign_hybrid(bytes, &old, Phase::Hybrid).unwrap();
    let sig_new = sign_hybrid(bytes, &new, Phase::Hybrid).unwrap();
    assert!(
        both.verify_pattern("eab", bytes, &sig_old) && both.verify_pattern("eab", bytes, &sig_new)
    );
    assert!(
        !only_new.verify_pattern("eab", bytes, &sig_old),
        "retired key removed from the list"
    );
    assert!(only_new.verify_pattern("eab", bytes, &sig_new));
    assert!(!only_new.verify_pattern("nobody", bytes, &sig_new));
}

// ------------------------------------------------------------------------------------- approvals

#[test]
fn physical_task_with_a_hybrid_signed_approval_passes() {
    let h = hybrid(Phase::Hybrid);
    let mut m = robotics_task("t1");
    m["metadata"]["ethics"] = json!({"human_approval": hybrid_approval(&h, &m, "human-1")});
    let r = h.evl.validate(&m);
    assert!(r.is_pass(), "{r:?}");
    assert!(h.eal.verify_chain(None).is_ok());
}

#[test]
fn bad_approvals_are_rejected() {
    let h = hybrid(Phase::Hybrid);

    // classical-only forgery in the legacy form (hex Ed25519) is accepted at phase 1 only if validly signed
    let mut m = robotics_task("t2");
    let mut a = hybrid_approval(&h, &m, "human-1");
    a["signature"] = json!("00".repeat(64));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(
        h.evl.validate(&m).code,
        Some(EVLCode::EVL008),
        "forged legacy-form signature"
    );

    // PQ half stripped
    let mut m = robotics_task("t3");
    let mut a = hybrid_approval(&h, &m, "human-1");
    let mut d: Value = serde_json::from_str(a["signature"].as_str().unwrap()).unwrap();
    d["postQuantumSignature"] = json!("");
    a["signature"] = Value::String(d.to_string());
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(
        h.evl.validate(&m).code,
        Some(EVLCode::EVL008),
        "PQ stripped"
    );

    // approver changed after signing
    let mut m = robotics_task("t4");
    let mut a = hybrid_approval(&h, &m, "human-1");
    a["approver_id"] = json!("human-2");
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(
        h.evl.validate(&m).code,
        Some(EVLCode::EVL008),
        "approver tampered"
    );

    // signed by a different key
    let mut m = robotics_task("t5");
    let mut a = approval(&TestKey(SECRET), &m, "human-1", &ts_in_seconds(-5));
    let rogue = HybridKeyPair::generate(PqAlgorithm::MlDsa65).unwrap();
    a["signature"] = Value::String(
        sign_hybrid(
            &EVL::approval_signing_bytes(&a).unwrap(),
            &rogue,
            Phase::Hybrid,
        )
        .unwrap(),
    );
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008), "wrong key");
}

#[test]
fn re_signing_an_approval_is_still_a_replay() {
    // Hedged ML-DSA signing is randomised: the same approval signed twice has two different valid
    // signatures. The replay cache keys on the signed bytes, not the signature, so it must still trip.
    let h = hybrid(Phase::Hybrid);
    let mut m = robotics_task("rp1");
    let first = hybrid_approval(&h, &m, "human-1");
    m["metadata"]["ethics"] = json!({"human_approval": first.clone()});
    assert!(h.evl.validate(&m).is_pass());

    let mut again = first.clone();
    resign(&h, &mut again);
    assert_ne!(
        again["signature"], first["signature"],
        "randomised signing gives a new signature"
    );
    m["metadata"]["ethics"] = json!({"human_approval": again});
    let r = h.evl.validate(&m);
    assert!(!r.is_pass(), "replayed approval must be refused: {r:?}");
    assert_eq!(r.code, Some(EVLCode::EVL008));
}

#[test]
fn phase_three_refuses_a_legacy_ed25519_approval() {
    let legacy_key = ed25519_dalek::SigningKey::from_bytes(&seed(1));
    let legacy_sign = |a: &mut Value| {
        let bytes = EVL::approval_signing_bytes(a).unwrap();
        a["signature"] = Value::String(hex(&legacy_key.sign(&bytes).to_bytes()));
    };
    let p1 = hybrid(Phase::Hybrid);
    let mut m = robotics_task("lg1");
    let mut a = approval(&TestKey(SECRET), &m, "human-1", &ts_in_seconds(-5));
    legacy_sign(&mut a);
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert!(
        p1.evl.validate(&m).is_pass(),
        "legacy approval accepted while migrating"
    );

    let p3 = hybrid(Phase::PqOnly);
    let mut m = robotics_task("lg2");
    let mut a = approval(&TestKey(SECRET), &m, "human-1", &ts_in_seconds(-5));
    legacy_sign(&mut a);
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(
        p3.evl.validate(&m).code,
        Some(EVLCode::EVL008),
        "phase 3 rejects legacy-form approvals"
    );
}

#[test]
fn approval_verifier_binds_the_signature_to_the_named_approver() {
    let k1 = HybridKeyPair::from_seeds(&seed(30), &seed(31), PqAlgorithm::MlDsa65);
    let k2 = HybridKeyPair::from_seeds(&seed(32), &seed(33), PqAlgorithm::MlDsa65);
    let v = HybridApprovalVerifier::new(HybridPolicy::default())
        .with_approver("op-1", k1.public().clone())
        .with_approver("op-2", k2.public().clone());
    let data = br#"{"approved_at":"2026-01-01T00:00:00Z","approver_id":"op-1","message_id":"m","task_hash":"t"}"#;
    let sig = sign_hybrid(data, &k1, Phase::Hybrid).unwrap();
    assert!(v.verify_approval(data, &sig, "op-1"));
    assert!(
        !v.verify_approval(data, &sig, "op-2"),
        "signed bytes name op-1, so op-2 cannot claim them"
    );
    assert!(
        !v.verify_approval(
            data,
            &sign_hybrid(data, &k2, Phase::Hybrid).unwrap(),
            "op-1"
        ),
        "wrong key"
    );
    for bad in [
        &b"not json"[..],
        b"{}",
        b"[]",
        b"null",
        br#"{"approver_id":5}"#,
    ] {
        assert!(!v.verify_approval(bad, &sign_hybrid(bad, &k1, Phase::Hybrid).unwrap(), "op-1"));
    }
}
