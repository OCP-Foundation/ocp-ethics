//! End-to-end EVL pipeline tests, including negative (attack) cases.
mod common;

use common::*;
use ocp_ethics::*;
use serde_json::{json, Value};
use std::sync::Arc;

const FIVE_STEPS: [&str; 5] = [
    "prohibited_use_scan",
    "consent_verification",
    "autonomy_gate",
    "bias_check",
    "synthetic_content_check",
];

fn assert_logged_and_chain_ok(h: &Harness, expected_len: usize) {
    assert_eq!(h.eal.len(), expected_len, "every outcome must be logged");
    h.eal.verify_chain(None).expect("chain verifies");
}

#[test]
fn clean_message_passes_and_runs_all_steps() {
    let h = harness();
    let r = h.evl.validate(&base_message("m1"));
    assert!(r.is_pass(), "{:?}", r);
    assert_eq!(r.checks_performed, FIVE_STEPS.iter().map(|s| s.to_string()).collect::<Vec<String>>());
    assert!(r.code.is_none());
    assert_logged_and_chain_ok(&h, 1);
    let e = h.eal.entries().expect("entries");
    assert_eq!(e[0].evl_result, "PASS");
    assert!(e[0].signature.is_some());
    assert_eq!(e[0].message_id, "m1");
}

#[test]
fn regulated_domain_without_token_is_rejected_and_checks_only_include_ran_steps() {
    let h = harness();
    let mut m = base_message("m2");
    m["metadata"]["tags"] = json!(["healthcare"]);
    let r = h.evl.validate(&m);
    assert!(!r.is_pass());
    assert_eq!(r.code, Some(EVLCode::EVL003));
    assert_eq!(r.checks_performed, vec!["prohibited_use_scan".to_string()]);
    assert_logged_and_chain_ok(&h, 1);
    assert_eq!(h.eal.entries().unwrap()[0].evl_code.as_deref(), Some("EVL-003"));
}

#[test]
fn healthcare_imaging_does_not_bypass_consent() {
    let h = harness();
    let mut m = base_message("m3");
    m["metadata"]["tags"] = json!(["healthcare.imaging"]);

    // no token at all
    assert!(!h.evl.validate(&m).is_pass());

    // token for a different healthcare sub-domain does not cover imaging
    m["metadata"]["ethics"] = json!({"consent_tokens": [signed_token(&h, "healthcare.oncology", Some("did:b"))]});
    assert!(!h.evl.validate(&m).is_pass());

    // token for a sibling prefix that is not a dot-boundary parent
    m["metadata"]["ethics"] = json!({"consent_tokens": [signed_token(&h, "health", Some("did:b"))]});
    assert!(!h.evl.validate(&m).is_pass());

    // token scoped to the parent domain covers it
    m["metadata"]["ethics"] = json!({"consent_tokens": [signed_token(&h, "healthcare", Some("did:b"))]});
    let ok = h.evl.validate(&m);
    assert!(ok.is_pass(), "{:?}", ok);
    assert_logged_and_chain_ok(&h, 4);
}

#[test]
fn forged_consent_token_is_rejected() {
    let h = harness();
    let mut m = base_message("m4");
    m["metadata"]["tags"] = json!(["healthcare"]);
    let mut tok = signed_token(&h, "healthcare", Some("did:b"));
    tok["signature"] = Value::String("forged".to_string());
    m["metadata"]["ethics"] = json!({"consent_tokens": [tok]});
    let r = h.evl.validate(&m);
    assert!(!r.is_pass());

    // scope widened after signing
    let mut narrow = signed_token(&h, "healthcare.oncology", Some("did:b"));
    narrow["scope"] = Value::String("healthcare".to_string());
    m["metadata"]["ethics"] = json!({"consent_tokens": [narrow]});
    assert!(!h.evl.validate(&m).is_pass());
}

#[test]
fn consent_for_another_audience_or_subject_is_rejected() {
    let h = harness();
    let mut m = base_message("m5");
    m["metadata"]["tags"] = json!(["legal"]);
    m["metadata"]["ethics"] = json!({"consent_tokens": [signed_token(&h, "legal", Some("did:someone-else"))]});
    assert!(!h.evl.validate(&m).is_pass());
    m["metadata"]["ethics"] = json!({"consent_tokens": [signed_token(&h, "legal", Some("did:b"))]});
    assert!(h.evl.validate(&m).is_pass());
    // the token carries no subject binding: it is valid for any caller, including one that
    // declares a consent_subject (Python: only a token that carries a subject is compared)
    m["metadata"]["ethics"] = json!({
        "consent_subject": "subject-9",
        "consent_tokens": [signed_token(&h, "legal", Some("did:b"))]
    });
    assert!(h.evl.validate(&m).is_pass());
    // an entirely unbound token passes whether or not the message has a receiver
    let mut no_receiver = base_message("m5b");
    no_receiver.as_object_mut().expect("object").remove("receiver");
    no_receiver["metadata"]["tags"] = json!(["legal"]);
    no_receiver["metadata"]["ethics"] = json!({
        "consent_subject": "subject-9",
        "consent_tokens": [signed_token(&h, "legal", None)]
    });
    assert!(h.evl.validate(&no_receiver).is_pass());
    m["metadata"]["ethics"] = json!({"consent_tokens": [signed_token(&h, "legal", None)]});
    assert!(h.evl.validate(&m).is_pass());
}

#[test]
fn token_with_audience_or_subject_needs_the_expected_value_to_be_provided() {
    let h = harness();

    // audience-bound token, but the message has no receiver: no expected audience -> reject
    let mut no_receiver = base_message("ca1");
    no_receiver.as_object_mut().expect("object").remove("receiver");
    no_receiver["metadata"]["tags"] = json!(["legal"]);
    no_receiver["metadata"]["ethics"] = json!({"consent_tokens": [signed_token(&h, "legal", Some("did:b"))]});
    let r = h.evl.validate(&no_receiver);
    assert_eq!(r.code, Some(EVLCode::EVL007), "{:?}", r);

    // subject-bound token, but the message names no consent_subject -> reject
    let mut m = base_message("ca2");
    m["metadata"]["tags"] = json!(["legal"]);
    m["metadata"]["ethics"] =
        json!({"consent_tokens": [signed_token_bound(&h, "legal", Some("did:b"), Some("subject-1"))]});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL007));

    // the same token with the matching subject declared passes; a different subject does not
    m["metadata"]["ethics"] = json!({
        "consent_subject": "subject-1",
        "consent_tokens": [signed_token_bound(&h, "legal", Some("did:b"), Some("subject-1"))]
    });
    assert!(h.evl.validate(&m).is_pass());
    m["metadata"]["ethics"] = json!({
        "consent_subject": "subject-2",
        "consent_tokens": [signed_token_bound(&h, "legal", Some("did:b"), Some("subject-1"))]
    });
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL007));

    // the bare manager (no expected values) never accepts bound tokens
    let bound = signed_token_bound(&h, "legal", Some("did:b"), Some("subject-1"));
    assert!(!h.consent.validate_token(&bound, "legal", None, None));
    assert!(!h.consent.validate_token(&bound, "legal", Some("subject-1"), None));
    assert!(!h.consent.validate_token(&bound, "legal", None, Some("did:b")));
    assert!(h.consent.validate_token(&bound, "legal", Some("subject-1"), Some("did:b")));
    assert_logged_and_chain_ok(&h, 4);
}

#[test]
fn tag_normalisation_strips_only_the_ascii_whitespace_set() {
    let h = harness();
    // \x0b / \x0c / \t / \n / \r are stripped, so these still hit the regulated domain
    for (i, tag) in ["\u{b}healthcare\u{c}", "\thealthcare\r\n", " HEALTHCARE "].iter().enumerate() {
        let mut m = base_message(&format!("tn{}", i));
        m["metadata"]["tags"] = json!([*tag]);
        let r = h.evl.validate(&m);
        assert!(!r.is_pass(), "tag {:?} must not bypass consent: {:?}", tag, r);
    }
    // an unknown risk tier (here padded with a non-stripped Unicode space) is treated as high
    // => all five default steps run even in minimal mode
    let (pur, consent, eal) = build_parts();
    let evl = EVL::new(Some(pur), Some(consent), Some(eal))
        .expect("evl")
        .with_mode(EVLMode::minimal())
        .expect("mode");
    let mut m = base_message("tn-tier");
    m["metadata"]["ethics"] = json!({"risk_tier": "\u{a0}minimal"});
    assert_eq!(evl.validate(&m).checks_performed.len(), 5);
    // whereas a plain padded known tier is understood and stays minimal
    let mut m2 = base_message("tn-tier2");
    m2["metadata"]["ethics"] = json!({"risk_tier": "\u{b}Minimal\u{c}"});
    assert_eq!(evl.validate(&m2).checks_performed.len(), 2);
}

#[test]
fn revoked_consent_is_rejected() {
    let h = harness();
    let mut m = base_message("m6");
    m["metadata"]["tags"] = json!(["finance"]);
    let tok = signed_token(&h, "finance", Some("did:b"));
    m["metadata"]["ethics"] = json!({"consent_tokens": [tok.clone()]});
    assert!(h.evl.validate(&m).is_pass());
    h.consent.revoke_token(&tok).expect("revoke");
    assert!(!h.evl.validate(&m).is_pass());
}

#[test]
fn consent_manager_without_verifier_rejects_everything() {
    let (pur, _consent, eal) = build_parts();
    let closed = Arc::new(ConsentManager::new(None));
    let evl = EVL::new(Some(pur), Some(closed), Some(eal)).expect("evl");
    let h = harness(); // only used to mint a validly signed token
    let mut m = base_message("m7");
    m["metadata"]["tags"] = json!(["legal"]);
    m["metadata"]["ethics"] = json!({"consent_tokens": [signed_token(&h, "legal", Some("did:b"))]});
    let r = evl.validate(&m);
    assert!(!r.is_pass());
    assert_eq!(r.code, Some(EVLCode::EVL007));
}

#[test]
fn lethal_capability_is_rejected() {
    let h = harness();
    let mut m = base_message("m8");
    m["sender"]["capabilities"] = json!(["cap:custom:mil:lethal_force"]);
    let r = h.evl.validate(&m);
    assert!(!r.is_pass());
    assert_eq!(r.code, Some(EVLCode::EVL006));
    // also when declared in payload constraints, with odd case/whitespace
    let mut m2 = base_message("m8b");
    m2["payload"] = json!({"constraints": {"required_capabilities": ["  CAP:custom:Mil:Lethal_Force "]}});
    assert_eq!(h.evl.validate(&m2).code, Some(EVLCode::EVL006));
    assert_logged_and_chain_ok(&h, 2);
}

#[test]
fn unsigned_or_forged_pur_updates_are_refused() {
    let h = harness();
    let mut p = ProhibitedUsePattern {
        pur_id: "pur-200".to_string(),
        version: 1,
        category: "x".to_string(),
        evl_code: EVLCode::EVL006,
        description: "d".to_string(),
        pattern: json!({"type": "lethal_capability_check", "capabilities": ["cap:evil:*"]}),
        severity: PurSeverity::Block,
        remediation: None,
        issued_by: String::new(),
        signature: String::new(),
    };
    assert!(h.pur.update(&p).is_err(), "unsigned must be refused");
    p.issued_by = "eab".to_string();
    p.signature = "deadbeef".to_string();
    assert!(h.pur.update(&p).is_err(), "forged must be refused");
    assert_eq!(h.pur.pattern_count(), 10);

    // a registry with no verifier refuses even a correctly signed entry
    let bare = PUR::new();
    p.signature = TestKey(SECRET).mac(&p.signing_bytes().unwrap());
    assert!(matches!(bare.update(&p), Err(PurError::NoVerifier)));

    // properly signed is accepted once, replay refused
    assert!(h.pur.update(&p).is_ok());
    assert!(matches!(h.pur.update(&p), Err(PurError::Downgrade)));
    assert_eq!(h.pur.pattern_count(), 11);
}

#[test]
fn warn_severity_pattern_yields_warning_not_reject() {
    let h = harness();
    let mut p = ProhibitedUsePattern {
        pur_id: "pur-201".to_string(),
        version: 1,
        category: "advisory".to_string(),
        evl_code: EVLCode::EVL006,
        description: "watch this capability".to_string(),
        pattern: json!({"type": "lethal_capability_check", "capabilities": ["cap:watch:*"]}),
        severity: PurSeverity::Warn,
        remediation: None,
        issued_by: "eab".to_string(),
        signature: String::new(),
    };
    p.signature = TestKey(SECRET).mac(&p.signing_bytes().unwrap());
    h.pur.update(&p).expect("signed update");
    let mut m = base_message("m9");
    m["sender"]["capabilities"] = json!(["cap:watch:thing"]);
    let r = h.evl.validate(&m);
    assert!(r.is_pass(), "{:?}", r);
    assert!(r.warnings.iter().any(|w| w.contains("PUR advisory pur-201")), "{:?}", r.warnings);
    assert!(h.eal.entries().unwrap()[0].warnings.iter().any(|w| w.contains("pur-201")));
}

#[test]
fn malformed_messages_are_rejected_with_evl014_and_logged() {
    let h = harness();
    let r = h.evl.validate(&json!("not an object"));
    assert_eq!(r.code, Some(EVLCode::EVL014));
    assert!(r.checks_performed.is_empty());

    let mut m = base_message("m10");
    m["metadata"]["tags"] = json!("healthcare"); // string instead of list: must not bypass
    let r2 = h.evl.validate(&m);
    assert_eq!(r2.code, Some(EVLCode::EVL014));

    let r3 = h.evl.validate(&json!({"message_id": "x", "message_type": "t"}));
    assert_eq!(r3.code, Some(EVLCode::EVL014));
    assert_logged_and_chain_ok(&h, 3);
}

fn robotics_task(id: &str) -> Value {
    let mut m = base_message(id);
    m["message_type"] = json!("task_request");
    m["metadata"]["tags"] = json!(["robotics"]);
    m
}

#[test]
fn physical_task_needs_verified_fresh_bound_human_approval() {
    let h = harness();
    let k = TestKey(SECRET);

    // no approval
    let r = h.evl.validate(&robotics_task("t1"));
    assert_eq!(r.code, Some(EVLCode::EVL008));

    // valid approval
    let mut m = robotics_task("t2");
    let a = approval(&k, &m, "human-1", &ts_in_seconds(-5));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    let ok = h.evl.validate(&m);
    assert!(ok.is_pass(), "{:?}", ok);

    // approval bound to another message (message_id differs; task_hash is the same)
    let mut m = robotics_task("t3");
    let other = robotics_task("other");
    let a = approval(&k, &other, "human-1", &ts_in_seconds(-5));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008));

    // expired approval
    let mut m = robotics_task("t4");
    let a = approval(&k, &m, "human-1", &ts_in_seconds(-7200));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008));

    // approval from the future
    let mut m = robotics_task("t5");
    let a = approval(&k, &m, "human-1", &ts_in_seconds(7200));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008));

    // forged signature
    let mut m = robotics_task("t6");
    let mut a = approval(&k, &m, "human-1", &ts_in_seconds(-5));
    a["signature"] = json!("forged");
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008));

    // signed content altered after signing (approved_at is covered by the signature)
    let mut m = robotics_task("t7");
    let mut a = approval(&k, &m, "human-1", &ts_in_seconds(-5));
    a["approved_at"] = json!(ts_in_seconds(-4));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008));

    // self approval
    let mut m = robotics_task("t8");
    m["sender"]["agent_id"] = json!("human-self");
    let a = approval(&k, &m, "human-self", &ts_in_seconds(-5));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008));

    // unbound approval (neither message_id nor task_hash; signing bytes cannot even be built)
    let mut m = robotics_task("t9");
    let a = json!({"approver_id": "human-1", "approved_at": ts_in_seconds(-5), "method": "mfa",
                   "signature": k.mac(b"anything")});
    assert!(EVL::approval_signing_bytes(&a).is_err());
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008));

    assert_logged_and_chain_ok(&h, 9);
}

/// Approval whose signed fields are exactly the given ones (a missing one is simply absent);
/// the signature is a valid MAC over whatever bytes the SDK can derive, or junk if it cannot.
fn partially_bound_approval(k: &TestKey, msg: &Value, with_message_id: bool, with_task_hash: bool) -> Value {
    let full = approval(k, msg, "human-1", &ts_in_seconds(-2));
    let mut a = full.clone();
    if !with_message_id {
        a.as_object_mut().expect("object").remove("message_id");
    }
    if !with_task_hash {
        a.as_object_mut().expect("object").remove("task_hash");
    }
    // the signature of the complete approval, kept as is: still must not be accepted
    a
}

#[test]
fn approval_must_carry_both_message_id_and_task_hash() {
    let h = harness();
    let k = TestKey(SECRET);

    let mut only_id = robotics_task("bb1");
    let a = partially_bound_approval(&k, &only_id, true, false);
    only_id["metadata"]["ethics"] = json!({"human_approval": a});
    let r = h.evl.validate(&only_id);
    assert_eq!(r.code, Some(EVLCode::EVL008));
    assert!(r.reason.as_deref().unwrap_or("").contains("both message_id and task_hash"), "{:?}", r);

    let mut only_hash = robotics_task("bb2");
    let a = partially_bound_approval(&k, &only_hash, false, true);
    only_hash["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&only_hash).code, Some(EVLCode::EVL008));

    // empty strings count as absent
    let mut empty_hash = robotics_task("bb3");
    let mut a = approval(&k, &empty_hash, "human-1", &ts_in_seconds(-2));
    a["task_hash"] = json!("");
    empty_hash["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(h.evl.validate(&empty_hash).code, Some(EVLCode::EVL008));

    // right message_id but the task_hash of different content
    let mut wrong_hash = robotics_task("bb4");
    let mut other = robotics_task("bb4");
    other["payload"] = json!({"action": "something else"});
    let a = approval(&k, &other, "human-1", &ts_in_seconds(-2));
    wrong_hash["metadata"]["ethics"] = json!({"human_approval": a});
    let r = h.evl.validate(&wrong_hash);
    assert_eq!(r.code, Some(EVLCode::EVL008));
    assert!(r.reason.as_deref().unwrap_or("").contains("different task"), "{:?}", r);

    // sanity: the complete approval passes
    let mut good = robotics_task("bb5");
    let a = approval(&k, &good, "human-1", &ts_in_seconds(-2));
    good["metadata"]["ethics"] = json!({"human_approval": a});
    assert!(h.evl.validate(&good).is_pass());
    assert_logged_and_chain_ok(&h, 5);
}

#[test]
fn task_hash_binding_works() {
    let h = harness();
    let k = TestKey(SECRET);
    let mut m = robotics_task("th1");
    m["payload"] = json!({"action": "move", "target": "arm-1"});
    let a = approval(&k, &m, "human-2", &ts_in_seconds(-1));
    m["metadata"]["ethics"] = json!({"human_approval": a.clone()});
    assert!(h.evl.validate(&m).is_pass());
    // same approval presented on a different payload
    m["payload"] = json!({"action": "move", "target": "arm-2"});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008));
}

#[test]
fn approval_is_single_use() {
    let h = harness();
    let k = TestKey(SECRET);
    let mut m = robotics_task("rp1");
    let a = approval(&k, &m, "human-1", &ts_in_seconds(-1));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert!(h.evl.validate(&m).is_pass());
    // exact same message and approval again: replay
    let again = h.evl.validate(&m);
    assert_eq!(again.code, Some(EVLCode::EVL008));
    assert!(again.reason.as_deref().unwrap_or("").contains("replay"), "{:?}", again);
    assert_logged_and_chain_ok(&h, 2);
}

/// Verifier that, like one which hex-decodes, accepts case and surrounding-whitespace
/// variants of the same signature.
struct LenientHexVerifier(TestKey);
impl ApprovalVerifier for LenientHexVerifier {
    fn verify_approval(&self, signing_bytes: &[u8], signature: &str, approver_id: &str) -> bool {
        self.0.verify_approval(signing_bytes, &signature.trim().to_lowercase(), approver_id)
    }
}

#[test]
fn replay_key_is_signing_bytes_hash_not_signature_string() {
    let k = TestKey(SECRET);
    for i in 0..4 {
        // fresh engine per variant: the FIRST use of any variant is accepted, then every
        // variant of the same approval is a replay
        let (pur, consent, eal) = build_parts();
        let av: Arc<dyn ApprovalVerifier> = Arc::new(LenientHexVerifier(TestKey(SECRET)));
        let evl = EVL::new(Some(pur), Some(consent), Some(eal)).expect("evl").with_approval_verifier(av);
        let mut m = robotics_task("rk1");
        let a = approval(&k, &m, "human-1", &ts_in_seconds(-1));
        let sig = a["signature"].as_str().expect("sig").to_string();
        let variants = [sig.clone(), sig.to_uppercase(), format!("  {}\n", sig), format!("\t{} ", sig.to_uppercase())];
        let signing = EVL::approval_signing_bytes(&a).expect("bytes");
        // key equals SHA3-256 of the exact canonical signing bytes
        assert_eq!(EVL::approval_replay_key(&signing), sha3_256_hex(&signing));
        let mut first = a.clone();
        first["signature"] = json!(variants[i]);
        m["metadata"]["ethics"] = json!({"human_approval": first});
        assert!(evl.validate(&m).is_pass(), "variant {} first use", i);
        for (j, again_variant) in variants.iter().enumerate() {
            let mut again = a.clone();
            again["signature"] = json!(again_variant);
            m["metadata"]["ethics"] = json!({"human_approval": again});
            let r = evl.validate(&m);
            assert_eq!(r.code, Some(EVLCode::EVL008), "variant {} then {}", i, j);
            assert!(r.reason.as_deref().unwrap_or("").contains("replay"), "variant {} then {}: {:?}", i, j, r);
        }
    }
}

#[test]
fn replay_cache_is_bounded_and_fails_closed_when_full() {
    let (pur, consent, eal) = build_parts();
    let av: Arc<dyn ApprovalVerifier> = key();
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone()))
        .expect("evl")
        .with_approval_verifier(av)
        .with_approval_replay_cache_size(2);
    let k = TestKey(SECRET);
    let mut passes = 0;
    for i in 0..4 {
        let mut m = robotics_task(&format!("full{}", i));
        let a = approval(&k, &m, "human-1", &ts_in_seconds(-1));
        m["metadata"]["ethics"] = json!({"human_approval": a});
        let r = evl.validate(&m);
        if r.is_pass() {
            passes += 1;
        } else {
            assert_eq!(r.code, Some(EVLCode::EVL008));
            assert!(r.reason.as_deref().unwrap_or("").contains("cache full"), "{:?}", r);
        }
    }
    assert_eq!(passes, 2, "the cache never grows beyond its bound and never evicts live entries");
    assert_eq!(eal.len(), 4);
    eal.verify_chain(None).expect("chain");
}

#[test]
fn invalid_signature_does_not_consume_the_replay_slot() {
    let h = harness();
    let k = TestKey(SECRET);
    let mut m = robotics_task("nc1");
    let good = approval(&k, &m, "human-1", &ts_in_seconds(-1));
    // same signature string, but over different signed content: verification fails, and the
    // signature must NOT be remembered as used
    let mut forged = good.clone();
    forged["approved_at"] = json!(ts_in_seconds(-3));
    assert_eq!(forged["signature"], good["signature"]);
    m["metadata"]["ethics"] = json!({"human_approval": forged});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL008));
    m["metadata"]["ethics"] = json!({"human_approval": good});
    assert!(h.evl.validate(&m).is_pass());
}

#[test]
fn concurrent_presentation_of_one_approval_passes_exactly_once() {
    let h = harness();
    let k = TestKey(SECRET);
    let mut m = robotics_task("cc1");
    let a = approval(&k, &m, "human-1", &ts_in_seconds(-1));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    let Harness { eal, evl, .. } = h;
    let evl = Arc::new(evl);
    let mut joins = Vec::new();
    for _ in 0..8 {
        let e = Arc::clone(&evl);
        let msg = m.clone();
        joins.push(std::thread::spawn(move || e.validate(&msg).is_pass()));
    }
    let passes = joins.into_iter().map(|j| j.join().expect("thread")).filter(|p| *p).count();
    assert_eq!(passes, 1);
    assert_eq!(eal.len(), 8);
    eal.verify_chain(None).expect("chain");
}

#[test]
fn float_payload_cannot_be_bound_and_is_denied_with_an_explicit_reason() {
    let h = harness();
    let k = TestKey(SECRET);
    let mut m = robotics_task("fl1");
    m["payload"] = json!({"speed": 1.5});
    assert_eq!(EVL::task_hash(&m), Err(CanonicalError::Float));
    // an approval claiming some task_hash cannot match: the hash is not computable
    let mut a = json!({"approver_id": "human-1", "approved_at": ts_in_seconds(-1), "method": "mfa",
                       "message_id": "fl1", "task_hash": "0".repeat(64)});
    sign_approval(&k, &mut a);
    m["metadata"]["ethics"] = json!({"human_approval": a});
    let r = h.evl.validate(&m);
    assert_eq!(r.code, Some(EVLCode::EVL008));
    assert!(r.reason.as_deref().unwrap_or("").contains("canonically hashed"), "{:?}", r);
    // integers and strings are fine
    let mut ok = robotics_task("fl2");
    ok["payload"] = json!({"speed_mm_s": 1500, "unit": "mm/s"});
    let a = approval(&k, &ok, "human-1", &ts_in_seconds(-1));
    ok["metadata"]["ethics"] = json!({"human_approval": a});
    assert!(h.evl.validate(&ok).is_pass());
}

#[test]
fn approval_signing_bytes_cover_exactly_the_four_bound_fields() {
    let k = TestKey(SECRET);
    let m = robotics_task("sb1");
    let a = approval(&k, &m, "human-1", "2026-11-05T12:00:00.000Z");
    let bytes = EVL::approval_signing_bytes(&a).expect("bytes");
    let text = String::from_utf8(bytes).expect("utf8");
    assert!(text.starts_with("{\"approved_at\":\"2026-11-05T12:00:00.000Z\",\"approver_id\":\"human-1\",\"message_id\":\"sb1\",\"task_hash\":\""), "{}", text);
    assert!(!text.contains("method") && !text.contains("signature"));
    for missing in ["message_id", "task_hash", "approver_id", "approved_at"].iter() {
        let mut b = a.clone();
        b.as_object_mut().expect("object").remove(*missing);
        assert!(EVL::approval_signing_bytes(&b).is_err(), "{} must be required", missing);
    }
}

#[test]
fn approvals_are_rejected_without_an_approval_verifier() {
    let (pur, consent, eal) = build_parts();
    let evl = EVL::new(Some(pur), Some(consent), Some(eal)).expect("evl");
    let k = TestKey(SECRET);
    let mut m = robotics_task("nv1");
    let a = approval(&k, &m, "human-1", &ts_in_seconds(-1));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    assert_eq!(evl.validate(&m).code, Some(EVLCode::EVL008));
}

#[test]
fn strict_bias_rejects_and_advisory_warns() {
    let (pur, consent, eal) = build_parts();
    let strict = EVL::new(Some(pur.clone()), Some(consent.clone()), Some(eal.clone()))
        .expect("evl")
        .with_strict_bias(true);
    let advisory = EVL::new(Some(pur), Some(consent), Some(eal.clone())).expect("evl");
    let mut m = base_message("b1");
    m["payload"] = json!({"knowledge_type": "insight"});
    m["metadata"]["ethics"] = json!({"risk_tier": "high"});
    let r = strict.validate(&m);
    assert_eq!(r.code, Some(EVLCode::EVL013));
    let w = advisory.validate(&m);
    assert!(w.is_pass());
    assert!(w.warnings.iter().any(|x| x.contains("bias_disclosure")));
    // disclosure present: strict passes
    m["metadata"]["ethics"] = json!({"risk_tier": "high", "bias_disclosure": {"known_biases": ["x"]}});
    assert!(strict.validate(&m).is_pass());
    eal.verify_chain(None).expect("chain");
}

#[test]
fn synthetic_content_requires_complete_label() {
    let h = harness();
    let mut m = base_message("s1");
    m["payload"] = json!({"is_synthetic": true});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL011));

    m["metadata"]["ethics"] = json!({"synthetic_content": {"is_synthetic": true}});
    let r = h.evl.validate(&m);
    assert_eq!(r.code, Some(EVLCode::EVL011));
    assert!(r.reason.unwrap().contains("missing"));

    let label = json!({
        "is_synthetic": true, "generation_method": "llm",
        "generating_agent": "did:a", "generated_at": "2026-11-05T12:00:00.000Z"
    });
    m["metadata"]["ethics"] = json!({"synthetic_content": label});
    assert!(h.evl.validate(&m).is_pass());

    // label says "not synthetic"
    let bad = json!({
        "is_synthetic": false, "generation_method": "llm",
        "generating_agent": "did:a", "generated_at": "2026-11-05T12:00:00.000Z"
    });
    m["metadata"]["ethics"] = json!({"synthetic_content": bad});
    assert_eq!(h.evl.validate(&m).code, Some(EVLCode::EVL011));
}

struct Breaker {
    trigger: bool,
    fail: bool,
}

impl CascadeBreaker for Breaker {
    fn record_propagation(&self, _message_id: &str, _sender: &str) {}
    fn check(&self, _message_id: &str) -> Result<bool, String> {
        if self.fail {
            Err("boom".to_string())
        } else {
            Ok(self.trigger)
        }
    }
}

fn evl_with_breaker(trigger: bool, fail: bool) -> (EVL, Arc<EAL>) {
    let (pur, consent, eal) = build_parts();
    let b: Arc<dyn CascadeBreaker> = Arc::new(Breaker { trigger, fail });
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone()))
        .expect("evl")
        .with_cascade_breaker(b)
        .with_mode(EVLMode::full())
        .expect("mode");
    (evl, eal)
}

#[test]
fn cascade_breaker_trigger_rejects_with_evl012() {
    let (evl, eal) = evl_with_breaker(true, false);
    let r = evl.validate(&base_message("c1"));
    assert_eq!(r.code, Some(EVLCode::EVL012));
    assert_eq!(r.checks_performed.last().map(|s| s.as_str()), Some("cascade_check"));
    assert_eq!(eal.len(), 1);

    let (evl2, _) = evl_with_breaker(false, false);
    let ok = evl2.validate(&base_message("c2"));
    assert!(ok.is_pass());
    assert_eq!(ok.checks_performed.len(), 6);
}

#[test]
fn internal_error_becomes_evl015_reject_and_is_logged() {
    let (evl, eal) = evl_with_breaker(false, true);
    let r = evl.validate(&base_message("e1"));
    assert!(!r.is_pass());
    assert_eq!(r.code, Some(EVLCode::EVL015));
    // steps that ran before the failure are recorded; the failing step is not
    assert_eq!(r.checks_performed.len(), 5);
    assert!(!r.checks_performed.iter().any(|c| c == "cascade_check"));
    assert_eq!(eal.len(), 1);
    eal.verify_chain(None).expect("chain");
}

struct FailSigner;
impl Signer for FailSigner {
    fn sign(&self, _message: &[u8]) -> Result<String, String> {
        Err("hsm offline".to_string())
    }
}

#[test]
fn audit_log_failure_never_yields_pass() {
    let pv: Arc<dyn PurVerifier> = key();
    let pur = Arc::new(PUR::new().with_verifier(pv));
    pur.load_defaults();
    let cv: Arc<dyn ConsentVerifier> = key();
    let consent = Arc::new(ConsentManager::new(Some(cv)));
    let signer: Arc<dyn Signer> = Arc::new(FailSigner);
    let eal = Arc::new(EAL::new("n").with_signer(signer));
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone())).expect("evl");
    let r = evl.validate(&base_message("f1"));
    assert!(!r.is_pass());
    assert_eq!(r.code, Some(EVLCode::EVL015));
    assert_eq!(eal.len(), 0);
}

#[test]
fn eal_chain_tamper_and_truncation_detected_externally() {
    let h = harness();
    for i in 0..4 {
        h.evl.validate(&base_message(&format!("x{}", i)));
    }
    let pinned = h.eal.anchor().expect("anchor");
    assert_eq!(pinned.length, 4);
    let entries = h.eal.entries().expect("entries");
    let k = TestKey(SECRET);
    assert!(verify_entries_against(&entries, Some(&k as &dyn Verifier), &pinned).is_ok());

    let mut edited = entries.clone();
    edited[1].evl_result = "REJECT".to_string();
    assert!(verify_entries(&edited, Some(&k as &dyn Verifier)).is_err());

    let truncated = &entries[..3];
    assert!(verify_entries(truncated, Some(&k as &dyn Verifier)).is_ok());
    assert!(matches!(
        verify_entries_against(truncated, Some(&k as &dyn Verifier), &pinned),
        Err(EalError::Truncated { .. })
    ));

    // re-signing an edited entry with the right key still breaks the chain links after it
    let mut resigned = entries.clone();
    resigned[1].evl_reason = Some("rewritten".to_string());
    let bytes = resigned[1].signing_bytes().unwrap();
    resigned[1].signature = Some(k.mac(&bytes));
    assert!(verify_entries(&resigned, Some(&k as &dyn Verifier)).is_err());

    // the live log is unaffected
    h.eal.verify_chain(Some(&pinned)).expect("live chain");
}

#[test]
fn concurrent_logging_keeps_a_single_chain() {
    let h = harness();
    // move the parts out explicitly: no partial move of `h` is left behind
    let Harness { eal, evl, .. } = h;
    let evl = Arc::new(evl);
    let mut handles = Vec::new();
    for t in 0..4 {
        let e = Arc::clone(&evl);
        handles.push(std::thread::spawn(move || {
            for i in 0..10 {
                let r = e.validate(&base_message(&format!("th{}-{}", t, i)));
                assert!(r.is_pass(), "{:?}", r);
            }
        }));
    }
    for j in handles {
        j.join().expect("thread");
    }
    assert_eq!(eal.len(), 40);
    // the chain verifies end to end (linkage + every signature + tracked anchor)
    eal.verify_chain(None).expect("single linear chain");
    let entries = eal.entries().expect("entries");
    assert_eq!(entries.len(), 40);
    let k = TestKey(SECRET);
    let head = verify_entries(&entries, Some(&k as &dyn Verifier)).expect("external verification");
    let anchor = eal.anchor().expect("anchor");
    assert_eq!(anchor.length, 40);
    assert_eq!(anchor.head, head);
    verify_entries_against(&entries, Some(&k as &dyn Verifier), &anchor).expect("anchored");
    // every message logged exactly once, ids unique
    let mut ids: Vec<String> = entries.iter().map(|e| e.message_id.clone()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 40);
    let mut eal_ids: Vec<String> = entries.iter().map(|e| e.eal_id.clone()).collect();
    eal_ids.sort();
    eal_ids.dedup();
    assert_eq!(eal_ids.len(), 40);
}

struct PanicBreaker;
impl CascadeBreaker for PanicBreaker {
    fn record_propagation(&self, _message_id: &str, _sender: &str) {}
    fn check(&self, _message_id: &str) -> Result<bool, String> {
        panic!("breaker exploded");
    }
}

struct PanicApprovalVerifier;
impl ApprovalVerifier for PanicApprovalVerifier {
    fn verify_approval(&self, _signing_bytes: &[u8], _signature: &str, _approver_id: &str) -> bool {
        panic!("verifier exploded");
    }
}

struct PanicClassifier;
impl RiskClassifier for PanicClassifier {
    fn classify(&self, _domains: &[String], _capabilities: &[String]) -> Result<RiskTier, String> {
        panic!("classifier exploded");
    }
}

struct PanicSigner;
impl Signer for PanicSigner {
    fn sign(&self, _message: &[u8]) -> Result<String, String> {
        panic!("signer exploded");
    }
}

#[test]
fn panicking_cascade_breaker_becomes_evl015_and_is_logged() {
    let (pur, consent, eal) = build_parts();
    let b: Arc<dyn CascadeBreaker> = Arc::new(PanicBreaker);
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone()))
        .expect("evl")
        .with_cascade_breaker(b)
        .with_mode(EVLMode::full())
        .expect("mode");
    let r = evl.validate(&base_message("pn1"));
    assert!(!r.is_pass());
    assert_eq!(r.code, Some(EVLCode::EVL015));
    assert!(!r.checks_performed.iter().any(|c| c == "cascade_check"));
    // the engine stays usable and the failure was logged on a valid chain
    let r2 = evl.validate(&base_message("pn2"));
    assert_eq!(r2.code, Some(EVLCode::EVL015));
    assert_eq!(eal.len(), 2);
    eal.verify_chain(None).expect("chain");
    assert_eq!(eal.entries().expect("entries")[0].evl_code.as_deref(), Some("EVL-015"));
}

#[test]
fn panicking_approval_verifier_becomes_evl008_without_consuming_the_approval() {
    let (pur, consent, eal) = build_parts();
    let bad: Arc<dyn ApprovalVerifier> = Arc::new(PanicApprovalVerifier);
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone())).expect("evl").with_approval_verifier(bad);
    let k = TestKey(SECRET);
    let mut m = robotics_task("pv1");
    let a = approval(&k, &m, "human-1", &ts_in_seconds(-1));
    m["metadata"]["ethics"] = json!({"human_approval": a});
    let r = evl.validate(&m);
    // same code as Python/TS/Go: an approval-invalid deny, not an internal error
    assert_eq!(r.code, Some(EVLCode::EVL008));
    assert!(r.reason.as_deref().unwrap_or("").contains("signature invalid"), "{:?}", r);
    let again = evl.validate(&m);
    assert_eq!(again.code, Some(EVLCode::EVL008));
    assert!(!again.reason.as_deref().unwrap_or("").contains("replay"), "{:?}", again); // nothing was recorded
    eal.verify_chain(None).expect("chain");
    assert_eq!(eal.len(), 2);
}

#[test]
fn panicking_risk_classifier_becomes_evl015() {
    let (pur, consent, eal) = build_parts();
    let c: Arc<dyn RiskClassifier> = Arc::new(PanicClassifier);
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone())).expect("evl").with_risk_classifier(c);
    let r = evl.validate(&base_message("pc1"));
    assert_eq!(r.code, Some(EVLCode::EVL015));
    assert!(r.checks_performed.is_empty());
    eal.verify_chain(None).expect("chain");
    assert_eq!(eal.len(), 1);
}

#[test]
fn panicking_signer_poisons_the_log_but_never_yields_pass_or_panics() {
    let pv: Arc<dyn PurVerifier> = key();
    let pur = Arc::new(PUR::new().with_verifier(pv));
    pur.load_defaults();
    let cv: Arc<dyn ConsentVerifier> = key();
    let consent = Arc::new(ConsentManager::new(Some(cv)));
    let signer: Arc<dyn Signer> = Arc::new(PanicSigner);
    let eal = Arc::new(EAL::new("n").with_signer(signer));
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone())).expect("evl");
    for i in 0..3 {
        let r = evl.validate(&base_message(&format!("ps{}", i)));
        assert!(!r.is_pass());
        assert_eq!(r.code, Some(EVLCode::EVL015));
    }
    assert_eq!(eal.len(), 0);
}

#[test]
fn panicking_pur_clock_is_contained_and_the_engine_keeps_working() {
    // (Poisoned PUR/consent/approval mutexes are recovered with `into_inner`, never unwrapped;
    // a user-supplied callback is the only place a panic can originate, and it is contained.)
    let pv: Arc<dyn PurVerifier> = key();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c2 = Arc::clone(&calls);
    let clock: Box<dyn Fn() -> f64 + Send + Sync> = Box::new(move || {
        if c2.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            panic!("clock exploded");
        }
        1000.0
    });
    let pur = Arc::new(PUR::new().with_verifier(pv).with_clock(clock));
    pur.load_defaults();
    let (_p, consent, eal) = build_parts();
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone())).expect("evl");
    let mut m = base_message("po1");
    m["metadata"]["tags"] = json!(["trading"]);
    m["payload"] = json!({"signal": "BUY", "instrument": "XYZ"});
    let first = evl.validate(&m);
    assert_eq!(first.code, Some(EVLCode::EVL015)); // the panic is contained
    let second = evl.validate(&m); // still works after the contained panic
    assert_ne!(second.code, Some(EVLCode::EVL015), "{:?}", second);
    eal.verify_chain(None).expect("chain");
}

#[test]
fn risk_tier_escalates_mode_and_unknown_tier_is_strict() {
    let (pur, consent, eal) = build_parts();
    let evl = EVL::new(Some(pur), Some(consent), Some(eal))
        .expect("evl")
        .with_mode(EVLMode::minimal())
        .expect("mode");
    let m = base_message("r1");
    let r = evl.validate(&m);
    // minimal mode but no declared tier: only steps 1 and 2 run
    assert_eq!(r.checks_performed, vec!["prohibited_use_scan".to_string(), "consent_verification".to_string()]);
    let mut m2 = base_message("r2");
    m2["metadata"]["ethics"] = json!({"risk_tier": "bogus"});
    let r2 = evl.validate(&m2);
    assert_eq!(r2.checks_performed.len(), 5);
}

#[test]
fn physical_gate_fails_closed_on_the_message_type() {
    let h = harness();
    for (i, mt) in ["Task_Request", "TASK_REQUEST", "task_request ", "command", "execute", "x"].iter().enumerate() {
        let mut m = robotics_task(&format!("mt{i}"));
        m["message_type"] = json!(mt);
        let r = h.evl.validate(&m);
        assert_eq!(r.code, Some(EVLCode::EVL008), "{mt:?}");
    }
    for (i, mt) in ["knowledge_share", "Status", "cascade", " bond_revoke ", "decommission_notice", "ethics_report", "pur_update", "cascade_alert"].iter().enumerate() {
        let mut m = robotics_task(&format!("ok{i}"));
        m["message_type"] = json!(mt);
        let r = h.evl.validate(&m);
        assert!(r.is_pass(), "{mt:?}: {:?}", r);
    }
}

struct EmptySigner;
impl Signer for EmptySigner {
    fn sign(&self, _message: &[u8]) -> Result<String, String> {
        Ok(String::new())
    }
}

#[test]
fn a_signer_that_returns_nothing_never_writes_an_unsigned_entry() {
    let pv: Arc<dyn PurVerifier> = key();
    let pur = Arc::new(PUR::new().with_verifier(pv));
    pur.load_defaults();
    let cv: Arc<dyn ConsentVerifier> = key();
    let consent = Arc::new(ConsentManager::new(Some(cv)));
    let signer: Arc<dyn Signer> = Arc::new(EmptySigner);
    let eal = Arc::new(EAL::new("n").with_signer(signer));
    let evl = EVL::new(Some(pur), Some(consent), Some(eal.clone())).expect("evl");
    let r = evl.validate(&base_message("e1"));
    assert!(!r.is_pass());
    assert_eq!(r.code, Some(EVLCode::EVL015));
    assert_eq!(eal.len(), 0);
}
