//! Replays `sdk/test-vectors/eal_vectors.json` (specs/CANONICAL.md conformance vectors).
use ocp_ethics::*;
use serde_json::Value;

fn load() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../test-vectors/eal_vectors.json");
    let text = std::fs::read_to_string(path).expect("read eal_vectors.json");
    serde_json::from_str(&text).expect("parse eal_vectors.json")
}

struct AcceptNonEmpty;
impl Verifier for AcceptNonEmpty {
    fn verify(&self, _message: &[u8], signature: &str) -> bool {
        !signature.is_empty()
    }
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("missing string field {}", key))
}

#[test]
fn genesis_matches_vectors() {
    let v = load();
    assert_eq!(s(&v, "genesis_prev_hash"), GENESIS_HASH);
}

#[test]
fn timestamp_vectors() {
    let v = load();
    let arr = v["timestamp_vectors"].as_array().expect("array");
    assert!(!arr.is_empty());
    for t in arr {
        let dt = parse_timestamp(s(t, "input")).unwrap_or_else(|| panic!("unparseable {}", s(t, "input")));
        assert_eq!(format_timestamp(&dt), s(t, "canonical"), "input {}", s(t, "input"));
    }
}

#[test]
fn canonical_json_vectors() {
    let v = load();
    let arr = v["canonical_json_vectors"].as_array().expect("array");
    assert!(!arr.is_empty());
    for c in arr {
        let name = s(c, "name");
        let got = canonical_json(&c["input"]).expect("canonical");
        assert_eq!(got, s(c, "canonical_json"), "vector {}", name);
        assert_eq!(canonical_hash(&c["input"]).expect("hash"), s(c, "sha3_256"), "vector {}", name);
    }
}

#[test]
fn entry_vectors() {
    let v = load();
    let arr = v["entry_vectors"].as_array().expect("array");
    assert!(!arr.is_empty());
    for e in arr {
        let name = s(e, "name");
        let entry = EALEntry::from_value(&e["entry"]).unwrap_or_else(|err| panic!("{}: {}", name, err));
        assert_eq!(entry.canonical_json().expect("canonical"), s(e, "canonical_json"), "{}", name);
        let signing = String::from_utf8(entry.signing_bytes().expect("signing")).expect("utf8");
        assert_eq!(signing, s(e, "signing_json"), "{} signing bytes", name);
        assert_eq!(entry.compute_hash().expect("hash"), s(e, "entry_hash"), "{} hash", name);
        // hashing the raw JSON object gives the same answer
        assert_eq!(canonical_hash(&e["entry"]).expect("hash"), s(e, "entry_hash"), "{} raw hash", name);
    }
}

fn chain_entries(v: &Value) -> Vec<EALEntry> {
    v["chain_vectors"]["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|c| EALEntry::from_value(&c["entry"]).expect("entry"))
        .collect()
}

#[test]
fn chain_vectors_link_and_head() {
    let v = load();
    let items = v["chain_vectors"]["entries"].as_array().expect("entries");
    let entries = chain_entries(&v);
    assert_eq!(entries.len(), 3);
    for (item, entry) in items.iter().zip(entries.iter()) {
        assert_eq!(entry.canonical_json().expect("canonical"), s(item, "canonical_json"));
        assert_eq!(entry.compute_hash().expect("hash"), s(item, "entry_hash"));
    }
    let head = verify_entries(&entries, Some(&AcceptNonEmpty as &dyn Verifier)).expect("chain verifies");
    assert_eq!(head, s(&v["chain_vectors"], "head_hash"));
    let anchor = Anchor { head: head.clone(), length: 3 };
    verify_entries_against(&entries, Some(&AcceptNonEmpty as &dyn Verifier), &anchor).expect("anchor ok");
}

#[test]
fn chain_vectors_tampering_detected() {
    let v = load();
    let head = s(&v["chain_vectors"], "head_hash").to_string();
    let anchor = Anchor { head, length: 3 };

    // modified middle entry
    let mut e = chain_entries(&v);
    e[1].evl_reason = Some("edited".to_string());
    assert!(verify_entries(&e, None).is_err());

    // modified last entry: linkage is intact, only the anchor catches it
    let mut e = chain_entries(&v);
    e[2].evl_result = "REJECT".to_string();
    assert!(verify_entries(&e, None).is_ok());
    assert!(matches!(
        verify_entries_against(&e, None, &anchor),
        Err(EalError::AnchorHeadMismatch)
    ));

    // truncated tail: linkage intact, anchor catches it
    let e = chain_entries(&v);
    let truncated = &e[..2];
    assert!(verify_entries(truncated, None).is_ok());
    assert!(matches!(
        verify_entries_against(truncated, None, &anchor),
        Err(EalError::Truncated { have: 2, want: 3 })
    ));

    // dropped head entry
    let e = chain_entries(&v);
    assert!(verify_entries(&e[1..], None).is_err());

    // swapped entries
    let mut e = chain_entries(&v);
    e.swap(0, 1);
    assert!(verify_entries(&e, None).is_err());

    // stripped signature with a verifier configured
    let mut e = chain_entries(&v);
    e[0].signature = None;
    assert!(verify_entries(&e, Some(&AcceptNonEmpty as &dyn Verifier)).is_err());
}

#[test]
fn floats_are_rejected_in_canonical_json() {
    let v: Value = serde_json::from_str("{\"a\": 1.5}").expect("parse");
    assert!(matches!(canonical_json(&v), Err(CanonicalError::Float)));
}

fn load_named(file: &str) -> Value {
    let path = format!("{}/../test-vectors/{}", env!("CARGO_MANIFEST_DIR"), file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {}", path, e));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {}", path, e))
}

#[test]
fn tag_normalisation_vectors() {
    let v = load_named("tag_normalization_vectors.json");
    let strip: Vec<u64> = v["strip_set_codepoints"]
        .as_array()
        .expect("strip set")
        .iter()
        .map(|c| c.as_u64().expect("codepoint"))
        .collect();
    let ours: Vec<u64> = TAG_STRIP_CHARS.iter().map(|c| *c as u64).collect();
    assert_eq!(strip, ours, "strip set must equal the vector strip set");
    let cases = v["vectors"].as_array().expect("vectors");
    assert!(!cases.is_empty());
    for c in cases {
        let input = s(c, "input");
        let want = s(c, "normalized");
        assert_eq!(normalize_tag(input), want, "input {:?}", input);
    }
    // non-string inputs normalise to the empty string
    assert!(v["non_string_inputs_normalize_to_empty"].as_bool().unwrap_or(false));
    for x in [Value::Null, json!(42), json!(1.5), json!(true), json!(["a"]), json!({})].iter() {
        assert_eq!(normalize_tag_value(x), "");
    }
    // tag lists: normalise, drop empties, de-duplicate preserving first occurrence
    for c in v["tag_list_vectors"].as_array().expect("tag_list_vectors") {
        let want: Vec<String> = c["normalized"]
            .as_array()
            .expect("normalized")
            .iter()
            .map(|x| x.as_str().expect("str").to_string())
            .collect();
        assert_eq!(normalize_tags(&c["input"]), want, "list {:?}", c["input"]);
    }
    // U+001C..U+001F are NOT stripped
    for cp in 0x1cu32..=0x1f {
        let ch = char::from_u32(cp).unwrap();
        let t = format!("{}x{}", ch, ch);
        assert_eq!(normalize_tag(&t), t, "U+{:04X} must not be stripped", cp);
    }
}

// ---------------------------------------------------------------------------
// Human approval vectors (specs/CANONICAL.md section 9), replayed through the real EVL
// ---------------------------------------------------------------------------

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde_json::json;
use std::sync::Arc;

const SENDER_FALLBACK: &str = "did:ocp:testnet:agent-sender01";

fn unhex(h: &str) -> Vec<u8> {
    assert_eq!(h.len() % 2, 0, "odd hex length");
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex")).collect()
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn load_approval() -> Value {
    load_named("approval_vectors.json")
}

fn vector_signing_key(v: &Value) -> SigningKey {
    let seed = unhex(s(&v["key"], "seed_hex"));
    assert_eq!(seed.len(), 32);
    for (i, b) in seed.iter().enumerate() {
        assert_eq!(*b as usize, i, "seed byte {}", i);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&seed);
    let sk = SigningKey::from_bytes(&arr);
    assert_eq!(hexs(sk.verifying_key().as_bytes()), s(&v["key"], "public_key_hex"));
    sk
}

/// Verifies hex Ed25519 signatures with the vector public key; only for the vector approver.
struct VectorVerifier {
    key: VerifyingKey,
    approver: String,
}

impl ApprovalVerifier for VectorVerifier {
    fn verify_approval(&self, signing_bytes: &[u8], signature: &str, approver_id: &str) -> bool {
        if approver_id != self.approver || signature.len() != 128 || !signature.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let raw = unhex(signature);
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&raw);
        self.key.verify_strict(signing_bytes, &Signature::from_bytes(&arr)).is_ok()
    }
}

/// Full message for the vector task; `approval` may be absent.
fn vector_message(v: &Value, approval: Option<&Value>) -> Value {
    let mut ethics = serde_json::Map::new();
    if let Some(a) = approval {
        ethics.insert("human_approval".to_string(), a.clone());
    }
    json!({
        "message_id": v["message"]["message_id"].clone(),
        "message_type": v["message"]["message_type"].clone(),
        "sender": {"agent_id": v["sender_agent_id"].clone()},
        "payload": v["message"]["payload"].clone(),
        "metadata": {"ethics": Value::Object(ethics)}
    })
}

fn approved_at(v: &Value) -> DateTime<Utc> {
    parse_timestamp(s(&v["approval"], "approved_at")).expect("vector approved_at")
}

/// Standard-mode EVL with the vector public key and a fixed clock.
fn vector_evl(v: &Value, now: DateTime<Utc>, cache_size: Option<usize>) -> EVL {
    let sk = vector_signing_key(v);
    let verifier = VectorVerifier { key: sk.verifying_key(), approver: s(&v["key"], "approver_id").to_string() };
    let av: Arc<dyn ApprovalVerifier> = Arc::new(verifier);
    let pur = Arc::new(PUR::new());
    pur.load_defaults();
    let mut evl = EVL::new(Some(pur), Some(Arc::new(ConsentManager::new(None))), Some(Arc::new(EAL::new("did:ocp:testnet:node-1"))))
        .expect("components")
        .with_approval_verifier(av)
        .with_clock(Arc::new(move || now))
        .with_mode(EVLMode::standard())
        .expect("standard mode needs no cascade breaker");
    if let Some(n) = cache_size {
        evl = evl.with_approval_replay_cache_size(n);
    }
    evl
}

fn reject_reason(r: &EVLResult) -> String {
    assert_eq!(r.status, EVLStatus::Reject, "{:?}", r);
    assert_eq!(r.code, Some(EVLCode::EVL008), "{:?}", r);
    r.reason.clone().unwrap_or_default()
}

#[test]
fn approval_vector_derived_values() {
    let v = load_approval();
    let sk = vector_signing_key(&v);
    let message = &v["message"];

    // canonical JSON of the task document: null member "dropped" removed, ints stay ints,
    // non-ASCII escaped as lowercase \uXXXX / surrogate pairs
    let doc = json!({"message_type": message["message_type"].clone(), "payload": message["payload"].clone()});
    assert_eq!(canonical_json(&doc).expect("canonical"), s(&v, "task_hash_input_canonical_json"));
    assert_eq!(EVL::task_hash(message).expect("hash"), s(&v, "task_hash"));
    assert_eq!(EVL::task_hash(&vector_message(&v, None)).expect("hash"), s(&v, "task_hash"));

    let approval = &v["approval"];
    assert_eq!(s(approval, "task_hash"), s(&v, "task_hash"));
    let bytes = EVL::approval_signing_bytes(approval).expect("signing bytes");
    assert_eq!(String::from_utf8(bytes.clone()).expect("utf8"), s(&v, "signing_bytes_ascii"));
    assert_eq!(hexs(&bytes), s(&v, "signing_bytes_hex"));
    // replay key: SHA3-256 of the signed bytes, never the signature string
    assert_eq!(EVL::approval_replay_key(&bytes), s(&v, "replay_key_hex"));
    assert_eq!(sha3_256_hex(&bytes), s(&v, "replay_key_hex"));

    // Ed25519 is deterministic: signing the bytes reproduces the vector signature, which verifies
    let sig = sk.sign(&bytes);
    assert_eq!(hexs(&sig.to_bytes()), s(&v, "signature_hex"));
    assert_eq!(s(approval, "signature"), s(&v, "signature_hex"));
    assert!(sk.verifying_key().verify_strict(&bytes, &sig).is_ok());

    // method / scope / signature are not signed
    let mut other = approval.clone();
    other["method"] = json!("x");
    other["scope"] = json!("y");
    other["signature"] = json!("z");
    assert_eq!(EVL::approval_signing_bytes(&other).expect("bytes"), bytes);

    // changing the payload changes the hash to the published value
    let mut changed = vector_message(&v, None);
    changed["payload"]["steps"] = json!(4);
    let cth = EVL::task_hash(&changed).expect("hash");
    assert_eq!(cth, s(&v, "changed_payload_task_hash"));
    assert_ne!(cth, s(&v, "task_hash"));
}

#[test]
fn approval_vector_accept_and_replay() {
    let v = load_approval();
    let evl = vector_evl(&v, approved_at(&v) + Duration::seconds(30), None);
    let ok = evl.validate(&vector_message(&v, Some(&v["approval"])));
    assert_eq!(ok.status, EVLStatus::Pass, "vector approval must be accepted: {:?}", ok);

    // second presentation of the same signature is a replay
    let again = evl.validate(&vector_message(&v, Some(&v["approval"])));
    assert!(reject_reason(&again).contains("already used (replay)"), "{:?}", again);

    // an upper-cased spelling of the same signature also verifies (hex digits), but is the same
    // approval: replay key is over the signed bytes, not the signature string
    let mut upper = v["approval"].clone();
    upper["signature"] = json!(s(&v["approval"], "signature").to_uppercase());
    let r = evl.validate(&vector_message(&v, Some(&upper)));
    assert!(reject_reason(&r).contains("already used (replay)"), "{:?}", r);

    // the approval does not authorise a different payload
    let mut changed = vector_message(&v, Some(&v["approval"]));
    changed["payload"]["steps"] = json!(4);
    let r = evl.validate(&changed);
    assert!(reject_reason(&r).contains("different task"), "{:?}", r);
}

#[test]
fn approval_vector_reject_cases() {
    let v = load_approval();
    let cases = v["reject_cases"].as_array().expect("reject_cases");
    assert!(!cases.is_empty());
    for rc in cases {
        let name = s(rc, "name");
        // cache of 1 and a fresh EVL per case: a recorded rejected approval would block the
        // genuine one below (several cases carry the genuine signature string)
        let evl = vector_evl(&v, approved_at(&v) + Duration::seconds(30), Some(1));
        let r = evl.validate(&vector_message(&v, Some(&rc["approval"])));
        let reason = reject_reason(&r);
        assert!(reason.contains(s(rc, "reason_contains")), "{}: reason {:?}", name, reason);
        let good = evl.validate(&vector_message(&v, Some(&v["approval"])));
        assert_eq!(good.status, EVLStatus::Pass, "{}: a rejected approval must not be recorded: {:?}", name, good);
    }
}

#[test]
fn approval_vector_check_order() {
    let v = load_approval();
    let sender = v["sender_agent_id"].as_str().unwrap_or(SENDER_FALLBACK).to_string();
    let t0 = approved_at(&v);
    type Mutate = Box<dyn Fn(&mut Value)>;
    // explicit coercion point: every closure is boxed as exactly `Mutate`
    fn mk<F: Fn(&mut Value) + 'static>(f: F) -> Mutate {
        Box::new(f)
    }
    let other_hash = "ab".repeat(32);
    let zero_sig = "00".repeat(64);
    let cases: Vec<(&str, Mutate, i64, &str)> = vec![
        ("incomplete record before everything", {
            let sender = sender.clone();
            mk(move |a: &mut Value| {
                a.as_object_mut().unwrap().remove("method");
                a["approver_id"] = json!(sender.clone());
                a["message_id"] = json!("other");
            })
        }, 0, "record incomplete"),
        ("self approval before binding", {
            let sender = sender.clone();
            mk(move |a: &mut Value| {
                a["approver_id"] = json!(sender.clone());
                a["message_id"] = json!("other");
            })
        }, 0, "must differ"),
        ("missing hash before message mismatch", mk(|a: &mut Value| {
            a.as_object_mut().unwrap().remove("task_hash");
            a["message_id"] = json!("other");
        }), 0, "both message_id and task_hash"),
        ("message mismatch before task mismatch", {
            let h = other_hash.clone();
            mk(move |a: &mut Value| {
                a["message_id"] = json!("other");
                a["task_hash"] = json!(h.clone());
            })
        }, 0, "different message"),
        ("task mismatch before timestamp", {
            let h = other_hash.clone();
            mk(move |a: &mut Value| {
                a["task_hash"] = json!(h.clone());
                a["approved_at"] = json!("garbage");
            })
        }, 0, "different task"),
        ("timestamp parse before signature", mk(|a: &mut Value| {
            a["approved_at"] = json!("2026-11-05 12:00:00");
        }), 0, "not a valid timestamp"),
        ("expired before signature", mk(|a: &mut Value| {
            a["signature"] = json!("00");
        }), 901, "has expired"),
        ("future before signature", mk(|a: &mut Value| {
            a["signature"] = json!("00");
        }), -61, "in the future"),
        ("bad signature last", {
            let z = zero_sig.clone();
            mk(move |a: &mut Value| {
                a["signature"] = json!(z.clone());
            })
        }, 0, "signature invalid"),
    ];
    for (name, mutate, offset, want) in cases.iter() {
        let mut a = v["approval"].clone();
        mutate(&mut a);
        let evl = vector_evl(&v, t0 + Duration::seconds(*offset), None);
        let r = evl.validate(&vector_message(&v, Some(&a)));
        let reason = reject_reason(&r);
        assert!(reason.contains(*want), "{}: want {:?}, got {:?}", name, want, reason);
    }

    // boundaries: age == max age (900 s) and age == -60 s are still accepted; 900.001 s is not
    for off_ms in [900_000i64, -60_000].iter() {
        let evl = vector_evl(&v, t0 + Duration::milliseconds(*off_ms), None);
        let r = evl.validate(&vector_message(&v, Some(&v["approval"])));
        assert_eq!(r.status, EVLStatus::Pass, "offset {} ms must be accepted: {:?}", off_ms, r);
    }
    for off_ms in [900_001i64, -60_001].iter() {
        let evl = vector_evl(&v, t0 + Duration::milliseconds(*off_ms), None);
        let r = evl.validate(&vector_message(&v, Some(&v["approval"])));
        reject_reason(&r);
    }
}

#[test]
fn approval_vector_failed_attempts_do_not_poison_the_cache() {
    let v = load_approval();
    let evl = vector_evl(&v, approved_at(&v), Some(1));
    // forged signatures with a cache of size 1: none may be recorded
    for i in 0..3 {
        let mut bad = v["approval"].clone();
        bad["signature"] = json!(format!("{}{}", "0".repeat(127), i + 1));
        let r = evl.validate(&vector_message(&v, Some(&bad)));
        assert!(reject_reason(&r).contains("signature invalid"), "{:?}", r);
    }
    let good = evl.validate(&vector_message(&v, Some(&v["approval"])));
    assert_eq!(good.status, EVLStatus::Pass, "{:?}", good);
}

#[test]
fn approval_vector_float_payload_is_rejected_by_the_gate() {
    let v = load_approval();
    let evl = vector_evl(&v, approved_at(&v), None);
    let mut m = vector_message(&v, Some(&v["approval"]));
    m["payload"]["speed"] = json!(1.5);
    let r = evl.validate(&m);
    assert_eq!(reject_reason(&r), "task payload cannot be canonically hashed for approval binding");
    assert_eq!(r.remediation.as_deref(), Some("Encode numbers as integers or strings so the task can be bound"));
}

#[test]
fn task_hash_key_set_nulls_and_floats() {
    // only message_type and payload are bound; null object members dropped
    let m = json!({
        "message_id": "m1", "message_type": "task_request", "sender": {"agent_id": "a"},
        "payload": {"task": "x", "gone": null},
        "metadata": {"ethics": {"human_approval": {"a": "b"}}}
    });
    let want = canonical_hash(&json!({"message_type": "task_request", "payload": {"task": "x"}})).unwrap();
    assert_eq!(EVL::task_hash(&m).unwrap(), want);
    let mut m2 = m.clone();
    m2["message_id"] = json!("m2");
    m2["metadata"] = Value::Null;
    assert_eq!(EVL::task_hash(&m2).unwrap(), want);
    // missing payload hashes as {}
    let no_payload = json!({"message_type": "task_request"});
    let empty = canonical_hash(&json!({"message_type": "task_request", "payload": {}})).unwrap();
    assert_eq!(EVL::task_hash(&no_payload).unwrap(), empty);
    // a null message_type member is dropped
    let null_type = json!({"message_type": null, "payload": {"k": 1}});
    assert_eq!(EVL::task_hash(&null_type).unwrap(), canonical_hash(&json!({"payload": {"k": 1}})).unwrap());
    // null elements inside arrays are kept, so they change the hash
    let a1 = EVL::task_hash(&json!({"message_type": "t", "payload": {"l": ["x"]}})).unwrap();
    let a2 = EVL::task_hash(&json!({"message_type": "t", "payload": {"l": ["x", null]}})).unwrap();
    assert_ne!(a1, a2);
    // every float form is rejected, including integral floats and nested ones
    for p in [json!({"v": 1.5}), json!({"v": 3.0}), json!({"v": [{"x": 2.5}]}), json!({"a": {"b": 0.1}})].iter() {
        let m = json!({"message_type": "t", "payload": p.clone()});
        assert_eq!(EVL::task_hash(&m), Err(CanonicalError::Float), "{:?}", p);
    }
}
