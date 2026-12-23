//! Small-order and non-canonical Ed25519 public keys must be refused. The shared vector file
//! `sdk/test-vectors/ed25519_weak_key_vectors.json` is the source of truth for every SDK (Python and Go refuse these
//! keys explicitly; Rust gets this from `verify_strict`).
#![cfg(feature = "pq")]

use ocp_ethics::pq::*;
use serde_json::Value;

fn load() -> Value {
    let path = format!(
        "{}/../test-vectors/ed25519_weak_key_vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("parse")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn every_weak_ed25519_key_is_refused_on_every_classical_path() {
    let v = load();
    let keys = v["public_keys_hex"].as_array().unwrap();
    assert_eq!(keys.len(), 14);
    let msg = unhex(v["message_hex"].as_str().unwrap());
    let forged = v["signature_hex"].as_str().unwrap();
    for k in keys {
        let key = HybridPublicKey {
            classical: unhex(k.as_str().unwrap()).try_into().expect("32 bytes"),
            post_quantum: vec![],
        };
        for phase in [Phase::Classical, Phase::Hybrid, Phase::PqRequired] {
            let policy = HybridPolicy {
                phase,
                accept_legacy_ed25519: Some(true),
                ..HybridPolicy::default()
            };
            assert!(
                !verify_hybrid(&msg, forged, &key, &policy),
                "{} accepted at {phase:?}",
                k.as_str().unwrap()
            );
        }
    }
}
