//! Cross-language conformance for hybrid Ed25519 + ML-DSA signatures (feature `pq`).
//!
//! Replays `sdk/test-vectors/hybrid_signature_vectors.json` (signed by Python) and
//! `hybrid_signature_vectors_typescript.json` (signed by TypeScript), checks that the same seeds give
//! the same public keys in all languages, and can write `hybrid_signature_vectors_rust.json`
//! (`cargo test --features pq --test pq_vectors -- --ignored generate_rust_vectors`) for Python and
//! TypeScript to verify.
#![cfg(feature = "pq")]

use ed25519_dalek::Signer as _;
use ocp_ethics::pq::*;
use serde_json::{json, Value};

fn load(name: &str) -> Value {
    let path = format!("{}/../test-vectors/{}", env!("CARGO_MANIFEST_DIR"), name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&text).expect("parse vectors")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn phase_of(n: u64) -> Phase {
    match n {
        0 => Phase::Classical,
        1 => Phase::Hybrid,
        2 => Phase::PqRequired,
        3 => Phase::Strict,
        other => panic!("bad phase {other}"),
    }
}

fn public_of(v: &Value) -> HybridPublicKey {
    let c = unhex(v["key"]["classical_public_key_hex"].as_str().unwrap());
    HybridPublicKey {
        classical: c.try_into().expect("32 bytes"),
        post_quantum: unhex(v["key"]["pq_public_key_hex"].as_str().unwrap()),
    }
}

fn seed(from: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = from + i as u8;
    }
    s
}

fn run_file(name: &str) -> usize {
    let v = load(name);
    let key = public_of(&v);
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 8, "{name}: too few cases");
    let mut n = 0;
    for c in cases {
        let policy = HybridPolicy {
            phase: phase_of(c["phase"].as_u64().unwrap()),
            pq_algorithm: PqAlgorithm::MlDsa65,
            accept_classical_only: false,
            accept_legacy_ed25519: c["accept_legacy_ed25519"].as_bool(), // null -> None
            pq_only: c["pq_only"].as_bool().unwrap_or(false),
        };
        let got = verify_hybrid(
            &unhex(c["message_hex"].as_str().unwrap()),
            c["signature"].as_str().unwrap(),
            &key,
            &policy,
        );
        assert_eq!(
            got,
            c["expected"].as_bool().unwrap(),
            "{name}: {} ({})",
            c["id"],
            c["description"]
        );
        n += 1;
    }
    n
}

#[test]
fn python_signed_vectors_all_cases() {
    assert!(run_file("hybrid_signature_vectors.json") >= 30);
}

#[test]
fn typescript_signed_vectors_all_cases() {
    assert_eq!(run_file("hybrid_signature_vectors_typescript.json"), 8);
}

#[test]
fn same_seeds_give_the_same_public_keys_as_python_and_typescript() {
    let py = public_of(&load("hybrid_signature_vectors.json"));
    let kp = HybridKeyPair::from_seeds(&seed(0), &seed(32), PqAlgorithm::MlDsa65);
    assert_eq!(
        kp.public(),
        &py,
        "seeds 0..31 / 32..63 are the Python vector key"
    );
    let ts = public_of(&load("hybrid_signature_vectors_typescript.json"));
    let kp = HybridKeyPair::from_seeds(&seed(128), &seed(160), PqAlgorithm::MlDsa65);
    assert_eq!(
        kp.public(),
        &ts,
        "seeds 128.. / 160.. are the TypeScript vector key"
    );
}

#[test]
fn sign_verify_round_trip_in_every_phase_and_level() {
    for alg in [
        PqAlgorithm::MlDsa44,
        PqAlgorithm::MlDsa65,
        PqAlgorithm::MlDsa87,
    ] {
        let kp = HybridKeyPair::generate(alg).expect("keygen");
        assert_eq!(kp.public().post_quantum.len(), alg.public_key_len());
        let msg = b"entry bytes";
        let sig = sign_hybrid(msg, &kp, Phase::Hybrid).expect("sign");
        for phase in [
            Phase::Classical,
            Phase::Hybrid,
            Phase::PqRequired,
            Phase::Strict,
        ] {
            let policy = HybridPolicy {
                phase,
                pq_algorithm: alg,
                ..HybridPolicy::default()
            };
            assert!(
                verify_hybrid(msg, &sig, kp.public(), &policy),
                "{alg:?} {phase:?}"
            );
        }
        let decoded = decode_hybrid_signature(&sig).expect("decode");
        assert_eq!(decoded.post_quantum_signature.len(), alg.signature_len());
        assert_eq!(decoded.classical_signature.len(), 64);
        // a verifier expecting another level must refuse it
        let other = if alg == PqAlgorithm::MlDsa65 {
            PqAlgorithm::MlDsa44
        } else {
            PqAlgorithm::MlDsa65
        };
        let wrong = HybridPolicy {
            pq_algorithm: other,
            ..HybridPolicy::default()
        };
        assert!(
            !verify_hybrid(msg, &sig, kp.public(), &wrong),
            "{alg:?} accepted as {other:?}"
        );
    }
}

#[test]
fn wire_format_matches_the_other_languages() {
    let kp = HybridKeyPair::from_seeds(&seed(1), &seed(2), PqAlgorithm::MlDsa65);
    let sig = sign_hybrid(b"m", &kp, Phase::Hybrid).unwrap();
    let v: Value = serde_json::from_str(&sig).unwrap();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(
        keys, sorted,
        "keys must be sorted like Python's sort_keys=True"
    );
    assert_eq!(
        keys.iter().map(|k| k.as_str()).collect::<Vec<_>>(),
        [
            "classicalAlgorithm",
            "classicalSignature",
            "postQuantumAlgorithm",
            "postQuantumSignature",
            "signedAt",
            "transitionMode",
            "type"
        ]
    );
    assert_eq!(v["type"], HYBRID_TYPE);
    assert_eq!(v["transitionMode"], "hybrid");
    assert!(
        !sig.contains('=') && !sig.contains(' '),
        "compact JSON, unpadded base64url"
    );
    assert!(sig.len() < 5000);
    let p3 = sign_hybrid(b"m", &kp, Phase::Strict).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&p3).unwrap()["transitionMode"],
        "strict"
    );
}

#[test]
fn tampering_and_stripping_are_rejected() {
    let kp = HybridKeyPair::generate(PqAlgorithm::MlDsa65).unwrap();
    let other = HybridKeyPair::generate(PqAlgorithm::MlDsa65).unwrap();
    let msg = b"entry bytes";
    let sig = sign_hybrid(msg, &kp, Phase::Hybrid).unwrap();
    // Phase 1 (both halves) is chosen explicitly: this test checks that either half breaking is fatal.
    let policy = HybridPolicy::with_phase(Phase::Hybrid);
    assert!(verify_hybrid(msg, &sig, kp.public(), &policy));
    assert!(!verify_hybrid(b"entry byteZ", &sig, kp.public(), &policy));
    assert!(
        !verify_hybrid(msg, &sig, other.public(), &policy),
        "wrong key"
    );

    let mut d: Value = serde_json::from_str(&sig).unwrap();
    let flip = |field: &str, d: &Value, at: usize| -> String {
        let mut e = d.clone();
        let mut raw = decode_hybrid_signature(&d.to_string())
            .map(|h| {
                if field == "postQuantumSignature" {
                    h.post_quantum_signature
                } else {
                    h.classical_signature
                }
            })
            .unwrap();
        raw[at] ^= 1;
        use base64::Engine as _;
        e[field] = Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw));
        e.to_string()
    };
    assert!(!verify_hybrid(
        msg,
        &flip("postQuantumSignature", &d, 10),
        kp.public(),
        &policy
    ));
    assert!(!verify_hybrid(
        msg,
        &flip("classicalSignature", &d, 3),
        kp.public(),
        &policy
    ));
    // Default (phase 3): BOTH halves are required, so a corrupt Ed25519 half is fatal; only the
    // explicit `pq_only` opt-in lets the PQ half decide alone. A corrupt or missing PQ half is fatal.
    let strict = HybridPolicy::default();
    assert!(!verify_hybrid(
        msg,
        &flip("classicalSignature", &d, 3),
        kp.public(),
        &strict
    ));
    assert!(verify_hybrid(
        msg,
        &flip("classicalSignature", &d, 3),
        kp.public(),
        &HybridPolicy {
            pq_only: true,
            ..strict
        }
    ));
    assert!(!verify_hybrid(
        msg,
        &flip("postQuantumSignature", &d, 10),
        kp.public(),
        &strict
    ));
    d["postQuantumSignature"] = json!("");
    assert!(
        !verify_hybrid(msg, &d.to_string(), kp.public(), &strict),
        "PQ stripped, phase 3"
    );
    assert!(
        !verify_hybrid(msg, &d.to_string(), kp.public(), &policy),
        "PQ stripped, phase 1"
    );
    let p2 = HybridPolicy::with_phase(Phase::PqRequired);
    assert!(
        !verify_hybrid(msg, &d.to_string(), kp.public(), &p2),
        "PQ stripped, phase 2"
    );
    let p2_cl = HybridPolicy {
        accept_classical_only: true,
        ..p2
    };
    assert!(
        verify_hybrid(msg, &d.to_string(), kp.public(), &p2_cl),
        "classical-only allowed explicitly, PQ absent"
    );
    // ...but a present-but-corrupt PQ half must never fall back to classical-only
    let corrupt = flip(
        "postQuantumSignature",
        &serde_json::from_str(&sig).unwrap(),
        5,
    );
    assert!(!verify_hybrid(msg, &corrupt, kp.public(), &p2_cl));
}

#[test]
fn legacy_ed25519_follows_the_phase_policy() {
    let kp = HybridKeyPair::from_seeds(&seed(10), &seed(20), PqAlgorithm::MlDsa65);
    let legacy = hex(&ed25519_dalek::SigningKey::from_bytes(&seed(10))
        .sign(b"data")
        .to_bytes());
    assert!(is_legacy_signature(&legacy));
    for (phase, expected) in [
        (Phase::Classical, true),
        (Phase::Hybrid, true),
        (Phase::PqRequired, true),
        (Phase::Strict, false),
    ] {
        assert_eq!(
            verify_hybrid(
                b"data",
                &legacy,
                kp.public(),
                &HybridPolicy::with_phase(phase)
            ),
            expected,
            "{phase:?}"
        );
    }
    let off = HybridPolicy {
        accept_legacy_ed25519: Some(false),
        ..HybridPolicy::default()
    };
    assert!(!verify_hybrid(b"data", &legacy, kp.public(), &off));
    let on = HybridPolicy {
        accept_legacy_ed25519: Some(true),
        ..HybridPolicy::with_phase(Phase::Strict)
    };
    assert!(verify_hybrid(b"data", &legacy, kp.public(), &on));
    assert!(!verify_hybrid(
        b"other",
        &legacy,
        kp.public(),
        &HybridPolicy::default()
    ));
    assert!(!is_legacy_signature(&legacy[..126]));
}

#[test]
fn base64url_fields_are_strict() {
    let wrap = |c: &str| {
        json!({"type": HYBRID_TYPE, "classicalAlgorithm": "Ed25519", "postQuantumAlgorithm": "ML-DSA-65",
               "classicalSignature": c, "postQuantumSignature": ""})
        .to_string()
    };
    assert!(
        decode_hybrid_signature(&wrap("AAAA")).is_some(),
        "canonical"
    );
    assert!(
        decode_hybrid_signature(&wrap("AAA")).is_some(),
        "canonical 3-char form"
    );
    for bad in [
        "AAAA=", "AA+/", "AAAAA", "AAB", " AAAA", "AA AA", "é", "AAA=",
    ] {
        assert!(
            decode_hybrid_signature(&wrap(bad)).is_none(),
            "accepted {bad:?}"
        );
    }
    // absent member = empty; present non-string (incl. null) = invalid (same as Python and TypeScript)
    let mut v: Value = serde_json::from_str(&wrap("AAAA")).unwrap();
    v.as_object_mut().unwrap().remove("classicalSignature");
    assert_eq!(
        decode_hybrid_signature(&v.to_string())
            .unwrap()
            .classical_signature,
        Vec::<u8>::new()
    );
    for bad in [json!(null), json!(7), json!(true), json!([]), json!({})] {
        v["classicalSignature"] = bad.clone();
        assert!(
            decode_hybrid_signature(&v.to_string()).is_none(),
            "accepted {bad}"
        );
    }
}

#[test]
fn malformed_input_is_rejected_without_panicking() {
    let kp = HybridKeyPair::generate(PqAlgorithm::MlDsa65).unwrap();
    let policy = HybridPolicy::default();
    let huge = format!("{{{}", "a".repeat(70_000));
    let long_ok_prefix = format!(
        "{{\"type\":\"{}\",\"x\":\"{}\"}}",
        HYBRID_TYPE,
        "a".repeat(70_000)
    );
    for bad in [
        "",
        "{",
        "[]",
        "{}",
        "null",
        "not a signature",
        "ab",
        &huge,
        &long_ok_prefix,
        "{\"type\":\"x\"}",
        "\u{0}",
        "{\"type\":\"OcpHybridSignature2026\"}",
    ] {
        assert!(
            !verify_hybrid(b"m", bad, kp.public(), &policy),
            "accepted {:?}",
            &bad[..bad.len().min(20)]
        );
        assert!(decode_hybrid_signature(bad).is_none());
    }
    let broken = HybridPublicKey {
        classical: [0u8; 32],
        post_quantum: vec![1, 2, 3],
    };
    let sig = sign_hybrid(b"m", &kp, Phase::Hybrid).unwrap();
    assert!(!verify_hybrid(b"m", &sig, &broken, &policy));
    assert!(!verify_hybrid(b"m", &"ab".repeat(64), &broken, &policy));
}

struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn seeded_fuzz_never_panics_and_never_forges() {
    let kp = HybridKeyPair::from_seeds(&seed(5), &seed(6), PqAlgorithm::MlDsa65);
    // Explicit phase 1: any mutation of either half must be rejected.
    let policy = HybridPolicy::with_phase(Phase::Hybrid);
    let sig = sign_hybrid(b"fuzz message", &kp, Phase::Hybrid).unwrap();
    let original = decode_hybrid_signature(&sig).unwrap();
    let alphabet: Vec<char> = "0123456789abcdef{}[]\":,\\ \u{0}\u{2028}zZ"
        .chars()
        .collect();
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let mut accepted = 0;
    for _ in 0..600 {
        let mut chars: Vec<char> = sig.chars().collect();
        for _ in 0..(1 + rng.next() % 4) {
            let i = (rng.next() as usize) % chars.len().max(1);
            match rng.next() % 5 {
                0 if !chars.is_empty() => {
                    chars[i] = alphabet[(rng.next() as usize) % alphabet.len()]
                }
                1 => chars.insert(
                    i.min(chars.len()),
                    alphabet[(rng.next() as usize) % alphabet.len()],
                ),
                2 if !chars.is_empty() => {
                    chars.remove(i);
                }
                3 => chars.truncate(i),
                _ => {
                    let extra: Vec<char> = chars[i.min(chars.len())..]
                        .iter()
                        .take(50)
                        .cloned()
                        .collect();
                    chars.extend(extra)
                }
            }
        }
        let m: String = chars.into_iter().collect();
        if verify_hybrid(b"fuzz message", &m, kp.public(), &policy) {
            accepted += 1;
            // only acceptable if it still decodes to the very same signature bytes
            let d = decode_hybrid_signature(&m).expect("accepted => well formed");
            assert_eq!(d.classical_signature, original.classical_signature);
            assert_eq!(d.post_quantum_signature, original.post_quantum_signature);
        }
    }
    assert!(
        accepted < 30,
        "only semantically neutral edits may be accepted, got {accepted}"
    );
    for _ in 0..500 {
        let len = (rng.next() % 300) as usize;
        let junk: String = (0..len)
            .map(|_| alphabet[(rng.next() as usize) % alphabet.len()])
            .collect();
        assert!(!verify_hybrid(b"m", &junk, kp.public(), &policy));
    }
}

#[test]
fn secrets_are_never_printed() {
    let kp = HybridKeyPair::from_seeds(&seed(40), &seed(41), PqAlgorithm::MlDsa65);
    let dbg = format!("{kp:?}");
    assert!(dbg.contains("redacted"));
    for secret in [hex(&seed(40)), hex(&seed(41))] {
        assert!(!dbg.contains(&secret));
    }
    let signer = HybridSigner::new(std::sync::Arc::new(kp), Phase::Hybrid);
    assert!(!format!("{signer:?}").contains(&hex(&seed(41))));
}

#[test]
fn generated_keys_differ_and_derive_deterministically() {
    let a = HybridKeyPair::generate(PqAlgorithm::MlDsa65).unwrap();
    let b = HybridKeyPair::generate(PqAlgorithm::MlDsa65).unwrap();
    assert_ne!(a.public(), b.public());
    let x = HybridKeyPair::from_seeds(&seed(9), &seed(9), PqAlgorithm::MlDsa65);
    let y = HybridKeyPair::from_seeds(&seed(9), &seed(9), PqAlgorithm::MlDsa65);
    assert_eq!(x.public(), y.public());
}

/// Writes `sdk/test-vectors/hybrid_signature_vectors_rust.json`: signatures PRODUCED by Rust, which the
/// Python and TypeScript test-suites verify. Run on demand (ignored by default).
#[test]
#[ignore]
fn generate_rust_vectors() {
    use base64::Engine as _;
    let kp = HybridKeyPair::from_seeds(&seed(192), &seed(224), PqAlgorithm::MlDsa65);
    let message = b"ocp hybrid signature vector produced by the Rust SDK".to_vec();
    let good = sign_hybrid(&message, &kp, Phase::Hybrid).unwrap();
    let parsed: Value = serde_json::from_str(&good).unwrap();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let flip = |field: &str, at: usize| -> String {
        let mut raw = b64.decode(parsed[field].as_str().unwrap()).unwrap();
        raw[at] ^= 1;
        b64.encode(raw)
    };
    let variant = |field: &str, val: String| {
        let mut v = parsed.clone();
        v[field] = Value::String(val);
        v.to_string()
    };
    let mk =
        |id: &str, description: &str, signature: String, expected: bool, phase: u64, msg: &[u8]| {
            json!({"id": id, "description": description, "phase": phase, "message_hex": hex(msg),
               "signature": signature, "accept_legacy_ed25519": null, "expected": expected})
        };
    let mut wrong_msg = message.clone();
    wrong_msg.push(b'x');
    let out = json!({
        "spec": "Hybrid signatures PRODUCED BY the Rust SDK (sign_hybrid); verified by Python and TypeScript.",
        "signature_type": HYBRID_TYPE,
        "producer": "sdk/rust sign_hybrid",
        "key": {"classical_public_key_hex": hex(&kp.public().classical), "pq_public_key_hex": hex(&kp.public().post_quantum)},
        "message_hex": hex(&message),
        "cases": [
            mk("rs-valid-p1", "Rust-signed, phase 1", good.clone(), true, 1, &message),
            mk("rs-valid-p2", "Rust-signed, phase 2", good.clone(), true, 2, &message),
            mk("rs-valid-p3", "Rust-signed, phase 3", good.clone(), true, 3, &message),
            mk("rs-wrong-message", "valid signature over a different message", good.clone(), false, 1, &wrong_msg),
            mk("rs-pq-bitflip", "one bit flipped in the ML-DSA signature", variant("postQuantumSignature", flip("postQuantumSignature", 10)), false, 1, &message),
            mk("rs-classical-bitflip", "one bit flipped in the Ed25519 signature", variant("classicalSignature", flip("classicalSignature", 3)), false, 1, &message),
            mk("rs-pq-stripped-p1", "PQ half removed, phase 1 needs both", variant("postQuantumSignature", String::new()), false, 1, &message),
            mk("rs-pq-stripped-p3", "PQ half removed, phase 3", variant("postQuantumSignature", String::new()), false, 3, &message),
        ],
    });
    let dest = format!(
        "{}/../test-vectors/hybrid_signature_vectors_rust.json",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::write(&dest, serde_json::to_string_pretty(&out).unwrap() + "\n")
        .expect("write vectors");
    println!("wrote {dest}");
}

#[test]
fn go_signed_vectors_verify_in_rust() {
    assert_eq!(run_file("hybrid_signature_vectors_go.json"), 8);
}

#[test]
fn rust_signed_vectors_verify_in_rust_when_present() {
    let path = format!(
        "{}/../test-vectors/hybrid_signature_vectors_rust.json",
        env!("CARGO_MANIFEST_DIR")
    );
    if std::path::Path::new(&path).exists() {
        assert_eq!(run_file("hybrid_signature_vectors_rust.json"), 8);
    }
}

/// Test plan A8/B1/B5: the default policy is strict (phase 3) and rejects legacy Ed25519-only.
#[test]
fn default_policy_is_strict_phase_3() {
    let policy = HybridPolicy::default();
    assert_eq!(policy.phase, Phase::Strict);
    assert_eq!(policy.accept_legacy_ed25519, None);
    let kp = HybridKeyPair::from_seeds(&seed(10), &seed(20), PqAlgorithm::MlDsa65);
    let legacy = hex(&ed25519_dalek::SigningKey::from_bytes(&seed(10))
        .sign(b"data")
        .to_bytes());
    assert!(!verify_hybrid(b"data", &legacy, kp.public(), &policy));
    let good = sign_hybrid(b"data", &kp, Phase::Strict).unwrap();
    assert!(verify_hybrid(b"data", &good, kp.public(), &policy));
    // Explicit downgrade is still possible and visible in code (B7/B8).
    assert!(verify_hybrid(
        b"data",
        &legacy,
        kp.public(),
        &HybridPolicy::with_phase(Phase::Hybrid)
    ));
}

/// Test plan B9/D1: the DEFAULT policy gives the phase-3 verdict on every phase-3 vector.
#[test]
fn default_policy_matches_phase_3_vectors() {
    let mut n = 0;
    for name in [
        "hybrid_signature_vectors.json",
        "hybrid_signature_vectors_typescript.json",
    ] {
        let v = load(name);
        let key = public_of(&v);
        for c in v["cases"].as_array().unwrap() {
            if c["phase"].as_u64() != Some(3) || !c["accept_legacy_ed25519"].is_null() {
                continue;
            }
            let got = verify_hybrid(
                &unhex(c["message_hex"].as_str().unwrap()),
                c["signature"].as_str().unwrap(),
                &key,
                &HybridPolicy {
                    pq_only: c["pq_only"].as_bool().unwrap_or(false),
                    ..HybridPolicy::default()
                },
            );
            assert_eq!(got, c["expected"].as_bool().unwrap(), "{name}: {}", c["id"]);
            n += 1;
        }
    }
    assert!(n >= 8);
}

/// Phase 3 requires BOTH halves; `pq_only` is an explicit opt-in and never rescues a missing PQ half.
#[test]
fn strict_requires_both_halves_and_pq_only_is_opt_in() {
    let kp = HybridKeyPair::from_seeds(&seed(10), &seed(20), PqAlgorithm::MlDsa65);
    let wire: Value =
        serde_json::from_str(&sign_hybrid(b"m", &kp, Phase::Strict).unwrap()).unwrap();
    let mut no_classical = wire.clone();
    no_classical["classicalSignature"] = Value::String(String::new());
    let mut no_pq = wire.clone();
    no_pq["postQuantumSignature"] = Value::String(String::new());
    let strict = HybridPolicy::default();
    let opt_in = HybridPolicy {
        pq_only: true,
        ..HybridPolicy::default()
    };
    let v = |s: &Value, p: &HybridPolicy| verify_hybrid(b"m", &s.to_string(), kp.public(), p);
    assert!(v(&wire, &strict));
    assert!(
        !v(&no_classical, &strict),
        "default rejects a missing Ed25519 half"
    );
    assert!(v(&no_classical, &opt_in), "explicit pq_only opt-in");
    assert!(
        !v(&no_pq, &opt_in),
        "pq_only never rescues a missing PQ half"
    );
}
