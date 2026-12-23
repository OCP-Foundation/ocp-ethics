//! NIST ACVP known-answer tests for ML-DSA (FIPS 204), run against the `ml-dsa` crate that backs the
//! Rust SDK (feature `pq`). Vectors: `tests/vectors/nist_acvp_pq_subset.json` at the repository root.
//!
//! Unlike Python and TypeScript, Rust can load NIST's expanded secret keys and sign deterministically,
//! so the signature-GENERATION vectors are reproduced byte for byte.
#![cfg(feature = "pq")]

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44,
    MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey, VerifyingKey,
};
use ocp_ethics::pq::{pq_verify, PqAlgorithm};
use serde_json::Value;

fn load() -> Value {
    let path = format!(
        "{}/../../tests/vectors/nist_acvp_pq_subset.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(
        &std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}")),
    )
    .expect("parse")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))
}

fn alg(name: &str) -> PqAlgorithm {
    match name {
        "ML-DSA-44" => PqAlgorithm::MlDsa44,
        "ML-DSA-65" => PqAlgorithm::MlDsa65,
        "ML-DSA-87" => PqAlgorithm::MlDsa87,
        other => panic!("unexpected {other}"),
    }
}

fn keygen_pk<P: MlDsaParams>(seed: &[u8]) -> Vec<u8> {
    let seed: [u8; 32] = seed.try_into().expect("32-byte seed");
    let sk = SigningKey::<P>::from_seed(&seed.into());
    ml_dsa::Keypair::verifying_key(&sk).encode().to_vec()
}

// NIST ACVP expanded secret keys can only be loaded through the deprecated `from_expanded`; production
// code uses seeds (`from_seed`).
#[allow(deprecated)]
fn siggen<P: MlDsaParams>(sk_expanded: &[u8], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let enc = ExpandedSigningKeyBytes::<P>::try_from(sk_expanded).expect("expanded key size");
    let sk = ExpandedSigningKey::<P>::from_expanded(&enc);
    sk.sign_deterministic(msg, ctx)
        .expect("sign")
        .encode()
        .to_vec()
}

#[allow(deprecated)]
fn vk_matches_sk<P: MlDsaParams>(sk_expanded: &[u8]) -> Vec<u8> {
    let enc = ExpandedSigningKeyBytes::<P>::try_from(sk_expanded).expect("expanded key size");
    ExpandedSigningKey::<P>::from_expanded(&enc)
        .verifying_key()
        .encode()
        .to_vec()
}

#[test]
fn vector_file_is_populated() {
    let v = load();
    assert!(v["mldsa_keygen"].as_array().unwrap().len() >= 30);
    assert!(v["mldsa_sigver"].as_array().unwrap().len() >= 24);
    assert!(v["mldsa_siggen"].as_array().unwrap().len() >= 18);
}

#[test]
fn keygen_from_seed_matches_nist() {
    let v = load();
    for t in v["mldsa_keygen"].as_array().unwrap() {
        let seed = unhex(s(t, "seed"));
        let got = match alg(s(t, "alg")) {
            PqAlgorithm::MlDsa44 => keygen_pk::<MlDsa44>(&seed),
            PqAlgorithm::MlDsa65 => keygen_pk::<MlDsa65>(&seed),
            PqAlgorithm::MlDsa87 => keygen_pk::<MlDsa87>(&seed),
        };
        assert_eq!(got, unhex(s(t, "pk")), "{} tc {}", s(t, "alg"), t["tcId"]);
    }
}

#[test]
fn signature_verification_matches_nist_accept_and_reject() {
    let v = load();
    let (mut ok, mut bad) = (0, 0);
    for t in v["mldsa_sigver"].as_array().unwrap() {
        let got = pq_verify(
            alg(s(t, "alg")),
            &unhex(s(t, "pk")),
            &unhex(s(t, "message")),
            &unhex(s(t, "context")),
            &unhex(s(t, "signature")),
        );
        let expected = t["valid"].as_bool().unwrap();
        assert_eq!(
            got,
            expected,
            "{} tc {}: {}",
            s(t, "alg"),
            t["tcId"],
            s(t, "reason")
        );
        if expected {
            ok += 1
        } else {
            bad += 1
        }
    }
    assert!(
        ok >= 9 && bad >= 9,
        "both outcomes must be exercised (ok {ok}, bad {bad})"
    );
}

#[test]
fn deterministic_signature_generation_reproduces_nist_byte_for_byte() {
    let v = load();
    let mut n = 0;
    for t in v["mldsa_siggen"].as_array().unwrap() {
        let (sk, msg, ctx) = (
            unhex(s(t, "sk")),
            unhex(s(t, "message")),
            unhex(s(t, "context")),
        );
        let got = match alg(s(t, "alg")) {
            PqAlgorithm::MlDsa44 => siggen::<MlDsa44>(&sk, &msg, &ctx),
            PqAlgorithm::MlDsa65 => siggen::<MlDsa65>(&sk, &msg, &ctx),
            PqAlgorithm::MlDsa87 => siggen::<MlDsa87>(&sk, &msg, &ctx),
        };
        assert_eq!(
            got,
            unhex(s(t, "signature")),
            "{} tc {}",
            s(t, "alg"),
            t["tcId"]
        );
        // and the public key derived from NIST's secret key must verify it through our API
        let pk = match alg(s(t, "alg")) {
            PqAlgorithm::MlDsa44 => vk_matches_sk::<MlDsa44>(&sk),
            PqAlgorithm::MlDsa65 => vk_matches_sk::<MlDsa65>(&sk),
            PqAlgorithm::MlDsa87 => vk_matches_sk::<MlDsa87>(&sk),
        };
        assert!(
            pq_verify(alg(s(t, "alg")), &pk, &msg, &ctx, &got),
            "own verification of NIST signature"
        );
        n += 1;
    }
    assert!(n >= 18);
}

#[test]
fn wrong_message_context_or_level_never_verifies_a_nist_signature() {
    let v = load();
    let t = &v["mldsa_siggen"].as_array().unwrap()[0];
    let a = alg(s(t, "alg"));
    let sk = unhex(s(t, "sk"));
    let pk = match a {
        PqAlgorithm::MlDsa44 => vk_matches_sk::<MlDsa44>(&sk),
        PqAlgorithm::MlDsa65 => vk_matches_sk::<MlDsa65>(&sk),
        PqAlgorithm::MlDsa87 => vk_matches_sk::<MlDsa87>(&sk),
    };
    let (msg, ctx, sig) = (
        unhex(s(t, "message")),
        unhex(s(t, "context")),
        unhex(s(t, "signature")),
    );
    assert!(pq_verify(a, &pk, &msg, &ctx, &sig));
    let mut other_msg = msg.clone();
    other_msg.push(0);
    assert!(!pq_verify(a, &pk, &other_msg, &ctx, &sig));
    let mut other_ctx = ctx.clone();
    other_ctx.push(1);
    assert!(!pq_verify(a, &pk, &msg, &other_ctx, &sig));
    assert!(
        !pq_verify(a, &pk, &msg, &[7u8; 256], &sig),
        "over-long context is refused, not truncated"
    );
    for other in [
        PqAlgorithm::MlDsa44,
        PqAlgorithm::MlDsa65,
        PqAlgorithm::MlDsa87,
    ] {
        if other != a {
            assert!(!pq_verify(other, &pk, &msg, &ctx, &sig), "{other:?}");
        }
    }
}

#[test]
fn randomised_signing_verifies_and_differs_between_calls() {
    use ocp_ethics::pq::{decode_hybrid_signature, sign_hybrid, HybridKeyPair, Phase};
    let kp = HybridKeyPair::generate(PqAlgorithm::MlDsa65).unwrap();
    let a = decode_hybrid_signature(&sign_hybrid(b"m", &kp, Phase::Hybrid).unwrap()).unwrap();
    let b = decode_hybrid_signature(&sign_hybrid(b"m", &kp, Phase::Hybrid).unwrap()).unwrap();
    assert_ne!(
        a.post_quantum_signature, b.post_quantum_signature,
        "hedged signing must be randomised"
    );
    assert!(pq_verify(
        PqAlgorithm::MlDsa65,
        &kp.public().post_quantum,
        b"m",
        &[],
        &a.post_quantum_signature
    ));
    assert!(pq_verify(
        PqAlgorithm::MlDsa65,
        &kp.public().post_quantum,
        b"m",
        &[],
        &b.post_quantum_signature
    ));
}

// Keep the types referenced so an API change in ml-dsa fails to compile here rather than silently.
#[allow(dead_code)]
fn _api_shape<P: MlDsaParams>(
    e: &EncodedSignature<P>,
    k: &EncodedVerifyingKey<P>,
) -> Option<(Signature<P>, VerifyingKey<P>)> {
    Some((Signature::<P>::decode(e)?, VerifyingKey::<P>::decode(k)))
}
