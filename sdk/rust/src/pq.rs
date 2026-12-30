//! Hybrid Ed25519 + ML-DSA (FIPS 204) signatures: the Rust side of the post-quantum migration.
//!
//! Enabled with the `pq` Cargo feature. Produces and verifies the same wire format as the Python
//! (`pq_signing.py`) and TypeScript (`post-quantum.ts`) SDKs; conformance is tested against
//! `sdk/test-vectors/hybrid_signature_vectors*.json` (see `tests/pq_vectors.rs`).
//!
//! * [`HybridSigner`] implements [`crate::eal::Signer`] and [`HybridVerifier`] implements
//!   [`crate::eal::Verifier`], so they plug into [`crate::eal::EAL`] and the consent manager unchanged.
//! * A signature string is compact JSON with sorted keys and strict unpadded base64url fields
//!   (type `OcpHybridSignature2026`), or a legacy bare-hex Ed25519 signature.
//! * Verification follows the migration phase (0 classical, 1 both halves, 2 PQ half, 3 strict = both halves) and
//!   fails closed: malformed input returns `false` and never panics.
//! * Ed25519 is checked with `verify_strict`, which rejects some signatures the other SDKs accept
//!   (malleable / small-order encodings). That can only make this SDK stricter.
//!
//! SECURITY NOTE: the underlying `ml-dsa` crate states it has never been independently audited, and
//! neither has this module. Key material here is zeroized on drop and never printed by `Debug`.
#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature as PqSignature,
    SigningKey as PqSigningKey, VerifyingKey as PqVerifyingKey,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use std::collections::HashMap;

use crate::consent::{ConsentToken, ConsentVerifier};
use crate::eal::{Signer, Verifier};
use crate::evl::ApprovalVerifier;
use crate::pur::PurVerifier;

/// `type` member of a hybrid signature.
pub const HYBRID_TYPE: &str = "OcpHybridSignature2026";
/// Longest accepted signature string, in characters.
pub const MAX_SIGNATURE_CHARS: usize = 64 * 1024;
const ED25519_SIG_BYTES: usize = 64;
const SEED_BYTES: usize = 32;

/// Errors from key creation and signing (verification never errors, it returns `false`).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PqError {
    #[error("operating-system randomness is unavailable")]
    Randomness,
    #[error("signing failed")]
    Signing,
}

/// ML-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqAlgorithm {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl PqAlgorithm {
    /// Name used on the wire (`postQuantumAlgorithm`).
    pub fn as_str(self) -> &'static str {
        match self {
            PqAlgorithm::MlDsa44 => "ML-DSA-44",
            PqAlgorithm::MlDsa65 => "ML-DSA-65",
            PqAlgorithm::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Public key length in bytes.
    pub fn public_key_len(self) -> usize {
        match self {
            PqAlgorithm::MlDsa44 => 1312,
            PqAlgorithm::MlDsa65 => 1952,
            PqAlgorithm::MlDsa87 => 2592,
        }
    }

    /// Signature length in bytes.
    pub fn signature_len(self) -> usize {
        match self {
            PqAlgorithm::MlDsa44 => 2420,
            PqAlgorithm::MlDsa65 => 3309,
            PqAlgorithm::MlDsa87 => 4627,
        }
    }
}

/// Migration phase: a *verifier* policy (signers always sign both halves).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// Ed25519 half only.
    Classical = 0,
    /// Both halves must verify.
    Hybrid = 1,
    /// The ML-DSA half must verify.
    PqRequired = 2,
    /// Strict: BOTH halves must verify and legacy Ed25519-only signatures are rejected
    /// (ML-DSA alone is accepted only with the explicit `pq_only` opt-in).
    Strict = 3,
}

/// What a verifier accepts. `Default` is strict: phase 3 (`Strict`, both halves), legacy Ed25519-only rejected.
#[derive(Debug, Clone, Copy)]
pub struct HybridPolicy {
    pub phase: Phase,
    pub pq_algorithm: PqAlgorithm,
    /// Phase 2 only: accept a classical-only signature that carries NO PQ signature. Default false.
    pub accept_classical_only: bool,
    /// Accept legacy bare-hex Ed25519 signatures. `None` = only while `phase < Strict`.
    pub accept_legacy_ed25519: Option<bool>,
    /// Phase 3 only, explicit opt-in: the ML-DSA half alone is enough and the Ed25519 half is not
    /// checked. Default false. With it on, a break of ML-DSA alone lets forged signatures verify.
    pub pq_only: bool,
}

impl Default for HybridPolicy {
    fn default() -> Self {
        HybridPolicy {
            phase: Phase::Strict,
            pq_algorithm: PqAlgorithm::MlDsa65,
            accept_classical_only: false,
            accept_legacy_ed25519: None,
            pq_only: false,
        }
    }
}

impl HybridPolicy {
    pub fn with_phase(phase: Phase) -> Self {
        HybridPolicy {
            phase,
            ..Self::default()
        }
    }
}

/// The public half of a hybrid key (safe to share).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    /// Raw 32-byte Ed25519 public key.
    pub classical: [u8; 32],
    /// Raw ML-DSA public key (1952 bytes for ML-DSA-65).
    pub post_quantum: Vec<u8>,
}

enum PqKey {
    K44(PqSigningKey<MlDsa44>),
    K65(PqSigningKey<MlDsa65>),
    K87(PqSigningKey<MlDsa87>),
}

/// Hybrid key pair. Holds SECRET material (zeroized on drop); `Debug` never prints it.
pub struct HybridKeyPair {
    classical: EdSigningKey,
    pq: PqKey,
    algorithm: PqAlgorithm,
    public: HybridPublicKey,
}

impl fmt::Debug for HybridKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyPair")
            .field("algorithm", &self.algorithm.as_str())
            .field("secret", &"<redacted>")
            .finish()
    }
}

fn pq_key_from_seed(alg: PqAlgorithm, seed: &[u8; SEED_BYTES]) -> (PqKey, Vec<u8>) {
    macro_rules! build {
        ($variant:ident, $p:ty) => {{
            let sk = PqSigningKey::<$p>::from_seed(&(*seed).into());
            let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
            (PqKey::$variant(sk), pk)
        }};
    }
    match alg {
        PqAlgorithm::MlDsa44 => build!(K44, MlDsa44),
        PqAlgorithm::MlDsa65 => build!(K65, MlDsa65),
        PqAlgorithm::MlDsa87 => build!(K87, MlDsa87),
    }
}

impl HybridKeyPair {
    /// Deterministically derive a key pair from two 32-byte seeds (same seeds => same public keys as
    /// the Python and TypeScript SDKs).
    pub fn from_seeds(
        classical_seed: &[u8; SEED_BYTES],
        pq_seed: &[u8; SEED_BYTES],
        algorithm: PqAlgorithm,
    ) -> Self {
        let classical = EdSigningKey::from_bytes(classical_seed);
        let (pq, pq_pk) = pq_key_from_seed(algorithm, pq_seed);
        let public = HybridPublicKey {
            classical: classical.verifying_key().to_bytes(),
            post_quantum: pq_pk,
        };
        HybridKeyPair {
            classical,
            pq,
            algorithm,
            public,
        }
    }

    /// Generate a fresh key pair from the operating-system RNG.
    pub fn generate(algorithm: PqAlgorithm) -> Result<Self, PqError> {
        let mut c = Zeroizing::new([0u8; SEED_BYTES]);
        let mut p = Zeroizing::new([0u8; SEED_BYTES]);
        getrandom::fill(&mut c[..]).map_err(|_| PqError::Randomness)?;
        getrandom::fill(&mut p[..]).map_err(|_| PqError::Randomness)?;
        Ok(Self::from_seeds(&c, &p, algorithm))
    }

    pub fn algorithm(&self) -> PqAlgorithm {
        self.algorithm
    }

    /// The public half only.
    pub fn public(&self) -> &HybridPublicKey {
        &self.public
    }

    fn pq_sign(&self, message: &[u8]) -> Result<Vec<u8>, PqError> {
        // Hedged (randomised) signing as recommended by FIPS 204; empty context string.
        let mut rng = getrandom::SysRng;
        macro_rules! sign {
            ($sk:expr) => {
                $sk.expanded_key()
                    .sign_randomized(message, &[], &mut rng)
                    .map(|s| s.encode().to_vec())
                    .map_err(|_| PqError::Signing)
            };
        }
        match &self.pq {
            PqKey::K44(sk) => sign!(sk),
            PqKey::K65(sk) => sign!(sk),
            PqKey::K87(sk) => sign!(sk),
        }
    }
}

// ----------------------------------------------------------------------------------------------
// Encoding
// ----------------------------------------------------------------------------------------------

/// Strict unpadded base64url: rejects padding, other alphabets, whitespace and non-canonical
/// trailing bits, so each byte string has exactly one accepted encoding.
fn b64u_decode(s: &str) -> Option<Vec<u8>> {
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || s.len() % 4 == 1
    {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(s).ok()?;
    (URL_SAFE_NO_PAD.encode(&raw) == s).then_some(raw)
}

/// A parsed hybrid signature (not yet verified).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedHybrid {
    pub classical_algorithm: String,
    pub post_quantum_algorithm: String,
    pub classical_signature: Vec<u8>,
    pub post_quantum_signature: Vec<u8>,
}

/// Parse a hybrid signature string; `None` if it is not a well-formed hybrid signature.
///
/// A missing signature member means "absent" (empty); a present non-string member is invalid.
pub fn decode_hybrid_signature(value: &str) -> Option<DecodedHybrid> {
    if !value.starts_with('{') || value.chars().count() > MAX_SIGNATURE_CHARS {
        return None;
    }
    let v: Value = serde_json::from_str(value).ok()?;
    let obj = v.as_object()?;
    if obj.get("type")?.as_str()? != HYBRID_TYPE {
        return None;
    }
    let sig_field = |name: &str| -> Option<Vec<u8>> {
        match obj.get(name) {
            None => Some(Vec::new()),
            Some(Value::String(s)) => b64u_decode(s),
            Some(_) => None,
        }
    };
    Some(DecodedHybrid {
        classical_algorithm: obj.get("classicalAlgorithm")?.as_str()?.to_string(),
        post_quantum_algorithm: obj.get("postQuantumAlgorithm")?.as_str()?.to_string(),
        classical_signature: sig_field("classicalSignature")?,
        post_quantum_signature: sig_field("postQuantumSignature")?,
    })
}

/// A legacy signature is a bare-hex 64-byte Ed25519 signature (128 hex characters).
pub fn is_legacy_signature(value: &str) -> bool {
    value.len() == 128 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let nib = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    s.as_bytes()
        .chunks(2)
        .map(|p| Some(nib(p[0])? << 4 | nib(p[1])?))
        .collect()
}

// ----------------------------------------------------------------------------------------------
// Verification
// ----------------------------------------------------------------------------------------------

fn ed_verify(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Ok(vk) = EdVerifyingKey::from_bytes(public) else {
        return false;
    };
    let Ok(sig) = EdSignature::from_slice(signature) else {
        return false;
    };
    if signature.len() != ED25519_SIG_BYTES {
        return false;
    }
    vk.verify_strict(message, &sig).is_ok()
}

fn pq_verify_with<P: MlDsaParams>(
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<P>::try_from(public) else {
        return false;
    };
    let vk = PqVerifyingKey::<P>::decode(&enc);
    let Ok(sig) = PqSignature::<P>::try_from(signature) else {
        return false;
    };
    vk.verify_with_context(message, context, &sig)
}

/// Verify one ML-DSA signature with an explicit FIPS 204 context string (empty for OCP signatures).
pub fn pq_verify(
    alg: PqAlgorithm,
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    if signature.is_empty() || context.len() > 255 || public.len() != alg.public_key_len() {
        return false;
    }
    match alg {
        PqAlgorithm::MlDsa44 => pq_verify_with::<MlDsa44>(public, message, context, signature),
        PqAlgorithm::MlDsa65 => pq_verify_with::<MlDsa65>(public, message, context, signature),
        PqAlgorithm::MlDsa87 => pq_verify_with::<MlDsa87>(public, message, context, signature),
    }
}

/// Verify a signature string over `message` under `key` and `policy`. Never panics.
pub fn verify_hybrid(
    message: &[u8],
    signature: &str,
    key: &HybridPublicKey,
    policy: &HybridPolicy,
) -> bool {
    let Some(h) = decode_hybrid_signature(signature) else {
        let allow = policy
            .accept_legacy_ed25519
            .unwrap_or(policy.phase < Phase::Strict);
        if !allow || !is_legacy_signature(signature) {
            return false;
        }
        return hex_decode(signature).is_some_and(|sig| ed_verify(&key.classical, message, &sig));
    };
    if h.post_quantum_algorithm != policy.pq_algorithm.as_str()
        || h.classical_algorithm != "Ed25519"
    {
        return false;
    }
    let pq_ok = !h.post_quantum_signature.is_empty()
        && pq_verify(
            policy.pq_algorithm,
            &key.post_quantum,
            message,
            &[],
            &h.post_quantum_signature,
        );
    let c_ok = !h.classical_signature.is_empty()
        && ed_verify(&key.classical, message, &h.classical_signature);
    match policy.phase {
        Phase::Strict => pq_ok && (c_ok || policy.pq_only),
        Phase::PqRequired => {
            pq_ok || (policy.accept_classical_only && c_ok && h.post_quantum_signature.is_empty())
        }
        Phase::Hybrid => pq_ok && c_ok,
        Phase::Classical => c_ok,
    }
}

// ----------------------------------------------------------------------------------------------
// Signing
// ----------------------------------------------------------------------------------------------

/// Sign `message` with both algorithms and return the wire string (compact JSON, sorted keys).
pub fn sign_hybrid(message: &[u8], key: &HybridKeyPair, phase: Phase) -> Result<String, PqError> {
    let classical = key.classical.sign(message).to_bytes();
    let post_quantum = key.pq_sign(message)?;
    let value = json!({
        "classicalAlgorithm": "Ed25519",
        "classicalSignature": URL_SAFE_NO_PAD.encode(classical),
        "postQuantumAlgorithm": key.algorithm.as_str(),
        "postQuantumSignature": URL_SAFE_NO_PAD.encode(&post_quantum),
        "signedAt": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        "transitionMode": if phase >= Phase::Strict { "strict" } else { "hybrid" },
        "type": HYBRID_TYPE,
    });
    // serde_json objects are BTreeMaps (sorted keys) unless `preserve_order` is enabled.
    serde_json::to_string(&value).map_err(|_| PqError::Signing)
}

/// [`Signer`] for [`crate::eal::EAL`] and the consent manager.
#[derive(Clone)]
pub struct HybridSigner {
    key: Arc<HybridKeyPair>,
    phase: Phase,
}

impl HybridSigner {
    pub fn new(key: Arc<HybridKeyPair>, phase: Phase) -> Self {
        HybridSigner { key, phase }
    }
}

impl fmt::Debug for HybridSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSigner")
            .field("phase", &self.phase)
            .field("key", &self.key)
            .finish()
    }
}

impl Signer for HybridSigner {
    fn sign(&self, message: &[u8]) -> Result<String, String> {
        sign_hybrid(message, &self.key, self.phase).map_err(|e| e.to_string())
    }
}

/// [`Verifier`] for [`crate::eal::EAL`] verification: public key + policy only, no secrets.
#[derive(Debug, Clone)]
pub struct HybridVerifier {
    key: HybridPublicKey,
    policy: HybridPolicy,
}

impl HybridVerifier {
    pub fn new(key: HybridPublicKey, policy: HybridPolicy) -> Self {
        HybridVerifier { key, policy }
    }
}

impl Verifier for HybridVerifier {
    fn verify(&self, message: &[u8], signature: &str) -> bool {
        verify_hybrid(message, signature, &self.key, &self.policy)
    }
}

// ----------------------------------------------------------------------------------------------
// Adapters for consent tokens, PUR updates and human approvals
// ----------------------------------------------------------------------------------------------

/// [`ConsentVerifier`] trusting one issuer key.
#[derive(Debug, Clone)]
pub struct HybridConsentVerifier {
    inner: HybridVerifier,
}

impl HybridConsentVerifier {
    pub fn new(key: HybridPublicKey, policy: HybridPolicy) -> Self {
        HybridConsentVerifier {
            inner: HybridVerifier::new(key, policy),
        }
    }
}

impl ConsentVerifier for HybridConsentVerifier {
    fn verify_token(&self, token: &ConsentToken) -> bool {
        match token.signing_bytes() {
            Ok(bytes) => self.inner.verify(&bytes, &token.signature),
            Err(_) => false,
        }
    }
}

/// [`PurVerifier`] mapping each issuer id to the keys it may sign with.
///
/// PUR patterns carry no signed timestamp, so a rotated issuer key cannot be bounded by time: list
/// every accepted key and REMOVE a retired one. Unknown issuers verify as `false`.
#[derive(Debug, Clone, Default)]
pub struct HybridPurVerifier {
    keys: HashMap<String, Vec<HybridPublicKey>>,
    policy: HybridPolicy,
}

impl HybridPurVerifier {
    pub fn new(policy: HybridPolicy) -> Self {
        HybridPurVerifier {
            keys: HashMap::new(),
            policy,
        }
    }

    pub fn with_issuer(mut self, issuer: &str, keys: Vec<HybridPublicKey>) -> Self {
        self.keys.insert(issuer.to_string(), keys);
        self
    }
}

impl PurVerifier for HybridPurVerifier {
    fn verify_pattern(&self, issued_by: &str, signing_bytes: &[u8], signature: &str) -> bool {
        self.keys.get(issued_by).is_some_and(|ks| {
            ks.iter()
                .any(|k| verify_hybrid(signing_bytes, signature, k, &self.policy))
        })
    }
}

/// [`ApprovalVerifier`] mapping each approver id to its key. It also requires the approver id inside
/// the signed bytes to equal the id it is asked about, so a signature cannot be presented under
/// another approver's name.
#[derive(Debug, Clone, Default)]
pub struct HybridApprovalVerifier {
    keys: HashMap<String, HybridPublicKey>,
    policy: HybridPolicy,
}

impl HybridApprovalVerifier {
    pub fn new(policy: HybridPolicy) -> Self {
        HybridApprovalVerifier {
            keys: HashMap::new(),
            policy,
        }
    }

    pub fn with_approver(mut self, approver_id: &str, key: HybridPublicKey) -> Self {
        self.keys.insert(approver_id.to_string(), key);
        self
    }
}

impl ApprovalVerifier for HybridApprovalVerifier {
    fn verify_approval(&self, signing_bytes: &[u8], signature: &str, approver_id: &str) -> bool {
        let Ok(signed) = serde_json::from_slice::<Value>(signing_bytes) else {
            return false;
        };
        if signed.get("approver_id").and_then(Value::as_str) != Some(approver_id) {
            return false;
        }
        self.keys
            .get(approver_id)
            .is_some_and(|k| verify_hybrid(signing_bytes, signature, k, &self.policy))
    }
}
