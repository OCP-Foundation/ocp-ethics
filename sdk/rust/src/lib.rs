//! OCP Ethics Module - Rust SDK
//!
//! Implements OCP Ethics Bible v2.1 (see `specs/CANONICAL.md` for the EAL canonical
//! serialisation/hash shared by every SDK). Behaviour follows the Python reference
//! implementation in `sdk/python/ocp/ethics`.
//!
//! Security model: everything fails closed. A consent manager without a verifier
//! rejects every token, a PUR without a verifier refuses updates, and the autonomy
//! gate rejects human approvals when no approval verifier is configured.

pub mod consent;
pub mod constants;
pub mod eal;
pub mod evl;
pub mod pur;
#[cfg(feature = "pq")]
pub mod pq;

pub use consent::{
    ConsentError, ConsentManager, ConsentToken, ConsentValidator, ConsentVerifier, RevocationChecker,
};
pub use constants::*;
pub use eal::{
    canonical_hash, canonical_json, check_against_anchor, sha3_256_hex, verify_entries, verify_entries_against, Anchor,
    CanonicalError, EALEntry, EalError, EalExtra, Signer, Verifier, EAL, GENESIS_HASH,
};
pub use evl::{
    validate_message_shape, ApprovalVerifier, CascadeBreaker, EVLMode, EVLResult, EVLStatus, EvlError, RiskClassifier,
    EVL,
};
pub use pur::{
    capability_hit, glob_match, PURMatch, ProhibitedUsePattern, PurError, PurSeverity, PurVerifier, PROTECTED_PUR_IDS, PUR,
};
