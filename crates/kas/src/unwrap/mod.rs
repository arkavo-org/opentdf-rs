//! Key unwrap operations for KAS server
//!
//! Provides EC (NanoTDF), RSA (Standard TDF) and ML-KEM (Standard TDF
//! `mlkem-wrapped`) unwrap functionality.

pub mod ec_unwrap;

#[cfg(feature = "rsa")]
pub mod rsa_unwrap;

#[cfg(feature = "mlkem")]
pub mod mlkem_unwrap;

pub use ec_unwrap::{
    custom_ecdh, ec_unwrap, ec_unwrap_with_keyed_policy_binding, ec_unwrap_with_policy_binding,
};

#[cfg(feature = "rsa")]
pub use rsa_unwrap::{rsa_unwrap, rsa_unwrap_with_policy_binding};

// Lives in `policy_binding` now; re-exported so the `unwrap` path still resolves.
pub use crate::policy_binding::verify_standard_policy_binding;

#[cfg(feature = "mlkem")]
pub use mlkem_unwrap::{
    KasMlKemKeypair, client_public_key_level, is_mlkem_public_key_pem, mlkem_rewrap_for_client,
    mlkem_unwrap, mlkem_unwrap_with_decapsulate, mlkem_unwrap_with_policy_binding,
};
