//! OpenTDF - Trusted Data Format for Rust
//!
//! This crate provides a Rust implementation of the OpenTDF (Trusted Data Format) standard,
//! supporting:
//! - Standard TDF (TDF3, ZTDF) with segment-based encryption
//! - Attribute-Based Access Control (ABAC) policies
//! - Key Access Service (KAS) integration
//! - JSON-RPC format (ZTDF-JSON)
//! - Security hardening (zeroizing keys, constant-time verification)
//!
//! # Architecture
//!
//! - **`opentdf-protocol`**: Protocol types and structures (no crypto)
//! - **`opentdf-crypto`**: Cryptographic operations with security hardening
//! - **`opentdf`**: High-level TDF API and integration
//!
//! # Getting Started
//!
//! For the best experience, import the prelude to get all commonly used types and traits:
//!
//! ```no_run
//! use opentdf::prelude::*;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create a policy with the new builder
//! let policy = PolicyBuilder::new()
//!     .id_auto()
//!     .dissemination(["user@example.com"])
//!     .build()?;
//!
//! // Encrypt data to a TDF file
//! Tdf::encrypt(b"sensitive data")
//!     .kas_url("https://kas.example.com")
//!     .policy(policy.clone())
//!     .to_file("output.tdf")?;
//!
//! // Extension trait methods work automatically with prelude!
//! let mut manifest = TdfManifest::new("payload".to_string(), "https://kas.example.com".to_string());
//! manifest.set_policy(&policy)?; // No need to import TdfManifestExt
//! # Ok(())
//! # }
//! ```

mod archive;
mod error;
pub mod fqn;
pub mod manifest;
pub mod pdp;
mod policy;
mod policy_validation;
mod tdf;

// Fail loudly at compile time when a KAS client feature is enabled with
// `default-features = false` and no TLS backend feature is selected.
#[cfg(all(
    feature = "_kas-client-base",
    not(any(
        feature = "rustls-tls-pq",
        feature = "rustls-tls",
        feature = "rustls-tls-no-provider",
        feature = "rustls-tls-webpki-roots-no-provider",
        feature = "native-tls",
    ))
))]
compile_error!(
    "opentdf: `kas-client` / `kas-client-rustcrypto` requires an explicit TLS feature when \
     `default-features = false` is set. Enable one of: `rustls-tls-pq` (post-quantum), `rustls-tls`, `native-tls`, \
     `rustls-tls-no-provider` (manual roots / `use_preconfigured_tls`), or \
     `rustls-tls-webpki-roots-no-provider` (webpki roots + process-default CryptoProvider)."
);

#[cfg(feature = "_kas-client-base")]
pub mod tls;

#[cfg(feature = "kas-client")]
pub mod kas;

#[cfg(feature = "kas-client")]
mod kas_dpop;

#[cfg(feature = "kas-client")]
pub mod kas_discovery;

#[cfg(feature = "kas-client")]
pub mod kas_key;

// Payload key splits across key access objects (XOR shares, `sid`)
pub mod key_split;

// Attribute-driven KAS key selection (policy service key mappings)
#[cfg(feature = "kas-client")]
pub mod autoconfigure;

// JSON-RPC integration (ZTDF-JSON format)
pub mod jsonrpc;

// TDF-CBOR format (optional, requires "cbor" feature)
#[cfg(feature = "cbor")]
pub mod tdf_cbor;

#[cfg(feature = "session-kas")]
pub mod session_kas;

// Prelude for convenient imports
pub mod prelude;

// Re-export protocol types
pub use opentdf_protocol::{
    Assertion, AssertionBinding, AssertionStatement, EncryptionInformation, EncryptionMethod,
    GGUF_TDF_PROFILE_V1, GgufIndex, GgufSegment, GgufSegmentKind, GgufTensor, IntegrityInformation,
    KeyAccess, Payload, PolicyBinding, PolicyBindingError, RootSignature, Segment, TdfManifest,
};

// Re-export crypto types
pub use opentdf_crypto::{
    EncryptedPayload, EncryptedSegment, EncryptionError, SegmentInfo, SegmentedPayload,
    TdfEncryption,
};

// Re-export KAS types (from protocol)
pub use opentdf_protocol::{
    KasError, KasPolicyBinding, KeyAccessObject, KeyAccessObjectWrapper, KeyAccessRewrapResult,
    PolicyRequest, PolicyRewrapResult, RewrapResponse, SignedRewrapRequest, UnsignedRewrapRequest,
};

// Re-export security types
pub use opentdf_crypto::{AesKey, KeyError, PayloadKey, PolicyKey};

// Re-export crypto libraries for KAS feature
#[cfg(feature = "kas-client")]
pub use opentdf_crypto::{hkdf, p256, pkcs8, sha1, sha2};

// Re-exported so callers build `kas::CallerKey::Ed25519` against the same
// major version this crate signs with.
#[cfg(feature = "kas-client")]
pub use ed25519_dalek;

// Re-export rsa crate only for rustcrypto-rsa feature (rsa 0.10, pure Rust)
#[cfg(feature = "rustcrypto-rsa")]
pub use opentdf_crypto::rsa;

// High-level API (primary interface)
pub use tdf::{Tdf, TdfEncryptBuilder, TdfEncryptFileBuilder};

#[cfg(feature = "kas-client")]
pub use tdf::{TdfDecryptBuilder, TdfDecryptFileBuilder};

// Core types
pub use archive::{
    DEFAULT_MAX_MANIFEST_SIZE, DEFAULT_MAX_PAYLOAD_SIZE, LEGACY_TDF_MANIFEST_FILE_NAME,
    TDF_MANIFEST_FILE_NAME, TDF_PAYLOAD_FILE_NAME, TdfArchive, TdfArchiveBuilder,
    TdfArchiveMemoryBuilder, TdfError, TdfMemberIndex, TdfMemberLocation, TdfMultiEntryBuilder,
};

// Unified error type for SDK consumers
pub use error::OpenTdfError;

// Policy types
pub use policy::{
    AttributeCondition, AttributeIdentifier, AttributePolicy, AttributeValue, DataAttribute,
    FqnError, FqnErrorKind, LogicalOperator, Operator, Policy, PolicyBody, PolicyBuilder,
    PolicyError, ValidationError, ValidationErrorType,
};
pub use policy_validation::{PermissivePolicyValidator, PolicyValidator, StandardPolicyValidator};

// FQN types
pub use fqn::{AttributeFqn, FqnValidationRules, NamespaceRegistry};

// KAS feature types
#[cfg(feature = "kas-client")]
pub use kas::{CallerKey, KasClient, KeyType};

#[cfg(feature = "kas-client")]
#[allow(deprecated)]
pub use kas_key::{
    KasEcPublicKeyResponse, KasKeyError, KasPublicKeyResponse, fetch_kas_ec_public_key,
    fetch_kas_ec_public_key_connect, fetch_kas_mlkem_public_key_connect, fetch_kas_public_key,
    fetch_kas_public_key_connect, validate_ec_public_key_pem, validate_rsa_public_key_pem,
};

#[cfg(feature = "kas-client")]
pub use opentdf_crypto::{EcdhKem, OaepHash, RsaOaepKem, wrap_key_with_rsa_oaep};

// ML-KEM direct key wrap (`mlkem-wrapped`, CNSA 2.0 at ML-KEM-1024)
#[cfg(feature = "kas-client")]
pub use opentdf_crypto::{is_mlkem_public_key_pem, wrap_key_with_mlkem};

// TDF-JSON types (spec-compliant)
pub use jsonrpc::{JsonPayload, TdfJson, TdfJsonManifest};

#[cfg(feature = "kas-client")]
pub use jsonrpc::TdfJsonBuilder;

// Legacy JSON-RPC types (deprecated)
#[allow(deprecated)]
pub use jsonrpc::{InlinePayload, TdfJsonRpc, TdfJsonRpcBuilder, TdfManifestInline};

// NanoTDF Collection types (for streaming/RTMP use cases)
#[cfg(feature = "kas-client")]
pub use opentdf_crypto::tdf::{
    NanoTdfCollection, NanoTdfCollectionBuilder, NanoTdfCollectionDecryptor,
};

#[cfg(feature = "kas-client")]
pub use opentdf_protocol::nanotdf::CollectionItem;
