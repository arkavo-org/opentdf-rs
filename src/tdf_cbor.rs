//! TDF-CBOR format implementation (per TDF-CBOR specification draft-00 / draft-01)
//!
//! Protocol types, parsing (both backwards-compatible and strict), and CBOR serialization
//! live in [`opentdf_protocol::tdf_cbor`]. This module re-exports those protocol items
//! and adds encryption ([`TdfCbor::encrypt`] / [`TdfCborBuilder`]) and decryption
//! ([`TdfCbor::decrypt_with_key`]).
//!
//! # Example
//!
//! ```rust,no_run
//! # #[cfg(all(feature = "cbor", feature = "kas-client"))]
//! use opentdf::{Policy, tdf_cbor::TdfCbor};
//!
//! # #[cfg(all(feature = "cbor", feature = "kas-client"))]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Create a policy
//! let policy = opentdf::Policy::new(
//!     uuid::Uuid::new_v4().to_string(),
//!     vec![],
//!     vec!["user@example.com".to_string()]
//! );
//!
//! // Encrypt data and get TDF-CBOR container
//! let container = TdfCbor::encrypt(b"Sensitive data")
//!     .kas_url("https://kas.example.com")
//!     .policy(policy)
//!     .build()?;
//!
//! // Serialize to CBOR bytes
//! let cbor_bytes = container.to_bytes()?;
//!
//! // Later: parse from bytes (or use TdfCbor::from_bytes_strict)
//! let parsed = TdfCbor::from_bytes(&cbor_bytes)?;
//! assert_eq!(parsed.tdf, "cbor");
//! assert_eq!(parsed.version, [1, 0, 0]);
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "cbor", feature = "kas-client")))]
//! # fn main() {}
//! ```

use crate::manifest::IntegrityInformationExt;
#[cfg(feature = "kas-client")]
use crate::manifest::inline_method_iv;
#[cfg(feature = "kas-client")]
use crate::manifest::{
    EncryptionInformation, EncryptionMethod, IntegrityInformation, KeyAccess, PolicyBinding,
    RootSignature, Segment,
};
#[cfg(feature = "kas-client")]
use crate::policy::Policy;
#[cfg(feature = "kas-client")]
use crate::policy_validation::{
    PolicyValidator, StandardPolicyValidator, error_messages, policy_json_for_tdf,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use opentdf_crypto::EncryptionError;
#[cfg(any(feature = "kas-client", test))]
use opentdf_crypto::TdfEncryption;
#[cfg(feature = "kas-client")]
use opentdf_crypto::calculate_policy_binding;
use opentdf_protocol::tdf_cbor as protocol_cbor;
#[cfg(feature = "kas-client")]
use std::sync::Arc;
use thiserror::Error;

// Re-export protocol constants, key tables, enum tables, and pure-data types.
pub use opentdf_protocol::tdf_cbor::{
    CBOR_MAGIC, CborPayload, SELF_DESCRIBED_CBOR_TAG, StrictTdfCbor, TdfCborManifest, enc_info_key,
    enums, integrity_key, is_tdf_cbor, key, key_access_key, manifest_key, method_key, payload_key,
    policy_binding_key, root_sig_key, segment_key,
};

/// AES-256-GCM nonce length in bytes; `method.iv` must carry at least this many.
const GCM_NONCE_LENGTH: usize = 12;

// ============================================================================
// TDF-CBOR Container
// ============================================================================

/// TDF-CBOR envelope for binary payload transmission (spec-compliant)
///
/// Wraps the same fields as [`opentdf_protocol::tdf_cbor::TdfCbor`] and adds
/// cryptographic operations ([`TdfCbor::encrypt`] and [`TdfCbor::decrypt_with_key`]).
///
/// # Integer Key Mapping
///
/// | Key | Field    | Type                |
/// |-----|----------|---------------------|
/// | 1   | tdf      | string `"cbor"`     |
/// | 2   | version  | `[u8; 3]` semver    |
/// | 3   | created  | `u64` Unix timestamp|
/// | 4   | manifest | [`TdfCborManifest`] |
/// | 5   | payload  | [`CborPayload`]     |
#[derive(Debug, Clone)]
pub struct TdfCbor {
    /// Format identifier. MUST be `"cbor"` for TDF-CBOR documents.
    pub tdf: String,

    /// Semantic version as `[major, minor, patch]` array
    pub version: [u8; 3],

    /// Unix timestamp of document creation (optional)
    pub created: Option<u64>,

    /// TDF manifest containing encryption and policy information
    pub manifest: TdfCborManifest,

    /// Binary encrypted payload container
    pub payload: CborPayload,
}

impl From<protocol_cbor::TdfCbor> for TdfCbor {
    fn from(doc: protocol_cbor::TdfCbor) -> Self {
        Self {
            tdf: doc.tdf,
            version: doc.version,
            created: doc.created,
            manifest: doc.manifest,
            payload: doc.payload,
        }
    }
}

impl From<TdfCbor> for protocol_cbor::TdfCbor {
    fn from(doc: TdfCbor) -> Self {
        Self {
            tdf: doc.tdf,
            version: doc.version,
            created: doc.created,
            manifest: doc.manifest,
            payload: doc.payload,
        }
    }
}

impl From<StrictTdfCbor> for TdfCbor {
    fn from(strict: StrictTdfCbor) -> Self {
        strict.into_container().into()
    }
}

// ============================================================================
// TDF-CBOR Error Types
// ============================================================================

/// Errors specific to TDF-CBOR parsing, validation, and encryption
#[derive(Debug, Error)]
pub enum TdfCborError {
    /// Invalid or missing CBOR magic bytes
    #[error("Invalid or missing CBOR magic bytes")]
    InvalidMagicBytes,
    /// Invalid tdf identifier
    #[error("Invalid tdf identifier: expected 'cbor', got '{0}'")]
    InvalidTdfIdentifier(String),
    /// Unexpected integer key in CBOR structure
    #[error("Expected integer key {expected}, got {got}")]
    UnexpectedKey { expected: u64, got: u64 },
    /// Duplicate integer key in a CBOR map
    #[error("Duplicate CBOR map key {key} in {context}")]
    DuplicateKey { context: &'static str, key: u64 },
    /// Trailing bytes after the CBOR document
    #[error("Trailing bytes after CBOR document: {0} extra byte(s)")]
    TrailingBytes(usize),
    /// Unknown enumerated integer value
    #[error("Unknown enum value {value} for {field}")]
    UnknownEnum { field: &'static str, value: u64 },
    /// CBOR encoding error
    #[error("CBOR encoding error: {0}")]
    EncodingError(String),
    /// CBOR decoding error
    #[error("CBOR decoding error: {0}")]
    DecodingError(String),
    /// Missing required field
    #[error("Missing required field: {0}")]
    MissingField(String),
    /// Encryption error
    #[error("Encryption error: {0}")]
    EncryptionError(#[from] EncryptionError),
}

impl From<protocol_cbor::TdfCborError> for TdfCborError {
    fn from(e: protocol_cbor::TdfCborError) -> Self {
        match e {
            protocol_cbor::TdfCborError::InvalidMagicBytes => Self::InvalidMagicBytes,
            protocol_cbor::TdfCborError::InvalidTdfIdentifier(s) => Self::InvalidTdfIdentifier(s),
            protocol_cbor::TdfCborError::UnexpectedKey { expected, got } => {
                Self::UnexpectedKey { expected, got }
            }
            protocol_cbor::TdfCborError::DuplicateKey { context, key } => {
                Self::DuplicateKey { context, key }
            }
            protocol_cbor::TdfCborError::TrailingBytes(n) => Self::TrailingBytes(n),
            protocol_cbor::TdfCborError::UnknownEnum { field, value } => {
                Self::UnknownEnum { field, value }
            }
            protocol_cbor::TdfCborError::EncodingError(s) => Self::EncodingError(s),
            protocol_cbor::TdfCborError::DecodingError(s) => Self::DecodingError(s),
            protocol_cbor::TdfCborError::MissingField(s) => Self::MissingField(s),
        }
    }
}

impl From<base64::DecodeError> for TdfCborError {
    fn from(e: base64::DecodeError) -> Self {
        Self::DecodingError(format!("Base64 decode error: {e}"))
    }
}

// ============================================================================
// TDF-CBOR Builder
// ============================================================================

/// Builder for creating TDF-CBOR containers
///
/// Requires the `kas-client` feature for key wrapping support.
#[cfg(feature = "kas-client")]
pub struct TdfCborBuilder {
    data: Vec<u8>,
    kas_url: Option<String>,
    kas_public_key_pem: Option<String>,
    kas_key_id: Option<String>,
    policy: Option<Policy>,
    policy_validator: Arc<dyn PolicyValidator>,
    mime_type: Option<String>,
    include_created: bool,
}

impl TdfCbor {
    /// Create a new builder for encrypting data into TDF-CBOR format
    ///
    /// Requires the `kas-client` feature for key wrapping support.
    #[cfg(feature = "kas-client")]
    pub fn encrypt(data: &[u8]) -> TdfCborBuilder {
        TdfCborBuilder {
            data: data.to_vec(),
            kas_url: None,
            kas_public_key_pem: None,
            kas_key_id: None,
            policy: None,
            policy_validator: Arc::new(StandardPolicyValidator),
            mime_type: None,
            include_created: true,
        }
    }

    /// Format identifier (always `"cbor"`)
    pub fn format_id(&self) -> &str {
        &self.tdf
    }

    /// Check if data starts with CBOR self-describe tag
    ///
    /// The self-describe CBOR tag is `0xD9 0xD9 0xF7` (tag 55799)
    pub fn has_magic_bytes(data: &[u8]) -> bool {
        protocol_cbor::TdfCbor::has_magic_bytes(data)
    }

    /// Parse TDF-CBOR from bytes (backwards-compatible mode).
    ///
    /// Delegates to [`opentdf_protocol::tdf_cbor::TdfCbor::from_bytes`].
    /// For strict parsing (rejecting duplicate keys, trailing bytes, unknown enums,
    /// and missing required fields, while exposing raw policy bytes), use
    /// [`Self::from_bytes_strict`].
    pub fn from_bytes(data: &[u8]) -> Result<Self, TdfCborError> {
        protocol_cbor::TdfCbor::from_bytes(data)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Strictly parse TDF-CBOR from bytes, exposing exact raw policy bytes.
    ///
    /// Delegates to [`opentdf_protocol::tdf_cbor::StrictTdfCbor::from_bytes`].
    pub fn from_bytes_strict(data: &[u8]) -> Result<StrictTdfCbor, TdfCborError> {
        protocol_cbor::TdfCbor::from_bytes_strict(data).map_err(Into::into)
    }

    /// Decode raw policy bytes from `self.manifest.encryption_information.policy`.
    pub fn policy_bytes(&self) -> Result<Vec<u8>, TdfCborError> {
        protocol_cbor::decode_policy_bytes(&self.manifest.encryption_information.policy)
            .map_err(Into::into)
    }

    /// Serialize to CBOR bytes with magic header.
    ///
    /// Delegates to [`opentdf_protocol::tdf_cbor::encode_tdf_cbor`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, TdfCborError> {
        protocol_cbor::encode_tdf_cbor(
            &self.tdf,
            self.version,
            self.created,
            &self.manifest,
            &self.payload,
        )
        .map_err(Into::into)
    }

    /// Decrypt the payload with a provided data encryption key
    pub fn decrypt_with_key(&self, payload_key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        use aes_gcm::{
            Aes256Gcm, Nonce,
            aead::{Aead, KeyInit},
        };

        let ciphertext = &self.payload.value;

        // Extract IV from encryption method
        let iv_bytes = BASE64.decode(&self.manifest.encryption_information.method.iv)?;

        // `method.iv` defaults to empty on read (Java omits it), and
        // `Nonce::from_slice` aborts the process on a wrong length.
        if iv_bytes.len() != GCM_NONCE_LENGTH {
            return Err(EncryptionError::InvalidIvLength(iv_bytes.len()));
        }

        let cipher = Aes256Gcm::new_from_slice(payload_key)
            .map_err(|_| EncryptionError::InvalidKeyLength)?;

        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&iv_bytes);

        let plaintext = cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(EncryptionError::AeadError)?;

        // Verify segment hash and root signature against the AES-GCM tag
        const GCM_TAG_LENGTH: usize = 16;
        if ciphertext.len() < GCM_TAG_LENGTH {
            return Err(EncryptionError::SegmentError(
                "Ciphertext too short for GMAC tag".to_string(),
            ));
        }
        let gmac_tag = ciphertext[ciphertext.len() - GCM_TAG_LENGTH..].to_vec();
        self.manifest
            .encryption_information
            .integrity_information
            .verify_segments_and_root_signature(&[gmac_tag], payload_key)
            .map_err(|e| EncryptionError::SegmentError(e.to_string()))?;

        Ok(plaintext)
    }
}

#[cfg(feature = "kas-client")]
impl TdfCborBuilder {
    /// Set the KAS (Key Access Service) URL
    #[must_use]
    pub fn kas_url(mut self, url: &str) -> Self {
        self.kas_url = Some(url.to_string());
        self
    }

    /// Set the KAS public key PEM used to wrap the payload key (required)
    ///
    /// The key's SubjectPublicKeyInfo picks the wrap:
    /// - ML-KEM-1024: `mlkem-wrapped` (TDF-CBOR draft-01 §4.4), the CNSA 2.0
    ///   path for new content. The wrapped key is a 1,638-byte DER envelope.
    /// - EC P-256: legacy ECDH + HKDF + AES-GCM (`wrapped` with an
    ///   ephemeral public key, about 60 bytes).
    ///
    /// ML-KEM-768 keys are refused: they are read-only under CNSA 2.0.
    ///
    /// This method is required - TDF-CBOR documents cannot be created without
    /// a valid KAS public key for key wrapping.
    #[must_use]
    pub fn kas_public_key(mut self, pem: &str) -> Self {
        self.kas_public_key_pem = Some(pem.to_string());
        self
    }

    /// Set the KAS key identifier (`kid`) written into the key access object.
    /// Required with an ML-KEM KAS key.
    #[must_use]
    pub fn kas_key_id(mut self, kid: &str) -> Self {
        self.kas_key_id = Some(kid.to_string());
        self
    }

    /// Set the access control policy
    #[must_use]
    pub fn policy(mut self, policy: Policy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Check the policy with `validator` before it is written.
    ///
    /// The default, [`StandardPolicyValidator`](crate::StandardPolicyValidator),
    /// refuses anything but the standard OpenTDF policy a platform KAS reads.
    /// Pass [`PermissivePolicyValidator`](crate::PermissivePolicyValidator), or
    /// a validator of your own, to write another policy format.
    #[must_use]
    pub fn policy_validator(mut self, validator: impl PolicyValidator + 'static) -> Self {
        self.policy_validator = Arc::new(validator);
        self
    }

    /// Set the MIME type of the original data
    #[must_use]
    pub fn mime_type(mut self, mime_type: &str) -> Self {
        self.mime_type = Some(mime_type.to_string());
        self
    }

    /// Include created timestamp (default: true)
    #[must_use]
    pub fn include_created(mut self, include: bool) -> Self {
        self.include_created = include;
        self
    }

    /// Build the TDF-CBOR container
    pub fn build(self) -> Result<TdfCbor, TdfCborError> {
        let kas_url = self
            .kas_url
            .ok_or_else(|| TdfCborError::MissingField("kas_url".to_string()))?;
        let policy = self
            .policy
            .ok_or_else(|| TdfCborError::MissingField("policy".to_string()))?;

        // Create encryption instance
        let tdf_encryption = TdfEncryption::new()?;

        // Encrypt the data
        let encrypted_payload = tdf_encryption.encrypt(&self.data)?;

        // Get the payload key for policy binding
        let payload_key = tdf_encryption.payload_key();

        // Create policy binding
        let policy_json = policy_json_for_tdf(&policy, &*self.policy_validator).map_err(|e| {
            TdfCborError::EncodingError(format!(
                "policy refused: {}",
                error_messages(&e).join("; ")
            ))
        })?;
        let policy_b64 = BASE64.encode(policy_json.as_bytes());

        // Calculate policy binding hash
        let policy_hash = calculate_policy_binding(&policy_json, payload_key)
            .map_err(|e| TdfCborError::EncodingError(e.to_string()))?;

        // Decode the base64 ciphertext to get raw bytes
        let ciphertext_bytes = BASE64.decode(&encrypted_payload.ciphertext)?;

        // Wrap key using ML-KEM-1024 or EC (ECDH + HKDF + AES-GCM)
        let kas_pem = self
            .kas_public_key_pem
            .ok_or_else(|| TdfCborError::MissingField("kas_public_key".to_string()))?;
        let (access_type, wrapped_key, ephemeral_public_key) =
            if opentdf_crypto::names_mlkem_algorithm_pem(&kas_pem) {
                let wrapped = opentdf_crypto::wrap_key_with_mlkem(&kas_pem, payload_key)
                    .map_err(|e| TdfCborError::EncodingError(format!("ML-KEM wrap failed: {e}")))?;
                // A KAS refuses an `mlkem-wrapped` object that names no key.
                if self.kas_key_id.as_deref().is_none_or(str::is_empty) {
                    return Err(TdfCborError::MissingField("kas_key_id".to_string()));
                }
                ("mlkem-wrapped", wrapped, None)
            } else {
                let ec_result = opentdf_crypto::wrap_key_with_ec(&kas_pem, payload_key)
                    .map_err(|e| TdfCborError::EncodingError(format!("EC wrap failed: {e:?}")))?;
                (
                    "wrapped",
                    ec_result.wrapped_key,
                    Some(ec_result.ephemeral_public_key),
                )
            };

        // Create key access object
        let key_access = KeyAccess {
            access_type: access_type.to_string(),
            url: kas_url,
            kid: self.kas_key_id,
            sid: None,
            protocol: "kas".to_string(),
            wrapped_key,
            policy_binding: PolicyBinding {
                alg: "HS256".to_string(),
                hash: policy_hash,
            },
            encrypted_metadata: None,
            schema_version: Some("1.0".to_string()),
            ephemeral_public_key,
        };

        // Extract GMAC tag from encrypted payload (last 16 bytes)
        let gmac_tag = if ciphertext_bytes.len() >= 16 {
            ciphertext_bytes[ciphertext_bytes.len() - 16..].to_vec()
        } else {
            return Err(TdfCborError::EncodingError(
                "Ciphertext too short for GMAC tag".to_string(),
            ));
        };

        // Create integrity information
        let mut integrity_info = IntegrityInformation {
            root_signature: RootSignature {
                alg: "HS256".to_string(),
                sig: String::new(),
            },
            segment_hash_alg: "GMAC".to_string(),
            segments: vec![Segment {
                hash: BASE64.encode(&gmac_tag),
                segment_size: Some(self.data.len() as u64),
                encrypted_segment_size: Some(ciphertext_bytes.len() as u64),
            }],
            segment_size_default: self.data.len() as u64,
            encrypted_segment_size_default: ciphertext_bytes.len() as u64,
        };

        // Calculate root signature
        integrity_info
            .generate_root_signature(&[gmac_tag], payload_key)
            .map_err(TdfCborError::EncodingError)?;

        // Create encryption information
        let encryption_info = EncryptionInformation {
            encryption_type: "split".to_string(),
            key_access: vec![key_access],
            method: EncryptionMethod {
                algorithm: "AES-256-GCM".to_string(),
                is_streamable: true,
                iv: inline_method_iv(&encrypted_payload)?,
            },
            integrity_information: integrity_info,
            policy: policy_b64,
        };

        // Create manifest
        let manifest = TdfCborManifest {
            encryption_information: encryption_info,
            assertions: None,
        };

        // Create payload with raw binary (not base64)
        let payload = CborPayload {
            payload_type: "inline".to_string(),
            protocol: "binary".to_string(),
            mime_type: self.mime_type,
            is_encrypted: true,
            value: ciphertext_bytes,
        };

        // Create timestamp
        let created = if self.include_created {
            Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            )
        } else {
            None
        };

        Ok(TdfCbor {
            tdf: "cbor".to_string(),
            version: [1, 0, 0],
            created,
            manifest,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Get test KAS URL from environment variable or use default
    #[cfg(feature = "kas-client")]
    fn test_kas_url() -> String {
        std::env::var("TEST_KAS_URL").unwrap_or_else(|_| "https://platform.arkavo.net".to_string())
    }

    /// Generate a test EC key pair for testing TDF-CBOR encryption
    /// Returns (private_key_pem, public_key_pem)
    #[cfg(feature = "kas-client")]
    fn generate_test_ec_key_pair() -> (String, String) {
        use p256::SecretKey;
        use p256::elliptic_curve::Generate;
        use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

        let secret_key = SecretKey::generate();
        let public_key = secret_key.public_key();

        let private_pem = secret_key
            .to_pkcs8_pem(LineEnding::LF)
            .expect("Failed to encode private key")
            .to_string();

        let public_pem = public_key
            .to_public_key_pem(LineEnding::LF)
            .expect("Failed to encode public key");

        (private_pem, public_pem)
    }

    #[test]
    fn test_cbor_magic_bytes() {
        assert_eq!(CBOR_MAGIC, [0xD9, 0xD9, 0xF7, 0xA5]);
    }

    #[test]
    fn test_has_magic_bytes() {
        // Valid self-describe tag + any map
        let valid = [0xD9, 0xD9, 0xF7, 0xA5, 0x01, 0x02];
        assert!(TdfCbor::has_magic_bytes(&valid));

        // Valid self-describe tag + different map size
        let valid2 = [0xD9, 0xD9, 0xF7, 0xB8, 0x05];
        assert!(TdfCbor::has_magic_bytes(&valid2));

        let invalid = [0x00, 0x01, 0x02, 0x03];
        assert!(!TdfCbor::has_magic_bytes(&invalid));

        let short = [0xD9, 0xD9];
        assert!(!TdfCbor::has_magic_bytes(&short));
    }

    #[cfg(feature = "kas-client")]
    #[test]
    fn test_create_cbor_envelope() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (_private_pem, public_pem) = generate_test_ec_key_pair();

        let container = TdfCbor::encrypt(b"Hello, World!")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .mime_type("text/plain")
            .build()
            .expect("Failed to create container");

        assert_eq!(container.tdf, "cbor");
        assert_eq!(container.version, [1, 0, 0]);
        assert!(container.created.is_some());
        assert_eq!(container.payload.payload_type, "inline");
        assert_eq!(container.payload.protocol, "binary");
        assert_eq!(container.payload.mime_type, Some("text/plain".to_string()));
        assert!(container.payload.is_encrypted);
        assert!(!container.payload.value.is_empty());
    }

    #[cfg(all(feature = "cbor", feature = "kas-client"))]
    #[test]
    fn test_cbor_roundtrip() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (_private_pem, public_pem) = generate_test_ec_key_pair();

        let original = TdfCbor::encrypt(b"Test data for CBOR")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .include_created(false)
            .build()
            .expect("Failed to create container");

        // Serialize to bytes
        let bytes = original.to_bytes().expect("Failed to serialize");

        // Verify magic bytes
        assert!(TdfCbor::has_magic_bytes(&bytes));

        // Parse back (both compat and strict)
        let parsed = TdfCbor::from_bytes(&bytes).expect("Failed to parse");
        assert_eq!(parsed.tdf, "cbor");
        assert_eq!(parsed.version, [1, 0, 0]);
        assert_eq!(parsed.payload.value, original.payload.value);

        let strict = TdfCbor::from_bytes_strict(&bytes).expect("Failed strict parse");
        assert_eq!(strict.ciphertext(), original.payload.value.as_slice());
        assert_eq!(
            strict.raw_policy(),
            original.policy_bytes().unwrap().as_slice()
        );
    }

    /// The KAS checks the binding as `HMAC-SHA256(DEK, manifest policy)`, where
    /// the manifest policy is the base64 string itself.
    #[cfg(feature = "kas-client")]
    #[test]
    fn test_policy_binding_matches_manifest_policy() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (private_pem, public_pem) = generate_test_ec_key_pair();

        let container = TdfCbor::encrypt(b"binding")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .build()
            .expect("Failed to create container");

        let info = &container.manifest.encryption_information;
        let kao = &info.key_access[0];
        let dek = opentdf_crypto::unwrap_key_with_ec(
            &private_pem,
            &kao.wrapped_key,
            kao.ephemeral_public_key.as_deref().unwrap(),
        )
        .unwrap();
        let expected =
            BASE64.encode(opentdf_crypto::calculate_hmac(&dek, info.policy.as_bytes()).unwrap());
        assert_eq!(kao.policy_binding.hash, expected);
    }

    #[cfg(feature = "kas-client")]
    #[test]
    fn test_builder_missing_kas_url() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let result = TdfCbor::encrypt(b"Data").policy(policy).build();

        assert!(result.is_err());
    }

    #[cfg(feature = "kas-client")]
    #[test]
    fn test_builder_missing_policy() {
        let result = TdfCbor::encrypt(b"Data").kas_url(&test_kas_url()).build();

        assert!(result.is_err());
    }

    /// Legacy JSON-string manifests may omit `method.iv`; decrypt must return
    /// an error rather than abort on a zero-length nonce.
    #[test]
    fn tdf_cbor_decrypt_with_key_rejects_missing_iv_instead_of_panicking() {
        let manifest_json = r#"{
            "encryptionInformation": {
                "type": "split",
                "keyAccess": [],
                "method": {"algorithm": "AES-256-GCM"},
                "integrityInformation": {
                    "rootSignature": {"alg": "HS256", "sig": ""},
                    "segmentHashAlg": "GMAC",
                    "segments": [],
                    "segmentSizeDefault": 0,
                    "encryptedSegmentSizeDefault": 0
                },
                "policy": ""
            }
        }"#;
        let manifest: TdfCborManifest = serde_json::from_str(manifest_json).unwrap();
        assert_eq!(manifest.encryption_information.method.iv, "");

        let doc = TdfCbor {
            tdf: "cbor".to_string(),
            version: [1, 0, 0],
            created: None,
            manifest,
            payload: CborPayload {
                payload_type: "inline".to_string(),
                protocol: "binary".to_string(),
                mime_type: None,
                is_encrypted: true,
                value: vec![0u8; 24],
            },
        };

        let result = doc.decrypt_with_key(TdfEncryption::new().unwrap().payload_key());
        assert!(
            matches!(result, Err(EncryptionError::InvalidIvLength(0))),
            "expected InvalidIvLength(0), got {result:?}"
        );
    }

    /// `method.iv` is the 12-byte payload IV (TDF-CBOR schema `bstr .size 12`),
    /// and the container still opens after a write and a read.
    #[cfg(feature = "kas-client")]
    #[test]
    fn tdf_cbor_writes_12_byte_method_iv_and_decrypts() {
        let policy = Policy::new(uuid::Uuid::new_v4().to_string(), vec![], vec![]);
        let (private_pem, public_pem) = generate_test_ec_key_pair();

        let container = TdfCbor::encrypt(b"twelve byte iv")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .build()
            .unwrap();
        let iv_len = |c: &TdfCbor| {
            BASE64
                .decode(&c.manifest.encryption_information.method.iv)
                .unwrap()
                .len()
        };
        assert_eq!(iv_len(&container), 12);

        let kao = &container.manifest.encryption_information.key_access[0];
        let dek = opentdf_crypto::unwrap_key_with_ec(
            &private_pem,
            &kao.wrapped_key,
            kao.ephemeral_public_key.as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(container.decrypt_with_key(&dek).unwrap(), b"twelve byte iv");

        let reread = TdfCbor::from_bytes(&container.to_bytes().unwrap()).unwrap();
        assert_eq!(iv_len(&reread), 12);
        assert_eq!(reread.decrypt_with_key(&dek).unwrap(), b"twelve byte iv");

        // Any other length is refused.
        let mut long = reread;
        long.manifest.encryption_information.method.iv = BASE64.encode([0u8; 24]);
        assert!(matches!(
            long.decrypt_with_key(&dek),
            Err(EncryptionError::InvalidIvLength(24))
        ));
    }
}
