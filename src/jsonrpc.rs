//! TDF-JSON format implementation (per TDF-JSON specification draft-00)
//!
//! This module provides support for inline TDF payloads suitable for JSON-RPC protocols
//! like A2A (Agent-to-Agent) and MCP (Model Context Protocol).
//!
//! # Overview
//!
//! TDF-JSON defines a JSON-based container format for TDF that embeds encrypted payloads
//! inline rather than using a ZIP archive. This format is optimized for JSON-RPC protocols,
//! REST APIs, and streaming scenarios where JSON is the native transport.
//!
//! # Example
//!
//! ```rust,no_run
//! use opentdf::{Tdf, Policy, jsonrpc::TdfJson};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Create a policy
//! let policy = Policy::new(
//!     uuid::Uuid::new_v4().to_string(),
//!     vec![],
//!     vec!["user@example.com".to_string()]
//! );
//!
//! // Load KAS public key (from your KAS server)
//! let kas_public_key = std::fs::read_to_string("kas_public_key.pem")?;
//!
//! // Encrypt data and get TDF-JSON envelope
//! let envelope = TdfJson::encrypt(b"Sensitive data")
//!     .kas_url("https://kas.example.com")
//!     .kas_public_key(&kas_public_key)
//!     .policy(policy)
//!     .build()?;
//!
//! // Serialize to JSON for transmission
//! let json = serde_json::to_string(&envelope)?;
//!
//! // Later: deserialize (decryption requires actual payload key from KAS)
//! let envelope: TdfJson = serde_json::from_str(&json)?;
//! assert_eq!(envelope.tdf, "json");
//! assert_eq!(envelope.version, "1.0.0");
//! # Ok(())
//! # }
//! ```

// Allow deprecated warnings for Nonce::from_slice() which is the correct API for aes-gcm 0.10.x
// This will be resolved when aes-gcm updates to generic-array 1.x
#![allow(deprecated)]

use crate::manifest::{
    Assertion, EncryptionInformation, EncryptionMethod, IntegrityInformation,
    IntegrityInformationExt, KeyAccess, Payload, RootSignature, Segment, TDF_SPEC_VERSION,
    TdfManifest, inline_method_iv,
};
use crate::policy::Policy;
use crate::policy_validation::{
    PolicyValidator, StandardPolicyValidator, error_messages, policy_json_for_tdf,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use opentdf_crypto::{EncryptionError, TdfEncryption, calculate_policy_binding};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// AES-256-GCM nonce length in bytes; `method.iv` must carry at least this many.
const GCM_NONCE_LENGTH: usize = 12;

// ============================================================================
// TDF-JSON Spec-Compliant Types (per TDF-JSON specification draft-00)
// ============================================================================

/// TDF-JSON envelope for inline payload transmission (spec-compliant)
///
/// This structure represents a complete TDF-JSON package per the TDF-JSON
/// specification draft-00. The format is optimized for JSON-RPC protocols,
/// REST APIs, and streaming scenarios.
///
/// # Structure
///
/// ```json
/// {
///   "tdf": "json",
///   "version": "1.0.0",
///   "created": "2026-01-17T12:00:00Z",
///   "manifest": { ... },
///   "payload": { ... }
/// }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdfJson {
    /// Format identifier. MUST be "json" for TDF-JSON documents.
    pub tdf: String,

    /// Semantic version of the TDF-JSON specification (e.g., "1.0.0")
    pub version: String,

    /// ISO 8601 timestamp of document creation (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,

    /// TDF manifest containing encryption and policy information
    pub manifest: TdfJsonManifest,

    /// Inline encrypted payload container
    pub payload: JsonPayload,
}

/// TDF manifest for TDF-JSON format
///
/// Contains encryption information and optional assertions, but NOT the payload
/// (which is at the top level in TDF-JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdfJsonManifest {
    /// Encryption information including key access and policy
    #[serde(rename = "encryptionInformation")]
    pub encryption_information: EncryptionInformation,

    /// Optional assertions (spec: assertion.md), same shape as
    /// `TdfManifest::assertions`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertions: Option<Vec<Assertion>>,
}

/// JSON payload for TDF-JSON transport
///
/// Contains the encrypted data inline as a base64-encoded string.
/// Per the TDF-JSON spec, the payload is at the top level (not nested in manifest).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonPayload {
    /// Payload type. MUST be "inline" for TDF-JSON
    #[serde(rename = "type")]
    pub payload_type: String,

    /// Encoding protocol. MUST be "base64" for TDF-JSON
    pub protocol: String,

    /// MIME type of the original (unencrypted) data
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,

    /// Whether the payload is encrypted. MUST be true
    #[serde(rename = "isEncrypted")]
    pub is_encrypted: bool,

    /// Length of ciphertext in bytes (before base64)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,

    /// Base64-encoded ciphertext
    pub value: String,
}

// ============================================================================
// Legacy Types (deprecated, for backward compatibility)
// ============================================================================

/// TDF envelope for JSON-RPC protocols with inline payload
///
/// This structure represents a complete TDF package suitable for transmission
/// over JSON-RPC protocols. Unlike traditional TDF archives that use ZIP format,
/// this format includes the encrypted payload inline as a base64-encoded string.
#[deprecated(
    since = "0.12.0",
    note = "Use TdfJson instead, which follows the TDF-JSON specification. Will be removed in 1.0.0"
)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdfJsonRpc {
    /// TDF manifest with inline encrypted payload
    pub manifest: TdfManifestInline,

    /// TDF specification version
    pub version: String,
}

/// TDF manifest with inline payload support (legacy)
#[deprecated(
    since = "0.12.0",
    note = "Use TdfJsonManifest instead. Will be removed in 1.0.0"
)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdfManifestInline {
    /// Inline payload (replaces file reference)
    pub payload: InlinePayload,

    /// Encryption information including key access and policy
    #[serde(rename = "encryptionInformation")]
    pub encryption_information: EncryptionInformation,

    /// Schema version
    #[serde(rename = "schemaVersion", skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
}

/// Inline payload for JSON-RPC transport (legacy)
///
/// Instead of referencing a separate file (as in traditional TDF archives),
/// the encrypted data is included directly as a base64-encoded string.
#[deprecated(
    since = "0.12.0",
    note = "Use JsonPayload instead. Will be removed in 1.0.0"
)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlinePayload {
    /// Payload type (always "inline" for JSON-RPC)
    #[serde(rename = "type")]
    pub payload_type: String,

    /// MIME type of the original (unencrypted) data
    #[serde(rename = "mimeType")]
    pub mime_type: String,

    /// Encoding protocol (always "base64" for binary data)
    pub protocol: String,

    /// Base64-encoded encrypted data
    pub value: String,

    /// Whether the payload is encrypted
    #[serde(rename = "isEncrypted")]
    pub is_encrypted: bool,
}

// ============================================================================
// TDF-JSON Builder and Implementation
// ============================================================================

/// Builder for creating TDF-JSON envelopes (spec-compliant)
///
/// Requires the `kas-client` feature for EC key wrapping support.
#[cfg(feature = "kas-client")]
pub struct TdfJsonBuilder {
    data: Vec<u8>,
    kas_url: Option<String>,
    kas_public_key_pem: Option<String>,
    kas_key_id: Option<String>,
    policy: Option<Policy>,
    policy_validator: Arc<dyn PolicyValidator>,
    mime_type: Option<String>,
    include_created: bool,
}

impl TdfJson {
    /// Create a new builder for encrypting data into TDF-JSON format
    ///
    /// Requires the `kas-client` feature for EC key wrapping support.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use opentdf::{Policy, jsonrpc::TdfJson};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let policy = Policy::new(
    ///     uuid::Uuid::new_v4().to_string(),
    ///     vec![],
    ///     vec!["user@example.com".to_string()]
    /// );
    ///
    /// // Load KAS public key from your KAS server
    /// let kas_public_key = std::fs::read_to_string("kas_public_key.pem")?;
    ///
    /// let envelope = TdfJson::encrypt(b"Hello, World!")
    ///     .kas_url("https://kas.example.com")
    ///     .kas_public_key(&kas_public_key)
    ///     .policy(policy)
    ///     .mime_type("text/plain")
    ///     .build()?;
    ///
    /// assert_eq!(envelope.tdf, "json");
    /// assert_eq!(envelope.version, "1.0.0");
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "kas-client")]
    pub fn encrypt(data: &[u8]) -> TdfJsonBuilder {
        TdfJsonBuilder {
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

    /// Format identifier (always "json")
    pub fn format_id(&self) -> &str {
        &self.tdf
    }

    /// Decrypt the inline payload with a provided data encryption key
    ///
    /// # Arguments
    ///
    /// * `payload_key` - The data encryption key obtained from KAS
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use opentdf::jsonrpc::TdfJson;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let envelope: TdfJson = serde_json::from_str("{...}")?;
    /// let payload_key = vec![0u8; 32]; // Obtained from KAS
    ///
    /// let plaintext = envelope.decrypt_with_key(&payload_key)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn decrypt_with_key(&self, payload_key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        use aes_gcm::{
            Aes256Gcm, Nonce,
            aead::{Aead, KeyInit},
        };

        // Decode base64 payload
        let ciphertext = BASE64.decode(&self.payload.value)?;

        // Extract IV from encryption method
        let iv_bytes = BASE64.decode(&self.manifest.encryption_information.method.iv)?;

        // `method.iv` defaults to empty on read (Java omits it), and
        // `Nonce::from_slice` aborts the process on a wrong length.
        if iv_bytes.len() != GCM_NONCE_LENGTH {
            return Err(EncryptionError::InvalidIvLength(iv_bytes.len()));
        }

        // Create cipher with payload key
        let cipher = Aes256Gcm::new_from_slice(payload_key)
            .map_err(|_| EncryptionError::InvalidKeyLength)?;

        let nonce = Nonce::from_slice(&iv_bytes);

        // Decrypt the data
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

    /// Convert to standard TDF manifest format (for KAS integration)
    pub fn to_standard_manifest(&self) -> TdfManifest {
        TdfManifest {
            payload: Payload {
                payload_type: "reference".to_string(),
                url: "inline".to_string(),
                protocol: "base64".to_string(),
                is_encrypted: true,
                mime_type: self.payload.mime_type.clone(),
                tdf_spec_version: None,
            },
            encryption_information: self.manifest.encryption_information.clone(),
            // Same source as the zip writer (`TdfManifest::new`): the TDF spec
            // version, not the TDF-JSON container `version` ("1.0.0").
            schema_version: Some(TDF_SPEC_VERSION.to_string()),
            tdf_spec_version: None,
            gguf: None,
            assertions: self.manifest.assertions.clone().unwrap_or_default(),
        }
    }

    /// Serialize to JSON bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

#[cfg(feature = "kas-client")]
impl TdfJsonBuilder {
    /// Set the KAS (Key Access Service) URL
    #[must_use]
    pub fn kas_url(mut self, url: &str) -> Self {
        self.kas_url = Some(url.to_string());
        self
    }

    /// Set the KAS public key PEM used to wrap the payload key (required)
    ///
    /// The key's SubjectPublicKeyInfo picks the wrap:
    /// - ML-KEM-1024: `mlkem-wrapped` (TDF-JSON draft-01 §3.3.2), the CNSA 2.0
    ///   path for new content. The wrapped key is a 1,638-byte DER envelope.
    /// - EC P-256: legacy ECDH + HKDF + AES-GCM (`wrapped` with an
    ///   ephemeral public key, about 60 bytes).
    ///
    /// ML-KEM-768 keys are refused: they are read-only under CNSA 2.0.
    ///
    /// This method is required - TDF-JSON documents cannot be created without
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

    /// Build the TDF-JSON envelope
    ///
    /// This encrypts the data and creates a complete envelope ready for
    /// transmission over JSON-RPC protocols.
    pub fn build(self) -> Result<TdfJson, EncryptionError> {
        let kas_url = self.kas_url.ok_or(EncryptionError::KeyGenerationError)?;
        let policy = self.policy.ok_or(EncryptionError::KeyGenerationError)?;

        // Create TdfEncryption instance
        let tdf_encryption = TdfEncryption::new()?;

        // Encrypt the data
        let encrypted_payload = tdf_encryption.encrypt(&self.data)?;

        // Get the payload key for policy binding
        let payload_key = tdf_encryption.payload_key();

        // Create policy binding
        let policy_json = policy_json_for_tdf(&policy, &*self.policy_validator)
            .map_err(|e| EncryptionError::PolicyRefused(error_messages(&e).join("; ")))?;
        let policy_b64 = BASE64.encode(policy_json.as_bytes());

        // Calculate policy binding hash
        let policy_hash = calculate_policy_binding(&policy_json, payload_key)
            .map_err(|_| EncryptionError::KeyGenerationError)?;

        // Wrap key using EC (ECDH + HKDF + AES-GCM) - KAS public key is required
        // This requires the kas-client feature which provides EC key wrapping
        let kas_pem = self
            .kas_public_key_pem
            .ok_or(EncryptionError::KeyGenerationError)?;
        let (access_type, wrapped_key, ephemeral_public_key) =
            if opentdf_crypto::names_mlkem_algorithm_pem(&kas_pem) {
                let wrapped = opentdf_crypto::wrap_key_with_mlkem(&kas_pem, payload_key)
                    .map_err(|e| EncryptionError::KeyWrapError(format!("ML-KEM: {e}")))?;
                // A KAS refuses an `mlkem-wrapped` object that names no key.
                if self.kas_key_id.as_deref().is_none_or(str::is_empty) {
                    return Err(EncryptionError::KeyWrapError(
                        "ML-KEM: kas_key_id is required".to_string(),
                    ));
                }
                ("mlkem-wrapped", wrapped, None)
            } else {
                let ec_result = opentdf_crypto::wrap_key_with_ec(&kas_pem, payload_key)
                    .map_err(|_| EncryptionError::KeyGenerationError)?;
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
            policy_binding: crate::manifest::PolicyBinding {
                alg: "HS256".to_string(),
                hash: policy_hash,
            },
            encrypted_metadata: None,
            schema_version: Some("1.0".to_string()),
            ephemeral_public_key,
        };

        // Calculate encrypted size
        let ciphertext_bytes = BASE64.decode(&encrypted_payload.ciphertext)?;
        let encrypted_size = ciphertext_bytes.len() as u64;

        // Extract GMAC tag from encrypted payload (last 16 bytes of ciphertext)
        let gmac_tag = if ciphertext_bytes.len() >= 16 {
            ciphertext_bytes[ciphertext_bytes.len() - 16..].to_vec()
        } else {
            return Err(EncryptionError::KeyGenerationError);
        };

        // Create integrity information with proper root signature
        let mut integrity_info = IntegrityInformation {
            root_signature: RootSignature {
                alg: "HS256".to_string(),
                sig: String::new(),
            },
            segment_hash_alg: "GMAC".to_string(),
            segments: vec![Segment {
                hash: BASE64.encode(&gmac_tag),
                segment_size: Some(self.data.len() as u64),
                encrypted_segment_size: Some(encrypted_size),
            }],
            segment_size_default: self.data.len() as u64,
            encrypted_segment_size_default: encrypted_size,
        };

        // Calculate root signature over GMAC tags
        integrity_info
            .generate_root_signature(&[gmac_tag], payload_key)
            .map_err(|_| EncryptionError::KeyGenerationError)?;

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

        // Create manifest (without payload - payload is at top level)
        let manifest = TdfJsonManifest {
            encryption_information: encryption_info,
            assertions: None,
        };

        // Create payload (at top level per spec)
        let payload = JsonPayload {
            payload_type: "inline".to_string(),
            protocol: "base64".to_string(),
            mime_type: self.mime_type,
            is_encrypted: true,
            length: Some(encrypted_size),
            value: encrypted_payload.ciphertext,
        };

        // Create created timestamp if requested
        let created = if self.include_created {
            time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        } else {
            None
        };

        Ok(TdfJson {
            tdf: "json".to_string(),
            version: "1.0.0".to_string(),
            created,
            manifest,
            payload,
        })
    }
}

// ============================================================================
// Legacy Builder (deprecated, for backward compatibility)
// ============================================================================

/// Builder for creating TDF JSON-RPC envelopes (legacy)
#[deprecated(
    since = "0.12.0",
    note = "Use TdfJsonBuilder instead. Will be removed in 1.0.0"
)]
pub struct TdfJsonRpcBuilder {
    data: Vec<u8>,
    kas_url: Option<String>,
    policy: Option<Policy>,
    policy_validator: Arc<dyn PolicyValidator>,
    mime_type: String,
}

impl TdfJsonRpc {
    /// Create a new builder for encrypting data into JSON-RPC format
    ///
    /// # Example
    ///
    /// ```rust
    /// use opentdf::{Policy, jsonrpc::TdfJsonRpc};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let policy = Policy::new(
    ///     uuid::Uuid::new_v4().to_string(),
    ///     vec![],
    ///     vec!["user@example.com".to_string()]
    /// );
    ///
    /// let envelope = TdfJsonRpc::encrypt(b"Hello, World!")
    ///     .kas_url("https://kas.example.com")
    ///     .policy(policy)
    ///     .mime_type("text/plain")
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn encrypt(data: &[u8]) -> TdfJsonRpcBuilder {
        TdfJsonRpcBuilder {
            data: data.to_vec(),
            kas_url: None,
            policy: None,
            policy_validator: Arc::new(StandardPolicyValidator),
            mime_type: "application/octet-stream".to_string(),
        }
    }

    /// Decrypt the inline payload with a provided data encryption key
    ///
    /// # Arguments
    ///
    /// * `payload_key` - The data encryption key obtained from KAS
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use opentdf::jsonrpc::TdfJsonRpc;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let envelope: TdfJsonRpc = serde_json::from_str("{...}")?;
    /// let payload_key = vec![0u8; 32]; // Obtained from KAS
    ///
    /// let plaintext = envelope.decrypt_with_key(&payload_key)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn decrypt_with_key(&self, payload_key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        use aes_gcm::{
            Aes256Gcm, Nonce,
            aead::{Aead, KeyInit},
        };

        // Decode base64 payload
        let ciphertext = BASE64.decode(&self.manifest.payload.value)?;

        // Extract IV from encryption method
        let iv_bytes = BASE64.decode(&self.manifest.encryption_information.method.iv)?;

        // `method.iv` defaults to empty on read (Java omits it), and
        // `Nonce::from_slice` aborts the process on a wrong length.
        if iv_bytes.len() != GCM_NONCE_LENGTH {
            return Err(EncryptionError::InvalidIvLength(iv_bytes.len()));
        }

        // Create cipher with payload key
        let cipher = Aes256Gcm::new_from_slice(payload_key)
            .map_err(|_| EncryptionError::InvalidKeyLength)?;

        let nonce = Nonce::from_slice(&iv_bytes);

        // Decrypt the data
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

    /// Convert to standard TDF manifest format (for KAS integration)
    ///
    /// This is useful when you need to interact with KAS, which expects
    /// the standard TDF manifest format.
    pub fn to_standard_manifest(&self) -> TdfManifest {
        TdfManifest {
            payload: Payload {
                payload_type: "reference".to_string(),
                url: "inline".to_string(),
                protocol: "base64".to_string(),
                is_encrypted: true,
                mime_type: Some(self.manifest.payload.mime_type.clone()),
                tdf_spec_version: None,
            },
            encryption_information: self.manifest.encryption_information.clone(),
            schema_version: self.manifest.schema_version.clone(),
            tdf_spec_version: None,
            gguf: None,
            assertions: Vec::new(),
        }
    }
}

// ============================================================================
// Type Conversions between manifest and inline types
// ============================================================================

impl From<&TdfManifest> for TdfManifestInline {
    /// Convert a standard TDF manifest to inline format.
    ///
    /// Note: The payload value will be empty and must be set separately
    /// since the original payload is a file reference, not inline data.
    fn from(manifest: &TdfManifest) -> Self {
        Self {
            payload: InlinePayload {
                payload_type: "inline".to_string(),
                mime_type: manifest
                    .payload
                    .mime_type
                    .clone()
                    .unwrap_or_else(|| "application/octet-stream".to_string()),
                protocol: "base64".to_string(),
                value: String::new(), // Must be set separately
                is_encrypted: manifest.payload.is_encrypted,
            },
            encryption_information: manifest.encryption_information.clone(),
            schema_version: manifest.schema_version.clone(),
        }
    }
}

impl From<TdfManifest> for TdfManifestInline {
    /// Convert a standard TDF manifest to inline format (consuming version).
    ///
    /// Note: The payload value will be empty and must be set separately
    /// since the original payload is a file reference, not inline data.
    fn from(manifest: TdfManifest) -> Self {
        Self {
            payload: InlinePayload {
                payload_type: "inline".to_string(),
                mime_type: manifest
                    .payload
                    .mime_type
                    .unwrap_or_else(|| "application/octet-stream".to_string()),
                protocol: "base64".to_string(),
                value: String::new(), // Must be set separately
                is_encrypted: manifest.payload.is_encrypted,
            },
            encryption_information: manifest.encryption_information,
            schema_version: manifest.schema_version,
        }
    }
}

impl From<&TdfManifestInline> for TdfManifest {
    /// Convert an inline manifest back to standard TDF manifest format.
    fn from(inline: &TdfManifestInline) -> Self {
        Self {
            payload: Payload {
                payload_type: "reference".to_string(),
                url: "inline".to_string(),
                protocol: "base64".to_string(),
                is_encrypted: inline.payload.is_encrypted,
                mime_type: Some(inline.payload.mime_type.clone()),
                tdf_spec_version: None,
            },
            encryption_information: inline.encryption_information.clone(),
            schema_version: inline.schema_version.clone(),
            tdf_spec_version: None,
            gguf: None,
            assertions: Vec::new(),
        }
    }
}

impl From<TdfManifestInline> for TdfManifest {
    /// Convert an inline manifest back to standard TDF manifest format (consuming version).
    fn from(inline: TdfManifestInline) -> Self {
        Self {
            payload: Payload {
                payload_type: "reference".to_string(),
                url: "inline".to_string(),
                protocol: "base64".to_string(),
                is_encrypted: inline.payload.is_encrypted,
                mime_type: Some(inline.payload.mime_type),
                tdf_spec_version: None,
            },
            encryption_information: inline.encryption_information,
            schema_version: inline.schema_version,
            tdf_spec_version: None,
            gguf: None,
            assertions: Vec::new(),
        }
    }
}

impl From<&InlinePayload> for Payload {
    /// Convert an inline payload to a standard payload reference.
    fn from(inline: &InlinePayload) -> Self {
        Self {
            payload_type: "reference".to_string(),
            url: "inline".to_string(),
            protocol: "base64".to_string(),
            is_encrypted: inline.is_encrypted,
            mime_type: Some(inline.mime_type.clone()),
            tdf_spec_version: None,
        }
    }
}

impl From<InlinePayload> for Payload {
    /// Convert an inline payload to a standard payload reference (consuming version).
    fn from(inline: InlinePayload) -> Self {
        Self {
            payload_type: "reference".to_string(),
            url: "inline".to_string(),
            protocol: "base64".to_string(),
            is_encrypted: inline.is_encrypted,
            mime_type: Some(inline.mime_type),
            tdf_spec_version: None,
        }
    }
}

impl TdfJsonRpcBuilder {
    /// Set the KAS (Key Access Service) URL
    #[must_use]
    pub fn kas_url(mut self, url: &str) -> Self {
        self.kas_url = Some(url.to_string());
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
        self.mime_type = mime_type.to_string();
        self
    }

    /// Build the TDF JSON-RPC envelope
    ///
    /// This encrypts the data and creates a complete envelope ready for
    /// transmission over JSON-RPC protocols.
    pub fn build(self) -> Result<TdfJsonRpc, EncryptionError> {
        self.build_with(TdfEncryption::new()?)
    }

    /// `build` with the caller's encryption state, so a test keeps the payload key.
    fn build_with(self, tdf_encryption: TdfEncryption) -> Result<TdfJsonRpc, EncryptionError> {
        let kas_url = self.kas_url.ok_or(EncryptionError::KeyGenerationError)?;
        let policy = self.policy.ok_or(EncryptionError::KeyGenerationError)?;

        // Encrypt the data
        let encrypted_payload = tdf_encryption.encrypt(&self.data)?;

        // Get the payload key for policy binding
        let payload_key = tdf_encryption.payload_key();

        // Create policy binding
        let policy_json = policy_json_for_tdf(&policy, &*self.policy_validator)
            .map_err(|e| EncryptionError::PolicyRefused(error_messages(&e).join("; ")))?;
        let policy_b64 = BASE64.encode(policy_json.as_bytes());

        // Calculate policy binding hash
        let policy_hash = calculate_policy_binding(&policy_json, payload_key)
            .map_err(|_| EncryptionError::KeyGenerationError)?;

        // Create key access object
        let key_access = KeyAccess {
            access_type: "wrapped".to_string(),
            url: kas_url,
            kid: None,
            sid: None,
            protocol: "kas".to_string(),
            wrapped_key: encrypted_payload.encrypted_key.clone(),
            policy_binding: crate::manifest::PolicyBinding {
                alg: "HS256".to_string(),
                hash: policy_hash,
            },
            encrypted_metadata: None,
            schema_version: Some("1.0".to_string()),
            ephemeral_public_key: None, // RSA wrapping, no ephemeral key needed
        };

        // Extract GMAC tag from encrypted payload (last 16 bytes of ciphertext)
        // AES-GCM encryption appends the authentication tag to the ciphertext
        let ciphertext_bytes = BASE64.decode(&encrypted_payload.ciphertext)?;
        let encrypted_size = ciphertext_bytes.len() as u64;
        let gmac_tag = if ciphertext_bytes.len() >= 16 {
            ciphertext_bytes[ciphertext_bytes.len() - 16..].to_vec()
        } else {
            return Err(EncryptionError::KeyGenerationError);
        };

        // Create integrity information with proper root signature
        let mut integrity_info = IntegrityInformation {
            root_signature: RootSignature {
                alg: "HS256".to_string(),
                sig: String::new(), // Will be calculated below
            },
            segment_hash_alg: "GMAC".to_string(),
            segments: vec![Segment {
                hash: BASE64.encode(&gmac_tag), // GMAC tag from encryption
                segment_size: Some(self.data.len() as u64),
                encrypted_segment_size: Some(encrypted_size),
            }],
            segment_size_default: self.data.len() as u64,
            encrypted_segment_size_default: encrypted_size,
        };

        // Calculate root signature over GMAC tags
        integrity_info
            .generate_root_signature(&[gmac_tag], payload_key)
            .map_err(|_| EncryptionError::KeyGenerationError)?;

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

        // Create inline payload
        let inline_payload = InlinePayload {
            payload_type: "inline".to_string(),
            mime_type: self.mime_type,
            protocol: "base64".to_string(),
            value: encrypted_payload.ciphertext,
            is_encrypted: true,
        };

        // Create manifest
        let manifest = TdfManifestInline {
            payload: inline_payload,
            encryption_information: encryption_info,
            schema_version: Some("1.1.0".to_string()),
        };

        Ok(TdfJsonRpc {
            manifest,
            version: "3.0.0".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Get test KAS URL from environment variable or use default
    fn test_kas_url() -> String {
        std::env::var("TEST_KAS_URL").unwrap_or_else(|_| "https://platform.arkavo.net".to_string())
    }

    /// Generate a test EC key pair for testing TDF-JSON encryption
    /// Returns (private_key_pem, public_key_pem)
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
    fn test_create_jsonrpc_envelope() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let envelope = TdfJsonRpc::encrypt(b"Hello, World!")
            .kas_url(&test_kas_url())
            .policy(policy)
            .mime_type("text/plain")
            .build()
            .expect("Failed to create envelope");

        assert_eq!(envelope.version, "3.0.0");
        assert_eq!(envelope.manifest.payload.payload_type, "inline");
        assert_eq!(envelope.manifest.payload.mime_type, "text/plain");
        assert_eq!(envelope.manifest.payload.protocol, "base64");
        assert!(envelope.manifest.payload.is_encrypted);
    }

    #[test]
    fn test_serialize_deserialize() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let envelope = TdfJsonRpc::encrypt(b"Test data")
            .kas_url(&test_kas_url())
            .policy(policy)
            .build()
            .expect("Failed to create envelope");

        // Serialize to JSON
        let json = serde_json::to_string(&envelope).expect("Failed to serialize");

        // Deserialize back
        let deserialized: TdfJsonRpc = serde_json::from_str(&json).expect("Failed to deserialize");

        assert_eq!(envelope.version, deserialized.version);
        assert_eq!(
            envelope.manifest.payload.value,
            deserialized.manifest.payload.value
        );
    }

    #[test]
    fn test_decrypt_with_key() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let original_data = b"Secret message";

        // Create encryption with known keys for testing
        let tdf_encryption = TdfEncryption::new().expect("Failed to create encryption");
        let payload_key = tdf_encryption.payload_key().to_vec();

        // Encrypt the data
        let encrypted_payload = tdf_encryption
            .encrypt(original_data)
            .expect("Failed to encrypt");

        // Create policy binding
        let policy_json = serde_json::to_string(&policy).expect("Failed to serialize policy");
        let policy_b64 = BASE64.encode(policy_json.as_bytes());
        let policy_hash = calculate_policy_binding(&policy_json, &payload_key)
            .expect("Failed to calculate policy binding");

        // Create key access object
        let key_access = KeyAccess {
            access_type: "wrapped".to_string(),
            url: test_kas_url(),
            kid: None,
            sid: None,
            protocol: "kas".to_string(),
            wrapped_key: encrypted_payload.encrypted_key.clone(),
            policy_binding: crate::manifest::PolicyBinding {
                alg: "HS256".to_string(),
                hash: policy_hash,
            },
            encrypted_metadata: None,
            schema_version: Some("1.0".to_string()),
            ephemeral_public_key: None,
        };

        let ciphertext_bytes = BASE64.decode(&encrypted_payload.ciphertext).unwrap();
        let ciphertext_len = ciphertext_bytes.len() as u64;
        let gmac_tag = ciphertext_bytes[ciphertext_bytes.len() - 16..].to_vec();

        // Create integrity information
        let mut integrity_info = IntegrityInformation {
            root_signature: RootSignature {
                alg: "HS256".to_string(),
                sig: String::new(),
            },
            segment_hash_alg: "GMAC".to_string(),
            segments: vec![Segment {
                hash: BASE64.encode(&gmac_tag),
                segment_size: Some(original_data.len() as u64),
                encrypted_segment_size: Some(ciphertext_len),
            }],
            segment_size_default: original_data.len() as u64,
            encrypted_segment_size_default: ciphertext_len,
        };
        integrity_info
            .generate_root_signature(&[gmac_tag], &payload_key)
            .expect("Failed to generate root signature");

        // Create encryption information
        let encryption_info = EncryptionInformation {
            encryption_type: "split".to_string(),
            key_access: vec![key_access],
            method: EncryptionMethod {
                algorithm: "AES-256-GCM".to_string(),
                is_streamable: true,
                iv: inline_method_iv(&encrypted_payload).unwrap(),
            },
            integrity_information: integrity_info,
            policy: policy_b64,
        };

        // Create inline payload
        let inline_payload = InlinePayload {
            payload_type: "inline".to_string(),
            mime_type: "text/plain".to_string(),
            protocol: "base64".to_string(),
            value: encrypted_payload.ciphertext,
            is_encrypted: true,
        };

        // Create manifest
        let manifest = TdfManifestInline {
            payload: inline_payload,
            encryption_information: encryption_info,
            schema_version: Some("1.1.0".to_string()),
        };

        let envelope = TdfJsonRpc {
            manifest,
            version: "3.0.0".to_string(),
        };

        // Decrypt using the payload key
        let decrypted = envelope
            .decrypt_with_key(&payload_key)
            .expect("Failed to decrypt");

        assert_eq!(original_data, decrypted.as_slice());
    }

    #[test]
    fn test_decrypt_with_wrong_key() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let envelope = TdfJsonRpc::encrypt(b"Secret data")
            .kas_url(&test_kas_url())
            .policy(policy)
            .build()
            .expect("Failed to create envelope");

        // Try to decrypt with wrong key
        let wrong_key = vec![0u8; 32];
        let result = envelope.decrypt_with_key(&wrong_key);

        assert!(result.is_err(), "Decryption should fail with wrong key");
    }

    #[test]
    fn test_decrypt_with_invalid_key_length() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let envelope = TdfJsonRpc::encrypt(b"Secret data")
            .kas_url(&test_kas_url())
            .policy(policy)
            .build()
            .expect("Failed to create envelope");

        // Try to decrypt with invalid key length
        let invalid_key = vec![0u8; 16]; // Wrong size
        let result = envelope.decrypt_with_key(&invalid_key);

        assert!(
            result.is_err(),
            "Decryption should fail with invalid key length"
        );
        match result {
            Err(EncryptionError::InvalidKeyLength) => (),
            _ => panic!("Expected InvalidKeyLength error"),
        }
    }

    #[test]
    fn test_builder_missing_kas_url() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let result = TdfJsonRpc::encrypt(b"Data").policy(policy).build();

        assert!(result.is_err(), "Build should fail without KAS URL");
    }

    #[test]
    fn test_builder_missing_policy() {
        let result = TdfJsonRpc::encrypt(b"Data")
            .kas_url(&test_kas_url())
            .build();

        assert!(result.is_err(), "Build should fail without policy");
    }

    #[test]
    fn test_roundtrip_encryption_decryption() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let original_data =
            b"This is a roundtrip test with longer data to ensure everything works correctly!";

        // Create encryption
        let tdf_encryption = TdfEncryption::new().expect("Failed to create encryption");
        let _payload_key = tdf_encryption.payload_key().to_vec();

        // Encrypt
        let envelope = TdfJsonRpc::encrypt(original_data)
            .kas_url(&test_kas_url())
            .policy(policy)
            .mime_type("text/plain")
            .build()
            .expect("Failed to encrypt");

        // Serialize to JSON
        let json = serde_json::to_string(&envelope).expect("Failed to serialize");

        // Deserialize from JSON
        let deserialized: TdfJsonRpc = serde_json::from_str(&json).expect("Failed to deserialize");

        // Verify structure
        assert_eq!(deserialized.version, "3.0.0");
        assert_eq!(deserialized.manifest.payload.payload_type, "inline");
        assert_eq!(deserialized.manifest.payload.mime_type, "text/plain");
        assert!(deserialized.manifest.payload.is_encrypted);

        // Note: In a real scenario, we would get the payload key from KAS
        // For this test, we're using the key from the encryption object
        // This simulates what would happen after KAS unwraps the key
    }

    #[test]
    fn test_empty_payload() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let envelope = TdfJsonRpc::encrypt(b"")
            .kas_url(&test_kas_url())
            .policy(policy)
            .build()
            .expect("Failed to create envelope with empty payload");

        assert_eq!(envelope.manifest.payload.payload_type, "inline");
    }

    #[test]
    fn test_large_payload() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        // Create a 1MB payload
        let large_data = vec![0u8; 1024 * 1024];

        let envelope = TdfJsonRpc::encrypt(&large_data)
            .kas_url(&test_kas_url())
            .policy(policy)
            .build()
            .expect("Failed to create envelope with large payload");

        // Verify the envelope was created
        assert_eq!(envelope.manifest.payload.payload_type, "inline");

        // Verify base64 encoding worked
        assert!(!envelope.manifest.payload.value.is_empty());
    }

    #[test]
    fn test_custom_mime_type() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let envelope = TdfJsonRpc::encrypt(b"JSON data")
            .kas_url(&test_kas_url())
            .policy(policy)
            .mime_type("application/json")
            .build()
            .expect("Failed to create envelope");

        assert_eq!(envelope.manifest.payload.mime_type, "application/json");
    }

    // ========================================================================
    // TDF-JSON Spec-Compliant Tests
    // ========================================================================

    #[cfg(feature = "kas-client")]
    #[test]
    fn test_tdf_json_create_envelope() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (_private_pem, public_pem) = generate_test_ec_key_pair();

        let envelope = TdfJson::encrypt(b"Hello, World!")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .mime_type("text/plain")
            .build()
            .expect("Failed to create envelope");

        // Verify spec-compliant structure
        assert_eq!(envelope.tdf, "json");
        assert_eq!(envelope.version, "1.0.0");
        assert!(envelope.created.is_some()); // Created timestamp included by default
        assert_eq!(envelope.payload.payload_type, "inline");
        assert_eq!(envelope.payload.protocol, "base64");
        assert_eq!(envelope.payload.mime_type, Some("text/plain".to_string()));
        assert!(envelope.payload.is_encrypted);
        assert!(envelope.payload.length.is_some());
    }

    /// The KAS checks the binding as `HMAC-SHA256(DEK, manifest policy)`, where
    /// the manifest policy is the base64 string itself.
    #[cfg(feature = "kas-client")]
    #[test]
    fn test_tdf_json_policy_binding_matches_manifest_policy() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (private_pem, public_pem) = generate_test_ec_key_pair();

        let envelope = TdfJson::encrypt(b"binding")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .build()
            .expect("Failed to create envelope");

        let info = &envelope.manifest.encryption_information;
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
    fn test_tdf_json_serialize_deserialize() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (_private_pem, public_pem) = generate_test_ec_key_pair();

        let envelope = TdfJson::encrypt(b"Test data")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .include_created(false) // Exclude for deterministic testing
            .build()
            .expect("Failed to create envelope");

        // Serialize to JSON
        let json = serde_json::to_string_pretty(&envelope).expect("Failed to serialize");

        // Verify JSON structure has top-level fields per spec
        assert!(json.contains("\"tdf\": \"json\""));
        assert!(json.contains("\"version\": \"1.0.0\""));
        assert!(json.contains("\"manifest\":"));
        assert!(json.contains("\"payload\":"));

        // Deserialize back
        let deserialized: TdfJson = serde_json::from_str(&json).expect("Failed to deserialize");

        assert_eq!(envelope.tdf, deserialized.tdf);
        assert_eq!(envelope.version, deserialized.version);
        assert_eq!(envelope.payload.value, deserialized.payload.value);
    }

    #[test]
    fn test_tdf_json_decrypt_with_key() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let original_data = b"Secret message for TDF-JSON";

        // Create encryption with known keys for testing
        let tdf_encryption = TdfEncryption::new().expect("Failed to create encryption");
        let payload_key = tdf_encryption.payload_key().to_vec();

        // Encrypt the data
        let encrypted_payload = tdf_encryption
            .encrypt(original_data)
            .expect("Failed to encrypt");

        // Create policy binding
        let policy_json = serde_json::to_string(&policy).expect("Failed to serialize policy");
        let policy_b64 = BASE64.encode(policy_json.as_bytes());
        let policy_hash = calculate_policy_binding(&policy_json, &payload_key)
            .expect("Failed to calculate policy binding");

        // Create key access object
        let key_access = KeyAccess {
            access_type: "wrapped".to_string(),
            url: test_kas_url(),
            kid: None,
            sid: None,
            protocol: "kas".to_string(),
            wrapped_key: encrypted_payload.encrypted_key.clone(),
            policy_binding: crate::manifest::PolicyBinding {
                alg: "HS256".to_string(),
                hash: policy_hash,
            },
            encrypted_metadata: None,
            schema_version: Some("1.0".to_string()),
            ephemeral_public_key: None,
        };

        let ciphertext_bytes = BASE64.decode(&encrypted_payload.ciphertext).unwrap();
        let ciphertext_len = ciphertext_bytes.len() as u64;
        let gmac_tag = ciphertext_bytes[ciphertext_bytes.len() - 16..].to_vec();

        // Create integrity information with valid segment hash and root signature
        let mut integrity_info = IntegrityInformation {
            root_signature: RootSignature {
                alg: "HS256".to_string(),
                sig: String::new(),
            },
            segment_hash_alg: "GMAC".to_string(),
            segments: vec![Segment {
                hash: BASE64.encode(&gmac_tag),
                segment_size: Some(original_data.len() as u64),
                encrypted_segment_size: Some(ciphertext_len),
            }],
            segment_size_default: original_data.len() as u64,
            encrypted_segment_size_default: ciphertext_len,
        };
        integrity_info
            .generate_root_signature(&[gmac_tag], &payload_key)
            .expect("Failed to generate root signature");

        // Create encryption information
        let encryption_info = EncryptionInformation {
            encryption_type: "split".to_string(),
            key_access: vec![key_access],
            method: EncryptionMethod {
                algorithm: "AES-256-GCM".to_string(),
                is_streamable: true,
                iv: inline_method_iv(&encrypted_payload).unwrap(),
            },
            integrity_information: integrity_info,
            policy: policy_b64,
        };

        // Create TDF-JSON manifest (without payload - payload at top level)
        let manifest = TdfJsonManifest {
            encryption_information: encryption_info,
            assertions: None,
        };

        // Create payload (at top level per spec)
        let payload = JsonPayload {
            payload_type: "inline".to_string(),
            protocol: "base64".to_string(),
            mime_type: Some("text/plain".to_string()),
            is_encrypted: true,
            length: Some(ciphertext_len),
            value: encrypted_payload.ciphertext,
        };

        let envelope = TdfJson {
            tdf: "json".to_string(),
            version: "1.0.0".to_string(),
            created: None,
            manifest,
            payload,
        };

        // Decrypt using the payload key
        let decrypted = envelope
            .decrypt_with_key(&payload_key)
            .expect("Failed to decrypt");

        assert_eq!(original_data, decrypted.as_slice());
    }

    #[cfg(feature = "kas-client")]
    #[test]
    fn test_tdf_json_format_id() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (_private_pem, public_pem) = generate_test_ec_key_pair();

        let envelope = TdfJson::encrypt(b"Test")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .build()
            .expect("Failed to create envelope");

        assert_eq!(envelope.format_id(), "json");
    }

    #[cfg(feature = "kas-client")]
    #[test]
    fn test_tdf_json_to_bytes() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (_private_pem, public_pem) = generate_test_ec_key_pair();

        let envelope = TdfJson::encrypt(b"Test")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .include_created(false)
            .build()
            .expect("Failed to create envelope");

        let bytes = envelope.to_bytes().expect("Failed to serialize");
        assert!(!bytes.is_empty());

        // Verify it's valid JSON
        let parsed: TdfJson = serde_json::from_slice(&bytes).expect("Failed to parse");
        assert_eq!(parsed.tdf, "json");
    }

    #[cfg(feature = "kas-client")]
    #[test]
    fn test_tdf_json_no_created_timestamp() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (_private_pem, public_pem) = generate_test_ec_key_pair();

        let envelope = TdfJson::encrypt(b"Test")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .include_created(false)
            .build()
            .expect("Failed to create envelope");

        assert!(envelope.created.is_none());

        // Verify created is not in serialized JSON
        let json = serde_json::to_string(&envelope).expect("Failed to serialize");
        assert!(!json.contains("created"));
    }

    #[cfg(feature = "kas-client")]
    #[test]
    fn test_tdf_json_to_standard_manifest() {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );
        let (_private_pem, public_pem) = generate_test_ec_key_pair();

        let envelope = TdfJson::encrypt(b"Test")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .mime_type("text/plain")
            .build()
            .expect("Failed to create envelope");

        let manifest = envelope.to_standard_manifest();

        // Standard manifest should have payload as reference
        assert_eq!(manifest.payload.payload_type, "reference");
        assert_eq!(manifest.payload.url, "inline");
        assert_eq!(manifest.payload.protocol, "base64");
        assert!(manifest.payload.is_encrypted);
    }

    /// A TDF-JSON document whose manifest carries `keyAccess[].sid` and an
    /// assertion, parsed straight from the wire (no KAS key needed).
    const TDF_JSON_WITH_SID_AND_ASSERTION: &str = r#"{
        "tdf": "json",
        "version": "1.0.0",
        "manifest": {
            "encryptionInformation": {
                "type": "split",
                "keyAccess": [{
                    "type": "wrapped",
                    "url": "https://kas.example.com",
                    "sid": "split-id-1",
                    "protocol": "kas",
                    "wrappedKey": "AAAA",
                    "policyBinding": {"alg": "HS256", "hash": "BBBB"}
                }],
                "method": {"algorithm": "AES-256-GCM", "isStreamable": true, "iv": ""},
                "integrityInformation": {
                    "rootSignature": {"alg": "HS256", "sig": ""},
                    "segmentHashAlg": "GMAC",
                    "segments": [],
                    "segmentSizeDefault": 0,
                    "encryptedSegmentSizeDefault": 0
                },
                "policy": ""
            },
            "assertions": [{
                "id": "a1",
                "type": "handling",
                "scope": "payload",
                "appliesToState": "encrypted",
                "statement": {"format": "json-structured", "value": {"k": ["v", 1]}},
                "binding": {"method": "jws", "signature": "x.y.z"}
            }]
        },
        "payload": {"type": "inline", "protocol": "base64", "isEncrypted": true, "value": ""}
    }"#;

    #[test]
    fn test_tdf_json_to_standard_manifest_uses_spec_version_and_keeps_sid_and_assertions() {
        let envelope: TdfJson = serde_json::from_str(TDF_JSON_WITH_SID_AND_ASSERTION).unwrap();
        // The TDF-JSON envelope version is the container format version, not the TDF spec.
        assert_eq!(envelope.version, "1.0.0");

        let manifest = envelope.to_standard_manifest();

        // schemaVersion must come from the same source as the zip writer (TdfManifest::new).
        assert_eq!(manifest.schema_version.as_deref(), Some(TDF_SPEC_VERSION));
        assert_eq!(manifest.spec_version(), Some(TDF_SPEC_VERSION));

        // sid and assertions survive the conversion.
        assert_eq!(
            manifest.encryption_information.key_access[0].sid.as_deref(),
            Some("split-id-1")
        );
        assert_eq!(manifest.assertions.len(), 1);
        assert_eq!(manifest.assertions[0].id, "a1");
        assert_eq!(
            manifest.assertions[0].statement.value,
            serde_json::json!({"k": ["v", 1]})
        );

        // And the envelope itself re-serializes without dropping either.
        let input: serde_json::Value =
            serde_json::from_str(TDF_JSON_WITH_SID_AND_ASSERTION).unwrap();
        let output = serde_json::to_value(&envelope).unwrap();
        assert_eq!(output, input);
    }

    /// Java-written manifests omit `method.iv`. Since `iv` now defaults to
    /// empty on read, decrypt must reject it as an error instead of reaching
    /// `Nonce::from_slice` with 0 bytes and aborting the process.
    #[test]
    fn tdf_json_decrypt_with_key_rejects_missing_iv_instead_of_panicking() {
        let doc = r#"{
            "tdf": "json",
            "version": "1.0.0",
            "manifest": {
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
            },
            "payload": {"type": "inline", "protocol": "base64", "isEncrypted": true, "value": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
        }"#;
        let envelope: TdfJson = serde_json::from_str(doc).unwrap();
        assert_eq!(envelope.manifest.encryption_information.method.iv, "");

        let result = envelope.decrypt_with_key(TdfEncryption::new().unwrap().payload_key());
        assert!(
            matches!(result, Err(EncryptionError::InvalidIvLength(0))),
            "expected InvalidIvLength(0), got {result:?}"
        );
    }

    #[test]
    fn tdf_json_rpc_decrypt_with_key_rejects_missing_iv_instead_of_panicking() {
        let doc = r#"{
            "version": "3.0.0",
            "manifest": {
                "payload": {"type": "inline", "mimeType": "text/plain", "protocol": "base64", "isEncrypted": true, "value": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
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
            }
        }"#;
        let envelope: TdfJsonRpc = serde_json::from_str(doc).unwrap();

        let result = envelope.decrypt_with_key(TdfEncryption::new().unwrap().payload_key());
        assert!(
            matches!(result, Err(EncryptionError::InvalidIvLength(0))),
            "expected InvalidIvLength(0), got {result:?}"
        );
    }

    /// Length of the bytes `method.iv` decodes to.
    fn method_iv_len(info: &EncryptionInformation) -> usize {
        BASE64.decode(&info.method.iv).unwrap().len()
    }

    /// `method.iv` is the 12-byte payload IV (TDF-JSON draft §3.1), and the
    /// container still opens with the key the KAS would unwrap.
    #[cfg(feature = "kas-client")]
    #[test]
    fn tdf_json_writes_12_byte_method_iv_and_decrypts() {
        let policy = Policy::new(uuid::Uuid::new_v4().to_string(), vec![], vec![]);
        let (private_pem, public_pem) = generate_test_ec_key_pair();

        let envelope = TdfJson::encrypt(b"twelve byte iv")
            .kas_url(&test_kas_url())
            .kas_public_key(&public_pem)
            .policy(policy)
            .build()
            .unwrap();

        let info = &envelope.manifest.encryption_information;
        assert_eq!(method_iv_len(info), 12);

        let kao = &info.key_access[0];
        let dek = opentdf_crypto::unwrap_key_with_ec(
            &private_pem,
            &kao.wrapped_key,
            kao.ephemeral_public_key.as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(envelope.decrypt_with_key(&dek).unwrap(), b"twelve byte iv");

        // The 12 bytes survive a write and a read.
        let reread: TdfJson = serde_json::from_slice(&envelope.to_bytes().unwrap()).unwrap();
        assert_eq!(method_iv_len(&reread.manifest.encryption_information), 12);
        assert_eq!(reread.decrypt_with_key(&dek).unwrap(), b"twelve byte iv");

        // Any other length is refused.
        let mut long = reread;
        long.manifest.encryption_information.method.iv = BASE64.encode([0u8; 24]);
        assert!(matches!(
            long.decrypt_with_key(&dek),
            Err(EncryptionError::InvalidIvLength(24))
        ));
    }

    /// The JSON-RPC writer gives 12 bytes too, and the container opens with the
    /// payload key. Any other length is refused.
    #[test]
    fn tdf_json_rpc_writes_12_byte_method_iv_and_decrypts() {
        let policy = Policy::new(uuid::Uuid::new_v4().to_string(), vec![], vec![]);
        let tdf_encryption = TdfEncryption::new().unwrap();
        let payload_key = tdf_encryption.payload_key().to_vec();

        let mut envelope = TdfJsonRpc::encrypt(b"rpc iv")
            .kas_url(&test_kas_url())
            .policy(policy)
            .build_with(tdf_encryption)
            .unwrap();
        assert_eq!(method_iv_len(&envelope.manifest.encryption_information), 12);
        assert_eq!(envelope.decrypt_with_key(&payload_key).unwrap(), b"rpc iv");

        envelope.manifest.encryption_information.method.iv = BASE64.encode([0u8; 24]);
        assert!(matches!(
            envelope.decrypt_with_key(&payload_key),
            Err(EncryptionError::InvalidIvLength(24))
        ));
    }
}
