//! KAS (Key Access Service) protocol types
//!
//! This module contains the data structures used in the KAS v2 rewrap protocol.
//! These types define the request/response format for key unwrapping operations.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifest::{KeyAccess, PolicyBinding};

/// KAS client errors
#[derive(Debug, Error)]
pub enum KasError {
    #[error("HTTP error: {status} - {message}")]
    HttpError { status: u16, message: String },

    #[error("Access denied for resource '{resource}': {reason}")]
    AccessDenied { resource: String, reason: String },

    #[error("Authentication failed: {reason}")]
    AuthenticationFailed { reason: String },

    #[error("Invalid response from KAS: {reason}")]
    InvalidResponse {
        reason: String,
        expected: Option<String>,
    },

    #[error("Key unwrapping failed for algorithm '{algorithm}': {reason}")]
    UnwrapError { algorithm: String, reason: String },

    #[error("Cryptographic error: {operation} failed - {reason}")]
    CryptoError { operation: String, reason: String },

    #[error("JSON serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),

    #[error("Base64 decode error: {0}")]
    Base64Error(#[from] base64::DecodeError),

    #[error("JWT error: {operation} - {reason}")]
    JwtError { operation: String, reason: String },

    #[error("PKCS8 error: {0}")]
    Pkcs8Error(String),

    #[error("HTTP request failed: {method} {url} - {reason}")]
    RequestError {
        method: String,
        url: String,
        reason: String,
    },

    #[error("Network timeout after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },

    #[error("Invalid KAS configuration: {reason}")]
    ConfigError { reason: String },

    #[error("Invalid KAS URL: {0}")]
    InvalidUrl(String),
}

impl KasError {
    /// Returns true if this error might be resolved by retrying the operation
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            KasError::HttpError { status, .. } if *status >= 500 && *status < 600,
        ) || matches!(self, KasError::Timeout { .. })
    }

    /// Returns a suggestion for how to fix this error, if available
    pub fn suggestion(&self) -> Option<&str> {
        match self {
            KasError::AuthenticationFailed { .. } => {
                Some("Verify OAuth token is valid and not expired")
            }
            KasError::AccessDenied { .. } => {
                Some("Check that the user has permissions for this resource")
            }
            KasError::Timeout { .. } => {
                Some("Check network connectivity or increase timeout value")
            }
            KasError::InvalidResponse { .. } => Some("Verify KAS server version compatibility"),
            KasError::InvalidUrl(_) => {
                Some("Use an HTTPS URL for the KAS endpoint (HTTP allowed only for localhost)")
            }
            _ => None,
        }
    }

    /// Returns an error code for programmatic error handling
    pub fn error_code(&self) -> &'static str {
        match self {
            KasError::HttpError { .. } => "HTTP_ERROR",
            KasError::AccessDenied { .. } => "ACCESS_DENIED",
            KasError::AuthenticationFailed { .. } => "AUTHENTICATION_FAILED",
            KasError::InvalidResponse { .. } => "INVALID_RESPONSE",
            KasError::UnwrapError { .. } => "UNWRAP_ERROR",
            KasError::CryptoError { .. } => "CRYPTO_ERROR",
            KasError::SerializationError(_) => "SERIALIZATION_ERROR",
            KasError::Base64Error(_) => "BASE64_ERROR",
            KasError::JwtError { .. } => "JWT_ERROR",
            KasError::Pkcs8Error(_) => "PKCS8_ERROR",
            KasError::RequestError { .. } => "REQUEST_ERROR",
            KasError::Timeout { .. } => "TIMEOUT",
            KasError::ConfigError { .. } => "CONFIG_ERROR",
            KasError::InvalidUrl(_) => "INVALID_URL",
        }
    }
}

/// Unsigned rewrap request structure (before JWT signing)
#[derive(Debug, Serialize, Deserialize)]
pub struct UnsignedRewrapRequest {
    #[serde(rename = "clientPublicKey")]
    pub client_public_key: String,
    pub requests: Vec<PolicyRequest>,
}

/// Individual policy request entry
#[derive(Debug, Serialize, Deserialize)]
pub struct PolicyRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    pub policy: Policy,
    #[serde(rename = "keyAccessObjects")]
    pub key_access_objects: Vec<KeyAccessObjectWrapper>,
}

/// Policy structure for KAS requests
#[derive(Debug, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub body: String, // Base64-encoded policy JSON
}

/// Key access object wrapper
#[derive(Debug, Serialize, Deserialize)]
pub struct KeyAccessObjectWrapper {
    #[serde(rename = "keyAccessObjectId")]
    pub key_access_object_id: String,
    #[serde(rename = "keyAccessObject")]
    pub key_access_object: KeyAccessObject,
}

/// Key access object details
#[derive(Debug, Serialize, Deserialize)]
pub struct KeyAccessObject {
    #[serde(rename = "type")]
    pub key_type: String,
    pub url: String,
    pub protocol: String,
    #[serde(rename = "wrappedKey", default)]
    pub wrapped_key: String,
    #[serde(rename = "policyBinding", default)]
    pub policy_binding: KasPolicyBinding,
    #[serde(rename = "encryptedMetadata", skip_serializing_if = "Option::is_none")]
    pub encrypted_metadata: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// NanoTDF header bytes (base64 encoded) - used for NanoTDF rewrap requests
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Ephemeral public key for EC-wrapped keys (PEM format)
    #[serde(rename = "ephemeralPublicKey", skip_serializing_if = "Option::is_none")]
    pub ephemeral_public_key: Option<String>,
    /// Split id of the key share this object wraps (`KeyAccess.split_id`,
    /// JSON `sid`), forwarded as the Go SDK does
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

/// Connect procedure path of the KAS public key RPC, served at the root of
/// the KAS origin
pub const CONNECT_PUBLIC_KEY_PROCEDURE: &str = "/kas.AccessService/PublicKey";

/// Connect procedure path of the KAS rewrap RPC, served at the root of the
/// KAS origin
pub const CONNECT_REWRAP_PROCEDURE: &str = "/kas.AccessService/Rewrap";

/// Error envelope returned by Connect unary-JSON RPCs on non-2xx responses.
///
/// Codes are defined by the Connect protocol spec
/// (canceled, unknown, invalid_argument, deadline_exceeded, not_found,
/// already_exists, permission_denied, resource_exhausted, failed_precondition,
/// aborted, out_of_range, unimplemented, internal, unavailable, data_loss,
/// unauthenticated).
#[derive(Debug, Clone, Deserialize)]
pub struct ConnectError {
    pub code: String,
    #[serde(default)]
    pub message: String,
}

/// Attempt to parse a Connect error envelope from a response body.
/// Returns `None` for empty bodies, non-JSON bodies, or JSON that doesn't
/// match the Connect error shape.
pub fn parse_connect_error(body: &str) -> Option<ConnectError> {
    if body.is_empty() {
        return None;
    }
    let parsed: ConnectError = serde_json::from_str(body).ok()?;
    // Reject objects that happen to deserialize but lack meaningful content
    if parsed.code.is_empty() {
        return None;
    }
    Some(parsed)
}

/// Algorithm types for KAS rewrap requests
pub mod algorithm {
    /// RSA-2048 algorithm for standard key wrapping
    pub const RSA_2048: &str = "rsa:2048";
    /// EC P-256 algorithm for ECIES key wrapping
    pub const EC_P256: &str = "ec:secp256r1";
    /// EC P-384 algorithm for ECIES key wrapping
    pub const EC_P384: &str = "ec:secp384r1";
    /// EC P-521 algorithm for ECIES key wrapping
    pub const EC_P521: &str = "ec:secp521r1";
    /// ML-KEM-768 (FIPS 203) direct key wrap
    pub const MLKEM_768: &str = "mlkem:768";
    /// ML-KEM-1024 (FIPS 203, CNSA 2.0) direct key wrap
    pub const MLKEM_1024: &str = "mlkem:1024";
}

/// The ML-KEM parameter set of an `mlkem-wrapped` key, read from the length
/// of the ciphertext in its DER `MLKEMWrappedKey` envelope (`[0]` holds 1,088
/// bytes for ML-KEM-768, 1,568 for ML-KEM-1024). Anything unreadable is
/// reported as ML-KEM-1024, the only level new content is wrapped to.
fn mlkem_algorithm_of(wrapped_key_b64: &str) -> &'static str {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    const MLKEM_768_CIPHERTEXT_LEN: usize = 1088;
    let Ok(der) = STANDARD.decode(wrapped_key_b64) else {
        return algorithm::MLKEM_1024;
    };
    // SEQUENCE (0x30 0x82 len len), then [0] (0x80 0x82 len len) ciphertext
    match der.get(..8) {
        Some([0x30, 0x82, _, _, 0x80, 0x82, hi, lo])
            if usize::from(*hi) << 8 | usize::from(*lo) == MLKEM_768_CIPHERTEXT_LEN =>
        {
            algorithm::MLKEM_768
        }
        _ => algorithm::MLKEM_1024,
    }
}

impl KeyAccessObject {
    /// Detect the appropriate algorithm based on key type
    pub fn detect_algorithm(&self) -> &'static str {
        use crate::manifest::key_access_type;
        if self.key_type == key_access_type::EC_WRAPPED {
            algorithm::EC_P256 // Default to P-256 for EC wrapping
        } else if self.key_type == key_access_type::MLKEM_WRAPPED {
            mlkem_algorithm_of(&self.wrapped_key)
        } else {
            algorithm::RSA_2048
        }
    }

    /// Check if this key access uses EC wrapping
    pub fn is_ec_wrapped(&self) -> bool {
        use crate::manifest::key_access_type;
        self.key_type == key_access_type::EC_WRAPPED
    }

    /// Check if this key access uses RSA wrapping
    pub fn is_rsa_wrapped(&self) -> bool {
        use crate::manifest::key_access_type;
        self.key_type == key_access_type::WRAPPED
    }

    /// Check if this key access uses ML-KEM wrapping
    pub fn is_mlkem_wrapped(&self) -> bool {
        use crate::manifest::key_access_type;
        self.key_type == key_access_type::MLKEM_WRAPPED
    }
}

/// Policy binding for KAS requests
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KasPolicyBinding {
    #[serde(default)]
    pub hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
}

/// Signed rewrap request wrapper
///
/// The `signed_request_token` field contains a complete JWT token.
/// Applications are responsible for creating this JWT externally.
/// See the examples directory for JWT creation patterns.
#[derive(Debug, Serialize, Deserialize)]
pub struct SignedRewrapRequest {
    #[serde(rename = "signedRequestToken")]
    pub signed_request_token: String,
}

/// Rewrap response structure
#[derive(Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RewrapResponse {
    #[serde(default)]
    pub responses: Vec<PolicyRewrapResult>,
    #[serde(rename = "sessionPublicKey")]
    pub session_public_key: Option<String>,
}

/// Policy rewrap result
#[derive(Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PolicyRewrapResult {
    #[serde(rename = "policyId", default)]
    pub policy_id: String,
    #[serde(default)]
    pub results: Vec<KeyAccessRewrapResult>,
}

/// Individual key access rewrap result
#[derive(Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct KeyAccessRewrapResult {
    #[serde(rename = "keyAccessObjectId", default)]
    pub key_access_object_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(rename = "kasWrappedKey")]
    pub kas_wrapped_key: Option<String>,
    #[serde(rename = "entityWrappedKey")]
    pub entity_wrapped_key: Option<String>, // Legacy field
    pub error: Option<String>,
}

// ============================================================================
// Type Conversions between manifest types and KAS protocol types
// ============================================================================

impl From<PolicyBinding> for KasPolicyBinding {
    fn from(pb: PolicyBinding) -> Self {
        Self {
            hash: pb.hash,
            algorithm: Some(pb.alg),
        }
    }
}

impl From<KasPolicyBinding> for PolicyBinding {
    fn from(kpb: KasPolicyBinding) -> Self {
        Self {
            alg: kpb.algorithm.unwrap_or_else(|| "HS256".to_string()),
            hash: kpb.hash,
        }
    }
}

impl From<&KeyAccess> for KeyAccessObject {
    fn from(ka: &KeyAccess) -> Self {
        Self {
            key_type: ka.access_type.clone(),
            url: ka.url.clone(),
            protocol: ka.protocol.clone(),
            wrapped_key: ka.wrapped_key.clone(),
            policy_binding: ka.policy_binding.clone().into(),
            encrypted_metadata: ka.encrypted_metadata.clone(),
            kid: ka.kid.clone(),
            header: None,
            ephemeral_public_key: ka.ephemeral_public_key.clone(),
            sid: ka.sid.clone(),
        }
    }
}

impl From<KeyAccess> for KeyAccessObject {
    fn from(ka: KeyAccess) -> Self {
        Self {
            key_type: ka.access_type,
            url: ka.url,
            protocol: ka.protocol,
            wrapped_key: ka.wrapped_key,
            policy_binding: ka.policy_binding.into(),
            encrypted_metadata: ka.encrypted_metadata,
            kid: ka.kid,
            header: None,
            ephemeral_public_key: ka.ephemeral_public_key,
            sid: ka.sid,
        }
    }
}

impl From<&KeyAccessObject> for KeyAccess {
    fn from(kao: &KeyAccessObject) -> Self {
        Self {
            access_type: kao.key_type.clone(),
            url: kao.url.clone(),
            kid: kao.kid.clone(),
            sid: kao.sid.clone(),
            protocol: kao.protocol.clone(),
            wrapped_key: kao.wrapped_key.clone(),
            policy_binding: kao.policy_binding.clone().into(),
            encrypted_metadata: kao.encrypted_metadata.clone(),
            schema_version: Some("1.0".to_string()),
            ephemeral_public_key: kao.ephemeral_public_key.clone(),
        }
    }
}

impl From<KeyAccessObject> for KeyAccess {
    fn from(kao: KeyAccessObject) -> Self {
        Self {
            access_type: kao.key_type,
            url: kao.url,
            kid: kao.kid,
            sid: kao.sid,
            protocol: kao.protocol,
            wrapped_key: kao.wrapped_key,
            policy_binding: kao.policy_binding.into(),
            encrypted_metadata: kao.encrypted_metadata,
            schema_version: Some("1.0".to_string()),
            ephemeral_public_key: kao.ephemeral_public_key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    fn mlkem_kao(ciphertext_len: usize) -> KeyAccessObject {
        // MLKEMWrappedKey: SEQUENCE { [0] ciphertext, [1] AES-GCM(DEK) (60 bytes) }
        let content_len = 4 + ciphertext_len + 2 + 60;
        let mut der = vec![0x30, 0x82, (content_len >> 8) as u8, content_len as u8];
        der.extend([
            0x80,
            0x82,
            (ciphertext_len >> 8) as u8,
            ciphertext_len as u8,
        ]);
        der.extend(vec![0xAA; ciphertext_len]);
        der.extend([0x81, 60]);
        der.extend([0xBB; 60]);
        serde_json::from_value(serde_json::json!({
            "type": "mlkem-wrapped",
            "url": "https://kas.example.com",
            "protocol": "kas",
            "wrappedKey": STANDARD.encode(der),
        }))
        .unwrap()
    }

    #[test]
    fn detect_algorithm_reads_the_mlkem_level_from_the_envelope() {
        assert_eq!(mlkem_kao(1088).detect_algorithm(), algorithm::MLKEM_768);
        assert_eq!(mlkem_kao(1568).detect_algorithm(), algorithm::MLKEM_1024);

        let mut unreadable = mlkem_kao(1568);
        unreadable.wrapped_key = "not base64!".to_string();
        assert_eq!(unreadable.detect_algorithm(), algorithm::MLKEM_1024);
    }
}
