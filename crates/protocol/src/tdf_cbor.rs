//! TDF-CBOR format parsing and serialization (per TDF-CBOR specification draft-00 / draft-01)
//!
//! This module provides pure-protocol CBOR container types, encoding, and decoding
//! with no cryptographic operations, archive/zip dependencies, or I/O.
//!
//! # Parsing Modes
//!
//! - [`TdfCbor::from_bytes`]: Backwards-compatible parser accepting legacy JSON-string
//!   manifests and string payload keys. Requires the 3-byte self-describe CBOR tag prefix.
//! - [`TdfCbor::from_bytes_strict`] / [`StrictTdfCbor::from_bytes`]: Hardened parser
//!   for security-sensitive consumers (e.g., transparency logs, PEPs, verifiers):
//!   - Accepts an optional single CBOR self-describe tag (`55799`) or a bare CBOR map.
//!   - Rejects trailing bytes after the CBOR document.
//!   - Rejects duplicate integer keys and non-integer keys in every map.
//!   - Rejects unknown enum values instead of silently defaulting.
//!   - Rejects missing required fields and wrong CBOR field types.
//!   - Exposes the exact raw policy bytes (`4 -> 1 -> 5`) via [`StrictTdfCbor::raw_policy`]
//!     without a base64 round-trip.

use std::collections::BTreeSet;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifest::{
    Assertion, EncryptionInformation, EncryptionMethod, IntegrityInformation, KeyAccess,
    PolicyBinding, RootSignature, Segment,
};

// ============================================================================
// TDF-CBOR Magic Bytes & Constants
// ============================================================================

/// CBOR self-describe tag (RFC 8949 §3.4.6), optional wrapper per TDF-CBOR §3.2.
pub const SELF_DESCRIBED_CBOR_TAG: u64 = 55799;

/// Self-describe CBOR tag (55799) + map(5) marker.
///
/// `D9 D9 F7` = tag(55799), `A5` = map(5) for 5 top-level elements.
pub const CBOR_MAGIC: [u8; 4] = [0xD9, 0xD9, 0xF7, 0xA5];

/// Top-level integer key mappings per TDF-CBOR spec §3.1.
pub mod key {
    pub const TDF: u64 = 1;
    pub const VERSION: u64 = 2;
    pub const CREATED: u64 = 3;
    pub const MANIFEST: u64 = 4;
    pub const PAYLOAD: u64 = 5;
}

/// Payload integer key mappings per TDF-CBOR spec §3.1.
pub mod payload_key {
    pub const TYPE: u64 = 1;
    pub const PROTOCOL: u64 = 2;
    pub const MIME_TYPE: u64 = 3;
    pub const IS_ENCRYPTED: u64 = 4;
    pub const LENGTH: u64 = 5;
    pub const VALUE: u64 = 6;
}

/// Enumerated integer values per TDF-CBOR spec §1.5 and draft-01.
pub mod enums {
    // Payload type: 0=inline, 1=reference
    pub const PAYLOAD_TYPE_INLINE: u64 = 0;
    pub const PAYLOAD_TYPE_REFERENCE: u64 = 1;

    // Payload protocol: 0=binary, 1=binary-chunked
    pub const PAYLOAD_PROTOCOL_BINARY: u64 = 0;
    pub const PAYLOAD_PROTOCOL_BINARY_CHUNKED: u64 = 1;

    // Encryption type: 0=split
    pub const ENCRYPTION_TYPE_SPLIT: u64 = 0;

    // Key access type: 0=wrapped, 1=remote, 2=mlkem-wrapped (TDF-CBOR draft-01)
    pub const KEY_ACCESS_TYPE_WRAPPED: u64 = 0;
    pub const KEY_ACCESS_TYPE_REMOTE: u64 = 1;
    pub const KEY_ACCESS_TYPE_MLKEM_WRAPPED: u64 = 2;

    // Key protocol: 0=kas
    pub const KEY_PROTOCOL_KAS: u64 = 0;

    // Symmetric algorithm: 0=AES-256-GCM
    pub const SYMMETRIC_ALG_AES_256_GCM: u64 = 0;

    // Hash/Signature algorithm
    pub const HASH_ALG_HS256: u64 = 0;
    pub const HASH_ALG_HS384: u64 = 1;
    pub const HASH_ALG_HS512: u64 = 2;
    pub const HASH_ALG_GMAC: u64 = 3;
    pub const HASH_ALG_SHA256: u64 = 4;
    pub const HASH_ALG_ES256: u64 = 5;
    pub const HASH_ALG_ES384: u64 = 6;
    pub const HASH_ALG_ES512: u64 = 7;
}

/// Manifest integer key mappings per TDF-CBOR spec §3.1.
pub mod manifest_key {
    pub const ENCRYPTION_INFORMATION: u64 = 1;
    pub const ASSERTIONS: u64 = 2;
}

/// EncryptionInformation integer key mappings per TDF-CBOR spec §3.1.
pub mod enc_info_key {
    pub const TYPE: u64 = 1;
    pub const KEY_ACCESS: u64 = 2;
    pub const METHOD: u64 = 3;
    pub const INTEGRITY_INFORMATION: u64 = 4;
    pub const POLICY: u64 = 5;
}

/// KeyAccess integer key mappings per TDF-CBOR spec §3.1.
pub mod key_access_key {
    pub const TYPE: u64 = 1;
    pub const URL: u64 = 2;
    pub const PROTOCOL: u64 = 3;
    pub const WRAPPED_KEY: u64 = 4;
    pub const POLICY_BINDING: u64 = 5;
    pub const ENCRYPTED_METADATA: u64 = 6;
    pub const KID: u64 = 7;
    pub const EPHEMERAL_PUBLIC_KEY: u64 = 8;
    pub const SCHEMA_VERSION: u64 = 9;
}

/// PolicyBinding integer key mappings per TDF-CBOR spec §3.1.
pub mod policy_binding_key {
    pub const ALG: u64 = 1;
    pub const HASH: u64 = 2;
}

/// Method integer key mappings per TDF-CBOR spec §3.1.
pub mod method_key {
    pub const ALGORITHM: u64 = 1;
    pub const IV: u64 = 2;
    pub const IS_STREAMABLE: u64 = 3;
}

/// IntegrityInformation integer key mappings per TDF-CBOR spec §3.1.
pub mod integrity_key {
    pub const ROOT_SIGNATURE: u64 = 1;
    pub const SEGMENT_HASH_ALG: u64 = 2;
    pub const SEGMENTS: u64 = 3;
    pub const SEGMENT_SIZE_DEFAULT: u64 = 4;
    pub const ENCRYPTED_SEGMENT_SIZE_DEFAULT: u64 = 5;
}

/// RootSignature integer key mappings per TDF-CBOR spec §3.1.
pub mod root_sig_key {
    pub const ALG: u64 = 1;
    pub const SIG: u64 = 2;
}

/// Segment integer key mappings per TDF-CBOR spec §3.1.
pub mod segment_key {
    pub const HASH: u64 = 1;
    pub const SEGMENT_SIZE: u64 = 2;
    pub const ENCRYPTED_SEGMENT_SIZE: u64 = 3;
}

// ============================================================================
// TDF-CBOR Types
// ============================================================================

/// TDF-CBOR envelope for binary payload transmission (spec-compliant).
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

    /// Semantic version as `[major, minor, patch]`.
    pub version: [u8; 3],

    /// Unix timestamp of document creation (optional).
    pub created: Option<u64>,

    /// TDF manifest containing encryption and policy information.
    pub manifest: TdfCborManifest,

    /// Binary encrypted payload container.
    pub payload: CborPayload,
}

/// TDF manifest for TDF-CBOR format.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TdfCborManifest {
    /// Encryption information including key access and policy.
    pub encryption_information: EncryptionInformation,

    /// Optional assertions (spec: assertion.md), same shape as
    /// [`TdfManifest::assertions`](crate::manifest::TdfManifest::assertions).
    ///
    /// **Security note**: Decoded assertions are NOT cryptographically verified
    /// during parsing. Callers MUST verify assertion bindings/signatures before
    /// trusting assertion contents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertions: Option<Vec<Assertion>>,
}

/// Binary payload for TDF-CBOR transport.
///
/// Contains the encrypted data directly as binary bytes (no base64 encoding).
#[derive(Debug, Clone)]
pub struct CborPayload {
    /// Payload type (`"inline"` or `"reference"`).
    pub payload_type: String,

    /// Protocol (`"binary"` or `"binary-chunked"`).
    pub protocol: String,

    /// MIME type of the original (unencrypted) data.
    pub mime_type: Option<String>,

    /// Whether the payload is encrypted.
    pub is_encrypted: bool,

    /// Raw encrypted bytes (not base64 encoded).
    pub value: Vec<u8>,
}

/// Strictly parsed TDF-CBOR document that preserves exact raw policy bytes.
///
/// Produced by [`StrictTdfCbor::from_bytes`] or [`TdfCbor::from_bytes_strict`].
#[derive(Debug, Clone)]
pub struct StrictTdfCbor {
    /// Parsed TDF-CBOR container.
    pub container: TdfCbor,

    /// Exact raw policy bytes from CBOR path `4 -> 1 -> 5` (`manifest.encryptionInformation.policy`),
    /// preserved without a base64 round-trip.
    pub raw_policy: Vec<u8>,
}

impl StrictTdfCbor {
    /// Strictly parse a TDF-CBOR document from bytes.
    ///
    /// Unlike [`TdfCbor::from_bytes`], this parser:
    /// - Accepts either a single CBOR self-describe tag (`55799`) or a bare top-level map.
    /// - Rejects any trailing bytes after the CBOR item.
    /// - Rejects duplicate integer keys and non-integer keys in every CBOR map.
    /// - Rejects legacy JSON-string manifests and legacy string payload keys.
    /// - Rejects unknown enum integers rather than substituting defaults.
    /// - Rejects missing required fields and mismatched CBOR value types.
    /// - Preserves the exact raw policy bytes from `4 -> 1 -> 5` in [`Self::raw_policy`].
    pub fn from_bytes(data: &[u8]) -> Result<Self, TdfCborError> {
        parse_strict(data)
    }

    /// Exact raw policy bytes from `manifest.encryptionInformation.policy` (`4 -> 1 -> 5`).
    pub fn raw_policy(&self) -> &[u8] {
        &self.raw_policy
    }

    /// Raw encrypted payload bytes (`payload.value`, CBOR path `5 -> 6`).
    pub fn ciphertext(&self) -> &[u8] {
        &self.container.payload.value
    }

    /// Reference to the parsed manifest.
    pub fn manifest(&self) -> &TdfCborManifest {
        &self.container.manifest
    }

    /// Reference to the parsed payload container.
    pub fn payload(&self) -> &CborPayload {
        &self.container.payload
    }

    /// Consume `self` and return the underlying [`TdfCbor`] container.
    pub fn into_container(self) -> TdfCbor {
        self.container
    }
}

// ============================================================================
// Error Type
// ============================================================================

/// Errors specific to TDF-CBOR parsing, validation, and serialization.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TdfCborError {
    /// Invalid or missing CBOR magic bytes.
    #[error("Invalid or missing CBOR magic bytes")]
    InvalidMagicBytes,

    /// Invalid `tdf` format identifier (expected `"cbor"`).
    #[error("Invalid tdf identifier: expected 'cbor', got '{0}'")]
    InvalidTdfIdentifier(String),

    /// Unexpected integer key in CBOR structure.
    #[error("Expected integer key {expected}, got {got}")]
    UnexpectedKey { expected: u64, got: u64 },

    /// Duplicate integer key in a CBOR map.
    #[error("Duplicate CBOR map key {key} in {context}")]
    DuplicateKey { context: &'static str, key: u64 },

    /// Unparsed bytes remaining after the CBOR document.
    #[error("Trailing bytes after CBOR document: {0} extra byte(s)")]
    TrailingBytes(usize),

    /// Unrecognized integer enum value.
    #[error("Unknown enum value {value} for {field}")]
    UnknownEnum { field: &'static str, value: u64 },

    /// CBOR encoding error.
    #[error("CBOR encoding error: {0}")]
    EncodingError(String),

    /// CBOR decoding error.
    #[error("CBOR decoding error: {0}")]
    DecodingError(String),

    /// Missing required field.
    #[error("Missing required field: {0}")]
    MissingField(String),
}

impl From<base64::DecodeError> for TdfCborError {
    fn from(e: base64::DecodeError) -> Self {
        Self::DecodingError(format!("Base64 decode error: {e}"))
    }
}

// ============================================================================
// TdfCbor Methods
// ============================================================================

impl TdfCbor {
    /// Format identifier (always `"cbor"`).
    pub fn format_id(&self) -> &str {
        &self.tdf
    }

    /// Check if data starts with the CBOR self-describe tag (`0xD9 0xD9 0xF7`, tag 55799).
    pub fn has_magic_bytes(data: &[u8]) -> bool {
        data.len() >= 3 && data[0] == 0xD9 && data[1] == 0xD9 && data[2] == 0xF7
    }

    /// Parse TDF-CBOR from bytes (permissive / legacy-compatible mode).
    ///
    /// Requires the 3-byte CBOR self-describe tag prefix. For hardened parsing that
    /// rejects duplicate keys, trailing bytes, unknown enums, and missing required
    /// fields (and exposes exact raw policy bytes), use [`Self::from_bytes_strict`].
    pub fn from_bytes(data: &[u8]) -> Result<Self, TdfCborError> {
        parse_compat(data)
    }

    /// Strictly parse TDF-CBOR from bytes, exposing exact raw policy bytes.
    ///
    /// See [`StrictTdfCbor::from_bytes`] for the full list of checks enforced.
    pub fn from_bytes_strict(data: &[u8]) -> Result<StrictTdfCbor, TdfCborError> {
        StrictTdfCbor::from_bytes(data)
    }

    /// Decode raw policy bytes from `self.manifest.encryption_information.policy`.
    pub fn policy_bytes(&self) -> Result<Vec<u8>, TdfCborError> {
        decode_policy_bytes(&self.manifest.encryption_information.policy)
    }

    /// Serialize to CBOR bytes with the self-describe tag header (`0xD9 0xD9 0xF7`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, TdfCborError> {
        encode_tdf_cbor(
            &self.tdf,
            self.version,
            self.created,
            &self.manifest,
            &self.payload,
        )
    }
}

/// Detect if data starts with the TDF-CBOR self-describe tag (`0xD9 0xD9 0xF7`).
pub fn is_tdf_cbor(data: &[u8]) -> bool {
    TdfCbor::has_magic_bytes(data)
}

/// Decode base64-encoded manifest policy string into raw policy bytes.
pub fn decode_policy_bytes(policy_b64: &str) -> Result<Vec<u8>, TdfCborError> {
    BASE64.decode(policy_b64).map_err(TdfCborError::from)
}

// ============================================================================
// Encoding
// ============================================================================

/// Encode TDF-CBOR components to CBOR bytes with the self-describe tag header.
pub fn encode_tdf_cbor(
    tdf: &str,
    version: [u8; 3],
    created: Option<u64>,
    manifest: &TdfCborManifest,
    payload: &CborPayload,
) -> Result<Vec<u8>, TdfCborError> {
    let manifest_cbor = encode_manifest_to_cbor(manifest)?;

    let mut map = vec![
        (Value::Integer(key::TDF.into()), Value::Text(tdf.to_owned())),
        (
            Value::Integer(key::VERSION.into()),
            Value::Array(vec![
                Value::Integer(version[0].into()),
                Value::Integer(version[1].into()),
                Value::Integer(version[2].into()),
            ]),
        ),
    ];

    if let Some(ts) = created {
        map.push((
            Value::Integer(key::CREATED.into()),
            Value::Integer(ts.into()),
        ));
    }

    map.push((Value::Integer(key::MANIFEST.into()), manifest_cbor));

    let payload_type_enum = match payload.payload_type.as_str() {
        "inline" => enums::PAYLOAD_TYPE_INLINE,
        "reference" => enums::PAYLOAD_TYPE_REFERENCE,
        _ => enums::PAYLOAD_TYPE_INLINE,
    };
    let protocol_enum = match payload.protocol.as_str() {
        "binary" => enums::PAYLOAD_PROTOCOL_BINARY,
        "binary-chunked" => enums::PAYLOAD_PROTOCOL_BINARY_CHUNKED,
        _ => enums::PAYLOAD_PROTOCOL_BINARY,
    };

    let mut payload_map = vec![
        (
            Value::Integer(payload_key::TYPE.into()),
            Value::Integer(payload_type_enum.into()),
        ),
        (
            Value::Integer(payload_key::PROTOCOL.into()),
            Value::Integer(protocol_enum.into()),
        ),
        (
            Value::Integer(payload_key::IS_ENCRYPTED.into()),
            Value::Bool(payload.is_encrypted),
        ),
        (
            Value::Integer(payload_key::VALUE.into()),
            Value::Bytes(payload.value.clone()),
        ),
    ];

    if let Some(ref mt) = payload.mime_type {
        payload_map.push((
            Value::Integer(payload_key::MIME_TYPE.into()),
            Value::Text(mt.clone()),
        ));
    }

    map.push((Value::Integer(key::PAYLOAD.into()), Value::Map(payload_map)));

    let cbor_value = Value::Map(map);

    let mut result = vec![0xD9, 0xD9, 0xF7]; // Self-describe CBOR tag(55799)
    ciborium::into_writer(&cbor_value, &mut result)
        .map_err(|e| TdfCborError::EncodingError(e.to_string()))?;

    Ok(result)
}

fn encode_manifest_to_cbor(manifest: &TdfCborManifest) -> Result<Value, TdfCborError> {
    let enc_info = &manifest.encryption_information;

    let policy_bytes = BASE64
        .decode(&enc_info.policy)
        .map_err(|e| TdfCborError::EncodingError(format!("Invalid policy base64: {e}")))?;

    let key_access_array: Vec<Value> = enc_info
        .key_access
        .iter()
        .map(encode_key_access_to_cbor)
        .collect::<Result<Vec<_>, _>>()?;

    let method_cbor = encode_method_to_cbor(&enc_info.method)?;
    let integrity_cbor = encode_integrity_to_cbor(&enc_info.integrity_information)?;

    let enc_type_enum = match enc_info.encryption_type.as_str() {
        "split" => enums::ENCRYPTION_TYPE_SPLIT,
        _ => enums::ENCRYPTION_TYPE_SPLIT,
    };

    let enc_info_map = vec![
        (
            Value::Integer(enc_info_key::TYPE.into()),
            Value::Integer(enc_type_enum.into()),
        ),
        (
            Value::Integer(enc_info_key::KEY_ACCESS.into()),
            Value::Array(key_access_array),
        ),
        (Value::Integer(enc_info_key::METHOD.into()), method_cbor),
        (
            Value::Integer(enc_info_key::INTEGRITY_INFORMATION.into()),
            integrity_cbor,
        ),
        (
            Value::Integer(enc_info_key::POLICY.into()),
            Value::Bytes(policy_bytes),
        ),
    ];

    let mut manifest_map = vec![(
        Value::Integer(manifest_key::ENCRYPTION_INFORMATION.into()),
        Value::Map(enc_info_map),
    )];

    if let Some(ref assertions) = manifest.assertions {
        let assertions_val = Value::serialized(assertions)
            .map_err(|e| TdfCborError::EncodingError(format!("Assertions encode: {e}")))?;
        manifest_map.push((
            Value::Integer(manifest_key::ASSERTIONS.into()),
            assertions_val,
        ));
    }

    Ok(Value::Map(manifest_map))
}

fn encode_key_access_to_cbor(ka: &KeyAccess) -> Result<Value, TdfCborError> {
    // Key access type enum: "wrapped" -> 0, "remote" -> 1, "mlkem-wrapped" -> 2.
    // Any other type has no enum value; writing it as 0 would tell the
    // KAS to unwrap it the wrong way, so it is an error.
    let ka_type_enum = match ka.access_type.as_str() {
        "wrapped" => enums::KEY_ACCESS_TYPE_WRAPPED,
        "remote" => enums::KEY_ACCESS_TYPE_REMOTE,
        "mlkem-wrapped" => enums::KEY_ACCESS_TYPE_MLKEM_WRAPPED,
        other => {
            return Err(TdfCborError::EncodingError(format!(
                "key access type {other:?} has no TDF-CBOR value"
            )));
        }
    };

    let protocol_enum = match ka.protocol.as_str() {
        "kas" => enums::KEY_PROTOCOL_KAS,
        _ => enums::KEY_PROTOCOL_KAS,
    };

    let wrapped_key_bytes = BASE64
        .decode(&ka.wrapped_key)
        .map_err(|e| TdfCborError::EncodingError(format!("Invalid wrappedKey base64: {e}")))?;

    let binding = &ka.policy_binding;
    let binding_alg_enum = hash_alg_to_enum(&binding.alg);
    let binding_hash_bytes = BASE64
        .decode(&binding.hash)
        .map_err(|e| TdfCborError::EncodingError(format!("Invalid binding hash base64: {e}")))?;

    let policy_binding_map = vec![
        (
            Value::Integer(policy_binding_key::ALG.into()),
            Value::Integer(binding_alg_enum.into()),
        ),
        (
            Value::Integer(policy_binding_key::HASH.into()),
            Value::Bytes(binding_hash_bytes),
        ),
    ];

    let mut ka_map = vec![
        (
            Value::Integer(key_access_key::TYPE.into()),
            Value::Integer(ka_type_enum.into()),
        ),
        (
            Value::Integer(key_access_key::URL.into()),
            Value::Text(ka.url.clone()),
        ),
        (
            Value::Integer(key_access_key::PROTOCOL.into()),
            Value::Integer(protocol_enum.into()),
        ),
        (
            Value::Integer(key_access_key::WRAPPED_KEY.into()),
            Value::Bytes(wrapped_key_bytes),
        ),
        (
            Value::Integer(key_access_key::POLICY_BINDING.into()),
            Value::Map(policy_binding_map),
        ),
    ];

    if let Some(ref meta) = ka.encrypted_metadata {
        ka_map.push((
            Value::Integer(key_access_key::ENCRYPTED_METADATA.into()),
            Value::Text(meta.clone()),
        ));
    }

    if let Some(ref kid) = ka.kid {
        ka_map.push((
            Value::Integer(key_access_key::KID.into()),
            Value::Text(kid.clone()),
        ));
    }

    if let Some(ref epk) = ka.ephemeral_public_key {
        let epk_bytes = BASE64.decode(epk).map_err(|e| {
            TdfCborError::EncodingError(format!("Invalid ephemeralPublicKey base64: {e}"))
        })?;
        ka_map.push((
            Value::Integer(key_access_key::EPHEMERAL_PUBLIC_KEY.into()),
            Value::Bytes(epk_bytes),
        ));
    }

    if let Some(ref sv) = ka.schema_version {
        ka_map.push((
            Value::Integer(key_access_key::SCHEMA_VERSION.into()),
            Value::Text(sv.clone()),
        ));
    }

    Ok(Value::Map(ka_map))
}

fn encode_method_to_cbor(method: &EncryptionMethod) -> Result<Value, TdfCborError> {
    let alg_enum = match method.algorithm.as_str() {
        "AES-256-GCM" => enums::SYMMETRIC_ALG_AES_256_GCM,
        _ => enums::SYMMETRIC_ALG_AES_256_GCM,
    };

    let iv_bytes = BASE64
        .decode(&method.iv)
        .map_err(|e| TdfCborError::EncodingError(format!("Invalid IV base64: {e}")))?;

    Ok(Value::Map(vec![
        (
            Value::Integer(method_key::ALGORITHM.into()),
            Value::Integer(alg_enum.into()),
        ),
        (
            Value::Integer(method_key::IV.into()),
            Value::Bytes(iv_bytes),
        ),
        (
            Value::Integer(method_key::IS_STREAMABLE.into()),
            Value::Bool(method.is_streamable),
        ),
    ]))
}

fn encode_integrity_to_cbor(integrity: &IntegrityInformation) -> Result<Value, TdfCborError> {
    let root_sig = &integrity.root_signature;
    let root_alg_enum = hash_alg_to_enum(&root_sig.alg);
    let root_sig_bytes = BASE64
        .decode(&root_sig.sig)
        .map_err(|e| TdfCborError::EncodingError(format!("Invalid root signature base64: {e}")))?;

    let root_sig_map = vec![
        (
            Value::Integer(root_sig_key::ALG.into()),
            Value::Integer(root_alg_enum.into()),
        ),
        (
            Value::Integer(root_sig_key::SIG.into()),
            Value::Bytes(root_sig_bytes),
        ),
    ];

    let seg_hash_alg_enum = hash_alg_to_enum(&integrity.segment_hash_alg);

    let mut integrity_map = vec![
        (
            Value::Integer(integrity_key::ROOT_SIGNATURE.into()),
            Value::Map(root_sig_map),
        ),
        (
            Value::Integer(integrity_key::SEGMENT_HASH_ALG.into()),
            Value::Integer(seg_hash_alg_enum.into()),
        ),
    ];

    if !integrity.segments.is_empty() {
        let segments_array: Vec<Value> = integrity
            .segments
            .iter()
            .map(encode_segment_to_cbor)
            .collect::<Result<Vec<_>, _>>()?;
        integrity_map.push((
            Value::Integer(integrity_key::SEGMENTS.into()),
            Value::Array(segments_array),
        ));
    }

    integrity_map.push((
        Value::Integer(integrity_key::SEGMENT_SIZE_DEFAULT.into()),
        Value::Integer(integrity.segment_size_default.into()),
    ));

    integrity_map.push((
        Value::Integer(integrity_key::ENCRYPTED_SEGMENT_SIZE_DEFAULT.into()),
        Value::Integer(integrity.encrypted_segment_size_default.into()),
    ));

    Ok(Value::Map(integrity_map))
}

fn encode_segment_to_cbor(segment: &Segment) -> Result<Value, TdfCborError> {
    let hash_bytes = BASE64
        .decode(&segment.hash)
        .map_err(|e| TdfCborError::EncodingError(format!("Invalid segment hash base64: {e}")))?;

    let mut seg_map = vec![(
        Value::Integer(segment_key::HASH.into()),
        Value::Bytes(hash_bytes),
    )];

    if let Some(size) = segment.segment_size {
        seg_map.push((
            Value::Integer(segment_key::SEGMENT_SIZE.into()),
            Value::Integer(size.into()),
        ));
    }

    if let Some(size) = segment.encrypted_segment_size {
        seg_map.push((
            Value::Integer(segment_key::ENCRYPTED_SEGMENT_SIZE.into()),
            Value::Integer(size.into()),
        ));
    }

    Ok(Value::Map(seg_map))
}

fn hash_alg_to_enum(alg: &str) -> u64 {
    match alg {
        "HS256" => enums::HASH_ALG_HS256,
        "HS384" => enums::HASH_ALG_HS384,
        "HS512" => enums::HASH_ALG_HS512,
        "GMAC" => enums::HASH_ALG_GMAC,
        "SHA256" => enums::HASH_ALG_SHA256,
        "ES256" => enums::HASH_ALG_ES256,
        "ES384" => enums::HASH_ALG_ES384,
        "ES512" => enums::HASH_ALG_ES512,
        _ => enums::HASH_ALG_HS256,
    }
}

fn enum_to_hash_alg_compat(val: u64) -> String {
    enum_to_hash_alg_strict(val, "hashAlg")
        .unwrap_or("HS256")
        .to_string()
}

fn enum_to_hash_alg_strict(val: u64, field: &'static str) -> Result<&'static str, TdfCborError> {
    match val {
        enums::HASH_ALG_HS256 => Ok("HS256"),
        enums::HASH_ALG_HS384 => Ok("HS384"),
        enums::HASH_ALG_HS512 => Ok("HS512"),
        enums::HASH_ALG_GMAC => Ok("GMAC"),
        enums::HASH_ALG_SHA256 => Ok("SHA256"),
        enums::HASH_ALG_ES256 => Ok("ES256"),
        enums::HASH_ALG_ES384 => Ok("ES384"),
        enums::HASH_ALG_ES512 => Ok("ES512"),
        value => Err(TdfCborError::UnknownEnum { field, value }),
    }
}

// ============================================================================
// Strict Decoding
// ============================================================================

fn parse_strict(data: &[u8]) -> Result<StrictTdfCbor, TdfCborError> {
    let mut cursor = data;
    let value: Value = ciborium::from_reader(&mut cursor)
        .map_err(|e| TdfCborError::DecodingError(e.to_string()))?;

    if !cursor.is_empty() {
        return Err(TdfCborError::TrailingBytes(cursor.len()));
    }

    let root = match value {
        Value::Tag(SELF_DESCRIBED_CBOR_TAG, inner) => *inner,
        Value::Tag(tag, _) => {
            return Err(TdfCborError::DecodingError(format!(
                "Unexpected CBOR tag {tag}"
            )));
        }
        other => other,
    };

    let entries = expect_int_map(root, "tdf-cbor")?;

    let mut tdf = None;
    let mut version = None;
    let mut created = None;
    let mut manifest_and_policy = None;
    let mut payload = None;

    for (k, v) in entries {
        match k {
            key::TDF => {
                tdf = Some(expect_text(v, "tdf")?);
            }
            key::VERSION => {
                version = Some(decode_version_strict(v)?);
            }
            key::CREATED => {
                created = Some(expect_u64(v, "created")?);
            }
            key::MANIFEST => {
                manifest_and_policy = Some(decode_manifest_strict(v)?);
            }
            key::PAYLOAD => {
                payload = Some(decode_payload_strict(v)?);
            }
            _ => {}
        }
    }

    let tdf_value = tdf.ok_or_else(|| TdfCborError::MissingField("tdf".to_string()))?;
    if tdf_value != "cbor" {
        return Err(TdfCborError::InvalidTdfIdentifier(tdf_value));
    }

    let version = version.ok_or_else(|| TdfCborError::MissingField("version".to_string()))?;
    let (manifest, raw_policy) =
        manifest_and_policy.ok_or_else(|| TdfCborError::MissingField("manifest".to_string()))?;
    let payload = payload.ok_or_else(|| TdfCborError::MissingField("payload".to_string()))?;

    Ok(StrictTdfCbor {
        container: TdfCbor {
            tdf: tdf_value,
            version,
            created,
            manifest,
            payload,
        },
        raw_policy,
    })
}

fn decode_version_strict(value: Value) -> Result<[u8; 3], TdfCborError> {
    let arr = expect_array(value, "version")?;
    if arr.len() != 3 {
        return Err(TdfCborError::DecodingError(format!(
            "Expected version array of length 3, got {}",
            arr.len()
        )));
    }
    let mut ver = [0u8; 3];
    for (slot, item) in ver.iter_mut().zip(arr) {
        let n = expect_u64(item, "version component")?;
        *slot = u8::try_from(n).map_err(|_| {
            TdfCborError::DecodingError(format!("Version component out of range: {n}"))
        })?;
    }
    Ok(ver)
}

fn decode_manifest_strict(value: Value) -> Result<(TdfCborManifest, Vec<u8>), TdfCborError> {
    let entries = expect_int_map(value, "manifest")?;

    let mut enc_info_and_policy = None;
    let mut assertions = None;

    for (k, v) in entries {
        match k {
            manifest_key::ENCRYPTION_INFORMATION => {
                enc_info_and_policy = Some(decode_encryption_info_strict(v)?);
            }
            manifest_key::ASSERTIONS => {
                if !matches!(v, Value::Array(_)) {
                    return Err(TdfCborError::DecodingError(
                        "Expected array for manifest.assertions".to_string(),
                    ));
                }
                let parsed: Vec<Assertion> = v
                    .deserialized()
                    .map_err(|e| TdfCborError::DecodingError(format!("Assertions decode: {e}")))?;
                assertions = Some(parsed);
            }
            _ => {}
        }
    }

    let (encryption_information, raw_policy) = enc_info_and_policy
        .ok_or_else(|| TdfCborError::MissingField("encryptionInformation".to_string()))?;

    Ok((
        TdfCborManifest {
            encryption_information,
            assertions,
        },
        raw_policy,
    ))
}

fn decode_encryption_info_strict(
    value: Value,
) -> Result<(EncryptionInformation, Vec<u8>), TdfCborError> {
    let entries = expect_int_map(value, "encryptionInformation")?;

    let mut enc_type = None;
    let mut key_access = None;
    let mut method = None;
    let mut integrity = None;
    let mut raw_policy = None;

    for (k, v) in entries {
        match k {
            enc_info_key::TYPE => {
                let raw = expect_u64(v, "encryptionInformation.type")?;
                enc_type = Some(match raw {
                    enums::ENCRYPTION_TYPE_SPLIT => "split".to_string(),
                    value => {
                        return Err(TdfCborError::UnknownEnum {
                            field: "encryptionInformation.type",
                            value,
                        });
                    }
                });
            }
            enc_info_key::KEY_ACCESS => {
                let arr = expect_array(v, "encryptionInformation.keyAccess")?;
                let mut kaos = Vec::with_capacity(arr.len());
                for item in arr {
                    kaos.push(decode_key_access_strict(item)?);
                }
                key_access = Some(kaos);
            }
            enc_info_key::METHOD => {
                method = Some(decode_method_strict(v)?);
            }
            enc_info_key::INTEGRITY_INFORMATION => {
                integrity = Some(decode_integrity_strict(v)?);
            }
            enc_info_key::POLICY => {
                raw_policy = Some(expect_bytes(v, "encryptionInformation.policy")?);
            }
            _ => {}
        }
    }

    let encryption_type = enc_type
        .ok_or_else(|| TdfCborError::MissingField("encryptionInformation.type".to_string()))?;
    let key_access =
        key_access.ok_or_else(|| TdfCborError::MissingField("keyAccess".to_string()))?;
    if key_access.is_empty() {
        return Err(TdfCborError::DecodingError(
            "encryptionInformation.keyAccess must not be empty".to_string(),
        ));
    }
    let method = method.ok_or_else(|| TdfCborError::MissingField("method".to_string()))?;
    let integrity_information =
        integrity.ok_or_else(|| TdfCborError::MissingField("integrityInformation".to_string()))?;
    let raw_policy = raw_policy.ok_or_else(|| TdfCborError::MissingField("policy".to_string()))?;

    let policy_b64 = BASE64.encode(&raw_policy);

    Ok((
        EncryptionInformation {
            encryption_type,
            key_access,
            method,
            integrity_information,
            policy: policy_b64,
        },
        raw_policy,
    ))
}

fn decode_key_access_strict(value: Value) -> Result<KeyAccess, TdfCborError> {
    let entries = expect_int_map(value, "keyAccess")?;

    let mut access_type = None;
    let mut url = None;
    let mut protocol = None;
    let mut wrapped_key = None;
    let mut policy_binding = None;
    let mut encrypted_metadata = None;
    let mut kid = None;
    let mut ephemeral_public_key = None;
    let mut schema_version = None;

    for (k, v) in entries {
        match k {
            key_access_key::TYPE => {
                let raw = expect_u64(v, "keyAccess.type")?;
                access_type = Some(match raw {
                    enums::KEY_ACCESS_TYPE_WRAPPED => "wrapped".to_string(),
                    enums::KEY_ACCESS_TYPE_REMOTE => "remote".to_string(),
                    enums::KEY_ACCESS_TYPE_MLKEM_WRAPPED => "mlkem-wrapped".to_string(),
                    value => {
                        return Err(TdfCborError::UnknownEnum {
                            field: "keyAccess.type",
                            value,
                        });
                    }
                });
            }
            key_access_key::URL => {
                url = Some(expect_text(v, "keyAccess.url")?);
            }
            key_access_key::PROTOCOL => {
                let raw = expect_u64(v, "keyAccess.protocol")?;
                protocol = Some(match raw {
                    enums::KEY_PROTOCOL_KAS => "kas".to_string(),
                    value => {
                        return Err(TdfCborError::UnknownEnum {
                            field: "keyAccess.protocol",
                            value,
                        });
                    }
                });
            }
            key_access_key::WRAPPED_KEY => {
                let bytes = expect_bytes(v, "keyAccess.wrappedKey")?;
                wrapped_key = Some(BASE64.encode(&bytes));
            }
            key_access_key::POLICY_BINDING => {
                policy_binding = Some(decode_policy_binding_strict(v)?);
            }
            key_access_key::ENCRYPTED_METADATA => {
                encrypted_metadata = Some(match v {
                    Value::Text(s) => s,
                    Value::Bytes(b) => BASE64.encode(&b),
                    _ => {
                        return Err(TdfCborError::DecodingError(
                            "Expected text or bytes for keyAccess.encryptedMetadata".to_string(),
                        ));
                    }
                });
            }
            key_access_key::KID => {
                kid = Some(expect_text(v, "keyAccess.kid")?);
            }
            key_access_key::EPHEMERAL_PUBLIC_KEY => {
                let bytes = expect_bytes(v, "keyAccess.ephemeralPublicKey")?;
                ephemeral_public_key = Some(BASE64.encode(&bytes));
            }
            key_access_key::SCHEMA_VERSION => {
                schema_version = Some(expect_text(v, "keyAccess.schemaVersion")?);
            }
            _ => {}
        }
    }

    Ok(KeyAccess {
        access_type: access_type
            .ok_or_else(|| TdfCborError::MissingField("keyAccess.type".to_string()))?,
        url: url.ok_or_else(|| TdfCborError::MissingField("keyAccess.url".to_string()))?,
        protocol: protocol
            .ok_or_else(|| TdfCborError::MissingField("keyAccess.protocol".to_string()))?,
        wrapped_key: wrapped_key
            .ok_or_else(|| TdfCborError::MissingField("keyAccess.wrappedKey".to_string()))?,
        policy_binding: policy_binding
            .ok_or_else(|| TdfCborError::MissingField("policyBinding".to_string()))?,
        encrypted_metadata,
        kid,
        sid: None,
        ephemeral_public_key,
        schema_version,
    })
}

fn decode_policy_binding_strict(value: Value) -> Result<PolicyBinding, TdfCborError> {
    let entries = expect_int_map(value, "policyBinding")?;

    let mut alg = None;
    let mut hash = None;

    for (k, v) in entries {
        match k {
            policy_binding_key::ALG => {
                let raw = expect_u64(v, "policyBinding.alg")?;
                alg = Some(enum_to_hash_alg_strict(raw, "policyBinding.alg")?.to_string());
            }
            policy_binding_key::HASH => {
                let bytes = expect_bytes(v, "policyBinding.hash")?;
                hash = Some(BASE64.encode(&bytes));
            }
            _ => {}
        }
    }

    Ok(PolicyBinding {
        alg: alg.ok_or_else(|| TdfCborError::MissingField("policyBinding.alg".to_string()))?,
        hash: hash.ok_or_else(|| TdfCborError::MissingField("policyBinding.hash".to_string()))?,
    })
}

fn decode_method_strict(value: Value) -> Result<EncryptionMethod, TdfCborError> {
    let entries = expect_int_map(value, "method")?;

    let mut algorithm = None;
    let mut iv = None;
    let mut is_streamable = true;

    for (k, v) in entries {
        match k {
            method_key::ALGORITHM => {
                let raw = expect_u64(v, "method.algorithm")?;
                algorithm = Some(match raw {
                    enums::SYMMETRIC_ALG_AES_256_GCM => "AES-256-GCM".to_string(),
                    value => {
                        return Err(TdfCborError::UnknownEnum {
                            field: "method.algorithm",
                            value,
                        });
                    }
                });
            }
            method_key::IV => {
                let bytes = expect_bytes(v, "method.iv")?;
                iv = Some(BASE64.encode(&bytes));
            }
            method_key::IS_STREAMABLE => {
                is_streamable = expect_bool(v, "method.isStreamable")?;
            }
            _ => {}
        }
    }

    Ok(EncryptionMethod {
        algorithm: algorithm
            .ok_or_else(|| TdfCborError::MissingField("method.algorithm".to_string()))?,
        iv: iv.ok_or_else(|| TdfCborError::MissingField("method.iv".to_string()))?,
        is_streamable,
    })
}

fn decode_integrity_strict(value: Value) -> Result<IntegrityInformation, TdfCborError> {
    let entries = expect_int_map(value, "integrityInformation")?;

    let mut root_signature = None;
    let mut segment_hash_alg = None;
    let mut segments = Vec::new();
    let mut segment_size_default: u64 = 0;
    let mut encrypted_segment_size_default: u64 = 0;

    for (k, v) in entries {
        match k {
            integrity_key::ROOT_SIGNATURE => {
                root_signature = Some(decode_root_signature_strict(v)?);
            }
            integrity_key::SEGMENT_HASH_ALG => {
                let raw = expect_u64(v, "integrityInformation.segmentHashAlg")?;
                segment_hash_alg = Some(match raw {
                    enums::HASH_ALG_GMAC => "GMAC".to_string(),
                    enums::HASH_ALG_SHA256 => "SHA256".to_string(),
                    value => {
                        return Err(TdfCborError::UnknownEnum {
                            field: "integrityInformation.segmentHashAlg",
                            value,
                        });
                    }
                });
            }
            integrity_key::SEGMENTS => {
                let arr = expect_array(v, "integrityInformation.segments")?;
                for item in arr {
                    segments.push(decode_segment_strict(item)?);
                }
            }
            integrity_key::SEGMENT_SIZE_DEFAULT => {
                segment_size_default = expect_u64(v, "integrityInformation.segmentSizeDefault")?;
            }
            integrity_key::ENCRYPTED_SEGMENT_SIZE_DEFAULT => {
                encrypted_segment_size_default =
                    expect_u64(v, "integrityInformation.encryptedSegmentSizeDefault")?;
            }
            _ => {}
        }
    }

    Ok(IntegrityInformation {
        root_signature: root_signature
            .ok_or_else(|| TdfCborError::MissingField("rootSignature".to_string()))?,
        segment_hash_alg: segment_hash_alg.ok_or_else(|| {
            TdfCborError::MissingField("integrityInformation.segmentHashAlg".to_string())
        })?,
        segments,
        segment_size_default,
        encrypted_segment_size_default,
    })
}

fn decode_root_signature_strict(value: Value) -> Result<RootSignature, TdfCborError> {
    let entries = expect_int_map(value, "rootSignature")?;

    let mut alg = None;
    let mut sig = None;

    for (k, v) in entries {
        match k {
            root_sig_key::ALG => {
                let raw = expect_u64(v, "rootSignature.alg")?;
                alg = Some(enum_to_hash_alg_strict(raw, "rootSignature.alg")?.to_string());
            }
            root_sig_key::SIG => {
                let bytes = expect_bytes(v, "rootSignature.sig")?;
                sig = Some(BASE64.encode(&bytes));
            }
            _ => {}
        }
    }

    Ok(RootSignature {
        alg: alg.ok_or_else(|| TdfCborError::MissingField("rootSignature.alg".to_string()))?,
        sig: sig.ok_or_else(|| TdfCborError::MissingField("rootSignature.sig".to_string()))?,
    })
}

fn decode_segment_strict(value: Value) -> Result<Segment, TdfCborError> {
    let entries = expect_int_map(value, "segment")?;

    let mut hash = None;
    let mut segment_size = None;
    let mut encrypted_segment_size = None;

    for (k, v) in entries {
        match k {
            segment_key::HASH => {
                let bytes = expect_bytes(v, "segment.hash")?;
                hash = Some(BASE64.encode(&bytes));
            }
            segment_key::SEGMENT_SIZE => {
                segment_size = Some(expect_u64(v, "segment.segmentSize")?);
            }
            segment_key::ENCRYPTED_SEGMENT_SIZE => {
                encrypted_segment_size = Some(expect_u64(v, "segment.encryptedSegmentSize")?);
            }
            _ => {}
        }
    }

    Ok(Segment {
        hash: hash.ok_or_else(|| TdfCborError::MissingField("segment.hash".to_string()))?,
        segment_size,
        encrypted_segment_size,
    })
}

fn decode_payload_strict(value: Value) -> Result<CborPayload, TdfCborError> {
    let entries = expect_int_map(value, "payload")?;

    let mut payload_type = None;
    let mut protocol = None;
    let mut mime_type = None;
    let mut is_encrypted = None;
    let mut declared_length = None;
    let mut payload_value = None;

    for (k, v) in entries {
        match k {
            payload_key::TYPE => {
                let raw = expect_u64(v, "payload.type")?;
                payload_type = Some(match raw {
                    enums::PAYLOAD_TYPE_INLINE => "inline".to_string(),
                    enums::PAYLOAD_TYPE_REFERENCE => "reference".to_string(),
                    value => {
                        return Err(TdfCborError::UnknownEnum {
                            field: "payload.type",
                            value,
                        });
                    }
                });
            }
            payload_key::PROTOCOL => {
                let raw = expect_u64(v, "payload.protocol")?;
                protocol = Some(match raw {
                    enums::PAYLOAD_PROTOCOL_BINARY => "binary".to_string(),
                    enums::PAYLOAD_PROTOCOL_BINARY_CHUNKED => "binary-chunked".to_string(),
                    value => {
                        return Err(TdfCborError::UnknownEnum {
                            field: "payload.protocol",
                            value,
                        });
                    }
                });
            }
            payload_key::MIME_TYPE => {
                mime_type = Some(expect_text(v, "payload.mimeType")?);
            }
            payload_key::IS_ENCRYPTED => {
                is_encrypted = Some(expect_bool(v, "payload.isEncrypted")?);
            }
            payload_key::LENGTH => {
                declared_length = Some(expect_u64(v, "payload.length")?);
            }
            payload_key::VALUE => {
                payload_value = Some(expect_bytes(v, "payload.value")?);
            }
            _ => {}
        }
    }

    let payload_type =
        payload_type.ok_or_else(|| TdfCborError::MissingField("payload.type".to_string()))?;
    let protocol =
        protocol.ok_or_else(|| TdfCborError::MissingField("payload.protocol".to_string()))?;
    let is_encrypted = is_encrypted
        .ok_or_else(|| TdfCborError::MissingField("payload.isEncrypted".to_string()))?;
    let value =
        payload_value.ok_or_else(|| TdfCborError::MissingField("payload.value".to_string()))?;

    if let Some(len) = declared_length
        && len != value.len() as u64
    {
        return Err(TdfCborError::DecodingError(format!(
            "payload.length ({len}) does not match payload.value length ({})",
            value.len()
        )));
    }

    Ok(CborPayload {
        payload_type,
        protocol,
        mime_type,
        is_encrypted,
        value,
    })
}

fn expect_int_map(value: Value, context: &'static str) -> Result<Vec<(u64, Value)>, TdfCborError> {
    let entries = match value {
        Value::Map(m) => m,
        _ => {
            return Err(TdfCborError::DecodingError(format!(
                "Expected CBOR map for {context}"
            )));
        }
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let key = extract_int_key(&k)?;
        if !seen.insert(key) {
            return Err(TdfCborError::DuplicateKey { context, key });
        }
        out.push((key, v));
    }
    Ok(out)
}

fn expect_text(value: Value, field: &'static str) -> Result<String, TdfCborError> {
    match value {
        Value::Text(s) => Ok(s),
        _ => Err(TdfCborError::DecodingError(format!(
            "Expected text string for {field}"
        ))),
    }
}

fn expect_bytes(value: Value, field: &'static str) -> Result<Vec<u8>, TdfCborError> {
    match value {
        Value::Bytes(b) => Ok(b),
        _ => Err(TdfCborError::DecodingError(format!(
            "Expected byte string for {field}"
        ))),
    }
}

fn expect_bool(value: Value, field: &'static str) -> Result<bool, TdfCborError> {
    match value {
        Value::Bool(b) => Ok(b),
        _ => Err(TdfCborError::DecodingError(format!(
            "Expected boolean for {field}"
        ))),
    }
}

fn expect_u64(value: Value, field: &'static str) -> Result<u64, TdfCborError> {
    match value {
        Value::Integer(i) => int_to_u64(i),
        _ => Err(TdfCborError::DecodingError(format!(
            "Expected unsigned integer for {field}"
        ))),
    }
}

fn expect_array(value: Value, field: &'static str) -> Result<Vec<Value>, TdfCborError> {
    match value {
        Value::Array(a) => Ok(a),
        _ => Err(TdfCborError::DecodingError(format!(
            "Expected array for {field}"
        ))),
    }
}

// ============================================================================
// Backwards-Compatible Decoding
// ============================================================================

fn parse_compat(data: &[u8]) -> Result<TdfCbor, TdfCborError> {
    if !TdfCbor::has_magic_bytes(data) {
        return Err(TdfCborError::InvalidMagicBytes);
    }

    let value: Value = ciborium::from_reader(&data[3..])
        .map_err(|e| TdfCborError::DecodingError(e.to_string()))?;

    let map = match value {
        Value::Map(m) => m,
        _ => return Err(TdfCborError::DecodingError("Expected CBOR map".to_string())),
    };

    let mut tdf = None;
    let mut version = None;
    let mut created = None;
    let mut manifest = None;
    let mut payload = None;

    for (k, v) in map {
        let key = match k {
            Value::Integer(i) => int_to_u64(i)?,
            _ => continue,
        };

        match key {
            key::TDF => {
                if let Value::Text(s) = v {
                    tdf = Some(s);
                }
            }
            key::VERSION => {
                if let Value::Array(arr) = v
                    && arr.len() == 3
                {
                    let mut ver = [0u8; 3];
                    for (i, val) in arr.iter().enumerate() {
                        match val {
                            Value::Integer(n) => {
                                let i128_val: i128 = (*n).into();
                                ver[i] = u8::try_from(i128_val).map_err(|_| {
                                    TdfCborError::DecodingError(format!(
                                        "Version component out of u8 range: {i128_val}"
                                    ))
                                })?;
                            }
                            _ => {
                                return Err(TdfCborError::DecodingError(
                                    "Version components must be integers".to_string(),
                                ));
                            }
                        }
                    }
                    version = Some(ver);
                }
            }
            key::CREATED => {
                if let Value::Integer(i) = v {
                    created = Some(int_to_u64(i)?);
                }
            }
            key::MANIFEST => match v {
                Value::Map(_) => {
                    manifest = Some(decode_manifest_compat(v)?);
                }
                Value::Text(s) => {
                    let m: TdfCborManifest = serde_json::from_str(&s)
                        .map_err(|e| TdfCborError::DecodingError(e.to_string()))?;
                    manifest = Some(m);
                }
                _ => {}
            },
            key::PAYLOAD => {
                if let Value::Map(payload_map) = v {
                    let mut payload_type = String::new();
                    let mut protocol = String::new();
                    let mut mime_type = None;
                    let mut is_encrypted = true;
                    let mut value = Vec::new();

                    for (pk, pv) in payload_map {
                        let pkey: u64 = match pk {
                            Value::Integer(i) => int_to_u64(i)?,
                            Value::Text(s) => match s.as_str() {
                                "type" => payload_key::TYPE,
                                "protocol" => payload_key::PROTOCOL,
                                "mimeType" => payload_key::MIME_TYPE,
                                "isEncrypted" => payload_key::IS_ENCRYPTED,
                                "value" => payload_key::VALUE,
                                _ => continue,
                            },
                            _ => continue,
                        };

                        match pkey {
                            payload_key::TYPE => match pv {
                                Value::Integer(i) => {
                                    payload_type = match int_to_u64(i)? {
                                        enums::PAYLOAD_TYPE_INLINE => "inline".to_string(),
                                        enums::PAYLOAD_TYPE_REFERENCE => "reference".to_string(),
                                        _ => "inline".to_string(),
                                    };
                                }
                                Value::Text(s) => payload_type = s,
                                _ => {}
                            },
                            payload_key::PROTOCOL => match pv {
                                Value::Integer(i) => {
                                    protocol = match int_to_u64(i)? {
                                        enums::PAYLOAD_PROTOCOL_BINARY => "binary".to_string(),
                                        enums::PAYLOAD_PROTOCOL_BINARY_CHUNKED => {
                                            "binary-chunked".to_string()
                                        }
                                        _ => "binary".to_string(),
                                    };
                                }
                                Value::Text(s) => protocol = s,
                                _ => {}
                            },
                            payload_key::MIME_TYPE => {
                                if let Value::Text(s) = pv {
                                    mime_type = Some(s);
                                }
                            }
                            payload_key::IS_ENCRYPTED => {
                                if let Value::Bool(b) = pv {
                                    is_encrypted = b;
                                }
                            }
                            payload_key::VALUE => {
                                if let Value::Bytes(b) = pv {
                                    value = b;
                                }
                            }
                            _ => {}
                        }
                    }

                    payload = Some(CborPayload {
                        payload_type,
                        protocol,
                        mime_type,
                        is_encrypted,
                        value,
                    });
                }
            }
            _ => {}
        }
    }

    let tdf_value = tdf.ok_or_else(|| TdfCborError::MissingField("tdf".to_string()))?;
    if tdf_value != "cbor" {
        return Err(TdfCborError::InvalidTdfIdentifier(tdf_value));
    }

    Ok(TdfCbor {
        tdf: tdf_value,
        version: version.ok_or_else(|| TdfCborError::MissingField("version".to_string()))?,
        created,
        manifest: manifest.ok_or_else(|| TdfCborError::MissingField("manifest".to_string()))?,
        payload: payload.ok_or_else(|| TdfCborError::MissingField("payload".to_string()))?,
    })
}

fn decode_manifest_compat(value: Value) -> Result<TdfCborManifest, TdfCborError> {
    let manifest_map = match value {
        Value::Map(m) => m,
        _ => {
            return Err(TdfCborError::DecodingError(
                "Expected manifest map".to_string(),
            ));
        }
    };

    let mut enc_info = None;
    let mut assertions = None;

    for (k, v) in manifest_map {
        let key = extract_int_key(&k)?;

        match key {
            manifest_key::ENCRYPTION_INFORMATION => {
                enc_info = Some(decode_encryption_info_compat(v)?);
            }
            manifest_key::ASSERTIONS => {
                let parsed: Vec<Assertion> = v
                    .deserialized()
                    .map_err(|e| TdfCborError::DecodingError(format!("Assertions decode: {e}")))?;
                assertions = Some(parsed);
            }
            _ => {}
        }
    }

    Ok(TdfCborManifest {
        encryption_information: enc_info
            .ok_or_else(|| TdfCborError::MissingField("encryptionInformation".to_string()))?,
        assertions,
    })
}

fn decode_encryption_info_compat(value: Value) -> Result<EncryptionInformation, TdfCborError> {
    let enc_map = match value {
        Value::Map(m) => m,
        _ => {
            return Err(TdfCborError::DecodingError(
                "Expected encryptionInformation map".to_string(),
            ));
        }
    };

    let mut enc_type = "split".to_string();
    let mut key_access = Vec::new();
    let mut method = None;
    let mut integrity = None;
    let mut policy = String::new();

    for (k, v) in enc_map {
        let key = extract_int_key(&k)?;

        match key {
            enc_info_key::TYPE => {
                if let Value::Integer(i) = v {
                    enc_type = match int_to_u64(i)? {
                        enums::ENCRYPTION_TYPE_SPLIT => "split".to_string(),
                        _ => "split".to_string(),
                    };
                }
            }
            enc_info_key::KEY_ACCESS => {
                if let Value::Array(arr) = v {
                    for ka_val in arr {
                        key_access.push(decode_key_access_compat(ka_val)?);
                    }
                }
            }
            enc_info_key::METHOD => {
                method = Some(decode_method_compat(v)?);
            }
            enc_info_key::INTEGRITY_INFORMATION => {
                integrity = Some(decode_integrity_compat(v)?);
            }
            enc_info_key::POLICY => {
                if let Value::Bytes(b) = v {
                    policy = BASE64.encode(&b);
                }
            }
            _ => {}
        }
    }

    Ok(EncryptionInformation {
        encryption_type: enc_type,
        key_access,
        method: method.ok_or_else(|| TdfCborError::MissingField("method".to_string()))?,
        integrity_information: integrity
            .ok_or_else(|| TdfCborError::MissingField("integrityInformation".to_string()))?,
        policy,
    })
}

fn decode_key_access_compat(value: Value) -> Result<KeyAccess, TdfCborError> {
    let ka_map = match value {
        Value::Map(m) => m,
        _ => {
            return Err(TdfCborError::DecodingError(
                "Expected keyAccess map".to_string(),
            ));
        }
    };

    let mut access_type = "wrapped".to_string();
    let mut url = String::new();
    let mut protocol = "kas".to_string();
    let mut wrapped_key = String::new();
    let mut policy_binding = None;
    let mut encrypted_metadata = None;
    let mut kid = None;
    let mut ephemeral_public_key = None;
    let mut schema_version = None;

    for (k, v) in ka_map {
        let key = extract_int_key(&k)?;

        match key {
            key_access_key::TYPE => {
                if let Value::Integer(i) = v {
                    access_type = match int_to_u64(i)? {
                        enums::KEY_ACCESS_TYPE_WRAPPED => "wrapped".to_string(),
                        enums::KEY_ACCESS_TYPE_REMOTE => "remote".to_string(),
                        enums::KEY_ACCESS_TYPE_MLKEM_WRAPPED => "mlkem-wrapped".to_string(),
                        other => {
                            return Err(TdfCborError::DecodingError(format!(
                                "unknown key access type {other}"
                            )));
                        }
                    };
                }
            }
            key_access_key::URL => {
                if let Value::Text(s) = v {
                    url = s;
                }
            }
            key_access_key::PROTOCOL => {
                if let Value::Integer(i) = v {
                    protocol = match int_to_u64(i)? {
                        enums::KEY_PROTOCOL_KAS => "kas".to_string(),
                        _ => "kas".to_string(),
                    };
                }
            }
            key_access_key::WRAPPED_KEY => {
                if let Value::Bytes(b) = v {
                    wrapped_key = BASE64.encode(&b);
                }
            }
            key_access_key::POLICY_BINDING => {
                policy_binding = Some(decode_policy_binding_compat(v)?);
            }
            key_access_key::ENCRYPTED_METADATA => {
                if let Value::Text(s) = v {
                    encrypted_metadata = Some(s);
                }
            }
            key_access_key::KID => {
                if let Value::Text(s) = v {
                    kid = Some(s);
                }
            }
            key_access_key::EPHEMERAL_PUBLIC_KEY => {
                if let Value::Bytes(b) = v {
                    ephemeral_public_key = Some(BASE64.encode(&b));
                }
            }
            key_access_key::SCHEMA_VERSION => {
                if let Value::Text(s) = v {
                    schema_version = Some(s);
                }
            }
            _ => {}
        }
    }

    Ok(KeyAccess {
        access_type,
        url,
        protocol,
        wrapped_key,
        policy_binding: policy_binding
            .ok_or_else(|| TdfCborError::MissingField("policyBinding".to_string()))?,
        encrypted_metadata,
        kid,
        sid: None,
        ephemeral_public_key,
        schema_version,
    })
}

fn decode_policy_binding_compat(value: Value) -> Result<PolicyBinding, TdfCborError> {
    let pb_map = match value {
        Value::Map(m) => m,
        _ => {
            return Err(TdfCborError::DecodingError(
                "Expected policyBinding map".to_string(),
            ));
        }
    };

    let mut alg = "HS256".to_string();
    let mut hash = String::new();

    for (k, v) in pb_map {
        let key = extract_int_key(&k)?;

        match key {
            policy_binding_key::ALG => {
                if let Value::Integer(i) = v {
                    alg = enum_to_hash_alg_compat(int_to_u64(i)?);
                }
            }
            policy_binding_key::HASH => {
                if let Value::Bytes(b) = v {
                    hash = BASE64.encode(&b);
                }
            }
            _ => {}
        }
    }

    Ok(PolicyBinding { alg, hash })
}

fn decode_method_compat(value: Value) -> Result<EncryptionMethod, TdfCborError> {
    let method_map = match value {
        Value::Map(m) => m,
        _ => {
            return Err(TdfCborError::DecodingError(
                "Expected method map".to_string(),
            ));
        }
    };

    let mut algorithm = "AES-256-GCM".to_string();
    let mut iv = String::new();
    let mut is_streamable = true;

    for (k, v) in method_map {
        let key = extract_int_key(&k)?;

        match key {
            method_key::ALGORITHM => {
                if let Value::Integer(i) = v {
                    algorithm = match int_to_u64(i)? {
                        enums::SYMMETRIC_ALG_AES_256_GCM => "AES-256-GCM".to_string(),
                        _ => "AES-256-GCM".to_string(),
                    };
                }
            }
            method_key::IV => {
                if let Value::Bytes(b) = v {
                    iv = BASE64.encode(&b);
                }
            }
            method_key::IS_STREAMABLE => {
                if let Value::Bool(b) = v {
                    is_streamable = b;
                }
            }
            _ => {}
        }
    }

    Ok(EncryptionMethod {
        algorithm,
        iv,
        is_streamable,
    })
}

fn decode_integrity_compat(value: Value) -> Result<IntegrityInformation, TdfCborError> {
    let int_map = match value {
        Value::Map(m) => m,
        _ => {
            return Err(TdfCborError::DecodingError(
                "Expected integrityInformation map".to_string(),
            ));
        }
    };

    let mut root_signature = None;
    let mut segment_hash_alg = "GMAC".to_string();
    let mut segments = Vec::new();
    let mut segment_size_default: u64 = 0;
    let mut encrypted_segment_size_default: u64 = 0;

    for (k, v) in int_map {
        let key = extract_int_key(&k)?;

        match key {
            integrity_key::ROOT_SIGNATURE => {
                root_signature = Some(decode_root_signature_compat(v)?);
            }
            integrity_key::SEGMENT_HASH_ALG => {
                if let Value::Integer(i) = v {
                    segment_hash_alg = enum_to_hash_alg_compat(int_to_u64(i)?);
                }
            }
            integrity_key::SEGMENTS => {
                if let Value::Array(arr) = v {
                    for seg_val in arr {
                        segments.push(decode_segment_compat(seg_val)?);
                    }
                }
            }
            integrity_key::SEGMENT_SIZE_DEFAULT => {
                if let Value::Integer(i) = v {
                    segment_size_default = int_to_u64(i)?;
                }
            }
            integrity_key::ENCRYPTED_SEGMENT_SIZE_DEFAULT => {
                if let Value::Integer(i) = v {
                    encrypted_segment_size_default = int_to_u64(i)?;
                }
            }
            _ => {}
        }
    }

    Ok(IntegrityInformation {
        root_signature: root_signature
            .ok_or_else(|| TdfCborError::MissingField("rootSignature".to_string()))?,
        segment_hash_alg,
        segments,
        segment_size_default,
        encrypted_segment_size_default,
    })
}

fn decode_root_signature_compat(value: Value) -> Result<RootSignature, TdfCborError> {
    let sig_map = match value {
        Value::Map(m) => m,
        _ => {
            return Err(TdfCborError::DecodingError(
                "Expected rootSignature map".to_string(),
            ));
        }
    };

    let mut alg = "HS256".to_string();
    let mut sig = String::new();

    for (k, v) in sig_map {
        let key = extract_int_key(&k)?;

        match key {
            root_sig_key::ALG => {
                if let Value::Integer(i) = v {
                    alg = enum_to_hash_alg_compat(int_to_u64(i)?);
                }
            }
            root_sig_key::SIG => {
                if let Value::Bytes(b) = v {
                    sig = BASE64.encode(&b);
                }
            }
            _ => {}
        }
    }

    Ok(RootSignature { alg, sig })
}

fn decode_segment_compat(value: Value) -> Result<Segment, TdfCborError> {
    let seg_map = match value {
        Value::Map(m) => m,
        _ => {
            return Err(TdfCborError::DecodingError(
                "Expected segment map".to_string(),
            ));
        }
    };

    let mut hash = String::new();
    let mut segment_size = None;
    let mut encrypted_segment_size = None;

    for (k, v) in seg_map {
        let key = extract_int_key(&k)?;

        match key {
            segment_key::HASH => {
                if let Value::Bytes(b) = v {
                    hash = BASE64.encode(&b);
                }
            }
            segment_key::SEGMENT_SIZE => {
                if let Value::Integer(i) = v {
                    segment_size = Some(int_to_u64(i)?);
                }
            }
            segment_key::ENCRYPTED_SEGMENT_SIZE => {
                if let Value::Integer(i) = v {
                    encrypted_segment_size = Some(int_to_u64(i)?);
                }
            }
            _ => {}
        }
    }

    Ok(Segment {
        hash,
        segment_size,
        encrypted_segment_size,
    })
}

fn int_to_u64(i: ciborium::value::Integer) -> Result<u64, TdfCborError> {
    let i128_val: i128 = i.into();
    u64::try_from(i128_val)
        .map_err(|_| TdfCborError::DecodingError(format!("Integer out of u64 range: {i128_val}")))
}

fn extract_int_key(value: &Value) -> Result<u64, TdfCborError> {
    match value {
        Value::Integer(i) => int_to_u64(*i),
        _ => Err(TdfCborError::DecodingError(
            "Expected integer key".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(fields: Vec<(u64, Value)>) -> Value {
        Value::Map(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    fn encode_cbor(value: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).unwrap();
        out
    }

    fn encode_tagged(value: &Value) -> Vec<u8> {
        let mut out = vec![0xD9, 0xD9, 0xF7];
        ciborium::into_writer(value, &mut out).unwrap();
        out
    }

    const SAMPLE_POLICY: &[u8] =
        br#"{"uuid":"00000000-0000-0000-0000-000000000000","body":{"dataAttributes":[],"dissem":[]}}"#;

    fn valid_key_access_map() -> Vec<(u64, Value)> {
        vec![
            (key_access_key::TYPE, enums::KEY_ACCESS_TYPE_WRAPPED.into()),
            (
                key_access_key::URL,
                Value::Text("https://kas.example.com/kas".to_string()),
            ),
            (key_access_key::PROTOCOL, enums::KEY_PROTOCOL_KAS.into()),
            (key_access_key::WRAPPED_KEY, Value::Bytes(vec![0x33; 60])),
            (
                key_access_key::POLICY_BINDING,
                map(vec![
                    (policy_binding_key::ALG, enums::HASH_ALG_HS256.into()),
                    (policy_binding_key::HASH, Value::Bytes(vec![0x30; 32])),
                ]),
            ),
        ]
    }

    fn valid_method_map() -> Vec<(u64, Value)> {
        vec![
            (
                method_key::ALGORITHM,
                enums::SYMMETRIC_ALG_AES_256_GCM.into(),
            ),
            (method_key::IV, Value::Bytes(vec![0xAA; 12])),
        ]
    }

    fn valid_integrity_map() -> Vec<(u64, Value)> {
        vec![
            (
                integrity_key::ROOT_SIGNATURE,
                map(vec![
                    (root_sig_key::ALG, enums::HASH_ALG_HS256.into()),
                    (root_sig_key::SIG, Value::Bytes(vec![0x66; 32])),
                ]),
            ),
            (integrity_key::SEGMENT_HASH_ALG, enums::HASH_ALG_GMAC.into()),
            (
                integrity_key::SEGMENTS,
                Value::Array(vec![map(vec![
                    (segment_key::HASH, Value::Bytes(vec![0x77; 16])),
                    (segment_key::SEGMENT_SIZE, 10u64.into()),
                    (segment_key::ENCRYPTED_SEGMENT_SIZE, 26u64.into()),
                ])]),
            ),
        ]
    }

    fn valid_enc_info_map() -> Vec<(u64, Value)> {
        vec![
            (enc_info_key::TYPE, enums::ENCRYPTION_TYPE_SPLIT.into()),
            (
                enc_info_key::KEY_ACCESS,
                Value::Array(vec![map(valid_key_access_map())]),
            ),
            (enc_info_key::METHOD, map(valid_method_map())),
            (
                enc_info_key::INTEGRITY_INFORMATION,
                map(valid_integrity_map()),
            ),
            (enc_info_key::POLICY, Value::Bytes(SAMPLE_POLICY.to_vec())),
        ]
    }

    fn valid_payload_map() -> Vec<(u64, Value)> {
        vec![
            (payload_key::TYPE, enums::PAYLOAD_TYPE_INLINE.into()),
            (payload_key::PROTOCOL, enums::PAYLOAD_PROTOCOL_BINARY.into()),
            (payload_key::IS_ENCRYPTED, Value::Bool(true)),
            (payload_key::VALUE, Value::Bytes(vec![0x9C; 26])),
        ]
    }

    fn valid_doc_map() -> Vec<(u64, Value)> {
        vec![
            (key::TDF, Value::Text("cbor".to_string())),
            (
                key::VERSION,
                Value::Array(vec![1u64.into(), 0u64.into(), 0u64.into()]),
            ),
            (
                key::MANIFEST,
                map(vec![(
                    manifest_key::ENCRYPTION_INFORMATION,
                    map(valid_enc_info_map()),
                )]),
            ),
            (key::PAYLOAD, map(valid_payload_map())),
        ]
    }

    fn sample_container() -> TdfCbor {
        StrictTdfCbor::from_bytes(&encode_tagged(&map(valid_doc_map())))
            .unwrap()
            .into_container()
    }

    #[test]
    fn strict_accepts_tagged_and_untagged_and_exposes_raw_policy() {
        let doc = map(valid_doc_map());

        // With self-describe tag 55799
        let strict_tagged = TdfCbor::from_bytes_strict(&encode_tagged(&doc)).unwrap();
        assert_eq!(strict_tagged.container.tdf, "cbor");
        assert_eq!(strict_tagged.container.version, [1, 0, 0]);
        assert_eq!(strict_tagged.raw_policy(), SAMPLE_POLICY);
        assert_eq!(strict_tagged.ciphertext(), &[0x9C; 26]);
        assert!(strict_tagged.payload().is_encrypted);
        assert_eq!(strict_tagged.payload().payload_type, "inline");
        assert_eq!(strict_tagged.payload().protocol, "binary");
        assert_eq!(
            strict_tagged.container.policy_bytes().unwrap(),
            SAMPLE_POLICY
        );

        // Bare map without self-describe tag (per draft-00 §3.2)
        let strict_bare = StrictTdfCbor::from_bytes(&encode_cbor(&doc)).unwrap();
        assert_eq!(strict_bare.raw_policy(), SAMPLE_POLICY);
        assert_eq!(strict_bare.ciphertext(), &[0x9C; 26]);

        // Round-trip through to_bytes()
        let encoded = strict_tagged.into_container().to_bytes().unwrap();
        assert!(is_tdf_cbor(&encoded));
        let reparsed = TdfCbor::from_bytes_strict(&encoded).unwrap();
        assert_eq!(reparsed.raw_policy(), SAMPLE_POLICY);
        assert_eq!(reparsed.ciphertext(), &[0x9C; 26]);
    }

    #[test]
    fn raw_policy_preserves_exact_wire_bytes() {
        let exact_bytes =
            b"  { \"uuid\" : \"1\" , \"body\" : { \"dataAttributes\": [], \"dissem\": [] } }\n";
        let mut enc = valid_enc_info_map();
        for (k, v) in &mut enc {
            if *k == enc_info_key::POLICY {
                *v = Value::Bytes(exact_bytes.to_vec());
            }
        }
        let mut doc = valid_doc_map();
        for (k, v) in &mut doc {
            if *k == key::MANIFEST {
                *v = map(vec![(
                    manifest_key::ENCRYPTION_INFORMATION,
                    map(enc.clone()),
                )]);
            }
        }

        let strict = StrictTdfCbor::from_bytes(&encode_cbor(&map(doc))).unwrap();
        assert_eq!(strict.raw_policy(), exact_bytes);
    }

    #[test]
    fn key_access_type_enum_covers_mlkem_and_refuses_unknown_types() {
        let container = sample_container();
        let mut ka = container.manifest.encryption_information.key_access[0].clone();

        // mlkem-wrapped is enum 2 and decodes back to the same string in both modes.
        ka.access_type = "mlkem-wrapped".to_string();
        let encoded = encode_key_access_to_cbor(&ka).unwrap();
        let Value::Map(entries) = &encoded else {
            panic!("key access is a map");
        };
        let type_value = entries
            .iter()
            .find(|(k, _)| *k == Value::Integer(key_access_key::TYPE.into()))
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(
            type_value,
            Value::Integer(enums::KEY_ACCESS_TYPE_MLKEM_WRAPPED.into())
        );
        assert_eq!(
            decode_key_access_compat(encoded.clone())
                .unwrap()
                .access_type,
            "mlkem-wrapped"
        );
        assert_eq!(
            decode_key_access_strict(encoded.clone())
                .unwrap()
                .access_type,
            "mlkem-wrapped"
        );

        // Unknown access_type is an encode error, not a silent 0 ("wrapped").
        ka.access_type = "hybrid-wrapped".to_string();
        assert!(encode_key_access_to_cbor(&ka).is_err());

        // Unknown enum value is a decode error in both modes.
        let Value::Map(mut entries) = encoded else {
            unreachable!()
        };
        for (k, v) in &mut entries {
            if *k == Value::Integer(key_access_key::TYPE.into()) {
                *v = Value::Integer(7.into());
            }
        }
        assert!(decode_key_access_compat(Value::Map(entries.clone())).is_err());
        assert_eq!(
            decode_key_access_strict(Value::Map(entries)).unwrap_err(),
            TdfCborError::UnknownEnum {
                field: "keyAccess.type",
                value: 7,
            }
        );
    }

    #[test]
    fn strict_rejects_trailing_bytes() {
        let mut bytes = encode_tagged(&map(valid_doc_map()));
        bytes.extend_from_slice(&[0x00, 0x01, 0x02]);
        assert_eq!(
            StrictTdfCbor::from_bytes(&bytes).unwrap_err(),
            TdfCborError::TrailingBytes(3)
        );
    }

    #[test]
    fn strict_rejects_unexpected_and_nested_tags() {
        // Non-55799 tag
        let bad_tag = Value::Tag(1, Box::new(map(valid_doc_map())));
        assert!(matches!(
            StrictTdfCbor::from_bytes(&encode_cbor(&bad_tag)),
            Err(TdfCborError::DecodingError(_))
        ));

        // Double self-describe tag
        let double_tag = Value::Tag(
            SELF_DESCRIBED_CBOR_TAG,
            Box::new(Value::Tag(
                SELF_DESCRIBED_CBOR_TAG,
                Box::new(map(valid_doc_map())),
            )),
        );
        assert!(matches!(
            StrictTdfCbor::from_bytes(&encode_cbor(&double_tag)),
            Err(TdfCborError::DecodingError(_))
        ));
    }

    #[test]
    fn strict_rejects_duplicate_keys_in_every_map() {
        // Root duplicate
        let mut doc = valid_doc_map();
        doc.push((key::TDF, Value::Text("cbor".to_string())));
        assert_eq!(
            StrictTdfCbor::from_bytes(&encode_cbor(&map(doc))).unwrap_err(),
            TdfCborError::DuplicateKey {
                context: "tdf-cbor",
                key: key::TDF,
            }
        );

        // Duplicate unknown key at root
        let mut doc = valid_doc_map();
        doc.push((99, Value::Integer(1.into())));
        doc.push((99, Value::Integer(2.into())));
        assert_eq!(
            StrictTdfCbor::from_bytes(&encode_cbor(&map(doc))).unwrap_err(),
            TdfCborError::DuplicateKey {
                context: "tdf-cbor",
                key: 99,
            }
        );

        // EncryptionInformation duplicate policy key
        let mut enc = valid_enc_info_map();
        enc.push((enc_info_key::POLICY, Value::Bytes(b"{}".to_vec())));
        let mut doc = valid_doc_map();
        for (k, v) in &mut doc {
            if *k == key::MANIFEST {
                *v = map(vec![(
                    manifest_key::ENCRYPTION_INFORMATION,
                    map(enc.clone()),
                )]);
            }
        }
        assert_eq!(
            StrictTdfCbor::from_bytes(&encode_cbor(&map(doc))).unwrap_err(),
            TdfCborError::DuplicateKey {
                context: "encryptionInformation",
                key: enc_info_key::POLICY,
            }
        );

        // Payload duplicate value key
        let mut payload = valid_payload_map();
        payload.push((payload_key::VALUE, Value::Bytes(vec![0x00])));
        let mut doc = valid_doc_map();
        for (k, v) in &mut doc {
            if *k == key::PAYLOAD {
                *v = map(payload.clone());
            }
        }
        assert_eq!(
            StrictTdfCbor::from_bytes(&encode_cbor(&map(doc))).unwrap_err(),
            TdfCborError::DuplicateKey {
                context: "payload",
                key: payload_key::VALUE,
            }
        );
    }

    #[test]
    fn strict_rejects_legacy_string_keys_and_json_manifest() {
        // Legacy JSON-string manifest
        let mut doc = valid_doc_map();
        for (k, v) in &mut doc {
            if *k == key::MANIFEST {
                *v = Value::Text("{}".to_string());
            }
        }
        assert!(matches!(
            StrictTdfCbor::from_bytes(&encode_cbor(&map(doc))),
            Err(TdfCborError::DecodingError(_))
        ));

        // Legacy string payload keys
        let mut doc = valid_doc_map();
        for (k, v) in &mut doc {
            if *k == key::PAYLOAD {
                *v = Value::Map(vec![
                    (Value::Text("type".into()), Value::Text("inline".into())),
                    (Value::Text("protocol".into()), Value::Text("binary".into())),
                    (Value::Text("isEncrypted".into()), Value::Bool(true)),
                    (Value::Text("value".into()), Value::Bytes(vec![1, 2, 3])),
                ]);
            }
        }
        assert!(matches!(
            StrictTdfCbor::from_bytes(&encode_cbor(&map(doc))),
            Err(TdfCborError::DecodingError(_))
        ));
    }

    #[test]
    fn strict_rejects_unknown_enums() {
        // payload.type = 99
        let mut payload = valid_payload_map();
        payload[0].1 = 99u64.into();
        assert_eq!(
            decode_payload_strict(map(payload)).unwrap_err(),
            TdfCborError::UnknownEnum {
                field: "payload.type",
                value: 99,
            }
        );

        // payload.protocol = 99
        let mut payload = valid_payload_map();
        payload[1].1 = 99u64.into();
        assert_eq!(
            decode_payload_strict(map(payload)).unwrap_err(),
            TdfCborError::UnknownEnum {
                field: "payload.protocol",
                value: 99,
            }
        );

        // encryptionInformation.type = 1
        let mut enc = valid_enc_info_map();
        enc[0].1 = 1u64.into();
        assert_eq!(
            decode_encryption_info_strict(map(enc)).unwrap_err(),
            TdfCborError::UnknownEnum {
                field: "encryptionInformation.type",
                value: 1,
            }
        );

        // keyAccess.protocol = 2
        let mut ka = valid_key_access_map();
        ka[2].1 = 2u64.into();
        assert_eq!(
            decode_key_access_strict(map(ka)).unwrap_err(),
            TdfCborError::UnknownEnum {
                field: "keyAccess.protocol",
                value: 2,
            }
        );

        // policyBinding.alg = 8
        assert_eq!(
            decode_policy_binding_strict(map(vec![
                (policy_binding_key::ALG, 8u64.into()),
                (policy_binding_key::HASH, Value::Bytes(vec![0; 32])),
            ]))
            .unwrap_err(),
            TdfCborError::UnknownEnum {
                field: "policyBinding.alg",
                value: 8,
            }
        );

        // method.algorithm = 1
        let mut method = valid_method_map();
        method[0].1 = 1u64.into();
        assert_eq!(
            decode_method_strict(map(method)).unwrap_err(),
            TdfCborError::UnknownEnum {
                field: "method.algorithm",
                value: 1,
            }
        );

        // integrityInformation.segmentHashAlg = 0 (HS256 is not a segment hash alg; only GMAC=3, SHA256=4)
        let mut integrity = valid_integrity_map();
        integrity[1].1 = enums::HASH_ALG_HS256.into();
        assert_eq!(
            decode_integrity_strict(map(integrity)).unwrap_err(),
            TdfCborError::UnknownEnum {
                field: "integrityInformation.segmentHashAlg",
                value: enums::HASH_ALG_HS256,
            }
        );

        // rootSignature.alg = 42
        assert_eq!(
            decode_root_signature_strict(map(vec![
                (root_sig_key::ALG, 42u64.into()),
                (root_sig_key::SIG, Value::Bytes(vec![0; 32])),
            ]))
            .unwrap_err(),
            TdfCborError::UnknownEnum {
                field: "rootSignature.alg",
                value: 42,
            }
        );
    }

    #[test]
    fn strict_rejects_missing_required_fields() {
        // Missing root fields
        for drop_key in [key::TDF, key::VERSION, key::MANIFEST, key::PAYLOAD] {
            let doc: Vec<_> = valid_doc_map()
                .into_iter()
                .filter(|(k, _)| *k != drop_key)
                .collect();
            assert!(
                matches!(
                    StrictTdfCbor::from_bytes(&encode_cbor(&map(doc))),
                    Err(TdfCborError::MissingField(_))
                ),
                "expected MissingField when dropping root key {drop_key}"
            );
        }

        // Missing encryptionInformation fields
        for drop_key in [
            enc_info_key::TYPE,
            enc_info_key::KEY_ACCESS,
            enc_info_key::METHOD,
            enc_info_key::INTEGRITY_INFORMATION,
            enc_info_key::POLICY,
        ] {
            let enc: Vec<_> = valid_enc_info_map()
                .into_iter()
                .filter(|(k, _)| *k != drop_key)
                .collect();
            assert!(
                matches!(
                    decode_encryption_info_strict(map(enc)),
                    Err(TdfCborError::MissingField(_))
                ),
                "expected MissingField when dropping enc_info key {drop_key}"
            );
        }

        // Empty keyAccess array
        let mut enc = valid_enc_info_map();
        enc[1].1 = Value::Array(vec![]);
        assert!(matches!(
            decode_encryption_info_strict(map(enc)),
            Err(TdfCborError::DecodingError(_))
        ));

        // Missing keyAccess fields
        for drop_key in [
            key_access_key::TYPE,
            key_access_key::URL,
            key_access_key::PROTOCOL,
            key_access_key::WRAPPED_KEY,
            key_access_key::POLICY_BINDING,
        ] {
            let ka: Vec<_> = valid_key_access_map()
                .into_iter()
                .filter(|(k, _)| *k != drop_key)
                .collect();
            assert!(
                matches!(
                    decode_key_access_strict(map(ka)),
                    Err(TdfCborError::MissingField(_))
                ),
                "expected MissingField when dropping keyAccess key {drop_key}"
            );
        }

        // Missing policyBinding fields
        assert!(matches!(
            decode_policy_binding_strict(map(vec![(
                policy_binding_key::HASH,
                Value::Bytes(vec![0; 32])
            )])),
            Err(TdfCborError::MissingField(_))
        ));
        assert!(matches!(
            decode_policy_binding_strict(map(vec![(
                policy_binding_key::ALG,
                enums::HASH_ALG_HS256.into()
            )])),
            Err(TdfCborError::MissingField(_))
        ));

        // Missing method fields
        assert!(matches!(
            decode_method_strict(map(vec![(method_key::IV, Value::Bytes(vec![0; 12]))])),
            Err(TdfCborError::MissingField(_))
        ));
        assert!(matches!(
            decode_method_strict(map(vec![(
                method_key::ALGORITHM,
                enums::SYMMETRIC_ALG_AES_256_GCM.into()
            )])),
            Err(TdfCborError::MissingField(_))
        ));

        // Missing integrityInformation fields
        assert!(matches!(
            decode_integrity_strict(map(vec![(
                integrity_key::SEGMENT_HASH_ALG,
                enums::HASH_ALG_GMAC.into()
            )])),
            Err(TdfCborError::MissingField(_))
        ));
        assert!(matches!(
            decode_integrity_strict(map(vec![(
                integrity_key::ROOT_SIGNATURE,
                map(vec![
                    (root_sig_key::ALG, enums::HASH_ALG_HS256.into()),
                    (root_sig_key::SIG, Value::Bytes(vec![0; 32])),
                ])
            )])),
            Err(TdfCborError::MissingField(_))
        ));

        // Missing rootSignature fields
        assert!(matches!(
            decode_root_signature_strict(map(vec![(root_sig_key::SIG, Value::Bytes(vec![0; 32]))])),
            Err(TdfCborError::MissingField(_))
        ));
        assert!(matches!(
            decode_root_signature_strict(map(vec![(
                root_sig_key::ALG,
                enums::HASH_ALG_HS256.into()
            )])),
            Err(TdfCborError::MissingField(_))
        ));

        // Missing segment.hash
        assert!(matches!(
            decode_segment_strict(map(vec![(segment_key::SEGMENT_SIZE, 10u64.into())])),
            Err(TdfCborError::MissingField(_))
        ));

        // Missing payload fields (including isEncrypted and value — must NOT default)
        for drop_key in [
            payload_key::TYPE,
            payload_key::PROTOCOL,
            payload_key::IS_ENCRYPTED,
            payload_key::VALUE,
        ] {
            let payload: Vec<_> = valid_payload_map()
                .into_iter()
                .filter(|(k, _)| *k != drop_key)
                .collect();
            assert!(
                matches!(
                    decode_payload_strict(map(payload)),
                    Err(TdfCborError::MissingField(_))
                ),
                "expected MissingField when dropping payload key {drop_key}"
            );
        }
    }

    #[test]
    fn strict_rejects_wrong_types_and_mismatched_payload_length() {
        // Optional payload.length matches value.len()
        let mut payload = valid_payload_map();
        payload.push((payload_key::LENGTH, 26u64.into()));
        assert!(decode_payload_strict(map(payload)).is_ok());

        // Optional payload.length mismatches value.len()
        let mut payload = valid_payload_map();
        payload.push((payload_key::LENGTH, 99u64.into()));
        assert!(matches!(
            decode_payload_strict(map(payload)),
            Err(TdfCborError::DecodingError(_))
        ));

        // Wrong type on optional created field
        let mut doc = valid_doc_map();
        doc.push((key::CREATED, Value::Text("not-a-timestamp".into())));
        assert!(matches!(
            StrictTdfCbor::from_bytes(&encode_cbor(&map(doc))),
            Err(TdfCborError::DecodingError(_))
        ));

        // isEncrypted = false is preserved (not overwritten with true)
        let mut payload = valid_payload_map();
        payload[2].1 = Value::Bool(false);
        let decoded = decode_payload_strict(map(payload)).unwrap();
        assert!(!decoded.is_encrypted);
    }
}
