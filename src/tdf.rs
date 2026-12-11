//! High-level TDF API for simplified encryption and decryption
//!
//! This module provides a clean, fluent API for common TDF operations.

use crate::archive::{TdfArchiveBuilder, TdfArchiveMemoryBuilder, TdfError};
use crate::manifest::{IntegrityInformationExt, KeyAccessExt, TdfManifest};
use crate::policy::Policy;
use crate::policy_validation::{
    PolicyValidator, StandardPolicyValidator, error_messages, policy_json_for_tdf,
};
use opentdf_crypto::TdfEncryption;
use std::path::Path;
use std::sync::Arc;

#[cfg(feature = "kas-client")]
use crate::archive::{DEFAULT_MAX_PAYLOAD_SIZE, TdfArchive};

#[cfg(feature = "kas-client")]
use crate::kas::KasClient;

/// High-level TDF operations
///
/// # Examples
///
/// ```no_run
/// use opentdf::Tdf;
/// # use opentdf::Policy;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let policy = Policy::new("uuid".to_string(), vec![], vec![]);
///
/// // Encrypt data
/// Tdf::encrypt(b"Sensitive data")
///     .kas_url("https://kas.example.com")
///     .policy(policy)
///     .to_file("output.tdf")?;
/// # Ok(())
/// # }
/// ```
pub struct Tdf;

impl Tdf {
    /// Encrypt data to TDF format
    ///
    /// Returns a builder that allows setting KAS URL, policy, and output options.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use opentdf::{Tdf, Policy};
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let policy = Policy::new("uuid".to_string(), vec![], vec![]);
    /// let encrypted = Tdf::encrypt(b"Sensitive data")
    ///     .kas_url("https://kas.example.com")
    ///     .policy(policy)
    ///     .to_bytes()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn encrypt(data: impl Into<Vec<u8>>) -> TdfEncryptBuilder {
        TdfEncryptBuilder::new(data.into())
    }

    /// Encrypt a file to TDF format
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use opentdf::{Tdf, Policy};
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let policy = Policy::new("uuid".to_string(), vec![], vec![]);
    /// Tdf::encrypt_file("input.txt", "output.tdf")
    ///     .kas_url("https://kas.example.com")
    ///     .policy(policy)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn encrypt_file(
        input: impl AsRef<Path>,
        output: impl AsRef<Path>,
    ) -> TdfEncryptFileBuilder {
        TdfEncryptFileBuilder::new(input.as_ref().to_path_buf(), output.as_ref().to_path_buf())
    }

    /// Decrypt TDF data using a builder pattern
    ///
    /// Returns a builder that allows setting KAS client and output options.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use opentdf::{Tdf, kas::KasClient};
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = opentdf::kas_discovery::OpentdfConfiguration::for_kas_connect(
    ///     "https://kas.example.com",
    /// );
    /// let kas_client = KasClient::new(&config, "token")?;
    /// let tdf_data = std::fs::read("encrypted.tdf")?;
    /// let plaintext = Tdf::decrypt(tdf_data)
    ///     .kas_client(kas_client)
    ///     .to_bytes()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "kas-client")]
    pub fn decrypt(data: impl Into<Vec<u8>>) -> TdfDecryptBuilder {
        TdfDecryptBuilder::new(data.into())
    }

    /// Decrypt a TDF file using a builder pattern
    ///
    /// Returns a builder that allows setting KAS client and output options.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use opentdf::{Tdf, kas::KasClient};
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = opentdf::kas_discovery::OpentdfConfiguration::for_kas_connect(
    ///     "https://kas.example.com",
    /// );
    /// let kas_client = KasClient::new(&config, "token")?;
    /// let plaintext = Tdf::decrypt_file("encrypted.tdf")
    ///     .kas_client(kas_client)
    ///     .to_bytes()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "kas-client")]
    pub fn decrypt_file(path: impl AsRef<Path>) -> TdfDecryptFileBuilder {
        TdfDecryptFileBuilder::new(path.as_ref().to_path_buf())
    }
}

/// Builder for encrypting data to TDF format
pub struct TdfEncryptBuilder {
    data: Vec<u8>,
    kas_url: Option<String>,
    #[cfg(feature = "kas-client")]
    kas_public_key_pem: Option<String>,
    kas_key_id: Option<String>,
    policy: Option<Policy>,
    policy_validator: Arc<dyn PolicyValidator>,
    mime_type: Option<String>,
    segment_size: usize,
}

impl TdfEncryptBuilder {
    pub(crate) fn new(data: Vec<u8>) -> Self {
        const DEFAULT_SEGMENT_SIZE: usize = 2 * 1024 * 1024; // 2MB
        Self {
            data,
            kas_url: None,
            #[cfg(feature = "kas-client")]
            kas_public_key_pem: None,
            kas_key_id: None,
            policy: None,
            policy_validator: Arc::new(StandardPolicyValidator),
            mime_type: None,
            segment_size: DEFAULT_SEGMENT_SIZE,
        }
    }

    /// Set the KAS URL for key access
    #[must_use]
    pub fn kas_url(mut self, url: impl Into<String>) -> Self {
        self.kas_url = Some(url.into());
        self
    }

    /// Set the KAS public key PEM used to wrap the payload key into
    /// `manifest.encryptionInformation.keyAccess[0].wrappedKey`.
    ///
    /// The key's SubjectPublicKeyInfo picks the wrap:
    /// - ML-KEM-1024 (`id-alg-ml-kem-1024`): the OpenTDF platform's
    ///   `mlkem-wrapped` direct wrap (FIPS 203 + AES-256-GCM), the CNSA 2.0 path
    ///   for new content.
    /// - RSA: legacy `wrapped` (RSA-OAEP SHA-1).
    ///
    /// ML-KEM-768 keys are refused: they are read-only under CNSA 2.0.
    ///
    /// If omitted, `wrappedKey` is left empty (suitable only for offline/test workflows
    /// that supply the payload key directly).
    #[cfg(feature = "kas-client")]
    #[must_use]
    pub fn kas_public_key(mut self, pem: impl Into<String>) -> Self {
        self.kas_public_key_pem = Some(pem.into());
        self
    }

    /// Set the KAS key identifier (`kid`) written into the key access object,
    /// so the KAS can find the private key for the wrap. Required with an
    /// ML-KEM KAS key: set it to the KAS's `kid` for that key.
    #[must_use]
    pub fn kas_key_id(mut self, kid: impl Into<String>) -> Self {
        self.kas_key_id = Some(kid.into());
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

    /// Set the MIME type for the encrypted data
    #[must_use]
    pub fn mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = Some(mime_type.into());
        self
    }

    /// Set the segment size for encryption (default: 2MB)
    #[must_use]
    pub fn segment_size(mut self, size: usize) -> Self {
        self.segment_size = size;
        self
    }

    /// Build and return encrypted TDF as bytes
    pub fn to_bytes(self) -> Result<Vec<u8>, TdfError> {
        let (manifest, segments, _encryption) = self.prepare_tdf()?;

        // Use in-memory builder
        let mut builder = TdfArchiveMemoryBuilder::new();
        builder.add_entry_with_segments(&manifest, &segments, 0)?;
        builder.finish()
    }

    /// Build and write encrypted TDF to file
    pub fn to_file(self, path: impl AsRef<Path>) -> Result<(), TdfError> {
        let (manifest, segments, _encryption) = self.prepare_tdf()?;

        // Use file-based builder
        let mut builder = TdfArchiveBuilder::new(path.as_ref())?;
        builder.add_entry_with_segments(&manifest, &segments, 0)?;
        builder.finish()?;
        Ok(())
    }

    /// Prepare TDF components (manifest, segments, encryption)
    ///
    /// This shared method is used by both to_bytes() and to_file()
    fn prepare_tdf(self) -> Result<(TdfManifest, Vec<Vec<u8>>, TdfEncryption), TdfError> {
        // Validate required fields
        let kas_url = self
            .kas_url
            .ok_or_else(|| TdfError::MissingRequiredField { field: "kas_url" })?;

        // Create encryption
        let tdf_encryption = TdfEncryption::new().map_err(|e| TdfError::CryptoError {
            algorithm: "AES-256-GCM".to_string(),
            reason: "Encryption setup failed".to_string(),
            source: Some(Box::new(e)),
        })?;

        // Encrypt with segments
        let segmented = tdf_encryption
            .encrypt_with_segments(&self.data, self.segment_size)
            .map_err(|e| TdfError::CryptoError {
                algorithm: "AES-256-GCM".to_string(),
                reason: "Encryption failed".to_string(),
                source: Some(Box::new(e)),
            })?;

        // Build manifest
        let mut manifest = TdfManifest::new("0.payload".to_string(), kas_url);
        manifest.encryption_information.method.algorithm = "AES-256-GCM".to_string();
        manifest.encryption_information.method.iv = String::new(); // Segments have their own IVs

        manifest.encryption_information.key_access[0].kid = self.kas_key_id;

        // Wrap payload key with KAS public key if provided
        #[cfg(feature = "kas-client")]
        if let Some(ref kas_pem) = self.kas_public_key_pem {
            let key_access = &mut manifest.encryption_information.key_access[0];
            if opentdf_crypto::names_mlkem_algorithm_pem(kas_pem) {
                key_access.wrapped_key =
                    opentdf_crypto::wrap_key_with_mlkem(kas_pem, tdf_encryption.payload_key())
                        .map_err(|e| TdfError::CryptoError {
                            algorithm: "ML-KEM".to_string(),
                            reason: format!(
                                "Failed to wrap payload key with KAS public key: {}",
                                e
                            ),
                            source: Some(Box::new(e)),
                        })?;
                // A KAS refuses an `mlkem-wrapped` object that names no key.
                if key_access.kid.as_deref().is_none_or(str::is_empty) {
                    return Err(TdfError::MissingRequiredField {
                        field: "kas_key_id",
                    });
                }
                key_access.access_type =
                    opentdf_protocol::key_access_type::MLKEM_WRAPPED.to_string();
            } else {
                key_access.wrapped_key =
                    opentdf_crypto::wrap_key_with_rsa_oaep(tdf_encryption.payload_key(), kas_pem)
                        .map_err(|e| TdfError::CryptoError {
                        algorithm: "RSA-OAEP".to_string(),
                        reason: format!("Failed to wrap payload key with KAS public key: {}", e),
                        source: Some(Box::new(e)),
                    })?;
            }
        }

        if let Some(mime_type) = self.mime_type {
            manifest.payload.mime_type = Some(mime_type);
        }

        // Set policy if provided
        if let Some(policy) = self.policy {
            // Serialize once, check, then store and bind exactly those bytes
            let policy_json =
                policy_json_for_tdf(&policy, &*self.policy_validator).map_err(|e| {
                    TdfError::PolicyValidationFailed {
                        policy_id: policy.uuid.clone(),
                        errors: error_messages(&e),
                    }
                })?;
            manifest.set_policy_raw(&policy_json);

            manifest.encryption_information.key_access[0]
                .generate_policy_binding_raw(&policy_json, tdf_encryption.payload_key())
                .map_err(|e| TdfError::PolicyValidationFailed {
                    policy_id: policy.uuid.clone(),
                    errors: vec![format!("Policy binding generation failed: {}", e)],
                })?;
        }

        // Add segment information
        use crate::manifest::Segment;
        for seg_info in &segmented.segment_info {
            manifest
                .encryption_information
                .integrity_information
                .segments
                .push(Segment {
                    hash: seg_info.hash.clone(),
                    segment_size: Some(seg_info.plaintext_size),
                    encrypted_segment_size: Some(seg_info.encrypted_size),
                });
        }

        // Set segment defaults
        if let Some(first_seg) = segmented.segment_info.first() {
            manifest
                .encryption_information
                .integrity_information
                .segment_size_default = first_seg.plaintext_size;
            manifest
                .encryption_information
                .integrity_information
                .encrypted_segment_size_default = first_seg.encrypted_size;
        }

        // Generate root signature
        manifest
            .encryption_information
            .integrity_information
            .generate_root_signature(&segmented.gmac_tags, tdf_encryption.payload_key())
            .map_err(|e| TdfError::CryptoError {
                algorithm: "HMAC-SHA256".to_string(),
                reason: format!("Root signature generation failed: {}", e),
                source: None,
            })?;

        Ok((manifest, segmented.segments, tdf_encryption))
    }
}

/// Builder for encrypting files to TDF format
pub struct TdfEncryptFileBuilder {
    input_path: std::path::PathBuf,
    output_path: std::path::PathBuf,
    kas_url: Option<String>,
    #[cfg(feature = "kas-client")]
    kas_public_key_pem: Option<String>,
    kas_key_id: Option<String>,
    policy: Option<Policy>,
    policy_validator: Arc<dyn PolicyValidator>,
    mime_type: Option<String>,
    segment_size: usize,
}

impl TdfEncryptFileBuilder {
    pub(crate) fn new(input_path: std::path::PathBuf, output_path: std::path::PathBuf) -> Self {
        const DEFAULT_SEGMENT_SIZE: usize = 2 * 1024 * 1024; // 2MB
        Self {
            input_path,
            output_path,
            kas_url: None,
            #[cfg(feature = "kas-client")]
            kas_public_key_pem: None,
            kas_key_id: None,
            policy: None,
            policy_validator: Arc::new(StandardPolicyValidator),
            mime_type: None,
            segment_size: DEFAULT_SEGMENT_SIZE,
        }
    }

    /// Set the KAS URL for key access
    #[must_use]
    pub fn kas_url(mut self, url: impl Into<String>) -> Self {
        self.kas_url = Some(url.into());
        self
    }

    /// Set the KAS public key PEM used to wrap the payload key into
    /// `manifest.encryptionInformation.keyAccess[0].wrappedKey`: ML-KEM-1024
    /// keys give `mlkem-wrapped`, RSA keys legacy `wrapped`. See
    /// [`TdfEncryptBuilder::kas_public_key`].
    ///
    /// If omitted, `wrappedKey` is left empty.
    #[cfg(feature = "kas-client")]
    #[must_use]
    pub fn kas_public_key(mut self, pem: impl Into<String>) -> Self {
        self.kas_public_key_pem = Some(pem.into());
        self
    }

    /// Set the KAS key identifier (`kid`) written into the key access object.
    #[must_use]
    pub fn kas_key_id(mut self, kid: impl Into<String>) -> Self {
        self.kas_key_id = Some(kid.into());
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

    /// Set the MIME type for the encrypted file
    #[must_use]
    pub fn mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = Some(mime_type.into());
        self
    }

    /// Set the segment size for encryption (default: 2MB)
    #[must_use]
    pub fn segment_size(mut self, size: usize) -> Self {
        self.segment_size = size;
        self
    }

    /// Build the encrypted TDF file
    pub fn build(self) -> Result<(), TdfError> {
        let data = std::fs::read(&self.input_path)?;

        let mut builder = TdfEncryptBuilder::new(data);

        if let Some(kas_url) = self.kas_url {
            builder = builder.kas_url(kas_url);
        }

        #[cfg(feature = "kas-client")]
        if let Some(kas_pem) = self.kas_public_key_pem {
            builder = builder.kas_public_key(kas_pem);
        }

        if let Some(kid) = self.kas_key_id {
            builder = builder.kas_key_id(kid);
        }

        if let Some(policy) = self.policy {
            builder = builder.policy(policy);
        }
        builder.policy_validator = self.policy_validator;

        if let Some(mime_type) = self.mime_type {
            builder = builder.mime_type(mime_type);
        }

        builder = builder.segment_size(self.segment_size);

        builder.to_file(self.output_path)
    }
}

/// Builder for decrypting TDF data
///
/// Provides a fluent API for TDF decryption with optional KAS integration.
#[cfg(feature = "kas-client")]
pub struct TdfDecryptBuilder {
    data: Vec<u8>,
    kas_client: Option<KasClient>,
    max_payload_size: u64,
}

#[cfg(feature = "kas-client")]
impl TdfDecryptBuilder {
    pub(crate) fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            kas_client: None,
            max_payload_size: DEFAULT_MAX_PAYLOAD_SIZE,
        }
    }

    /// Set the KAS client for key unwrapping
    #[must_use]
    pub fn kas_client(mut self, client: KasClient) -> Self {
        self.kas_client = Some(client);
        self
    }

    /// Set the largest encrypted payload, in bytes, that will be read into
    /// memory (default: [`DEFAULT_MAX_PAYLOAD_SIZE`]).
    ///
    /// A larger payload fails with [`TdfError::MemberTooLarge`] before any
    /// KAS request is made. See [`TdfArchive::with_max_payload_size`].
    #[must_use]
    pub fn max_payload_size(mut self, limit: u64) -> Self {
        self.max_payload_size = limit;
        self
    }

    /// Decrypt and return plaintext as bytes
    pub async fn to_bytes(self) -> Result<Vec<u8>, TdfError> {
        let kas_client = self
            .kas_client
            .ok_or_else(|| TdfError::MissingRequiredField {
                field: "kas_client",
            })?;

        let cursor = std::io::Cursor::new(self.data);
        let mut archive = TdfArchive::new(cursor)?.with_max_payload_size(self.max_payload_size);
        let entry = archive.by_index()?;
        entry.decrypt_with_kas(&kas_client).await
    }

    /// Decrypt and write plaintext to file
    pub async fn to_file(self, path: impl AsRef<Path>) -> Result<(), TdfError> {
        let plaintext = self.to_bytes().await?;
        std::fs::write(path, plaintext)?;
        Ok(())
    }
}

/// Builder for decrypting TDF files
///
/// Provides a fluent API for file-based TDF decryption with optional KAS integration.
#[cfg(feature = "kas-client")]
pub struct TdfDecryptFileBuilder {
    input_path: std::path::PathBuf,
    kas_client: Option<KasClient>,
    max_payload_size: u64,
}

#[cfg(feature = "kas-client")]
impl TdfDecryptFileBuilder {
    pub(crate) fn new(input_path: std::path::PathBuf) -> Self {
        Self {
            input_path,
            kas_client: None,
            max_payload_size: DEFAULT_MAX_PAYLOAD_SIZE,
        }
    }

    /// Set the KAS client for key unwrapping
    #[must_use]
    pub fn kas_client(mut self, client: KasClient) -> Self {
        self.kas_client = Some(client);
        self
    }

    /// Set the largest encrypted payload, in bytes, that will be read into
    /// memory (default: [`DEFAULT_MAX_PAYLOAD_SIZE`]).
    ///
    /// A larger payload fails with [`TdfError::MemberTooLarge`] before any
    /// KAS request is made. See [`TdfArchive::with_max_payload_size`].
    #[must_use]
    pub fn max_payload_size(mut self, limit: u64) -> Self {
        self.max_payload_size = limit;
        self
    }

    /// Decrypt and return plaintext as bytes
    pub async fn to_bytes(self) -> Result<Vec<u8>, TdfError> {
        let kas_client = self
            .kas_client
            .ok_or_else(|| TdfError::MissingRequiredField {
                field: "kas_client",
            })?;

        let mut archive =
            TdfArchive::open(self.input_path)?.with_max_payload_size(self.max_payload_size);
        let entry = archive.by_index()?;
        entry.decrypt_with_kas(&kas_client).await
    }

    /// Decrypt and write plaintext to file
    pub async fn to_file(self, output_path: impl AsRef<Path>) -> Result<(), TdfError> {
        let plaintext = self.to_bytes().await?;
        std::fs::write(output_path, plaintext)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_encrypt_to_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let data = b"Hello, TDF!";

        let encrypted = Tdf::encrypt(data)
            .kas_url("https://kas.example.com")
            .to_bytes()?;

        assert!(!encrypted.is_empty());
        Ok(())
    }

    #[test]
    fn test_encrypt_to_file() -> Result<(), Box<dyn std::error::Error>> {
        let temp_file = NamedTempFile::new()?;
        let data = b"Hello, TDF!";

        Tdf::encrypt(data)
            .kas_url("https://kas.example.com")
            .to_file(temp_file.path())?;

        assert!(temp_file.path().exists());
        Ok(())
    }

    #[test]
    fn test_encrypt_file() -> Result<(), Box<dyn std::error::Error>> {
        let input_file = NamedTempFile::new()?;
        let output_file = NamedTempFile::new()?;

        std::fs::write(input_file.path(), b"File contents")?;

        Tdf::encrypt_file(input_file.path(), output_file.path())
            .kas_url("https://kas.example.com")
            .build()?;

        assert!(output_file.path().exists());
        Ok(())
    }

    #[test]
    fn test_missing_kas_url_error() {
        let data = b"Hello, TDF!";

        let result = Tdf::encrypt(data).to_bytes();

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.error_code(), "OPENTDF_E_FIELD_REQUIRED");
        assert!(err.to_string().contains("kas_url"));
    }

    #[test]
    fn test_with_policy() -> Result<(), Box<dyn std::error::Error>> {
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec!["user@example.com".to_string()],
        );

        let temp_file = NamedTempFile::new()?;

        Tdf::encrypt(b"Test data")
            .kas_url("https://kas.example.com")
            .policy(policy)
            .mime_type("text/plain")
            .to_file(temp_file.path())?;

        assert!(temp_file.path().exists());
        Ok(())
    }

    /// The default validator refuses this crate's operator conditions, which a
    /// platform KAS cannot read; another validator lets them through.
    #[test]
    fn non_standard_policies_need_another_validator() -> Result<(), Box<dyn std::error::Error>> {
        use crate::policy::{AttributeIdentifier, AttributePolicy, AttributeValue, Operator};

        let conditions = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![AttributePolicy::condition(
                AttributeIdentifier::new("example.com", "level"),
                Operator::MinimumOf,
                AttributeValue::String("secret".into()),
            )],
            vec![],
        );
        let refused = Tdf::encrypt(b"x".to_vec())
            .kas_url("https://kas.example.com")
            .policy(conditions.clone())
            .to_bytes();
        assert!(
            matches!(refused, Err(TdfError::PolicyValidationFailed { .. })),
            "{refused:?}"
        );

        let temp_file = NamedTempFile::new()?;
        Tdf::encrypt(b"x".to_vec())
            .kas_url("https://kas.example.com")
            .policy(conditions)
            .policy_validator(crate::PermissivePolicyValidator)
            .to_file(temp_file.path())?;
        Ok(())
    }

    /// The decrypt builders pass their payload limit to the archive reader,
    /// which refuses an oversized payload before any KAS request is made.
    #[cfg(feature = "kas-client")]
    #[tokio::test]
    async fn decrypt_builders_honour_max_payload_size() -> Result<(), Box<dyn std::error::Error>> {
        fn kas_client() -> KasClient {
            let config = crate::kas_discovery::OpentdfConfiguration::for_kas_connect(
                "https://kas.example.com",
            );
            match KasClient::new(&config, "token") {
                Ok(client) => client,
                Err(e) => panic!("KAS client: {e}"),
            }
        }

        let encrypted = Tdf::encrypt(b"more than eight bytes of payload")
            .kas_url("https://kas.example.com")
            .to_bytes()?;

        let err = Tdf::decrypt(encrypted.clone())
            .kas_client(kas_client())
            .max_payload_size(8)
            .to_bytes()
            .await
            .expect_err("payload is over the limit");
        assert!(
            matches!(&err, TdfError::MemberTooLarge { limit: 8, .. }),
            "{err:?}"
        );

        let temp_file = NamedTempFile::new()?;
        std::fs::write(temp_file.path(), &encrypted)?;
        let err = Tdf::decrypt_file(temp_file.path())
            .kas_client(kas_client())
            .max_payload_size(8)
            .to_bytes()
            .await
            .expect_err("payload is over the limit");
        assert!(
            matches!(&err, TdfError::MemberTooLarge { limit: 8, .. }),
            "{err:?}"
        );
        Ok(())
    }
}
