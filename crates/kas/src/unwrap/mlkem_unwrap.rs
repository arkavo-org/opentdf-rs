//! ML-KEM (Standard TDF `mlkem-wrapped`) unwrap and rewrap for a KAS
//!
//! Wire format: the OpenTDF platform's direct ML-KEM key wrap (TDF-JSON
//! draft-01 §3.3.2, `opentdf/platform` ADR 2026-06-16). The key access
//! object's `wrappedKey` is the DER `MLKEMWrappedKey` envelope; the ML-KEM
//! shared secret keys AES-256-GCM directly, with no KDF.
//!
//! Two ways to hold the KAS private key:
//! - In process: [`KasMlKemKeypair`] with [`mlkem_unwrap`].
//! - In an HSM or a cloud KMS (for example AWS KMS `ML_KEM_1024` keys and the
//!   `Decapsulate` API): [`mlkem_unwrap_with_decapsulate`] parses the
//!   envelope, hands the ML-KEM ciphertext to the caller's decapsulate
//!   function and opens the DEK with the shared secret it returns. The
//!   private key never enters this process.
//!
//! For the rewrap response, [`mlkem_rewrap_for_client`] wraps the DEK to an
//! ML-KEM `clientPublicKey` as another `mlkem-wrapped` envelope, which the
//! KAS returns as `entityWrappedKey` with an empty `sessionPublicKey`
//! (TDF-JSON draft-01 §3.4).

use crate::error::KasServerError;
use crate::policy_binding::verify_standard_policy_binding;
use opentdf_crypto::kem::KeyEncapsulation;
use opentdf_crypto::{
    KemError, MlKemEnvelope, MlKemLevel, MlKemWrapper, mlkem_public_key_from_pem,
    mlkem_public_key_to_pem, open_dek_with_shared_secret,
};
use zeroize::Zeroizing;

pub use opentdf_crypto::is_mlkem_public_key_pem;

fn kem_err(e: KemError) -> KasServerError {
    match e {
        KemError::InvalidKey(m) => KasServerError::InvalidPrivateKey(m),
        KemError::EncodingError(m) | KemError::UnsupportedAlgorithm(m) => {
            KasServerError::InvalidPublicKey(m)
        }
        other => KasServerError::AesGcmError(other.to_string()),
    }
}

/// An in-process ML-KEM KAS keypair.
pub struct KasMlKemKeypair {
    level: MlKemLevel,
    private_key: Zeroizing<Vec<u8>>,
    public_key: Vec<u8>,
    public_key_pem: String,
}

impl KasMlKemKeypair {
    /// Generate a new keypair. Use [`MlKemLevel::Kem1024`] for new keys
    /// (CNSA 2.0).
    pub fn generate(level: MlKemLevel) -> Result<Self, KasServerError> {
        let (public_key, private_key) = MlKemWrapper::new(level)
            .generate_keypair()
            .map_err(kem_err)?;
        Self::from_parts(level, private_key, public_key)
    }

    /// Load from a FIPS 203 expanded decapsulation key (3,168 bytes for
    /// ML-KEM-1024).
    pub fn from_private_key_bytes(level: MlKemLevel, bytes: &[u8]) -> Result<Self, KasServerError> {
        let public_key = MlKemWrapper::new(level)
            .public_key_from_private(bytes)
            .map_err(kem_err)?;
        Self::from_parts(level, Zeroizing::new(bytes.to_vec()), public_key)
    }

    fn from_parts(
        level: MlKemLevel,
        private_key: Zeroizing<Vec<u8>>,
        public_key: Vec<u8>,
    ) -> Result<Self, KasServerError> {
        let public_key_pem = mlkem_public_key_to_pem(level, &public_key).map_err(kem_err)?;
        Ok(Self {
            level,
            private_key,
            public_key,
            public_key_pem,
        })
    }

    /// The ML-KEM parameter set.
    pub fn level(&self) -> MlKemLevel {
        self.level
    }

    /// The expanded decapsulation key.
    pub fn private_key_bytes(&self) -> &[u8] {
        &self.private_key
    }

    /// The raw encapsulation key.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    /// The public key as SubjectPublicKeyInfo PEM, for the KAS public key
    /// endpoint.
    pub fn public_key_pem(&self) -> &str {
        &self.public_key_pem
    }

    /// The OpenTDF key type string (`mlkem:1024` or `mlkem:768`).
    pub fn key_type(&self) -> &'static str {
        self.level.key_type().unwrap_or("mlkem")
    }
}

/// Unwrap the DEK from an `mlkem-wrapped` key access object's decoded
/// `wrappedKey` with an in-process keypair.
pub fn mlkem_unwrap(
    wrapped_key_der: &[u8],
    keypair: &KasMlKemKeypair,
) -> Result<Zeroizing<Vec<u8>>, KasServerError> {
    mlkem_unwrap_with_decapsulate(wrapped_key_der, keypair.level, |ciphertext| {
        MlKemWrapper::new(keypair.level)
            .decapsulate(ciphertext, &keypair.private_key)
            .map_err(kem_err)
    })
}

/// Unwrap the DEK from an `mlkem-wrapped` key access object's decoded
/// `wrappedKey` with a caller-supplied decapsulate step.
///
/// `decapsulate` gets the ML-KEM ciphertext (checked to be the right length
/// for `level`) and returns the 32-byte shared secret, for example from AWS
/// KMS `Decapsulate` on an `ML_KEM_1024` key.
pub fn mlkem_unwrap_with_decapsulate<F>(
    wrapped_key_der: &[u8],
    level: MlKemLevel,
    decapsulate: F,
) -> Result<Zeroizing<Vec<u8>>, KasServerError>
where
    F: FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>, KasServerError>,
{
    let env = MlKemEnvelope::from_der_for_level(wrapped_key_der, level)
        .map_err(|e| KasServerError::InvalidHeader(format!("invalid mlkem-wrapped key: {e}")))?;
    let shared_secret = decapsulate(&env.ciphertext)?;
    open_dek_with_shared_secret(&shared_secret, &env.encrypted_dek)
        .map_err(|e| KasServerError::AesGcmError(e.to_string()))
}

/// Unwrap with a caller-supplied decapsulate step and verify the Standard TDF
/// policy binding (`HMAC-SHA256(dek, base64_policy)`) in constant time.
pub fn mlkem_unwrap_with_policy_binding<F>(
    wrapped_key_der: &[u8],
    level: MlKemLevel,
    decapsulate: F,
    base64_policy: &str,
    policy_binding_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, KasServerError>
where
    F: FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>, KasServerError>,
{
    let dek = mlkem_unwrap_with_decapsulate(wrapped_key_der, level, decapsulate)?;
    verify_standard_policy_binding(&dek, base64_policy, policy_binding_b64)?;
    Ok(dek)
}

/// Wrap a DEK to a client's ML-KEM session key (`clientPublicKey` PEM) for
/// the rewrap response.
///
/// Returns the DER `MLKEMWrappedKey` envelope; base64-encode it as
/// `entityWrappedKey` and leave `sessionPublicKey` empty. Accepts ML-KEM-1024
/// and ML-KEM-768 client keys, as the OpenTDF platform KAS does; a KAS
/// enforcing CNSA 2.0 should check [`client_public_key_level`] first.
pub fn mlkem_rewrap_for_client(
    dek: &[u8],
    client_public_key_pem: &str,
) -> Result<Vec<u8>, KasServerError> {
    // Every way the client's key can fail to parse is a bad public key; `kem_err`
    // would report a wrong-length key as `InvalidPrivateKey`.
    let (level, raw) = mlkem_public_key_from_pem(client_public_key_pem)
        .map_err(|e| KasServerError::InvalidPublicKey(e.to_string()))?;
    MlKemWrapper::new(level)
        .wrap(dek, &raw)
        .map_err(|e| KasServerError::AesGcmError(e.to_string()))
}

/// The ML-KEM parameter set of a client's session key PEM, or `None` when
/// the key is not ML-KEM (RSA, EC).
pub fn client_public_key_level(client_public_key_pem: &str) -> Option<MlKemLevel> {
    mlkem_public_key_from_pem(client_public_key_pem)
        .ok()
        .map(|(level, _)| level)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    const DEK: &[u8; 32] = b"test_data_encryption_key_32bytes";

    fn wrap_for(keypair: &KasMlKemKeypair) -> Vec<u8> {
        let wrapped_b64 =
            opentdf_crypto::wrap_key_with_mlkem(keypair.public_key_pem(), DEK).unwrap();
        BASE64.decode(wrapped_b64).unwrap()
    }

    #[test]
    fn unwrap_in_process_and_with_decapsulate() {
        let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        assert_eq!(kas.key_type(), "mlkem:1024");
        let wrapped = wrap_for(&kas);
        assert_eq!(wrapped.len(), 1638);

        assert_eq!(mlkem_unwrap(&wrapped, &kas).unwrap().as_slice(), DEK);

        // KMS-style: only the ciphertext leaves, only the shared secret comes back.
        let mut seen_ct_len = 0;
        let dek = mlkem_unwrap_with_decapsulate(&wrapped, MlKemLevel::Kem1024, |ct| {
            seen_ct_len = ct.len();
            MlKemWrapper::new(MlKemLevel::Kem1024)
                .decapsulate(ct, kas.private_key_bytes())
                .map_err(kem_err)
        })
        .unwrap();
        assert_eq!(seen_ct_len, 1568);
        assert_eq!(dek.as_slice(), DEK);
    }

    #[test]
    fn reload_from_private_key_bytes() {
        let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        let reloaded =
            KasMlKemKeypair::from_private_key_bytes(MlKemLevel::Kem1024, kas.private_key_bytes())
                .unwrap();
        assert_eq!(reloaded.public_key_pem(), kas.public_key_pem());
        let wrapped = wrap_for(&kas);
        assert_eq!(mlkem_unwrap(&wrapped, &reloaded).unwrap().as_slice(), DEK);
    }

    #[test]
    fn wrong_key_and_bad_input_fail() {
        let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        let other = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        let wrapped = wrap_for(&kas);

        assert!(mlkem_unwrap(&wrapped, &other).is_err());
        assert!(mlkem_unwrap(&wrapped[..100], &kas).is_err());
        // A shared secret of the wrong size never reaches AES-GCM.
        assert!(
            mlkem_unwrap_with_decapsulate(&wrapped, MlKemLevel::Kem1024, |_| Ok(Zeroizing::new(
                vec![0u8; 16]
            )))
            .is_err()
        );
        // An ML-KEM-1024 envelope is not an ML-KEM-768 one.
        assert!(
            mlkem_unwrap_with_decapsulate(&wrapped, MlKemLevel::Kem768, |_| unreachable!())
                .is_err()
        );
    }

    #[test]
    fn policy_binding_checked() {
        let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        let wrapped = wrap_for(&kas);
        let policy_b64 = BASE64.encode(br#"{"uuid":"u","body":{}}"#);
        let mut mac = Hmac::<Sha256>::new_from_slice(DEK).unwrap();
        mac.update(policy_b64.as_bytes());
        let binding = BASE64.encode(mac.finalize().into_bytes());
        let decap = |ct: &[u8]| {
            MlKemWrapper::new(MlKemLevel::Kem1024)
                .decapsulate(ct, kas.private_key_bytes())
                .map_err(kem_err)
        };

        let dek = mlkem_unwrap_with_policy_binding(
            &wrapped,
            MlKemLevel::Kem1024,
            decap,
            &policy_b64,
            &binding,
        )
        .unwrap();
        assert_eq!(dek.as_slice(), DEK);

        let other_policy = BASE64.encode(br#"{"uuid":"v","body":{}}"#);
        assert!(matches!(
            mlkem_unwrap_with_policy_binding(
                &wrapped,
                MlKemLevel::Kem1024,
                decap,
                &other_policy,
                &binding,
            ),
            Err(KasServerError::PolicyBindingFailed(_))
        ));
    }

    #[test]
    fn rewrap_for_client_session_key() {
        let client = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        assert_eq!(
            client_public_key_level(client.public_key_pem()),
            Some(MlKemLevel::Kem1024)
        );
        let entity_wrapped = mlkem_rewrap_for_client(DEK, client.public_key_pem()).unwrap();
        assert_eq!(
            mlkem_unwrap(&entity_wrapped, &client).unwrap().as_slice(),
            DEK
        );

        // A client EC key is not an ML-KEM key.
        let ec = crate::KasEcKeypair::generate().unwrap();
        assert_eq!(client_public_key_level(ec.public_key_pem()), None);
        assert!(mlkem_rewrap_for_client(DEK, ec.public_key_pem()).is_err());

        // An ML-KEM-1024 client key of the wrong length is a bad public key.
        let short = opentdf_crypto::mlkem_public_key_to_pem(
            MlKemLevel::Kem768,
            &vec![0u8; MlKemLevel::Kem768.public_key_size()],
        )
        .unwrap();
        // Relabel the ML-KEM-768 key as ML-KEM-1024, so its length is wrong.
        let der = {
            use base64::{Engine as _, engine::general_purpose::STANDARD};
            let body: String = short.lines().filter(|l| !l.starts_with("-----")).collect();
            let mut der = STANDARD.decode(body).unwrap();
            // The OID's last byte names the parameter set: 0x02 is 768, 0x03 is 1024.
            let oid_end = 4 + 2 + 2 + 9 - 1;
            assert_eq!(der[oid_end], 0x02);
            der[oid_end] = 0x03;
            der
        };
        let pem = {
            use base64::{Engine as _, engine::general_purpose::STANDARD};
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                STANDARD.encode(der)
            )
        };
        assert!(matches!(
            mlkem_rewrap_for_client(DEK, &pem),
            Err(KasServerError::InvalidPublicKey(_))
        ));
    }
}
