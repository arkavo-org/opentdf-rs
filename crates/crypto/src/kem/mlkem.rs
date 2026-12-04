//! ML-KEM direct key wrap (`mlkem-wrapped`), interoperable with the OpenTDF
//! platform.
//!
//! This is the wire format the OpenTDF platform uses for pure ML-KEM key
//! access objects (`opentdf/platform` ADR 2026-06-16, `lib/ocrypto`
//! `mlkem.go` and `kem.go`):
//!
//! 1. `(K, c) = ML-KEM.Encaps(ek)`, where `K` is the 32-byte shared secret.
//! 2. `encryptedDEK = nonce (12 bytes) || AES-256-GCM(key = K, AAD empty, DEK) || tag (16 bytes)`.
//!    The shared secret is the AES key directly: there is no KDF. FIPS 203
//!    §6.3 and §7.3 make `K` uniformly random and fresh per encapsulation,
//!    and the platform drops the KDF so HSM and KMS backed keys, which can
//!    hand back `K` only as an AES key, still work.
//! 3. The wrapped key is the DER encoding of
//!
//!    ```text
//!    MLKEMWrappedKey ::= SEQUENCE {
//!        mlkemCiphertext [0] IMPLICIT OCTET STRING,
//!        encryptedDEK    [1] IMPLICIT OCTET STRING
//!    }
//!    ```
//!
//!    and a TDF manifest carries it base64-encoded in `wrappedKey`, with
//!    `type: "mlkem-wrapped"` and no `ephemeralPublicKey`.
//!
//! Public keys travel as RFC 5280 SubjectPublicKeyInfo with the NIST OIDs
//! (`id-alg-ml-kem-768` 2.16.840.1.101.3.4.4.2, `id-alg-ml-kem-1024`
//! 2.16.840.1.101.3.4.4.3) and no algorithm parameters, PEM label
//! `PUBLIC KEY`.
//!
//! Everything in this module is independent of the crypto provider, so a KAS
//! whose ML-KEM private key lives in an HSM or a cloud KMS can call
//! [`MlKemEnvelope::from_der_for_level`] and
//! [`open_dek_with_shared_secret`] around its own decapsulate call. The
//! encapsulation and decapsulation helpers that need ML-KEM itself are on
//! [`super::pqc::MlKemWrapper`] (feature `mlkem`, which `aws-lc-provider` turns on).

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use zeroize::Zeroizing;

use super::KemError;
use super::pqc::MlKemLevel;

/// Manifest key access type for a pure ML-KEM wrapped DEK.
pub const MLKEM_WRAPPED: &str = "mlkem-wrapped";

/// Key type string for an ML-KEM-768 KAS key (read-only for Arkavo writers).
pub const KEY_TYPE_MLKEM_768: &str = "mlkem:768";

/// Key type string for an ML-KEM-1024 KAS key.
pub const KEY_TYPE_MLKEM_1024: &str = "mlkem:1024";

/// DER content octets of OID 2.16.840.1.101.3.4.4.2 (`id-alg-ml-kem-768`).
const OID_MLKEM_768: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];

/// DER content octets of OID 2.16.840.1.101.3.4.4.3 (`id-alg-ml-kem-1024`).
const OID_MLKEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];

/// ML-KEM shared secret length, which is also the AES-256 key length.
pub const MLKEM_SHARED_SECRET_LEN: usize = 32;

const NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

const TAG_SEQUENCE: u8 = 0x30;
const TAG_OID: u8 = 0x06;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_CONTEXT_0: u8 = 0x80;
const TAG_CONTEXT_1: u8 = 0x81;

const PEM_PUBLIC_KEY_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_PUBLIC_KEY_END: &str = "-----END PUBLIC KEY-----";

impl MlKemLevel {
    /// The OpenTDF key type string (`mlkem:768`, `mlkem:1024`), or `None` for
    /// ML-KEM-512, which OpenTDF does not define.
    pub const fn key_type(self) -> Option<&'static str> {
        match self {
            MlKemLevel::Kem512 => None,
            MlKemLevel::Kem768 => Some(KEY_TYPE_MLKEM_768),
            MlKemLevel::Kem1024 => Some(KEY_TYPE_MLKEM_1024),
        }
    }

    /// Parse an OpenTDF key type string (`mlkem:768`, `mlkem:1024`).
    pub fn from_key_type(key_type: &str) -> Option<Self> {
        match key_type {
            KEY_TYPE_MLKEM_768 => Some(MlKemLevel::Kem768),
            KEY_TYPE_MLKEM_1024 => Some(MlKemLevel::Kem1024),
            _ => None,
        }
    }

    const fn oid(self) -> Option<&'static [u8]> {
        match self {
            MlKemLevel::Kem512 => None,
            MlKemLevel::Kem768 => Some(OID_MLKEM_768),
            MlKemLevel::Kem1024 => Some(OID_MLKEM_1024),
        }
    }

    fn from_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_MLKEM_768 {
            Some(MlKemLevel::Kem768)
        } else if oid == OID_MLKEM_1024 {
            Some(MlKemLevel::Kem1024)
        } else {
            None
        }
    }
}

// --- minimal strict DER ----------------------------------------------------

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        // Nothing in this module comes near 16 MiB; three length octets
        // cover every value it can produce.
        out.push(0x83);
        out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    push_der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// Read one DER TLV from the front of `buf`, returning `(tag, content, rest)`.
///
/// Rejects high tag numbers, indefinite lengths, non-minimal length
/// encodings and lengths that run past the buffer.
fn read_tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8]), KemError> {
    let bad = |why: &str| KemError::EncodingError(format!("invalid DER: {why}"));
    let (&tag, rest) = buf.split_first().ok_or_else(|| bad("missing tag"))?;
    if tag & 0x1f == 0x1f {
        return Err(bad("high tag number"));
    }
    let (&first, rest) = rest.split_first().ok_or_else(|| bad("missing length"))?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 {
            return Err(bad("indefinite length"));
        }
        if n > 3 {
            return Err(bad("length too large"));
        }
        if rest.len() < n {
            return Err(bad("truncated length"));
        }
        let (len_bytes, rest) = rest.split_at(n);
        if len_bytes[0] == 0 {
            return Err(bad("non-minimal length"));
        }
        let len = len_bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | b as usize);
        if len < 0x80 {
            return Err(bad("non-minimal length"));
        }
        (len, rest)
    };
    if rest.len() < len {
        return Err(bad("content runs past the end"));
    }
    let (content, rest) = rest.split_at(len);
    Ok((tag, content, rest))
}

/// Read one TLV with the expected tag and nothing after it.
fn read_only_tlv<'a>(buf: &'a [u8], expected_tag: u8, what: &str) -> Result<&'a [u8], KemError> {
    let (tag, content, rest) = read_tlv(buf)?;
    if tag != expected_tag {
        return Err(KemError::EncodingError(format!(
            "invalid DER: {what} has tag 0x{tag:02x}, expected 0x{expected_tag:02x}"
        )));
    }
    if !rest.is_empty() {
        return Err(KemError::EncodingError(format!(
            "invalid DER: {} trailing bytes after {what}",
            rest.len()
        )));
    }
    Ok(content)
}

// --- MLKEMWrappedKey envelope ----------------------------------------------

/// The `MLKEMWrappedKey` DER envelope carried in an `mlkem-wrapped` key
/// access object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlKemEnvelope {
    /// ML-KEM ciphertext `c` (1,088 bytes for ML-KEM-768, 1,568 for ML-KEM-1024).
    pub ciphertext: Vec<u8>,
    /// `nonce (12) || AES-256-GCM ciphertext || tag (16)`, keyed by the shared secret.
    pub encrypted_dek: Vec<u8>,
}

impl MlKemEnvelope {
    /// DER-encode the envelope.
    pub fn to_der(&self) -> Vec<u8> {
        let mut content = der_tlv(TAG_CONTEXT_0, &self.ciphertext);
        content.extend_from_slice(&der_tlv(TAG_CONTEXT_1, &self.encrypted_dek));
        der_tlv(TAG_SEQUENCE, &content)
    }

    /// Parse a DER envelope. Trailing bytes, BER forms and unexpected tags are
    /// rejected.
    pub fn from_der(der: &[u8]) -> Result<Self, KemError> {
        let content = read_only_tlv(der, TAG_SEQUENCE, "MLKEMWrappedKey")?;
        let (tag0, ciphertext, rest) = read_tlv(content)?;
        if tag0 != TAG_CONTEXT_0 {
            return Err(KemError::EncodingError(format!(
                "invalid DER: mlkemCiphertext has tag 0x{tag0:02x}, expected 0x80"
            )));
        }
        let encrypted_dek = read_only_tlv(rest, TAG_CONTEXT_1, "encryptedDEK")?;
        Ok(Self {
            ciphertext: ciphertext.to_vec(),
            encrypted_dek: encrypted_dek.to_vec(),
        })
    }

    /// Parse a DER envelope and check the ciphertext length for `level`.
    pub fn from_der_for_level(der: &[u8], level: MlKemLevel) -> Result<Self, KemError> {
        let env = Self::from_der(der)?;
        if env.ciphertext.len() != level.ciphertext_size() {
            return Err(KemError::UnwrapError(format!(
                "invalid {:?} ciphertext size: got {} bytes, want {}",
                level,
                env.ciphertext.len(),
                level.ciphertext_size()
            )));
        }
        if env.encrypted_dek.len() < NONCE_LEN + GCM_TAG_LEN + 1 {
            return Err(KemError::UnwrapError(format!(
                "encryptedDEK too short: {} bytes",
                env.encrypted_dek.len()
            )));
        }
        Ok(env)
    }

    /// Base64-encode the DER envelope for a manifest's `wrappedKey`.
    pub fn to_base64(&self) -> String {
        BASE64.encode(self.to_der())
    }

    /// Decode a manifest's base64 `wrappedKey` and parse it for `level`.
    pub fn from_base64_for_level(wrapped_key: &str, level: MlKemLevel) -> Result<Self, KemError> {
        let der = BASE64
            .decode(wrapped_key.trim())
            .map_err(|e| KemError::EncodingError(format!("wrappedKey is not base64: {e}")))?;
        Self::from_der_for_level(&der, level)
    }
}

fn shared_secret_cipher(shared_secret: &[u8]) -> Result<Aes256Gcm, KemError> {
    if shared_secret.len() != MLKEM_SHARED_SECRET_LEN {
        return Err(KemError::InvalidKey(format!(
            "ML-KEM shared secret must be {MLKEM_SHARED_SECRET_LEN} bytes, got {}",
            shared_secret.len()
        )));
    }
    Aes256Gcm::new_from_slice(shared_secret).map_err(|_| KemError::KeyDerivationFailed)
}

/// Encrypt `dek` under an ML-KEM shared secret: `nonce || AES-256-GCM(K, AAD empty, dek) || tag`.
pub fn seal_dek_with_shared_secret(shared_secret: &[u8], dek: &[u8]) -> Result<Vec<u8>, KemError> {
    if dek.is_empty() {
        return Err(KemError::WrapError("Cannot wrap an empty key".to_string()));
    }
    let cipher = shared_secret_cipher(shared_secret)?;
    let nonce = crate::helpers::generate_nonce();
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(nonce.as_slice()),
            Payload { msg: dek, aad: &[] },
        )
        .map_err(|_| KemError::WrapError("AES-256-GCM key wrapping failed".to_string()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypt an `encryptedDEK` with the ML-KEM shared secret that a decapsulate
/// call returned (local key, HSM or KMS).
pub fn open_dek_with_shared_secret(
    shared_secret: &[u8],
    encrypted_dek: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KemError> {
    if encrypted_dek.len() < NONCE_LEN + GCM_TAG_LEN + 1 {
        return Err(KemError::UnwrapError(format!(
            "encryptedDEK too short: {} bytes",
            encrypted_dek.len()
        )));
    }
    let cipher = shared_secret_cipher(shared_secret)?;
    let (nonce, sealed) = encrypted_dek.split_at(NONCE_LEN);
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: &[],
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| {
            KemError::UnwrapError("ML-KEM key unwrap failed (authentication tag mismatch)".into())
        })
}

// --- SubjectPublicKeyInfo --------------------------------------------------

/// Encode a raw ML-KEM encapsulation key as SubjectPublicKeyInfo DER.
pub fn mlkem_public_key_to_spki_der(level: MlKemLevel, raw: &[u8]) -> Result<Vec<u8>, KemError> {
    let oid = level.oid().ok_or_else(|| {
        KemError::UnsupportedAlgorithm(format!("{level:?} has no SubjectPublicKeyInfo OID"))
    })?;
    if raw.len() != level.public_key_size() {
        return Err(KemError::InvalidKey(format!(
            "{level:?} public key must be {} bytes, got {}",
            level.public_key_size(),
            raw.len()
        )));
    }
    let alg_id = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, oid));
    let mut bits = Vec::with_capacity(raw.len() + 1);
    bits.push(0); // no unused bits
    bits.extend_from_slice(raw);
    let mut content = alg_id;
    content.extend_from_slice(&der_tlv(TAG_BIT_STRING, &bits));
    Ok(der_tlv(TAG_SEQUENCE, &content))
}

/// Parse SubjectPublicKeyInfo DER holding an ML-KEM-768 or ML-KEM-1024 key.
///
/// Returns `UnsupportedAlgorithm` for any other algorithm (RSA, EC, hybrids),
/// so callers can fall through to their other key parsers.
pub fn mlkem_public_key_from_spki_der(der: &[u8]) -> Result<(MlKemLevel, Vec<u8>), KemError> {
    let spki = read_only_tlv(der, TAG_SEQUENCE, "SubjectPublicKeyInfo")?;
    let (alg_tag, alg_id, rest) = read_tlv(spki)?;
    if alg_tag != TAG_SEQUENCE {
        return Err(KemError::EncodingError(
            "invalid DER: AlgorithmIdentifier is not a SEQUENCE".to_string(),
        ));
    }
    let (oid_tag, oid, params) = read_tlv(alg_id)?;
    if oid_tag != TAG_OID {
        return Err(KemError::EncodingError(
            "invalid DER: AlgorithmIdentifier has no OID".to_string(),
        ));
    }
    let level = match MlKemLevel::from_oid(oid) {
        Some(level) if params.is_empty() => level,
        Some(_) => {
            return Err(KemError::EncodingError(
                "ML-KEM AlgorithmIdentifier must not carry parameters".to_string(),
            ));
        }
        None => {
            return Err(KemError::UnsupportedAlgorithm(
                "public key is not ML-KEM-768 or ML-KEM-1024".to_string(),
            ));
        }
    };
    let bits = read_only_tlv(rest, TAG_BIT_STRING, "subjectPublicKey")?;
    let (&unused, raw) = bits
        .split_first()
        .ok_or_else(|| KemError::EncodingError("empty subjectPublicKey".to_string()))?;
    if unused != 0 {
        return Err(KemError::EncodingError(
            "ML-KEM subjectPublicKey is not byte-aligned".to_string(),
        ));
    }
    if raw.len() != level.public_key_size() {
        return Err(KemError::InvalidKey(format!(
            "{level:?} public key must be {} bytes, got {}",
            level.public_key_size(),
            raw.len()
        )));
    }
    Ok((level, raw.to_vec()))
}

/// Encode a raw ML-KEM encapsulation key as a `PUBLIC KEY` PEM (LF line
/// endings, trailing newline).
pub fn mlkem_public_key_to_pem(level: MlKemLevel, raw: &[u8]) -> Result<String, KemError> {
    let der = mlkem_public_key_to_spki_der(level, raw)?;
    let b64 = BASE64.encode(der);
    let mut pem = String::with_capacity(b64.len() + b64.len() / 64 + 64);
    pem.push_str(PEM_PUBLIC_KEY_BEGIN);
    pem.push('\n');
    for line in b64.as_bytes().chunks(64) {
        // base64 output is ASCII
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str(PEM_PUBLIC_KEY_END);
    pem.push('\n');
    Ok(pem)
}

/// Parse a `PUBLIC KEY` PEM holding an ML-KEM-768 or ML-KEM-1024 key.
pub fn mlkem_public_key_from_pem(pem: &str) -> Result<(MlKemLevel, Vec<u8>), KemError> {
    mlkem_public_key_from_spki_der(&public_key_pem_to_der(pem)?)
}

/// Whether `pem` is a `PUBLIC KEY` PEM whose AlgorithmIdentifier names
/// ML-KEM-768 or ML-KEM-1024, whether or not the key itself is well formed.
///
/// Encrypt builders use this to pick the ML-KEM wrap, so a malformed ML-KEM
/// key fails with an ML-KEM error instead of falling through to RSA or EC.
/// [`is_mlkem_public_key_pem`] also checks the key.
pub fn names_mlkem_algorithm_pem(pem: &str) -> bool {
    let Ok(der) = public_key_pem_to_der(pem) else {
        return false;
    };
    let alg_oid = || -> Result<Option<MlKemLevel>, KemError> {
        let spki = read_only_tlv(&der, TAG_SEQUENCE, "SubjectPublicKeyInfo")?;
        let (alg_tag, alg_id, _) = read_tlv(spki)?;
        if alg_tag != TAG_SEQUENCE {
            return Ok(None);
        }
        let (oid_tag, oid, _) = read_tlv(alg_id)?;
        Ok((oid_tag == TAG_OID)
            .then(|| MlKemLevel::from_oid(oid))
            .flatten())
    };
    matches!(alg_oid(), Ok(Some(_)))
}

fn public_key_pem_to_der(pem: &str) -> Result<Vec<u8>, KemError> {
    let pem = pem.trim();
    let body = pem
        .strip_prefix(PEM_PUBLIC_KEY_BEGIN)
        .and_then(|rest| rest.strip_suffix(PEM_PUBLIC_KEY_END))
        .ok_or_else(|| {
            KemError::EncodingError("expected a single PUBLIC KEY PEM block".to_string())
        })?;
    if body.contains("-----") {
        return Err(KemError::EncodingError(
            "expected a single PUBLIC KEY PEM block".to_string(),
        ));
    }
    let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64
        .decode(b64)
        .map_err(|e| KemError::EncodingError(format!("PEM body is not base64: {e}")))
}

/// Whether `pem` is a `PUBLIC KEY` PEM holding an ML-KEM-768 or ML-KEM-1024 key.
pub fn is_mlkem_public_key_pem(pem: &str) -> bool {
    mlkem_public_key_from_pem(pem).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_der_layout_matches_platform() {
        // ML-KEM-1024 ciphertext and a 32-byte DEK sealed with AES-GCM.
        let env = MlKemEnvelope {
            ciphertext: vec![0xAA; 1568],
            encrypted_dek: vec![0xBB; 12 + 32 + 16],
        };
        let der = env.to_der();
        assert_eq!(der.len(), 1638);
        assert_eq!(&der[..8], &[0x30, 0x82, 0x06, 0x62, 0x80, 0x82, 0x06, 0x20]);
        assert_eq!(&der[8 + 1568..8 + 1568 + 2], &[0x81, 0x3c]);
        assert_eq!(MlKemEnvelope::from_der(&der).unwrap(), env);
        assert_eq!(
            MlKemEnvelope::from_der_for_level(&der, MlKemLevel::Kem1024).unwrap(),
            env
        );
        // 1,638 bytes of DER is 2,184 base64 characters.
        assert_eq!(env.to_base64().len(), 2184);
    }

    #[test]
    fn envelope_rejects_bad_der() {
        let env = MlKemEnvelope {
            ciphertext: vec![1; 1568],
            encrypted_dek: vec![2; 60],
        };
        let der = env.to_der();

        // Trailing bytes
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(MlKemEnvelope::from_der(&trailing).is_err());

        // Truncated
        assert!(MlKemEnvelope::from_der(&der[..der.len() - 1]).is_err());

        // Wrong level
        assert!(MlKemEnvelope::from_der_for_level(&der, MlKemLevel::Kem768).is_err());

        // Swapped context tags
        let mut swapped = der.clone();
        swapped[4] = 0x81;
        assert!(MlKemEnvelope::from_der(&swapped).is_err());

        // Indefinite length
        assert!(MlKemEnvelope::from_der(&[0x30, 0x80, 0x00, 0x00]).is_err());

        // Non-minimal length (0x81 0x05 for a 5-byte body)
        assert!(
            MlKemEnvelope::from_der(&[0x30, 0x81, 0x05, 0x80, 0x01, 0x00, 0x81, 0x00]).is_err()
        );

        // Explicit [0] (constructed) instead of implicit
        let explicit = der_tlv(
            TAG_SEQUENCE,
            &[
                der_tlv(0xA0, &der_tlv(0x04, &[1; 4])),
                der_tlv(TAG_CONTEXT_1, &[2; 4]),
            ]
            .concat(),
        );
        assert!(MlKemEnvelope::from_der(&explicit).is_err());

        // Empty
        assert!(MlKemEnvelope::from_der(&[]).is_err());
    }

    #[test]
    fn seal_and_open_with_shared_secret() {
        let ss: [u8; 32] = rand::random();
        let dek: [u8; 32] = rand::random();
        let sealed = seal_dek_with_shared_secret(&ss, &dek).unwrap();
        assert_eq!(sealed.len(), 12 + 32 + 16);
        assert_eq!(
            open_dek_with_shared_secret(&ss, &sealed)
                .unwrap()
                .as_slice(),
            &dek
        );

        let mut tampered = sealed.clone();
        tampered[20] ^= 1;
        assert!(open_dek_with_shared_secret(&ss, &tampered).is_err());
        let other: [u8; 32] = rand::random();
        assert!(open_dek_with_shared_secret(&other, &sealed).is_err());
        assert!(open_dek_with_shared_secret(&ss[..16], &sealed).is_err());
        assert!(seal_dek_with_shared_secret(&ss, &[]).is_err());
    }

    #[test]
    fn spki_round_trip_and_layout() {
        for level in [MlKemLevel::Kem768, MlKemLevel::Kem1024] {
            let raw: Vec<u8> = (0..level.public_key_size()).map(|i| i as u8).collect();
            let der = mlkem_public_key_to_spki_der(level, &raw).unwrap();
            let (parsed_level, parsed_raw) = mlkem_public_key_from_spki_der(&der).unwrap();
            assert_eq!(parsed_level, level);
            assert_eq!(parsed_raw, raw);

            let pem = mlkem_public_key_to_pem(level, &raw).unwrap();
            assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
            assert!(pem.ends_with("-----END PUBLIC KEY-----\n"));
            assert!(is_mlkem_public_key_pem(&pem));
            assert_eq!(mlkem_public_key_from_pem(&pem).unwrap(), (level, raw));
        }
        // ML-KEM-1024 SPKI: SEQ(1586) { SEQ(11) { OID(9) }, BIT STRING(1569) }
        let der = mlkem_public_key_to_spki_der(MlKemLevel::Kem1024, &[0u8; 1568]).unwrap();
        assert_eq!(der.len(), 1590);
        assert_eq!(
            &der[..17],
            &[
                0x30, 0x82, 0x06, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
                0x04, 0x04, 0x03
            ]
        );
        assert_eq!(&der[17..21], &[0x03, 0x82, 0x06, 0x21]);
    }

    #[test]
    fn spki_rejects_other_keys() {
        // RSA SPKI header (rsaEncryption with NULL params) is not ML-KEM
        let rsa_alg = der_tlv(
            TAG_SEQUENCE,
            &[
                der_tlv(
                    TAG_OID,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
                ),
                vec![0x05, 0x00],
            ]
            .concat(),
        );
        let rsa = der_tlv(
            TAG_SEQUENCE,
            &[rsa_alg, der_tlv(TAG_BIT_STRING, &[0, 1, 2, 3])].concat(),
        );
        assert!(matches!(
            mlkem_public_key_from_spki_der(&rsa),
            Err(KemError::UnsupportedAlgorithm(_))
        ));

        // ML-KEM OID with parameters
        let with_params = der_tlv(
            TAG_SEQUENCE,
            &[
                der_tlv(
                    TAG_SEQUENCE,
                    &[der_tlv(TAG_OID, OID_MLKEM_1024), vec![0x05, 0x00]].concat(),
                ),
                der_tlv(TAG_BIT_STRING, &[vec![0], vec![0u8; 1568]].concat()),
            ]
            .concat(),
        );
        assert!(mlkem_public_key_from_spki_der(&with_params).is_err());

        // Wrong key length
        let short = der_tlv(
            TAG_SEQUENCE,
            &[
                der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, OID_MLKEM_1024)),
                der_tlv(TAG_BIT_STRING, &[vec![0], vec![0u8; 1184]].concat()),
            ]
            .concat(),
        );
        assert!(mlkem_public_key_from_spki_der(&short).is_err());

        // Both name ML-KEM, so the encrypt builders take the ML-KEM path and
        // report the ML-KEM error; the RSA key does not.
        let pem = |der: &[u8]| {
            format!(
                "{PEM_PUBLIC_KEY_BEGIN}\n{}\n{PEM_PUBLIC_KEY_END}\n",
                BASE64.encode(der)
            )
        };
        assert!(names_mlkem_algorithm_pem(&pem(&short)));
        assert!(!is_mlkem_public_key_pem(&pem(&short)));
        assert!(names_mlkem_algorithm_pem(&pem(&with_params)));
        assert!(!names_mlkem_algorithm_pem(&pem(&rsa)));
        assert!(!names_mlkem_algorithm_pem("not a key"));

        // ML-KEM-512 has no OID
        assert!(mlkem_public_key_to_spki_der(MlKemLevel::Kem512, &[0u8; 800]).is_err());

        // Not PEM
        assert!(!is_mlkem_public_key_pem("not a key"));
        assert!(!is_mlkem_public_key_pem(
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
        ));
    }

    #[test]
    fn key_type_strings() {
        assert_eq!(MlKemLevel::Kem1024.key_type(), Some("mlkem:1024"));
        assert_eq!(MlKemLevel::Kem768.key_type(), Some("mlkem:768"));
        assert_eq!(MlKemLevel::Kem512.key_type(), None);
        assert_eq!(
            MlKemLevel::from_key_type("mlkem:1024"),
            Some(MlKemLevel::Kem1024)
        );
        assert_eq!(MlKemLevel::from_key_type("rsa:2048"), None);
    }
}
