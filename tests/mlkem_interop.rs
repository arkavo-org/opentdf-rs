//! ML-KEM-1024 `mlkem-wrapped` interop with the OpenTDF platform.
//!
//! `tests/data/mlkem_interop_vectors.json` holds an envelope that
//! `github.com/opentdf/platform/lib/ocrypto` v0.14.0 made for a key generated
//! here, and an envelope made here for a key generated with Go
//! `crypto/mlkem`. This test unwraps the Go-made envelope;
//! `tests/interop/opentdf_platform_mlkem_vectors_test.go` unwraps the
//! Rust-made one with ocrypto.
#![cfg(feature = "kas-client")]

use opentdf_crypto::{MlKemEnvelope, MlKemLevel, mlkem_public_key_from_pem, unwrap_key_with_mlkem};

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("data/mlkem_interop_vectors.json")).unwrap()
}

fn field<'a>(v: &'a serde_json::Value, name: &str) -> &'a str {
    v[name].as_str().unwrap_or_else(|| panic!("missing {name}"))
}

#[test]
fn unwraps_envelope_made_by_platform_ocrypto() {
    let v = vectors();
    let private_key = hex::decode(field(&v, "rust_private_key_expanded_hex")).unwrap();
    let dek = unwrap_key_with_mlkem(
        field(&v, "go_wrapped_key_b64"),
        MlKemLevel::Kem1024,
        &private_key,
    )
    .unwrap();
    assert_eq!(hex::encode(&*dek), field(&v, "dek_hex"));
}

#[test]
fn envelopes_and_keys_share_one_layout() {
    let v = vectors();
    for name in ["go_wrapped_key_b64", "rust_wrapped_key_b64"] {
        let env = MlKemEnvelope::from_base64_for_level(field(&v, name), MlKemLevel::Kem1024)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(env.encrypted_dek.len(), 12 + 32 + 16, "{name}");
        // Re-encoding gives the same DER, so both sides write strict DER.
        assert_eq!(env.to_base64(), field(&v, name).trim(), "{name}");
    }
    // Go's SPKI encoding of its key parses here, and ours parsed in Go.
    for name in ["go_public_key_pem", "rust_public_key_pem"] {
        let (level, raw) = mlkem_public_key_from_pem(field(&v, name)).unwrap();
        assert_eq!(level, MlKemLevel::Kem1024, "{name}");
        assert_eq!(raw.len(), 1568, "{name}");
        assert_eq!(
            opentdf_crypto::mlkem_public_key_to_pem(level, &raw).unwrap(),
            field(&v, name),
            "{name}"
        );
    }
}

#[test]
fn platform_envelope_fails_with_wrong_key() {
    let v = vectors();
    let (_, other) = opentdf_crypto::MlKemWrapper::new(MlKemLevel::Kem1024)
        .generate_keypair()
        .unwrap();
    assert!(
        unwrap_key_with_mlkem(field(&v, "go_wrapped_key_b64"), MlKemLevel::Kem1024, &other)
            .is_err()
    );
}
