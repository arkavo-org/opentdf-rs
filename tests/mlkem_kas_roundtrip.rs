//! ML-KEM-1024 end to end: encrypt to an ML-KEM KAS key, rewrap through a
//! fake KAS built on `opentdf-kas`'s ML-KEM functions, decrypt.
//!
//! The fake KAS does what the OpenTDF platform KAS does for an
//! `mlkem-wrapped` key access object with an ML-KEM `clientPublicKey`:
//! decapsulate, check the policy binding, wrap the DEK to the client's
//! ML-KEM session key and return it with an empty `sessionPublicKey`.

#![cfg(feature = "kas-client")]

use std::io::Cursor;
use std::sync::{Arc, Mutex};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as B64URL},
};
use mockito::Server;
use opentdf::{
    AttributeIdentifier, AttributePolicy, AttributeValue, Operator, Policy, Tdf, TdfArchive,
    kas::KasClient, kas_discovery::OpentdfConfiguration,
};
use opentdf_crypto::MlKemLevel;
use opentdf_kas::{
    KasMlKemKeypair, client_public_key_level, mlkem_rewrap_for_client,
    mlkem_unwrap_with_policy_binding,
};
use serde_json::{Value, json};

const REWRAP: &str = "/kas.AccessService/Rewrap";
const PLAINTEXT: &[u8] = b"protected by ML-KEM-1024";

fn policy() -> Policy {
    Policy::new(
        "6f1a3e2c-0b7d-4c55-9a1e-2d8f4b6c7e90".to_string(),
        vec![AttributePolicy::condition(
            AttributeIdentifier {
                namespace: "example.com".to_string(),
                name: "clearance".to_string(),
            },
            Operator::Equals,
            AttributeValue::String("secret".to_string()),
        )],
        vec![],
    )
}

fn jws_payload(jws: &str) -> Value {
    let segment = jws.split('.').nth(1).expect("JWS payload");
    serde_json::from_slice(&B64URL.decode(segment).expect("base64url")).expect("JSON")
}

#[derive(Default)]
struct Seen {
    client_public_key: String,
    key_access_types: Vec<String>,
    kids: Vec<String>,
}

#[tokio::test]
async fn standard_tdf_round_trips_through_an_mlkem_kas() {
    let kas = Arc::new(KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap());
    let seen = Arc::new(Mutex::new(Seen::default()));

    let mut server = Server::new_async().await;
    let kas_for_mock = Arc::clone(&kas);
    let sink = Arc::clone(&seen);
    let mock = server
        .mock("POST", REWRAP)
        .expect(1)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body_from_request(move |req| {
            let body: Value = serde_json::from_slice(req.body().expect("body")).expect("JSON");
            let srt = body["signedRequestToken"].as_str().expect("SRT");
            let request: Value = serde_json::from_str(
                jws_payload(srt)["requestBody"]
                    .as_str()
                    .expect("requestBody"),
            )
            .expect("requestBody JSON");
            let client_pem = request["clientPublicKey"]
                .as_str()
                .expect("clientPublicKey");
            let policy_body = request["requests"][0]["policy"]["body"]
                .as_str()
                .expect("policy body");
            let kao = &request["requests"][0]["keyAccessObjects"][0]["keyAccessObject"];
            let wrapped = BASE64
                .decode(kao["wrappedKey"].as_str().expect("wrappedKey"))
                .expect("base64 wrappedKey");
            let dek = mlkem_unwrap_with_policy_binding(
                &wrapped,
                MlKemLevel::Kem1024,
                |ct| {
                    opentdf_crypto::MlKemWrapper::new(MlKemLevel::Kem1024)
                        .decapsulate(ct, kas_for_mock.private_key_bytes())
                        .map_err(|e| opentdf_kas::KasServerError::AesGcmError(e.to_string()))
                },
                policy_body,
                kao["policyBinding"]["hash"].as_str().expect("binding"),
            )
            .expect("KAS unwrap");
            let entity_wrapped = mlkem_rewrap_for_client(&dek, client_pem).expect("rewrap");
            {
                let mut s = sink.lock().unwrap();
                s.client_public_key = client_pem.to_string();
                s.key_access_types
                    .push(kao["type"].as_str().unwrap_or_default().to_string());
                s.kids
                    .push(kao["kid"].as_str().unwrap_or_default().to_string());
            }
            json!({
                "responses": [{
                    "policyId": "6f1a3e2c-0b7d-4c55-9a1e-2d8f4b6c7e90",
                    "results": [{
                        "keyAccessObjectId": "kao-0",
                        "status": "permit",
                        "kasWrappedKey": BASE64.encode(entity_wrapped)
                    }]
                }],
                "sessionPublicKey": ""
            })
            .to_string()
            .into_bytes()
        })
        .create_async()
        .await;

    let tdf_bytes = Tdf::encrypt(PLAINTEXT.to_vec())
        .kas_url(server.url())
        .kas_public_key(kas.public_key_pem())
        .kas_key_id("mlkem-1024-k1")
        .policy(policy())
        .to_bytes()
        .unwrap();

    let mut archive = TdfArchive::new(Cursor::new(tdf_bytes)).unwrap();
    let entry = archive.by_index().unwrap();
    let kao = &entry.manifest.encryption_information.key_access[0];
    assert_eq!(kao.access_type, "mlkem-wrapped");
    assert_eq!(kao.kid.as_deref(), Some("mlkem-1024-k1"));
    assert!(kao.ephemeral_public_key.is_none());
    assert_eq!(BASE64.decode(&kao.wrapped_key).unwrap().len(), 1638);

    let cfg = OpentdfConfiguration::for_kas_connect(server.url());
    let client = KasClient::new(&cfg, "mock-token").unwrap();
    let plaintext = entry.decrypt_with_kas(&client).await.unwrap();
    assert_eq!(plaintext, PLAINTEXT);

    mock.assert_async().await;
    let s = seen.lock().unwrap();
    assert_eq!(
        client_public_key_level(&s.client_public_key),
        Some(MlKemLevel::Kem1024),
        "the client asks for an ML-KEM-1024 session key"
    );
    assert_eq!(s.key_access_types, ["mlkem-wrapped"]);
    assert_eq!(s.kids, ["mlkem-1024-k1"]);
}

#[test]
fn tdf_json_wraps_to_an_mlkem_kas_key() {
    let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
    let tdf = opentdf::jsonrpc::TdfJson::encrypt(PLAINTEXT)
        .kas_url("https://kas.example.com")
        .kas_public_key(kas.public_key_pem())
        .kas_key_id("k1")
        .policy(policy())
        .build()
        .unwrap();
    let kao = &tdf.manifest.encryption_information.key_access[0];
    assert_eq!(kao.access_type, "mlkem-wrapped");
    assert_eq!(kao.kid.as_deref(), Some("k1"));
    assert!(kao.ephemeral_public_key.is_none());

    let dek = opentdf_kas::mlkem_unwrap(&BASE64.decode(&kao.wrapped_key).unwrap(), &kas).unwrap();
    assert_eq!(tdf.decrypt_with_key(&dek).unwrap(), PLAINTEXT);
}

#[test]
fn tdf_json_says_why_an_mlkem_768_kas_key_is_refused() {
    let kas = KasMlKemKeypair::generate(MlKemLevel::Kem768).unwrap();
    let err = opentdf::jsonrpc::TdfJson::encrypt(PLAINTEXT)
        .kas_url("https://kas.example.com")
        .kas_public_key(kas.public_key_pem())
        .policy(policy())
        .build()
        .unwrap_err()
        .to_string();
    assert!(err.contains("ML-KEM"), "{err}");
    assert!(err.contains("Kem768"), "{err}");
}

#[test]
fn zip_encrypt_reports_a_malformed_mlkem_key_as_mlkem() {
    // An ML-KEM-768 key relabelled ML-KEM-1024: the right OID, the wrong length.
    let kas = KasMlKemKeypair::generate(MlKemLevel::Kem768).unwrap();
    let body: String = kas
        .public_key_pem()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let mut der = BASE64.decode(body).unwrap();
    assert_eq!(der[16], 0x02, "ML-KEM-768 OID");
    der[16] = 0x03;
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        BASE64.encode(der)
    );
    let err = Tdf::encrypt(PLAINTEXT.to_vec())
        .kas_url("https://kas.example.com")
        .kas_public_key(pem)
        .policy(policy())
        .to_bytes()
        .unwrap_err()
        .to_string();
    assert!(err.contains("ML-KEM"), "{err}");
}

#[cfg(feature = "cbor")]
#[test]
fn tdf_cbor_wraps_to_an_mlkem_kas_key_and_keeps_the_type() {
    let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
    let tdf = opentdf::tdf_cbor::TdfCbor::encrypt(PLAINTEXT)
        .kas_url("https://kas.example.com")
        .kas_public_key(kas.public_key_pem())
        .kas_key_id("k1")
        .policy(policy())
        .build()
        .unwrap();

    // Through the binary encoding: key access type 2 decodes back to mlkem-wrapped.
    let decoded = opentdf::tdf_cbor::TdfCbor::from_bytes(&tdf.to_bytes().unwrap()).unwrap();
    let kao = &decoded.manifest.encryption_information.key_access[0];
    assert_eq!(kao.access_type, "mlkem-wrapped");
    assert_eq!(kao.kid.as_deref(), Some("k1"));

    let dek = opentdf_kas::mlkem_unwrap(&BASE64.decode(&kao.wrapped_key).unwrap(), &kas).unwrap();
    assert_eq!(decoded.decrypt_with_key(&dek).unwrap(), PLAINTEXT);
}

// The OpenTDF platform KAS refuses an `mlkem-wrapped` key access object whose
// `kid` is missing or empty, so writing one makes a TDF nobody can decrypt.

#[test]
fn zip_encrypt_to_an_mlkem_key_requires_a_key_id() {
    let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
    let encrypt = || {
        Tdf::encrypt(PLAINTEXT.to_vec())
            .kas_url("https://kas.example.com")
            .kas_public_key(kas.public_key_pem())
            .policy(policy())
    };
    for result in [encrypt().to_bytes(), encrypt().kas_key_id("").to_bytes()] {
        assert!(matches!(
            result,
            Err(opentdf::TdfError::MissingRequiredField {
                field: "kas_key_id"
            })
        ));
    }
}

#[test]
fn tdf_json_encrypt_to_an_mlkem_key_requires_a_key_id() {
    let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
    let encrypt = || {
        opentdf::jsonrpc::TdfJson::encrypt(PLAINTEXT)
            .kas_url("https://kas.example.com")
            .kas_public_key(kas.public_key_pem())
            .policy(policy())
    };
    for result in [encrypt().build(), encrypt().kas_key_id("").build()] {
        assert!(matches!(
            result,
            Err(opentdf_crypto::EncryptionError::KeyWrapError(_))
        ));
    }
}

#[cfg(feature = "cbor")]
#[test]
fn tdf_cbor_encrypt_to_an_mlkem_key_requires_a_key_id() {
    let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
    let encrypt = || {
        opentdf::tdf_cbor::TdfCbor::encrypt(PLAINTEXT)
            .kas_url("https://kas.example.com")
            .kas_public_key(kas.public_key_pem())
            .policy(policy())
    };
    for result in [encrypt().build(), encrypt().kas_key_id("").build()] {
        assert!(matches!(
            result,
            Err(opentdf::tdf_cbor::TdfCborError::MissingField(_))
        ));
    }
}

#[tokio::test]
async fn fetches_the_kas_mlkem_key_and_refuses_a_downgrade() {
    let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
    let rsa_pem = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n";
    let mut server = Server::new_async().await;
    let good = server
        .mock("POST", "/good/kas.AccessService/PublicKey")
        .match_body(mockito::Matcher::Json(json!({"algorithm": "mlkem:1024"})))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(json!({"publicKey": kas.public_key_pem(), "kid": "m1"}).to_string())
        .create_async()
        .await;
    let downgrade = server
        .mock("POST", "/downgrade/kas.AccessService/PublicKey")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(json!({"publicKey": rsa_pem, "kid": "r1"}).to_string())
        .create_async()
        .await;

    let client = opentdf::kas_key::build_kas_key_http_client().unwrap();
    let key = opentdf::fetch_kas_mlkem_public_key_connect(
        &format!("{}/good/kas.AccessService/PublicKey", server.url()),
        &client,
    )
    .await
    .unwrap();
    assert_eq!(key.kid, "m1");
    assert!(opentdf::is_mlkem_public_key_pem(&key.public_key));

    assert!(
        opentdf::fetch_kas_mlkem_public_key_connect(
            &format!("{}/downgrade/kas.AccessService/PublicKey", server.url()),
            &client,
        )
        .await
        .is_err()
    );
    good.assert_async().await;
    downgrade.assert_async().await;
}
