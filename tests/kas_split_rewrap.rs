//! A payload key split across two ML-KEM-1024 KAS servers.
//!
//! Each fake KAS holds its own ML-KEM-1024 key and sees only its own key
//! access object: it decapsulates, checks the policy binding against its share
//! and rewraps the share to the client's session key. The client asks each KAS
//! the object's `url` names and XORs the shares back into the payload key.

#![cfg(feature = "kas-client")]

use std::sync::{Arc, Mutex};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as B64URL},
};
use mockito::{Server, ServerGuard};
use opentdf::manifest::{KeyAccessExt, TdfManifest};
use opentdf::{KeyType, kas::KasClient, kas_discovery::OpentdfConfiguration, key_split};
use opentdf_crypto::MlKemLevel;
use opentdf_kas::{
    KasMlKemKeypair, client_public_key_level, mlkem_rewrap_for_client,
    mlkem_unwrap_with_policy_binding,
};
use serde_json::{Value, json};

const REWRAP: &str = "/kas.AccessService/Rewrap";
const POLICY: &str = r#"{"uuid":"0b6f7a0e-3c1d-4e2f-8a9b-1c2d3e4f5a6b","body":{"dataAttributes":[{"attribute":"https://example.com/attr/a/value/v"}],"dissem":null}}"#;

fn jws_payload(jws: &str) -> Value {
    let segment = jws.split('.').nth(1).expect("JWS payload");
    serde_json::from_slice(&B64URL.decode(segment).expect("base64url")).expect("JSON")
}

#[derive(Default, Debug)]
struct Seen {
    kao_ids: Vec<String>,
    kids: Vec<String>,
    session_key_levels: Vec<Option<MlKemLevel>>,
}

async fn fake_kas(
    kas: Arc<KasMlKemKeypair>,
    seen: Arc<Mutex<Seen>>,
) -> (ServerGuard, mockito::Mock) {
    let mut server = Server::new_async().await;
    let mock = server
        .mock("POST", REWRAP)
        .expect(1)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body_from_request(move |req| {
            let body: Value = serde_json::from_slice(req.body().expect("body")).expect("JSON");
            let request: Value = serde_json::from_str(
                jws_payload(body["signedRequestToken"].as_str().expect("SRT"))["requestBody"]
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
            let objects = request["requests"][0]["keyAccessObjects"]
                .as_array()
                .expect("keyAccessObjects");
            let wrapper = &objects[0];
            let kao = &wrapper["keyAccessObject"];
            let share = mlkem_unwrap_with_policy_binding(
                &BASE64
                    .decode(kao["wrappedKey"].as_str().expect("wrappedKey"))
                    .expect("base64"),
                MlKemLevel::Kem1024,
                |ct| {
                    opentdf_crypto::MlKemWrapper::new(MlKemLevel::Kem1024)
                        .decapsulate(ct, kas.private_key_bytes())
                        .map_err(|e| opentdf_kas::KasServerError::AesGcmError(e.to_string()))
                },
                policy_body,
                kao["policyBinding"]["hash"].as_str().expect("binding"),
            )
            .expect("this KAS unwraps only its own share");
            {
                let mut s = seen.lock().unwrap();
                assert_eq!(objects.len(), 1, "one key access object per request");
                s.kao_ids.push(
                    wrapper["keyAccessObjectId"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                );
                s.kids
                    .push(kao["kid"].as_str().unwrap_or_default().to_string());
                s.session_key_levels
                    .push(client_public_key_level(client_pem));
            }
            json!({
                "responses": [{
                    "policyId": "0b6f7a0e-3c1d-4e2f-8a9b-1c2d3e4f5a6b",
                    "results": [{
                        "keyAccessObjectId": wrapper["keyAccessObjectId"],
                        "status": "permit",
                        "entityWrappedKey": BASE64.encode(
                            mlkem_rewrap_for_client(&share, client_pem).expect("rewrap")
                        )
                    }]
                }],
                "sessionPublicKey": ""
            })
            .to_string()
            .into_bytes()
        })
        .create_async()
        .await;
    (server, mock)
}

#[tokio::test]
async fn a_key_split_across_two_kas_servers_comes_back_whole() {
    let kas_a = Arc::new(KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap());
    let kas_b = Arc::new(KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap());
    let seen_a = Arc::new(Mutex::new(Seen::default()));
    let seen_b = Arc::new(Mutex::new(Seen::default()));
    let (server_a, mock_a) = fake_kas(Arc::clone(&kas_a), Arc::clone(&seen_a)).await;
    let (server_b, mock_b) = fake_kas(Arc::clone(&kas_b), Arc::clone(&seen_b)).await;

    // Two splits, one per KAS, as an ALL_OF attribute with two keys plans them.
    let dek: [u8; 32] = rand::random();
    let shares = key_split::split_key(&dek, 2).unwrap();
    let mut manifest = TdfManifest::new("0.payload".to_string(), server_a.url());
    manifest.set_policy_raw(POLICY);
    let template = manifest.encryption_information.key_access[0].clone();
    manifest.encryption_information.key_access = [
        (&server_a, &kas_a, "a1", "split-a", &shares[0]),
        (&server_b, &kas_b, "b1", "split-b", &shares[1]),
    ]
    .into_iter()
    .map(|(server, kas, kid, sid, share)| {
        let mut kao = template.clone();
        kao.access_type = "mlkem-wrapped".to_string();
        kao.url = server.url();
        kao.kid = Some(kid.to_string());
        kao.sid = Some(sid.to_string());
        kao.wrapped_key = opentdf::wrap_key_with_mlkem(kas.public_key_pem(), share).unwrap();
        kao.generate_policy_binding_raw(POLICY, share).unwrap();
        kao
    })
    .collect();

    let client_a =
        KasClient::new(&OpentdfConfiguration::for_kas_connect(server_a.url()), "t").unwrap();
    let client_b =
        KasClient::new(&OpentdfConfiguration::for_kas_connect(server_b.url()), "t").unwrap();
    let session_key = KasClient::session_key_type_for(&manifest);
    assert!(matches!(session_key, KeyType::MlKem1024));

    let recovered = key_split::unwrap_split_payload_key(&manifest, |index| {
        let client = if manifest.encryption_information.key_access[index].url == server_a.url() {
            &client_a
        } else {
            &client_b
        };
        client.rewrap_key_access_object(&manifest, index, session_key)
    })
    .await
    .unwrap();
    assert_eq!(recovered.as_slice(), &dek);

    mock_a.assert_async().await;
    mock_b.assert_async().await;
    let a = seen_a.lock().unwrap();
    let b = seen_b.lock().unwrap();
    assert_eq!(a.kao_ids, ["kao-0"]);
    assert_eq!(b.kao_ids, ["kao-1"]);
    assert_eq!(a.kids, ["a1"]);
    assert_eq!(b.kids, ["b1"]);
    assert_eq!(a.session_key_levels, [Some(MlKemLevel::Kem1024)]);
    assert_eq!(b.session_key_levels, [Some(MlKemLevel::Kem1024)]);
}

#[tokio::test]
async fn an_index_past_the_key_access_objects_is_refused() {
    let manifest = TdfManifest::new("0.payload".to_string(), "http://localhost:1".to_string());
    let client = KasClient::new(
        &OpentdfConfiguration::for_kas_connect("http://localhost:1"),
        "t",
    )
    .unwrap();
    let err = client
        .rewrap_key_access_object(&manifest, 5, KeyType::RSA)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("no key access object at index 5"),
        "{err}"
    );
}
