//! KAS (Key Access Service) client for WASM
//!
//! This module provides KAS integration for browser environments,
//! enabling secure key wrapping and rewrap protocol.
//!
//! The KAS is called over the Connect protocol (unary JSON), as the native
//! client and the Go SDK do: `POST <origin>/kas.AccessService/PublicKey` and
//! `POST <origin>/kas.AccessService/Rewrap`, with `Connect-Protocol-Version: 1`.
//! A browser on another origin needs the KAS's CORS policy to allow the
//! `Authorization`, `Content-Type` and `Connect-Protocol-Version` headers.
//!
//! RSA operations use WebCrypto (SubtleCrypto) for:
//! - Constant-time operations (browser-native)
//! - No RUSTSEC-2023-0071 vulnerability exposure

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use opentdf_protocol::kas::*;
use opentdf_protocol::parse_connect_error;
use serde::{Deserialize, Serialize};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{CryptoKey, Request, RequestInit, RequestMode, RequestRedirect, Response};

use crate::kas_trust::TrustedRewrapEndpoint;
use crate::webcrypto;

/// KAS public key response structure
#[derive(Debug, Serialize, Deserialize)]
pub struct KasPublicKeyResponse {
    #[serde(rename = "publicKey")]
    pub public_key: String, // PEM-encoded RSA public key
    /// Key ID; protojson omits it when empty
    #[serde(default)]
    pub kid: String,
}

/// Validate a KAS URL and build its Connect public key endpoint.
///
/// Enforces HTTPS (allowing HTTP only for loopback hosts) and rejects
/// userinfo, query strings and fragments. The KAS serves Connect at the root
/// of its origin, so the URL's path is dropped, as the Go SDK does:
/// `https://kas.example.com/kas` gives
/// `https://kas.example.com/kas.AccessService/PublicKey`.
pub(crate) fn build_public_key_endpoint(kas_url: &str) -> Result<String, String> {
    let parsed =
        url::Url::parse(kas_url).map_err(|e| format!("Invalid KAS URL '{}': {}", kas_url, e))?;

    match parsed.scheme() {
        "https" => {}
        "http" => {
            let is_loopback = match parsed.host() {
                Some(url::Host::Domain("localhost")) => true,
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                _ => false,
            };
            if !is_loopback {
                return Err(
                    "KAS URL must use HTTPS (HTTP is only allowed for localhost/loopback)"
                        .to_string(),
                );
            }
        }
        other => {
            return Err(format!(
                "Unsupported KAS URL scheme '{}': must be https",
                other
            ));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("KAS URL must not contain userinfo".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("KAS URL must not contain query or fragment".to_string());
    }

    Ok(format!(
        "{}{}",
        parsed.origin().ascii_serialization(),
        CONNECT_PUBLIC_KEY_PROCEDURE
    ))
}

/// Longest KAS response body quoted in an error message
const MAX_ERROR_BODY: usize = 512;

/// The KAS's own explanation of a failed call: the Connect error envelope's
/// `code: message`, else the start of the body, else the status.
pub(crate) fn kas_error_detail(status: u16, body: &str) -> String {
    if let Some(e) = parse_connect_error(body) {
        return if e.message.is_empty() {
            e.code
        } else {
            format!("{}: {}", e.code, e.message)
        };
    }
    let body = body.trim();
    if body.is_empty() {
        return format!("HTTP {status}");
    }
    match body.char_indices().nth(MAX_ERROR_BODY) {
        Some((cut, _)) => format!("HTTP {status}: {}...", &body[..cut]),
        None => format!("HTTP {status}: {body}"),
    }
}

/// The error message for a failed KAS call, keeping the KAS's explanation
pub(crate) fn kas_http_error(what: &str, status: u16, body: &str) -> String {
    let detail = kas_error_detail(status, body);
    match status {
        401 => format!("{what}: authentication failed ({detail})"),
        403 => format!("{what}: access denied by KAS ({detail})"),
        _ => format!("{what} failed: {detail}"),
    }
}

/// Read a failed response's body as text, for [`kas_http_error`]
async fn response_text(resp: &Response) -> String {
    match resp.text() {
        Ok(promise) => JsFuture::from(promise)
            .await
            .ok()
            .and_then(|v| v.as_string())
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// Set the headers of a Connect unary JSON call
fn set_connect_headers(request: &Request) -> Result<(), String> {
    let headers = request.headers();
    for (name, value) in [
        ("Content-Type", "application/json"),
        ("Accept", "application/json"),
        ("Connect-Protocol-Version", "1"),
    ] {
        headers
            .set(name, value)
            .map_err(|e| format!("Failed to set {name} header: {:?}", e))?;
    }
    Ok(())
}

/// Issue a `fetch(request)` call in either a browser `Window` or a Web Worker / global context.
fn fetch_with_request(request: &Request) -> Result<js_sys::Promise, String> {
    if let Some(window) = web_sys::window() {
        return Ok(window.fetch_with_request(request));
    }
    let global = js_sys::global();
    let fetch_val = js_sys::Reflect::get(&global, &wasm_bindgen::JsValue::from_str("fetch"))
        .map_err(|_| "No fetch function available in this environment".to_string())?;
    let fetch_fn: js_sys::Function = fetch_val
        .dyn_into()
        .map_err(|_| "globalThis.fetch is not a function".to_string())?;
    let promise = fetch_fn
        .call1(&global, request)
        .map_err(|e| format!("Failed to invoke fetch: {:?}", e))?;
    promise
        .dyn_into()
        .map_err(|_| "fetch did not return a Promise".to_string())
}

/// Fetch the KAS's RSA public key over Connect
///
/// `kas_url` is the KAS URL written into the TDF (for example
/// `https://platform.example.com/kas`); the request goes to
/// `<origin>/kas.AccessService/PublicKey` and asks for the `rsa:2048` key,
/// which `tdf_create` wraps with RSA-OAEP. Redirects are refused, so a 3xx
/// cannot substitute a public key from another host.
pub async fn fetch_kas_public_key(kas_url: &str) -> Result<KasPublicKeyResponse, String> {
    let endpoint = build_public_key_endpoint(kas_url)?;

    let body = serde_json::json!({ "algorithm": algorithm::RSA_2048 }).to_string();
    let opts = RequestInit::new();
    opts.set_method("POST");
    opts.set_mode(RequestMode::Cors);
    opts.set_redirect(RequestRedirect::Error);
    opts.set_body(&wasm_bindgen::JsValue::from_str(&body));

    let request = Request::new_with_str_and_init(&endpoint, &opts)
        .map_err(|e| format!("Failed to create request: {:?}", e))?;
    set_connect_headers(&request)?;

    // Make the request using browser/worker fetch API
    let resp_value = JsFuture::from(fetch_with_request(&request)?)
        .await
        .map_err(|e| format!("Fetch failed: {:?}", e))?;

    let resp: Response = resp_value
        .dyn_into()
        .map_err(|_| "Response is not a Response object")?;

    if !resp.ok() {
        let body = response_text(&resp).await;
        return Err(kas_http_error(
            &format!("KAS public key request to {endpoint}"),
            resp.status(),
            &body,
        ));
    }

    let json = JsFuture::from(
        resp.json()
            .map_err(|e| format!("Failed to get JSON: {:?}", e))?,
    )
    .await
    .map_err(|e| format!("Failed to parse JSON: {:?}", e))?;

    let key_response: KasPublicKeyResponse = serde_wasm_bindgen::from_value(json)
        .map_err(|e| format!("Failed to deserialize response: {:?}", e))?;

    Ok(key_response)
}

/// Wrap a payload key with RSA-OAEP using KAS public key (async)
///
/// This function wraps a symmetric payload key with an RSA public key using OAEP padding.
/// Uses SHA-1 for compatibility with the OpenTDF Go SDK.
/// Uses WebCrypto for constant-time operations.
///
/// # Arguments
///
/// * `payload_key` - The symmetric key to wrap (typically 32 bytes for AES-256)
/// * `kas_public_key_pem` - PEM-encoded RSA public key from KAS
///
/// # Returns
///
/// Base64-encoded wrapped key ready for inclusion in TDF manifest
pub async fn wrap_key_with_rsa_oaep(
    payload_key: &[u8],
    kas_public_key_pem: &str,
) -> Result<String, String> {
    webcrypto::wrap_key_with_rsa_oaep(payload_key, kas_public_key_pem).await
}

/// RSA-2048 ephemeral key pair for KAS rewrap protocol
///
/// Uses WebCrypto-generated keys for constant-time operations.
pub struct EphemeralRsaKeyPair {
    /// WebCrypto private key for decryption
    pub private_key: CryptoKey,
    /// PEM-encoded public key
    pub public_key_pem: String,
}

/// Generate ephemeral RSA-2048 key pair for KAS communication (async)
///
/// Creates a new RSA-2048 key pair for secure key exchange with KAS.
/// The private key is used to decrypt the wrapped payload key, and the
/// public key is sent to KAS in the rewrap request.
/// Uses WebCrypto for secure key generation.
pub async fn generate_rsa_keypair() -> Result<EphemeralRsaKeyPair, String> {
    let keypair = webcrypto::generate_rsa_keypair().await?;

    Ok(EphemeralRsaKeyPair {
        private_key: keypair.private_key,
        public_key_pem: keypair.public_key_pem,
    })
}

// Protocol structs are now imported from opentdf_protocol::kas

/// Build the unsigned rewrap request for one key access object
///
/// Carries the manifest's policy and the key access object at `index` in
/// `encryptionInformation.keyAccess`, under the id `kao-<index>`, with its
/// split id (`sid`), as the Go SDK sends it.
pub fn build_rewrap_request(
    manifest: &opentdf::TdfManifest,
    index: usize,
    client_public_key_pem: &str,
) -> Result<UnsignedRewrapRequest, String> {
    // Extract policy UUID from base64-encoded policy JSON
    let policy_bytes = BASE64
        .decode(&manifest.encryption_information.policy)
        .map_err(|e| format!("Failed to decode policy: {}", e))?;

    let policy_json: serde_json::Value = serde_json::from_slice(&policy_bytes)
        .map_err(|e| format!("Failed to parse policy JSON: {}", e))?;

    let policy_uuid = policy_json
        .get("uuid")
        .and_then(|v| v.as_str())
        .ok_or("Policy missing 'uuid' field")?
        .to_string();

    // Validate UUID format (36 characters)
    if policy_uuid.len() != 36 {
        return Err(format!("Invalid UUID format: {}", policy_uuid));
    }

    let kao = manifest
        .encryption_information
        .key_access
        .get(index)
        .ok_or_else(|| format!("No key access object {index} in the manifest"))?;

    Ok(UnsignedRewrapRequest {
        client_public_key: client_public_key_pem.to_string(),
        requests: vec![PolicyRequest {
            algorithm: None, // Standard TDF uses None
            policy: Policy {
                id: policy_uuid,
                body: manifest.encryption_information.policy.clone(),
            },
            key_access_objects: vec![KeyAccessObjectWrapper {
                key_access_object_id: key_access_object_id(index),
                key_access_object: KeyAccessObject::from(kao),
            }],
        }],
    })
}

/// The id a key access object is sent under in a rewrap request
pub(crate) fn key_access_object_id(index: usize) -> String {
    format!("kao-{index}")
}

/// Create signed JWT (ES256) for rewrap request
///
/// Signs the rewrap request with an ephemeral P-256 ECDSA key.
/// The JWT includes the requestBody (as a JSON string), iat, and exp claims.
pub fn create_signed_jwt(request: &UnsignedRewrapRequest) -> Result<String, String> {
    use p256::ecdsa::{SigningKey, signature::Signer};
    use p256::elliptic_curve::Generate;

    // Generate ephemeral P-256 signing key
    let signing_key = SigningKey::generate();

    // Serialize request body to JSON
    let request_body = serde_json::to_string(request)
        .map_err(|e| format!("Failed to serialize request: {}", e))?;

    // Get current UNIX timestamp using JavaScript Date API
    let now = js_sys::Date::now() as u64 / 1000;

    // Create JWT header and payload
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "JWT"
    });

    // CRITICAL: requestBody MUST be a string, not a JSON object
    let payload = serde_json::json!({
        "requestBody": request_body,
        "iat": now,
        "exp": now + 60
    });

    // Base64URL encode header and payload
    let header_json =
        serde_json::to_vec(&header).map_err(|e| format!("Failed to encode header: {}", e))?;
    let payload_json =
        serde_json::to_vec(&payload).map_err(|e| format!("Failed to encode payload: {}", e))?;

    let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&header_json);
    let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload_json);

    // Create signing input
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    // Sign with P-256
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());

    // Base64URL encode signature
    let signature_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes());

    // Return complete JWT
    Ok(format!("{}.{}", signing_input, signature_b64))
}

// RewrapResponse, PolicyRewrapResult, KeyAccessRewrapResult are now imported from opentdf_protocol::kas

/// Unwrapped response with key ready for decryption
pub struct UnwrappedResponse {
    pub wrapped_key: Vec<u8>,
}

/// POST rewrap request to KAS using browser Fetch API
///
/// Sends the signed JWT rewrap request to KAS and handles the response.
/// Requires a valid OAuth bearer token for authentication.
///
/// The endpoint must have passed the caller's KAS allowlist, because the
/// bearer token is sent to it. Redirects are refused, so a 3xx from the KAS
/// cannot forward the token-carrying request to another host.
pub async fn post_rewrap_request(
    endpoint: &TrustedRewrapEndpoint,
    oauth_token: &str,
    signed_token: &str,
    key_access_object_id: &str,
) -> Result<UnwrappedResponse, String> {
    // Build request body
    let request_body = serde_json::json!({
        "signedRequestToken": signed_token
    });
    let body_str = serde_json::to_string(&request_body)
        .map_err(|e| format!("Failed to serialize request: {}", e))?;

    // Create request
    let opts = RequestInit::new();
    opts.set_method("POST");
    opts.set_mode(RequestMode::Cors);
    opts.set_redirect(RequestRedirect::Error);
    opts.set_body(&wasm_bindgen::JsValue::from_str(&body_str));

    let request = Request::new_with_str_and_init(endpoint.as_str(), &opts)
        .map_err(|e| format!("Failed to create request: {:?}", e))?;

    // Set headers
    request
        .headers()
        .set("Authorization", &format!("Bearer {}", oauth_token))
        .map_err(|e| format!("Failed to set auth header: {:?}", e))?;
    set_connect_headers(&request)?;

    // Make request (works in both Window and Web Worker contexts)
    let resp_value = JsFuture::from(fetch_with_request(&request)?)
        .await
        .map_err(|e| format!("Fetch failed: {:?}", e))?;

    let resp: Response = resp_value
        .dyn_into()
        .map_err(|_| "Response is not a Response object")?;

    // Handle HTTP errors, keeping the KAS's own explanation
    if !resp.ok() {
        let body = response_text(&resp).await;
        return Err(kas_http_error("KAS rewrap", resp.status(), &body));
    }

    // Parse response JSON
    let json = JsFuture::from(
        resp.json()
            .map_err(|e| format!("Failed to get JSON: {:?}", e))?,
    )
    .await
    .map_err(|e| format!("Failed to parse JSON: {:?}", e))?;

    let rewrap_resp: RewrapResponse = serde_wasm_bindgen::from_value(json)
        .map_err(|e| format!("Failed to deserialize response: {:?}", e))?;

    let wrapped_key = wrapped_key_for(&rewrap_resp, key_access_object_id)?;
    Ok(UnwrappedResponse { wrapped_key })
}

/// The wrapped key the KAS returned for `key_access_object_id`, or the
/// KAS's reason for refusing it
///
/// Each request carries one key access object, so when no result carries
/// its id (a KAS that omits the id, which protojson does when it is empty,
/// or names the field differently) a response with exactly one result is
/// that object's result, as the native client reads it.
pub(crate) fn wrapped_key_for(
    rewrap_resp: &RewrapResponse,
    key_access_object_id: &str,
) -> Result<Vec<u8>, String> {
    let mut results = rewrap_resp.responses.iter().flat_map(|r| r.results.iter());
    let key_result = results
        .clone()
        .find(|r| r.key_access_object_id == key_access_object_id)
        .or_else(|| match (results.next(), results.next()) {
            (Some(only), None) => Some(only),
            _ => None,
        })
        .ok_or_else(|| format!("KAS returned no result for {key_access_object_id}"))?;

    // Check access status
    if key_result.status != "permit" {
        let error_msg = key_result
            .error
            .clone()
            .unwrap_or_else(|| "Access denied".to_string());
        return Err(format!("KAS denied access: {}", error_msg));
    }

    // Get wrapped key (try non-empty kasWrappedKey first, then legacy entityWrappedKey)
    let wrapped_key_b64 = key_result
        .kas_wrapped_key
        .as_ref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            key_result
                .entity_wrapped_key
                .as_ref()
                .filter(|s| !s.is_empty())
        })
        .ok_or("Missing wrapped key in response")?;

    BASE64
        .decode(wrapped_key_b64)
        .map_err(|e| format!("Failed to decode wrapped key: {}", e))
}

/// Unwrap payload key using RSA-OAEP (SHA-1) decryption via WebCrypto (async)
///
/// Decrypts the wrapped payload key returned from KAS using the ephemeral
/// RSA private key. Uses OAEP padding with SHA-1 for Go SDK compatibility.
/// Uses WebCrypto for constant-time decryption.
pub async fn unwrap_rsa_oaep(
    wrapped_key: &[u8],
    private_key: &CryptoKey,
) -> Result<Vec<u8>, String> {
    webcrypto::unwrap_key_with_rsa_oaep(wrapped_key, private_key).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kas_public_key_response_deserialization() {
        let json = r#"{
            "publicKey": "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----\n",
            "kid": "r1"
        }"#;

        let response: KasPublicKeyResponse = serde_json::from_str(json).unwrap();
        assert!(
            response
                .public_key
                .starts_with("-----BEGIN PUBLIC KEY-----")
        );
        assert_eq!(response.kid, "r1");
    }

    #[test]
    fn test_build_public_key_endpoint_security() {
        // Connect is served at the KAS origin; the URL's path is dropped
        for (kas_url, expected) in [
            (
                "https://kas.example.com",
                "https://kas.example.com/kas.AccessService/PublicKey",
            ),
            (
                "https://kas.example.com/kas",
                "https://kas.example.com/kas.AccessService/PublicKey",
            ),
            (
                "https://kas.example.com/kas/",
                "https://kas.example.com/kas.AccessService/PublicKey",
            ),
            (
                "https://platform.arkavo.net",
                "https://platform.arkavo.net/kas.AccessService/PublicKey",
            ),
            (
                "http://localhost:8080/kas",
                "http://localhost:8080/kas.AccessService/PublicKey",
            ),
            (
                "http://127.0.0.1:8080",
                "http://127.0.0.1:8080/kas.AccessService/PublicKey",
            ),
            (
                "https://kas.example.com:443/kas",
                "https://kas.example.com/kas.AccessService/PublicKey",
            ),
        ] {
            assert_eq!(
                build_public_key_endpoint(kas_url).unwrap(),
                expected,
                "{kas_url}"
            );
        }
        assert!(build_public_key_endpoint("http://kas.example.com/kas").is_err());
        assert!(build_public_key_endpoint("https://user:pass@kas.example.com/kas").is_err());
        assert!(build_public_key_endpoint("https://kas.example.com/kas?foo=bar").is_err());
        assert!(build_public_key_endpoint("https://kas.example.com/kas#frag").is_err());
        assert!(build_public_key_endpoint("javascript:alert(1)").is_err());
    }

    #[test]
    fn public_key_response_without_kid_reads() {
        let response: KasPublicKeyResponse =
            serde_json::from_str(r#"{"publicKey":"-----BEGIN PUBLIC KEY-----"}"#).unwrap();
        assert_eq!(response.kid, "");
    }

    #[test]
    fn kas_errors_keep_the_kas_explanation() {
        // A Connect error envelope (#43 showed only "Policy evaluation failed")
        assert_eq!(
            kas_http_error(
                "KAS rewrap",
                403,
                r#"{"code":"permission_denied","message":"forbidden"}"#
            ),
            "KAS rewrap: access denied by KAS (permission_denied: forbidden)"
        );
        assert_eq!(
            kas_http_error("KAS rewrap", 401, r#"{"code":"unauthenticated"}"#),
            "KAS rewrap: authentication failed (unauthenticated)"
        );
        assert_eq!(
            kas_http_error("KAS rewrap", 404, "404 page not found\n"),
            "KAS rewrap failed: HTTP 404: 404 page not found"
        );
        assert_eq!(
            kas_http_error("KAS rewrap", 502, ""),
            "KAS rewrap failed: HTTP 502"
        );
        let long = "x".repeat(MAX_ERROR_BODY + 100);
        let detail = kas_error_detail(500, &long);
        assert!(detail.ends_with("..."));
        assert!(detail.len() < MAX_ERROR_BODY + 20);
    }

    fn rewrap_response(json: serde_json::Value) -> RewrapResponse {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn the_result_for_the_requested_object_is_used() {
        let resp = rewrap_response(serde_json::json!({
            "responses": [{"policyId": "p", "results": [
                {"keyAccessObjectId": "kao-0", "status": "fail", "error": "nope"},
                {"keyAccessObjectId": "kao-2", "status": "permit", "kasWrappedKey": "AQID"}
            ]}]
        }));
        assert_eq!(wrapped_key_for(&resp, "kao-2").unwrap(), vec![1, 2, 3]);
        assert_eq!(
            wrapped_key_for(&resp, "kao-0").unwrap_err(),
            "KAS denied access: nope"
        );
        // Two results, neither for kao-1: no guessing
        assert!(wrapped_key_for(&resp, "kao-1").is_err());
    }

    #[test]
    fn a_single_result_without_the_id_is_the_requested_objects() {
        // protojson omits an empty id; examples/mock_kas_server.rs names it "id"
        for result in [
            serde_json::json!({"status": "permit", "kasWrappedKey": "AQID"}),
            serde_json::json!({"id": "kao-0", "status": "permit", "kasWrappedKey": "AQID"}),
        ] {
            let resp = rewrap_response(serde_json::json!({
                "responses": [{"policyId": "p", "results": [result]}]
            }));
            assert_eq!(wrapped_key_for(&resp, "kao-0").unwrap(), vec![1, 2, 3]);
        }
        let denied = rewrap_response(serde_json::json!({
            "responses": [{"results": [{"status": "fail", "error": "no"}]}]
        }));
        assert_eq!(
            wrapped_key_for(&denied, "kao-0").unwrap_err(),
            "KAS denied access: no"
        );
        let empty = rewrap_response(serde_json::json!({"responses": []}));
        assert!(wrapped_key_for(&empty, "kao-0").is_err());
    }

    #[test]
    fn rewrap_request_carries_one_object_and_its_split_id() {
        use opentdf::manifest::KeyAccess;

        let mut manifest = opentdf::TdfManifest::new(
            "0.payload".to_string(),
            "https://kas.example.com".to_string(),
        );
        manifest.encryption_information.policy =
            BASE64.encode(r#"{"uuid":"6f1a3e2c-0b7d-4c55-9a1e-2d8f4b6c7e90","body":{}}"#);
        let mut second = KeyAccess::new("https://kas-b.example.com".to_string());
        second.sid = Some("s2".to_string());
        manifest.encryption_information.key_access.push(second);

        let request = build_rewrap_request(&manifest, 1, "PEM").unwrap();
        let kaos = &request.requests[0].key_access_objects;
        assert_eq!(kaos.len(), 1);
        assert_eq!(kaos[0].key_access_object_id, "kao-1");
        assert_eq!(kaos[0].key_access_object.url, "https://kas-b.example.com");
        let json = serde_json::to_value(&kaos[0].key_access_object).unwrap();
        assert_eq!(json["sid"], "s2");
        // The binding is sent as the manifest holds it, with its algorithm
        let binding = &manifest.encryption_information.key_access[1].policy_binding;
        assert_eq!(json["policyBinding"]["hash"], binding.hash.as_str());
        assert_eq!(json["policyBinding"]["algorithm"], binding.alg.as_str());
        assert_eq!(json["type"], "wrapped");
        assert!(build_rewrap_request(&manifest, 2, "PEM").is_err());
    }
}
