use opentdf::prelude::*;
use std::collections::HashMap;
use std::io::Cursor;
use wasm_bindgen::prelude::*;

mod kas;
mod kas_trust;
pub mod pdp;
/// WebCrypto RSA-OAEP operations via browser's SubtleCrypto API
pub mod webcrypto;

// Set up panic hook for better error messages in the browser
#[wasm_bindgen(start)]
pub fn init() {
    console_error_panic_hook::set_once();
}

/// Result type for WASM operations
#[wasm_bindgen]
pub struct WasmResult {
    success: bool,
    data: Option<String>,
    error: Option<String>,
}

#[wasm_bindgen]
impl WasmResult {
    #[wasm_bindgen(getter)]
    pub fn success(&self) -> bool {
        self.success
    }

    #[wasm_bindgen(getter)]
    pub fn data(&self) -> Option<String> {
        self.data.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn error(&self) -> Option<String> {
        self.error.clone()
    }
}

impl WasmResult {
    fn ok(data: String) -> Self {
        WasmResult {
            success: true,
            data: Some(data),
            error: None,
        }
    }

    fn err(error: String) -> Self {
        WasmResult {
            success: false,
            data: None,
            error: Some(error),
        }
    }
}

/// Create a TDF archive with encrypted data (async)
///
/// This function fetches the KAS public key and wraps the DEK securely.
/// The DEK never leaves the WASM environment.
///
/// # Arguments
/// * `data` - Base64-encoded data to encrypt
/// * `kas_url` - KAS (Key Access Service) URL
/// * `policy_json` - JSON string containing the policy
/// * `policy_validation` - optional: `"standard"` (the default) accepts only
///   the standard OpenTDF policy a platform KAS reads, with attribute value
///   FQN entries; `"permissive"` accepts any JSON object, such as this
///   crate's operator and logical conditions
///
/// # Returns
/// Promise resolving to WasmResult with base64-encoded TDF archive
#[wasm_bindgen]
pub async fn tdf_create(
    data: String,
    kas_url: String,
    policy_json: String,
    policy_validation: Option<String>,
) -> WasmResult {
    let validator: Box<dyn PolicyValidator> = match policy_validation.as_deref() {
        None | Some("standard") => Box::new(StandardPolicyValidator),
        Some("permissive") => Box::new(PermissivePolicyValidator),
        Some(other) => {
            return WasmResult::err(format!(
                "Unknown policy_validation {other:?}: use \"standard\" or \"permissive\""
            ));
        }
    };
    match _tdf_create_impl(&data, &kas_url, &policy_json, &*validator).await {
        Ok(result) => WasmResult::ok(result),
        Err(e) => WasmResult::err(e),
    }
}

async fn _tdf_create_impl(
    data: &str,
    kas_url: &str,
    policy_json: &str,
    validator: &dyn PolicyValidator,
) -> Result<String, String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

    // Step 1: Fetch KAS public key from the server
    let kas_key_response = kas::fetch_kas_public_key(kas_url).await?;

    // Step 2: Decode base64 input data
    let data_bytes = BASE64
        .decode(data)
        .map_err(|e| format!("Failed to decode data: {}", e))?;

    // Step 3: Parse and validate the policy: UUID, time window, conditions
    // and dissem entries. validate_structure, not validate, because a
    // standard policy may have attributes and no dissem list. Its wire
    // format is checked in step 9.
    let policy: Policy =
        serde_json::from_str(policy_json).map_err(|e| format!("Failed to parse policy: {}", e))?;
    policy
        .validate_structure()
        .map_err(|e| format!("Invalid policy: {}", e))?;

    // Step 4: Create TDF encryption instance with generated keys
    let tdf_encryption =
        TdfEncryption::new().map_err(|e| format!("Failed to create encryption: {}", e))?;

    // Step 5: Encrypt the data with segments (required for proper decryption)
    let segment_size = 1024 * 1024; // 1MB segments (default)
    let segmented_payload = tdf_encryption
        .encrypt_with_segments(&data_bytes, segment_size)
        .map_err(|e| format!("Failed to encrypt: {}", e))?;

    // Step 6: Wrap the payload key with KAS public key using RSA-OAEP (via WebCrypto)
    let wrapped_key =
        kas::wrap_key_with_rsa_oaep(tdf_encryption.payload_key(), &kas_key_response.public_key)
            .await?;

    // Step 7: Concatenate all encrypted segments
    let ciphertext_bytes: Vec<u8> = segmented_payload
        .segments
        .iter()
        .flat_map(|s| s.iter().copied())
        .collect();

    // Step 8: Create manifest
    let mut manifest = TdfManifest::new("0.payload".to_string(), kas_url.to_string());
    manifest.encryption_information.method.algorithm = "AES-256-GCM".to_string();
    manifest.encryption_information.method.iv = String::new(); // Segments have their own IVs

    // Step 9: Serialize the policy once, check it with the caller's
    // validator, then store and bind exactly those bytes
    let policy_json_bytes = policy
        .to_json()
        .map_err(|e| format!("Failed to serialize policy: {}", e))?;
    validator
        .validate(&policy_json_bytes)
        .map_err(|e| match e {
            PolicyError::ValidationFailed(errors) => format!(
                "Policy is not a standard OpenTDF policy: {}",
                errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            other => format!("Policy refused: {}", other),
        })?;
    manifest.set_policy_raw(&policy_json_bytes);

    // Step 10: Generate policy binding

    manifest.encryption_information.key_access[0]
        .generate_policy_binding_raw(&policy_json_bytes, tdf_encryption.payload_key())
        .map_err(|e| format!("Failed to generate policy binding: {}", e))?;

    // Step 11: Set wrapped key and kid
    manifest.encryption_information.key_access[0].wrapped_key = wrapped_key;
    // protojson omits an empty kid; write none rather than ""
    manifest.encryption_information.key_access[0].kid =
        Some(kas_key_response.kid).filter(|kid| !kid.is_empty());

    // Step 12: Set segment information in manifest
    use opentdf::manifest::Segment;
    for seg_info in &segmented_payload.segment_info {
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
    if let Some(first_seg) = segmented_payload.segment_info.first() {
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
        .generate_root_signature(&segmented_payload.gmac_tags, tdf_encryption.payload_key())
        .map_err(|e| format!("Failed to generate root signature: {}", e))?;

    // Step 13: Build TDF archive in memory
    let mut builder = TdfArchiveMemoryBuilder::new();
    builder
        .add_entry(&manifest, &ciphertext_bytes, 0)
        .map_err(|e| format!("Failed to add entry: {}", e))?;

    let tdf_bytes = builder
        .finish()
        .map_err(|e| format!("Failed to finish archive: {}", e))?;

    // Step 14: Encode result as base64
    Ok(BASE64.encode(&tdf_bytes))
}

/// Read a TDF archive and return its manifest
///
/// # Arguments
/// * `tdf_data` - Base64-encoded TDF archive
///
/// # Returns
/// JSON string containing the TDF manifest
#[wasm_bindgen]
pub fn tdf_read(tdf_data: &str) -> WasmResult {
    match _tdf_read_impl(tdf_data) {
        Ok(result) => WasmResult::ok(result),
        Err(e) => WasmResult::err(e),
    }
}

fn _tdf_read_impl(tdf_data: &str) -> Result<String, String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

    // Decode base64 TDF data
    let tdf_bytes = BASE64
        .decode(tdf_data)
        .map_err(|e| format!("Failed to decode TDF: {}", e))?;

    // Open TDF archive from bytes using Cursor
    let cursor = Cursor::new(tdf_bytes);
    let mut archive = TdfArchive::new(cursor).map_err(|e| format!("Failed to open TDF: {}", e))?;

    // Get entry and manifest
    let entry = archive
        .by_index()
        .map_err(|e| format!("Failed to read TDF entry: {}", e))?;

    // Serialize manifest to JSON
    serde_json::to_string(&entry.manifest)
        .map_err(|e| format!("Failed to serialize manifest: {}", e))
}

/// Decrypt a TDF archive using KAS rewrap protocol (async)
///
/// This performs the complete KAS rewrap flow:
/// 1. Parse TDF manifest and extract policy/key access info
/// 2. Check the KAS URL of each key access object against `allowed_kas_urls`
/// 3. Generate ephemeral RSA-2048 key pair
/// 4. For each key split, build and sign a JWT rewrap request (ES256) for one
///    trusted key access object, with its `sid`
/// 5. POST it to the KAS's Connect endpoint,
///    `<origin>/kas.AccessService/Rewrap`, with OAuth token
/// 6. Unwrap each returned share using RSA-OAEP (SHA-1) and XOR the shares
/// 7. Decrypt payload with AES-256-GCM
///
/// # Security
/// A TDF is untrusted input and names its own KAS. The OAuth token is sent
/// only to a KAS whose origin (scheme, host and port) equals the origin of an
/// entry of `allowed_kas_urls`; if a key split has no such KAS, decryption
/// fails before any request is made. An empty list rejects every TDF. URLs must use
/// `https`, except `http` for loopback hosts during development. Redirects
/// from the KAS are not followed.
///
/// Only the origin of each entry is compared: the TDF still chooses the path
/// under that origin, so list origins that are dedicated to a KAS.
///
/// # Arguments
/// * `tdf_data` - Base64-encoded TDF archive
/// * `kas_token` - OAuth bearer token for KAS authentication
/// * `allowed_kas_urls` - URLs of the KAS instances the caller trusts with
///   `kas_token` (e.g. `["https://kas.example.com"]`)
///
/// # Returns
/// Promise resolving to WasmResult with base64-encoded plaintext
#[wasm_bindgen]
pub async fn tdf_decrypt_with_kas(
    tdf_data: String,
    kas_token: String,
    allowed_kas_urls: Vec<String>,
) -> WasmResult {
    match _tdf_decrypt_with_kas_impl(&tdf_data, &kas_token, &allowed_kas_urls).await {
        Ok(plaintext_b64) => WasmResult::ok(plaintext_b64),
        Err(e) => WasmResult::err(e),
    }
}

async fn _tdf_decrypt_with_kas_impl(
    tdf_data: &str,
    kas_token: &str,
    allowed_kas_urls: &[String],
) -> Result<String, String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

    // Step 1: Parse TDF archive and extract manifest
    let tdf_bytes = BASE64
        .decode(tdf_data)
        .map_err(|e| format!("Failed to decode TDF: {}", e))?;

    let cursor = Cursor::new(tdf_bytes.clone());
    let mut archive = TdfArchive::new(cursor).map_err(|e| format!("Failed to open TDF: {}", e))?;

    let entry = archive
        .by_index()
        .map_err(|e| format!("Failed to read TDF entry: {}", e))?;

    // Step 2: Decide which KAS the manifest names may be contacted.
    //
    // The manifest is untrusted and every rewrap request carries the
    // caller's bearer token, so this runs before anything else is done with
    // the TDF: each key split needs a key access object on a trusted KAS,
    // and only those objects are ever sent.
    let trusted = kas_trust::TrustedKas::new(allowed_kas_urls).map_err(|e| e.to_string())?;
    let plan =
        kas_trust::trusted_split_plan(&entry.manifest, &trusted).map_err(|e| e.to_string())?;

    // Step 3: Generate ephemeral RSA-2048 key pair (via WebCrypto)
    let ephemeral_keypair = kas::generate_rsa_keypair().await?;

    // Steps 4-7: for each split, rewrap its key access objects in manifest
    // order until one KAS releases the share; the payload key is the XOR of
    // the shares (a TDF without splits has one share, the key itself).
    let mut shares = Vec::with_capacity(plan.len());
    for candidates in &plan {
        let mut last_error = String::new();
        let mut share = None;
        for candidate in candidates {
            match rewrap_share(&entry.manifest, candidate, &ephemeral_keypair, kas_token).await {
                Ok(value) => {
                    share = Some(value);
                    break;
                }
                Err(e) => last_error = e,
            }
        }
        shares.push(share.ok_or(last_error)?);
    }
    let payload_key = opentdf::key_split::combine_shares(&shares).map_err(|e| e.to_string())?;

    // Step 8: Decrypt payload
    //
    // `decrypt_with_key` verifies every manifest segment hash and the root
    // signature against the GMAC tags of the ciphertext, and aborts before
    // returning plaintext if either check fails.
    let plaintext = entry
        .decrypt_with_key(&payload_key)
        .map_err(|e| format!("Decryption failed: {}", e))?;

    // Step 9: Return base64-encoded plaintext
    Ok(BASE64.encode(&plaintext))
}

/// Rewrap one key access object at its trusted KAS and unwrap the share
async fn rewrap_share(
    manifest: &TdfManifest,
    candidate: &kas_trust::TrustedKeyAccess,
    ephemeral_keypair: &kas::EphemeralRsaKeyPair,
    kas_token: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let unsigned_request =
        kas::build_rewrap_request(manifest, candidate.index, &ephemeral_keypair.public_key_pem)?;
    let signed_token = kas::create_signed_jwt(&unsigned_request)?;
    let rewrap_response = kas::post_rewrap_request(
        &candidate.endpoint,
        kas_token,
        &signed_token,
        &kas::key_access_object_id(candidate.index),
    )
    .await?;
    let share =
        kas::unwrap_rsa_oaep(&rewrap_response.wrapped_key, &ephemeral_keypair.private_key).await?;
    Ok(zeroize::Zeroizing::new(share))
}

/// Create a policy from JSON
///
/// # Arguments
/// * `policy_json` - JSON string containing policy definition
///
/// # Returns
/// JSON string of the validated policy
#[wasm_bindgen]
pub fn policy_create(policy_json: &str) -> WasmResult {
    match _policy_create_impl(policy_json) {
        Ok(result) => WasmResult::ok(result),
        Err(e) => WasmResult::err(e),
    }
}

fn _policy_create_impl(policy_json: &str) -> Result<String, String> {
    let policy: Policy =
        serde_json::from_str(policy_json).map_err(|e| format!("Failed to parse policy: {}", e))?;
    policy
        .validate()
        .map_err(|e| format!("Invalid policy: {}", e))?;

    serde_json::to_string(&policy).map_err(|e| format!("Failed to serialize policy: {}", e))
}

/// Evaluate attribute-based access control policy
///
/// # Arguments
/// * `policy_json` - JSON string containing the attribute policy
/// * `attributes_json` - JSON string containing user attributes as key-value pairs
///
/// # Returns
/// Boolean indicating whether access should be granted
#[wasm_bindgen]
pub fn access_evaluate(policy_json: &str, attributes_json: &str) -> WasmResult {
    match _access_evaluate_impl(policy_json, attributes_json) {
        Ok(result) => WasmResult::ok(result.to_string()),
        Err(e) => WasmResult::err(e),
    }
}

fn _access_evaluate_impl(policy_json: &str, attributes_json: &str) -> Result<bool, String> {
    // Parse attribute policy
    let policy: AttributePolicy =
        serde_json::from_str(policy_json).map_err(|e| format!("Failed to parse policy: {}", e))?;

    // Parse user attributes
    let attrs: HashMap<String, serde_json::Value> = serde_json::from_str(attributes_json)
        .map_err(|e| format!("Failed to parse attributes: {}", e))?;

    // Convert to AttributeIdentifier -> AttributeValue map
    let mut user_attrs: HashMap<AttributeIdentifier, AttributeValue> = HashMap::new();
    for (key, value) in attrs {
        let attr_id = AttributeIdentifier::from_string(&key)
            .map_err(|e| format!("Invalid attribute identifier '{}': {}", key, e))?;

        let attr_value = match value {
            serde_json::Value::String(s) => AttributeValue::String(s),
            serde_json::Value::Number(n) => AttributeValue::Number(n.as_f64().unwrap_or(0.0)),
            serde_json::Value::Bool(b) => AttributeValue::Boolean(b),
            serde_json::Value::Array(arr) => {
                // Validate that every element has the same supported type (never silently drop)
                if let Some(first) = arr.first() {
                    match first {
                        serde_json::Value::String(_) => {
                            let strings: Result<Vec<String>, String> = arr
                                .iter()
                                .map(|v| {
                                    v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                                        format!(
                                            "Mixed array element types for string attribute '{}'",
                                            key
                                        )
                                    })
                                })
                                .collect();
                            AttributeValue::StringArray(strings?)
                        }
                        serde_json::Value::Number(_) => {
                            let numbers: Result<Vec<f64>, String> = arr
                                .iter()
                                .map(|v| {
                                    v.as_f64().ok_or_else(|| {
                                        format!(
                                            "Mixed array element types for number attribute '{}'",
                                            key
                                        )
                                    })
                                })
                                .collect();
                            AttributeValue::NumberArray(numbers?)
                        }
                        _ => {
                            return Err(format!(
                                "Unsupported array element type for attribute '{}'",
                                key
                            ));
                        }
                    }
                } else {
                    AttributeValue::StringArray(vec![])
                }
            }
            _ => return Err(format!("Unsupported value type for attribute '{}'", key)),
        };

        user_attrs.insert(attr_id, attr_value);
    }

    // Evaluate policy
    policy
        .evaluate(&user_attrs)
        .map_err(|e| format!("Policy evaluation failed: {}", e))
}

/// Create an attribute identifier from namespace:name format
///
/// # Arguments
/// * `identifier` - String in format "namespace:name"
///
/// # Returns
/// JSON string containing the attribute identifier
#[wasm_bindgen]
pub fn attribute_identifier_create(identifier: &str) -> WasmResult {
    match _attribute_identifier_create_impl(identifier) {
        Ok(result) => WasmResult::ok(result),
        Err(e) => WasmResult::err(e),
    }
}

fn _attribute_identifier_create_impl(identifier: &str) -> Result<String, String> {
    let attr_id = AttributeIdentifier::from_string(identifier)
        .map_err(|e| format!("Failed to create attribute identifier: {}", e))?;

    serde_json::to_string(&attr_id)
        .map_err(|e| format!("Failed to serialize attribute identifier: {}", e))
}

/// Get version information
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::*;

    #[wasm_bindgen_test]
    fn test_version() {
        let v = version();
        assert!(!v.is_empty());
    }

    #[wasm_bindgen_test]
    fn test_attribute_identifier_create() {
        let result = attribute_identifier_create("gov.example:clearance");
        assert!(result.success());
        assert!(result.data().is_some());
    }

    #[wasm_bindgen_test]
    fn test_policy_create() {
        let policy_json = r#"{
            "uuid": "550e8400-e29b-41d4-a716-446655440000",
            "body": {
                "attributes": [],
                "dissem": ["user@example.com"]
            }
        }"#;

        let result = policy_create(policy_json);
        assert!(result.success());
        assert!(result.data().is_some());
    }

    /// Build a base64 TDF whose manifest names `kas_url` as its KAS
    fn tdf_naming_kas(kas_url: &str) -> String {
        tdf_with_manifest(&TdfManifest::new(
            "0.payload".to_string(),
            kas_url.to_string(),
        ))
    }

    fn tdf_with_manifest(manifest: &TdfManifest) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

        let mut builder = TdfArchiveMemoryBuilder::new();
        builder.add_entry(manifest, b"ciphertext", 0).unwrap();
        BASE64.encode(builder.finish().unwrap())
    }

    /// Replace `globalThis.fetch` with a stub that records the request in
    /// `globalThis.__kasSeen` ({url, method, headers, body}) and answers with
    /// `status` and `body`. Tests run one at a time in one Node process, so
    /// each test installs its own stub.
    fn stub_fetch(status: u16, body: &str) {
        let stub = js_sys::Function::new_with_args(
            "request",
            &format!(
                "return request.text().then(text => {{
                    globalThis.__kasSeen = {{
                        url: request.url,
                        method: request.method,
                        connect: request.headers.get('connect-protocol-version'),
                        contentType: request.headers.get('content-type'),
                        authorization: request.headers.get('authorization'),
                        body: text,
                    }};
                    return new Response({body}, {{ status: {status} }});
                }});",
                body = serde_json::to_string(body).unwrap(),
            ),
        );
        js_sys::Reflect::set(&js_sys::global(), &"fetch".into(), &stub).unwrap();
    }

    /// A member of the request the fetch stub last saw, as a string
    fn seen(member: &str) -> Option<String> {
        let seen = js_sys::Reflect::get(&js_sys::global(), &"__kasSeen".into()).ok()?;
        js_sys::Reflect::get(&seen, &member.into())
            .ok()?
            .as_string()
    }

    #[wasm_bindgen_test]
    async fn public_key_is_fetched_over_connect() {
        stub_fetch(
            200,
            r#"{"publicKey":"-----BEGIN PUBLIC KEY-----","kid":"r1"}"#,
        );
        let key = kas::fetch_kas_public_key("https://kas.example.com/kas")
            .await
            .unwrap();
        assert_eq!(key.kid, "r1");
        assert_eq!(
            seen("url").as_deref(),
            Some("https://kas.example.com/kas.AccessService/PublicKey")
        );
        assert_eq!(seen("method").as_deref(), Some("POST"));
        assert_eq!(seen("connect").as_deref(), Some("1"));
        assert_eq!(seen("contentType").as_deref(), Some("application/json"));
        assert_eq!(seen("body").as_deref(), Some(r#"{"algorithm":"rsa:2048"}"#));
        assert_eq!(seen("authorization"), None);
    }

    #[wasm_bindgen_test]
    async fn tdf_create_still_validates_the_policy_structure() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

        stub_fetch(
            200,
            r#"{"publicKey":"-----BEGIN PUBLIC KEY-----","kid":"r1"}"#,
        );
        let inverted = r#"{"uuid":"6f1a3e2c-0b7d-4c55-9a1e-2d8f4b6c7e90","valid_from":"2030-01-01T00:00:00Z","valid_to":"2020-01-01T00:00:00Z","body":{"dataAttributes":[{"attribute":{"namespace":"a","name":"b"},"operator":"equals"}]}}"#;
        let result = tdf_create(
            BASE64.encode(b"x"),
            "https://kas.example.com".to_string(),
            inverted.to_string(),
            Some("permissive".to_string()),
        )
        .await;
        let error = result.error().unwrap_or_default();
        assert!(error.starts_with("Invalid policy"), "{error}");
    }

    #[wasm_bindgen_test]
    async fn public_key_errors_keep_the_kas_explanation() {
        stub_fetch(404, "404 page not found");
        let error = kas::fetch_kas_public_key("https://kas.example.com")
            .await
            .unwrap_err();
        assert!(
            error.ends_with("failed: HTTP 404: 404 page not found"),
            "{error}"
        );
    }

    #[wasm_bindgen_test]
    async fn rewrap_goes_to_the_trusted_kas_over_connect_and_reports_its_error() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

        stub_fetch(403, r#"{"code":"permission_denied","message":"forbidden"}"#);
        let mut manifest = TdfManifest::new(
            "0.payload".to_string(),
            "https://kas.example.com/kas".to_string(),
        );
        manifest.encryption_information.policy =
            BASE64.encode(r#"{"uuid":"6f1a3e2c-0b7d-4c55-9a1e-2d8f4b6c7e90","body":{}}"#);

        let result = tdf_decrypt_with_kas(
            tdf_with_manifest(&manifest),
            "token".to_string(),
            vec!["https://kas.example.com".to_string()],
        )
        .await;

        assert!(!result.success());
        assert_eq!(
            result.error().as_deref(),
            Some("KAS rewrap: access denied by KAS (permission_denied: forbidden)")
        );
        assert_eq!(
            seen("url").as_deref(),
            Some("https://kas.example.com/kas.AccessService/Rewrap")
        );
        assert_eq!(seen("method").as_deref(), Some("POST"));
        assert_eq!(seen("connect").as_deref(), Some("1"));
        assert_eq!(seen("authorization").as_deref(), Some("Bearer token"));
        let body: serde_json::Value = serde_json::from_str(&seen("body").unwrap()).unwrap();
        assert!(body["signedRequestToken"].is_string());
    }

    /// The error `tdf_decrypt_with_kas` must fail with for this TDF and allowlist
    fn expected_trust_error(kas_url: &str, allowed: &[String]) -> String {
        let manifest = TdfManifest::new("0.payload".to_string(), kas_url.to_string());
        kas_trust::TrustedKas::new(allowed)
            .and_then(|trusted| kas_trust::trusted_split_plan(&manifest, &trusted))
            .unwrap_err()
            .to_string()
    }

    #[wasm_bindgen_test]
    async fn test_decrypt_rejects_empty_key_access() {
        let mut manifest = TdfManifest::new(
            "0.payload".to_string(),
            "https://kas.example.com".to_string(),
        );
        manifest.encryption_information.key_access.clear();

        let result = tdf_decrypt_with_kas(
            tdf_with_manifest(&manifest),
            "token".to_string(),
            vec!["https://kas.example.com".to_string()],
        )
        .await;

        assert!(!result.success());
        assert_eq!(
            result.error(),
            Some(kas_trust::KasTrustError::NoKeyAccess.to_string())
        );
    }

    // The three tests below run where no KAS is reachable. They pass only if
    // the export stops at the trust check: getting any further would fail with
    // a different error (key generation or the fetch itself).

    #[wasm_bindgen_test]
    async fn test_decrypt_refuses_kas_outside_allowlist() {
        let kas_url = "https://kas.example.com.evil.com/kas";
        let allowed = vec!["https://kas.example.com".to_string()];

        let result = tdf_decrypt_with_kas(
            tdf_naming_kas(kas_url),
            "token".to_string(),
            allowed.clone(),
        )
        .await;

        assert!(!result.success());
        assert_eq!(
            result.error(),
            Some(expected_trust_error(kas_url, &allowed))
        );
    }

    #[wasm_bindgen_test]
    async fn test_decrypt_refuses_empty_allowlist() {
        let kas_url = "https://kas.example.com/kas";

        let result =
            tdf_decrypt_with_kas(tdf_naming_kas(kas_url), "token".to_string(), Vec::new()).await;

        assert!(!result.success());
        assert_eq!(result.error(), Some(expected_trust_error(kas_url, &[])));
    }

    #[wasm_bindgen_test]
    async fn test_decrypt_refuses_non_loopback_http() {
        let kas_url = "http://kas.example.com/kas";
        let allowed = vec!["https://kas.example.com".to_string()];

        let result = tdf_decrypt_with_kas(
            tdf_naming_kas(kas_url),
            "token".to_string(),
            allowed.clone(),
        )
        .await;

        assert!(!result.success());
        assert_eq!(
            result.error(),
            Some(expected_trust_error(kas_url, &allowed))
        );
    }
}
