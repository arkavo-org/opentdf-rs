//! Cross-SDK Test CLI for opentdf-rs
//!
//! A CLI matching the OpenTDFKit interface for symmetric cross-SDK testing.
//!
//! # Usage
//!
//! ```bash
//! # Encrypt
//! xtest_cli encrypt <input> <output> <format>
//!
//! # Decrypt
//! xtest_cli decrypt <input> <output> <format>
//!
//! # Check feature support
//! xtest_cli supports <feature>
//! ```
//!
//! # Supported Formats
//!
//! - `tdf` or `ztdf` - Standard ZIP-based TDF archive
//! - `json` - TDF-JSON inline format
//! - `cbor` - TDF-CBOR binary format
//!
//! # Environment Variables
//!
//! - `TDF_KAS_URL` - KAS endpoint URL
//! - `TDF_KAS_PUBLIC_KEY_PATH` - Path to KAS RSA/EC public key PEM
//! - `TDF_SYMMETRIC_KEY_PATH` - Path to symmetric key for decryption (hex encoded)
//! - `TDF_OUTPUT_SYMMETRIC_KEY_PATH` - Where to save symmetric key after encryption (hex encoded)
//!
//! # Example
//!
//! ```bash
//! export TDF_KAS_URL=http://localhost:9080/kas
//! export TDF_KAS_PUBLIC_KEY_PATH=/tmp/xtest/kas_public_rsa.pem
//! export TDF_OUTPUT_SYMMETRIC_KEY_PATH=/tmp/xtest/key.hex
//!
//! cargo run --example xtest_cli --features kas-client,cbor -- encrypt input.txt output.tdf tdf
//! cargo run --example xtest_cli --features kas-client,cbor -- decrypt output.tdf decrypted.txt tdf
//! ```

use clap::{Parser, Subcommand};
use std::path::PathBuf;

// ============================================================================
// CLI Definition
// ============================================================================

#[derive(Parser)]
#[command(name = "xtest_cli")]
#[command(about = "Cross-SDK Test CLI for opentdf-rs")]
#[command(version = "1.0.0")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt a file to TDF format
    Encrypt {
        /// Input plaintext file
        input: PathBuf,
        /// Output encrypted file
        output: PathBuf,
        /// Format: tdf, ztdf, json, cbor
        format: String,
    },
    /// Decrypt a TDF file
    Decrypt {
        /// Input encrypted file
        input: PathBuf,
        /// Output plaintext file
        output: PathBuf,
        /// Format: tdf, ztdf, json, cbor
        format: String,
    },
    /// Check if a feature is supported
    Supports {
        /// Feature name to check
        feature: String,
    },
}

// ============================================================================
// Configuration
// ============================================================================

#[derive(Debug)]
struct Config {
    /// KAS identity URL written into the TDF keyAccess (usually …/kas).
    kas_url: String,
    /// Platform base URL for Connect endpoints (… without /kas).
    platform_url: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    token_endpoint: Option<String>,
    kas_public_key_path: Option<PathBuf>,
    symmetric_key_path: Option<PathBuf>,
    output_symmetric_key_path: Option<PathBuf>,
}

impl Config {
    fn from_env() -> Self {
        let kas_url = std::env::var("KASURL")
            .or_else(|_| std::env::var("TDF_KAS_URL"))
            .unwrap_or_else(|_| "http://localhost:8080/kas".to_string());

        let platform_url = std::env::var("PLATFORMURL").unwrap_or_else(|_| {
            kas_url
                .trim_end_matches('/')
                .strip_suffix("/kas")
                .unwrap_or(kas_url.trim_end_matches('/'))
                .to_string()
        });

        let token_endpoint = std::env::var("TOKENENDPOINT").ok().or_else(|| {
            std::env::var("KCFULLURL")
                .ok()
                .map(|kc| format!("{}/protocol/openid-connect/token", kc.trim_end_matches('/')))
        });

        Self {
            kas_url,
            platform_url,
            client_id: std::env::var("CLIENTID").ok(),
            client_secret: std::env::var("CLIENTSECRET").ok(),
            token_endpoint,
            kas_public_key_path: std::env::var("TDF_KAS_PUBLIC_KEY_PATH")
                .ok()
                .map(PathBuf::from),
            symmetric_key_path: std::env::var("TDF_SYMMETRIC_KEY_PATH")
                .ok()
                .map(PathBuf::from),
            output_symmetric_key_path: std::env::var("TDF_OUTPUT_SYMMETRIC_KEY_PATH")
                .ok()
                .map(PathBuf::from),
        }
    }

    fn platform_root(&self) -> String {
        self.platform_url
            .trim_end_matches('/')
            .strip_suffix("/kas")
            .unwrap_or(self.platform_url.trim_end_matches('/'))
            .to_string()
    }
}

/// Client-credentials OAuth token for KAS.
async fn fetch_access_token(config: &Config) -> Result<String, Box<dyn std::error::Error>> {
    let client_id = config
        .client_id
        .as_deref()
        .ok_or("CLIENTID required for KAS interop")?;
    let client_secret = config
        .client_secret
        .as_deref()
        .ok_or("CLIENTSECRET required for KAS interop")?;
    let token_url = config
        .token_endpoint
        .clone()
        .unwrap_or_else(|| format!("{}/token", config.platform_root()));

    let client = opentdf::tls::http_client().expect("HTTP client");
    let resp = client
        .post(&token_url)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(format!(
            "token request failed HTTP {} at {}",
            resp.status(),
            token_url
        )
        .into());
    }
    let body: serde_json::Value = resp.json().await?;
    body.get("access_token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "no access_token in token response".into())
}

// ============================================================================
// Format Detection
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq)]
enum TdfFormat {
    Zip,  // Standard TDF (ZIP archive)
    Json, // TDF-JSON inline
    Cbor, // TDF-CBOR binary
}

impl TdfFormat {
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_lowercase().as_str() {
            "tdf" | "ztdf" | "zip" => Ok(Self::Zip),
            "json" => Ok(Self::Json),
            "cbor" => Ok(Self::Cbor),
            _ => Err(format!("Unknown format: {}. Use tdf, json, or cbor.", s)),
        }
    }

    fn detect_from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < 4 {
            return None;
        }

        // Check for ZIP magic bytes (PK..)
        if data[0] == 0x50 && data[1] == 0x4B {
            return Some(Self::Zip);
        }

        // Check for CBOR self-describe tag (D9 D9 F7)
        if data[0] == 0xD9 && data[1] == 0xD9 && data[2] == 0xF7 {
            return Some(Self::Cbor);
        }

        // Check for JSON (starts with { after optional whitespace)
        for &b in data.iter().take(100) {
            match b {
                b' ' | b'\t' | b'\n' | b'\r' => continue,
                b'{' => return Some(Self::Json),
                _ => break,
            }
        }

        None
    }
}

// ============================================================================
// Encryption
// ============================================================================

async fn encrypt(
    input: &PathBuf,
    output: &PathBuf,
    format: TdfFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env();

    // Read input file
    let plaintext = std::fs::read(input)?;
    println!("Read {} bytes from {}", plaintext.len(), input.display());

    // Load KAS public key if provided (offline override)
    let kas_public_key = match &config.kas_public_key_path {
        Some(path) => {
            let pem = std::fs::read_to_string(path)?;
            println!("Loaded KAS public key from {}", path.display());
            Some(pem)
        }
        None => None,
    };

    // Create policy
    let policy = opentdf::Policy::new(uuid::Uuid::new_v4().to_string(), vec![], vec![]);
    // XT_WITH_ATTRIBUTES: comma-separated attribute value FQNs (xtest `attr_values`).
    let attribute_fqns = attribute_fqns_from_env();
    if !attribute_fqns.is_empty() && format != TdfFormat::Zip {
        return Err("XT_WITH_ATTRIBUTES needs the tdf container".into());
    }

    // Encrypt based on format
    let (encrypted, symmetric_key) = match format {
        TdfFormat::Zip => {
            encrypt_zip(
                &plaintext,
                &config,
                &policy,
                &attribute_fqns,
                kas_public_key.as_deref(),
            )
            .await?
        }
        TdfFormat::Json => {
            let kas_key =
                kas_public_key.ok_or("TDF_KAS_PUBLIC_KEY_PATH required for JSON format")?;
            encrypt_json(&plaintext, &config.kas_url, &kas_key, &policy)?
        }
        TdfFormat::Cbor => {
            let kas_key =
                kas_public_key.ok_or("TDF_KAS_PUBLIC_KEY_PATH required for CBOR format")?;
            encrypt_cbor(&plaintext, &config.kas_url, &kas_key, &policy)?
        }
    };

    // Write encrypted output
    std::fs::write(output, &encrypted)?;
    println!("Wrote {} bytes to {}", encrypted.len(), output.display());

    // Save symmetric key if path provided
    if let Some(key_path) = &config.output_symmetric_key_path {
        let key_hex = hex::encode(&symmetric_key);
        std::fs::write(key_path, &key_hex)?;
        println!("Saved symmetric key to {}", key_path.display());
    }

    Ok(())
}

/// Attribute value FQNs from `XT_WITH_ATTRIBUTES` (comma-separated).
fn attribute_fqns_from_env() -> Vec<String> {
    std::env::var("XT_WITH_ATTRIBUTES")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The policy JSON written into the TDF. With attributes it takes the Go
/// SDK's `dataAttributes` shape, which the KAS reads for access decisions.
fn policy_json(
    policy: &opentdf::Policy,
    attribute_fqns: &[String],
) -> Result<String, Box<dyn std::error::Error>> {
    if attribute_fqns.is_empty() {
        return Ok(policy.to_json()?);
    }
    let data_attributes: Vec<serde_json::Value> = attribute_fqns
        .iter()
        .map(|fqn| {
            serde_json::json!({
                "attribute": fqn,
                "displayName": "",
                "isDefault": false,
                "pubKey": "",
                "kasURL": "",
            })
        })
        .collect();
    Ok(serde_json::to_string(&serde_json::json!({
        "uuid": policy.uuid,
        "body": { "dataAttributes": data_attributes, "dissem": null },
    }))?)
}

/// The Connect base of a KAS URI: the URI without a trailing `/kas`.
fn kas_connect_root(kas_uri: &str) -> String {
    let trimmed = kas_uri.trim_end_matches('/');
    trimmed.strip_suffix("/kas").unwrap_or(trimmed).to_string()
}

/// One KAS key a payload key share is wrapped to.
struct WrapTarget {
    kas_uri: String,
    kid: Option<String>,
    public_key_pem: String,
    algorithm: opentdf::autoconfigure::KeyAlgorithm,
}

/// The key splits to wrap the payload key to: from the attributes' key
/// mappings when `XT_WITH_ATTRIBUTES` names values that map to keys,
/// otherwise the default KAS's key.
async fn plan_wrap_targets(
    config: &Config,
    attribute_fqns: &[String],
    offline_pem: Option<&str>,
) -> Result<Vec<Vec<WrapTarget>>, Box<dyn std::error::Error>> {
    use opentdf::autoconfigure::{
        KeyAlgorithm, fetch_attribute_values, parse_attribute_values, plan_key_splits,
    };

    if let Some(pem) = offline_pem {
        return Ok(vec![vec![WrapTarget {
            kas_uri: config.kas_url.clone(),
            kid: None,
            public_key_pem: pem.to_string(),
            algorithm: KeyAlgorithm::Unspecified,
        }]]);
    }

    let http_client = opentdf::tls::http_client().expect("HTTP client");
    let mut plan = Vec::new();
    if !attribute_fqns.is_empty() {
        let token = fetch_access_token(config).await?;
        let response = fetch_attribute_values(
            &http_client,
            &config.platform_root(),
            &token,
            attribute_fqns,
        )
        .await?;
        let values = parse_attribute_values(&response, attribute_fqns)?;
        for split in plan_key_splits(&values) {
            let mut targets = Vec::with_capacity(split.len());
            for key in split {
                let (public_key_pem, kid) = match key.public_key_pem {
                    Some(pem) => (pem, key.kid),
                    None => {
                        // Legacy grant naming only the KAS: ask it for its key.
                        let url = format!(
                            "{}/kas.AccessService/PublicKey",
                            kas_connect_root(&key.kas_uri)
                        );
                        let r = opentdf::kas_key::fetch_kas_public_key_connect(&url, &http_client)
                            .await?;
                        (r.public_key, Some(r.kid))
                    }
                };
                println!(
                    "  attribute key: {} kid={} alg={:?}",
                    key.kas_uri,
                    kid.as_deref().unwrap_or("-"),
                    key.algorithm
                );
                targets.push(WrapTarget {
                    kas_uri: key.kas_uri,
                    kid,
                    public_key_pem,
                    algorithm: key.algorithm,
                });
            }
            plan.push(targets);
        }
    }
    if !plan.is_empty() {
        return Ok(plan);
    }

    // No attribute keys: the default KAS's key.
    let kas_pk_url = format!("{}/kas.AccessService/PublicKey", config.platform_root());
    println!("Fetching KAS public key from {}", kas_pk_url);
    // XT_WITH_MLKEM=true (local switch, like XT_WITH_ECWRAP) asks the KAS
    // for its ML-KEM-1024 key (mlkem:1024).
    let kas_key_response = if std::env::var("XT_WITH_MLKEM").is_ok_and(|v| v == "true" || v == "1")
    {
        opentdf::kas_key::fetch_kas_mlkem_public_key_connect(&kas_pk_url, &http_client).await?
    } else {
        opentdf::kas_key::fetch_kas_public_key_connect(&kas_pk_url, &http_client).await?
    };
    println!("  kid={}", kas_key_response.kid);
    Ok(vec![vec![WrapTarget {
        kas_uri: config.kas_url.clone(),
        kid: Some(kas_key_response.kid),
        public_key_pem: kas_key_response.public_key,
        algorithm: KeyAlgorithm::Unspecified,
    }]])
}

/// Wrap a payload key share to one KAS key: `mlkem-wrapped` for ML-KEM-1024,
/// RSA-OAEP `wrapped` for RSA. Returns (key access type, wrappedKey).
fn wrap_share(
    target: &WrapTarget,
    share: &[u8],
) -> Result<(String, String), Box<dyn std::error::Error>> {
    use opentdf::autoconfigure::KeyAlgorithm;
    let pem = &target.public_key_pem;
    match target.algorithm {
        KeyAlgorithm::MlKem1024 | KeyAlgorithm::MlKem768 => Ok((
            opentdf_protocol::key_access_type::MLKEM_WRAPPED.to_string(),
            // Refuses ML-KEM-768: new content is wrapped to ML-KEM-1024 only.
            opentdf::wrap_key_with_mlkem(pem, share)?,
        )),
        KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa4096 => Ok((
            "wrapped".to_string(),
            opentdf::wrap_key_with_rsa_oaep(share, pem)?,
        )),
        KeyAlgorithm::Unspecified if opentdf::is_mlkem_public_key_pem(pem) => Ok((
            opentdf_protocol::key_access_type::MLKEM_WRAPPED.to_string(),
            opentdf::wrap_key_with_mlkem(pem, share)?,
        )),
        KeyAlgorithm::Unspecified => Ok((
            "wrapped".to_string(),
            opentdf::wrap_key_with_rsa_oaep(share, pem)?,
        )),
        other => Err(format!(
            "KAS key {} (kid {}) uses {:?}, which this SDK does not wrap to",
            target.kas_uri,
            target.kid.as_deref().unwrap_or("-"),
            other
        )
        .into()),
    }
}

/// Stage-1 ztdf encrypt: KAS key(s) from attribute key mappings or the
/// default KAS, RSA-OAEP or ML-KEM-1024 wrap, ZIP archive.
async fn encrypt_zip(
    plaintext: &[u8],
    config: &Config,
    policy: &opentdf::Policy,
    attribute_fqns: &[String],
    offline_pem: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    use opentdf::TdfArchiveMemoryBuilder;
    use opentdf::manifest::{IntegrityInformationExt, KeyAccessExt, Segment, TdfManifest};
    use opentdf_crypto::TdfEncryption;

    let plan = plan_wrap_targets(config, attribute_fqns, offline_pem).await?;

    // Create encryption with random key
    let tdf_encryption = TdfEncryption::new()?;
    let symmetric_key = tdf_encryption.payload_key().to_vec();

    // Encrypt with segments
    let segment_size = 2 * 1024 * 1024; // 2MB segments
    let segmented = tdf_encryption.encrypt_with_segments(plaintext, segment_size)?;

    // Build manifest.
    // Do not set payload.tdf_spec_version: go/Swift omit it; otdf-python's strict
    // ManifestPayload rejects the unknown field (rust→python Stage-2).
    let mut manifest = TdfManifest::new("0.payload".to_string(), config.kas_url.to_string());
    manifest.encryption_information.method.algorithm = "AES-256-GCM".to_string();
    manifest.encryption_information.method.iv = String::new();

    // Set policy
    let policy_json = policy_json(policy, attribute_fqns)?;
    manifest.set_policy_raw(&policy_json);

    // One share per split (the payload key itself when there is one split);
    // every key in a split wraps that split's share. Split ids only when the
    // plan has more than one key, as the Go SDK writes them.
    let shares = opentdf::key_split::split_key(tdf_encryption.payload_key(), plan.len())?;
    let key_count: usize = plan.iter().map(Vec::len).sum();
    let template = manifest.encryption_information.key_access[0].clone();
    let mut key_access = Vec::with_capacity(key_count);
    for (split, share) in plan.iter().zip(shares.iter()) {
        let sid = (key_count > 1).then(|| uuid::Uuid::new_v4().to_string());
        for target in split {
            let (access_type, wrapped_key) = wrap_share(target, share)?;
            let mut kao = template.clone();
            kao.access_type = access_type;
            kao.url = target.kas_uri.clone();
            kao.kid = target.kid.clone();
            kao.sid = sid.clone();
            kao.wrapped_key = wrapped_key;
            kao.generate_policy_binding_raw(&policy_json, share)?;
            key_access.push(kao);
        }
    }
    manifest.encryption_information.key_access = key_access;

    // Add segment information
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
        .generate_root_signature(&segmented.gmac_tags, tdf_encryption.payload_key())?;

    // Build archive
    let mut builder = TdfArchiveMemoryBuilder::new();
    builder.add_entry_with_segments(&manifest, &segmented.segments, 0)?;
    let encrypted = builder.finish()?;

    Ok((encrypted, symmetric_key))
}

fn encrypt_json(
    plaintext: &[u8],
    kas_url: &str,
    kas_public_key: &str,
    policy: &opentdf::Policy,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use opentdf::jsonrpc::{JsonPayload, TdfJson, TdfJsonManifest};
    use opentdf::manifest::{
        EncryptionInformation, EncryptionMethod, IntegrityInformation, IntegrityInformationExt,
        KeyAccess, RootSignature, Segment,
    };
    use opentdf_crypto::{TdfEncryption, calculate_policy_binding, wrap_key_with_ec};

    // Create encryption with random key
    let tdf_encryption = TdfEncryption::new()?;
    let symmetric_key = tdf_encryption.payload_key().to_vec();

    // Encrypt the data
    let encrypted_payload = tdf_encryption.encrypt(plaintext)?;

    // Create policy binding
    let policy_json = serde_json::to_string(policy)?;
    let policy_b64 = BASE64.encode(policy_json.as_bytes());
    let policy_hash = calculate_policy_binding(&policy_json, &symmetric_key)?;

    // Wrap key with EC
    let ec_result = wrap_key_with_ec(kas_public_key, &symmetric_key)?;

    // Create key access object
    let key_access = KeyAccess {
        access_type: "wrapped".to_string(),
        url: kas_url.to_string(),
        kid: None,
        sid: None,
        protocol: "kas".to_string(),
        wrapped_key: ec_result.wrapped_key,
        policy_binding: opentdf::manifest::PolicyBinding {
            alg: "HS256".to_string(),
            hash: policy_hash,
        },
        encrypted_metadata: None,
        schema_version: Some("1.0".to_string()),
        ephemeral_public_key: Some(ec_result.ephemeral_public_key),
    };

    // Extract only the 12-byte payload IV (not the combined 24-byte IV with key_iv)
    let iv_combined = BASE64.decode(&encrypted_payload.iv)?;
    let payload_iv = &iv_combined[..12]; // First 12 bytes is the payload IV
    let iv_b64 = BASE64.encode(payload_iv);

    // Get ciphertext bytes
    let ciphertext_bytes = BASE64.decode(&encrypted_payload.ciphertext)?;
    let gmac_tag = if ciphertext_bytes.len() >= 16 {
        ciphertext_bytes[ciphertext_bytes.len() - 16..].to_vec()
    } else {
        return Err("Ciphertext too short".into());
    };

    // Build segment with IV prepended (matches Swift format)
    // Swift format: IV (12 bytes) + ciphertext + tag
    let mut segment_data = payload_iv.to_vec();
    segment_data.extend_from_slice(&ciphertext_bytes);
    let encrypted_segment_size = segment_data.len() as u64;

    // Create integrity information
    let mut integrity_info = IntegrityInformation {
        root_signature: RootSignature {
            alg: "HS256".to_string(),
            sig: String::new(),
        },
        segment_hash_alg: "GMAC".to_string(),
        segments: vec![Segment {
            hash: BASE64.encode(&gmac_tag),
            segment_size: Some(plaintext.len() as u64),
            encrypted_segment_size: Some(encrypted_segment_size),
        }],
        segment_size_default: plaintext.len() as u64,
        encrypted_segment_size_default: encrypted_segment_size,
    };
    integrity_info.generate_root_signature(&[gmac_tag], &symmetric_key)?;

    // Create encryption information
    let encryption_info = EncryptionInformation {
        encryption_type: "split".to_string(),
        key_access: vec![key_access],
        method: EncryptionMethod {
            algorithm: "AES-256-GCM".to_string(),
            is_streamable: true,
            iv: iv_b64,
        },
        integrity_information: integrity_info,
        policy: policy_b64,
    };

    // Create TDF-JSON envelope
    let envelope = TdfJson {
        tdf: "json".to_string(),
        version: "1.0.0".to_string(),
        created: time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .ok(),
        manifest: TdfJsonManifest {
            encryption_information: encryption_info,
            assertions: None,
        },
        payload: JsonPayload {
            payload_type: "inline".to_string(),
            protocol: "base64".to_string(),
            mime_type: Some("application/octet-stream".to_string()),
            is_encrypted: true,
            length: Some(encrypted_segment_size),
            value: BASE64.encode(&segment_data),
        },
    };

    let encrypted = serde_json::to_vec_pretty(&envelope)?;

    Ok((encrypted, symmetric_key))
}

fn encrypt_cbor(
    plaintext: &[u8],
    kas_url: &str,
    kas_public_key: &str,
    policy: &opentdf::Policy,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use opentdf::manifest::{
        EncryptionInformation, EncryptionMethod, IntegrityInformation, IntegrityInformationExt,
        KeyAccess, RootSignature, Segment,
    };
    use opentdf::tdf_cbor::{CborPayload, TdfCbor};
    use opentdf_crypto::{TdfEncryption, calculate_policy_binding, wrap_key_with_ec};

    // Create encryption with random key
    let tdf_encryption = TdfEncryption::new()?;
    let symmetric_key = tdf_encryption.payload_key().to_vec();

    // Encrypt the data
    let encrypted_payload = tdf_encryption.encrypt(plaintext)?;

    // Create policy binding
    let policy_json = serde_json::to_string(policy)?;
    let policy_b64 = BASE64.encode(policy_json.as_bytes());
    let policy_hash = calculate_policy_binding(&policy_json, &symmetric_key)?;

    // Wrap key with EC
    let ec_result = wrap_key_with_ec(kas_public_key, &symmetric_key)?;

    // Create key access object
    let key_access = KeyAccess {
        access_type: "wrapped".to_string(),
        url: kas_url.to_string(),
        kid: None,
        sid: None,
        protocol: "kas".to_string(),
        wrapped_key: ec_result.wrapped_key,
        policy_binding: opentdf::manifest::PolicyBinding {
            alg: "HS256".to_string(),
            hash: policy_hash,
        },
        encrypted_metadata: None,
        schema_version: Some("1.0".to_string()),
        ephemeral_public_key: Some(ec_result.ephemeral_public_key),
    };

    // Extract only the 12-byte payload IV (not the combined 24-byte IV with key_iv)
    let iv_combined = BASE64.decode(&encrypted_payload.iv)?;
    let payload_iv = &iv_combined[..12]; // First 12 bytes is the payload IV
    let iv_b64 = BASE64.encode(payload_iv);

    // Get ciphertext bytes
    let ciphertext_bytes = BASE64.decode(&encrypted_payload.ciphertext)?;
    let gmac_tag = if ciphertext_bytes.len() >= 16 {
        ciphertext_bytes[ciphertext_bytes.len() - 16..].to_vec()
    } else {
        return Err("Ciphertext too short".into());
    };

    // Build segment with IV prepended (matches Swift format)
    // Swift format: IV (12 bytes) + ciphertext + tag
    let mut segment_data = payload_iv.to_vec();
    segment_data.extend_from_slice(&ciphertext_bytes);
    let encrypted_segment_size = segment_data.len() as u64;

    // Create integrity information
    let mut integrity_info = IntegrityInformation {
        root_signature: RootSignature {
            alg: "HS256".to_string(),
            sig: String::new(),
        },
        segment_hash_alg: "GMAC".to_string(),
        segments: vec![Segment {
            hash: BASE64.encode(&gmac_tag),
            segment_size: Some(plaintext.len() as u64),
            encrypted_segment_size: Some(encrypted_segment_size),
        }],
        segment_size_default: plaintext.len() as u64,
        encrypted_segment_size_default: encrypted_segment_size,
    };
    integrity_info.generate_root_signature(&[gmac_tag], &symmetric_key)?;

    // Create encryption information
    let encryption_info = EncryptionInformation {
        encryption_type: "split".to_string(),
        key_access: vec![key_access],
        method: EncryptionMethod {
            algorithm: "AES-256-GCM".to_string(),
            is_streamable: true,
            iv: iv_b64,
        },
        integrity_information: integrity_info,
        policy: policy_b64,
    };

    // Create TDF-CBOR envelope
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .ok();

    let envelope = TdfCbor {
        tdf: "cbor".to_string(),
        version: [1, 0, 0],
        created: timestamp,
        manifest: opentdf::tdf_cbor::TdfCborManifest {
            encryption_information: encryption_info,
            assertions: None,
        },
        payload: CborPayload {
            payload_type: "inline".to_string(),
            protocol: "binary".to_string(),
            mime_type: Some("application/octet-stream".to_string()),
            is_encrypted: true,
            value: segment_data,
        },
    };

    let encrypted = envelope.to_bytes()?;

    Ok((encrypted, symmetric_key))
}

// ============================================================================
// Decryption
// ============================================================================

async fn decrypt(
    input: &PathBuf,
    output: &PathBuf,
    format_hint: TdfFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env();

    // Read encrypted file
    let encrypted = std::fs::read(input)?;
    println!("Read {} bytes from {}", encrypted.len(), input.display());

    // Auto-detect format if possible
    let format = TdfFormat::detect_from_bytes(&encrypted).unwrap_or(format_hint);
    println!("Detected format: {:?}", format);

    // Load symmetric key for offline decryption
    let symmetric_key = match &config.symmetric_key_path {
        Some(path) => {
            let key_hex = std::fs::read_to_string(path)?;
            let key = hex::decode(key_hex.trim())?;
            println!("Loaded symmetric key from {}", path.display());
            Some(key)
        }
        None => None,
    };

    // Decrypt based on format
    let plaintext = match format {
        TdfFormat::Zip => decrypt_zip(&encrypted, &config, symmetric_key.as_deref()).await?,
        TdfFormat::Json => {
            let key = symmetric_key.ok_or("TDF_SYMMETRIC_KEY_PATH required for JSON decryption")?;
            decrypt_json(&encrypted, &key)?
        }
        TdfFormat::Cbor => {
            let key = symmetric_key.ok_or("TDF_SYMMETRIC_KEY_PATH required for CBOR decryption")?;
            decrypt_cbor(&encrypted, &key)?
        }
    };

    // Write decrypted output
    std::fs::write(output, &plaintext)?;
    println!("Wrote {} bytes to {}", plaintext.len(), output.display());

    Ok(())
}

/// Session key from `XT_WITH_SESSION_KEY_ALGORITHM` (xtest's
/// `session_key_algorithm`); `None` follows the key access objects.
fn session_key_type_from_env() -> Result<Option<opentdf::KeyType>, Box<dyn std::error::Error>> {
    let Ok(alg) = std::env::var("XT_WITH_SESSION_KEY_ALGORITHM") else {
        return Ok(None);
    };
    match alg.trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "rsa:2048" => Ok(Some(opentdf::KeyType::RSA)),
        "mlkem:1024" => Ok(Some(opentdf::KeyType::MlKem1024)),
        other => Err(format!("unsupported session key algorithm {other}").into()),
    }
}

/// The KAS servers a rewrap may go to.
struct KasAllowlist {
    any: bool,
    roots: Vec<String>,
}

impl KasAllowlist {
    fn permits(&self, root: &str) -> bool {
        self.any || self.roots.iter().any(|r| r.eq_ignore_ascii_case(root))
    }
}

/// The platform's own KAS, every KAS registered with the platform, and any in
/// `XT_WITH_KAS_ALLOW_LIST`; `XT_WITH_IGNORE_KAS_ALLOWLIST=true` allows any.
async fn kas_allowlist(
    config: &Config,
    token: &str,
) -> Result<KasAllowlist, Box<dyn std::error::Error>> {
    if std::env::var("XT_WITH_IGNORE_KAS_ALLOWLIST").is_ok_and(|v| v == "true") {
        return Ok(KasAllowlist {
            any: true,
            roots: vec![],
        });
    }
    // An explicit list replaces the default, as in the Go SDK.
    let mut roots = Vec::new();
    for var in ["XT_WITH_KAS_ALLOW_LIST", "XT_WITH_KAS_ALLOWLIST"] {
        if let Ok(list) = std::env::var(var) {
            roots.extend(
                list.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(kas_connect_root),
            );
        }
    }
    if !roots.is_empty() {
        return Ok(KasAllowlist { any: false, roots });
    }
    roots = vec![config.platform_root(), kas_connect_root(&config.kas_url)];
    let http_client = opentdf::tls::http_client().expect("HTTP client");
    match opentdf::autoconfigure::fetch_registered_kas_uris(
        &http_client,
        &config.platform_root(),
        token,
    )
    .await
    {
        Ok(uris) => roots.extend(uris.iter().map(|u| kas_connect_root(u))),
        Err(e) => eprintln!("warning: could not list registered KAS servers: {e}"),
    }
    Ok(KasAllowlist { any: false, roots })
}

async fn decrypt_zip(
    encrypted: &[u8],
    config: &Config,
    symmetric_key: Option<&[u8]>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use opentdf::TdfArchive;
    use opentdf::kas::KasClient;
    use opentdf::kas_discovery::OpentdfConfiguration;

    let cursor = std::io::Cursor::new(encrypted.to_vec());
    let mut archive = TdfArchive::new(cursor)?;
    let entry = archive.by_index()?;

    // Stage-1: KAS rewrap when no offline symmetric key
    if symmetric_key.is_none() {
        println!("Decrypting via KAS rewrap (client_credentials)…");
        let token = fetch_access_token(config).await?;
        let manifest = &entry.manifest;
        // XT_WITH_SESSION_KEY_ALGORITHM wins; otherwise each key access
        // object, rewrapped on its own below, gets a session key of its own
        // kind (ML-KEM-1024 for `mlkem-wrapped`, else RSA-2048).
        let session_key_override = session_key_type_from_env()?;

        // Each key access object goes to the KAS its `url` names, and only if
        // that KAS is allowed: the access token must not go to a KAS a TDF
        // merely names.
        let allow = kas_allowlist(config, &token).await?;
        let mut clients: std::collections::HashMap<String, KasClient> =
            std::collections::HashMap::new();
        for kao in &manifest.encryption_information.key_access {
            let root = kas_connect_root(&kao.url);
            if clients.contains_key(&root) {
                continue;
            }
            if !allow.permits(&root) {
                return Err(format!(
                    "KAS {} is not registered with the platform (set XT_WITH_KAS_ALLOW_LIST to allow it)",
                    kao.url
                )
                .into());
            }
            let kas_cfg = OpentdfConfiguration::for_kas_connect(&root);
            clients.insert(root, KasClient::new(&kas_cfg, &token)?);
        }

        let key = opentdf::key_split::unwrap_split_payload_key(manifest, |index| {
            let root = kas_connect_root(&manifest.encryption_information.key_access[index].url);
            let client = &clients[&root];
            let kao = &manifest.encryption_information.key_access[index];
            let session_key_type = session_key_override.unwrap_or(if kao.is_mlkem_wrapped() {
                opentdf::KeyType::MlKem1024
            } else {
                opentdf::KeyType::RSA
            });
            client.rewrap_key_access_object(manifest, index, session_key_type)
        })
        .await?;
        let plaintext = entry.decrypt_with_key(&key).map_err(|e| format!("{}", e))?;
        return Ok(plaintext);
    }

    let key = symmetric_key.unwrap();

    // Check if segmented (modern format) or legacy (single block)
    let segments = &entry
        .manifest
        .encryption_information
        .integrity_information
        .segments;

    if !segments.is_empty() {
        // Modern segmented format. Route through the library path so the
        // offline (--symmetric-key) branch gets the same segment-hash and
        // root-signature verification as the KAS path, and so omitted segment
        // sizes fall back to the integrityInformation defaults.
        let plaintext = entry.decrypt_with_key(key).map_err(|e| format!("{}", e))?;

        Ok(plaintext)
    } else {
        // Legacy single-block format
        let iv_b64 = &entry.manifest.encryption_information.method.iv;
        let iv = BASE64.decode(iv_b64)?;

        #[allow(deprecated)]
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Invalid key length")?;
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&iv);

        #[allow(deprecated)]
        let plaintext = cipher
            .decrypt(nonce, entry.payload.as_ref())
            .map_err(|e| format!("Decryption failed: {}", e))?;

        Ok(plaintext)
    }
}

fn decrypt_json(
    encrypted: &[u8],
    symmetric_key: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use opentdf::jsonrpc::TdfJson;

    let envelope: TdfJson = serde_json::from_slice(encrypted)?;

    // Decode the payload
    let payload_bytes = BASE64.decode(&envelope.payload.value)?;

    // Check if payload has IV prepended (Swift format: 12 IV + ciphertext + 16 tag)
    // by comparing payload length with encrypted_segment_size_default
    let segments = &envelope
        .manifest
        .encryption_information
        .integrity_information
        .segments;
    let expected_size = if let Some(seg) = segments.first() {
        seg.encrypted_segment_size.unwrap_or(0) as usize
    } else {
        envelope
            .manifest
            .encryption_information
            .integrity_information
            .encrypted_segment_size_default as usize
    };

    // If payload is larger than expected encrypted size, IV is prepended
    let (iv, ciphertext) = if payload_bytes.len() > expected_size || payload_bytes.len() > 12 + 16 {
        // Check if first 12 bytes could be IV (heuristic: payload starts with IV)
        // Try IV-prepended format first (Swift format)
        (&payload_bytes[..12], &payload_bytes[12..])
    } else {
        // Use IV from manifest (legacy format)
        let iv = BASE64.decode(&envelope.manifest.encryption_information.method.iv)?;
        return decrypt_aes_gcm(symmetric_key, &iv, &payload_bytes);
    };

    decrypt_aes_gcm(symmetric_key, iv, ciphertext)
}

fn decrypt_aes_gcm(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit},
    };

    #[allow(deprecated)]
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Invalid key length")?;
    #[allow(deprecated)]
    let nonce = Nonce::from_slice(iv);

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("AES-GCM decryption failed: {}", e).into())
}

fn decrypt_cbor(
    encrypted: &[u8],
    symmetric_key: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use opentdf::tdf_cbor::TdfCbor;

    let envelope = TdfCbor::from_bytes(encrypted)?;

    // Get the raw payload bytes (CBOR uses binary protocol, not base64)
    let payload_bytes = &envelope.payload.value;

    // Check expected segment size to determine format
    let segments = &envelope
        .manifest
        .encryption_information
        .integrity_information
        .segments;
    let expected_size = if let Some(seg) = segments.first() {
        seg.encrypted_segment_size.unwrap_or(0) as usize
    } else {
        envelope
            .manifest
            .encryption_information
            .integrity_information
            .encrypted_segment_size_default as usize
    };

    // If payload is larger than expected encrypted size, IV is prepended
    let (iv, ciphertext) = if payload_bytes.len() > expected_size || payload_bytes.len() > 12 + 16 {
        // IV-prepended format (Swift format)
        (&payload_bytes[..12], &payload_bytes[12..])
    } else {
        // Use IV from manifest (legacy format)
        let iv = BASE64.decode(&envelope.manifest.encryption_information.method.iv)?;
        return decrypt_aes_gcm(symmetric_key, &iv, payload_bytes);
    };

    decrypt_aes_gcm(symmetric_key, iv, ciphertext)
}

// ============================================================================
// Feature Support Check
// ============================================================================

/// Official xtest `feature_type` support probe.
/// Returns: Ok(true)=supported, Ok(false)=unsupported, Err=unknown (exit 2).
fn supports(feature: &str) -> Result<bool, ()> {
    match feature.to_lowercase().as_str() {
        // Formats (local tooling; not official feature_type, but useful)
        "tdf" | "ztdf" | "zip" | "json" | "cbor" => Ok(true),

        // Stage-1 KAS path is implemented (RSA wrap + rewrap).
        // Official feature names kept conservative:
        "hexless" => Ok(true),
        "connectrpc" => Ok(true),
        // Writes manifest.json at the zip root and resolves the payload entry
        // from manifest.payload.url (opentdf/spec container rules).
        "spec-container" => Ok(true),
        // Encrypts to an ML-KEM-1024 KAS key (`mlkem-wrapped`) and decrypts
        // `mlkem-wrapped` TDFs with an ML-KEM-1024 session key.
        "mechanism-mlkem" => Ok(true),
        // XT_WITH_ATTRIBUTES: keys come from the policy service's attribute key
        // mappings (value > definition > namespace, then grants), split as the
        // Go SDK splits them; decrypt rewraps each key access object at its KAS.
        "autoconfigure" | "key_management" => Ok(true),
        // XT_WITH_SESSION_KEY_ALGORITHM=mlkem:1024 (rsa:2048 too).
        "session-key-mlkem" => Ok(true),
        // New content is wrapped to ML-KEM-1024 only (CNSA 2.0), and session
        // keys are ML-KEM-1024 only: no ML-KEM-768 for either.
        "mlkem-768-encrypt" | "session-key-mlkem-768" => Ok(false),

        // Official catalog — unsupported until proven
        "assertions"
        | "assertion_verification"
        | "attribute_traversal"
        | "audit_logging"
        | "better-messages-2024"
        | "bulk_rewrap"
        | "dpop"
        | "dpop_nonce_challenge"
        | "ecwrap"
        | "hexaflexible"
        | "kasallowlist"
        | "mechanism-rsa-4096"
        | "mechanism-ec-curves-384-521"
        | "mechanism-xwing"
        | "mechanism-secpmlkem"
        | "ns_grants"
        | "obligations" => Ok(false),

        // Non-catalog aliases used by local tooling. Stage-1 rewrap is live, so these
        // report supported; official harness probes should still use feature_type names.
        "kas-rewrap" | "kas_rewrap" => Ok(true),
        "nano" | "nanotdf" => Ok(false),

        _ => Err(()),
    }
}

// ============================================================================
// Main
// ============================================================================

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Encrypt {
            input,
            output,
            format,
        } => {
            let fmt = match TdfFormat::from_str(&format) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            encrypt(&input, &output, fmt).await
        }
        Commands::Decrypt {
            input,
            output,
            format,
        } => {
            let fmt = match TdfFormat::from_str(&format) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            decrypt(&input, &output, fmt).await
        }
        Commands::Supports { feature } => match supports(&feature) {
            Ok(true) => {
                println!("Feature '{}' is supported", feature);
                std::process::exit(0);
            }
            Ok(false) => {
                println!("Feature '{}' is NOT supported", feature);
                std::process::exit(1);
            }
            Err(()) => {
                eprintln!("Unknown feature: {}", feature);
                std::process::exit(2);
            }
        },
    };

    if let Err(e) = result {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_detection() {
        // ZIP magic bytes
        assert_eq!(
            TdfFormat::detect_from_bytes(&[0x50, 0x4B, 0x03, 0x04]),
            Some(TdfFormat::Zip)
        );

        // CBOR self-describe tag
        assert_eq!(
            TdfFormat::detect_from_bytes(&[0xD9, 0xD9, 0xF7, 0xA5]),
            Some(TdfFormat::Cbor)
        );

        // JSON
        assert_eq!(
            TdfFormat::detect_from_bytes(b"{\"tdf\":\"json\"}"),
            Some(TdfFormat::Json)
        );
        assert_eq!(
            TdfFormat::detect_from_bytes(b"  \n{\"tdf\":\"json\"}"),
            Some(TdfFormat::Json)
        );
    }

    #[test]
    fn test_format_from_str() {
        assert_eq!(TdfFormat::from_str("tdf").unwrap(), TdfFormat::Zip);
        assert_eq!(TdfFormat::from_str("ztdf").unwrap(), TdfFormat::Zip);
        assert_eq!(TdfFormat::from_str("json").unwrap(), TdfFormat::Json);
        assert_eq!(TdfFormat::from_str("cbor").unwrap(), TdfFormat::Cbor);
        assert!(TdfFormat::from_str("unknown").is_err());
    }

    #[test]
    fn test_supports() {
        assert_eq!(supports("tdf"), Ok(true));
        assert_eq!(supports("json"), Ok(true));
        assert_eq!(supports("cbor"), Ok(true));
        assert_eq!(supports("hexless"), Ok(true));
        assert_eq!(supports("connectrpc"), Ok(true));
        assert_eq!(supports("ecwrap"), Ok(false));
        assert_eq!(supports("nano"), Ok(false));
        assert_eq!(supports("unknown-feature"), Err(()));
    }
}
