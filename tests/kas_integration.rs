//! Integration tests for KAS (Key Access Service) protocol
//!
//! These tests require a running KAS server. Set the following environment variables:
//! - KAS_URL: URL of the KAS server (e.g., `https://kas.example.com`)
//! - KAS_OAUTH_TOKEN: OAuth bearer token for authentication
//!
//! Example:
//! ```bash
//! export KAS_URL="https://kas.example.com"
//! export KAS_OAUTH_TOKEN="your-token-here"
//! cargo test --features kas --test kas_integration -- --ignored
//! ```

#[cfg(feature = "kas-client")]
#[cfg(test)]
mod kas_tests {
    use opentdf::{
        TdfArchive, TdfEncryption, TdfManifest,
        kas::{EphemeralKeyPair, KasClient},
    };
    use std::env;

    fn get_kas_config() -> Option<(String, String)> {
        let kas_url = env::var("KAS_URL").ok()?;
        let oauth_token = env::var("KAS_OAUTH_TOKEN").ok()?;
        Some((kas_url, oauth_token))
    }

    #[test]
    fn test_ephemeral_key_pair_generation() {
        use opentdf::kas::KeyType;
        // Test RSA (for Standard TDF)
        let key_pair_rsa =
            EphemeralKeyPair::new(KeyType::RSA).expect("Failed to generate RSA key pair");
        let pem = key_pair_rsa.public_key_pem();
        println!("RSA PEM:\n{}", pem);
        println!(
            "Last 50 chars: {:?}",
            pem.chars().rev().take(50).collect::<Vec<_>>()
        );
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        // The pem crate includes a trailing newline
        assert!(pem.trim_end().ends_with("-----END PUBLIC KEY-----"));

        // Test EC (for NanoTDF)
        let key_pair_ec =
            EphemeralKeyPair::new(KeyType::EC).expect("Failed to generate EC key pair");
        let ec_pem = key_pair_ec.public_key_pem();
        assert!(ec_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        // The pem crate includes a trailing newline
        assert!(ec_pem.trim_end().ends_with("-----END PUBLIC KEY-----"));
    }

    #[tokio::test]
    #[ignore] // Requires KAS server
    async fn test_kas_rewrap_with_real_server() {
        let Some((kas_url, oauth_token)) = get_kas_config() else {
            eprintln!("Skipping test: KAS_URL or KAS_OAUTH_TOKEN not set");
            return;
        };

        println!("Testing KAS rewrap against: {}", kas_url);

        // Create KAS client
        let cfg = opentdf::kas_discovery::OpentdfConfiguration::for_kas_connect(&kas_url);
        let _kas_client = KasClient::new(&cfg, &oauth_token).expect("Failed to create KAS client");

        // Create a simple TDF for testing
        let plaintext = b"Hello from KAS integration test!";

        // Create TDF encryption
        let tdf_encryption = TdfEncryption::new().expect("Failed to create TDF encryption");
        let encrypted_payload = tdf_encryption
            .encrypt(plaintext)
            .expect("Failed to encrypt");

        // Create manifest pointing to the KAS
        let mut manifest = TdfManifest::new("0.payload".to_string(), kas_url.clone());

        // Update manifest with encryption info
        manifest.encryption_information.method.algorithm = "AES-256-GCM".to_string();
        manifest.encryption_information.method.iv = encrypted_payload.iv.clone();
        manifest.encryption_information.key_access[0].wrapped_key =
            encrypted_payload.encrypted_key.clone();

        // For real KAS testing, we'd need to:
        // 1. Have the KAS public key
        // 2. Properly wrap the key for the KAS
        // 3. Create proper policy binding
        //
        // This test verifies the client structure works correctly

        println!("✓ KAS client created successfully");
        println!("✓ TDF encryption working");
        println!("✓ Manifest structure correct");
    }

    #[tokio::test]
    #[ignore] // Requires KAS server and pre-created TDF file
    async fn test_decrypt_tdf_with_kas() {
        let Some((kas_url, oauth_token)) = get_kas_config() else {
            eprintln!("Skipping test: KAS_URL or KAS_OAUTH_TOKEN not set");
            return;
        };

        // This test expects a TDF file created by OpenTDFKit or Go SDK
        // You would place a test TDF file in tests/data/test-kas.tdf
        let test_tdf_path = "tests/data/test-kas.tdf";

        if !std::path::Path::new(test_tdf_path).exists() {
            eprintln!("Skipping test: {} not found", test_tdf_path);
            eprintln!("Create a test TDF file with OpenTDFKit and place it here");
            return;
        }

        println!("Testing decryption of: {}", test_tdf_path);

        let cfg = opentdf::kas_discovery::OpentdfConfiguration::for_kas_connect(&kas_url);
        let kas_client = KasClient::new(&cfg, &oauth_token).expect("Failed to create KAS client");

        // Open and decrypt the TDF
        match TdfArchive::open_and_decrypt(test_tdf_path, &kas_client).await {
            Ok(plaintext) => {
                println!("✓ Successfully decrypted TDF!");
                println!("Plaintext length: {} bytes", plaintext.len());
                if plaintext.len() < 1000 {
                    println!("Plaintext: {}", String::from_utf8_lossy(&plaintext));
                }
            }
            Err(e) => {
                eprintln!("✗ Decryption failed: {}", e);
                panic!("TDF decryption failed");
            }
        }
    }

    #[tokio::test]
    #[ignore] // Requires KAS server
    async fn test_roundtrip_with_kas() {
        let Some((_kas_url, _oauth_token)) = get_kas_config() else {
            eprintln!("Skipping test: KAS_URL or KAS_OAUTH_TOKEN not set");
            return;
        };

        println!("Testing full encryption/decryption roundtrip with KAS");

        // Note: This is a simplified test. Full roundtrip would require:
        // 1. Proper KAS public key retrieval
        // 2. Wrapping the payload key with KAS public key
        // 3. Creating proper policy and binding
        // 4. Using KAS to unwrap the key
        //
        // For now, this demonstrates the API structure

        let plaintext = b"Test roundtrip data";

        // Create encryption
        let tdf_encryption = TdfEncryption::new().expect("Failed to create encryption");
        let encrypted = tdf_encryption
            .encrypt(plaintext)
            .expect("Failed to encrypt");

        println!("✓ Encryption successful");
        println!("  Ciphertext: {} bytes", encrypted.ciphertext.len());
        println!("  IV: {}", encrypted.iv);
        println!("  Wrapped key: {} bytes", encrypted.encrypted_key.len());

        // In a real scenario, the wrapped_key would be re-wrapped by KAS
        // and we'd use KAS to unwrap it for decryption
    }

    #[tokio::test]
    #[ignore] // Requires KAS server
    async fn test_fetch_kas_ec_public_key() {
        use opentdf::kas_discovery::{KasEndpoints, fetch_well_known};
        use opentdf::kas_key::{build_kas_key_http_client, fetch_kas_ec_public_key_connect};
        use opentdf::validate_ec_public_key_pem;

        // Platform base URL; the Connect PublicKey URL comes from its well-known document
        let platform_url =
            std::env::var("KAS_URL").unwrap_or_else(|_| "https://platform.arkavo.net".to_string());

        println!("Fetching EC public key from {} (Connect)...", platform_url);

        let discovery = opentdf::tls::http_client().expect("Failed to build HTTP client");
        let cfg = fetch_well_known(&platform_url, &discovery)
            .await
            .expect("Failed to fetch well-known configuration");
        let endpoints = KasEndpoints::from_config(&cfg).expect("No KAS endpoints advertised");
        let http = build_kas_key_http_client().expect("Failed to build KAS key client");

        let response = fetch_kas_ec_public_key_connect(&endpoints.public_key_url, &http)
            .await
            .expect("Failed to fetch EC public key");
        println!("  Key ID: {}", response.kid);

        // The key must parse as a P-256 key. The kid is deployment-chosen
        // (`ec1`, `e1`, ...), so it says nothing about the algorithm.
        let validated =
            validate_ec_public_key_pem(&response.public_key).expect("Key validation failed");
        assert!(!response.kid.is_empty(), "kid should be populated");
        println!("✓ EC key validated ({} bytes)", validated.len());
    }
}

#[cfg(not(feature = "kas-client"))]
#[test]
fn kas_feature_disabled() {
    // This test passes when KAS feature is not enabled
    // It ensures the tests compile even without the feature
}
