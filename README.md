# OpenTDF-RS

[![crates.io](https://img.shields.io/crates/v/opentdf.svg)](https://crates.io/crates/opentdf)
[![docs.rs](https://docs.rs/opentdf/badge.svg)](https://docs.rs/opentdf)

A Rust implementation of the OpenTDF (Trusted Data Format) specification, providing data-centric security that travels with the data.

## Overview

OpenTDF-RS enables cryptographic binding of access policies directly to data objects, supporting a Zero Trust security model with continuous verification. This library allows secure data sharing across organizations and industries.

## Terminology

- **TDF** (Trusted Data Format): the format — a ZIP archive holding `manifest.json` plus an encrypted payload (spec version 4.3.0). "TDF3" is a legacy name for this same ZIP-based format and does not appear in the current spec.
- **OpenTDF**: the project (spec repo, platform, SDKs), sponsored and maintained by Virtru, that publishes the JSON-based TDF specification. The spec's own schema README also uses "OpenTDF" loosely as the name of the ZIP-based format.
- **ZTDF** (Zero Trust Data Format): a profile of TDF for Five Eyes / ACP 240 use that mandates specific assertions; its detailed spec is maintained outside opentdf/spec. Caveat: the platform CLI (`otdfctl encrypt --tdf-type`) defaults to `ztdf` and treats `tdf3` as an alias for it, so in platform tooling both names simply mean the ZIP-based TDF.
- **NanoTDF**: a compact binary encoding. It was removed from opentdf/spec (PR #63) and opentdf/platform (PR #3013) in January 2026, but remains supported in opentdf-rs.
- **TDF-JSON**: this crate's own inline-payload JSON container for JSON-RPC protocols (`src/jsonrpc.rs`, container version `1.0.0`; see [docs/ZTDF_JSON.md](docs/ZTDF_JSON.md)). It is not ZTDF.
- **TDF-CBOR**: this crate's own inline-payload CBOR container (`src/tdf_cbor.rs`). It is not ZTDF.

## Features

- TDF Archive Creation and Reading
- Cryptographic Operations (AES-256-GCM encryption)
- Policy Binding through HMAC-SHA256
- Streaming Operations for Efficient Data Handling
- **Attribute-Based Access Control (ABAC)**: Fine-grained access control using attributes
- **Hierarchical Attributes**: Support for attributes with inheritance relationships
- **Time-Based Constraints**: Policies with validity periods
- **Logical Operators**: AND, OR, NOT combinations for complex policies
- **Comprehensive Audit Logging**: Detailed records of access attempts and attribute evaluation
- **KAS (Key Access Service) Integration**: Full rewrap protocol support for production deployments
- **MCP Server with KAS Support**: AI agents can decrypt TDF files using KAS

## Attribute-Based Access Control (ABAC)

OpenTDF-RS implements ABAC to provide fine-grained access control that is cryptographically bound to protected data.

```mermaid
graph LR
    A[User Request] --> B{Evaluate Policy}
    B -->|Attributes Match| C[Grant Access]
    B -->|Attributes Don't Match| D[Deny Access]
    C --> E[Decrypt Data]
    D --> F[Log Denial]

    style A fill:#e1f5ff
    style B fill:#fff4e6
    style C fill:#d4edda
    style D fill:#f8d7da
    style E fill:#d4edda
    style F fill:#f8d7da
```

### Core Components

#### AttributeIdentifier

Represents a uniquely identifiable attribute with namespace and name:

```rust
// Create from string in "namespace:name" format
let attr_id = AttributeIdentifier::from_string("gov.example:clearance")?;

// Or create directly
let attr_id = AttributeIdentifier {
    namespace: "gov.example".to_string(),
    name: "clearance".to_string(),
};
```

#### AttributeValue

Supports multiple data types for flexible attribute representation:

```rust
// String value
let value = AttributeValue::String("TOP_SECRET".to_string());

// Numeric value
let value = AttributeValue::Number(42.0);

// Boolean value
let value = AttributeValue::Boolean(true);

// Date/time value
let value = AttributeValue::DateTime(time::OffsetDateTime::now_utc());

// Array values
let value = AttributeValue::StringArray(vec!["ENGINEERING".to_string(), "EXECUTIVE".to_string()]);
let value = AttributeValue::NumberArray(vec![1.0, 2.0, 3.0]);
```

#### Operators

Rich set of comparison operators for attribute evaluation:

| Operator | Description | Example |
|----------|-------------|---------|
| Equals | Exact match | department == "ENGINEERING" |
| NotEquals | Negated match | department != "FINANCE" |
| GreaterThan | Numeric comparison | age > 21 |
| GreaterThanOrEqual | Numeric comparison | priority >= 5 |
| LessThan | Numeric comparison | risk < 3 |
| LessThanOrEqual | Numeric comparison | level <= 4 |
| Contains | String contains | name contains "Admin" |
| In | Value in array | department in ["HR", "LEGAL"] |
| AllOf | All array values present | certifications allof ["ISO", "SOC2"] |
| AnyOf | Any array values present | skills anyof ["Rust", "C++"] |
| NotIn | Value not in array | restricted_country notin ["US", "EU"] |
| MinimumOf | Hierarchical minimum | clearance minimumof "SECRET" |
| MaximumOf | Hierarchical maximum | clearance maximumof "TOP_SECRET" |
| Present | Attribute exists | employee_id present |
| NotPresent | Attribute doesn't exist | terminated notpresent |

#### AttributePolicy

Build complex policy expressions with logical operators:

```rust
// Simple condition
let is_executive = AttributePolicy::condition(
    AttributeIdentifier::from_string("gov.example:role")?,
    Operator::Equals,
    Some("EXECUTIVE".into())
);

// Logical AND
let and_policy = AttributePolicy::and(vec![condition1, condition2, condition3]);

// Logical OR
let or_policy = AttributePolicy::or(vec![condition1, condition2, condition3]);

// Logical NOT (using operator overloading)
let not_policy = !condition1;

// Complex nested policy
let complex_policy = AttributePolicy::or(vec![
    AttributePolicy::and(vec![condition1, condition2]),
    AttributePolicy::and(vec![condition3, !condition4]),
]);
```

#### Policy Structure

Complete policy with time constraints and dissemination:

```rust
// Create policy with attribute conditions and recipients
let policy = Policy {
    uuid: uuid::Uuid::new_v4().to_string(),
    valid_from: Some(time::OffsetDateTime::now_utc()),
    valid_to: Some(time::OffsetDateTime::now_utc() + time::Duration::days(30)),
    body: PolicyBody {
        attributes: vec![attribute_policy],
        dissem: vec!["user@example.com".to_string()],
    },
};
```

### Standard OpenTDF policies (the default)

A TDF policy for an OpenTDF platform KAS lists attribute value FQNs, as the
OpenTDF specification defines it: `{"attribute": "<value FQN>"}` entries in
`body.dataAttributes`. `PolicyBuilder::attribute_fqn` writes these, and the
TDF encrypt builders (`Tdf`, `TdfJson`, `TdfJsonRpc`, `TdfCbor`) check the
policy with `StandardPolicyValidator` before writing it. The validator checks
that shape and the decoding rules of the Arkavo platform KAS (strict JSON, a
hyphenated `uuid`), so a policy that KAS cannot decode fails at encrypt time
instead of at decrypt time. It does not predict the KAS's access decision.
NanoTDF builders take policy bytes and do not check them.

```rust
use opentdf::{PolicyBuilder, Tdf};

let policy = PolicyBuilder::new()
    .id_auto()
    .attribute_fqn("https://example.com/attr/clearance/value/secret")?
    .build()?;

Tdf::encrypt(b"Sensitive information")
    .kas_url("https://kas.example.com")
    .policy(policy)
    .to_file("example.tdf")?;
```

Policies written by the Go and JavaScript SDKs read with `Policy::from_json`,
and members this crate does not know, such as deployment-defined markers
beside `uuid` and `body`, are kept and written back.

### ABAC Integration with TDF

The operator and logical conditions below are this crate's own policy format.
A platform KAS cannot read them, so encrypting one needs another
`PolicyValidator`: `PermissivePolicyValidator`, or your own.

```rust
use opentdf::{
    Tdf, Policy, AttributePolicy, AttributeIdentifier,
    AttributeValue, Operator, PermissivePolicyValidator
};
use std::collections::HashMap;

// 1. Create policy with attribute conditions
let clearance = AttributePolicy::condition(
    AttributeIdentifier::from_string("gov.example:clearance")?,
    Operator::MinimumOf,
    Some("SECRET".into())
);

let department = AttributePolicy::condition(
    AttributeIdentifier::from_string("gov.example:department")?,
    Operator::In,
    Some(AttributeValue::StringArray(vec![
        "ENGINEERING".to_string(),
        "EXECUTIVE".to_string()
    ]))
);

// Combine with logical AND
let combined_policy = AttributePolicy::and(vec![clearance, department]);

// Create full policy
let policy = Policy::new(
    uuid::Uuid::new_v4().to_string(),
    vec![combined_policy.clone()],
    vec!["user@example.com".to_string()]
);

// 2. Encrypt with the ABAC policy, for a KAS that reads this format
Tdf::encrypt(b"Sensitive information")
    .kas_url("https://kas.example.com")
    .policy(policy)
    .policy_validator(PermissivePolicyValidator)
    .to_file("example.tdf")?;

// 3. Later: Evaluate access based on user attributes
let user_attrs = HashMap::from([
    (
        AttributeIdentifier::from_string("gov.example:clearance")?,
        AttributeValue::String("TOP_SECRET".to_string())
    ),
    (
        AttributeIdentifier::from_string("gov.example:department")?,
        AttributeValue::String("ENGINEERING".to_string())
    ),
]);

let access_granted = combined_policy.evaluate(&user_attrs)?;
assert!(access_granted, "User should have access based on attributes");
```

### Common Policy Patterns

#### Role-Based Restrictions

```rust
// Require specific role
let role_policy = AttributePolicy::condition(
    AttributeIdentifier::from_string("org:role")?,
    Operator::Equals,
    Some("ADMIN".into())
);
```

#### Multi-Department Access

```rust
// Allow access for multiple departments
let dept_policy = AttributePolicy::condition(
    AttributeIdentifier::from_string("org:department")?,
    Operator::In,
    Some(AttributeValue::StringArray(vec![
        "FINANCE".to_string(), 
        "LEGAL".to_string(), 
        "EXECUTIVE".to_string()
    ]))
);
```

#### Clearance Level with Time Restriction

```rust
// Require minimum clearance and time-bound access
let clearance_policy = AttributePolicy::condition(
    AttributeIdentifier::from_string("gov:clearance")?,
    Operator::MinimumOf,
    Some("SECRET".into())
);

let policy = Policy {
    uuid: uuid::Uuid::new_v4().to_string(),
    // Valid for next 24 hours only
    valid_from: Some(time::OffsetDateTime::now_utc()),
    valid_to: Some(time::OffsetDateTime::now_utc() + time::Duration::hours(24)),
    body: PolicyBody {
        attributes: vec![clearance_policy],
        dissem: vec!["user@example.com".to_string()],
    },
};
```

#### Location and Network Restrictions

```rust
// Require specific location AND secure network
let location_policy = AttributePolicy::condition(
    AttributeIdentifier::from_string("env:location")?,
    Operator::Equals,
    Some("HEADQUARTERS".into())
);

let network_policy = AttributePolicy::condition(
    AttributeIdentifier::from_string("env:network_type")?,
    Operator::Equals,
    Some("SECURE".into())
);

let security_policy = AttributePolicy::and(vec![location_policy, network_policy]);
```

#### Exclude Temporary Contractors

```rust
// Employees only (NOT contractors)
let contractor_check = AttributePolicy::condition(
    AttributeIdentifier::from_string("org:employment_type")?,
    Operator::Equals,
    Some("CONTRACTOR".into())
);

let employees_only = !contractor_check;
```

## KAS (Key Access Service) Integration

OpenTDF-RS includes full support for the KAS v2 rewrap protocol, enabling production-ready TDF decryption with centralized key management and access control.

### Overview

The KAS protocol allows:
- **Centralized key management**: KAS securely stores and manages encryption keys
- **Access control enforcement**: KAS validates policies and user attributes before releasing keys
- **Audit logging**: All key access attempts are logged for compliance
- **Zero Trust**: Keys are never stored with encrypted data

### Protocol Flow

```
1. Client generates ephemeral EC key pair (P-256)
2. Client builds rewrap request with TDF manifest
3. Client signs request with JWT (ES256)
4. Client POSTs to KAS /kas.AccessService/Rewrap (ConnectRPC) endpoint
5. KAS validates policy and user attributes
6. KAS returns wrapped key + session public key
7. Client unwraps key: ECDH → HKDF → AES-GCM decrypt
8. Client decrypts TDF payload
```

### Basic Usage

The KAS client is enabled by default:

```toml
[dependencies]
opentdf = "0.16"
```

#### Creating a KAS Client (v0.13+)

`KasClient::new` accepts an `&OpentdfConfiguration` rather than a raw URL string.

```rust
use opentdf::kas::KasClient;
use opentdf::kas_discovery::{fetch_well_known, OpentdfConfiguration};

// Discovery (recommended): reads /.well-known/opentdf-configuration from the platform
let http = reqwest::Client::new();
let cfg = fetch_well_known("https://platform.arkavo.net", &http).await?;
let kas = KasClient::new(&cfg, oauth_token)?;

// Direct (skip discovery): build config from a known KAS URL
let cfg = OpentdfConfiguration::for_kas_connect("https://kas.example.com");
let kas = KasClient::new(&cfg, oauth_token)?;
```

#### Decrypt TDF with KAS

```rust
use opentdf::{TdfArchive, kas::KasClient};
use opentdf::kas_discovery::OpentdfConfiguration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create KAS client (ConnectRPC transport)
    let cfg = OpentdfConfiguration::for_kas_connect("https://kas.example.com");
    let kas_client = KasClient::new(&cfg, "your-oauth-token-here")?;

    // Open and decrypt TDF in one call
    let plaintext = TdfArchive::open_and_decrypt(
        "encrypted-file.tdf",
        &kas_client
    ).await?;

    println!("Decrypted: {}", String::from_utf8_lossy(&plaintext));
    Ok(())
}
```

#### Manual Decryption

For more control over the decryption process:

```rust
use opentdf::{TdfArchive, kas::KasClient};
use opentdf::kas_discovery::OpentdfConfiguration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create KAS client (ConnectRPC transport)
    let cfg = OpentdfConfiguration::for_kas_connect("https://kas.example.com");
    let kas_client = KasClient::new(&cfg, "your-oauth-token-here")?;

    // Open TDF archive
    let mut archive = TdfArchive::open("encrypted-file.tdf")?;
    let entry = archive.by_index()?;

    // Decrypt using KAS
    let plaintext = entry.decrypt_with_kas(&kas_client).await?;

    // Access manifest and policy
    let policy = entry.manifest.get_policy()?;
    println!("Policy: {:?}", policy);

    Ok(())
}
```

#### ML-KEM-1024 KAS keys (post-quantum)

Give the encrypt builder the KAS's ML-KEM-1024 public key and the payload key
is wrapped with ML-KEM in the OpenTDF platform's `mlkem-wrapped` format.
`decrypt_with_kas` then asks the KAS for an ML-KEM-1024 session key, so no
step of the key path uses RSA or ECDH. The builder needs the key's `kid` too.

The OpenTDF platform must run service v0.30.0 or later with its
`mlkem_tdf_enabled` preview setting on.

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let http = opentdf::kas_key::build_kas_key_http_client()?;
let kas_key = opentdf::fetch_kas_mlkem_public_key_connect(
    "https://platform.example.com/kas.AccessService/PublicKey",
    &http,
)
.await?;
let tdf = opentdf::Tdf::encrypt(b"secret".to_vec())
    .kas_url("https://platform.example.com/kas")
    .kas_public_key(kas_key.public_key)
    .kas_key_id(kas_key.kid)
    .policy(opentdf::Policy::new("6f1a3e2c-0b7d-4c55-9a1e-2d8f4b6c7e90".into(), vec![], vec![]))
    .to_bytes()?;
# Ok(())
# }
```

#### Agent caller key (DPoP)

An agent whose access token names its own key in `cnf` rewraps with proof of possession:

```rust
// Runs inside an async fn returning Result<(), Box<dyn std::error::Error>>
// (or similar), hence the `.await` and `?` below.
use opentdf::kas::{CallerKey, KasClient};
use opentdf::kas_discovery::fetch_well_known;

let http = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(10))
    .build()?;
let cfg = fetch_well_known("https://platform.arkavo.net", &http).await?;
let mut kas = KasClient::new(&cfg, agent_access_token)?
    .with_caller_key(CallerKey::Ed25519(agent_signing_key)); // or CallerKey::P256(..)
let payload_key = kas.rewrap_standard_tdf(&manifest).await?;

// After refreshing the agent token, bind the new one on the next rewrap:
kas.set_access_token(refreshed_token);
```

Each rewrap then goes to the Connect endpoint `/kas.AccessService/Rewrap` with `Authorization: DPoP <token>` and a `DPoP` proof (`htm`, `htu` = the Connect procedure, `iat`, `jti`, `ath`). The signed request token is signed by the same key (`EdDSA` or `ES256`). A REST-only configuration is refused. Build `agent_signing_key` with `opentdf::ed25519_dalek` so the major version matches.

### Testing with Real KAS

Integration tests are available that work with a real KAS server:

```bash
# Set environment variables
export KAS_URL="http://10.0.0.138:8080/kas"
export KAS_OAUTH_TOKEN="your-token-here"

# Run KAS integration tests
cargo test --test kas_integration -- --ignored --nocapture
```

### KAS Error Handling

The KAS client provides detailed error information:

```rust
use opentdf::kas::{KasClient, KasError};

match kas_client.rewrap_standard_tdf(&manifest).await {
    Ok(key) => println!("Successfully unwrapped key"),
    Err(KasError::AccessDenied { resource, reason }) => {
        eprintln!("Access denied for {resource}: {reason}");
    }
    Err(KasError::AuthenticationFailed { reason }) => {
        eprintln!("Auth failed: {reason}");
    }
    Err(KasError::HttpError { status, message }) => {
        eprintln!("HTTP {status}: {message}");
    }
    Err(e) => {
        eprintln!("KAS error: {}", e);
    }
}
```

### Interoperability

> ⚠️ **Compatibility Note**: opentdf-rs follows the official OpenTDF specification with **camelCase** field names in TDF manifests (`encryptionInformation`, `keyAccess`, etc.). **OpenTDFKit (Swift)** currently uses non-standard **snake_case** field names and is **incompatible**. See [INTEROPERABILITY.md](INTEROPERABILITY.md) for detailed compatibility matrix and workarounds.

The Rust KAS client is fully interoperable with:
- **platform/sdk** (Go): ✅ Fully compatible (spec-compliant)
- **otdfctl** (Go): ✅ Fully compatible (golden implementation)
- **OpenTDF Platform**: ✅ Production KAS deployments
- **OpenTDFKit** (Swift): ❌ Incompatible (uses snake_case - bug in Swift SDK)

TDF files created by spec-compliant SDKs (Go, Rust) can be decrypted across platforms using KAS.

### Security Considerations

#### Cryptographic Algorithms

OpenTDF-RS uses industry-standard cryptographic primitives:

- **Symmetric Encryption**: AES-256-GCM (Authenticated Encryption with Associated Data)
- **Key Wrapping (TDF)**: ML-KEM-1024 (`mlkem-wrapped`, CNSA 2.0) when the KAS key is ML-KEM; RSA-2048 with OAEP padding otherwise
- **Key Agreement (NanoTDF)**: ECDH with P-256 curve + HKDF-SHA256
- **Policy Binding**: HMAC-SHA256
- **JWT Signing**: ES256 (ECDSA with P-256)

#### ⚠️ SHA-1 Deprecation Notice

**RSA-OAEP Padding**: The current implementation uses **SHA-1** for RSA-OAEP padding to maintain compatibility with the OpenTDF Go SDK (platform). **SHA-1 has known collision vulnerabilities** (see [SHAttered attack](https://shattered.io/)).

- **Why SHA-1?** Required for cross-platform interoperability with existing OpenTDF implementations
- **Risk Level**: Low in this context (used for padding, not primary security)
- **Mitigation**: RSA-2048 key size and OAEP construction provide defense-in-depth
- **Future**: Migration to SHA-256 planned for entire OpenTDF ecosystem

#### Transport Security

When using KAS in production:

- **Always use HTTPS/TLS** for KAS communication (never plain HTTP in production)
- **Validate TLS certificates** - consider certificate pinning for high-security deployments
- **Secure OAuth tokens** - use short-lived tokens, never hardcode credentials
- **Network isolation** - deploy KAS in a protected network segment

#### Key Management Best Practices

- **Ephemeral keys**: Generated fresh for each KAS request, never reused
- **Key rotation**: Support for KAS key rotation through multiple key access objects
- **Audit logging**: All key access attempts should be logged for compliance
- **Access policies**: Enforce attribute-based access control (ABAC) at KAS layer

#### Data-at-Rest Security

- TDF archives use authenticated encryption (AES-256-GCM) preventing tampering
- Policy binding cryptographically ties access policies to encrypted data
- Key wrapping ensures payload keys are never stored in plaintext
- Zero Trust: Encryption keys separated from encrypted data

#### Compliance Considerations

- FIPS 140-2: AES-256-GCM and RSA-2048 are FIPS-approved algorithms
- NIST SP 800-38D: AES-GCM implementation follows NIST guidelines
- **Note**: SHA-1 usage may impact certain compliance requirements - evaluate for your use case

For security vulnerabilities, please see [SECURITY.md](SECURITY.md) (if available) or file an issue.

## MCP Server

OpenTDF-RS includes an implementation of the Model Context Protocol (MCP) server, allowing AI assistants and other tools to interact with TDF capabilities via a standardized API.

### MCP Server Tools

The MCP server provides the following tools:

| Tool Name | Description |
|-----------|-------------|
| `tdf_create` | Creates a new TDF archive with encrypted data |
| `tdf_read` | Reads contents from a TDF archive. Supports optional KAS decryption with `kas_url` and `kas_token` parameters |
| `encrypt` | Encrypts data using TDF encryption methods |
| `decrypt` | Decrypts TDF-encrypted data |
| `policy_create` | Creates a new policy for TDF encryption |
| `policy_validate` | Validates a policy against a TDF archive |
| `attribute_define` | Defines attribute namespaces with optional hierarchies |
| `user_attributes` | Sets user attributes for testing access control |
| `access_evaluate` | Evaluates whether a user with attributes can access protected content with detailed audit records |
| `policy_binding_verify` | Verifies the cryptographic binding of a policy to a TDF |

All access attempts and attribute evaluations are comprehensively logged for compliance and auditing purposes. 
The audit logging system captures detailed information about each operation, including:

- The requesting entity identifiers
- Complete sets of attributes presented
- Attribute sources and verification status
- Detailed evaluation results for each attribute in the policy
- Final access decisions with timestamps
- Policy version information

### Running the MCP Server

To run the MCP server and interact with it via Claude or other MCP-compatible clients:

```bash
cargo run -p opentdf-mcp-server
```

The server listens on stdio for JSON-RPC messages, making it compatible with tools like Claude Code that use the MCP protocol for communication.

### Using with Claude Code

Claude Code can connect to the MCP server to perform TDF operations:

```bash
claude --mcp="cargo run -p opentdf-mcp-server"
```

This starts Claude with the MCP server, allowing you to use TDF capabilities directly within the chat interface.

Example commands:

```
# Create TDF
/mcp opentdf tdf_create {"data": "SGVsbG8gV29ybGQh", "kas_url": "https://kas.example.com", "policy": {"uuid": "sample-uuid", "body": {"attributes": [{"attribute": "gov.example:clearance", "operator": "MinimumOf", "value": "secret"}], "dissem": ["user@example.com"]}}}
```

```
# Read TDF (without decryption)
/mcp opentdf tdf_read {"tdf_data": "<base64-encoded-tdf-data>"}
```

```
# Read and decrypt TDF using KAS
/mcp opentdf tdf_read {"tdf_data": "<base64-encoded-tdf-data>", "kas_url": "http://10.0.0.138:8080/kas", "kas_token": "your-oauth-token"}
```

### ABAC Testing with MCP

The MCP server supports comprehensive ABAC functionality testing:

```bash
# Basic ABAC testing
node tools/test-mcp.js

# Comprehensive attribute access logging test
node tools/audit-logging-test.js
```

These scripts demonstrate:
1. Attribute namespace definition with hierarchies
2. User attribute assignment
3. Policy creation with attribute conditions
4. TDF creation with policy binding
5. Access evaluation based on attributes
6. Policy binding verification
7. Comprehensive audit logging and compliance reporting

The audit logging test generates detailed compliance reports in the `tools/reports` directory. See `tools/audit-guide.md` for more information on the audit logging system.

## Development

### MCP Server Development

The MCP server implements the JSON-RPC 2.0 protocol over stdio to provide TDF capabilities to clients. When developing or extending the MCP server:

1. **Tool Definitions**: Define tools with both `schema` and `inputSchema` fields for compatibility
2. **Protocol Version**: Use the latest MCP protocol version (currently "2024-11-05")
3. **Response Format**: Ensure all responses follow the JSON-RPC 2.0 specification
4. **Error Handling**: Use standard JSON-RPC error codes (-32xxx)
5. **Testing**: Use `tools/test-mcp.js` to verify functionality

If adding new tools, remember to:
- Add the tool to both the initialize response and listTools response
- Implement proper parameter validation
- Follow the JSON-RPC request/response flow
- Document the tool in this README

## Getting Started

### Installation

Add to your Cargo.toml ([crates.io](https://crates.io/crates/opentdf)):

```toml
[dependencies]
opentdf = "0.26"
```

### Feature Flags

```text
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ Feature                              Default   Description                           │
├──────────────────────────────────────────────────────────────────────────────────────┤
│ kas-client                           ✅        KAS client + aws-lc-rs (constant-time)│
│ kas-client-rustcrypto                -         KAS client + pure Rust (portable)     │
│ rustls-tls-pq                        ✅        PQ TLS via aws-lc-rs (ML-KEM-1024)    │
│ rustls-tls                           -         TLS via rustls (reqwest ring default) │
│ rustls-tls-no-provider               -         rustls, no provider & no bundled roots│
│ rustls-tls-webpki-roots-no-provider  -         rustls + webpki roots, no provider    │
│ native-tls                           -         TLS via OpenSSL/SecureTransport       │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

#### Crypto Providers

| Provider | Timing-Safe | FIPS | Portable | WASM |
|----------|-------------|------|----------|------|
| **aws-lc-rs** (default) | ✅ | Optional (enable `aws-lc-rs/fips` in application) | Needs C compiler | ❌ |
| **rustcrypto** | Patched in `rsa` 0.10 ([RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071)) | ❌ | ✅ Pure Rust | ❌ |
| **WebCrypto** (WASM only) | ✅ | Browser-dependent | N/A | ✅ |

#### Common Configurations

```toml
# Recommended: Secure defaults (aws-lc-rs + post-quantum rustls)
opentdf = "0.26"

# Application-governed TLS / FIPS (pass a preconfigured rustls::ClientConfig via
# KasClient::with_http_client_builder or KasClient::with_http_client; no bundled roots)
opentdf = { version = "0.26", default-features = false, features = ["kas-client", "rustls-tls-no-provider"] }

# Application-installed process-default CryptoProvider + bundled Mozilla webpki roots
opentdf = { version = "0.26", default-features = false, features = ["kas-client", "rustls-tls-webpki-roots-no-provider"] }

# Pure Rust: No C compiler needed (not FIPS validated)
opentdf = { version = "0.26", default-features = false, features = ["kas-client-rustcrypto", "rustls-tls"] }

# Native TLS: Use system TLS (OpenSSL on Linux, SecureTransport on macOS)
opentdf = { version = "0.26", default-features = false, features = ["kas-client", "native-tls"] }

# Minimal: Core TDF operations only (no KAS client, no async)
opentdf = { version = "0.26", default-features = false }
```

For application-governed TLS profiles and AWS-LC FIPS module selection (such as CNSA 2.0, FIPS 140-3, or BSI), pair `rustls-tls-no-provider` with [`crypto-profile`](https://github.com/crypto-profile/crypto-profile) and pass the resulting `rustls::ClientConfig` through `KasClient::with_http_client_builder` (via `reqwest::Client::builder().use_preconfigured_tls(...)`).

#### WASM Note

The `opentdf-wasm` crate uses browser-native **WebCrypto** for RSA operations—no Rust crypto crate needed, no timing vulnerability.

## 🚀 What's New in v0.7.0

Version 0.7.0 brings critical security improvements and better feature organization:

- ✅ **Constant-time RSA**: Default crypto provider changed to aws-lc-rs (FIPS validated)
- ✅ **RUSTSEC-2023-0071 Fixed**: Timing vulnerability eliminated in default builds
- ✅ **cargo-deny Integration**: Automated security advisory and license auditing in CI
- ✅ **Feature Reorganization**: Clearer naming (`kas-client`, `kas-client-rustcrypto`)
- ✅ **WebCrypto for WASM**: Browser builds use native SubtleCrypto API
- ✅ **Pure Rust Option**: `kas-client-rustcrypto` for environments without C compiler

### Migration Guide (v0.6.x → v0.7.0)

**Feature Renaming**:
```toml
# Before (v0.6.x)
opentdf = { version = "0.6", features = ["kas"] }

# After (v0.7.0) - "kas" still works but is deprecated
opentdf = "0.16"  # kas-client is now the default
```

**Pure Rust Builds**:
```toml
# Before (v0.6.x) - not available
# After (v0.7.0) - explicit pure Rust option
opentdf = { version = "0.16", default-features = false, features = ["kas-client-rustcrypto"] }
```

## What's New in v0.5.0

Version 0.5.0 brings significant DX (Developer Experience) improvements:

- ✅ **PolicyBuilder**: Fluent API with auto-defaults
- ✅ **AttributeFqn**: URL-based attribute identifiers
- ✅ **Structured Errors**: Programmatic error handling with suggestions
- ✅ **Prelude Module**: Auto-import extension traits
- ✅ **TdfDecryptBuilder**: Symmetric API for encryption/decryption
- ✅ **40% Fewer Dependencies**: Reduced attack surface
- ✅ **#[must_use]**: Compile-time safety on all builders

### Migration Guide (v0.4.x → v0.5.0)

**Import Changes**:
```rust
// Before (v0.4.x)
use opentdf::{Tdf, Policy, AttributePolicy, ...};

// After (v0.5.0) - Use prelude!
use opentdf::prelude::*;
```

**Policy Creation**:
```rust
// Before (v0.4.x)
let policy = Policy::new(
    uuid::Uuid::new_v4().to_string(),
    vec![attr_policy],
    vec!["user@example.com".to_string()]
);

// After (v0.5.0) - PolicyBuilder!
let policy = PolicyBuilder::new()
    .id_auto()
    .attribute_fqn("https://example.com/attr/clearance/value/secret")?
    .dissemination(["user@example.com"])
    .build()?;
```

**Error Handling**:
```rust
// Before (v0.4.x)
match err {
    TdfError::Structure(msg) => { /* handle String */ }
}

// After (v0.5.0) - Structured errors!
match err {
    TdfError::MissingRequiredField { field } => {
        println!("Missing: {}", field);
        println!("Suggestion: {}", err.suggestion().unwrap());
    }
}
```

**FQN Support** (New in v0.5.0):
```rust
use opentdf::prelude::*;

// Parse URL-based attribute identifiers
let fqn = AttributeFqn::parse("https://example.com/attr/classification/value/secret")?;
assert_eq!(fqn.get_namespace(), "example.com");
assert_eq!(fqn.get_name(), "classification");
assert_eq!(fqn.get_value(), Some("secret"));
```

### Basic Usage

The simplified API makes TDF encryption incredibly easy:

```rust
use opentdf::prelude::*;

// Create a policy with the new builder
let policy = PolicyBuilder::new()
    .id_auto()
    .dissemination(["user@example.com"])
    .build()?;

// Encrypt data - fluent API with #[must_use]
Tdf::encrypt(b"Sensitive data")
    .kas_url("https://kas.example.com")
    .policy(policy)
    .to_file("example.tdf")?;
```

### Encrypt a File

```rust
use opentdf::prelude::*;

let policy = PolicyBuilder::new()
    .id_auto()
    .dissemination(["user@example.com"])
    .build()?;

Tdf::encrypt_file("input.txt", "output.tdf")
    .kas_url("https://kas.example.com")
    .policy(policy)
    .mime_type("text/plain")
    .build()?;
```

### With Attribute-Based Access Control (ABAC)

```rust
use opentdf::prelude::*;

// Create policy with FQN-based attributes
let policy = PolicyBuilder::new()
    .id_auto()
    .attribute_fqn("https://gov.example.com/attr/clearance/value/SECRET")?
    .dissemination(["user@example.com"])
    .build()?;

// Encrypt with ABAC policy
Tdf::encrypt(b"Classified information")
    .kas_url("https://kas.example.com")
    .policy(policy)
    .to_file("classified.tdf")?;
```

## WebAssembly (WASM) Support

OpenTDF-RS can be compiled to WebAssembly and run in both browser and Node.js environments. This enables data-centric security directly in web applications without requiring a server-side component.

### Installation

#### From GitHub Packages

Configure npm to use GitHub Packages for `@arkavo-org` scoped packages:

```bash
# Create/update .npmrc
echo "@arkavo-org:registry=https://npm.pkg.github.com" >> .npmrc

# Install the package
npm install @arkavo-org/opentdf-wasm
```

#### From GitHub Releases

Download pre-built WASM binaries from [GitHub Releases](https://github.com/arkavo-org/opentdf-rs/releases).

### Quick Start

#### Browser

```javascript
import init, { tdf_create, tdf_read, access_evaluate, version } from '@arkavo-org/opentdf-wasm';

// Initialize the WASM module
await init();

console.log('OpenTDF version:', version());

// Create a TDF
const data = btoa('Sensitive information'); // Base64 encode
const policy = {
  uuid: crypto.randomUUID(),
  body: {
    dataAttributes: [
      { attribute: 'https://example.com/attr/classification/value/secret' }
    ],
    dissem: []
  }
};

// The policy must be a standard OpenTDF policy, which a platform KAS reads.
// Pass 'permissive' as a fourth argument to write another policy format.
const result = await tdf_create(
  data,
  'https://kas.example.com',
  JSON.stringify(policy)
);

if (result.success) {
  console.log('TDF created:', result.data);
}
```

#### Node.js

```javascript
const { tdf_create, version } = require('@arkavo-org/opentdf-wasm');

console.log('OpenTDF version:', version());

const data = Buffer.from('Sensitive information').toString('base64');
const policy = {
  uuid: require('crypto').randomUUID(),
  body: {
    attributes: [],
    dissem: ['user@example.com']
  }
};

const result = await tdf_create(data, 'https://kas.example.com', JSON.stringify(policy));
console.log('Success:', result.success);
```

### WASM Features

- ✅ TDF archive creation with encryption
- ✅ TDF manifest reading
- ✅ Attribute-Based Access Control (ABAC) policy evaluation
- ✅ Policy creation and validation
- ✅ Works in browser and Node.js environments
- ✅ Optimized for size (~200KB gzipped for web)

### Building from Source

```bash
# Install wasm-pack
cargo install wasm-pack

# Build for web
cd crates/wasm
wasm-pack build --target web --out-dir pkg-web

# Build for Node.js
wasm-pack build --target nodejs --out-dir pkg-node
```

### GitHub Releases

WASM artifacts are automatically built and published for:
- **Feature branches**: Built on every push for testing (artifacts retained 7 days)
- **Main branch**: Built and retained as latest artifacts (90 days)
- **Tagged releases**: Full releases with downloadable archives and checksums

Download options:
- `opentdf-wasm-web.tar.gz` - Web browser target
- `opentdf-wasm-node.tar.gz` - Node.js target
- `opentdf-wasm-combined.tar.gz` - Both targets in one archive

All releases include SHA256 checksums for verification.

For complete WASM documentation, see [crates/wasm/README.md](crates/wasm/README.md).

## Performance Benchmarks

OpenTDF-RS includes comprehensive performance benchmarks for in-memory TDF operations, demonstrating production-ready performance across various file sizes.

### Quick Summary

| Operation | 1 KB | 100 KB | 1 MB |
|-----------|------|--------|------|
| TDF Creation | 38.9 µs | 838 µs | 10.5 ms |
| TDF Reading | 7.8 µs | 60.6 µs | 580 µs |
| Encryption | 26.7 µs | 625 µs | 5.78 ms |
| Archive Building | 5.5 µs | 53.1 µs | 514 µs |

**Throughput**: ~100 MiB/s sustained for complete TDF creation operations

### Running Benchmarks

```bash
# Run all benchmarks
cargo bench --bench memory_builder

# View HTML reports
open target/criterion/report/index.html
```

### Key Results

- **Fast Small File Operations**: <40µs overhead for 1KB files
- **Scalable Performance**: Consistent throughput from 1KB to 1MB+
- **In-Memory Operations**: 1.86 GiB/s archive building (no filesystem bottleneck)
- **WASM Compatible**: Zero filesystem dependencies, ideal for browser/WASI

For detailed benchmark results and analysis, see [BENCHMARKS.md](BENCHMARKS.md).

## WASI (WebAssembly System Interface) Support

OpenTDF-RS works seamlessly in WASI environments, enabling secure TDF operations in sandboxed WebAssembly runtimes like Wasmtime.

### What is WASI?

WASI provides a standardized system interface for WebAssembly, offering:
- Sandboxed execution with capability-based security
- Cross-platform portability
- Native-like performance
- No filesystem dependencies required

### Quick Start

```bash
# Install WASI target
rustup target add wasm32-wasip1

# Install Wasmtime
curl https://wasmtime.dev/install.sh -sSf | bash

# Build and run the test
cd tests/wasi
cargo build --target wasm32-wasip1 --release
wasmtime target/wasm32-wasip1/release/opentdf-wasi-test.wasm
```

### Example Output

```
=== OpenTDF WASI Example ===

Original data: Hello from WASI! This is confidential data.
Data size: 43 bytes

Creating policy...
Policy created with UUID: c27f405b-d208-4610-ae24-f58c464714c1

Encrypting data...
Encryption successful!

Building TDF archive in memory...
TDF archive created!
  Archive size: 1544 bytes

Reading TDF archive from memory...
Archive opened successfully

=== WASI Test Complete ===
✓ TDF creation (in-memory) - SUCCESS
✓ TDF reading (in-memory) - SUCCESS
✓ No filesystem operations required!
```

### What This Demonstrates

- ✅ **Complete TDF Lifecycle**: Creation, encryption, and reading entirely in memory
- ✅ **Zero Filesystem Access**: All operations use `io::Cursor<Vec<u8>>`
- ✅ **WASI Sandbox**: Secure cryptographic operations in capability-based environment
- ✅ **Cross-Platform**: Same binary runs on Linux, macOS, Windows with Wasmtime

### Performance

- **Binary Size**: ~2.1 MB (optimized WASM)
- **Execution Time**: <50ms total
- **Memory Usage**: ~5MB peak
- **Startup Time**: <10ms

For complete WASI documentation and advanced usage, see [tests/wasi/README.md](tests/wasi/README.md).

## License

This project is licensed under [LICENSE].