//! Attribute-driven KAS key selection ("autoconfigure").
//!
//! Given the attribute value FQNs a TDF is encrypted under, ask the policy
//! service which KAS keys those values map to, then plan how the payload key
//! is split across them. This follows the OpenTDF Go SDK (`sdk/granter.go`):
//!
//! - Keys come from `GetAttributeValuesByFqns`: the value's `kasKeys`, else
//!   the attribute definition's, else the namespace's. With no mapped keys,
//!   legacy `grants` are used (their mapped or cached keys, or just the KAS
//!   URI, whose key the caller fetches from the KAS).
//! - Values are grouped by attribute definition. An `ANY_OF` definition
//!   contributes one split that any of its keys can open; `ALL_OF` and
//!   `HIERARCHY` contribute one split per key.
//! - With more than one key in total, every split gets a split id (`sid`).
//!
//! An empty plan means no value maps to a key: encrypt to the default KAS.

use serde_json::Value;

use crate::kas_discovery::validate_kas_url;

/// A KAS key that a policy attribute value maps to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KasKeyRef {
    /// The KAS that holds the private key (written to the key access object's `url`).
    pub kas_uri: String,
    /// Key id (`kid`); `None` for a legacy grant that names only the KAS.
    pub kid: Option<String>,
    /// The key's algorithm, as the policy service reports it.
    pub algorithm: KeyAlgorithm,
    /// SubjectPublicKeyInfo PEM; `None` for a legacy grant that names only the KAS.
    pub public_key_pem: Option<String>,
}

/// KAS key algorithms in the policy service (`policy.Algorithm` /
/// `KasPublicKeyAlgEnum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyAlgorithm {
    /// Not reported; infer from the PEM.
    Unspecified,
    Rsa2048,
    Rsa4096,
    EcP256,
    EcP384,
    EcP521,
    /// X-Wing (X25519 + ML-KEM-768) hybrid.
    HpqtXwing,
    /// P-256 + ML-KEM-768 hybrid.
    HpqtSecp256r1MlKem768,
    /// P-384 + ML-KEM-1024 hybrid.
    HpqtSecp384r1MlKem1024,
    MlKem768,
    MlKem1024,
    /// A value this SDK does not know.
    Other,
}

impl KeyAlgorithm {
    /// Parse the protobuf JSON form: the enum name, its short form or its number.
    ///
    /// Both `policy.Algorithm` (`ALGORITHM_*`, used by `SimpleKasPublicKey`)
    /// and `KasPublicKeyAlgEnum` (`KAS_PUBLIC_KEY_ALG_ENUM_*`, used by cached
    /// grant keys) are accepted. They share names but not all numbers, so the
    /// caller says which enum a number belongs to.
    fn from_json(value: Option<&Value>, numbering: Numbering) -> Self {
        match value {
            None | Some(Value::Null) => Self::Unspecified,
            Some(Value::Number(n)) => n
                .as_u64()
                .map(|n| Self::from_number(n, numbering))
                .unwrap_or(Self::Other),
            Some(Value::String(s)) => Self::from_name(s),
            Some(_) => Self::Other,
        }
    }

    fn from_number(n: u64, numbering: Numbering) -> Self {
        match numbering {
            Numbering::Algorithm => match n {
                0 => Self::Unspecified,
                1 => Self::Rsa2048,
                2 => Self::Rsa4096,
                3 => Self::EcP256,
                4 => Self::EcP384,
                5 => Self::EcP521,
                6 => Self::HpqtXwing,
                7 => Self::HpqtSecp256r1MlKem768,
                8 => Self::HpqtSecp384r1MlKem1024,
                20 => Self::MlKem768,
                21 => Self::MlKem1024,
                _ => Self::Other,
            },
            Numbering::KasPublicKeyAlgEnum => match n {
                0 => Self::Unspecified,
                1 => Self::Rsa2048,
                2 => Self::Rsa4096,
                5 => Self::EcP256,
                6 => Self::EcP384,
                7 => Self::EcP521,
                10 => Self::HpqtXwing,
                11 => Self::HpqtSecp256r1MlKem768,
                12 => Self::HpqtSecp384r1MlKem1024,
                20 => Self::MlKem768,
                21 => Self::MlKem1024,
                _ => Self::Other,
            },
        }
    }

    fn from_name(name: &str) -> Self {
        let upper = name.to_ascii_uppercase();
        let short = upper
            .strip_prefix("KAS_PUBLIC_KEY_ALG_ENUM_")
            .or_else(|| upper.strip_prefix("ALGORITHM_"))
            .unwrap_or(&upper);
        match short {
            "UNSPECIFIED" | "" => Self::Unspecified,
            "RSA_2048" | "RSA:2048" => Self::Rsa2048,
            "RSA_4096" | "RSA:4096" => Self::Rsa4096,
            "EC_P256" | "EC_SECP256R1" | "EC:SECP256R1" => Self::EcP256,
            "EC_P384" | "EC_SECP384R1" | "EC:SECP384R1" => Self::EcP384,
            "EC_P521" | "EC_SECP521R1" | "EC:SECP521R1" => Self::EcP521,
            "HPQT_XWING" | "HPQT:XWING" => Self::HpqtXwing,
            "HPQT_SECP256R1_MLKEM768" | "HPQT:SECP256R1-MLKEM768" => Self::HpqtSecp256r1MlKem768,
            "HPQT_SECP384R1_MLKEM1024" | "HPQT:SECP384R1-MLKEM1024" => Self::HpqtSecp384r1MlKem1024,
            "MLKEM_768" | "MLKEM:768" => Self::MlKem768,
            "MLKEM_1024" | "MLKEM:1024" => Self::MlKem1024,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Numbering {
    Algorithm,
    KasPublicKeyAlgEnum,
}

/// Attribute rule of a definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeRule {
    AllOf,
    AnyOf,
    Hierarchy,
    Unspecified,
}

impl AttributeRule {
    fn from_json(value: Option<&Value>) -> Self {
        match value {
            Some(Value::Number(n)) => match n.as_u64() {
                Some(1) => Self::AllOf,
                Some(2) => Self::AnyOf,
                Some(3) => Self::Hierarchy,
                _ => Self::Unspecified,
            },
            Some(Value::String(s)) => {
                let upper = s.to_ascii_uppercase();
                match upper
                    .strip_prefix("ATTRIBUTE_RULE_TYPE_ENUM_")
                    .unwrap_or(&upper)
                {
                    "ALL_OF" => Self::AllOf,
                    "ANY_OF" => Self::AnyOf,
                    "HIERARCHY" => Self::Hierarchy,
                    _ => Self::Unspecified,
                }
            }
            _ => Self::Unspecified,
        }
    }
}

/// The keys one attribute value maps to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeValueKeys {
    /// The value FQN, as requested.
    pub value_fqn: String,
    /// The definition FQN (the value FQN without `/value/...`), lower-cased.
    pub definition_fqn: String,
    /// The definition's rule.
    pub rule: AttributeRule,
    /// Keys for this value, most specific level first found.
    pub keys: Vec<KasKeyRef>,
}

/// Errors from attribute key lookup.
#[derive(Debug, thiserror::Error)]
pub enum AutoconfigureError {
    #[error("policy service request to {url} failed: {reason}")]
    Request { url: String, reason: String },
    #[error("policy service returned HTTP {status}: {body}")]
    Http { status: u16, body: String },
    #[error("unexpected policy service response: {0}")]
    InvalidResponse(String),
    #[error("attribute value {0} is not known to the policy service")]
    UnknownValue(String),
    #[error("invalid platform URL {url}: {reason}")]
    InvalidPlatformUrl { url: String, reason: String },
    #[error("invalid KAS URI {uri} for {fqn}: {reason}")]
    InvalidKasUri {
        uri: String,
        fqn: String,
        reason: String,
    },
}

/// Connect procedure that resolves attribute values and their key mappings.
pub const GET_ATTRIBUTE_VALUES_BY_FQNS: &str =
    "/policy.attributes.AttributesService/GetAttributeValuesByFqns";

/// The URL of a Connect procedure at `platform_url`.
///
/// Requests to it carry the caller's access token, so the URL must pass the
/// same check as a KAS URL: HTTPS, or HTTP to a loopback host.
fn platform_endpoint(platform_url: &str, procedure: &str) -> Result<String, AutoconfigureError> {
    let url = format!("{}{}", platform_url.trim_end_matches('/'), procedure);
    validate_kas_url(&url).map_err(|e| AutoconfigureError::InvalidPlatformUrl {
        url: platform_url.to_string(),
        reason: e.to_string(),
    })?;
    Ok(url)
}

/// Ask the policy service at `platform_url` for the attribute values `fqns`.
///
/// Returns the raw Connect JSON response; pass it to
/// [`parse_attribute_values`].
pub async fn fetch_attribute_values(
    http_client: &reqwest::Client,
    platform_url: &str,
    access_token: &str,
    fqns: &[String],
) -> Result<Value, AutoconfigureError> {
    let url = platform_endpoint(platform_url, GET_ATTRIBUTE_VALUES_BY_FQNS)?;
    let response = http_client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("Connect-Protocol-Version", "1")
        .bearer_auth(access_token)
        .json(&serde_json::json!({ "fqns": fqns }))
        .send()
        .await
        .map_err(|e| AutoconfigureError::Request {
            url: url.clone(),
            reason: e.to_string(),
        })?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        return Err(AutoconfigureError::Http {
            status: status.as_u16(),
            body,
        });
    }
    response
        .json()
        .await
        .map_err(|e| AutoconfigureError::InvalidResponse(e.to_string()))
}

/// Connect procedure that lists the KAS servers registered with the platform.
pub const LIST_KEY_ACCESS_SERVERS: &str =
    "/policy.kasregistry.KeyAccessServerRegistryService/ListKeyAccessServers";

/// The URIs of every KAS registered with the platform at `platform_url`.
///
/// The Go SDK allows rewraps only at registered KAS servers by default, so a
/// TDF cannot send the caller's access token to a KAS it names; this is the
/// list such an allowlist starts from.
pub async fn fetch_registered_kas_uris(
    http_client: &reqwest::Client,
    platform_url: &str,
    access_token: &str,
) -> Result<Vec<String>, AutoconfigureError> {
    let url = platform_endpoint(platform_url, LIST_KEY_ACCESS_SERVERS)?;
    let mut uris = Vec::new();
    let mut offset: u64 = 0;
    // Bounded: a registry larger than this is not a test platform.
    for _ in 0..100 {
        let response = http_client
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Connect-Protocol-Version", "1")
            .bearer_auth(access_token)
            .json(&serde_json::json!({ "pagination": { "offset": offset } }))
            .send()
            .await
            .map_err(|e| AutoconfigureError::Request {
                url: url.clone(),
                reason: e.to_string(),
            })?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(AutoconfigureError::Http {
                status: status.as_u16(),
                body,
            });
        }
        let body: Value = response
            .json()
            .await
            .map_err(|e| AutoconfigureError::InvalidResponse(e.to_string()))?;
        uris.extend(
            body.get("keyAccessServers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|k| k.get("uri").and_then(Value::as_str))
                .filter(|u| !u.is_empty())
                .map(str::to_string),
        );
        let next = body
            .pointer("/pagination/nextOffset")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
            .unwrap_or(0);
        if next == 0 || next <= offset {
            break;
        }
        offset = next;
    }
    Ok(uris)
}

/// Read the keys each requested value maps to from a
/// `GetAttributeValuesByFqns` response, in the order of `fqns`.
///
/// FQNs compare case-insensitively, as the policy service lower-cases them.
pub fn parse_attribute_values(
    response: &Value,
    fqns: &[String],
) -> Result<Vec<AttributeValueKeys>, AutoconfigureError> {
    let map = response
        .get("fqnAttributeValues")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            AutoconfigureError::InvalidResponse("missing fqnAttributeValues".to_string())
        })?;
    fqns.iter()
        .map(|fqn| {
            let pair = map
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(fqn))
                .map(|(_, v)| v)
                .ok_or_else(|| AutoconfigureError::UnknownValue(fqn.clone()))?;
            let attribute = pair.get("attribute");
            let value = pair.get("value");
            let namespace = attribute.and_then(|a| a.get("namespace"));
            let rule = AttributeRule::from_json(attribute.and_then(|a| a.get("rule")));

            let levels = [value, attribute, namespace];
            let mut keys = Vec::new();
            for level in levels.iter().flatten() {
                keys = mapped_keys(level, fqn)?;
                if !keys.is_empty() {
                    break;
                }
            }
            if keys.is_empty() {
                for level in levels.iter().flatten() {
                    keys = grant_keys(level, fqn)?;
                    if !keys.is_empty() {
                        break;
                    }
                }
            }
            Ok(AttributeValueKeys {
                value_fqn: fqn.clone(),
                definition_fqn: definition_fqn(fqn),
                rule,
                keys,
            })
        })
        .collect()
}

/// Plan the key splits for `values`, as the Go SDK's granter does.
///
/// Each inner list is one split; any key in it can open that split. An empty
/// plan means no value maps to a key.
pub fn plan_key_splits(values: &[AttributeValueKeys]) -> Vec<Vec<KasKeyRef>> {
    // Group by definition, keeping first-seen order.
    let mut groups: Vec<(String, AttributeRule, Vec<KasKeyRef>)> = Vec::new();
    for v in values {
        match groups.iter_mut().find(|(d, _, _)| *d == v.definition_fqn) {
            Some((_, _, keys)) => keys.extend(v.keys.iter().cloned()),
            None => groups.push((v.definition_fqn.clone(), v.rule, v.keys.clone())),
        }
    }
    let mut plan: Vec<Vec<KasKeyRef>> = Vec::new();
    for (_, rule, keys) in groups {
        match rule {
            AttributeRule::AnyOf => {
                let mut terms: Vec<KasKeyRef> = Vec::new();
                for k in keys {
                    if !k.kas_uri.is_empty() && !terms.contains(&k) {
                        terms.push(k);
                    }
                }
                terms.sort_by(|a, b| (&a.kas_uri, &a.kid).cmp(&(&b.kas_uri, &b.kid)));
                if !terms.is_empty() && !plan.contains(&terms) {
                    plan.push(terms);
                }
            }
            _ => {
                for k in keys {
                    if k.kas_uri.is_empty() {
                        continue;
                    }
                    let term = vec![k];
                    if !plan.contains(&term) {
                        plan.push(term);
                    }
                }
            }
        }
    }
    plan
}

/// The definition FQN of a value FQN, lower-cased
/// (`https://ns/attr/a/value/v` -> `https://ns/attr/a`).
fn definition_fqn(value_fqn: &str) -> String {
    let lower = value_fqn.to_ascii_lowercase();
    match lower.find("/value/") {
        Some(i) => lower[..i].to_string(),
        None => lower,
    }
}

fn check_kas_uri(uri: &str, fqn: &str) -> Result<(), AutoconfigureError> {
    validate_kas_url(uri).map_err(|e| AutoconfigureError::InvalidKasUri {
        uri: uri.to_string(),
        fqn: fqn.to_string(),
        reason: e.to_string(),
    })
}

/// `kasKeys` (`SimpleKasKey`) on a value, definition or namespace.
fn mapped_keys(level: &Value, fqn: &str) -> Result<Vec<KasKeyRef>, AutoconfigureError> {
    let mut out = Vec::new();
    for k in level
        .get("kasKeys")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(key) = simple_kas_key(k, fqn)? {
            out.push(key);
        }
    }
    Ok(out)
}

fn simple_kas_key(k: &Value, fqn: &str) -> Result<Option<KasKeyRef>, AutoconfigureError> {
    let Some(kas_uri) = k
        .get("kasUri")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    check_kas_uri(kas_uri, fqn)?;
    let public_key = k.get("publicKey");
    Ok(Some(KasKeyRef {
        kas_uri: kas_uri.to_string(),
        kid: public_key
            .and_then(|p| p.get("kid"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        algorithm: KeyAlgorithm::from_json(
            public_key.and_then(|p| p.get("algorithm")),
            Numbering::Algorithm,
        ),
        public_key_pem: public_key
            .and_then(|p| p.get("pem"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    }))
}

/// Legacy `grants` (`KeyAccessServer`) on a value, definition or namespace.
fn grant_keys(level: &Value, fqn: &str) -> Result<Vec<KasKeyRef>, AutoconfigureError> {
    let mut out = Vec::new();
    for g in level
        .get("grants")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(uri) = g
            .get("uri")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        check_kas_uri(uri, fqn)?;
        let mut found = false;
        for k in g
            .get("kasKeys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(key) = simple_kas_key(k, fqn)? {
                out.push(key);
                found = true;
            }
        }
        if found {
            continue;
        }
        for k in g
            .pointer("/publicKey/cached/keys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let kid = k
                .get("kid")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let pem = k
                .get("pem")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if let (Some(kid), Some(pem)) = (kid, pem) {
                out.push(KasKeyRef {
                    kas_uri: uri.to_string(),
                    kid: Some(kid.to_string()),
                    algorithm: KeyAlgorithm::from_json(
                        k.get("alg"),
                        Numbering::KasPublicKeyAlgEnum,
                    ),
                    public_key_pem: Some(pem.to_string()),
                });
                found = true;
            }
        }
        if !found {
            out.push(KasKeyRef {
                kas_uri: uri.to_string(),
                kid: None,
                algorithm: KeyAlgorithm::Unspecified,
                public_key_pem: None,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KM1: &str = "http://localhost:8585";
    const KM2: &str = "http://localhost:8686";

    fn key(uri: &str, kid: &str, alg: &str) -> Value {
        json!({"kasUri": uri, "publicKey": {"algorithm": alg, "kid": kid, "pem": format!("PEM-{kid}")}})
    }

    fn pair(rule: &str, value_keys: Vec<Value>) -> Value {
        json!({
            "attribute": {"rule": rule, "namespace": {"name": "example.com"}},
            "value": {"kasKeys": value_keys}
        })
    }

    fn fqn(attr: &str, value: &str) -> String {
        format!("https://example.com/attr/{attr}/value/{value}")
    }

    // `.invalid` never resolves, so no token leaves the machine if the check is missing.
    const REMOTE_HTTP: &str = "http://platform.invalid";

    fn http_client() -> reqwest::Client {
        crate::kas_key::build_kas_key_http_client().unwrap()
    }

    #[tokio::test]
    async fn attribute_lookup_refuses_remote_plain_http() {
        let err = fetch_attribute_values(&http_client(), REMOTE_HTTP, "token", &[fqn("a", "v")])
            .await
            .unwrap_err();
        assert!(
            matches!(err, AutoconfigureError::InvalidPlatformUrl { .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn kas_registry_lookup_refuses_remote_plain_http() {
        let err = fetch_registered_kas_uris(&http_client(), REMOTE_HTTP, "token")
            .await
            .unwrap_err();
        assert!(
            matches!(err, AutoconfigureError::InvalidPlatformUrl { .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn kas_registry_lookup_allows_loopback_http() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", LIST_KEY_ACCESS_SERVERS)
            .match_header("authorization", "Bearer token")
            .with_body(json!({"keyAccessServers": [{"uri": KM1}]}).to_string())
            .create_async()
            .await;
        let uris = fetch_registered_kas_uris(&http_client(), &server.url(), "token")
            .await
            .unwrap();
        assert_eq!(uris, [KM1]);
        mock.assert_async().await;
    }

    #[test]
    fn value_keys_are_read_with_algorithm_and_kid() {
        let f = fqn("mlkem1024-test", "mlkem1024");
        let response = json!({"fqnAttributeValues": {
            f.clone(): pair("ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF", vec![key(KM1, "mlkem1024-ab", "ALGORITHM_MLKEM_1024")])
        }});
        let values = parse_attribute_values(&response, std::slice::from_ref(&f)).unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].rule, AttributeRule::AllOf);
        assert_eq!(
            values[0].definition_fqn,
            "https://example.com/attr/mlkem1024-test"
        );
        assert_eq!(
            values[0].keys,
            vec![KasKeyRef {
                kas_uri: KM1.to_string(),
                kid: Some("mlkem1024-ab".to_string()),
                algorithm: KeyAlgorithm::MlKem1024,
                public_key_pem: Some("PEM-mlkem1024-ab".to_string()),
            }]
        );
        let plan = plan_key_splits(&values);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].len(), 1);
    }

    #[test]
    fn numeric_enums_and_definition_fallback() {
        let f = fqn("a", "v");
        let response = json!({"fqnAttributeValues": {
            f.clone(): {
                "attribute": {"rule": 2, "kasKeys": [{"kasUri": KM2, "publicKey": {"algorithm": 21, "kid": "k", "pem": "P"}}]},
                "value": {"kasKeys": []}
            }
        }});
        let values = parse_attribute_values(&response, std::slice::from_ref(&f)).unwrap();
        assert_eq!(values[0].rule, AttributeRule::AnyOf);
        assert_eq!(values[0].keys[0].kas_uri, KM2);
        assert_eq!(values[0].keys[0].algorithm, KeyAlgorithm::MlKem1024);
    }

    #[test]
    fn algorithm_numbers_follow_their_enum() {
        assert_eq!(
            KeyAlgorithm::from_number(3, Numbering::Algorithm),
            KeyAlgorithm::EcP256
        );
        assert_eq!(
            KeyAlgorithm::from_number(5, Numbering::KasPublicKeyAlgEnum),
            KeyAlgorithm::EcP256
        );
        assert_eq!(
            KeyAlgorithm::from_number(5, Numbering::Algorithm),
            KeyAlgorithm::EcP521
        );
        assert_eq!(
            KeyAlgorithm::from_number(10, Numbering::KasPublicKeyAlgEnum),
            KeyAlgorithm::HpqtXwing
        );
        assert_eq!(KeyAlgorithm::from_name("mlkem:768"), KeyAlgorithm::MlKem768);
        assert_eq!(
            KeyAlgorithm::from_name("KAS_PUBLIC_KEY_ALG_ENUM_RSA_2048"),
            KeyAlgorithm::Rsa2048
        );
    }

    #[test]
    fn grants_without_keys_name_only_the_kas() {
        let f = fqn("a", "v");
        let response = json!({"fqnAttributeValues": {
            f.clone(): {
                "attribute": {"rule": "ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF"},
                "value": {"grants": [{"uri": "http://localhost:8181/kas"}]}
            }
        }});
        let values = parse_attribute_values(&response, std::slice::from_ref(&f)).unwrap();
        assert_eq!(values[0].keys.len(), 1);
        assert_eq!(values[0].keys[0].kid, None);
        assert_eq!(values[0].keys[0].public_key_pem, None);
    }

    #[test]
    fn cached_grant_keys_are_used() {
        let f = fqn("a", "v");
        let response = json!({"fqnAttributeValues": {
            f.clone(): {
                "attribute": {"rule": "ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF"},
                "value": {"grants": [{"uri": KM1, "publicKey": {"cached": {"keys": [
                    {"kid": "r1", "pem": "PEM", "alg": "KAS_PUBLIC_KEY_ALG_ENUM_RSA_2048"}
                ]}}}]}
            }
        }});
        let values = parse_attribute_values(&response, std::slice::from_ref(&f)).unwrap();
        assert_eq!(values[0].keys[0].kid.as_deref(), Some("r1"));
        assert_eq!(values[0].keys[0].algorithm, KeyAlgorithm::Rsa2048);
    }

    #[test]
    fn unknown_values_and_bad_kas_uris_are_refused() {
        let f = fqn("a", "v");
        let empty = json!({"fqnAttributeValues": {}});
        assert!(matches!(
            parse_attribute_values(&empty, std::slice::from_ref(&f)),
            Err(AutoconfigureError::UnknownValue(_))
        ));
        let bad = json!({"fqnAttributeValues": {
            f.clone(): pair("ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF", vec![key("http://10.0.0.1:8585", "k", "ALGORITHM_RSA_2048")])
        }});
        assert!(matches!(
            parse_attribute_values(&bad, std::slice::from_ref(&f)),
            Err(AutoconfigureError::InvalidKasUri { .. })
        ));
    }

    #[test]
    fn all_of_splits_each_key_and_any_of_shares_one_split() {
        let xw = KasKeyRef {
            kas_uri: KM1.to_string(),
            kid: Some("xw1".to_string()),
            algorithm: KeyAlgorithm::HpqtXwing,
            public_key_pem: Some("A".to_string()),
        };
        let ec = KasKeyRef {
            kas_uri: KM2.to_string(),
            kid: Some("ec1".to_string()),
            algorithm: KeyAlgorithm::EcP256,
            public_key_pem: Some("B".to_string()),
        };
        let all_of = AttributeValueKeys {
            value_fqn: fqn("all", "v"),
            definition_fqn: "https://example.com/attr/all".to_string(),
            rule: AttributeRule::AllOf,
            keys: vec![xw.clone(), ec.clone()],
        };
        let plan = plan_key_splits(std::slice::from_ref(&all_of));
        assert_eq!(plan, vec![vec![xw.clone()], vec![ec.clone()]]);

        let any_of = AttributeValueKeys {
            rule: AttributeRule::AnyOf,
            keys: vec![ec.clone(), xw.clone(), ec.clone()],
            ..all_of.clone()
        };
        let plan = plan_key_splits(&[any_of]);
        assert_eq!(plan, vec![vec![xw.clone(), ec.clone()]]);

        // The same key named twice under ALL_OF is one split.
        let dup = AttributeValueKeys {
            keys: vec![xw.clone(), xw.clone()],
            ..all_of
        };
        assert_eq!(plan_key_splits(&[dup]), vec![vec![xw]]);
    }

    #[test]
    fn values_without_keys_plan_nothing() {
        let v = AttributeValueKeys {
            value_fqn: fqn("a", "v"),
            definition_fqn: "https://example.com/attr/a".to_string(),
            rule: AttributeRule::AllOf,
            keys: vec![],
        };
        assert!(plan_key_splits(&[v]).is_empty());
    }
}
