//! Trust decisions for the KAS URLs named by a TDF manifest
//!
//! A TDF is untrusted input, and its manifest names the KAS that holds the
//! key. Decrypting means sending the caller's OAuth bearer token to that KAS,
//! so the manifest must never be allowed to choose where the token goes. The
//! caller supplies the KAS origins it trusts, and a manifest's URL is used
//! only when its origin is one of them.
//!
//! Everything here is pure (no `web_sys`), so it is unit-tested on the host.

use opentdf::TdfManifest;
use opentdf::key_split::split_groups;
use opentdf_protocol::kas::CONNECT_REWRAP_PROCEDURE;
use thiserror::Error;
use url::{Host, Url};

/// Why a TDF's KAS could not be trusted with the caller's credentials
#[derive(Debug, Error, PartialEq, Eq)]
pub enum KasTrustError {
    /// The manifest has no key access entry, so it names no KAS
    #[error("TDF manifest has no key access entries")]
    NoKeyAccess,

    /// The caller supplied no trusted KAS, which trusts nothing
    #[error("No trusted KAS URLs were supplied; refusing to contact the KAS named by the TDF")]
    EmptyAllowlist,

    /// An entry of the caller's allowlist is not a usable KAS URL
    #[error("Invalid trusted KAS URL '{entry}': {reason}")]
    InvalidAllowlistEntry { entry: String, reason: String },

    /// The manifest's KAS URL is not a usable KAS URL
    #[error("Invalid KAS URL in TDF manifest: {reason}")]
    InvalidManifestUrl { reason: String },

    /// The manifest's KAS URL is well formed but its origin is not allowlisted
    #[error("KAS origin '{origin}' named by the TDF manifest is not in the trusted KAS list")]
    UntrustedKas { origin: String },
}

/// A rewrap endpoint on an allowlisted KAS origin
///
/// Only [`TrustedKas::rewrap_endpoint`] constructs this, so a function that
/// takes one can only send to a KAS the caller trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRewrapEndpoint(String);

impl TrustedRewrapEndpoint {
    /// The absolute URL of the rewrap endpoint
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The KAS origins the caller trusts with its bearer token
#[derive(Debug)]
pub struct TrustedKas {
    allowed: Vec<KasOrigin>,
}

impl TrustedKas {
    /// Parse the caller's allowlist
    ///
    /// Every entry must use `https`; `http` is accepted only for loopback
    /// hosts (`localhost`, `127.0.0.0/8`, `::1`). Entries carrying userinfo
    /// are rejected. Only an entry's origin (scheme, host and port, with
    /// default ports filled in) is used; its path is ignored. An empty
    /// allowlist is an error, and so is a malformed entry: it is a
    /// configuration mistake the caller should hear about.
    pub fn new(allowed_kas_urls: &[String]) -> Result<Self, KasTrustError> {
        if allowed_kas_urls.is_empty() {
            return Err(KasTrustError::EmptyAllowlist);
        }
        let allowed = allowed_kas_urls
            .iter()
            .map(|entry| {
                let invalid = |reason: String| KasTrustError::InvalidAllowlistEntry {
                    entry: entry.clone(),
                    reason,
                };
                let url = Url::parse(entry).map_err(|e| invalid(e.to_string()))?;
                kas_origin(&url).map_err(invalid)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { allowed })
    }

    /// The Connect rewrap endpoint for a key access object's KAS URL, or why
    /// it may not be contacted
    ///
    /// The URL is accepted only if its origin equals the origin of an
    /// allowlist entry. The comparison is made on parsed URLs, never on
    /// string prefixes. The same scheme rule applies as for the allowlist;
    /// userinfo, a query or a fragment is refused.
    ///
    /// The KAS serves Connect at the root of its origin, so the endpoint is
    /// `<origin>/kas.AccessService/Rewrap` and the URL's path is dropped, as
    /// the Go SDK does (`parseBaseURL`): `https://kas.example.com`,
    /// `https://kas.example.com/kas` and `https://kas.example.com/kas/`
    /// resolve to the same endpoint.
    pub fn rewrap_endpoint(&self, kas_url: &str) -> Result<TrustedRewrapEndpoint, KasTrustError> {
        let invalid = |reason: String| KasTrustError::InvalidManifestUrl { reason };
        let url = Url::parse(kas_url).map_err(|e| invalid(e.to_string()))?;
        let origin = kas_origin(&url).map_err(invalid)?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(invalid("must not contain a query or fragment".to_string()));
        }
        let serialized = url.origin().ascii_serialization();
        if !self.allowed.contains(&origin) {
            return Err(KasTrustError::UntrustedKas { origin: serialized });
        }
        // Serialized from the parsed URL, not from the manifest's string, so
        // the URL that is fetched is the URL that was checked.
        Ok(TrustedRewrapEndpoint(format!(
            "{serialized}{CONNECT_REWRAP_PROCEDURE}"
        )))
    }
}

/// One key access object the caller may rewrap: its index in the manifest's
/// `keyAccess` list and the trusted endpoint of its KAS
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKeyAccess {
    pub index: usize,
    pub endpoint: TrustedRewrapEndpoint,
}

/// The key access objects to try for each key split of a TDF, or refuse
///
/// A TDF's payload key is the XOR of one share per split (`sid`); the key
/// access objects of a split hold the same share for different KAS keys, so
/// any one of them unlocks it. This keeps, for each split in manifest order,
/// the objects whose KAS is trusted, in manifest order. A split with no
/// trusted object fails with the error of its first object, before any KAS
/// is contacted.
pub fn trusted_split_plan(
    manifest: &TdfManifest,
    trusted: &TrustedKas,
) -> Result<Vec<Vec<TrustedKeyAccess>>, KasTrustError> {
    let groups = split_groups(manifest);
    if groups.is_empty() {
        return Err(KasTrustError::NoKeyAccess);
    }
    let key_access = &manifest.encryption_information.key_access;
    groups
        .iter()
        .map(|group| {
            let mut first_error = None;
            let mut usable = Vec::new();
            for &index in &group.key_access_indexes {
                match trusted.rewrap_endpoint(&key_access[index].url) {
                    Ok(endpoint) => usable.push(TrustedKeyAccess { index, endpoint }),
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
            }
            match (usable.is_empty(), first_error) {
                (true, Some(e)) => Err(e),
                (true, None) => Err(KasTrustError::NoKeyAccess),
                (false, _) => Ok(usable),
            }
        })
        .collect()
}

/// Scheme, host and port of a KAS URL, with the default port filled in
#[derive(Debug, PartialEq, Eq)]
struct KasOrigin {
    scheme: String,
    host: Host<String>,
    port: u16,
}

/// Extract the origin of a KAS URL, enforcing the scheme and userinfo rules
///
/// Mirrors the scheme rule of `validate_kas_url` in the native client: `https`
/// always, `http` only for loopback hosts.
fn kas_origin(url: &Url) -> Result<KasOrigin, String> {
    let host = url
        .host()
        .ok_or_else(|| "URL has no host".to_string())?
        .to_owned();

    match url.scheme() {
        "https" => {}
        "http" => {
            let is_loopback = match &host {
                Host::Domain(domain) => domain == "localhost",
                Host::Ipv4(ip) => ip.is_loopback(),
                Host::Ipv6(ip) => ip.is_loopback(),
            };
            if !is_loopback {
                return Err("must use HTTPS (HTTP is only allowed for localhost)".to_string());
            }
        }
        scheme => return Err(format!("unsupported URL scheme '{scheme}', must be https")),
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain a username or password".to_string());
    }

    let port = url
        .port_or_known_default()
        .ok_or_else(|| "URL has no port".to_string())?;

    Ok(KasOrigin {
        scheme: url.scheme().to_string(),
        host,
        port,
    })
}

// Each test carries both attributes so it runs under `cargo test` on the host
// and under `wasm-pack test`, which only collects `wasm_bindgen_test`s.
#[cfg(test)]
mod tests {
    use super::*;

    const KAS: &str = "https://kas.example.com";

    fn manifest_for(kas_url: &str) -> TdfManifest {
        TdfManifest::new("0.payload".to_string(), kas_url.to_string())
    }

    fn allow(urls: &[&str]) -> Vec<String> {
        urls.iter().map(|u| u.to_string()).collect()
    }

    fn resolve(kas_url: &str, allowed: &[&str]) -> Result<String, KasTrustError> {
        TrustedKas::new(&allow(allowed))?
            .rewrap_endpoint(kas_url)
            .map(|endpoint| endpoint.as_str().to_string())
    }

    fn plan(manifest: &TdfManifest, allowed: &[&str]) -> Result<Vec<Vec<usize>>, KasTrustError> {
        let trusted = TrustedKas::new(&allow(allowed))?;
        trusted_split_plan(manifest, &trusted).map(|groups| {
            groups
                .iter()
                .map(|g| g.iter().map(|k| k.index).collect())
                .collect()
        })
    }

    fn with_key_access(urls_and_sids: &[(&str, Option<&str>)]) -> TdfManifest {
        use opentdf::manifest::KeyAccess;

        let mut manifest = manifest_for(KAS);
        manifest.encryption_information.key_access = urls_and_sids
            .iter()
            .map(|(url, sid)| {
                let mut kao = KeyAccess::new(url.to_string());
                kao.sid = sid.map(str::to_string);
                kao
            })
            .collect();
        manifest
    }

    fn assert_untrusted(kas_url: &str, allowed: &[&str]) {
        let result = resolve(kas_url, allowed);
        assert!(
            matches!(result, Err(KasTrustError::UntrustedKas { .. })),
            "{kas_url} against {allowed:?} should be untrusted, got {result:?}"
        );
    }

    fn assert_invalid_manifest_url(kas_url: &str, allowed: &[&str]) {
        let result = resolve(kas_url, allowed);
        assert!(
            matches!(result, Err(KasTrustError::InvalidManifestUrl { .. })),
            "{kas_url} against {allowed:?} should be an invalid manifest URL, got {result:?}"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn exact_origin_match_is_trusted() {
        assert_eq!(
            resolve("https://kas.example.com", &[KAS]).unwrap(),
            "https://kas.example.com/kas.AccessService/Rewrap"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn rewrap_is_the_connect_procedure_at_the_kas_origin() {
        // The three URL shapes of #119: a platform root (platform.arkavo.net
        // advertises its KAS without /kas), the /kas path the SDKs write, and
        // a local platform. The path is dropped, as the Go SDK does.
        for (kas_url, allowed, expected) in [
            (
                "https://platform.arkavo.net",
                "https://platform.arkavo.net",
                "https://platform.arkavo.net/kas.AccessService/Rewrap",
            ),
            (
                "https://kas.example.com/kas",
                KAS,
                "https://kas.example.com/kas.AccessService/Rewrap",
            ),
            (
                "http://localhost:8080/kas",
                "http://localhost:8080",
                "http://localhost:8080/kas.AccessService/Rewrap",
            ),
            (KAS, KAS, "https://kas.example.com/kas.AccessService/Rewrap"),
            (
                "https://kas.example.com/",
                KAS,
                "https://kas.example.com/kas.AccessService/Rewrap",
            ),
            (
                "https://kas.example.com/kas/",
                KAS,
                "https://kas.example.com/kas.AccessService/Rewrap",
            ),
            (
                "https://kas.example.com:8443/kas",
                "https://kas.example.com:8443",
                "https://kas.example.com:8443/kas.AccessService/Rewrap",
            ),
        ] {
            assert_eq!(resolve(kas_url, &[allowed]).unwrap(), expected, "{kas_url}");
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn allowlist_entry_path_is_ignored() {
        assert_eq!(
            resolve(
                "https://kas.example.com/kas",
                &["https://kas.example.com/other/"]
            )
            .unwrap(),
            "https://kas.example.com/kas.AccessService/Rewrap"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn any_allowlist_entry_may_match() {
        assert_eq!(
            resolve(
                "https://kas-b.example.com/kas",
                &["https://kas-a.example.com", "https://kas-b.example.com"]
            )
            .unwrap(),
            "https://kas-b.example.com/kas.AccessService/Rewrap"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn default_ports_are_normalized() {
        assert!(resolve("https://kas.example.com:443/kas", &[KAS]).is_ok());
        assert!(
            resolve(
                "https://kas.example.com/kas",
                &["https://kas.example.com:443"]
            )
            .is_ok()
        );
        assert!(resolve("http://localhost:80", &["http://localhost"]).is_ok());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn port_mismatch_is_untrusted() {
        assert_untrusted("https://kas.example.com:8443/kas", &[KAS]);
        assert_untrusted(
            "https://kas.example.com/kas",
            &["https://kas.example.com:8443"],
        );
        assert_untrusted("http://localhost:8081", &["http://localhost:8080"]);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn scheme_mismatch_is_untrusted() {
        assert_untrusted("http://localhost:8080", &["https://localhost:8080"]);
        assert_untrusted("https://localhost:8080", &["http://localhost:8080"]);
        // Same host, but http defaults to port 80 and https to 443.
        assert_untrusted("https://localhost", &["http://localhost"]);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn lookalike_hosts_are_untrusted() {
        for kas_url in [
            // The allowlisted origin as a string prefix of the attacker's host.
            "https://kas.example.com.evil.com",
            "https://kas.example.com.evil.com/kas",
            "https://kas.example.comevil.com",
            // The allowlisted host as a suffix of the attacker's host.
            "https://evilkas.example.com",
            "https://evil.kas.example.com",
            "https://evil.com/kas.example.com",
            "https://evil.com/https://kas.example.com",
            // A parent domain, and a trailing-dot variant, are different origins.
            "https://example.com",
            "https://kas.example.com.",
        ] {
            assert_untrusted(kas_url, &[KAS]);
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn userinfo_cannot_disguise_the_host() {
        // The host here is evil.com; everything before '@' is userinfo.
        assert_invalid_manifest_url("https://kas.example.com@evil.com", &[KAS]);
        assert_invalid_manifest_url("https://kas.example.com:443@evil.com/kas", &[KAS]);
        assert_invalid_manifest_url("https://kas.example.com%2Fkas@evil.com", &[KAS]);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn userinfo_is_rejected_even_on_an_allowlisted_origin() {
        assert_invalid_manifest_url("https://user@kas.example.com", &[KAS]);
        assert_invalid_manifest_url("https://user:pass@kas.example.com/kas", &[KAS]);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn backslash_and_control_characters_do_not_confuse_the_host() {
        // A backslash is a path separator in http(s) URLs, so the host is
        // kas.example.com and the rest is path, which is dropped.
        assert_eq!(
            resolve("https://kas.example.com\\@evil.com", &[KAS]).unwrap(),
            "https://kas.example.com/kas.AccessService/Rewrap"
        );
        // Here the host is evil.com.
        assert_untrusted("https://evil.com\\@kas.example.com", &[KAS]);
        // Tabs and newlines are stripped before parsing.
        assert_untrusted("https://kas.example.com\t.evil.com", &[KAS]);
        assert_untrusted("https://kas.example.com\n.evil.com", &[KAS]);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn dot_segments_cannot_escape_the_origin() {
        assert_eq!(
            resolve("https://kas.example.com/a/../../kas", &[KAS]).unwrap(),
            "https://kas.example.com/kas.AccessService/Rewrap"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn host_comparison_is_case_insensitive() {
        assert_eq!(
            resolve("HTTPS://KAS.Example.COM/kas", &[KAS]).unwrap(),
            "https://kas.example.com/kas.AccessService/Rewrap"
        );
        assert!(resolve("https://kas.example.com/kas", &["https://KAS.EXAMPLE.COM"]).is_ok());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn non_loopback_http_is_rejected() {
        assert_invalid_manifest_url("http://kas.example.com", &[KAS]);
        assert_invalid_manifest_url("http://192.168.1.10:8080", &[KAS]);
        assert_invalid_manifest_url("http://localhost.evil.com", &["http://localhost"]);
        assert_invalid_manifest_url("http://localhost.", &["http://localhost"]);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn non_loopback_http_cannot_be_allowlisted() {
        let result = resolve("http://kas.example.com", &["http://kas.example.com"]);
        assert!(
            matches!(result, Err(KasTrustError::InvalidAllowlistEntry { .. })),
            "got {result:?}"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn loopback_http_is_allowed_when_allowlisted() {
        for kas_url in [
            "http://localhost:8080/kas",
            "http://127.0.0.1:8080/kas",
            "http://[::1]:8080/kas",
        ] {
            let allowed = kas_url.trim_end_matches("/kas");
            assert_eq!(
                resolve(kas_url, &[allowed]).unwrap(),
                format!("{allowed}/kas.AccessService/Rewrap")
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn loopback_hosts_are_distinct_origins() {
        assert_untrusted("http://127.0.0.1:8080", &["http://localhost:8080"]);
        assert_untrusted("http://[::1]:8080", &["http://127.0.0.1:8080"]);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn loopback_is_not_trusted_unless_allowlisted() {
        assert_untrusted("http://localhost:8080/kas", &[KAS]);
        assert_untrusted("http://127.0.0.1:8080/kas", &[KAS]);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn alternate_ipv4_spellings_are_normalized() {
        // All of these are 127.0.0.1 once parsed.
        for kas_url in [
            "http://0x7f.0.0.1:8080",
            "http://2130706433:8080",
            "http://127.1:8080",
        ] {
            assert!(
                resolve(kas_url, &["http://127.0.0.1:8080"]).is_ok(),
                "{kas_url}"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn unsupported_schemes_are_rejected() {
        for kas_url in [
            "ftp://kas.example.com",
            "ws://kas.example.com",
            "wss://kas.example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/plain,kas.example.com",
        ] {
            assert_invalid_manifest_url(kas_url, &[KAS]);
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn unparseable_manifest_urls_are_rejected() {
        for kas_url in [
            "",
            "kas.example.com",
            "//kas.example.com",
            "/kas",
            "https://",
        ] {
            assert_invalid_manifest_url(kas_url, &[KAS]);
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn query_and_fragment_are_rejected() {
        assert_invalid_manifest_url("https://kas.example.com/kas?next=", &[KAS]);
        assert_invalid_manifest_url("https://kas.example.com/kas#", &[KAS]);
        assert_invalid_manifest_url("https://kas.example.com?", &[KAS]);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn empty_allowlist_rejects_everything() {
        assert_eq!(
            resolve("https://kas.example.com", &[]),
            Err(KasTrustError::EmptyAllowlist)
        );
        assert_eq!(
            resolve("http://localhost:8080", &[]),
            Err(KasTrustError::EmptyAllowlist)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn invalid_allowlist_entries_are_errors() {
        for entry in [
            "",
            "*",
            "kas.example.com",
            "https://",
            "ftp://kas.example.com",
            "https://user:pass@kas.example.com",
        ] {
            let result = resolve("https://kas.example.com", &[KAS, entry]);
            assert!(
                matches!(result, Err(KasTrustError::InvalidAllowlistEntry { .. })),
                "allowlist entry {entry:?} should be invalid, got {result:?}"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn empty_key_access_is_an_error() {
        let mut manifest = manifest_for(KAS);
        manifest.encryption_information.key_access.clear();
        assert_eq!(plan(&manifest, &[KAS]), Err(KasTrustError::NoKeyAccess));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn untrusted_key_access_objects_are_never_planned() {
        // One share held by an untrusted and a trusted KAS: only the trusted
        // object is planned.
        let manifest = with_key_access(&[("https://evil.com", None), (KAS, None)]);
        assert_eq!(plan(&manifest, &[KAS]).unwrap(), vec![vec![1]]);

        // Every object of the share untrusted: refused before any request.
        let manifest = with_key_access(&[("https://evil.com", None)]);
        assert!(matches!(
            plan(&manifest, &[KAS]),
            Err(KasTrustError::UntrustedKas { .. })
        ));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn each_split_needs_a_trusted_kas() {
        let other = "https://kas-b.example.com";
        let manifest =
            with_key_access(&[(KAS, Some("s1")), (other, Some("s2")), (KAS, Some("s2"))]);
        assert_eq!(
            plan(&manifest, &[KAS, other]).unwrap(),
            vec![vec![0], vec![1, 2]]
        );
        assert_eq!(plan(&manifest, &[KAS]).unwrap(), vec![vec![0], vec![2]]);
        // Split s1 is held only by KAS, which is not trusted here.
        assert_eq!(
            plan(&manifest, &[other]),
            Err(KasTrustError::UntrustedKas {
                origin: KAS.to_string()
            })
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn untrusted_error_names_the_parsed_origin() {
        assert_eq!(
            resolve("https://kas.example.com.evil.com/kas", &[KAS]),
            Err(KasTrustError::UntrustedKas {
                origin: "https://kas.example.com.evil.com".to_string()
            })
        );
        assert_eq!(
            resolve("https://kas.example.com:8443/kas", &[KAS]),
            Err(KasTrustError::UntrustedKas {
                origin: "https://kas.example.com:8443".to_string()
            })
        );
    }
}
