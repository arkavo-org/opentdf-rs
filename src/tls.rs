//! HTTP client set-up for KAS and platform calls.
//!
//! With the `rustls-tls-pq` feature (the default) every client this crate builds
//! uses rustls on aws-lc-rs and offers ML-KEM-1024 first (CNSA 2.0), then the
//! X25519MLKEM768 hybrid, then classical groups so a KAS that has not moved yet
//! still answers. With any other TLS feature, [`http_client_builder`] is plain
//! [`reqwest::Client::builder`] and the chosen feature decides.
//!
//! An application that governs TLS itself (for example with `crypto-profile`)
//! keeps using [`crate::kas::KasClient::with_http_client_builder`] with its own
//! `use_preconfigured_tls(..)`.

/// Key-exchange groups offered under `rustls-tls-pq`, most preferred first.
///
/// rustls sends a key share for the first group only, so a server without
/// ML-KEM-1024 costs one extra round trip (a HelloRetryRequest) before it picks
/// a later group.
#[cfg(feature = "rustls-tls-pq")]
pub const KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
    rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    rustls::crypto::aws_lc_rs::kx_group::X25519,
    rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
];

/// The aws-lc-rs provider with [`KX_GROUPS`].
#[cfg(feature = "rustls-tls-pq")]
pub fn pq_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

/// A client config with [`pq_provider`], TLS 1.2 and 1.3 and the webpki roots.
#[cfg(feature = "rustls-tls-pq")]
pub fn pq_client_config() -> rustls::ClientConfig {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(pq_provider()))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// The builder every client in this crate starts from: under `rustls-tls-pq`,
/// one carrying [`pq_client_config`].
///
/// Under `rustls-tls-pq` the TLS config is preconfigured, so reqwest ignores
/// TLS settings applied to this builder afterwards (`add_root_certificate`,
/// `danger_accept_invalid_certs`, `min_tls_version`, ...). To use custom roots,
/// build a `rustls::ClientConfig` from [`pq_provider`] and pass it to
/// `use_preconfigured_tls` yourself.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    #[cfg(feature = "rustls-tls-pq")]
    {
        reqwest::Client::builder().use_preconfigured_tls(pq_client_config())
    }
    #[cfg(not(feature = "rustls-tls-pq"))]
    {
        reqwest::Client::builder()
    }
}

/// [`http_client_builder`] built with no other settings.
pub fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    http_client_builder().build()
}

#[cfg(all(test, feature = "rustls-tls-pq"))]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn mlkem1024_leads_and_classical_stays_last() {
        let names: Vec<NamedGroup> = pq_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names[0], NamedGroup::MLKEM1024);
        assert_eq!(names[1], NamedGroup::X25519MLKEM768);
        assert!(
            names[2..]
                .iter()
                .all(|n| !matches!(n, NamedGroup::MLKEM1024 | NamedGroup::X25519MLKEM768))
        );
    }

    #[test]
    fn the_default_builder_builds() {
        http_client().expect("client builds without a process-default provider");
    }
}
