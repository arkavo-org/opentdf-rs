//! Session objects as TDF-CBOR, opened by one service's own KAS.
//!
//! A *session object* is the server-side state of one signed-in session
//! (arkavo-org/authnz-rs#204: the small token names its session, and the
//! session object holds what used to ride in the token). Here it is sealed
//! once per **audience**: the service that may read it. Each service runs a
//! simple KAS of its own, [`SessionKas`], holding one ML-KEM-1024 key.
//!
//! # What a sealed session object is
//!
//! - TDF-CBOR (draft-01), one `mlkem-wrapped` key access object to the
//!   audience's KAS key (ML-KEM-1024, FIPS 203), AES-256-GCM payload.
//! - Policy `dataAttributes`: exactly the audience's attribute value,
//!   `<audience attribute>/value/<audience>`
//!   (default [`DEFAULT_AUDIENCE_ATTRIBUTE`]).
//! - Policy `dissem`: the session's subject. `validTo`: the session's end.
//! - Payload: a JSON envelope `{v, aud, sub, sid, exp, data}` that repeats
//!   the bindings, so a session object copied under another session's id is
//!   refused after decryption too.
//!
//! # The decision ([`SessionKas::open`])
//!
//! The key is released, in process, only when all of these hold, in this
//! order (no key material is touched before the decision):
//!
//! 1. The token's signature is post-quantum: [`TokenSignature::MlDsa87`].
//!    The caller verifies the COSE_Sign1 against the issuer's key; this
//!    module refuses a token whose verified algorithm was anything else.
//! 2. The token's `iss` is the issuer this KAS trusts, and it has not
//!    expired.
//! 3. The token's `aud` names this KAS's audience.
//! 4. The policy's attributes pass the Access PDP ([`crate::pdp`]) with the
//!    entitlements the token's audiences grant (`read` on each audience
//!    value). The PDP knows only this KAS's audience value, so a policy that
//!    names any other attribute is denied.
//! 5. The policy's `dissem` is exactly the token's `sub`, and its `validTo`
//!    is in the future.
//! 6. The policy binding verifies under the unwrapped key, and after
//!    decryption the envelope's `aud`, `sub`, `sid` and `exp` match the
//!    token and the policy.
//!
//! The KAS private key can stay in an HSM or a cloud KMS
//! ([`SessionKas::with_decapsulate`]), or in process for an offline KAS
//! ([`SessionKas::new`]).

use crate::pdp::{AccessPdp, Action, Attribute, AttributeRule, Entitlements, PdpOptions, Value};
use crate::policy::{AttributePolicy, DataAttribute, Policy};
use crate::tdf_cbor::TdfCbor;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use opentdf_crypto::{MlKemLevel, mlkem_public_key_from_pem};
use opentdf_kas::policy_binding::verify_standard_policy_binding;
use opentdf_kas::{KasMlKemKeypair, KasServerError, mlkem_unwrap, mlkem_unwrap_with_decapsulate};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// The attribute definition whose values name audiences.
pub const DEFAULT_AUDIENCE_ATTRIBUTE: &str = "https://arkavo.net/attr/audience";

/// The action an audience entitlement grants on its session objects.
pub const READ_ACTION: &str = "read";

/// The envelope version this module writes and reads.
pub const ENVELOPE_VERSION: u8 = 1;

/// The `mlkem-wrapped` key access type.
const MLKEM_WRAPPED: &str = "mlkem-wrapped";

/// The algorithm of a verified token's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSignature {
    /// ML-DSA-87 (FIPS 204), the only one a session KAS accepts.
    MlDsa87,
    /// ES256. Refused: not post-quantum.
    Es256,
    /// Any other algorithm. Refused.
    Other,
}

/// The claims of an identity token whose signature the caller has already
/// verified against the issuer's published key.
///
/// Build this only from a token that verified. `alg` is the algorithm the
/// signature was verified with, not the one the header claims.
#[derive(Debug, Clone)]
pub struct VerifiedToken {
    pub alg: TokenSignature,
    pub iss: String,
    pub sub: String,
    /// Every audience the token names.
    pub aud: Vec<String>,
    /// The session object the token names.
    pub sid: String,
    pub exp: i64,
}

/// An opened session object.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionObject {
    pub sid: String,
    pub sub: String,
    pub exp: i64,
    pub data: serde_json::Value,
}

/// Why a session object was not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// The token was not signed with ML-DSA-87.
    NotPostQuantum,
    Issuer,
    TokenExpired,
    /// The token does not name this KAS's audience.
    Audience,
    /// The policy names an attribute this KAS does not grant.
    Attributes,
    /// The policy's `dissem` or the envelope's `sub` is not the token's.
    Subject,
    /// The envelope's `sid` is not the token's.
    Session,
    /// The policy's `validTo` or the envelope's `exp` has passed, or they
    /// disagree.
    SessionExpired,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionKasError {
    #[error("denied: {0:?}")]
    Denied(Denied),
    #[error("malformed session object: {0}")]
    Malformed(String),
    #[error("configuration: {0}")]
    Config(String),
    #[error("crypto: {0}")]
    Crypto(String),
}

impl From<KasServerError> for SessionKasError {
    fn from(e: KasServerError) -> Self {
        Self::Crypto(e.to_string())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    v: u8,
    aud: String,
    sub: String,
    sid: String,
    exp: i64,
    data: serde_json::Value,
}

/// `<attribute>/value/<audience>`, lowercase, checked as a value FQN.
fn audience_value_fqn(attribute: &str, audience: &str) -> Result<String, SessionKasError> {
    let attribute = attribute.trim_end_matches('/').to_ascii_lowercase();
    let audience = audience.to_ascii_lowercase();
    if audience.is_empty() || audience.contains('/') {
        return Err(SessionKasError::Config(format!(
            "audience {audience:?} is not a single attribute value"
        )));
    }
    let fqn = format!("{attribute}/value/{audience}");
    DataAttribute::new(fqn.clone())
        .map_err(|e| SessionKasError::Config(format!("audience attribute {fqn}: {e}")))?;
    Ok(fqn)
}

fn require_mlkem1024(public_key_pem: &str) -> Result<(), SessionKasError> {
    let (level, _) = mlkem_public_key_from_pem(public_key_pem)
        .map_err(|e| SessionKasError::Config(format!("KAS key is not ML-KEM: {e}")))?;
    if level != MlKemLevel::Kem1024 {
        return Err(SessionKasError::Config(format!(
            "KAS key must be ML-KEM-1024 (got {level:?})"
        )));
    }
    Ok(())
}

/// Seals session objects for one audience. Holds only the audience KAS's
/// public key.
#[derive(Debug, Clone)]
pub struct SessionSealer {
    audience: String,
    audience_value_fqn: String,
    kas_url: String,
    kid: String,
    public_key_pem: String,
}

impl SessionSealer {
    /// A sealer for `audience`'s KAS at `kas_url`, key `kid`. The key must be
    /// ML-KEM-1024.
    pub fn new(
        audience: &str,
        audience_attribute: &str,
        kas_url: &str,
        kid: &str,
        public_key_pem: &str,
    ) -> Result<Self, SessionKasError> {
        if kid.is_empty() {
            return Err(SessionKasError::Config("kid is required".into()));
        }
        require_mlkem1024(public_key_pem)?;
        Ok(Self {
            audience: audience.to_ascii_lowercase(),
            audience_value_fqn: audience_value_fqn(audience_attribute, audience)?,
            kas_url: kas_url.to_string(),
            kid: kid.to_string(),
            public_key_pem: public_key_pem.to_string(),
        })
    }

    /// Seal `data` as the session object `sid` of `sub`, readable by this
    /// sealer's audience until `exp` (Unix seconds).
    pub fn seal(
        &self,
        sub: &str,
        sid: &str,
        exp: i64,
        data: &serde_json::Value,
    ) -> Result<Vec<u8>, SessionKasError> {
        if sub.is_empty() || sid.is_empty() {
            return Err(SessionKasError::Malformed(
                "sub and sid are required".into(),
            ));
        }
        let valid_to = OffsetDateTime::from_unix_timestamp(exp)
            .map_err(|e| SessionKasError::Malformed(format!("exp: {e}")))?;
        let attribute = DataAttribute::new(self.audience_value_fqn.clone())
            .map_err(|e| SessionKasError::Config(e.to_string()))?;
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![AttributePolicy::DataAttribute(attribute)],
            vec![sub.to_string()],
        )
        .with_time_window(None, Some(valid_to));
        let plaintext = serde_json::to_vec(&Envelope {
            v: ENVELOPE_VERSION,
            aud: self.audience.clone(),
            sub: sub.to_string(),
            sid: sid.to_string(),
            exp,
            data: data.clone(),
        })
        .map_err(|e| SessionKasError::Malformed(e.to_string()))?;
        TdfCbor::encrypt(&plaintext)
            .kas_url(&self.kas_url)
            .kas_public_key(&self.public_key_pem)
            .kas_key_id(&self.kid)
            .policy(policy)
            .mime_type("application/json")
            .build()
            .and_then(|doc| doc.to_bytes())
            .map_err(|e| SessionKasError::Crypto(e.to_string()))
    }
}

/// A caller-supplied ML-KEM-1024 decapsulation (an HSM or a KMS key): takes
/// the ML-KEM ciphertext, returns the 32-byte shared secret.
pub type Decapsulate =
    Arc<dyn Fn(&[u8]) -> Result<Zeroizing<Vec<u8>>, KasServerError> + Send + Sync>;

enum KeySource {
    InProcess(Box<KasMlKemKeypair>),
    External(Decapsulate),
}

/// One service's KAS for its own session objects.
pub struct SessionKas {
    audience: String,
    audience_value_fqn: String,
    issuer: String,
    kid: String,
    key: KeySource,
    pdp: AccessPdp,
}

impl std::fmt::Debug for SessionKas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKas")
            .field("audience", &self.audience)
            .field("issuer", &self.issuer)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl SessionKas {
    /// A KAS for `audience` with an in-process ML-KEM-1024 key, trusting
    /// tokens from `issuer`.
    pub fn new(
        audience: &str,
        audience_attribute: &str,
        issuer: &str,
        kid: &str,
        keypair: KasMlKemKeypair,
    ) -> Result<Self, SessionKasError> {
        if keypair.level() != MlKemLevel::Kem1024 {
            return Err(SessionKasError::Config(
                "KAS key must be ML-KEM-1024".into(),
            ));
        }
        Self::build(
            audience,
            audience_attribute,
            issuer,
            kid,
            KeySource::InProcess(Box::new(keypair)),
        )
    }

    /// A KAS whose ML-KEM-1024 private key stays behind `decapsulate`.
    pub fn with_decapsulate(
        audience: &str,
        audience_attribute: &str,
        issuer: &str,
        kid: &str,
        decapsulate: Decapsulate,
    ) -> Result<Self, SessionKasError> {
        Self::build(
            audience,
            audience_attribute,
            issuer,
            kid,
            KeySource::External(decapsulate),
        )
    }

    fn build(
        audience: &str,
        audience_attribute: &str,
        issuer: &str,
        kid: &str,
        key: KeySource,
    ) -> Result<Self, SessionKasError> {
        if issuer.is_empty() || kid.is_empty() {
            return Err(SessionKasError::Config(
                "issuer and kid are required".into(),
            ));
        }
        let audience = audience.to_ascii_lowercase();
        let audience_value_fqn = audience_value_fqn(audience_attribute, &audience)?;
        let pdp = AccessPdp::new(
            vec![Attribute {
                fqn: audience_attribute
                    .trim_end_matches('/')
                    .to_ascii_lowercase(),
                rule: AttributeRule::AllOf,
                values: vec![Value {
                    fqn: audience_value_fqn.clone(),
                    value: audience.clone(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            PdpOptions::default(),
        )
        .map_err(|e| SessionKasError::Config(e.to_string()))?;
        Ok(Self {
            audience,
            audience_value_fqn,
            issuer: issuer.to_string(),
            kid: kid.to_string(),
            key,
            pdp,
        })
    }

    /// The audience this KAS serves.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The public key PEM, when the key is in process.
    pub fn public_key_pem(&self) -> Option<&str> {
        match &self.key {
            KeySource::InProcess(k) => Some(k.public_key_pem()),
            KeySource::External(_) => None,
        }
    }

    /// Decide on `token`, then open `session_object`. `now` is Unix seconds.
    pub fn open(
        &self,
        session_object: &[u8],
        token: &VerifiedToken,
        now: i64,
    ) -> Result<SessionObject, SessionKasError> {
        let deny = |d| Err(SessionKasError::Denied(d));

        // 1-3: the token.
        if token.alg != TokenSignature::MlDsa87 {
            return deny(Denied::NotPostQuantum);
        }
        if token.iss != self.issuer {
            return deny(Denied::Issuer);
        }
        if token.exp <= now {
            return deny(Denied::TokenExpired);
        }
        if !token
            .aud
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&self.audience))
        {
            return deny(Denied::Audience);
        }

        // The container.
        let doc = TdfCbor::from_bytes(session_object)
            .map_err(|e| SessionKasError::Malformed(e.to_string()))?;
        let info = &doc.manifest.encryption_information;
        let [key_access] = info.key_access.as_slice() else {
            return Err(SessionKasError::Malformed(
                "exactly one key access object is required".into(),
            ));
        };
        if key_access.access_type != MLKEM_WRAPPED {
            return Err(SessionKasError::Malformed(format!(
                "key access type {:?} is not {MLKEM_WRAPPED}",
                key_access.access_type
            )));
        }
        if key_access.kid.as_deref() != Some(self.kid.as_str()) {
            return Err(SessionKasError::Malformed(
                "key access names another key".into(),
            ));
        }
        let policy_json = BASE64
            .decode(&info.policy)
            .map_err(|e| SessionKasError::Malformed(format!("policy: {e}")))?;
        let policy: Policy = serde_json::from_slice(&policy_json)
            .map_err(|e| SessionKasError::Malformed(format!("policy: {e}")))?;

        // 4: the attributes, through the Access PDP.
        let mut resource = Vec::with_capacity(policy.body.attributes.len());
        for a in &policy.body.attributes {
            match a {
                AttributePolicy::DataAttribute(d) => resource.push(d.fqn().to_string()),
                _ => return deny(Denied::Attributes),
            }
        }
        if !resource
            .iter()
            .any(|f| f.eq_ignore_ascii_case(&self.audience_value_fqn))
        {
            return deny(Denied::Attributes);
        }
        let mut entitlements = Entitlements::new();
        for aud in &token.aud {
            if let Ok(fqn) = audience_value_fqn(&self.audience_attribute(), aud) {
                entitlements.insert(fqn, vec![READ_ACTION.to_string()]);
            }
        }
        let decision = self
            .pdp
            .check(&entitlements, &Action::new(READ_ACTION), &resource)
            .map_err(|_| SessionKasError::Denied(Denied::Attributes))?;
        if !decision.is_allow() {
            return deny(Denied::Attributes);
        }

        // 5: subject and lifetime.
        if policy.body.dissem.as_slice() != [token.sub.clone()] {
            return deny(Denied::Subject);
        }
        let Some(valid_to) = policy.valid_to.map(OffsetDateTime::unix_timestamp) else {
            return deny(Denied::SessionExpired);
        };
        if valid_to <= now {
            return deny(Denied::SessionExpired);
        }

        // 6: key release, binding, decryption and the envelope.
        let wrapped = BASE64
            .decode(&key_access.wrapped_key)
            .map_err(|e| SessionKasError::Malformed(format!("wrappedKey: {e}")))?;
        let dek = match &self.key {
            KeySource::InProcess(k) => mlkem_unwrap(&wrapped, k)?,
            KeySource::External(f) => {
                mlkem_unwrap_with_decapsulate(&wrapped, MlKemLevel::Kem1024, |ct| f(ct))?
            }
        };
        verify_standard_policy_binding(&dek, &info.policy, &key_access.policy_binding.hash)?;
        let plaintext = Zeroizing::new(
            doc.decrypt_with_key(&dek)
                .map_err(|e| SessionKasError::Crypto(e.to_string()))?,
        );
        let envelope: Envelope = serde_json::from_slice(&plaintext)
            .map_err(|e| SessionKasError::Malformed(format!("envelope: {e}")))?;
        if envelope.v != ENVELOPE_VERSION {
            return Err(SessionKasError::Malformed(format!(
                "envelope version {}",
                envelope.v
            )));
        }
        if !envelope.aud.eq_ignore_ascii_case(&self.audience) {
            return deny(Denied::Audience);
        }
        if envelope.sub != token.sub {
            return deny(Denied::Subject);
        }
        if envelope.sid != token.sid {
            return deny(Denied::Session);
        }
        if envelope.exp != valid_to {
            return deny(Denied::SessionExpired);
        }
        Ok(SessionObject {
            sid: envelope.sid,
            sub: envelope.sub,
            exp: envelope.exp,
            data: envelope.data,
        })
    }

    fn audience_attribute(&self) -> String {
        self.audience_value_fqn
            .rsplit_once("/value/")
            .map(|(attr, _)| attr.to_string())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentdf_crypto::MlKemWrapper;

    const ISS: &str = "https://identity.arkavo.net";
    const AUD: &str = "media.arkavo.net";
    const SUB: &str = "0f0c2b1e-5a8d-4c55-9a51-3e1c9f0d2a7b";
    const SID: &str = "6b1f0d2e-8c43-8e8a-b1a2-5f3c0e9d7a11";
    const KID: &str = "s1";
    const NOW: i64 = 1_800_000_000;

    fn kas_and_sealer() -> (SessionKas, SessionSealer) {
        let keypair = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        let sealer = SessionSealer::new(
            AUD,
            DEFAULT_AUDIENCE_ATTRIBUTE,
            "https://media.arkavo.net/kas",
            KID,
            keypair.public_key_pem(),
        )
        .unwrap();
        let kas = SessionKas::new(AUD, DEFAULT_AUDIENCE_ATTRIBUTE, ISS, KID, keypair).unwrap();
        (kas, sealer)
    }

    fn token() -> VerifiedToken {
        VerifiedToken {
            alg: TokenSignature::MlDsa87,
            iss: ISS.into(),
            sub: SUB.into(),
            aud: vec![AUD.into()],
            sid: SID.into(),
            exp: NOW + 900,
        }
    }

    fn data() -> serde_json::Value {
        serde_json::json!({ "device_key": "AQID", "generation": 3 })
    }

    fn denied(r: Result<SessionObject, SessionKasError>) -> Denied {
        match r {
            Err(SessionKasError::Denied(d)) => d,
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    #[test]
    fn round_trips_for_its_audience() {
        let (kas, sealer) = kas_and_sealer();
        let sealed = sealer.seal(SUB, SID, NOW + 86_400, &data()).unwrap();
        let opened = kas.open(&sealed, &token(), NOW).unwrap();
        assert_eq!(opened.sid, SID);
        assert_eq!(opened.sub, SUB);
        assert_eq!(opened.exp, NOW + 86_400);
        assert_eq!(opened.data, data());
    }

    #[test]
    fn policy_names_only_the_audience_and_the_subject() {
        let (_, sealer) = kas_and_sealer();
        let sealed = sealer.seal(SUB, SID, NOW + 60, &data()).unwrap();
        let doc = TdfCbor::from_bytes(&sealed).unwrap();
        let info = &doc.manifest.encryption_information;
        assert_eq!(info.key_access[0].access_type, MLKEM_WRAPPED);
        let policy: serde_json::Value =
            serde_json::from_slice(&BASE64.decode(&info.policy).unwrap()).unwrap();
        assert_eq!(
            policy["body"]["dataAttributes"][0]["attribute"],
            "https://arkavo.net/attr/audience/value/media.arkavo.net"
        );
        assert_eq!(policy["body"]["dissem"], serde_json::json!([SUB]));
    }

    #[test]
    fn refuses_a_classical_token() {
        let (kas, sealer) = kas_and_sealer();
        let sealed = sealer.seal(SUB, SID, NOW + 60, &data()).unwrap();
        let mut t = token();
        t.alg = TokenSignature::Es256;
        assert_eq!(denied(kas.open(&sealed, &t, NOW)), Denied::NotPostQuantum);
    }

    #[test]
    fn refuses_another_issuer_an_expired_token_and_another_audience() {
        let (kas, sealer) = kas_and_sealer();
        let sealed = sealer.seal(SUB, SID, NOW + 60, &data()).unwrap();

        let mut t = token();
        t.iss = "https://evil.example".into();
        assert_eq!(denied(kas.open(&sealed, &t, NOW)), Denied::Issuer);

        let mut t = token();
        t.exp = NOW;
        assert_eq!(denied(kas.open(&sealed, &t, NOW)), Denied::TokenExpired);

        let mut t = token();
        t.aud = vec!["arks.arkavo.net".into()];
        assert_eq!(denied(kas.open(&sealed, &t, NOW)), Denied::Audience);
    }

    #[test]
    fn refuses_a_session_object_sealed_for_another_audience() {
        let keypair = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        // Same key, other audience: only the attribute differs.
        let other = SessionSealer::new(
            "arks.arkavo.net",
            DEFAULT_AUDIENCE_ATTRIBUTE,
            "https://media.arkavo.net/kas",
            KID,
            keypair.public_key_pem(),
        )
        .unwrap();
        let kas = SessionKas::new(AUD, DEFAULT_AUDIENCE_ATTRIBUTE, ISS, KID, keypair).unwrap();
        let sealed = other.seal(SUB, SID, NOW + 60, &data()).unwrap();
        let mut t = token();
        t.aud = vec![AUD.into(), "arks.arkavo.net".into()];
        assert_eq!(denied(kas.open(&sealed, &t, NOW)), Denied::Attributes);
    }

    #[test]
    fn refuses_another_subject_or_session() {
        let (kas, sealer) = kas_and_sealer();
        let sealed = sealer.seal(SUB, SID, NOW + 60, &data()).unwrap();

        let mut t = token();
        t.sub = "11111111-1111-4111-8111-111111111111".into();
        assert_eq!(denied(kas.open(&sealed, &t, NOW)), Denied::Subject);

        let mut t = token();
        t.sid = "22222222-2222-8222-8222-222222222222".into();
        assert_eq!(denied(kas.open(&sealed, &t, NOW)), Denied::Session);
    }

    #[test]
    fn refuses_an_ended_session() {
        let (kas, sealer) = kas_and_sealer();
        let sealed = sealer.seal(SUB, SID, NOW + 60, &data()).unwrap();
        let mut t = token();
        t.exp = NOW + 10_000;
        assert_eq!(
            denied(kas.open(&sealed, &t, NOW + 60)),
            Denied::SessionExpired
        );
    }

    #[test]
    fn refuses_a_policy_changed_after_sealing() {
        let (kas, sealer) = kas_and_sealer();
        let sealed = sealer.seal(SUB, SID, NOW + 60, &data()).unwrap();
        let mut doc = TdfCbor::from_bytes(&sealed).unwrap();
        // Extend the session's end: the policy binding no longer verifies.
        let info = &mut doc.manifest.encryption_information;
        let mut policy: Policy =
            serde_json::from_slice(&BASE64.decode(&info.policy).unwrap()).unwrap();
        policy.valid_to = Some(OffsetDateTime::from_unix_timestamp(NOW + 999_999).unwrap());
        info.policy = BASE64.encode(serde_json::to_vec(&policy).unwrap());
        let tampered = doc.to_bytes().unwrap();
        assert!(matches!(
            kas.open(&tampered, &token(), NOW),
            Err(SessionKasError::Crypto(_))
        ));
    }

    #[test]
    fn opens_with_an_external_decapsulate() {
        let (public, private) = MlKemWrapper::new(MlKemLevel::Kem1024)
            .generate_keypair()
            .unwrap();
        let pem = opentdf_crypto::mlkem_public_key_to_pem(MlKemLevel::Kem1024, &public).unwrap();
        let sealer =
            SessionSealer::new(AUD, DEFAULT_AUDIENCE_ATTRIBUTE, "https://kas", KID, &pem).unwrap();
        let private = Arc::new(private);
        let kas = SessionKas::with_decapsulate(
            AUD,
            DEFAULT_AUDIENCE_ATTRIBUTE,
            ISS,
            KID,
            Arc::new(move |ct: &[u8]| {
                MlKemWrapper::new(MlKemLevel::Kem1024)
                    .decapsulate(ct, &private)
                    .map_err(|e| KasServerError::InvalidPrivateKey(e.to_string()))
            }),
        )
        .unwrap();
        let sealed = sealer.seal(SUB, SID, NOW + 60, &data()).unwrap();
        assert_eq!(kas.open(&sealed, &token(), NOW).unwrap().data, data());
        assert!(kas.public_key_pem().is_none());
    }

    #[test]
    fn sealer_refuses_an_ml_kem_768_key() {
        let keypair = KasMlKemKeypair::generate(MlKemLevel::Kem768).unwrap();
        let err = SessionSealer::new(
            AUD,
            DEFAULT_AUDIENCE_ATTRIBUTE,
            "https://kas",
            KID,
            keypair.public_key_pem(),
        )
        .unwrap_err();
        assert!(matches!(err, SessionKasError::Config(_)));
        assert!(SessionKas::new(AUD, DEFAULT_AUDIENCE_ATTRIBUTE, ISS, KID, keypair).is_err());
    }
}
