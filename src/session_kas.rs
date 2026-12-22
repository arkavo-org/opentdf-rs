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
//! - One signed assertion, [`TTL_ASSERTION_ID`]: the issuer's ML-DSA-87
//!   (FIPS 204) signature over `{iss, sid, gen, iat, ttl, ended}`, the policy
//!   and the payload's root signature, as a JWS with `alg` `ML-DSA-87`. Its
//!   `iat + ttl` is the session's end, at most [`MAX_TTL_SECONDS`] after
//!   `iat`. A store that publishes the object (an Iroh node) keeps it for
//!   that TTL and no longer: [`session_ttl`]. `gen` is the session's
//!   generation (+1 on every renewal), so an older object can't be served
//!   in place of the current one, and `ended` marks the signed end of a
//!   session ([`SessionSealer::seal_end`]), which a store keeps until the TTL
//!   so a replayed older object can't bring the session back.
//! - Payload: a JSON envelope `{v, aud, sub, sid, gen, cnf, exp, row}` that
//!   repeats the bindings, so a session object copied under another
//!   session's id is refused after decryption too. `cnf` is the thumbprint of
//!   the session's device key: the request must prove possession of it.
//!   `row` is the session row and nothing else ([`SessionRow`]): no
//!   entitlements, memberships or other account facts, which stay live at
//!   identity (owner decision, 2026-12-21).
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
//! 3. The token's `aud` is exactly this KAS's audience (one audience only,
//!    so a token one service received can't be replayed to another), and
//!    it names a device key the caller has verified this request's proof of
//!    possession with.
//! 4. The TTL assertion verifies under the issuer's ML-DSA-87 key, names the
//!    token's session and generation, has not ended or run out, was not
//!    issued in the future, and is no longer than [`MAX_TTL_SECONDS`].
//! 5. The policy's attributes pass the Access PDP ([`crate::pdp`]) with the
//!    entitlements the token's audiences grant (`read` on each audience
//!    value). The PDP knows only this KAS's audience value, so a policy that
//!    names any other attribute is denied.
//! 6. The policy's `dissem` is exactly the token's `sub`, and its `validTo`
//!    is the assertion's end.
//! 7. The policy binding verifies under the unwrapped key, and after
//!    decryption the envelope's `aud`, `sub`, `sid`, `gen`, `cnf` and `exp`
//!    match the token and the policy.
//!
//! The KAS private key can stay in an HSM or a cloud KMS
//! ([`SessionKas::with_decapsulate`]), or in process for an offline KAS
//! ([`SessionKas::new`]). The issuer's signing key can stay in a KMS too:
//! implement [`SessionSigner`].

use crate::pdp::{AccessPdp, Action, Attribute, AttributeRule, Entitlements, PdpOptions, Value};
use crate::policy::{AttributePolicy, DataAttribute, Policy};
use crate::tdf_cbor::TdfCbor;
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as B64URL};
use opentdf_crypto::{MlKemLevel, mlkem_public_key_from_pem};
use opentdf_kas::policy_binding::verify_standard_policy_binding;
use opentdf_kas::{KasMlKemKeypair, KasServerError, mlkem_unwrap, mlkem_unwrap_with_decapsulate};
use opentdf_protocol::{Assertion, AssertionBinding, AssertionStatement};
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

/// The `id` of the signed TTL assertion.
pub const TTL_ASSERTION_ID: &str = "session-ttl";

/// The JWS `alg` of the TTL assertion's binding.
pub const TTL_ASSERTION_ALG: &str = "ML-DSA-87";

/// Domain separator inside the TTL assertion's signed payload.
const TTL_ASSERTION_CONTEXT: &str = "arkavo-session-ttl-v1";

/// The longest TTL a session object may carry: a session's maximum life
/// (authnz-rs `SESSION_MAX_SECONDS`).
pub const MAX_TTL_SECONDS: u64 = 86_400;

/// How far in the future a TTL assertion's `iat` may be.
pub const CLOCK_SKEW_SECONDS: i64 = 60;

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
    /// The token's audiences. A session KAS accepts exactly one: its own.
    pub aud: Vec<String>,
    /// The session object the token names.
    pub sid: String,
    /// The session generation the token was minted for.
    pub generation: u64,
    /// The thumbprint of the token's signed `cnf` key, with which the caller
    /// has verified a fresh proof of possession on this request (a DPoP
    /// proof over the method, the URL, the token's hash and a nonce, its
    /// `jti` not seen before). Empty means no proof: refused.
    pub cnf: Vec<u8>,
    pub exp: i64,
}

/// An opened session object.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionObject {
    pub sid: String,
    pub sub: String,
    pub generation: u64,
    pub exp: i64,
    pub row: SessionRow,
}

/// What a session object carries: the session row identity keeps for a
/// signed-in session (authnz-rs `db/session.rs`), less what only identity
/// needs. The account (`sub`), the session id, its generation and the device
/// key's thumbprint (`cnf`) sit beside it in the envelope.
///
/// It holds no account facts (entitlements, memberships, account state): a
/// service reads those live from the platform, so they are never as old as
/// the session. The renewal credential's hash stays at identity, and so does
/// the device's public key: a request proves possession of it against the
/// token's `cnf`, and the envelope's `cnf` must name the same key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRow {
    /// When the passkey assertion that opened the session happened (Unix
    /// seconds).
    pub assertion_at: i64,
    /// When the session was last renewed (Unix seconds).
    pub last_renewed_at: i64,
    /// The session's verified Declared Age Range, as identity's ML-KEM-1024
    /// TDF-CBOR sealed for the platform, base64. Opaque here: no service
    /// KAS can open it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_range_tdf: Option<String>,
}

/// What a session object's verified TTL assertion says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTtl {
    /// The session the object belongs to.
    pub sid: String,
    /// Its generation.
    pub generation: u64,
    /// When the session object was sealed (Unix seconds).
    pub iat: i64,
    /// How long it lives, in seconds.
    pub ttl: u64,
    /// Whether this object is the signed end of the session.
    pub ended: bool,
}

impl SessionTtl {
    /// `iat + ttl`, the session's end.
    pub fn expires_at(&self) -> i64 {
        self.iat
            .saturating_add(i64::try_from(self.ttl).unwrap_or(i64::MAX))
    }

    /// Seconds left at `now`; zero once run out.
    pub fn remaining(&self, now: i64) -> u64 {
        u64::try_from(self.expires_at().saturating_sub(now)).unwrap_or(0)
    }
}

/// Why a session object was not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// The token was not signed with ML-DSA-87.
    NotPostQuantum,
    Issuer,
    TokenExpired,
    /// The token does not name exactly this KAS's audience.
    Audience,
    /// The token names no device key, or not the session's.
    ProofOfPossession,
    /// The object is another generation of the session than the token's.
    Generation,
    /// The object is the signed end of the session.
    SessionEnded,
    /// The TTL assertion is missing, does not verify, or does not match this
    /// object.
    Assertion,
    /// The policy names an attribute this KAS does not grant.
    Attributes,
    /// The policy's `dissem` or the envelope's `sub` is not the token's.
    Subject,
    /// The assertion's or the envelope's `sid` is not the token's.
    Session,
    /// The session's TTL has run out, is too long or starts in the future,
    /// or the policy, assertion and envelope disagree on its end.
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

/// Signs TTL assertions as the issuer, with ML-DSA-87. Implement it over a
/// KMS key to keep the issuer's private key out of process.
pub trait SessionSigner: Send + Sync {
    /// The issuer (`iss`) the signatures speak for.
    fn issuer(&self) -> &str;
    /// An ML-DSA-87 signature (4,627 bytes, empty context) over `message`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SessionKasError>;
}

/// An in-process ML-DSA-87 issuer key.
pub struct MlDsa87Signer {
    issuer: String,
    key: PqdsaKeyPair,
}

impl std::fmt::Debug for MlDsa87Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa87Signer")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl MlDsa87Signer {
    /// A new random key.
    pub fn generate(issuer: &str) -> Result<Self, SessionKasError> {
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .map_err(|_| SessionKasError::Crypto("ML-DSA-87 key generation failed".into()))?;
        Ok(Self {
            issuer: issuer.to_string(),
            key,
        })
    }

    /// A key from PKCS#8 DER.
    pub fn from_pkcs8(issuer: &str, der: &[u8]) -> Result<Self, SessionKasError> {
        let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, der)
            .map_err(|_| SessionKasError::Config("not an ML-DSA-87 PKCS#8 key".into()))?;
        Ok(Self {
            issuer: issuer.to_string(),
            key,
        })
    }

    /// The verifier for this key.
    pub fn verifier(&self) -> MlDsa87Verifier {
        MlDsa87Verifier {
            issuer: self.issuer.clone(),
            public_key: self.key.public_key().as_ref().to_vec(),
        }
    }
}

impl SessionSigner for MlDsa87Signer {
    fn issuer(&self) -> &str {
        &self.issuer
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SessionKasError> {
        let mut signature = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let n = self
            .key
            .sign(message, &mut signature)
            .map_err(|_| SessionKasError::Crypto("ML-DSA-87 signing failed".into()))?;
        signature.truncate(n);
        Ok(signature)
    }
}

/// The issuer's ML-DSA-87 public key, for checking TTL assertions.
#[derive(Debug, Clone)]
pub struct MlDsa87Verifier {
    issuer: String,
    public_key: Vec<u8>,
}

impl MlDsa87Verifier {
    /// `public_key` is the raw 2,592-byte ML-DSA-87 public key.
    pub fn new(issuer: &str, public_key: &[u8]) -> Result<Self, SessionKasError> {
        if issuer.is_empty() {
            return Err(SessionKasError::Config("issuer is required".into()));
        }
        if public_key.len() != 2592 {
            return Err(SessionKasError::Config(format!(
                "an ML-DSA-87 public key is 2592 bytes, not {}",
                public_key.len()
            )));
        }
        Ok(Self {
            issuer: issuer.to_string(),
            public_key: public_key.to_vec(),
        })
    }

    /// The issuer this key speaks for.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ML_DSA_87, &self.public_key)
            .verify(message, signature)
            .is_ok()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    v: u8,
    aud: String,
    sub: String,
    sid: String,
    #[serde(rename = "gen")]
    generation: u64,
    /// The device key's thumbprint, base64url.
    cnf: String,
    exp: i64,
    /// The session row; none in a signed end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    row: Option<SessionRow>,
}

/// The TTL assertion's statement value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct TtlStatement {
    iss: String,
    sid: String,
    #[serde(rename = "gen")]
    generation: u64,
    iat: i64,
    ttl: u64,
    ended: bool,
}

/// What the TTL assertion's JWS signs. It names the TDF's policy and its
/// payload's root signature, so the assertion can't be moved to another
/// session object.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct TtlSigned {
    ctx: String,
    statement: TtlStatement,
    policy: String,
    #[serde(rename = "rootSignature")]
    root_signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JwsHeader {
    alg: String,
}

fn ttl_assertion(
    signer: &dyn SessionSigner,
    statement: TtlStatement,
    policy_b64: &str,
    root_signature: &str,
) -> Result<Assertion, SessionKasError> {
    let header = serde_json::to_vec(&JwsHeader {
        alg: TTL_ASSERTION_ALG.into(),
    })
    .map_err(|e| SessionKasError::Malformed(e.to_string()))?;
    let payload = serde_json::to_vec(&TtlSigned {
        ctx: TTL_ASSERTION_CONTEXT.into(),
        statement: statement.clone(),
        policy: policy_b64.into(),
        root_signature: root_signature.into(),
    })
    .map_err(|e| SessionKasError::Malformed(e.to_string()))?;
    let signing_input = format!("{}.{}", B64URL.encode(header), B64URL.encode(payload));
    let signature = signer.sign(signing_input.as_bytes())?;
    Ok(Assertion {
        id: TTL_ASSERTION_ID.into(),
        assertion_type: "other".into(),
        scope: "tdo".into(),
        applies_to_state: Some("encrypted".into()),
        statement: AssertionStatement {
            format: "json-structured".into(),
            schema: Some("urn:arkavo:session-ttl:v1".into()),
            value: serde_json::to_value(&statement)
                .map_err(|e| SessionKasError::Malformed(e.to_string()))?,
        },
        binding: Some(AssertionBinding {
            method: "jws".into(),
            signature: format!("{signing_input}.{}", B64URL.encode(signature)),
        }),
    })
}

/// Verify `doc`'s TTL assertion under `verifier`. Not a decision on its own:
/// it says what the issuer signed, not whether it has run out.
fn verify_ttl_assertion(
    doc: &TdfCbor,
    verifier: &MlDsa87Verifier,
) -> Result<TtlStatement, SessionKasError> {
    let deny = || SessionKasError::Denied(Denied::Assertion);
    let assertions = doc.manifest.assertions.as_deref().unwrap_or_default();
    let mut ttl = assertions.iter().filter(|a| a.id == TTL_ASSERTION_ID);
    let (Some(assertion), None) = (ttl.next(), ttl.next()) else {
        return Err(deny());
    };
    let binding = assertion.binding.as_ref().ok_or_else(deny)?;
    if binding.method != "jws" {
        return Err(deny());
    }
    let mut parts = binding.signature.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(deny());
    };
    let header: JwsHeader = B64URL
        .decode(h)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(deny)?;
    if header.alg != TTL_ASSERTION_ALG {
        return Err(deny());
    }
    let signature = B64URL.decode(s).map_err(|_| deny())?;
    if !verifier.verify(format!("{h}.{p}").as_bytes(), &signature) {
        return Err(deny());
    }
    let signed: TtlSigned = B64URL
        .decode(p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(deny)?;
    let info = &doc.manifest.encryption_information;
    let statement: TtlStatement =
        serde_json::from_value(assertion.statement.value.clone()).map_err(|_| deny())?;
    if signed.ctx != TTL_ASSERTION_CONTEXT
        || signed.statement != statement
        || signed.policy != info.policy
        || signed.root_signature != info.integrity_information.root_signature.sig
        || statement.iss != verifier.issuer
    {
        return Err(deny());
    }
    Ok(statement)
}

/// The verified TTL of a sealed session object, for a store that publishes
/// it (an Iroh node keeps it for [`SessionTtl::remaining`] seconds).
///
/// Checks only the issuer's signature and its binding to this object; it
/// releases no key and needs none.
pub fn session_ttl(
    session_object: &[u8],
    verifier: &MlDsa87Verifier,
) -> Result<SessionTtl, SessionKasError> {
    let doc = TdfCbor::from_bytes(session_object)
        .map_err(|e| SessionKasError::Malformed(e.to_string()))?;
    let s = verify_ttl_assertion(&doc, verifier)?;
    if s.ttl == 0 || s.ttl > MAX_TTL_SECONDS {
        return Err(SessionKasError::Denied(Denied::SessionExpired));
    }
    Ok(SessionTtl {
        sid: s.sid,
        generation: s.generation,
        iat: s.iat,
        ttl: s.ttl,
        ended: s.ended,
    })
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

/// Seals session objects for one audience, signed by the issuer. Holds only
/// the audience KAS's public key.
#[derive(Clone)]
pub struct SessionSealer {
    audience: String,
    audience_value_fqn: String,
    kas_url: String,
    kid: String,
    public_key_pem: String,
    signer: Arc<dyn SessionSigner>,
}

impl std::fmt::Debug for SessionSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSealer")
            .field("audience", &self.audience)
            .field("kas_url", &self.kas_url)
            .field("kid", &self.kid)
            .field("issuer", &self.signer.issuer())
            .finish_non_exhaustive()
    }
}

impl SessionSealer {
    /// A sealer for `audience`'s KAS at `kas_url`, key `kid`, signing as
    /// `signer`. The KAS key must be ML-KEM-1024.
    pub fn new(
        audience: &str,
        audience_attribute: &str,
        kas_url: &str,
        kid: &str,
        public_key_pem: &str,
        signer: Arc<dyn SessionSigner>,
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
            signer,
        })
    }

    /// Seal one generation of a live session as its session object for this
    /// sealer's audience.
    pub fn seal(&self, session: &SessionSeal<'_>) -> Result<Vec<u8>, SessionKasError> {
        if session.cnf.is_empty() {
            return Err(SessionKasError::Malformed(
                "a session object names its device key (cnf)".into(),
            ));
        }
        self.seal_inner(session, false)
    }

    /// Seal the signed end of a session (sign-out, revocation, account
    /// deletion): generation `session.generation`, no row. A store that holds it
    /// refuses older generations of `session.sid` until its TTL has run out,
    /// and a KAS refuses to open it.
    pub fn seal_end(&self, session: &SessionSeal<'_>) -> Result<Vec<u8>, SessionKasError> {
        self.seal_inner(session, true)
    }

    fn seal_inner(
        &self,
        session: &SessionSeal<'_>,
        ended: bool,
    ) -> Result<Vec<u8>, SessionKasError> {
        let SessionSeal {
            sub,
            sid,
            generation,
            iat,
            ttl,
            cnf,
            row,
        } = *session;
        if sub.is_empty() || sid.is_empty() || ttl == 0 || ttl > MAX_TTL_SECONDS {
            return Err(SessionKasError::Malformed(format!(
                "sub, sid and a ttl of 1..={MAX_TTL_SECONDS} seconds are required"
            )));
        }
        let exp = iat.saturating_add(ttl as i64);
        let valid_to = OffsetDateTime::from_unix_timestamp(exp)
            .map_err(|e| SessionKasError::Malformed(format!("iat + ttl: {e}")))?;
        let attribute = DataAttribute::new(self.audience_value_fqn.clone())
            .map_err(|e| SessionKasError::Config(e.to_string()))?;
        let policy = Policy::new(
            uuid::Uuid::new_v4().to_string(),
            vec![AttributePolicy::DataAttribute(attribute)],
            vec![sub.to_string()],
        )
        .with_time_window(None, Some(valid_to));
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&Envelope {
                v: ENVELOPE_VERSION,
                aud: self.audience.clone(),
                sub: sub.to_string(),
                sid: sid.to_string(),
                generation,
                cnf: B64URL.encode(cnf),
                exp,
                row: (!ended).then(|| row.clone()),
            })
            .map_err(|e| SessionKasError::Malformed(e.to_string()))?,
        );
        let mut doc = TdfCbor::encrypt(&plaintext)
            .kas_url(&self.kas_url)
            .kas_public_key(&self.public_key_pem)
            .kas_key_id(&self.kid)
            .policy(policy)
            .mime_type("application/json")
            .build()
            .map_err(|e| SessionKasError::Crypto(e.to_string()))?;
        let info = &doc.manifest.encryption_information;
        let assertion = ttl_assertion(
            &*self.signer,
            TtlStatement {
                iss: self.signer.issuer().to_string(),
                sid: sid.to_string(),
                generation,
                iat,
                ttl,
                ended,
            },
            &info.policy,
            &info.integrity_information.root_signature.sig,
        )?;
        doc.manifest.assertions = Some(vec![assertion]);
        doc.to_bytes()
            .map_err(|e| SessionKasError::Crypto(e.to_string()))
    }
}

/// One generation of a session, to seal.
#[derive(Debug, Clone, Copy)]
pub struct SessionSeal<'a> {
    /// The account.
    pub sub: &'a str,
    /// The session's id.
    pub sid: &'a str,
    /// The session's generation: +1 on every renewal.
    pub generation: u64,
    /// When it is sealed (Unix seconds).
    pub iat: i64,
    /// How long the object lives, at most [`MAX_TTL_SECONDS`].
    pub ttl: u64,
    /// The thumbprint of the session's device key, which a request must
    /// prove possession of. Use an ML-DSA-87 key (a Secure Enclave
    /// `SecureEnclave.MLDSA87` key on Apple devices) and SHA-384.
    pub cnf: &'a [u8],
    /// The session row the audience reads.
    pub row: &'a SessionRow,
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
    audience_attribute: String,
    audience_value_fqn: String,
    issuer: MlDsa87Verifier,
    kid: String,
    key: KeySource,
    pdp: AccessPdp,
}

impl std::fmt::Debug for SessionKas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKas")
            .field("audience", &self.audience)
            .field("issuer", &self.issuer.issuer)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl SessionKas {
    /// A KAS for `audience` with an in-process ML-KEM-1024 key, trusting
    /// tokens and TTL assertions from `issuer`.
    pub fn new(
        audience: &str,
        audience_attribute: &str,
        issuer: MlDsa87Verifier,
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
        issuer: MlDsa87Verifier,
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
        issuer: MlDsa87Verifier,
        kid: &str,
        key: KeySource,
    ) -> Result<Self, SessionKasError> {
        if kid.is_empty() {
            return Err(SessionKasError::Config("kid is required".into()));
        }
        let audience = audience.to_ascii_lowercase();
        let audience_attribute = audience_attribute
            .trim_end_matches('/')
            .to_ascii_lowercase();
        let audience_value_fqn = audience_value_fqn(&audience_attribute, &audience)?;
        let pdp = AccessPdp::new(
            vec![Attribute {
                fqn: audience_attribute.clone(),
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
            audience_attribute,
            audience_value_fqn,
            issuer,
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
        if token.iss != self.issuer.issuer {
            return deny(Denied::Issuer);
        }
        if token.exp <= now {
            return deny(Denied::TokenExpired);
        }
        if token.aud.len() != 1 || !token.aud[0].eq_ignore_ascii_case(&self.audience) {
            return deny(Denied::Audience);
        }
        if token.cnf.is_empty() {
            return deny(Denied::ProofOfPossession);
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

        // 4: the issuer's signed TTL.
        let statement = verify_ttl_assertion(&doc, &self.issuer)?;
        if statement.sid != token.sid {
            return deny(Denied::Session);
        }
        if statement.generation != token.generation {
            return deny(Denied::Generation);
        }
        if statement.ended {
            return deny(Denied::SessionEnded);
        }
        if statement.ttl == 0
            || statement.ttl > MAX_TTL_SECONDS
            || statement.iat > now.saturating_add(CLOCK_SKEW_SECONDS)
        {
            return deny(Denied::SessionExpired);
        }
        let lifetime = SessionTtl {
            sid: statement.sid,
            generation: statement.generation,
            iat: statement.iat,
            ttl: statement.ttl,
            ended: statement.ended,
        };
        if lifetime.remaining(now) == 0 {
            return deny(Denied::SessionExpired);
        }

        let policy_json = BASE64
            .decode(&info.policy)
            .map_err(|e| SessionKasError::Malformed(format!("policy: {e}")))?;
        let policy: Policy = serde_json::from_slice(&policy_json)
            .map_err(|e| SessionKasError::Malformed(format!("policy: {e}")))?;

        // 5: the attributes, through the Access PDP.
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
            if let Ok(fqn) = audience_value_fqn(&self.audience_attribute, aud) {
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

        // 6: subject, and one end for the session.
        if policy.body.dissem.as_slice() != [token.sub.clone()] {
            return deny(Denied::Subject);
        }
        let valid_to = policy.valid_to.map(OffsetDateTime::unix_timestamp);
        if valid_to != Some(lifetime.expires_at()) {
            return deny(Denied::SessionExpired);
        }

        // 7: key release, binding, decryption and the envelope.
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
        if envelope.generation != token.generation {
            return deny(Denied::Generation);
        }
        if envelope.cnf != B64URL.encode(&token.cnf) {
            return deny(Denied::ProofOfPossession);
        }
        if envelope.exp != lifetime.expires_at() {
            return deny(Denied::SessionExpired);
        }
        Ok(SessionObject {
            sid: envelope.sid,
            sub: envelope.sub,
            generation: envelope.generation,
            exp: envelope.exp,
            row: envelope.row.ok_or_else(|| {
                SessionKasError::Malformed("a live session object holds its session row".into())
            })?,
        })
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
    const DAY: u64 = 86_400;
    const CNF: &[u8] = &[7u8; 48];
    const GEN: u64 = 3;

    struct Fixture {
        kas: SessionKas,
        sealer: SessionSealer,
        verifier: MlDsa87Verifier,
    }

    fn fixture() -> Fixture {
        let signer = MlDsa87Signer::generate(ISS).unwrap();
        let verifier = signer.verifier();
        let keypair = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        let sealer = SessionSealer::new(
            AUD,
            DEFAULT_AUDIENCE_ATTRIBUTE,
            "https://media.arkavo.net/kas",
            KID,
            keypair.public_key_pem(),
            Arc::new(signer),
        )
        .unwrap();
        let kas = SessionKas::new(
            AUD,
            DEFAULT_AUDIENCE_ATTRIBUTE,
            verifier.clone(),
            KID,
            keypair,
        )
        .unwrap();
        Fixture {
            kas,
            sealer,
            verifier,
        }
    }

    fn row() -> SessionRow {
        SessionRow {
            assertion_at: NOW - 10_000,
            last_renewed_at: NOW - 60,
            age_range_tdf: None,
        }
    }

    fn session(ttl: u64) -> SessionSeal<'static> {
        static ROW: std::sync::OnceLock<SessionRow> = std::sync::OnceLock::new();
        SessionSeal {
            sub: SUB,
            sid: SID,
            generation: GEN,
            iat: NOW,
            ttl,
            cnf: CNF,
            row: ROW.get_or_init(row),
        }
    }

    fn token() -> VerifiedToken {
        VerifiedToken {
            alg: TokenSignature::MlDsa87,
            iss: ISS.into(),
            sub: SUB.into(),
            aud: vec![AUD.into()],
            sid: SID.into(),
            generation: GEN,
            cnf: CNF.to_vec(),
            exp: NOW + 900,
        }
    }

    fn denied(r: Result<SessionObject, SessionKasError>) -> Denied {
        match r {
            Err(SessionKasError::Denied(d)) => d,
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    fn reencode(sealed: &[u8], edit: impl FnOnce(&mut TdfCbor)) -> Vec<u8> {
        let mut doc = TdfCbor::from_bytes(sealed).unwrap();
        edit(&mut doc);
        doc.to_bytes().unwrap()
    }

    #[test]
    fn round_trips_for_its_audience() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(DAY)).unwrap();
        let opened = f.kas.open(&sealed, &token(), NOW).unwrap();
        assert_eq!(opened.sid, SID);
        assert_eq!(opened.sub, SUB);
        assert_eq!(opened.generation, GEN);
        assert_eq!(opened.exp, NOW + DAY as i64);
        assert_eq!(opened.row, row());
    }

    #[test]
    fn a_row_holds_no_account_facts() {
        // The row is the session row only: a field such as the token's
        // entitlements does not parse, so it can't ride in an object.
        let with_facts = serde_json::json!({
            "assertion_at": NOW,
            "last_renewed_at": NOW,
            "arkavo_entitlements": ["https://arkavo.net/attr/creator/value/publish"],
        });
        assert!(serde_json::from_value::<SessionRow>(with_facts).is_err());
        let age = SessionRow {
            age_range_tdf: Some("dGRm".into()),
            ..row()
        };
        let f = fixture();
        let sealed = f
            .sealer
            .seal(&SessionSeal {
                row: &age,
                ..session(60)
            })
            .unwrap();
        assert_eq!(f.kas.open(&sealed, &token(), NOW).unwrap().row, age);
    }

    #[test]
    fn policy_names_only_the_audience_and_the_subject() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(60)).unwrap();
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
    fn the_ttl_assertion_is_the_store_ttl() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(DAY)).unwrap();
        let ttl = session_ttl(&sealed, &f.verifier).unwrap();
        assert_eq!(
            ttl,
            SessionTtl {
                sid: SID.into(),
                generation: GEN,
                iat: NOW,
                ttl: DAY,
                ended: false
            }
        );
        assert_eq!(ttl.remaining(NOW + 100), DAY - 100);
        assert_eq!(ttl.remaining(NOW + DAY as i64 + 1), 0);
        let doc = TdfCbor::from_bytes(&sealed).unwrap();
        let assertion = &doc.manifest.assertions.as_ref().unwrap()[0];
        let header = assertion
            .binding
            .as_ref()
            .unwrap()
            .signature
            .split('.')
            .next()
            .unwrap();
        assert_eq!(
            B64URL.decode(header).unwrap(),
            br#"{"alg":"ML-DSA-87"}"#.to_vec()
        );
    }

    #[test]
    fn a_ttl_from_another_issuer_or_a_changed_ttl_is_refused() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(60)).unwrap();
        let stranger = MlDsa87Signer::generate(ISS).unwrap().verifier();
        assert!(matches!(
            session_ttl(&sealed, &stranger),
            Err(SessionKasError::Denied(Denied::Assertion))
        ));

        // Lengthen the TTL in the statement: it no longer matches what was signed.
        let longer = reencode(&sealed, |doc| {
            let a = &mut doc.manifest.assertions.as_mut().unwrap()[0];
            a.statement.value["ttl"] = serde_json::json!(DAY);
        });
        assert!(session_ttl(&longer, &f.verifier).is_err());
        assert_eq!(
            denied(f.kas.open(&longer, &token(), NOW)),
            Denied::Assertion
        );

        // Drop the assertion.
        let bare = reencode(&sealed, |doc| doc.manifest.assertions = None);
        assert_eq!(denied(f.kas.open(&bare, &token(), NOW)), Denied::Assertion);
    }

    #[test]
    fn a_ttl_assertion_moved_to_another_object_is_refused() {
        let f = fixture();
        let a = f.sealer.seal(&session(60)).unwrap();
        let b = f.sealer.seal(&session(DAY)).unwrap();
        let b_assertions = TdfCbor::from_bytes(&b).unwrap().manifest.assertions;
        let moved = reencode(&a, |doc| doc.manifest.assertions = b_assertions);
        assert!(session_ttl(&moved, &f.verifier).is_err());
    }

    #[test]
    fn refuses_a_ttl_over_the_limit_or_from_the_future() {
        let f = fixture();
        assert!(f.sealer.seal(&session(DAY + 1)).is_err());
        let future = SessionSeal {
            iat: NOW + 3_600,
            ..session(60)
        };
        let sealed = f.sealer.seal(&future).unwrap();
        assert_eq!(
            denied(f.kas.open(&sealed, &token(), NOW)),
            Denied::SessionExpired
        );
    }

    #[test]
    fn refuses_a_classical_token() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(60)).unwrap();
        let mut t = token();
        t.alg = TokenSignature::Es256;
        assert_eq!(denied(f.kas.open(&sealed, &t, NOW)), Denied::NotPostQuantum);
    }

    #[test]
    fn refuses_another_issuer_an_expired_token_and_another_audience() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(60)).unwrap();

        let mut t = token();
        t.iss = "https://evil.example".into();
        assert_eq!(denied(f.kas.open(&sealed, &t, NOW)), Denied::Issuer);

        let mut t = token();
        t.exp = NOW;
        assert_eq!(denied(f.kas.open(&sealed, &t, NOW)), Denied::TokenExpired);

        let mut t = token();
        t.aud = vec!["arks.arkavo.net".into()];
        assert_eq!(denied(f.kas.open(&sealed, &t, NOW)), Denied::Audience);
    }

    #[test]
    fn refuses_a_token_for_several_audiences() {
        // A token that names two services could be replayed by one to the other.
        let f = fixture();
        let sealed = f.sealer.seal(&session(60)).unwrap();
        let mut t = token();
        t.aud = vec![AUD.into(), "arks.arkavo.net".into()];
        assert_eq!(denied(f.kas.open(&sealed, &t, NOW)), Denied::Audience);
    }

    #[test]
    fn refuses_without_proof_of_possession_of_the_session_key() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(60)).unwrap();

        let mut t = token();
        t.cnf = Vec::new();
        assert_eq!(
            denied(f.kas.open(&sealed, &t, NOW)),
            Denied::ProofOfPossession
        );

        let mut t = token();
        t.cnf = vec![9u8; 48];
        assert_eq!(
            denied(f.kas.open(&sealed, &t, NOW)),
            Denied::ProofOfPossession
        );

        let no_key = SessionSeal {
            cnf: &[],
            ..session(60)
        };
        assert!(f.sealer.seal(&no_key).is_err());
    }

    #[test]
    fn refuses_another_generation() {
        // An older object of the same session can't stand in for the current one.
        let f = fixture();
        let older = SessionSeal {
            generation: GEN - 1,
            ..session(60)
        };
        let sealed = f.sealer.seal(&older).unwrap();
        assert_eq!(
            denied(f.kas.open(&sealed, &token(), NOW)),
            Denied::Generation
        );
    }

    #[test]
    fn the_signed_end_of_a_session_never_opens() {
        let f = fixture();
        let end = f.sealer.seal_end(&session(DAY)).unwrap();
        let ttl = session_ttl(&end, &f.verifier).unwrap();
        assert!(ttl.ended);
        assert_eq!(ttl.generation, GEN);
        assert_eq!(
            denied(f.kas.open(&end, &token(), NOW)),
            Denied::SessionEnded
        );
    }

    #[test]
    fn refuses_a_session_object_sealed_for_another_audience() {
        let signer = MlDsa87Signer::generate(ISS).unwrap();
        let verifier = signer.verifier();
        let keypair = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        // Same keys, other audience: only the attribute differs.
        let other = SessionSealer::new(
            "arks.arkavo.net",
            DEFAULT_AUDIENCE_ATTRIBUTE,
            "https://media.arkavo.net/kas",
            KID,
            keypair.public_key_pem(),
            Arc::new(signer),
        )
        .unwrap();
        let kas = SessionKas::new(AUD, DEFAULT_AUDIENCE_ATTRIBUTE, verifier, KID, keypair).unwrap();
        let sealed = other.seal(&session(60)).unwrap();
        assert_eq!(denied(kas.open(&sealed, &token(), NOW)), Denied::Attributes);
    }

    #[test]
    fn refuses_another_subject_or_session() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(60)).unwrap();

        let mut t = token();
        t.sub = "11111111-1111-4111-8111-111111111111".into();
        assert_eq!(denied(f.kas.open(&sealed, &t, NOW)), Denied::Subject);

        let mut t = token();
        t.sid = "22222222-2222-8222-8222-222222222222".into();
        assert_eq!(denied(f.kas.open(&sealed, &t, NOW)), Denied::Session);
    }

    #[test]
    fn refuses_once_the_ttl_has_run_out() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(60)).unwrap();
        let mut t = token();
        t.exp = NOW + 10_000;
        assert_eq!(
            denied(f.kas.open(&sealed, &t, NOW + 60)),
            Denied::SessionExpired
        );
    }

    #[test]
    fn refuses_a_policy_changed_after_sealing() {
        let f = fixture();
        let sealed = f.sealer.seal(&session(60)).unwrap();
        // Change the policy's end: the signed assertion no longer names it.
        let tampered = reencode(&sealed, |doc| {
            let info = &mut doc.manifest.encryption_information;
            let mut policy: Policy =
                serde_json::from_slice(&BASE64.decode(&info.policy).unwrap()).unwrap();
            policy.valid_to = Some(OffsetDateTime::from_unix_timestamp(NOW + 999_999).unwrap());
            info.policy = BASE64.encode(serde_json::to_vec(&policy).unwrap());
        });
        assert_eq!(
            denied(f.kas.open(&tampered, &token(), NOW)),
            Denied::Assertion
        );
    }

    #[test]
    fn opens_with_an_external_decapsulate() {
        let signer = MlDsa87Signer::generate(ISS).unwrap();
        let verifier = signer.verifier();
        let (public, private) = MlKemWrapper::new(MlKemLevel::Kem1024)
            .generate_keypair()
            .unwrap();
        let pem = opentdf_crypto::mlkem_public_key_to_pem(MlKemLevel::Kem1024, &public).unwrap();
        let sealer = SessionSealer::new(
            AUD,
            DEFAULT_AUDIENCE_ATTRIBUTE,
            "https://kas",
            KID,
            &pem,
            Arc::new(signer),
        )
        .unwrap();
        let private = Arc::new(private);
        let kas = SessionKas::with_decapsulate(
            AUD,
            DEFAULT_AUDIENCE_ATTRIBUTE,
            verifier,
            KID,
            Arc::new(move |ct: &[u8]| {
                MlKemWrapper::new(MlKemLevel::Kem1024)
                    .decapsulate(ct, &private)
                    .map_err(|e| KasServerError::InvalidPrivateKey(e.to_string()))
            }),
        )
        .unwrap();
        let sealed = sealer.seal(&session(60)).unwrap();
        assert_eq!(kas.open(&sealed, &token(), NOW).unwrap().row, row());
        assert!(kas.public_key_pem().is_none());
    }

    #[test]
    fn refuses_an_ml_kem_768_key() {
        let signer = MlDsa87Signer::generate(ISS).unwrap();
        let verifier = signer.verifier();
        let keypair = KasMlKemKeypair::generate(MlKemLevel::Kem768).unwrap();
        let err = SessionSealer::new(
            AUD,
            DEFAULT_AUDIENCE_ATTRIBUTE,
            "https://kas",
            KID,
            keypair.public_key_pem(),
            Arc::new(signer),
        )
        .unwrap_err();
        assert!(matches!(err, SessionKasError::Config(_)));
        assert!(SessionKas::new(AUD, DEFAULT_AUDIENCE_ATTRIBUTE, verifier, KID, keypair).is_err());
    }
}
