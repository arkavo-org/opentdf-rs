# Changelog

## [Unreleased]

Breaking: encrypt builders now write standard OpenTDF policies only, unless given another `PolicyValidator`, and several public types gain fields or variants (listed under Changed).

### Added

- **`session_kas`** (feature `session-kas`): session objects as TDF-CBOR for one audience. `SessionSealer` seals a session object, the session row only (`SessionRow`: passkey time, last renewal, the sealed age range; no account facts), to an audience KAS's ML-KEM-1024 key, with the audience value (`https://arkavo.net/attr/audience/value/<audience>` by default) as the only data attribute, the subject as `dissem`, the session's end as `valid_to`, and one `session-ttl` assertion: the issuer's ML-DSA-87 JWS over `{iss, sid, gen, iat, ttl, ended}` (TTL at most 24 hours), the policy and the payload's root signature. `seal_end` seals the signed end of a session. `session_ttl` returns that verified TTL, for a store (an Iroh node) that keeps the object for exactly that long. `SessionKas` is that audience's own KAS: it opens a session object only for an ML-DSA-87 token the caller verified, from the trusted issuer, naming exactly its audience, the subject, the session and its generation, with a proof of possession of the session's device key (`cnf`) and a TTL assertion that verifies and has not run out; the Access PDP decides before the key is unwrapped. The KAS private key can stay behind a KMS decapsulate call, and the issuer's signing key behind a `SessionSigner`.
- **`PolicyValidator`**, checked by the TDF encrypt paths (`Tdf::encrypt`, `Tdf::encrypt_file`, `TdfJson::encrypt`, `TdfJsonRpc::encrypt`, `TdfCbor::encrypt`, WASM `tdf_create`) before the policy is written; NanoTDF builders, which take policy bytes, are not checked. The policy is serialized once, checked, then stored and bound as those exact bytes. The default, `StandardPolicyValidator`, accepts the standard OpenTDF policy (`{"attribute": "<value FQN>"}` entries in `body.dataAttributes`, a hyphenated `uuid`) and applies the Arkavo platform KAS's decoding rules: an object, no repeated members, no member that case-folds to a field name without being spelled exactly, and no entry with both `kasUrl` and `kasURL`. It accepts the Go SDK's `kasURL` entry member, as that KAS does since opentdf-platform #96; this crate never writes it. `PermissivePolicyValidator` accepts any JSON object; pass it, or your own validator, with the builders' `policy_validator` method to write this crate's operator and logical conditions. WASM `tdf_create` takes an optional fourth argument, `"standard"` (default) or `"permissive"`.
- `AttributePolicy::DataAttribute` (`DataAttribute`): a standard data attribute entry, which keeps the entry's other members, such as the Go SDK's `displayName` and `kasURL`, and writes them back. Locally it evaluates as `<name> == <value>`.
- `Policy::extensions` and `PolicyBuilder::extension`: top-level policy members other than `uuid`, `valid_from`, `valid_to` and `body`, kept on read and written back. They were dropped.
- `NormalizedEntitlements` and `AccessPdp::check_normalized`, to normalize an entity's entitlements once and check many resources against them (#80). Normalized once, 50 entitlement entries check in about 0.33 µs instead of 6.2 µs (local criterion run).
- `pdp::from_proto`: reads attribute definitions from the platform's protojson (`ListAttributes` responses, a bare array or one attribute), deriving and checking FQNs and dropping inactive definitions and values (#81). An empty response (`{}`, since protojson leaves out an empty list) reads as no attributes.
- `Policy::validate_structure`: the checks of `Policy::validate` (UUID, time window, conditions, dissemination entries) without requiring a dissemination list when attributes are present, which the OpenTDF specification does not. WASM `tdf_create` runs it before encrypting, with either `policy_validation`.
- WASM `AccessPdp` class, for JavaScript PEPs: construct it from platform protojson, then `check(entitlements, action, resources)` (#83). The `opentdf` crate builds for `wasm32-unknown-unknown` and `wasm32-wasip1` without the KAS client, and CI checks both.
- `opentdf_protocol::kas`: `CONNECT_PUBLIC_KEY_PROCEDURE`, `CONNECT_REWRAP_PROCEDURE`, `ConnectError` and `parse_connect_error`, shared by the native and WASM clients (`kas_discovery` re-exports the last two).

### Changed

- `PolicyBuilder::attribute_fqn` writes a value FQN as `{"attribute": "<fqn>"}`, as given, instead of the `{"attribute": {"namespace", "name"}, "operator": ...}` condition the platform KAS rejected (#118). An FQN without a value still gives a presence condition.
- `Policy::from_json` reads policies written by the Go and JavaScript SDKs, whose entries are FQN strings (#118). An entry with an FQN string and condition members (`operator`, `value`, `type`, `conditions`) is refused, because read as a data attribute it would mean equality whatever its operator said.
- WASM `tdf_create` and `tdf_decrypt_with_kas` call the KAS over Connect, `<origin>/kas.AccessService/PublicKey` and `<origin>/kas.AccessService/Rewrap`, instead of the REST paths current platforms no longer serve (#119). As in the Go SDK, the path of the KAS URL is not used. Browsers on another origin need the KAS's CORS policy to allow the `Connect-Protocol-Version` header. `tdf_create` asks for the `rsa:2048` key and writes its `kid`.
- WASM `tdf_decrypt_with_kas` recovers key splits: one share per `sid`, each from a key access object on a trusted KAS, combined by XOR. Every key access object is checked against the allowlist before any request. It used to send every object to the first object's KAS (#119).
- WASM KAS errors carry the KAS's Connect error code and message instead of a fixed "Access denied: Policy evaluation failed" (#119, #43).
- `opentdf_protocol::KeyAccessObject` gains `sid`, which rewrap requests now forward, as the Go SDK does.
- `EncryptionError` gains `PolicyRefused`, which `TdfJson::encrypt` and `TdfJsonRpc::encrypt` return when the policy validator refuses the policy.

### Fixed

- `FullyQualifiedAttribute` and `AttributeFqn` lowercase FQNs with ASCII rules, as `AccessPdp` and the platform do. They used Unicode rules, so an FQN with a non-ASCII character could differ between the builders and the PDP (#139).
- The live KAS key-fetch integration tests use the Connect transport (#120).

## [0.26.1] — 2026-12-11

### Fixed

- `AccessPdp::check`: when a `Hierarchy` rule fails, the `Deny` failures now list only the resource values the entity lacks the action on, as the OpenTDF platform does. They listed every resource value of the definition, including values the entity holds. Decisions are unchanged: the highest resource value always lacks the action when the rule fails, so the list is never empty.
- `AccessPdp` docs: `new` lists the validation rules it enforces. `check` states that it never returns `PdpError::UnspecifiedRule`, that failure order is unspecified, and that matching is ASCII case-insensitive.

### Added

- A Lean 4 model of the Access PDP (`proofs/pdp/`, not included in the published crate) with proved security properties, and `tests/pdp_lean_oracle.rs`, a differential test of `AccessPdp` against the model. CI runs both in the `lean` workflow.

## [0.26.0] — 2026-12-05

### Added

- **`opentdf-protocol` `cbor` feature (`opentdf_protocol::tdf_cbor`)**: Pure-protocol TDF-CBOR types (`TdfCbor`, `TdfCborManifest`, `CborPayload`, `StrictTdfCbor`, `TdfCborError`), key/enum tables, serialization (`encode_tdf_cbor` / `TdfCbor::to_bytes`), and parsing with no crypto, `zip`, TLS, or I/O dependencies.
- **Strict TDF-CBOR parser (`StrictTdfCbor::from_bytes` / `TdfCbor::from_bytes_strict`)**: Accepts an optional single CBOR self-describe tag (`55799`) or a bare map; rejects trailing bytes (`TrailingBytes`), duplicate integer map keys (`DuplicateKey`), non-integer keys and legacy JSON-string manifests, unknown enum integers (`UnknownEnum`), missing required fields (`MissingField`), empty `keyAccess`, mismatched CBOR value types, and mismatched `payload.length`; exposes exact wire policy bytes via `StrictTdfCbor::raw_policy` without a base64 round-trip.

### Changed

- `opentdf`'s `cbor` feature now delegates CBOR parsing and serialization to `opentdf-protocol/cbor`. `opentdf::tdf_cbor::TdfCborError` gains `DuplicateKey`, `TrailingBytes`, and `UnknownEnum` variants.

## [0.25.0] — 2026-12-04

### Fixed

- TDF-JSON and TDF-CBOR (`TdfJson::encrypt`, `TdfJsonRpc::encrypt`, `TdfCbor::encrypt`) write the 12-byte payload IV to `encryptionInformation.method.iv`, as TDF-JSON §3.1 and the TDF-CBOR schema (`bstr .size 12`) require. They wrote 24 bytes. Readers refuse any other length, so TDF-JSON and TDF-CBOR files from 0.24.0 and earlier no longer open. Archive TDFs and `EncryptedPayload.iv` are unchanged.

## [0.24.0] — 2026-12-03

ML-KEM-1024 content keys (CNSA 2.0), in the OpenTDF platform's `mlkem-wrapped` format.

### Added

- **`mlkem-wrapped` key access objects.** `Tdf::encrypt`, `Tdf::encrypt_file`, `TdfJson::encrypt` and `TdfCbor::encrypt` wrap the payload key with ML-KEM when `kas_public_key` is an ML-KEM `SubjectPublicKeyInfo` PEM (OID `id-alg-ml-kem-1024`), writing `type: "mlkem-wrapped"` and no ephemeral key. RSA (ZIP) and EC (JSON, CBOR) keys keep their existing wraps.
- `kas_key_id` on the ZIP, JSON and CBOR encrypt builders, written as the key access object's `kid`. It is required with an ML-KEM KAS key, because the OpenTDF platform KAS refuses an `mlkem-wrapped` object without one.
- `KasClient::rewrap_standard_tdf` asks for an ML-KEM-1024 session key (`KeyType::MlKem1024`) when the first key access object is `mlkem-wrapped`, and opens the `kasWrappedKey` envelope the KAS returns (empty `sessionPublicKey`). A mixed manifest whose first object is RSA-wrapped keeps the RSA session key, so an RSA-only KAS can still answer. `KasClient::session_key_type_for` returns the choice.
- `opentdf_crypto::kem::mlkem`: the `MLKEMWrappedKey` DER envelope (`MlKemEnvelope`), ML-KEM `SubjectPublicKeyInfo` PEM/DER encoding, and `wrap_key_with_mlkem` / `unwrap_key_with_mlkem`; re-exported from `opentdf` (`kas-client`) as `wrap_key_with_mlkem` and `is_mlkem_public_key_pem`. `names_mlkem_algorithm_pem` tells an ML-KEM `PUBLIC KEY` PEM by its AlgorithmIdentifier alone; the encrypt builders use it, so a malformed ML-KEM KAS key fails with the ML-KEM error instead of falling through to RSA or EC.
- `opentdf-crypto` `mlkem` feature: ML-KEM on aws-lc-rs without choosing the RSA backend (`aws-lc-provider` turns it on). `MlKemWrapper::public_key_from_private` reads `ek` from the FIPS 203 expanded key and checks it against the stored `H(ek)`.
- `EncryptionError::KeyWrapError`, which `TdfJson::encrypt` returns with the reason when the ML-KEM wrap fails (for example an ML-KEM-768 KAS key).
- `fetch_kas_mlkem_public_key_connect`: fetches the KAS `mlkem:1024` key and refuses anything else, so a KAS cannot downgrade the wrap.
- `opentdf-kas` `mlkem` feature: `KasMlKemKeypair`, `mlkem_unwrap`, `mlkem_unwrap_with_decapsulate` (the private key stays in an HSM or KMS, for example AWS KMS `ML_KEM_1024` `Decapsulate`), `mlkem_unwrap_with_policy_binding` and `mlkem_rewrap_for_client` (a malformed client key is `InvalidPublicKey`).
- `opentdf_protocol::key_access_type::MLKEM_WRAPPED`, `KeyAccess::new_mlkem_wrapped` / `is_mlkem_wrapped`, and `kas::algorithm::{MLKEM_768, MLKEM_1024}`. `KeyAccessObject::detect_algorithm` reads ML-KEM-768 or ML-KEM-1024 from the envelope's ciphertext length.
- TDF-CBOR key access type enum value `2` = `mlkem-wrapped`.
- Interop vectors with `github.com/opentdf/platform/lib/ocrypto` v0.14.0, unwrapped in both directions (`tests/mlkem_interop.rs`, `tests/interop/opentdf_platform_mlkem_vectors_test.go`), and an encrypt, KAS rewrap, decrypt test (`tests/mlkem_kas_roundtrip.rs`).
- `xtest_cli` reports `mechanism-mlkem`, wraps to an ML-KEM KAS key given as `TDF_KAS_PUBLIC_KEY_PATH`, and fetches the KAS `mlkem:1024` key with `XT_WITH_MLKEM=true`.
- `autoconfigure` (`kas-client`): looks up the KAS keys that attribute values map to and plans how the payload key is split across them, following the Go SDK's rules. It sends the access token only over HTTPS, or HTTP to a loopback host.
- `key_split`: splits a payload key into XOR shares and recovers it from a manifest's key access objects, trying each alternative in a split.
- `KasClient::rewrap_key_access_object` rewraps one key access object, and `KasClient::rewrap_standard_tdf_with_session_key` takes the session key type from the caller.
- `xtest_cli` supports `autoconfigure`, `key_management` and `session-key-mlkem`: it encrypts to the keys its attributes map to, and sends each key access object to the KAS it names.

### Changed

- **Breaking:** `MlKemWrapper` now writes and reads the platform's `mlkem-wrapped` format: the ML-KEM shared secret keys AES-256-GCM directly (no HKDF, empty AAD) and the output is the DER `MLKEMWrappedKey` envelope. Keys wrapped by 0.21 to 0.23 (`ciphertext || nonce || ciphertext+tag` with HKDF and a parameter-set AAD) no longer unwrap; no TDF writer in this crate produced them. `HybridKem`, which composes `MlKemWrapper`, changes with it. `MlKemLevel::domain_label` is removed.
- **Breaking:** `MlKemWrapper::default()` is ML-KEM-1024 (was ML-KEM-768).
- **Breaking:** `kas::KeyType` and `kas::EphemeralKeyPair` gain ML-KEM variants, and `opentdf_crypto::EncryptionError` gains `KeyWrapError`.
- **Breaking:** TDF-CBOR refuses a key access type with no enum value on encode, and an unknown enum value on decode. Both used to fall back to `wrapped` (0), which tells a KAS to unwrap the key the wrong way.
- `opentdf-kas`: `verify_standard_policy_binding` moves to `policy_binding` and no longer needs the `rsa` feature. It is still re-exported at `opentdf_kas::unwrap::verify_standard_policy_binding`.
- crates.io publish order is now protocol, crypto, kas, since `opentdf-kas` depends on `opentdf-crypto` for `mlkem`.

### Known gaps

- ML-KEM needs the OpenTDF platform's `mlkem_tdf_enabled` preview setting, which is off by default. Its KAS takes ML-KEM session keys from service v0.29.0, and accepts the policy bindings this crate writes from v0.30.0.
- `TdfArchive::open_and_decrypt` and `decrypt_with_kas` can't open a TDF whose payload key is split. Use `key_split::unwrap_split_payload_key` with `KasClient::rewrap_key_access_object`.
- Private keys are the FIPS 203 expanded form (3,168 bytes for ML-KEM-1024). The platform's PKCS#8 seed form (64 bytes) cannot be imported until aws-lc-rs exposes seed import.

## [0.23.0] — 2026-12-03

### Changed

- **Post-quantum TLS by default.** New `rustls-tls-pq` feature, now in `default = ["kas-client", "rustls-tls-pq"]` and in the deprecated `kas` alias: KAS, key and discovery clients use rustls on aws-lc-rs and offer ML-KEM-1024 first, then X25519MLKEM768, then classical groups (`opentdf::tls::KX_GROUPS`). Before this, the default `rustls-tls` used reqwest's ring provider, which offers no post-quantum key exchange. `rustls-tls` is unchanged for callers who select it (for example with `kas-client-rustcrypto`, where aws-lc-rs can't be built).

### Added

- `opentdf::tls::{http_client_builder, http_client, pq_client_config, pq_provider}`: the client set-up `KasClient::new` and `build_kas_key_http_client` now use, for callers building their own `reqwest` clients for `fetch_well_known` and the key fetchers.

## [0.22.0] — 2026-12-02

### Security

- **RUSTSEC-2026-0620 (`curve25519-dalek` AVX-512 scalar multiplication).** `ed25519-dalek` moves from 2 to 3, which takes `curve25519-dalek` from 4.1.3 to 5. Only 5.1.0 and later carry the fix and there is no patched 4.x, so `opentdf` also requires `curve25519-dalek` 5.1 itself: `ed25519-dalek` 3.0.0 alone would accept the still-affected 5.0.0.

### Changed

- **Breaking:** the re-exported `opentdf::ed25519_dalek` is now `ed25519-dalek` 3, and `kas::CallerKey::Ed25519` holds its `SigningKey`. A key built with `ed25519-dalek` 2 no longer fits; build it through `opentdf::ed25519_dalek`. `SigningKey::from_bytes` is unchanged. `opentdf` does not generate keys and leaves `ed25519-dalek`'s `rand_core` feature off, so `SigningKey::generate` is not reachable through the re-export: build a key from 32 random bytes with `SigningKey::from_bytes`, or depend on `ed25519-dalek = { version = "3", features = ["rand_core"] }` directly. DPoP proofs and signed request tokens are byte-for-byte the same.

## [0.21.0] — 2026-11-27

### Added

- FIPS 203 ML-KEM key encapsulation (`MlKemWrapper` for `ML-KEM-512`, `ML-KEM-768`, and `ML-KEM-1024`) in `opentdf-crypto` backed by `aws-lc-rs` (under `aws-lc-provider`), with HKDF-SHA256 key derivation, AES-256-GCM wrapping with parameter-set + ciphertext AAD binding, and `MlKemWrapper::generate_keypair()`.
- 2-of-2 XOR secret-splitting `HybridKem` implementation in `opentdf-crypto` (with zeroized intermediate shares and `HybridPrivateKey` drop zeroization), plus `RsaOaepBytesKem` adapter and `HybridKem::rsa_ml_kem(oaep_hash, ml_kem_level)`.

## [0.20.0] — 2026-11-27

### Changed

- **Breaking:** `rustls-tls` moved from internal `_kas-client-base` into `default = ["kas-client", "rustls-tls"]`. Callers using `default-features = false` with `kas-client` or `kas-client-rustcrypto` must now explicitly select a TLS feature (`rustls-tls`, `rustls-tls-no-provider`, `rustls-tls-webpki-roots-no-provider`, or `native-tls`); omitting one is a compile-time error. The deprecated `kas` alias continues to enable `rustls-tls`.
- Raised minimum `reqwest` requirement to `0.12.5` for `rustls-tls-*-no-provider` support.

### Added

- `KasClient::with_http_client_builder` (recommended for custom TLS / [`crypto-profile`](https://github.com/crypto-profile/crypto-profile) configs; enforces `redirect::Policy::none()` and `https_only(true)` for HTTPS endpoints) and `KasClient::with_http_client` (for shared connection pools, with defense-in-depth redirect/final-URL refusal in `send_rewrap_request`).
- `rustls-tls-no-provider` and `rustls-tls-webpki-roots-no-provider` Cargo features so applications owning their `rustls::crypto::CryptoProvider` avoid pulling `ring` or stock `rustls` providers.

## [0.19.0] — 2026-11-26

A security and dependency-audit release. Replaces the unmaintained `chrono` crate (`RUSTSEC-2026-0543`) with `time 0.3` across the workspace, closes a legacy single-block integrity downgrade path in Standard TDF decryption, adds integrity verification to TDF-JSON and TDF-CBOR decryption, hardens ABAC/PDP evaluation, KAS server/client validation, NanoTDF signature & collection handling, and WASM public-key retrieval.

### Security

- **RUSTSEC-2026-0543 (`chrono` unmaintained).** Migrated all workspace crates from `chrono` to `time 0.3` (`serde-well-known`, `formatting`, `parsing`, and `wasm-bindgen` on `wasm32`), clearing `cargo deny check advisories`.
- **Standard TDF legacy single-block downgrade bypass (`src/archive.rs`).** `TdfEntry::decrypt_with_key` now refuses manifests with an empty `segments` list instead of falling back to unauthenticated single-block decryption. Callers needing legacy single-block archives can opt in explicitly via `TdfEntry::decrypt_legacy_single_block_with_key`.
- **TDF-JSON and TDF-CBOR integrity verification (`src/jsonrpc.rs`, `src/tdf_cbor.rs`).** `TdfJson::decrypt_with_key`, `TdfJsonRpc::decrypt_with_key`, and `TdfCbor::decrypt_with_key` now verify segment GMAC hashes and the manifest root signature against the payload key.
- **ABAC policy & PDP fail-closed hardening (`src/policy.rs`, `src/pdp/`, `src/fqn.rs`).**
  - Unknown clearance levels (`MinimumOf`/`MaximumOf`) and `NaN` values (`Equals`, `NotEquals`, `In`, `NotIn`, ordered comparisons) return `PolicyError::EvaluationError` instead of `Ok(false)` so `NOT(...)` cannot invert an indeterminate condition into a grant.
  - `NotEquals` rejects variant mismatches with `InvalidValueType`; `AttributePolicy::depth()` and `validate_policy()` are now iterative to prevent stack overflow on deeply nested policies.
  - PDP rejects duplicate attribute definitions, duplicate value FQNs, cross-definition value collisions, and malformed `/value/` segments, merges actions across case-colliding entitlement keys, and fixes `hierarchy_rule` and `resm` resource FQN parsing.
  - `AttributeFqn` fixes UTF-8 percent-encoding/decoding, rejects invalid UTF-8 sequences (no lossy `U+FFFD` aliasing), rejects encoded `/` (`%2F`), and rejects empty namespaces, userinfo, queries, and fragments.
- **NanoTDF, KAS, and WASM hardening (`crates/crypto`, `crates/kas`, `crates/protocol`, `crates/wasm`, `src/kas*.rs`).**
  - Added ECDSA payload signature verification across P-256, P-384, P-521, and secp256k1 in `NanoTdf::decrypt` plus `NanoTdf::decrypt_with_trusted_signers` for pinned signer keys and required-signature enforcement.
  - Encrypted `PolicyBody::EmbeddedEncrypted` under `dek` + `POLICY_IV` in `NanoTdfCollectionBuilder::build`, verified policy binding on collection decryptor construction, and rejected `iv == 0` / `iv > MAX_IV`.
  - Bounded `read_bytes` and NanoTDF readers with chunked `take(n)` reads (64 KiB initial cap) to prevent upfront OOM allocation from untrusted length prefixes.
  - Added `rsa_unwrap_with_policy_binding` (accepting raw 32-byte and Go-SDK 64-byte hex HMAC bindings), `ec_unwrap_with_policy_binding` (OpenTDF L1L v1.2 interop), and `ec_unwrap_with_keyed_policy_binding` (strict keyed HMAC); fixed `rewrap_dek_simple` HKDF salt to `SHA256("TDF")`; enforced 2048-bit RSA minimum, 16/32-byte DEK lengths, and additional key zeroization.
  - Enforced `validate_kas_url` (HTTPS/loopback + SSRF checks) and `url::Url` construction on native and WASM KAS public-key fetches, added `build_kas_key_http_client()` (`redirect::Policy::none()`), set `RequestRedirect::Error` and `extractable = false` in WASM, and enforced `policy.validate()` in WASM `tdf_create` / `policy_create`.

### Changed

- **Breaking:** `AttributeValue::DateTime`, `TimeWindow::not_before`/`not_after`, and `PolicyBuilder::valid_from`/`valid_until` now use `time::OffsetDateTime` instead of `chrono::DateTime<chrono::Utc>`.
- **Breaking:** `TdfEntry::decrypt_with_key` refuses manifests with empty `segments`; use `TdfEntry::decrypt_legacy_single_block_with_key` for legacy single-block archives.
- **Breaking:** `AttributePolicy::evaluate` returns `Err(PolicyError::EvaluationError)` for unknown clearance levels in `MinimumOf`/`MaximumOf` and for `NaN` comparisons.
- **Breaking:** `KasServerError` gained `PolicyBindingFailed(String)`; `KeyAlgorithm::parse` uses exact matching; `KasEcKeypair` emits standard SPKI PEM (still accepts legacy SEC1 PEM on import).

### Added

- `TdfEntry::decrypt_legacy_single_block_with_key` (`src/archive.rs`).
- `TdfEncryptBuilder::kas_public_key` and `TdfEncryptFileBuilder::kas_public_key` (`src/tdf.rs`).
- `kas_key::build_kas_key_http_client` (`src/kas_key.rs`).
- `NanoTdf::decrypt_with_trusted_signers` (`crates/crypto`).
- `rsa_unwrap_with_policy_binding`, `verify_standard_policy_binding`, `ec_unwrap_with_policy_binding`, and `ec_unwrap_with_keyed_policy_binding` (`crates/kas`).
- `CollectionItem::try_to_bytes` and `CollectionItem::try_to_nanotdf_payload_bytes` (`crates/protocol`).
- Web Worker `globalThis.fetch` and `crypto.subtle` support in `crates/wasm`.

## [0.18.0] — 2026-11-10

A security release. The WASM decrypt function sent the caller's OAuth token to whatever KAS the TDF named, archive members were read with no size limit, and the optional RustCrypto RSA path was on a version with a timing side channel. All three are fixed; the first two change behaviour for existing callers.

### Security

- **WASM: `tdf_decrypt_with_kas` sent the caller's OAuth token to a KAS chosen by the TDF.** The KAS URL was read from the manifest of the TDF being decrypted and used without any check, so a crafted TDF could direct the bearer token to an attacker's host. The token is now sent only to a KAS whose origin the caller has allowlisted. The native client (`KasClient`) takes its KAS URL from caller configuration and was not affected.
  - The rewrap request refuses redirects, so a KAS response cannot forward the token-carrying request to another host.
  - A TDF with an empty `keyAccess` array is an error instead of an out-of-bounds panic.
- **Bounded reads of TDF archive members.** `TdfArchive` read the manifest and payload of an untrusted archive into memory with no size limit, and accepts deflated ZIP members, so a small crafted TDF (about 260 KB) could inflate to hundreds of megabytes or more. Every member is now read under a limit enforced on the bytes produced, whatever the member declares: 16 MiB for a manifest (`DEFAULT_MAX_MANIFEST_SIZE`) and 1 GiB for a payload (`DEFAULT_MAX_PAYLOAD_SIZE`). An oversized member fails with `TdfError::MemberTooLarge`.
  - `TdfMemberIndex::open` rejects a member whose central-directory size extends past the end of the archive, so a `TdfMemberLocation` can no longer make a caller allocate more than the archive holds.
  - `TdfEncryption::decrypt_with_segments` no longer panics on hostile segment sizes: its up-front reservation is capped at the payload length and its offset arithmetic is checked.
- **RUSTSEC-2023-0071 (the Marvin attack) in the optional RustCrypto RSA path.** `rsa` 0.9 leaks private-key information through timing. The path moves to `rsa` 0.10, the first release the advisory lists as patched. The default aws-lc-rs path was not affected and is unchanged.

### Changed

- **Breaking:** WASM `tdf_decrypt_with_kas(tdf_data, kas_token)` is now `tdf_decrypt_with_kas(tdf_data, kas_token, allowed_kas_urls)`. `allowed_kas_urls` is a required array of the KAS URLs you trust with the token. The TDF's KAS URL is accepted only if its parsed origin (scheme, host, port) equals that of an entry; an empty array rejects every TDF. The old two-argument call throws a `TypeError`.
  - The TDF's KAS URL must be `https`; `http` is accepted only for loopback hosts (`localhost`, `127.0.0.0/8`, `[::1]`), even if allowlisted.
  - A KAS URL containing userinfo, a query or a fragment is refused.
  - Decryption fails if the KAS answers the rewrap request with a redirect.
  - The WASM bundle grows from about 742 KB to 911 KB (314 KB to 387 KB gzipped) because the `url` crate is linked for allowlist matching.
- **Breaking:** reading a payload larger than 1 GiB through `TdfArchive::by_index`, `get_entry`, `validate`, `open_and_decrypt` or the `Tdf::decrypt*` builders fails with `TdfError::MemberTooLarge` unless the limit is raised. `open_and_decrypt` always uses the default; use `TdfArchive::open` with `with_max_payload_size` for a different one.
- **Breaking (opt-in features only):** `rsa` 0.9 → 0.10 in `opentdf-crypto` (`rustcrypto-provider`) and `opentdf-kas` (`rsa`). The re-exported `opentdf_crypto::rsa`, `opentdf_kas::rsa` and `opentdf::rsa` (`rustcrypto-rsa`), `KasRsaKeypair::private_key` and the key parameter of `rsa_unwrap` now carry the 0.10 types.
  - 0.10 renames `RsaPrivateKey` and `RsaPublicKey` to `PrivateKey` and `PublicKey`, keeping the old names as deprecated aliases, and replaces `BigUint` with `BoxedUint`.
  - 0.10 takes digest 0.11 hashes and rand_core 0.10 RNGs: use `rsa::sha2`, and `rand` 0.8's `OsRng` no longer works with it.
  - 0.10 rejects RSA keys under 1024 bits and accepts up to 8192 (0.9: up to 4096, no minimum), and rejects unbalanced or malformed prime factors.
  - Encodings are unchanged: RSA-OAEP with SHA-1 or SHA-256 wraps and unwraps against aws-lc-rs in both directions, with PKCS#8 and SPKI keys from either side.
  - The rsa paths use `sha1` 0.11 and, in `opentdf-kas`, `getrandom` 0.4 for key generation. The workspace `sha1`, `sha2`, `hmac`, `hkdf`, `aes-gcm` and `rand`, and the re-exported `opentdf_crypto::sha1` and `sha2`, are unchanged.
  - On `wasm32-unknown-unknown`, `rustcrypto-provider` needs getrandom 0.4's `wasm_js` backend, as the 0.14 curves do. `opentdf-wasm` does not use `rsa`.
- `TdfError`, `EncryptionError` and `IntegrityError` gained variants; exhaustive matches need a new arm. `IntegrityInformationExt` gained a required method.
- A manifest member that is not valid UTF-8 is reported as `TdfError::JsonError` instead of `TdfError::IoError`.

### Added

- `TdfArchive::with_max_payload_size` / `with_max_manifest_size` (and matching getters), plus `max_payload_size` on `TdfDecryptBuilder` and `TdfDecryptFileBuilder`, to raise or lower the read limits. `DEFAULT_MAX_MANIFEST_SIZE`, `DEFAULT_MAX_PAYLOAD_SIZE` and `TdfError::MemberTooLarge` (error code `OPENTDF_E_ARCHIVE_MEMBER_TOO_LARGE`).
- Verify-side APIs for the multi-entry (gguf-tdf) profile (#100):
  - `TdfEncryption::decrypt_segment_into_verified` decrypts a segment in place and compares its GCM tag with the manifest's segment hash in constant time, zeroizing the destination on failure. New `EncryptionError::SegmentHashMismatch`.
  - `IntegrityInformationExt::verify_root_signature_from_rows` verifies the root signature from the manifest's own segment rows, rejecting any row that is not a 16-byte tag. New `IntegrityError::SegmentHashLength`.
  - `TdfMemberIndex::read_member`, `read_into` and `read_manifest` read a member by name under a size limit (`with_max_member_size`, `with_max_manifest_size`); `read_manifest` looks for `manifest.json` and falls back to `0.manifest.json`.
- `PolicyBinding::validate()` and `PolicyBindingError`: structural validation of `keyAccess.policyBinding` without key material. Accepts `alg` `HS256` with a hash that is Base64 of a 32-byte HMAC-SHA256 (spec form) or of its 64-digit hex encoding (legacy Go SDK form). Opt-in; parsing a manifest does not run it. (#76)
- `Policy::has_attribute()` and `Policy::find_attribute()`: look up an `AttributeFqn` in a policy's attribute tree, including conditions nested in `AND`/`OR`/`NOT`. A value FQN matches an `Equals` condition with that string value; a namespace-only FQN matches any attribute in the namespace. (#77)
- Cross-backend RSA-OAEP tests between the `rsa` path and aws-lc-rs in `opentdf-crypto` and `opentdf-kas`. `aws-lc-rs` is a dev-dependency of both for this.

### Documentation

- The `KasClient` EC rewrap HKDF salt, `SHA256("TDF")`, is documented against the `opentdf/platform` KAS and Go SDK source; the path was mislabelled as NanoTDF. (#69)

## [0.17.0] — 2026-10-30

Moves the elliptic-curve crates to the RustCrypto 0.14 generation for RUSTSEC-2026-0387: crypto-bigint 0.5, which the 0.13 curves use for scalar arithmetic, has operations meant to be constant-time that can branch on secret values. The fix is only in crypto-bigint 0.7.6 and later, which only the 0.14 curves use. Encodings are unchanged: SEC1 points, PKCS#8 and SPKI documents, ECDH outputs and ES256 signatures are byte-for-byte the same for the same keys.

### Changed

- **Breaking:** `p256`, `p384`, `p521` and `k256` 0.13 → 0.14, and `pkcs8` 0.10 → 0.11. The re-exported `opentdf::p256` and `opentdf::pkcs8` (and the same names in `opentdf-crypto`), `CallerKey::P256` and `KasEcKeypair` now carry the 0.14 types.
  - 0.14 renames `EncodedPoint`, `ToEncodedPoint` and `FromEncodedPoint` to `Sec1Point`, `ToSec1Point` and `FromSec1Point`.
  - Keys are generated with the `Generate` trait (`SecretKey::generate()`), which draws from the operating system through getrandom 0.4, in place of `random(&mut OsRng)`.
- The RustCrypto RSA path (`rustcrypto-provider`, `opentdf-kas` `rsa`) keeps `rsa` 0.9 and uses its own `rsa::pkcs8` re-export. `opentdf-kas` no longer depends on `pkcs8` directly, and `opentdf-crypto` no longer depends on `spki`.
- `opentdf-wasm` enables getrandom 0.4's `wasm_js` backend, which the 0.14 curves need on `wasm32-unknown-unknown`.

## [0.16.1] — 2026-10-17

Moves to zip 9 for RUSTSEC-2026-0367, RUSTSEC-2026-0368 and RUSTSEC-2026-0369, which zip 2.x has and zip 9.0 fixes: extraction kept SUID and SGID bits, created symlinks pointing outside the destination, and applied permissions through symlinks. opentdf never calls the affected `extract` functions, but every crate that depends on it inherits the vulnerable zip and fails `cargo audit` until it moves.

### Changed

- `zip` 2.2 → 9.0.4. zip 9 reports a member name that is not UTF-8 as an error rather than a lossy string:
  - `TdfMemberIndex::open` fails on such a name.
  - `TdfArchive::len` skips it, since it cannot be a manifest entry.

## [0.16.0] — 2026-09-27

Adds a caller-key mode to `KasClient`, so an agent whose access token is bound to its own key (`cnf`) can rewrap from the Arkavo platform KAS with proof of possession. It also releases four changes already on main since 0.15.0: the spec-compliant manifest entry name, per-segment integrity verification on decrypt, round-tripping of `keyAccess.sid` / manifest assertions, and the spec policy binding OpenTDFKit 5.0.0 writes.

### Added

- `kas::CallerKey` (`Ed25519(ed25519_dalek::SigningKey)` or `P256(p256::ecdsa::SigningKey)`) and `KasClient::with_caller_key`.
  - Each rewrap sends `Authorization: DPoP <token>` and an RFC 9449 proof: `typ` `dpop+jwt`, `alg` `EdDSA`/`ES256`, and the public `jwk`, with claims `htm`, `htu`, `iat`, `jti` (128-bit random) and `ath`.
  - It signs the signed request token with the same key and sends `Connect-Protocol-Version: 1`.
  - `htu` is the Connect procedure `/kas.AccessService/Rewrap`.
  - A configuration that resolved only to the legacy REST rewrap fails with `KasError::ConfigError` before anything is sent.
  - Without a caller key, requests are unchanged.
- `KasClient::set_access_token`: replaces the access token between requests. `ath` is computed at send time.
- `CallerKey::dpop_proof`: a proof for another Connect procedure of the same platform.
- `opentdf::ed25519_dalek`: re-exported under `kas-client`, matching `CallerKey::Ed25519`.
- `tests/data/dpop_interop_vectors.json`: recorded Ed25519 and P-256 vectors, verified by the opentdf-platform fork's `validateDPoP` through `tests/interop/opentdf_platform_dpop_vectors_test.go`.
- `KeyAccess.sid: Option<String>` and `TdfManifest.assertions: Vec<Assertion>`, so split ids and assertions survive a read/re-serialize round trip instead of being silently dropped; `statement.value` is now a JSON `Value` rather than a `String`, so a structured statement round-trips byte-for-byte and keeps its canonicalization hash stable across SDKs ([#107](https://github.com/arkavo-org/opentdf-rs/pull/107)). **Breaking:** code that builds `KeyAccess` or `TdfManifest` with a struct literal (rather than `..Default::default()` / a builder) needs updating for the new fields.
- `EncryptionError::InvalidIvLength(usize)`, returned by the TDF-JSON, JSON-RPC and TDF-CBOR decrypt paths when a legacy `method.iv` decodes to fewer than 12 bytes ([#107](https://github.com/arkavo-org/opentdf-rs/pull/107)). **Breaking:** an exhaustive `match` over `EncryptionError` needs a new arm.

### Changed

- TDF archives now write the manifest zip entry as `manifest.json` (spec-compliant) instead of `0.manifest.json`. Readers accept both names, and the payload entry is resolved from `manifest.payload.url` rather than assumed. `schemaVersion` is unchanged (still `4.3.0`); `tdf_spec_version` is now read at either its legacy or spec-conformant placement but never written. **Interop impact:** archives written by this version cannot be opened by released otdfctl, or the upstream opentdf/platform Go, Java, or JS SDKs until they add a `manifest.json` read fallback (an upstream reader-fallback PR is planned). Files written by older versions of this crate remain readable.
- `method.iv` and `method.isStreamable` now default when absent on read, which every Java-written TDF requires; the TDF-JSON path takes its schema version from the crate constant instead of a hardcoded `"1.0.0"` ([#107](https://github.com/arkavo-org/opentdf-rs/pull/107)).
- **Breaking (wire): spec policy binding.** `keyAccess.policyBinding.hash` is now `Base64(HMAC-SHA256(DEK, Base64(policy)))`, 44 characters, replacing the Go SDK's legacy `Base64(hex(HMAC))` (88 characters). This matches OpenTDFKit 5.0.0. **Interop impact:** rewrap needs a KAS with opentdf/platform#4081; platform.arkavo.net has it through arkavo-org/opentdf-platform#54, and no released upstream KAS accepts this form yet. TDFs written by older versions still rewrap, since a patched KAS accepts both forms. The `hex` dependency is dropped from `opentdf-crypto` ([#110](https://github.com/arkavo-org/opentdf-rs/pull/110)).

### Fixed

- Decrypt now compares every `integrityInformation.segments[i].hash` against the GMAC tag of that segment's ciphertext; previously only the root signature was checked, so a TDF with a tampered segment hash still decrypted successfully because the root signature is derived from the real ciphertext tags, not from the manifest hashes. A mismatch is now rejected ([#106](https://github.com/arkavo-org/opentdf-rs/pull/106)).
- The legacy single-block decrypt branch returns an error for a wrong-length `method.iv` instead of panicking inside `Nonce::from_slice` (which previously aborted the process, including on wasm) ([#106](https://github.com/arkavo-org/opentdf-rs/pull/106)).
- Omitted per-segment sizes (`segmentSize` / `encryptedSegmentSize`) now fall back to the manifest's `integrityInformation` defaults instead of `0` ([#106](https://github.com/arkavo-org/opentdf-rs/pull/106)).
- The WebAssembly decrypt path now runs the same segment-hash and root-signature verification as the library path; previously it verified nothing ([#106](https://github.com/arkavo-org/opentdf-rs/pull/106)).
- TDF-JSON (`TdfJson`, `TdfJsonRpc`) and TDF-CBOR (`TdfCbor`) builders, and the `xtest_cli` JSON/CBOR paths, computed the policy binding over the policy base64-encoded twice. A KAS that verifies the binding (`HMAC(DEK, manifest policy)`) refused to rewrap them. They now bind over the manifest's `policy` string, as ZIP TDFs already did ([#110](https://github.com/arkavo-org/opentdf-rs/pull/110)).

### CI

- X-Test pins the KAS to opentdf/platform#4081 (`ca178b05`) and the upstream Go peer to opentdf/platform#4063 (`29498d20`), as OpenTDFKit does, until upstream releases include both. The previous floating pins rejected the spec binding and could not read `manifest.json` ([#110](https://github.com/arkavo-org/opentdf-rs/pull/110)).

## [0.15.0] — 2026-08-30

Additive API for the `gguf-tdf/1` profile (multi-member archives with one OpenTDF segment per zip member) plus a bounded-plaintext fix in segment decryption. No wire-format change; existing archives read and write as before.

### Added

- `TdfMultiEntryBuilder` and `TdfMemberIndex`: build a TDF archive with one encrypted member per segment and locate members through the central directory (ZIP64-aware) without reading the whole file.
- `TdfEncryption::encrypt_segment` / `decrypt_segment_into`: single-segment encrypt and decrypt into a caller-owned buffer, returning the GMAC tag so it can be checked against the manifest row.
- `TdfManifest`: optional `tdf_spec_version` and a `gguf` index object; `GgufIndex`, `GgufSegment`, `GgufSegmentKind` re-exported from the root crate.
- crates.io Trusted Publishing from `arkavo-org/opentdf-rs` GitHub Actions (`.github/workflows/crates-io.yml`, environment `crates-io`), invoked after a new version tag in Release.

### Changed

- README install snippets and badges now point at crates.io `opentdf` 0.14.

### Fixed

- `decrypt_segment_into` decrypted into a second heap-allocated plaintext, copied it into `dest`, and dropped it unzeroized — one unwiped full-segment plaintext per segment plus an extra alloc and memcpy on the load hot path. It now decrypts in place into `dest` and zeroizes `dest` on tag failure; a counting-allocator test proves zero heap allocations per segment ([#99](https://github.com/arkavo-org/opentdf-rs/issues/99), [#101](https://github.com/arkavo-org/opentdf-rs/pull/101)).

## [0.14.2] — 2026-08-26

### Security

- Raise the `aws-lc-rs` requirement from 1.15 to 1.18 (`aws-lc-sys` 0.37 → 0.44) so AWS-LC AES-CCM, X.509, CRL, and PKCS7 advisory fixes are required. `Cargo.lock` is not committed; current crates.io resolution also picks up patched `rustls-webpki` 0.103.15, `h2` 0.4.19, `quinn-proto` 0.11.17, `jsonwebtoken` 10.4.0, and `crossbeam-epoch` 0.9.20 ([#94](https://github.com/arkavo-org/opentdf-rs/pull/94)).

### Fixed

- X-Test: build the go peer from source when tagged `otdfctl` setup leaves `sdk/go/dist` empty, and fail clearly instead of `find: sdk/go/dist: No such file or directory` ([#94](https://github.com/arkavo-org/opentdf-rs/pull/94)).

## [0.14.1] — 2026-07-13

### Fixed

- Stop emitting `payload.tdf_spec_version` on encrypt (default + `xtest_cli`). Go and Swift only set root `schemaVersion`; otdf-python’s strict `ManifestPayload` rejects the unknown field and broke rust→python Stage-2 ([#89](https://github.com/arkavo-org/opentdf-rs/pull/89)). Field is still accepted on read.

### Added

- **X-Test** GitHub Actions workflow (`.github/workflows/xtest.yml`): rust ↔ go Stage-1 via `arkavo-org/opentdf-tests`, wiring the PR checkout into `xtest/sdk/rust` (same pattern as OpenTDFKit) ([#89](https://github.com/arkavo-org/opentdf-rs/pull/89)).

## [0.14.0] — 2026-07-12

### Added

- **Stage-1 community xtest KAS path** for `examples/xtest_cli` ([#87](https://github.com/arkavo-org/opentdf-rs/pull/87)):
  - Encrypt ZIP/Base TDF via Connect PublicKey + RSA-OAEP wrap (`kid`)
  - Decrypt via client-credentials OAuth + `KasClient::rewrap_standard_tdf`
  - Env contract: `CLIENTID` / `CLIENTSECRET` / `PLATFORMURL` / `KASURL` / `TOKENENDPOINT`
  - Honest `supports` map: `hexless`, `connectrpc`, `kas-rewrap`; exit `2` for unknown features
  - Manifest `schemaVersion` / `tdf_spec_version` **4.3.0** (go@latest hexless Stage-1)

### Fixed

- Standard TDF **RSA rewrap** no longer requires `sessionPublicKey` (EC-only field); RSA path returns the DEK encrypted to the client RSA key ([#87](https://github.com/arkavo-org/opentdf-rs/pull/87))

### Notes

- This is the first release that passes community Stage-1 (`rust` ↔ `go@latest`, Base TDF) in [arkavo-org/opentdf-tests](https://github.com/arkavo-org/opentdf-tests).
- GitHub “latest” before this release was **0.13.0**, which lacked Stage-1 `supports hexless` / KAS CLI wiring.

## [0.13.0] — 2026-05-28

### Breaking changes

- `KasClient::new` now takes `&OpentdfConfiguration` instead of a base URL string. Migrate via:
  ```rust
  // before
  let client = KasClient::new("https://kas.example.com", token)?;

  // after
  let cfg = opentdf::kas_discovery::OpentdfConfiguration::for_kas_connect(
      "https://kas.example.com",
  );
  let client = KasClient::new(&cfg, token)?;
  ```
  For discovery-driven setups, use `fetch_well_known(platform_url, &http).await?` to obtain the config.

### Added

- `opentdf::kas_discovery` module:
  - `OpentdfConfiguration` deserialization of `/.well-known/opentdf-configuration`
  - `KasEndpoints::from_config` with Connect-preferred / REST-fallback URL resolution
  - `OpentdfConfiguration::for_kas_connect` / `for_kas_legacy_rest` direct builders
  - `fetch_well_known` async discovery
  - `parse_connect_error` Connect error envelope parser
- `opentdf::kas_key::fetch_kas_public_key_connect` and `fetch_kas_ec_public_key_connect` for ConnectRPC public-key retrieval
- Live ConnectRPC integration tests against `platform.arkavo.net` in `tests/platform_integration.rs` (`#[ignore]`d by default)
- ConnectRPC route handlers in `examples/mock_kas_server.rs`

### Changed

- KAS rewrap now POSTs to `/kas.AccessService/Rewrap` (ConnectRPC) instead of `/kas/v2/rewrap` (legacy REST)
- Connect error envelope (`{code, message}`) parsed into `KasError` reason strings
- KAS URL validation moved into `KasEndpoints::from_config`, which now validates **both** the resolved rewrap and public-key URLs (exposed as `kas_discovery::validate_kas_url`). This closes an SSRF gap where a remotely-fetched well-known document could otherwise redirect the bearer-carrying rewrap request at an internal target.

### Security

- SSRF URL validation now rejects IPv6 unique-local (`fc00::/7`) and link-local (`fe80::/10`) addresses, unspecified addresses (`0.0.0.0`, `::`), and folds IPv4-mapped IPv6 literals (e.g. `::ffff:169.254.169.254`) back to IPv4 so they can't bypass the metadata/private-range checks.
- The KAS rewrap HTTP client now follows no redirects (`redirect::Policy::none()`), so a 3xx from a validated host cannot re-issue the bearer-carrying rewrap request to an unvalidated target (URL validation only runs on the initial URL, not per redirect hop).

### Deprecated

- `opentdf::kas_key::fetch_kas_public_key` — use `fetch_kas_public_key_connect`
- `opentdf::kas_key::fetch_kas_ec_public_key` — use `fetch_kas_ec_public_key_connect`

### Notes

- The `oauth_token` parameter of `KasClient::new` is an opaque passthrough. Pass a JWT or a base64url-encoded CWT; the server decides how to validate.
- Closes [#85](https://github.com/arkavo-org/opentdf-rs/issues/85).
