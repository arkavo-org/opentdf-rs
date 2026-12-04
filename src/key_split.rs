//! Key splits for Standard TDF key access objects.
//!
//! A Standard TDF can split its payload key (DEK) across several KAS keys, as
//! the OpenTDF Go SDK does when attribute values map to more than one key
//! (`sdk/granter.go`). Each split carries a share; the DEK is the XOR of all
//! shares. Key access objects with the same `sid` hold the same share for
//! different KAS keys, so any one of them unlocks that split. A manifest with
//! one share (no `sid`, or one `sid`) is the ordinary single-key case.
//!
//! The policy binding of each key access object is the HMAC of the policy
//! under that object's share, since the KAS that unwraps it only ever sees
//! the share.

use std::future::Future;

use opentdf_protocol::{KasError, TdfManifest};
use zeroize::Zeroizing;

/// The key access objects of one split: the split id (empty when the manifest
/// has a single share) and the indexes into `keyAccess` that hold that share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitGroup {
    /// The `sid` shared by these key access objects (`""` for none).
    pub split_id: String,
    /// Indexes into `encryptionInformation.keyAccess`, in manifest order.
    pub key_access_indexes: Vec<usize>,
}

/// Group a manifest's key access objects by split id, in manifest order.
///
/// Objects without a `sid` form one group with the empty split id, matching
/// the Go SDK, which writes no `sid` when there is only one share.
pub fn split_groups(manifest: &TdfManifest) -> Vec<SplitGroup> {
    let mut groups: Vec<SplitGroup> = Vec::new();
    for (index, kao) in manifest
        .encryption_information
        .key_access
        .iter()
        .enumerate()
    {
        let split_id = kao.sid.clone().unwrap_or_default();
        match groups.iter_mut().find(|g| g.split_id == split_id) {
            Some(group) => group.key_access_indexes.push(index),
            None => groups.push(SplitGroup {
                split_id,
                key_access_indexes: vec![index],
            }),
        }
    }
    groups
}

fn crypto_error(operation: &str, reason: &str) -> KasError {
    KasError::CryptoError {
        operation: operation.to_string(),
        reason: reason.to_string(),
    }
}

/// `len` bytes from the operating system's random source.
fn random_share(len: usize) -> Zeroizing<Vec<u8>> {
    let mut share = Zeroizing::new(Vec::with_capacity(len + 32));
    while share.len() < len {
        share.extend_from_slice(&opentdf_crypto::generate_key_32());
    }
    share.truncate(len);
    share
}

/// Split `key` into `count` shares whose XOR is `key`.
///
/// With `count == 1` the only share is `key` itself. The first `count - 1`
/// shares are random; the last is `key` XOR the others.
pub fn split_key(key: &[u8], count: usize) -> Result<Vec<Zeroizing<Vec<u8>>>, KasError> {
    if count == 0 {
        return Err(crypto_error(
            "split_key",
            "a key split needs at least one share",
        ));
    }
    let mut last = Zeroizing::new(key.to_vec());
    let mut shares = Vec::with_capacity(count);
    for _ in 1..count {
        let share = random_share(key.len());
        for (l, s) in last.iter_mut().zip(share.iter()) {
            *l ^= s;
        }
        shares.push(share);
    }
    shares.push(last);
    Ok(shares)
}

/// XOR the shares of a split payload key back into the key.
pub fn combine_shares(shares: &[Zeroizing<Vec<u8>>]) -> Result<Zeroizing<Vec<u8>>, KasError> {
    let first = shares
        .first()
        .ok_or_else(|| crypto_error("combine_shares", "no key shares to combine"))?;
    let mut key = Zeroizing::new(first.to_vec());
    for share in &shares[1..] {
        if share.len() != key.len() {
            return Err(crypto_error(
                "combine_shares",
                &format!(
                    "key shares differ in length ({} and {} bytes)",
                    key.len(),
                    share.len()
                ),
            ));
        }
        for (k, s) in key.iter_mut().zip(share.iter()) {
            *k ^= s;
        }
    }
    Ok(key)
}

/// Recover the payload key of a Standard TDF from its key access objects.
///
/// For each split, `rewrap` is called with the index of one of its key access
/// objects at a time, in manifest order, until one returns that split's
/// share; the shares are then XORed into the payload key. A split whose key
/// access objects all fail returns the last error. `rewrap` decides which KAS
/// to ask, usually the one named in the object's `url`.
pub async fn unwrap_split_payload_key<F, Fut>(
    manifest: &TdfManifest,
    mut rewrap: F,
) -> Result<Zeroizing<Vec<u8>>, KasError>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, KasError>>,
{
    let groups = split_groups(manifest);
    if groups.is_empty() {
        return Err(KasError::InvalidResponse {
            reason: "manifest has no key access objects".to_string(),
            expected: Some("at least one keyAccess entry".to_string()),
        });
    }
    let mut shares = Vec::with_capacity(groups.len());
    for group in &groups {
        let mut last_error = None;
        let mut share = None;
        for &index in &group.key_access_indexes {
            match rewrap(index).await {
                Ok(value) => {
                    share = Some(Zeroizing::new(value));
                    break;
                }
                Err(e) => last_error = Some(e),
            }
        }
        match share {
            Some(s) => shares.push(s),
            None => {
                return Err(last_error.unwrap_or_else(|| KasError::InvalidResponse {
                    reason: format!("split '{}' has no key access objects", group.split_id),
                    expected: None,
                }));
            }
        }
    }
    combine_shares(&shares)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentdf_protocol::KeyAccess;

    fn manifest_with_sids(sids: &[Option<&str>]) -> TdfManifest {
        let mut manifest = TdfManifest::new("0.payload".to_string(), "http://kas".to_string());
        let template = manifest.encryption_information.key_access[0].clone();
        manifest.encryption_information.key_access = sids
            .iter()
            .enumerate()
            .map(|(i, sid)| KeyAccess {
                url: format!("http://kas{i}"),
                sid: sid.map(str::to_string),
                ..template.clone()
            })
            .collect();
        manifest
    }

    #[test]
    fn one_share_is_the_key() {
        let key = [7u8; 32];
        let shares = split_key(&key, 1).unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].as_slice(), &key);
    }

    #[test]
    fn shares_xor_back_to_the_key() {
        let key: [u8; 32] = rand::random();
        let shares = split_key(&key, 3).unwrap();
        assert_eq!(shares.len(), 3);
        assert!(shares.iter().all(|s| s.len() == 32));
        assert_ne!(shares[0].as_slice(), &key);
        assert_eq!(combine_shares(&shares).unwrap().as_slice(), &key);
    }

    #[test]
    fn zero_shares_and_ragged_shares_are_refused() {
        assert!(split_key(&[1u8; 32], 0).is_err());
        assert!(combine_shares(&[]).is_err());
        let ragged = vec![Zeroizing::new(vec![1u8; 32]), Zeroizing::new(vec![2u8; 16])];
        assert!(combine_shares(&ragged).is_err());
    }

    #[test]
    fn groups_follow_split_ids_in_manifest_order() {
        let manifest = manifest_with_sids(&[Some("b"), Some("a"), Some("b")]);
        let groups = split_groups(&manifest);
        assert_eq!(
            groups,
            vec![
                SplitGroup {
                    split_id: "b".to_string(),
                    key_access_indexes: vec![0, 2],
                },
                SplitGroup {
                    split_id: "a".to_string(),
                    key_access_indexes: vec![1],
                },
            ]
        );
        let single = manifest_with_sids(&[None]);
        assert_eq!(split_groups(&single)[0].split_id, "");
    }

    #[tokio::test]
    async fn unwrap_xors_one_share_per_split_and_tries_alternatives() {
        let key: [u8; 32] = rand::random();
        let shares = split_key(&key, 2).unwrap();
        // Split "x" has two KAOs; the first one's KAS refuses.
        let manifest = manifest_with_sids(&[Some("x"), Some("x"), Some("y")]);
        let mut calls = Vec::new();
        let recovered = unwrap_split_payload_key(&manifest, |index| {
            calls.push(index);
            let result = match index {
                0 => Err(KasError::AccessDenied {
                    resource: "key".to_string(),
                    reason: "no".to_string(),
                }),
                1 => Ok(shares[0].to_vec()),
                _ => Ok(shares[1].to_vec()),
            };
            async move { result }
        })
        .await
        .unwrap();
        assert_eq!(recovered.as_slice(), &key);
        assert_eq!(calls, vec![0, 1, 2]);
    }

    #[tokio::test]
    async fn a_split_with_no_working_kao_fails() {
        let manifest = manifest_with_sids(&[Some("x"), Some("y")]);
        let err = unwrap_split_payload_key(&manifest, |index| {
            let result = if index == 0 {
                Ok(vec![1u8; 32])
            } else {
                Err(KasError::AccessDenied {
                    resource: "key".to_string(),
                    reason: "denied".to_string(),
                })
            };
            async move { result }
        })
        .await
        .unwrap_err();
        assert!(matches!(err, KasError::AccessDenied { .. }));
    }
}
