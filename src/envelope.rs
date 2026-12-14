//! Which envelope a secret travels in.
//!
//! Every secret this node sends — a partial to the coordinator, a share to a joining node, a
//! DKG round-1 p2p share, an app key to a consumer — goes through [`seal_for`], and every one
//! it receives through [`open_own`], or [`open_reply`] when it is the answer to a request this
//! node made. Before, each was ECIES to the recipient's secp256k1 key
//! alone, whose public half is public: recorded today, it opens the day a quantum computer
//! recovers that key. Now it is hybrid (secp256k1 ECDH + ML-KEM-768, [`hybrid_kem`]) whenever
//! the recipient has an ML-KEM key this node can trust, and ECIES only for a recipient that
//! predates them — which `[pq]` can refuse.
//!
//! A peer's ML-KEM key reaches us as a [`KemKey`]: the key, when it was signed, and the peer's
//! node-key signature over both. One that does not verify against the node it is attributed
//! to is ignored, and of two that do the later one wins ([`learn_kem`]). The worst a wire
//! attacker does by tampering is force the ECIES fallback — to the peer's secp256k1 key,
//! which the peer table only ever takes from the peer's own signature or checks against its
//! address — and `require_cluster` closes that.
//!
//! No secret goes to a node's standing key any more. A node that asks for a secret — a
//! partial, its share — makes a fresh key for that one request ([`request_kem`]) and drops it
//! once the answer is open. A DKG round-1 share is pushed, not asked for, so each participant
//! announces a fresh key for the session before round 1 ([`session_kem`], checked with
//! [`verified_session_kem`]) and drops it once round 1 is in. Whoever takes a node later then
//! cannot open what it was sent before. The standing key is left to say that the node speaks
//! hybrid, and as the key to answer a request that offers none — which `require_cluster`
//! refuses.
//!
//! Every message is sealed under a context naming what it is (`hybrid_kem::CONTEXT_*`), so
//! one kind cannot be passed off as another.

use crate::auth::recover_signer_address;
use crate::crypto::{ecies_decrypt, ecies_encrypt, sign_bytes};
use crate::error::KmsError;
use crate::grpc::proto::KemKey;
use crate::hybrid_kem::{self, KemKeyPair, Recipient, KEM_PUBLIC_KEY_LEN};
pub use crate::hybrid_kem::{
    CONTEXT_KMS_APP_KEY, CONTEXT_KMS_DKG_P2P, CONTEXT_KMS_PARTIAL, CONTEXT_KMS_SHARD,
};
use crate::tee::NodeKey;

/// Encrypt `plaintext` for a recipient known by its secp256k1 public key and, if it has one,
/// its ML-KEM key. Without an ML-KEM key this falls back to ECIES — unless `require_pq`.
pub fn seal_for(
    ec_public_key: &[u8],
    kem_public_key: Option<&[u8]>,
    require_pq: bool,
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, KmsError> {
    match kem_public_key {
        Some(kem) => hybrid_kem::seal(
            Recipient {
                ec_public_key,
                kem_public_key: kem,
            },
            context,
            plaintext,
        )
        .map_err(|e| KmsError::CryptoError(format!("hybrid encrypt failed: {e}"))),
        None if require_pq => Err(KmsError::CryptoError(
            "recipient has no ML-KEM key and [pq] refuses ECIES".into(),
        )),
        None => ecies_encrypt(ec_public_key, plaintext),
    }
}

/// Decrypt a ciphertext sent to this node, in whichever envelope it arrived. ECIES is refused
/// under `require_pq`, so a sender cannot downgrade us by leaving our ML-KEM key out.
pub fn open_own(
    node: &NodeKey,
    require_pq: bool,
    context: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>, KmsError> {
    open_reply(node, &node.kem, require_pq, context, blob)
}

/// [`open_own`], for the answer to a request that offered `kem` ([`request_kem`]) rather
/// than the node's standing ML-KEM key. The secp256k1 half is the node key either way.
pub fn open_reply(
    node: &NodeKey,
    kem: &KemKeyPair,
    require_pq: bool,
    context: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>, KmsError> {
    if hybrid_kem::is_hybrid(blob) {
        hybrid_kem::open(&node.private_key, kem, context, blob)
            .map_err(|e| KmsError::CryptoError(format!("hybrid decrypt failed: {e}")))
    } else if require_pq {
        Err(KmsError::CryptoError(
            "received ECIES where [pq] requires hybrid encryption".into(),
        ))
    } else {
        ecies_decrypt(&node.private_key, blob)
    }
}

/// Which ML-KEM key a signature vouches for: a node's standing key, or one made for a single
/// request. Each is signed under its own tag, so that a request's key cannot be swapped for the
/// standing one (which lives as long as the node's root) on the way: the answer would then open
/// for whoever takes that node later, which the request's key exists to prevent.
#[derive(Clone, Copy)]
enum KemUse {
    Standing,
    Request,
}

/// What a node signs to vouch for its ML-KEM key. Fixed layout: tag, 20-byte address, 8-byte
/// time, 32-byte digest.
fn kem_key_message(
    kem_use: KemUse,
    eth_addr: &[u8; 20],
    signed_at: u64,
    kem_public_key: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(19 + 20 + 8 + 32);
    m.extend_from_slice(match kem_use {
        KemUse::Standing => b"kms-kem:v1:".as_slice(),
        KemUse::Request => b"kms-kem-request:v1:".as_slice(),
    });
    m.extend_from_slice(eth_addr);
    m.extend_from_slice(&signed_at.to_be_bytes());
    m.extend_from_slice(&hybrid_kem::kem_public_key_digest(kem_public_key));
    m
}

/// This node's standing ML-KEM key, signed now with its node key: what it gossips, to say it
/// speaks hybrid. Nothing is sealed to it but the answer to a request that offers no key of
/// its own, and `require_cluster` refuses that.
pub fn own_kem_key(node: &NodeKey) -> Result<KemKey, KmsError> {
    signed_kem_key(KemUse::Standing, node, &node.kem)
}

/// A fresh ML-KEM key pair for one request, and the signed [`KemKey`] that offers it. The
/// answer comes back sealed to it; open it with [`open_reply`], then drop the pair.
pub fn request_kem(node: &NodeKey) -> Result<(KemKeyPair, KemKey), KmsError> {
    let pair = KemKeyPair::generate();
    let offer = signed_kem_key(KemUse::Request, node, &pair)?;
    Ok((pair, offer))
}

/// What a node signs for the ML-KEM key it announces for one DKG or reshare session. Its own
/// tag, so a session key cannot be passed off as a standing or request key, nor the other
/// way round, and the session id, so it is good for that session only.
fn session_kem_message(
    eth_addr: &[u8; 20],
    session_id: &str,
    signed_at: u64,
    kem_public_key: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(19 + 20 + 8 + 4 + session_id.len() + 32);
    m.extend_from_slice(b"kms-kem-session:v1:");
    m.extend_from_slice(eth_addr);
    m.extend_from_slice(&signed_at.to_be_bytes());
    m.extend_from_slice(&(session_id.len() as u32).to_be_bytes());
    m.extend_from_slice(session_id.as_bytes());
    m.extend_from_slice(&hybrid_kem::kem_public_key_digest(kem_public_key));
    m
}

/// A fresh ML-KEM key pair for one DKG or reshare session, and the signed [`KemKey`] that
/// announces it in round 0. Round-1 shares come sealed to it; drop the pair once they are
/// open.
pub fn session_kem(node: &NodeKey, session_id: &str) -> Result<(KemKeyPair, KemKey), KmsError> {
    let pair = KemKeyPair::generate();
    let public_key = pair.public_key().to_vec();
    let signed_at = chrono::Utc::now().timestamp().max(0) as u64;
    let signature = sign_bytes(
        &node.private_key,
        &session_kem_message(&node.eth_address, session_id, signed_at, &public_key),
    )
    .map_err(|e| KmsError::CryptoError(format!("signing a session ML-KEM key: {e}")))?;
    Ok((
        pair,
        KemKey {
            public_key,
            signature,
            signed_at,
        },
    ))
}

/// The public key a peer announced for `session_id`, if the node at `eth_addr` signed it for
/// this session and within `tolerance_secs` of `now`. The time bound keeps an announcement
/// recorded in an earlier attempt at the same session from being replayed into a later one.
pub fn verified_session_kem(
    eth_addr: &[u8; 20],
    session_id: &str,
    kem: &KemKey,
    now: i64,
    tolerance_secs: i64,
) -> Result<Vec<u8>, String> {
    if kem.public_key.len() != KEM_PUBLIC_KEY_LEN {
        return Err(format!("ML-KEM key of {} bytes", kem.public_key.len()));
    }
    if (now - kem.signed_at as i64).abs() > tolerance_secs {
        return Err(format!("signed at {}, now {}", kem.signed_at, now));
    }
    let signer = recover_signer_address(
        &session_kem_message(eth_addr, session_id, kem.signed_at, &kem.public_key),
        &kem.signature,
    )
    .map_err(|e| format!("bad signature: {e}"))?;
    if signer.0 != *eth_addr {
        return Err(format!("signed by {signer:?}"));
    }
    Ok(kem.public_key.clone())
}

fn signed_kem_key(kem_use: KemUse, node: &NodeKey, kem: &KemKeyPair) -> Result<KemKey, KmsError> {
    let public_key = kem.public_key().to_vec();
    let signed_at = chrono::Utc::now().timestamp().max(0) as u64;
    let signature = sign_bytes(
        &node.private_key,
        &kem_key_message(kem_use, &node.eth_address, signed_at, &public_key),
    )
    .map_err(|e| KmsError::CryptoError(format!("signing an ML-KEM key: {e}")))?;
    Ok(KemKey {
        public_key,
        signature,
        signed_at,
    })
}

/// What a peer-table entry learns from a gossiped key: the latest one its node signed wins.
///
/// `offered` must already have passed [`verified_kem_key`]. `from_owner` is true when the
/// node itself pushed it to us; a push that carries no key at all means the node now runs a
/// build without one (a rollback), so its old key is dropped, and `floor` keeps relays from
/// bringing back anything it signed before `now`.
pub fn learn_kem(
    known: &mut Option<KemKey>,
    floor: &mut u64,
    offered: Option<KemKey>,
    from_owner: bool,
    now: u64,
) {
    match offered {
        Some(k) => {
            let newer = known.as_ref().is_none_or(|c| k.signed_at >= c.signed_at);
            if k.signed_at >= *floor && newer {
                *known = Some(k);
            }
        }
        None if from_owner => {
            *known = None;
            *floor = now;
        }
        None => {}
    }
}

/// `kem`, if it holds an ML-KEM public key and the node at `eth_addr` signed it. `None` for an
/// absent key (a peer that predates them) and — logged — for one that does not verify. The
/// signature is kept, so a key relayed through gossip can be checked again by whoever gets it.
pub fn verified_kem_key(eth_addr: &[u8; 20], kem: Option<&KemKey>) -> Option<KemKey> {
    verified(KemUse::Standing, eth_addr, kem)
}

/// [`verified_kem_key`] for the key a request offers: one signed as a request's, never a
/// node's standing key.
pub fn verified_request_kem_key(eth_addr: &[u8; 20], kem: Option<&KemKey>) -> Option<KemKey> {
    verified(KemUse::Request, eth_addr, kem)
}

fn verified(kem_use: KemUse, eth_addr: &[u8; 20], kem: Option<&KemKey>) -> Option<KemKey> {
    let kem = kem?;
    if kem.public_key.is_empty() {
        return None;
    }
    if kem.public_key.len() != KEM_PUBLIC_KEY_LEN {
        tracing::warn!(peer = %hex::encode(eth_addr), len = kem.public_key.len(), "ML-KEM key of the wrong length ignored");
        return None;
    }
    match recover_signer_address(
        &kem_key_message(kem_use, eth_addr, kem.signed_at, &kem.public_key),
        &kem.signature,
    ) {
        Ok(signer) if signer.0 == *eth_addr => Some(kem.clone()),
        Ok(signer) => {
            tracing::warn!(peer = %hex::encode(eth_addr), signer = ?signer, "ML-KEM key signed by another node ignored");
            None
        }
        Err(e) => {
            tracing::warn!(peer = %hex::encode(eth_addr), error = %e, "ML-KEM key with a bad signature ignored");
            None
        }
    }
}

/// The message a consumer signs (EIP-191) to vouch for the ML-KEM key in its /app-key request,
/// with the same key as the request itself. Text, as the request signature is.
pub fn consumer_kem_message(timestamp: i64, kem_public_key: &[u8]) -> String {
    format!(
        "GetSecretResourceKem:{}:{}",
        timestamp,
        hex::encode(hybrid_kem::kem_public_key_digest(kem_public_key))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(seed: u8) -> NodeKey {
        let sk = [seed; 32];
        let pk = crate::crypto::pubkey_from_private(&sk).unwrap();
        let addr: [u8; 20] = crate::auth::eth_address_from_pubkey(&pk).0;
        NodeKey::new(sk, addr, Some(&[seed.wrapping_add(1); 32]))
    }

    fn ec_public(node: &NodeKey) -> Vec<u8> {
        crate::crypto::pubkey_from_private(&node.private_key).unwrap()
    }

    #[test]
    fn hybrid_when_the_recipient_has_an_ml_kem_key() {
        let bob = node(7);
        let blob = seal_for(
            &ec_public(&bob),
            Some(bob.kem.public_key()),
            false,
            CONTEXT_KMS_SHARD,
            b"share",
        )
        .unwrap();
        assert!(hybrid_kem::is_hybrid(&blob));
        assert_eq!(
            open_own(&bob, true, CONTEXT_KMS_SHARD, &blob).unwrap(),
            b"share"
        );
        // Not as another kind of message.
        assert!(open_own(&bob, true, CONTEXT_KMS_PARTIAL, &blob).is_err());
    }

    #[test]
    fn ecies_only_when_allowed() {
        let bob = node(7);
        let blob = seal_for(&ec_public(&bob), None, false, CONTEXT_KMS_SHARD, b"share").unwrap();
        assert!(!hybrid_kem::is_hybrid(&blob));
        assert_eq!(
            open_own(&bob, false, CONTEXT_KMS_SHARD, &blob).unwrap(),
            b"share"
        );
        // Under require_pq neither side takes ECIES.
        assert!(open_own(&bob, true, CONTEXT_KMS_SHARD, &blob).is_err());
        assert!(seal_for(&ec_public(&bob), None, true, CONTEXT_KMS_SHARD, b"share").is_err());
    }

    #[test]
    fn a_kem_key_is_taken_only_from_the_node_that_signed_it() {
        let alice = node(7);
        let mallory = node(9);
        let vouched = own_kem_key(&alice).unwrap();
        assert_eq!(
            verified_kem_key(&alice.eth_address, Some(&vouched)).map(|k| k.public_key),
            Some(alice.kem.public_key().to_vec())
        );
        // Alice's signed key attributed to Mallory, or Mallory's key under Alice's name.
        assert_eq!(verified_kem_key(&mallory.eth_address, Some(&vouched)), None);
        let forged = KemKey {
            public_key: mallory.kem.public_key().to_vec(),
            ..vouched.clone()
        };
        // Nor with its time moved: the time is signed too.
        let redated = KemKey {
            signed_at: vouched.signed_at + 1,
            ..vouched.clone()
        };
        assert_eq!(verified_kem_key(&alice.eth_address, Some(&redated)), None);
        assert_eq!(verified_kem_key(&alice.eth_address, Some(&forged)), None);
        assert_eq!(verified_kem_key(&alice.eth_address, None), None);
        assert_eq!(
            verified_kem_key(&alice.eth_address, Some(&KemKey::default())),
            None
        );
    }

    #[test]
    fn a_request_offers_a_key_of_its_own_and_only_that_key_opens_the_answer() {
        let alice = node(7);
        let bob = node(9);
        let (pair, offer) = request_kem(&alice).unwrap();
        // Vouched for by Alice like her standing key, but not that key — and fresh each time.
        let offered = verified_request_kem_key(&alice.eth_address, Some(&offer)).unwrap();
        // A request's key is not a standing key, and a standing key is not a request's.
        assert_eq!(verified_kem_key(&alice.eth_address, Some(&offer)), None);
        let standing = own_kem_key(&alice).unwrap();
        assert_eq!(verified_request_kem_key(&alice.eth_address, Some(&standing)), None);
        assert_eq!(offered.public_key, pair.public_key());
        assert_ne!(offered.public_key, alice.kem.public_key());
        assert_ne!(
            request_kem(&alice).unwrap().1.public_key,
            offered.public_key
        );
        assert_eq!(verified_request_kem_key(&bob.eth_address, Some(&offer)), None);

        // What Bob seals to the offer opens with the request's pair, not Alice's standing key.
        let blob = seal_for(
            &ec_public(&alice),
            Some(&offered.public_key),
            true,
            CONTEXT_KMS_PARTIAL,
            b"partial",
        )
        .unwrap();
        assert_eq!(
            open_reply(&alice, &pair, true, CONTEXT_KMS_PARTIAL, &blob).unwrap(),
            b"partial"
        );
        assert!(open_own(&alice, true, CONTEXT_KMS_PARTIAL, &blob).is_err());

        // An answer from a node that predates ML-KEM still opens, unless [pq] refuses it.
        let old = seal_for(&ec_public(&alice), None, false, CONTEXT_KMS_PARTIAL, b"p").unwrap();
        assert_eq!(
            open_reply(&alice, &pair, false, CONTEXT_KMS_PARTIAL, &old).unwrap(),
            b"p"
        );
        assert!(open_reply(&alice, &pair, true, CONTEXT_KMS_PARTIAL, &old).is_err());
    }

    #[test]
    fn a_session_key_is_good_for_its_session_and_node_only() {
        let alice = node(7);
        let mallory = node(9);
        let now = chrono::Utc::now().timestamp();
        let sid = "reshare:0g-kms:4:ab";
        let (pair, offer) = session_kem(&alice, sid).unwrap();
        let ok = |addr: &[u8; 20], sid: &str, k: &KemKey, at: i64| {
            verified_session_kem(addr, sid, k, at, 300).is_ok()
        };
        assert_eq!(
            verified_session_kem(&alice.eth_address, sid, &offer, now, 300).unwrap(),
            pair.public_key()
        );
        // Fresh each session, and never the standing key.
        assert_ne!(offer.public_key, alice.kem.public_key());
        assert_ne!(
            session_kem(&alice, sid).unwrap().1.public_key,
            offer.public_key
        );
        // Not for another session, nor as another node's, nor long after it was signed.
        assert!(!ok(&alice.eth_address, "reshare:0g-kms:5:ab", &offer, now));
        assert!(!ok(&mallory.eth_address, sid, &offer, now));
        assert!(!ok(&alice.eth_address, sid, &offer, now + 301));
        // Nor with the key or the time changed.
        let swapped = KemKey {
            public_key: mallory.kem.public_key().to_vec(),
            ..offer.clone()
        };
        assert!(!ok(&alice.eth_address, sid, &swapped, now));
        let redated = KemKey {
            signed_at: offer.signed_at + 1,
            ..offer.clone()
        };
        assert!(!ok(&alice.eth_address, sid, &redated, now));
        // A standing or request key, signed under the other tag, is not a session key.
        let standing = own_kem_key(&alice).unwrap();
        assert!(!ok(&alice.eth_address, sid, &standing, now));
        assert_eq!(verified_kem_key(&alice.eth_address, Some(&offer)), None);

        // A share sealed to it opens with the session pair only.
        let blob = seal_for(
            &ec_public(&alice),
            Some(&offer.public_key),
            true,
            CONTEXT_KMS_DKG_P2P,
            b"share",
        )
        .unwrap();
        assert_eq!(
            open_reply(&alice, &pair, true, CONTEXT_KMS_DKG_P2P, &blob).unwrap(),
            b"share"
        );
        assert!(open_own(&alice, true, CONTEXT_KMS_DKG_P2P, &blob).is_err());
    }

    fn key_at(signed_at: u64) -> KemKey {
        KemKey {
            public_key: vec![signed_at as u8],
            signature: Vec::new(),
            signed_at,
        }
    }

    #[test]
    fn the_latest_signed_key_wins_and_a_keyless_push_from_its_owner_retires_it() {
        let (mut known, mut floor) = (None, 0u64);
        learn_kem(&mut known, &mut floor, Some(key_at(100)), false, 0);
        // An older key — a replay, or a relay that has not caught up — does not displace it.
        learn_kem(&mut known, &mut floor, Some(key_at(90)), true, 0);
        assert_eq!(known.as_ref().map(|k| k.signed_at), Some(100));
        learn_kem(&mut known, &mut floor, Some(key_at(120)), false, 0);
        assert_eq!(known.as_ref().map(|k| k.signed_at), Some(120));
        // A relay with no key changes nothing; the owner's own keyless push retires the key…
        learn_kem(&mut known, &mut floor, None, false, 200);
        assert!(known.is_some());
        learn_kem(&mut known, &mut floor, None, true, 200);
        assert!(known.is_none());
        // …and relays cannot bring back a key signed before that.
        learn_kem(&mut known, &mut floor, Some(key_at(120)), false, 210);
        assert!(known.is_none());
        // A key the node signs after it (upgraded again) is taken.
        learn_kem(&mut known, &mut floor, Some(key_at(230)), false, 230);
        assert_eq!(known.as_ref().map(|k| k.signed_at), Some(230));
    }

    #[test]
    fn the_root_secret_fixes_the_kem_key_and_its_absence_does_not() {
        let a = NodeKey::new([7; 32], [0; 20], Some(&[1; 32]));
        let b = NodeKey::new([7; 32], [0; 20], Some(&[1; 32]));
        assert_eq!(a.kem.public_key(), b.kem.public_key());
        assert!(a.seal_key.is_some());
        let c = NodeKey::new([7; 32], [0; 20], None);
        let d = NodeKey::new([7; 32], [0; 20], None);
        assert_ne!(c.kem.public_key(), d.kem.public_key());
        assert!(c.seal_key.is_none());
    }
}
