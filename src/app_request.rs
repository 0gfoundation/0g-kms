//! The /app-key request behind a derivation, as its requester signed it (proto `AppRequest`).
//!
//! The coordinator of a derivation forwards it with every partial request, and each node checks
//! it before answering: that an app asked for this (app_id, material) — and, for a K answer, for
//! a version-2 key — within the timestamp window, signed by one of the app's on-chain signers
//! that passes the attestation gate. Before, a node answered any registered node for any
//! (app_id, material), so whoever held one node's key could collect partials for every key of
//! every app, threshold or not.
//!
//! What a node can still do on its own is limited to requests that reach it: a coordinator sees
//! the key it derives, and a node sent a request to answer for could try to coordinate it too —
//! which is why a node serves each request for the first coordinator that brings it only.

use std::time::Duration;

use ethers::types::Address;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha3::{Digest, Keccak256};
use tonic::Status;

use crate::auth::{first_user, replay_key, valid_nonce, AuthContext};
use crate::grpc::proto::AppRequest;
use crate::server::AppState;

/// Signed over "GetSecretResource:{timestamp}" only: tapp-server < 0.12.0.
pub const SCHEME_TIMESTAMP_ONLY: u32 = 1;
/// Signed over the whole request ([`message_v2`]).
pub const SCHEME_FULL: u32 = 2;

/// Domain of the record of which coordinator a request was first used by (`auth::first_user`).
/// The coordinator that takes it at /app-key records itself.
pub const USED_BY: &str = "app-request";

/// The message an /app-key requester signs (EIP-191 personal_sign) in scheme 2: every field the
/// answer depends on. `app_id` is last because it is the one field that may contain ':'.
pub fn message_v2(
    app_id: &str,
    material: &[u8],
    timestamp: i64,
    nonce: &str,
    version: u32,
    pubkey: &[u8],
    kem_sha256: &[u8],
) -> String {
    format!(
        "GetSecretResource:v2:{timestamp}:{nonce}:{version}:{}:{}:{}:{app_id}",
        hex::encode(material),
        hex::encode(pubkey),
        hex::encode(kem_sha256),
    )
}

/// The message `r` says its requester signed, for a derivation of (app_id, material).
pub fn signed_message(r: &AppRequest, app_id: &str, material: &[u8]) -> Result<String, String> {
    match r.scheme {
        SCHEME_TIMESTAMP_ONLY => Ok(format!("GetSecretResource:{}", r.timestamp)),
        SCHEME_FULL => {
            if !valid_nonce(&r.nonce) {
                return Err("nonce must be 16 to 64 hex digits".into());
            }
            if r.pubkey.len() != 65 {
                return Err("pubkey must be 65 bytes".into());
            }
            if !(r.kem_sha256.is_empty() || r.kem_sha256.len() == 32) {
                return Err("kem_sha256 must be 32 bytes or empty".into());
            }
            Ok(message_v2(
                app_id,
                material,
                r.timestamp,
                &r.nonce,
                r.version,
                &r.pubkey,
                &r.kem_sha256,
            ))
        }
        s => Err(format!("unknown app request scheme {s}")),
    }
}

/// The signer of an EIP-191 personal_sign signature (r ‖ s ‖ v, v either 0/1 or 27/28) over
/// `message` — compatible with wallet.signMessage, personal_sign and `cast wallet sign`.
pub fn recover_eip191(message: &str, sig: &[u8]) -> Result<Address, String> {
    if sig.len() != 65 {
        return Err(format!(
            "signature must be 65 bytes (r||s||v), got {}",
            sig.len()
        ));
    }
    let prefixed = format!("\x19Ethereum Signed Message:\n{}{}", message.len(), message);
    let hash = Keccak256::digest(prefixed.as_bytes());
    let signature =
        Signature::from_slice(&sig[..64]).map_err(|_| "cannot parse r||s".to_string())?;
    let rid = match sig[64] {
        v @ (0 | 1) => v,
        v @ (27 | 28) => v - 27,
        v => return Err(format!("invalid v byte: {v}")),
    };
    let rid = RecoveryId::try_from(rid).map_err(|_| "invalid recovery id".to_string())?;
    let key = VerifyingKey::recover_from_prehash(&hash, &signature, rid)
        .map_err(|_| "cannot recover signer".to_string())?;
    Ok(crate::auth::eth_address_from_pubkey(
        key.to_encoded_point(false).as_bytes(),
    ))
}

/// A node asked by `coordinator` for its part of the (app_id, material) derivation checks the
/// request behind it. `k`: the part is a K answer, which only a version-2 request may have.
pub async fn check_forwarded(
    state: &AppState,
    coordinator: &AuthContext,
    app_id: &str,
    material: &[u8],
    request: Option<&AppRequest>,
    k: bool,
) -> Result<(), Status> {
    let cfg = &state.config;
    // A K answer only ever goes to a coordinator that signs in full and forwards the app's
    // request: every build that can hold K does both, so nothing that legitimately asks is
    // refused, while one node's key can no longer collect K answers for any key it likes.
    if k && !coordinator.full {
        return Err(Status::permission_denied(
            "a K answer is only for a node that signs its calls in full",
        ));
    }
    let Some(r) = request else {
        // A coordinator that predates forwarding sends none, and is answered as before until
        // [auth] require_full_cluster. One that signs its calls in full always sends one.
        if k || coordinator.full || cfg.auth.require_full_cluster {
            return Err(Status::permission_denied(
                "the partial request carries no app request: this node answers only for keys an \
                 app asked for",
            ));
        }
        return Ok(());
    };
    let refuse = |why: String| Status::permission_denied(format!("app request: {why}"));

    let tolerance = cfg.server.timestamp_tolerance_secs;
    let now = chrono::Utc::now().timestamp();
    if (now - r.timestamp).abs() > tolerance {
        return Err(refuse(format!(
            "timestamp {} too far from now ({now})",
            r.timestamp
        )));
    }
    if r.scheme == SCHEME_TIMESTAMP_ONLY && cfg.auth.require_full_consumers {
        return Err(refuse(
            "signed over its timestamp only, and [auth] require_full_consumers is on".into(),
        ));
    }
    if k && !(r.scheme == SCHEME_FULL && r.version == 2) {
        return Err(refuse(
            "a K answer is only for a request for a version-2 key".into(),
        ));
    }
    let message = signed_message(r, app_id, material).map_err(refuse)?;
    let signer = recover_eip191(&message, &r.signature).map_err(refuse)?;

    let signers = crate::chain::get_signer_addresses_for(
        &cfg.chain.rpc_url,
        &cfg.chain.contract_address,
        app_id,
        &signer,
    )
    .await
    .map_err(|e| Status::unavailable(format!("app request: signer lookup failed: {e}")))?;
    if !signers.contains(&signer) {
        // Also what a request altered on the way looks like: its message recovers to someone
        // else.
        return Err(refuse(format!(
            "not signed by a signer of app {app_id} (recovered {signer:?})"
        )));
    }
    crate::verifier::require_verified(app_id, &signer, Duration::ZERO)
        .await
        .map_err(|reason| refuse(format!("attestation gate: {reason}")))?;

    // A request signed over its timestamp only names no material, so cannot be told apart from
    // another one of the same second: it is not tracked.
    if r.scheme == SCHEME_FULL {
        let key = replay_key(USED_BY, &signer, message.as_bytes());
        first_user(key, coordinator.caller_eth_addr, r.timestamp, tolerance).map_err(|first| {
            refuse(format!(
                "already brought here by {first:?}; it is served for one coordinator only"
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    fn eip191_sign(key: &SigningKey, message: &str) -> Vec<u8> {
        let prefixed = format!("\x19Ethereum Signed Message:\n{}{}", message.len(), message);
        let hash = Keccak256::digest(prefixed.as_bytes());
        let (sig, rid) = key.sign_prehash_recoverable(&hash).unwrap();
        let mut out = sig.to_bytes().to_vec();
        out.push(rid.to_byte() + 27);
        out
    }

    fn address(key: &SigningKey) -> Address {
        crate::auth::eth_address_from_pubkey(key.verifying_key().to_encoded_point(false).as_bytes())
    }

    /// The exact text tapp-server signs. A change here is a change of wire format: tapp-server's
    /// kms_client builds the same string, and its test pins the same value.
    #[test]
    fn the_full_message_is_pinned() {
        let m = message_v2(
            "app:with:colons",
            &[0xab, 0xcd],
            1_700_000_000,
            "00112233445566778899aabbccddeeff",
            2,
            &[4u8; 65],
            // sha256 of an ML-KEM key of 1184 bytes 0x07, as tapp-server's test hashes it.
            &hex::decode("23d14211db431ee6c40bbd452e0484443668c9e30415aef5fba87cf2789e7112")
                .unwrap(),
        );
        // tapp-server's kms_client test `the_full_request_message_matches_the_kms` pins the
        // same string.
        assert_eq!(
            m,
            format!(
                "GetSecretResource:v2:1700000000:00112233445566778899aabbccddeeff:2:abcd:{}:\
                 23d14211db431ee6c40bbd452e0484443668c9e30415aef5fba87cf2789e7112:app:with:colons",
                "04".repeat(65)
            )
        );
        // No material and no ML-KEM key: empty fields, still unambiguous.
        assert_eq!(
            message_v2(
                "a",
                &[],
                1,
                "00112233445566778899aabbccddeeff",
                1,
                &[4u8; 65],
                &[]
            ),
            format!(
                "GetSecretResource:v2:1:00112233445566778899aabbccddeeff:1::{}::a",
                "04".repeat(65)
            )
        );
    }

    #[test]
    fn the_signature_covers_every_field() {
        let key = SigningKey::random(&mut rand::thread_rng());
        let base = AppRequest {
            scheme: SCHEME_FULL,
            timestamp: 1_700_000_000,
            nonce: "00112233445566778899aabbccddeeff".into(),
            version: 2,
            pubkey: vec![4u8; 65],
            kem_sha256: vec![7u8; 32],
            signature: Vec::new(),
        };
        let sign = |r: &AppRequest| {
            let mut r = r.clone();
            r.signature = eip191_sign(&key, &signed_message(&r, "app", b"fde").unwrap());
            r
        };
        let signed = sign(&base);
        let who = |r: &AppRequest, app: &str, material: &[u8]| {
            recover_eip191(&signed_message(r, app, material).unwrap(), &r.signature).unwrap()
        };
        assert_eq!(who(&signed, "app", b"fde"), address(&key));

        // Each change makes the signature recover to someone else.
        assert_ne!(who(&signed, "other-app", b"fde"), address(&key));
        assert_ne!(who(&signed, "app", b"other"), address(&key));
        let mut r = signed.clone();
        r.timestamp += 1;
        assert_ne!(who(&r, "app", b"fde"), address(&key));
        let mut r = signed.clone();
        r.nonce = "ffeeddccbbaa99887766554433221100".into();
        assert_ne!(who(&r, "app", b"fde"), address(&key));
        let mut r = signed.clone();
        r.version = 1;
        assert_ne!(who(&r, "app", b"fde"), address(&key));
        let mut r = signed.clone();
        r.pubkey[1] ^= 1;
        assert_ne!(who(&r, "app", b"fde"), address(&key));
        let mut r = signed.clone();
        r.kem_sha256 = Vec::new();
        assert_ne!(who(&r, "app", b"fde"), address(&key));
    }

    #[test]
    fn malformed_requests_are_refused_before_any_signature_check() {
        let ok = AppRequest {
            scheme: SCHEME_FULL,
            timestamp: 1,
            nonce: "00112233445566778899aabbccddeeff".into(),
            version: 1,
            pubkey: vec![4u8; 65],
            kem_sha256: Vec::new(),
            signature: Vec::new(),
        };
        assert!(signed_message(&ok, "a", b"").is_ok());
        for bad in [
            AppRequest {
                nonce: "short".into(),
                ..ok.clone()
            },
            AppRequest {
                nonce: "0011223344556677:8899aabbccddeeff".into(),
                ..ok.clone()
            },
            AppRequest {
                pubkey: vec![4u8; 33],
                ..ok.clone()
            },
            AppRequest {
                kem_sha256: vec![1u8; 31],
                ..ok.clone()
            },
            AppRequest {
                scheme: 3,
                ..ok.clone()
            },
        ] {
            assert!(signed_message(&bad, "a", b"").is_err(), "{bad:?}");
        }
        // Scheme 1 names nothing but its timestamp.
        let old = AppRequest {
            scheme: SCHEME_TIMESTAMP_ONLY,
            timestamp: 42,
            ..Default::default()
        };
        assert_eq!(
            signed_message(&old, "a", b"x").unwrap(),
            "GetSecretResource:42"
        );
    }

    #[test]
    fn eip191_accepts_both_v_conventions() {
        let key = SigningKey::random(&mut rand::thread_rng());
        let mut sig = eip191_sign(&key, "hello");
        assert_eq!(recover_eip191("hello", &sig).unwrap(), address(&key));
        sig[64] -= 27;
        assert_eq!(recover_eip191("hello", &sig).unwrap(), address(&key));
        sig[64] = 5;
        assert!(recover_eip191("hello", &sig).is_err());
        assert!(recover_eip191("hello", &sig[..64]).is_err());
    }
}
