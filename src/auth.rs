//! gRPC inter-node request authentication.
//!
//! Every inbound call carries, in gRPC metadata:
//!   "timestamp"    — Unix seconds as a decimal string
//!   "nonce"        — random hex, new for every call
//!   "signature-v2" — recoverable secp256k1 signature (hex, 65 bytes, keccak256 prehash) over
//!                    "kms:v2:{method}:{timestamp}:{nonce}:{sha256(request message) hex}"
//!   "signature"    — the same over "kms:{method}:{timestamp}" only: for nodes that predate
//!                    signature-v2, which is all they check
//!
//! A signature over method and timestamp alone can be lifted onto any other call of that method
//! for as long as the timestamp is accepted, so whoever sees one call can change what it says:
//! the addresses in a gossip push, a DKG message, the app and material of a partial request.
//! signature-v2 covers the request message as received ([`BodyDigestLayer`]), and a call signed
//! that way is accepted once.
//!
//! Verification:
//!   1. Range-check the timestamp (±timestamp_tolerance_secs).
//!   2. Recover the caller from signature-v2 — or, failing that, from signature, unless
//!      `[auth] require_full_cluster` or the caller has signed in full here before.
//!   3. getNodeList(own_app_id) on-chain must list the caller; the attestation gate must pass.
//!   4. signature-v2 only: refuse a call already accepted.
//!
//! On success returns the caller's recovered secp256k1 public key (65 bytes, uncompressed) and
//! eth address, so handlers can encrypt responses to it and update the peer table.
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, Result};
use ethers::types::Address;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use prost::Message;
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use tonic::{
    metadata::{MetadataMap, MetadataValue},
    Extensions, Request, Status,
};

use crate::chain::get_signer_addresses_for;
use crate::config::Config;
use crate::tee::NodeKey;

pub struct AuthContext {
    /// Caller's recovered secp256k1 public key (65 bytes, uncompressed, 0x04 prefix).
    pub caller_pubkey: Vec<u8>,
    /// Caller's Ethereum address derived from caller_pubkey.
    pub caller_eth_addr: Address,
    /// Signed in full (signature-v2). A build that does so also forwards the /app-key request
    /// behind each partial request it sends, so one that sends none is not to be served.
    pub full: bool,
    /// This call, for an answer to be signed under.
    pub call: CallId,
}

/// Names one signed call: sha256 of what its caller signed. The nonce in a call signed in full
/// makes it new every time, so an answer signed under it answers that call and no other.
pub type CallId = [u8; 32];

fn call_id(signed: &str) -> CallId {
    Sha256::digest(signed.as_bytes()).into()
}

/// What signature-v2 signs.
pub fn call_message_v2(
    method: &str,
    timestamp: i64,
    nonce: &str,
    body_sha256: &[u8; 32],
) -> String {
    format!(
        "kms:v2:{method}:{timestamp}:{nonce}:{}",
        hex::encode(body_sha256)
    )
}

/// A call to `method` carrying `msg`, from this node: signed in full, and — unless
/// `[auth] require_full_cluster` — over method and timestamp too, for peers that predate that.
pub fn signed_call<T: Message>(
    own: &NodeKey,
    config: &Config,
    method: &str,
    msg: T,
) -> Result<Request<T>> {
    signed_call_with_id(own, config, method, msg).map(|(request, _)| request)
}

/// [`signed_call`], and the id its answer is signed under.
pub fn signed_call_with_id<T: Message>(
    own: &NodeKey,
    config: &Config,
    method: &str,
    msg: T,
) -> Result<(Request<T>, CallId)> {
    let timestamp = chrono::Utc::now().timestamp();
    let nonce = hex::encode(rand::random::<[u8; 16]>());
    // tonic's prost codec writes exactly these bytes, which is what the peer hashes.
    let body: [u8; 32] = Sha256::digest(msg.encode_to_vec()).into();
    let signed = call_message_v2(method, timestamp, &nonce, &body);
    let v2 = crate::crypto::sign_bytes(&own.private_key, signed.as_bytes())?;
    let mut request = Request::new(msg);
    let md = request.metadata_mut();
    md.insert("timestamp", MetadataValue::try_from(timestamp.to_string())?);
    md.insert("nonce", MetadataValue::try_from(nonce)?);
    md.insert("signature-v2", MetadataValue::try_from(hex::encode(v2))?);
    if !config.auth.require_full_cluster {
        let old = crate::crypto::sign_request(&own.private_key, method, timestamp)?;
        md.insert("signature", MetadataValue::try_from(hex::encode(old))?);
    }
    Ok((request, call_id(&signed)))
}

/// Authenticate an inbound gRPC request.
/// `method` is the RPC name, e.g. "GetShardContribution".
pub async fn authenticate(
    metadata: &MetadataMap,
    extensions: &Extensions,
    method: &str,
    config: &Config,
) -> Result<AuthContext, Status> {
    let caller = recover_caller(metadata, extensions, method, config)?;
    let Caller {
        pubkey: caller_pubkey,
        addr: caller_eth_addr,
        full,
        message,
        timestamp,
    } = caller;

    // 3. On-chain membership.
    verify_on_chain(&caller_eth_addr, config)
        .await
        .map_err(|e| Status::unauthenticated(format!("on-chain verification failed: {}", e)))?;

    //    Attested admission (issue #14): the nodeList proves owner endorsement only. This is
    //    the committee-side gate — the one that stops a stolen owner key from registering a
    //    non-TEE "node" and collecting a share via rejoin. No-op until [verifier] is configured.
    //    No waiting for a lagging scan here: peer callers time out in seconds and retry.
    crate::verifier::require_verified(&config.tapp.app_id, &caller_eth_addr, Duration::ZERO)
        .await
        .map_err(|reason| Status::permission_denied(format!("attestation gate: {}", reason)))?;

    let call = call_id(&message);
    // 4. Once only. Recorded after the checks above, so only a member's calls take room here.
    if full {
        let key = replay_key("kms-call", &caller_eth_addr, message.as_bytes());
        if !first_use(key, timestamp, config.server.timestamp_tolerance_secs) {
            return Err(Status::unauthenticated(format!(
                "{method} from {caller_eth_addr:?} was already accepted: a replay"
            )));
        }
        mark_signs_in_full(caller_eth_addr);
    }

    Ok(AuthContext {
        caller_pubkey,
        caller_eth_addr,
        full,
        call,
    })
}

struct Caller {
    pubkey: Vec<u8>,
    addr: Address,
    full: bool,
    message: String,
    timestamp: i64,
}

/// Steps 1 and 2: who signed this call, and whether in full. No network.
fn recover_caller(
    metadata: &MetadataMap,
    extensions: &Extensions,
    method: &str,
    config: &Config,
) -> Result<Caller, Status> {
    let timestamp = metadata_text(metadata, "timestamp")?
        .parse::<i64>()
        .map_err(|_| Status::unauthenticated("'timestamp' is not a valid integer"))?;
    let now = chrono::Utc::now().timestamp();
    if (now - timestamp).abs() > config.server.timestamp_tolerance_secs {
        return Err(Status::unauthenticated(format!(
            "timestamp {} too far from now ({})",
            timestamp, now
        )));
    }

    let full = metadata.get("signature-v2").is_some();
    let (message, sig_bytes) = if full {
        let nonce = metadata_text(metadata, "nonce")?;
        if !valid_nonce(nonce) {
            return Err(Status::unauthenticated(
                "'nonce' must be 16 to 64 hex digits",
            ));
        }
        let body = extensions.get::<BodyDigest>().ok_or_else(|| {
            Status::unauthenticated("the request message could not be read to check its signature")
        })?;
        (
            call_message_v2(method, timestamp, nonce, &body.0),
            signature_bytes(metadata, "signature-v2")?,
        )
    } else {
        if config.auth.require_full_cluster {
            return Err(Status::unauthenticated(
                "this node accepts only calls signed in full (signature-v2): \
                 [auth] require_full_cluster",
            ));
        }
        (
            format!("kms:{}:{}", method, timestamp),
            signature_bytes(metadata, "signature")?,
        )
    };
    let pubkey = recover_pubkey(message.as_bytes(), &sig_bytes)
        .map_err(|e| Status::unauthenticated(format!("invalid signature: {}", e)))?;
    let addr = eth_address_from_pubkey(&pubkey);
    // Stripping signature-v2 from a call of a node that sends it must not get the rest of the
    // call past the old check, which does not cover it.
    if !full && signs_in_full(&addr) {
        return Err(Status::unauthenticated(format!(
            "{addr:?} signs its calls in full here; one signed over method and timestamp only is \
             refused"
        )));
    }
    Ok(Caller {
        pubkey,
        addr,
        full,
        message,
        timestamp,
    })
}

fn metadata_text<'a>(metadata: &'a MetadataMap, key: &str) -> Result<&'a str, Status> {
    metadata
        .get(key)
        .ok_or_else(|| Status::unauthenticated(format!("missing '{key}' metadata")))?
        .to_str()
        .map_err(|_| Status::unauthenticated(format!("'{key}' is not valid UTF-8")))
}

fn signature_bytes(metadata: &MetadataMap, key: &str) -> Result<Vec<u8>, Status> {
    let sig = hex::decode(metadata_text(metadata, key)?.trim_start_matches("0x"))
        .map_err(|_| Status::unauthenticated(format!("'{key}' is not valid hex")))?;
    if sig.len() != 65 {
        return Err(Status::unauthenticated(format!("'{key}' must be 65 bytes")));
    }
    Ok(sig)
}

/// 16 to 64 lowercase or uppercase hex digits: long enough not to repeat, and nothing that
/// could run into the next field of a signed message.
pub fn valid_nonce(nonce: &str) -> bool {
    (16..=64).contains(&nonce.len()) && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

// ─── The request message as received ─────────────────────────────────────────

/// sha256 of a call's request message as it came off the wire. Set by [`BodyDigestLayer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyDigest(pub [u8; 32]);

/// Puts a [`BodyDigest`] on every inbound call: sha256 over the gRPC message exactly as
/// received, which is what signature-v2 covers. Hashing the bytes received, rather than a
/// re-encoding of the decoded message, keeps a field this build does not know — sent by a later
/// one — inside the signature instead of breaking it.
#[derive(Clone, Copy, Default)]
pub struct BodyDigestLayer;

impl<S> tower::Layer<S> for BodyDigestLayer {
    type Service = BodyDigestService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        BodyDigestService { inner }
    }
}

#[derive(Clone)]
pub struct BodyDigestService<S> {
    inner: S,
}

/// The largest request body read for its digest: tonic's own limit on a decoded message
/// (4 MiB) and the 5-byte frame header. Inter-node messages are a few KB.
const MAX_CALL_BODY: usize = 4 * 1024 * 1024 + 5;

type HttpRequest = tonic::codegen::http::Request<tonic::transport::Body>;

impl<S> tower::Service<HttpRequest> for BodyDigestService<S>
where
    S: tower::Service<HttpRequest> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: HttpRequest) -> Self::Future {
        // Call the instance that was polled ready; leave a fresh clone in its place.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            let body = match read_capped(body, MAX_CALL_BODY).await {
                Some(bytes) => {
                    if let Some(d) = grpc_message_digest(&bytes) {
                        parts.extensions.insert(BodyDigest(d));
                    }
                    tonic::transport::Body::from(bytes)
                }
                // Unreadable or too large: no digest, so a call signed in full is refused, and
                // tonic fails any other on the empty body.
                None => tonic::transport::Body::empty(),
            };
            inner.call(HttpRequest::from_parts(parts, body)).await
        })
    }
}

async fn read_capped(mut body: tonic::transport::Body, cap: usize) -> Option<Vec<u8>> {
    use tonic::codegen::Body as _;
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.ok()?;
        if out.len() + chunk.len() > cap {
            return None;
        }
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

/// sha256 of the one message in a unary gRPC request body — a 0 compression flag, its length
/// as u32be, the message — or None for any other body.
pub fn grpc_message_digest(body: &[u8]) -> Option<[u8; 32]> {
    if body.len() < 5 || body[0] != 0 {
        return None;
    }
    let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    let msg = &body[5..];
    (msg.len() == len).then(|| Sha256::digest(msg).into())
}

// ─── Once only ────────────────────────────────────────────────────────────────

struct Seen {
    /// key → (who used it first, until when it must be remembered)
    entries: HashMap<[u8; 32], (Address, i64)>,
    next_purge: i64,
}

fn seen() -> &'static Mutex<Seen> {
    static SEEN: OnceLock<Mutex<Seen>> = OnceLock::new();
    SEEN.get_or_init(|| {
        Mutex::new(Seen {
            entries: HashMap::new(),
            next_purge: 0,
        })
    })
}

/// The key under which a signed request is remembered: what was signed, by whom, for what.
pub fn replay_key(domain: &str, signer: &Address, message: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update([0u8]);
    h.update(signer.as_bytes());
    h.update(message);
    h.finalize().into()
}

/// Record `user` against `key` unless someone is already; returns who was. Remembered while a
/// request signed at `timestamp` could still be accepted — until `timestamp + tolerance` — and
/// as long again: the timestamp is checked before the chain and verifier lookups, and the
/// record made after them, so a replay that passed the check must still find the entry.
fn record(key: [u8; 32], user: Address, timestamp: i64, tolerance: i64) -> Option<Address> {
    let now = chrono::Utc::now().timestamp();
    let mut s = seen().lock().unwrap_or_else(|e| e.into_inner());
    if now >= s.next_purge {
        s.entries.retain(|_, (_, until)| *until >= now);
        s.next_purge = now + 10;
    }
    if let Some((first, _)) = s.entries.get(&key) {
        return Some(*first);
    }
    s.entries.insert(
        key,
        (user, timestamp.saturating_add(tolerance.saturating_mul(2))),
    );
    None
}

/// Whether this is the first time `key` is used.
pub fn first_use(key: [u8; 32], timestamp: i64, tolerance: i64) -> bool {
    record(key, Address::zero(), timestamp, tolerance).is_none()
}

/// `user` is the first to use `key`, or uses it again; otherwise who did first.
pub fn first_user(
    key: [u8; 32],
    user: Address,
    timestamp: i64,
    tolerance: i64,
) -> Result<(), Address> {
    match record(key, user, timestamp, tolerance) {
        Some(first) if first != user => Err(first),
        _ => Ok(()),
    }
}

fn full_signers() -> &'static Mutex<HashSet<Address>> {
    static FULL: OnceLock<Mutex<HashSet<Address>>> = OnceLock::new();
    FULL.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Whether `addr` has signed a call in full here since this node started. From then on its
/// calls signed the old way are refused.
pub fn signs_in_full(addr: &Address) -> bool {
    full_signers()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(addr)
}

fn mark_signs_in_full(addr: Address) {
    full_signers()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(addr);
}

/// Recover uncompressed secp256k1 public key (65 bytes) from a recoverable signature.
/// sig_bytes layout: r (32) || s (32) || v (1)
fn recover_pubkey(message: &[u8], sig_bytes: &[u8]) -> Result<Vec<u8>> {
    let v = sig_bytes[64];
    let recovery_id = RecoveryId::try_from(v % 2)
        .map_err(|_| anyhow!("invalid recovery id {}", v))?;
    let sig = Signature::from_slice(&sig_bytes[..64])
        .map_err(|e| anyhow!("cannot parse signature: {}", e))?;
    let hash = Keccak256::digest(message);
    let verifying_key = VerifyingKey::recover_from_prehash(&hash, &sig, recovery_id)
        .map_err(|e| anyhow!("key recovery failed: {}", e))?;
    Ok(verifying_key.to_encoded_point(false).as_bytes().to_vec())
}

/// Derive Ethereum address from an uncompressed public key (65 bytes, 0x04 prefix).
pub fn eth_address_from_pubkey(pubkey: &[u8]) -> Address {
    let hash = Keccak256::digest(&pubkey[1..]); // skip 0x04 prefix
    Address::from_slice(&hash[12..])
}

/// Recover the signer's Ethereum address from a recoverable signature over `message`.
pub fn recover_signer_address(message: &[u8], sig_bytes: &[u8]) -> Result<Address> {
    if sig_bytes.len() != 65 {
        return Err(anyhow!("signature must be 65 bytes, got {}", sig_bytes.len()));
    }
    let pubkey = recover_pubkey(message, sig_bytes)?;
    Ok(eth_address_from_pubkey(&pubkey))
}

/// Verify a cluster response signature: the signer of `message` must be a node
/// currently registered in the on-chain nodeList. Confirms both origin (a real cluster
/// member produced the response) and integrity (`message` binds the ciphertext + metadata).
/// Callers MUST run this before decrypting/using a peer's response.
pub async fn verify_cluster_response(message: &[u8], sig_bytes: &[u8], config: &Config) -> Result<()> {
    cluster_signer(message, sig_bytes, config).await.map(|_| ())
}

/// [`verify_cluster_response`], and which node it was: its address and public key.
pub async fn cluster_signer(
    message: &[u8],
    sig_bytes: &[u8],
    config: &Config,
) -> Result<(Address, Vec<u8>)> {
    if sig_bytes.len() != 65 {
        return Err(anyhow!("signature must be 65 bytes, got {}", sig_bytes.len()));
    }
    let pubkey = recover_pubkey(message, sig_bytes)?;
    let signer = eth_address_from_pubkey(&pubkey);
    let nodes = get_signer_addresses_for(
        &config.chain.rpc_url,
        &config.chain.contract_address,
        &config.tapp.app_id,
        &signer,
    )
    .await
    .map_err(|e| anyhow!("nodeList lookup failed: {}", e))?;
    if !nodes.contains(&signer) {
        return Err(anyhow!("response signer {:?} is not a registered node", signer));
    }
    // Attested admission, outbound direction (PR #15 review finding 2): without this, the same
    // rogue nodeList entry the inbound gates refuse could still *serve* responses — configured
    // as a seed, it could hand a rejoining node an attacker-chosen share. Cached, so ~free.
    crate::verifier::require_verified(&config.tapp.app_id, &signer, Duration::ZERO)
        .await
        .map_err(|reason| anyhow!("response signer failed attestation gate: {}", reason))?;
    Ok((signer, pubkey))
}

/// Verify that `addr` is registered in getNodeList(own_app_id) on-chain.
async fn verify_on_chain(addr: &Address, config: &Config) -> Result<()> {
    let signers = get_signer_addresses_for(
        &config.chain.rpc_url,
        &config.chain.contract_address,
        &config.tapp.app_id,
        addr,
    )
    .await
    .map_err(|e| anyhow!("getNodeList failed: {}", e))?;

    if signers.is_empty() {
        return Err(anyhow!("app '{}' not found on-chain", config.tapp.app_id));
    }
    if !signers.contains(addr) {
        return Err(anyhow!("caller {:?} is not a registered node", addr));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grpc::proto::{GossipRequest, NodeInfo};
    use k256::ecdsa::SigningKey;

    fn config(require_full_cluster: bool) -> Config {
        let mut c: Config = toml::from_str(
            r#"
            [server]
            [tapp]
            app_id = "kms"
            [chain]
            rpc_url = "http://127.0.0.1:1"
            contract_address = "0x0000000000000000000000000000000000000000"
            [cluster]
            threshold = 2
            total_nodes = 3
            "#,
        )
        .unwrap();
        c.auth.require_full_cluster = require_full_cluster;
        c
    }

    fn node() -> NodeKey {
        let sk = SigningKey::random(&mut rand::thread_rng());
        let private_key: [u8; 32] = sk.to_bytes().into();
        let addr = eth_address_from_pubkey(sk.verifying_key().to_encoded_point(false).as_bytes());
        NodeKey::new(private_key, addr.0, None)
    }

    fn gossip(url: &str) -> GossipRequest {
        GossipRequest {
            self_info: Some(NodeInfo {
                grpc_url: url.into(),
                ..Default::default()
            }),
        }
    }

    fn no_extensions() -> Extensions {
        Request::new(()).into_parts().1
    }

    /// The body as tonic puts it on the wire: flag, length, message.
    fn frame<T: Message>(msg: &T) -> Vec<u8> {
        let m = msg.encode_to_vec();
        let mut b = vec![0u8];
        b.extend_from_slice(&(m.len() as u32).to_be_bytes());
        b.extend_from_slice(&m);
        b
    }

    fn received(request: &Request<GossipRequest>, body: &GossipRequest) -> Extensions {
        let mut ext = no_extensions();
        ext.insert(BodyDigest(grpc_message_digest(&frame(body)).unwrap()));
        let _ = request;
        ext
    }

    #[test]
    fn the_digest_is_of_the_one_message_in_the_body() {
        let body = frame(&gossip("http://a"));
        assert_eq!(
            grpc_message_digest(&body).unwrap(),
            <[u8; 32]>::from(Sha256::digest(gossip("http://a").encode_to_vec()))
        );
        let mut compressed = body.clone();
        compressed[0] = 1;
        assert!(grpc_message_digest(&compressed).is_none());
        assert!(
            grpc_message_digest(&body[..body.len() - 1]).is_none(),
            "short"
        );
        let mut two = body.clone();
        two.extend_from_slice(&body);
        assert!(grpc_message_digest(&two).is_none(), "two messages");
        assert!(grpc_message_digest(&[0, 0, 0]).is_none());
    }

    #[test]
    fn a_call_signed_in_full_names_its_signer_only_with_its_own_body() {
        let (own, cfg) = (node(), config(false));
        let sent = gossip("http://a");
        let request = signed_call(&own, &cfg, "Gossip", sent.clone()).unwrap();
        let c = recover_caller(
            request.metadata(),
            &received(&request, &sent),
            "Gossip",
            &cfg,
        )
        .unwrap();
        assert!(c.full);
        assert_eq!(c.addr.0, own.eth_address);

        // The same signature on another body, or as another method, is someone else's.
        let altered = gossip("http://attacker");
        let c = recover_caller(
            request.metadata(),
            &received(&request, &altered),
            "Gossip",
            &cfg,
        )
        .unwrap();
        assert_ne!(c.addr.0, own.eth_address);
        let c = recover_caller(
            request.metadata(),
            &received(&request, &sent),
            "DkgRound",
            &cfg,
        )
        .unwrap();
        assert_ne!(c.addr.0, own.eth_address);

        // Both sides name the call alike, and the next one differently: its answer is signed so.
        let (request, id) = signed_call_with_id(&own, &cfg, "Gossip", sent.clone()).unwrap();
        let c = recover_caller(request.metadata(), &received(&request, &sent), "Gossip", &cfg);
        assert_eq!(call_id(&c.unwrap().message), id);
        let (_, next) = signed_call_with_id(&own, &cfg, "Gossip", sent.clone()).unwrap();
        assert_ne!(id, next);

        // No digest (the body could not be read): refused, not checked the old way.
        assert!(recover_caller(request.metadata(), &no_extensions(), "Gossip", &cfg).is_err());
    }

    #[test]
    fn the_old_signature_is_taken_only_until_the_node_has_signed_in_full_or_the_switch_is_on() {
        let (own, cfg) = (node(), config(false));
        let sent = gossip("http://b");
        let mut request = signed_call(&own, &cfg, "Gossip", sent.clone()).unwrap();
        let ext = received(&request, &sent);
        request.metadata_mut().remove("signature-v2");

        let c = recover_caller(request.metadata(), &ext, "Gossip", &cfg).unwrap();
        assert!(!c.full);
        assert_eq!(c.addr.0, own.eth_address);
        assert!(recover_caller(request.metadata(), &ext, "Gossip", &config(true)).is_err());

        mark_signs_in_full(Address::from(own.eth_address));
        let e = recover_caller(request.metadata(), &ext, "Gossip", &cfg)
            .err()
            .unwrap();
        assert!(e.message().contains("signs its calls in full"), "{e:?}");

        // Under the switch, the old signature is not even sent.
        let strict = signed_call(&node(), &config(true), "Gossip", sent).unwrap();
        assert!(strict.metadata().get("signature").is_none());
    }

    #[test]
    fn a_used_key_is_refused_and_a_first_user_keeps_it() {
        let now = chrono::Utc::now().timestamp();
        let k = replay_key("test-once", &Address::repeat_byte(1), b"m1");
        assert!(first_use(k, now, 300));
        assert!(!first_use(k, now, 300));
        assert_ne!(k, replay_key("test-once", &Address::repeat_byte(2), b"m1"));
        assert_ne!(k, replay_key("test-other", &Address::repeat_byte(1), b"m1"));

        let k = replay_key("test-user", &Address::repeat_byte(1), b"m1");
        let (a, b) = (Address::repeat_byte(0xa), Address::repeat_byte(0xb));
        assert_eq!(first_user(k, a, now, 300), Ok(()));
        assert_eq!(
            first_user(k, a, now, 300),
            Ok(()),
            "the same coordinator again"
        );
        assert_eq!(first_user(k, b, now, 300), Err(a));
    }

    #[test]
    fn nonces_cannot_run_into_the_next_field() {
        assert!(valid_nonce("00112233445566778899aabbccddeeff"));
        assert!(!valid_nonce("0011223344556677"[..15].as_ref()));
        assert!(!valid_nonce("00112233:4566778899aabbccddeeff"));
        assert!(!valid_nonce(&"0".repeat(65)));
    }

    #[tokio::test]
    async fn the_layer_hashes_what_it_passes_on() {
        use tower::{Layer, ServiceExt};
        let body = frame(&gossip("http://c"));
        let inner = tower::service_fn(|req: HttpRequest| async move {
            let digest = req.extensions().get::<BodyDigest>().copied();
            let bytes = read_capped(req.into_body(), MAX_CALL_BODY).await.unwrap();
            Ok::<_, std::convert::Infallible>((digest, bytes))
        });
        let request = HttpRequest::new(tonic::transport::Body::from(body.clone()));
        let (digest, passed_on) = BodyDigestLayer.layer(inner).oneshot(request).await.unwrap();
        assert_eq!(passed_on, body);
        assert_eq!(digest, grpc_message_digest(&body).map(BodyDigest));
    }
}
