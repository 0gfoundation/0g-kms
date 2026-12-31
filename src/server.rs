use std::collections::HashMap;
use std::sync::Arc;

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use ethers::types::Address;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha3::Digest;
use tokio::sync::RwLock;

use crate::{
    app_request,
    chain::get_signer_addresses_for,
    config::Config,
    envelope::{consumer_kem_message, seal_for, CONTEXT_KMS_APP_KEY},
    error::KmsError,
    grpc::{collect_and_dprf, proto::AppRequest},
    tee::NodeKey,
};

// ─── Peer table ───────────────────────────────────────────────────────────────

/// A peer counts as LIVE only on direct evidence within this window: it pushed gossip to us,
/// or we successfully pushed to it. Relayed gossip NEVER refreshes liveness (otherwise a mesh
/// keeps re-advertising a dead node's entry and it looks perpetually alive). Gossip runs every
/// 30s, so 90s = three missed rounds.
pub const PEER_LIVENESS_WINDOW_SECS: i64 = 90;

#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub grpc_url: String,
    /// Unix seconds of the last DIRECT contact with this peer (it pushed gossip to us, or it
    /// answered our push). 0 = known only via relay, never directly seen. Relayed entries
    /// must not touch this — "known" and "alive" are different things.
    pub last_seen: i64,
    /// Uncompressed secp256k1 pubkey (65 bytes), learned via gossip. Empty until known;
    /// needed to ECIES-encrypt DKG round-1 p2p shares to this peer.
    pub pubkey: Vec<u8>,
    /// Peer's current polynomial epoch, learned via gossip (0 = no share yet). Used to agree
    /// on the cluster epoch so a reshare picks a monotonically increasing next epoch.
    /// (Kept even when the peer is not live — epoch knowledge is monotonic.)
    pub epoch: u64,
    /// Peer's view of the group public key, learned via gossip. Empty = not reported (no share
    /// yet, or a node predating the gossip field). MONITORING ONLY: it is never an input to a
    /// decision, only compared against ours, so that a single node can detect a forked master
    /// instead of an operator diffing logs across every host.
    pub group_pubkey: Vec<u8>,
    /// Peer's ML-KEM key with its own signature over it, verified on arrival
    /// (`envelope::verified_kem_key`). `None` until learned — or for a peer that predates
    /// them, which is then sent ECIES unless `[pq] require_cluster`.
    pub kem: Option<crate::grpc::proto::KemKey>,
    /// Keys this peer signed before this time are stale: it has since told us directly that
    /// it has none (see `envelope::learn_kem`). Unix seconds; 0 = no such report.
    pub kem_floor: u64,
    /// The peer's K state, from its own gossip only: `None` = it cannot hold K (or has not
    /// spoken to us yet), `Some(empty)` = it holds none yet, else its K check value.
    pub k: Option<Vec<u8>>,
    /// It has signed an answer to a gossip push of ours. From then on an answer from its URL
    /// that is not signed is refused, `[auth] require_full_cluster` or not.
    pub signs_answers: bool,
}

impl PeerInfo {
    /// Direct evidence of life within the liveness window.
    pub fn is_live(&self, now: i64) -> bool {
        now - self.last_seen <= PEER_LIVENESS_WINDOW_SECS
    }
}

// ─── Shared state ─────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct ShardState {
    pub shard_index: u32,
    pub shard_bytes: Vec<u8>,
    /// Polynomial epoch this share belongs to. Genesis = 1; every reshare/refresh/recovery
    /// bumps it. Partials are tagged with this so the coordinator never Lagrange-combines
    /// shares from two different polynomials (which would yield a wrong key).
    pub epoch: u64,
}

/// Inbound round messages for one DKG/reshare session, buffered until the driver consumes
/// them. `rounds[round][from_index] = (broadcast_bytes, decrypted_p2p_bytes)`. The `notify`
/// wakes the session driver each time a new round message arrives so it can re-check its
/// per-round barrier.
#[derive(Default)]
pub struct DkgSession {
    pub rounds: HashMap<u32, HashMap<u32, (Vec<u8>, Vec<u8>)>>,
    pub notify: Arc<tokio::sync::Notify>,
    /// The ML-KEM key pair this node announced for the session (round 0), which round-1
    /// shares are sealed to. Set by the driver before it announces the key, dropped once
    /// round 1 is in or the session ends.
    pub kem: Option<Arc<crate::hybrid_kem::KemKeyPair>>,
}

impl DkgSession {
    /// Store a received round message and wake any waiting driver.
    pub fn record(&mut self, round: u32, from_index: u32, broadcast: Vec<u8>, p2p: Vec<u8>) {
        self.rounds
            .entry(round)
            .or_default()
            .insert(from_index, (broadcast, p2p));
        self.notify.notify_waiters();
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub signing_key: Arc<NodeKey>,
    /// Own shard — None until init/recovery completes.
    pub shard: Arc<RwLock<Option<ShardState>>>,
    /// Start-node only: all N shards held temporarily until all peers collect theirs.
    pub pending_shards: Arc<RwLock<Option<Vec<(u32, Vec<u8>)>>>>,
    /// Dynamic peer table maintained by gossip: eth_addr → PeerInfo.
    pub peer_table: Arc<RwLock<HashMap<[u8; 20], PeerInfo>>>,
    /// In-flight DKG/reshare sessions: session_id → buffered inbound round messages.
    pub dkg_sessions: Arc<RwLock<HashMap<String, DkgSession>>>,
    /// The cluster's group public key (G1), set after genesis DKG. Serves as the
    /// "genesis has happened" witness and is checked when recovering a share via reshare.
    pub group_pubkey: Arc<RwLock<Option<Vec<u8>>>>,
    /// Latest sealed share (base64url), refreshed on every share change. Exposed via
    /// GET /sealed-share so the deploy pipeline can fetch it without grepping logs. It is
    /// ECIES ciphertext to this node's own TEE key — safe to expose, same as logging it.
    pub sealed_share: Arc<RwLock<Option<String>>>,
    /// This node's part of the symmetric master K (`kmaster`); None until K genesis or recovery.
    pub k: Arc<RwLock<Option<Arc<crate::kmaster::KState>>>>,
    /// Held for the length of anything that changes K (a genesis, a recovery), so two never
    /// run at once.
    pub k_busy: Arc<tokio::sync::Mutex<()>>,
}

impl AppState {
    pub fn new(config: Config, signing_key: NodeKey) -> Self {
        Self {
            config: Arc::new(config),
            signing_key: Arc::new(signing_key),
            shard: Arc::new(RwLock::new(None)),
            pending_shards: Arc::new(RwLock::new(None)),
            peer_table: Arc::new(RwLock::new(HashMap::new())),
            dkg_sessions: Arc::new(RwLock::new(HashMap::new())),
            group_pubkey: Arc::new(RwLock::new(None)),
            sealed_share: Arc::new(RwLock::new(None)),
            k: Arc::new(RwLock::new(None)),
            k_busy: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub async fn is_initialized(&self) -> bool {
        self.shard.read().await.is_some()
    }

    /// Highest polynomial epoch this node currently knows about: its own share's epoch and
    /// every peer epoch learned via gossip. The cluster's live epoch is the max any member
    /// holds; a fresh cluster (no shares anywhere) is 0. Only members count: a node the chain
    /// does not list is not taken into the table, and one it no longer lists is dropped.
    pub async fn known_epoch(&self) -> u64 {
        let own = self.shard.read().await.as_ref().map(|s| s.epoch).unwrap_or(0);
        let peer_max = self
            .peer_table
            .read()
            .await
            .values()
            .map(|p| p.epoch)
            .max()
            .unwrap_or(0);
        own.max(peer_max)
    }

    /// Snapshot of current peer gRPC URLs from the dynamic peer table.
    /// Deduplicated by URL: two eth_addrs can legitimately map to the same URL
    /// during key rotation / rebuild windows, but we must not query the same
    /// endpoint twice — it would produce duplicate shards.
    pub async fn peer_urls(&self) -> Vec<String> {
        let mut urls: Vec<String> = self
            .peer_table
            .read()
            .await
            .values()
            .map(|p| p.grpc_url.clone())
            .collect();
        urls.sort();
        urls.dedup();
        urls
    }
}

// ─── HTTP /app-key handler ────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct AppKeyRequest {
    pub app_id: String,
    pub timestamp: i64,
    /// hex-encoded secp256k1 public key (65 bytes, uncompressed) for ECIES encryption
    pub pubkey: String,
    /// hex-encoded EIP-191 signature over "GetSecretResource:{timestamp}", for a KMS that
    /// predates `request_signature`; ignored when that is present. It covers nothing else, so
    /// whoever saw one could change the rest of the request.
    #[serde(default)]
    pub signature: String,
    /// hex-encoded EIP-191 signature over the whole request (`app_request::message_v2`):
    /// "GetSecretResource:v2:{timestamp}:{nonce}:{version}:{material hex}:{pubkey hex}:
    /// {sha256(kem_pubkey) hex, or empty}:{app_id}". Accepted once. Required for version 2,
    /// and for everything under `[auth] require_full_consumers` (tapp-server >= 0.12.0).
    #[serde(default)]
    pub request_signature: String,
    /// Random hex (16 to 64 digits), new for every request; part of `request_signature`.
    #[serde(default)]
    pub nonce: String,
    /// hex-encoded derivation material, bound into the derived key alongside `app_id`
    /// (opaque to the KMS; for AgenticID = chainId ‖ contractAddress ‖ sealId).
    /// Optional — absent/empty derives purely from the `app_id` namespace.
    #[serde(default)]
    pub material: String,
    /// hex-encoded ML-KEM-768 public key (1184 bytes) to encrypt to alongside `pubkey`
    /// (tapp-server >= 0.12.0). Absent: the key comes back in ECIES, unless
    /// `[pq] require_consumers`.
    #[serde(default)]
    pub kem_pubkey: String,
    /// hex-encoded EIP-191 signature over "GetSecretResourceKem:{timestamp}:{sha256(kem) hex}"
    /// by the same key as `signature`: the ML-KEM key is the requester's own, not one an
    /// attacker on the path swapped in. Not needed with `request_signature`, which covers it.
    #[serde(default)]
    pub kem_signature: String,
    /// Which derivation: 1 (default) = the BLS master alone; 2 = both the BLS master and the
    /// symmetric master K (`kmaster::v2_key`), which a quantum computer cannot recompute from
    /// anything public. 2 is answered only hybrid-encrypted. A KMS that predates this field
    /// ignores it and answers 1 — check the response's `version`.
    #[serde(default = "default_version")]
    pub version: u32,
}

fn default_version() -> u32 {
    1
}

#[derive(Serialize)]
pub struct AppKeyResponse {
    pub encrypted_secret: String, // hex-encoded ciphertext, in the envelope `scheme` names
    /// "hybrid-v1" (secp256k1 + ML-KEM-768, src/hybrid_kem.rs) or "ecies". Absent from KMS
    /// builds before hybrid encryption, whose answers are all ECIES.
    pub scheme: &'static str,
    /// The derivation the key comes from (see `AppKeyRequest::version`). Absent from builds
    /// that predate it, whose keys are all version 1.
    pub version: u32,
}

pub async fn handle_app_key(
    State(state): State<AppState>,
    Json(req): Json<AppKeyRequest>,
) -> Result<impl IntoResponse, KmsError> {
    let app_id = req.app_id.clone();
    let version = req.version;
    let started = std::time::Instant::now();
    let r = app_key_inner(&state, req).await;
    let duration_ms = started.elapsed().as_millis() as u64;

    // One classification, used for both the counter and the log line, so the two can never tell
    // different stories. The four buckets exist because they need different responses:
    //   unauthorized — the caller is not entitled to this key; nothing to fix here
    //   bad_request  — the caller sent malformed input; the service behaved correctly
    //   not_ready    — this node holds no share yet; it will fix itself, or it is stuck
    //   error        — genuinely ours, and the only one worth paging on
    let mt = crate::metrics::m();
    let (counter, result) = match &r {
        Ok(_) => (&mt.appkey_ok, "ok"),
        Err(KmsError::InvalidTimestamp(_))
        | Err(KmsError::InvalidSignature(_))
        | Err(KmsError::AppNotFound(_)) => (&mt.appkey_unauthorized, "unauthorized"),
        Err(KmsError::BadRequest(_)) => (&mt.appkey_bad_request, "bad_request"),
        // The caller's problem, like unauthorized: signature fine, identity unattested.
        Err(KmsError::NotAttested(_)) => (&mt.appkey_unauthorized, "not_attested"),
        Err(KmsError::ConfigError(_)) => (&mt.appkey_not_ready, "not_ready"),
        Err(_) => (&mt.appkey_error, "error"),
    };
    crate::metrics::inc(counter);

    // Failures are logged too. Recording only successes leaves exactly the case an operator
    // needs during an incident — "which field was malformed?" — with nothing to look at; the
    // metric says a request failed, and the log is the only thing that can say why.
    match &r {
        Ok((_, trace)) => tracing::info!(
            app_id = %app_id,
            result,
            version,
            coordinator = trace.coordinator,
            epoch = trace.epoch,
            // Comma-separated rather than Debug-formatted: `1,3` survives a log pipeline as a
            // plain string a query can match on, where `[1, 3]` would not.
            servers = %trace.servers.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(","),
            server_count = trace.servers.len(),
            // Version 2 only: the nodes whose K answers went in.
            k_servers = %trace.k_servers.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(","),
            duration_ms,
            "app-key issued"
        ),
        // The message is what the caller already received, so logging it leaks nothing new.
        Err(e) => tracing::warn!(
            app_id = %app_id,
            result,
            version,
            error = %e,
            duration_ms,
            "app-key failed"
        ),
    }

    r.map(|(resp, _)| resp)
}

/// The derive itself. Returns the response together with the trace of who served it, so the
/// caller can log success and failure through one path.
async fn app_key_inner(
    state: &AppState,
    req: AppKeyRequest,
) -> Result<(impl IntoResponse, crate::grpc::DeriveTrace), KmsError> {
    // 1. Validate timestamp
    let now = chrono::Utc::now().timestamp();
    if (now - req.timestamp).abs() > state.config.server.timestamp_tolerance_secs {
        return Err(KmsError::InvalidTimestamp(format!(
            "timestamp {} is too far from now ({})",
            req.timestamp, now
        )));
    }

    // 2. Who asks: the signer of the request (EIP-191 personal_sign), one of the app's
    //    on-chain signers. Its signature covers the whole request (`request_signature`, scheme
    //    2) or, from tapp-server < 0.12.0, the timestamp only (`signature`, scheme 1). The same
    //    signed request goes to every node asked for a partial, which checks it too
    //    (`app_request::check_forwarded`).
    let material = hex::decode(req.material.trim_start_matches("0x"))
        .map_err(|_| KmsError::BadRequest("invalid material hex".into()))?;
    let pubkey_bytes = hex::decode(req.pubkey.trim_start_matches("0x"))
        .map_err(|_| KmsError::BadRequest("invalid pubkey hex".into()))?;
    let kem_offered = if req.kem_pubkey.is_empty() {
        None
    } else {
        let kem = hex::decode(req.kem_pubkey.trim_start_matches("0x"))
            .map_err(|_| KmsError::BadRequest("invalid kem_pubkey hex".into()))?;
        crate::hybrid_kem::check_kem_public_key(&kem)
            .map_err(|e| KmsError::BadRequest(format!("kem_pubkey: {e}")))?;
        Some(kem)
    };
    let app_request = if !req.request_signature.is_empty() {
        AppRequest {
            scheme: app_request::SCHEME_FULL,
            timestamp: req.timestamp,
            nonce: req.nonce.clone(),
            version: req.version,
            pubkey: pubkey_bytes.clone(),
            kem_sha256: kem_offered
                .as_ref()
                .map(|k| Sha256::digest(k).to_vec())
                .unwrap_or_default(),
            signature: hex::decode(req.request_signature.trim_start_matches("0x"))
                .map_err(|_| KmsError::InvalidSignature("invalid request_signature hex".into()))?,
        }
    } else {
        if state.config.auth.require_full_consumers {
            return Err(KmsError::InvalidSignature(
                "this KMS accepts only requests signed in full (request_signature): upgrade the \
                 requesting tapp-server to >= 0.12.0"
                    .into(),
            ));
        }
        if req.version == 2 {
            return Err(KmsError::BadRequest(
                "version 2 needs the request signed in full (request_signature)".into(),
            ));
        }
        AppRequest {
            scheme: app_request::SCHEME_TIMESTAMP_ONLY,
            timestamp: req.timestamp,
            signature: hex::decode(req.signature.trim_start_matches("0x"))
                .map_err(|_| KmsError::InvalidSignature("invalid signature hex".into()))?,
            ..Default::default()
        }
    };
    let message = app_request::signed_message(&app_request, &req.app_id, &material)
        .map_err(KmsError::BadRequest)?;
    let recovered_addr = app_request::recover_eip191(&message, &app_request.signature)
        .map_err(KmsError::InvalidSignature)?;

    let signer_addresses = get_signer_addresses_for(
        &state.config.chain.rpc_url,
        &state.config.chain.contract_address,
        &req.app_id,
        &recovered_addr,
    )
    .await?;

    if signer_addresses.is_empty() {
        return Err(KmsError::AppNotFound(req.app_id.clone()));
    }
    if !signer_addresses.contains(&recovered_addr) {
        // Also what a request altered on the way looks like: it recovers to someone else.
        return Err(KmsError::InvalidSignature(format!(
            "recovered address {:?} not in on-chain signer list for app {}",
            recovered_addr, req.app_id
        )));
    }

    // 2b. Attested admission (issue #14): being in the owner-written on-chain list is
    //     endorsement, not proof of TEE — require a verified-evidence verdict for this signer.
    //     No-op until [verifier] is configured.
    crate::verifier::require_verified(
        &req.app_id,
        &recovered_addr,
        crate::verifier::SCAN_LAG_WAIT,
    )
    .await
        .map_err(KmsError::NotAttested)?;

    // 2c. The keys the answer will be encrypted to, settled before anything is derived. The
    //     secp256k1 key must be the requester's own: a scheme-1 signature covers only the
    //     timestamp, so without this anyone who saw one request could replay it with a key of
    //     theirs and have the app key encrypted to them. tapp-server has always sent its
    //     signing key here.
    // Length first: eth_address_from_pubkey slices past the 0x04 prefix.
    let is_requesters = pubkey_bytes.len() == 65
        && pubkey_bytes[0] == 0x04
        && crate::auth::eth_address_from_pubkey(&pubkey_bytes) == recovered_addr;
    if !is_requesters {
        return Err(KmsError::InvalidSignature(
            "pubkey is not the key that signed the request".into(),
        ));
    }
    //     An ML-KEM key that is not the requester's, or none where one is required, costs the
    //     cluster nothing either.
    let kem = match (&kem_offered, app_request.scheme) {
        // Covered by the request signature.
        (Some(_), app_request::SCHEME_FULL) => kem_offered,
        (Some(k), _) => Some(consumer_kem(&req, k, &recovered_addr)?),
        (None, _) => None,
    };
    if req.version != 1 && req.version != 2 {
        return Err(KmsError::BadRequest(format!(
            "unknown version {}: this KMS derives version 1 or 2",
            req.version
        )));
    }
    // Version 2 exists so the key outlives a quantum computer; sent in ECIES, it would not.
    if req.version == 2 && kem.is_none() {
        return Err(KmsError::BadRequest(
            "version 2 is answered only hybrid-encrypted: the request must offer an ML-KEM key \
             (kem_pubkey)"
                .into(),
        ));
    }
    if kem.is_none() && state.config.pq.require_consumers {
        return Err(KmsError::BadRequest(
            "this KMS answers only hybrid-encrypted, and the request offers no ML-KEM key \
             (kem_pubkey): upgrade the requesting tapp-server to >= 0.12.0"
                .into(),
        ));
    }

    // 2d. Once. A request signed in full is used for one derivation: here, and at every node
    //     it is forwarded to, for this node as coordinator only. Last, so only an authorised
    //     request takes room.
    if app_request.scheme == app_request::SCHEME_FULL {
        let key =
            crate::auth::replay_key(app_request::USED_BY, &recovered_addr, message.as_bytes());
        let own = Address::from(state.signing_key.eth_address);
        if crate::auth::first_user(
            key,
            own,
            req.timestamp,
            state.config.server.timestamp_tolerance_secs,
        )
        .is_err()
            || !crate::auth::first_use(
                crate::auth::replay_key("app-key", &recovered_addr, message.as_bytes()),
                req.timestamp,
                state.config.server.timestamp_tolerance_secs,
            )
        {
            return Err(KmsError::InvalidSignature(
                "this request was already used: sign every request anew".into(),
            ));
        }
    }

    // 3. Threshold-BLS DPRF: collect partials from ≥ threshold nodes and combine them into
    //    the app key, bound to (app_id, material). The master is never reconstructed.
    let (app_key, trace) = if req.version == 2 {
        // Both masters' derivations of the same (app_id, material), collected at once.
        let ((v1, mut trace), (from_k, k_servers)) = tokio::try_join!(
            collect_and_dprf(state, &req.app_id, &material, &app_request),
            crate::kmaster::collect(state, &req.app_id, &material, &app_request),
        )?;
        trace.k_servers = k_servers;
        (crate::kmaster::v2_key(&v1, &from_k), trace)
    } else {
        collect_and_dprf(state, &req.app_id, &material, &app_request).await?
    };

    // 4. Encrypt for the caller: hybrid when it sent an ML-KEM key it vouches for.
    // The only realistic failure here is a caller key that is not a valid curve point or
    // ML-KEM key — `app_key` is ours and always well-formed — so it is the caller's mistake.
    // A version-2 key is sealed as one: the context is what binds the version, which nothing
    // else on the wire authenticates (see `kmaster::CONTEXT_KMS_APP_KEY_V2`).
    let context = if req.version == 2 {
        crate::kmaster::CONTEXT_KMS_APP_KEY_V2
    } else {
        CONTEXT_KMS_APP_KEY
    };
    let ciphertext = seal_for(
        &pubkey_bytes,
        kem.as_deref(),
        state.config.pq.require_consumers,
        context,
        &app_key,
    )
    .map_err(|e| KmsError::BadRequest(format!("cannot encrypt to caller: {}", e)))?;

    Ok((
        (
            StatusCode::OK,
            Json(AppKeyResponse {
                encrypted_secret: hex::encode(ciphertext),
                scheme: if kem.is_some() { "hybrid-v1" } else { "ecies" },
                version: req.version,
            }),
        ),
        trace,
    ))
}

/// The ML-KEM key an /app-key request asks its answer to be encrypted to, once its signature
/// shows it comes from the requester itself (`requester`, recovered from the request
/// signature). `None` when the request carries none. A key that is there but not vouched for
/// is refused rather than ignored: the requester meant to get a hybrid answer.
fn consumer_kem(req: &AppKeyRequest, kem: &[u8], requester: &Address) -> Result<Vec<u8>, KmsError> {
    let signer = recover_eip191_address(
        &consumer_kem_message(req.timestamp, kem),
        &req.kem_signature,
    )?;
    if signer != *requester {
        return Err(KmsError::InvalidSignature(format!(
            "kem_signature is by {:?}, the request by {:?}",
            signer, requester
        )));
    }
    Ok(kem.to_vec())
}

/// Recover the signer address of an EIP-191 personal_sign signature over `message`.
/// Accepts both normalized (0/1) and Ethereum-style (27/28) v bytes — compatible with
/// wallet.signMessage / personal_sign / `cast wallet sign`.
fn recover_eip191_address(message: &str, signature_hex: &str) -> Result<Address, KmsError> {
    let sig = hex::decode(signature_hex.trim_start_matches("0x"))
        .map_err(|_| KmsError::InvalidSignature("invalid signature hex".into()))?;
    app_request::recover_eip191(message, &sig).map_err(KmsError::InvalidSignature)
}

#[derive(Deserialize)]
pub struct RefreshRequest {
    pub timestamp: i64,
    /// hex-encoded recoverable secp256k1 signature over "Refresh:{timestamp}"
    /// (EIP-191 personal_sign; e.g. `cast wallet sign "Refresh:<ts>" --private-key <owner>`).
    pub signature: String,
}

/// Trigger a proactive refresh of the whole committee's shares (master preserved, old
/// shares expire). Operator write-op: it forces a cluster-wide reshare, so it is gated to
/// the **on-chain app owner** — the request must carry an EIP-191 signature over
/// "Refresh:{timestamp}" that recovers to `getAppInfo(app_id).owner`.
pub async fn handle_refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> Result<impl IntoResponse, KmsError> {
    let now = chrono::Utc::now().timestamp();
    if (now - req.timestamp).abs() > state.config.server.timestamp_tolerance_secs {
        return Err(KmsError::InvalidTimestamp(format!(
            "timestamp {} is too far from now ({})",
            req.timestamp, now
        )));
    }

    let message = format!("Refresh:{}", req.timestamp);
    let recovered = recover_eip191_address(&message, &req.signature)?;

    let owner = crate::chain::get_app_owner(
        &state.config.chain.rpc_url,
        &state.config.chain.contract_address,
        &state.config.tapp.app_id,
    )
    .await?;
    if recovered != owner {
        return Err(KmsError::InvalidSignature(format!(
            "recovered address {:?} is not the on-chain owner {:?} of app {}",
            recovered, owner, state.config.tapp.app_id
        )));
    }

    // Once: a refresh is cluster-wide, and nothing else in the request tells two apart.
    if !crate::auth::first_use(
        crate::auth::replay_key("refresh", &recovered, message.as_bytes()),
        req.timestamp,
        state.config.server.timestamp_tolerance_secs,
    ) {
        return Err(KmsError::InvalidSignature(
            "this refresh request was already used: sign a new one".into(),
        ));
    }
    tracing::info!(operator = ?recovered, "refresh authorized by app owner");
    let outcome = crate::init::trigger_refresh(&state).await;
    let mt = crate::metrics::m();
    crate::metrics::record(&mt.refresh_ok, &mt.refresh_fail, &outcome);
    match outcome {
        Ok(()) => Ok((StatusCode::OK, "refresh complete".to_string())),
        Err(e) => Ok((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("refresh failed: {}", e),
        )),
    }
}

// ─── Router ───────────────────────────────────────────────────────────────────

/// GET /peers — this node's view of the cluster: itself + every known peer, with the same
/// liveness judgement the reshare dealer selection uses (direct contact within the window).
/// `live_share_holders` counts self (if it holds a share) + live peers with epoch > 0 — i.e.
/// how far the cluster is from the threshold floor.
pub async fn handle_peers(State(state): State<AppState>) -> impl IntoResponse {
    let now = chrono::Utc::now().timestamp();
    // Same snapshot /metrics renders from, so a dashboard and a curl can never disagree about
    // the numbers an operator is deciding on.
    let v = crate::metrics::cluster_view(&state).await;
    let own_gpk = v.group_pubkey.as_ref().map(hex::encode);

    let table = state.peer_table.read().await;
    let peers: Vec<serde_json::Value> = table
        .iter()
        .map(|(addr, p)| {
            serde_json::json!({
                "eth_addr": format!("0x{}", hex::encode(addr)),
                "grpc_url": p.grpc_url,
                "epoch": p.epoch,
                "live": p.is_live(now),
                "last_seen": p.last_seen,
                // Whether we encrypt to it hybrid (it gossiped an ML-KEM key it signed). All
                // true is when [pq] require_cluster can be turned on.
                "pq": p.kem.is_some(),
                // Whether it has signed a call to us in full (signature-v2) since we started;
                // its calls signed the old way are refused from then on. All true (once each
                // has gossiped to us) is when [auth] require_full_cluster can be turned on.
                "full_signatures": crate::auth::signs_in_full(&Address::from(*addr)),
                // Whether it has signed an answer to a gossip push of ours since we started.
                // The same switch refuses the answers of a node that does not.
                "signed_answers": p.signs_answers,
                // Its K: null = it cannot hold K, "" = it holds none yet, else its K check
                // value, which must equal ours.
                "k_check": p.k.as_ref().map(hex::encode),
                // Empty = the peer has not reported one (no share yet, or it predates the
                // gossip field). That reads as unknown, not as a disagreement.
                "group_pubkey": if p.group_pubkey.is_empty() {
                    serde_json::Value::Null
                } else {
                    hex::encode(&p.group_pubkey).into()
                },
            })
        })
        .collect();

    Json(serde_json::json!({
        // Cluster-wide current epoch = max over self + all known peers (epoch is monotonic, so
        // even a stale entry's epoch is a valid lower bound). Compare a captured sealed blob's
        // epoch against this before reusing it.
        "cluster_epoch": v.cluster_epoch,
        "self": {
            "eth_addr": format!("0x{}", hex::encode(state.signing_key.eth_address)),
            "grpc_url": state.config.cluster.self_url,
            "epoch": v.own_epoch,
            "has_share": v.has_share,
            // 1-based nodeList position, which is also the shard index. Confirming these run
            // 1..n across the cluster is how a reordered nodeList gets caught before it forks
            // the master.
            "own_id": v.own_id,
            "group_pubkey": own_gpk,
            "kem_pubkey_sha256": hex::encode(crate::hybrid_kem::kem_public_key_digest(
                state.signing_key.kem.public_key()
            )),
            // Whether the ML-KEM key and the sealed share are keyed from tapp-server's root
            // secret (>= 0.12.0). false: random ML-KEM key per process, share sealed in ECIES.
            "root_secret": state.signing_key.seal_key.is_some(),
            // Whether this node can hold the symmetric master K, and its K check value if it
            // does (null until K genesis or recovery). Version-2 keys need K on `threshold`
            // nodes.
            "k_capable": crate::kmaster::capable(&state),
            "k_check": state.k.read().await.as_ref().map(|k| hex::encode(k.check)),
        },
        "pq": {
            "require_cluster": state.config.pq.require_cluster,
            "require_consumers": state.config.pq.require_consumers,
        },
        "auth": {
            "require_full_cluster": state.config.auth.require_full_cluster,
            "require_full_consumers": state.config.auth.require_full_consumers,
        },
        "peers": peers,
        "threshold": v.threshold,
        "total_nodes": v.total_nodes,
        // The line that matters operationally: below this a shardless node can no longer
        // rejoin, while derives carry on looking perfectly healthy.
        "recovery_threshold": v.recovery_threshold,
        "leading_holders": v.leading_holders,
        "live_share_holders": v.live_share_holders,
        // Live peers reporting a different master. Anything but 0 is a fork.
        "group_pubkey_mismatch": v.group_pubkey_mismatch,
    }))
}

// ─── Monitoring endpoints ─────────────────────────────────────────────────────

/// GET /health — liveness only: the process is up and serving. Deliberately says nothing about
/// cluster state, so a supervisor never restarts a node that is merely waiting to rejoin.
pub async fn handle_health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

/// GET /ready — readiness: 200 only when this node can actually contribute to a derive, i.e. it
/// holds a share and knows the group public key (needed to verify the combined signature).
/// 503 otherwise, so a load balancer stops sending derives to a node that would only fail them.
pub async fn handle_ready(State(state): State<AppState>) -> impl IntoResponse {
    let has_share = state.shard.read().await.is_some();
    let has_gpk = state.group_pubkey.read().await.is_some();
    if has_share && has_gpk {
        (StatusCode::OK, "ready")
    } else if has_share {
        (StatusCode::SERVICE_UNAVAILABLE, "no group public key")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "no share")
    }
}

/// GET /metrics — Prometheus text exposition for this node. Same exposure as /peers: no key
/// material, and nothing labelled by app or caller.
pub async fn handle_metrics(State(state): State<AppState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        crate::metrics::render(&state).await,
    )
}

/// GET /sealed-share — the latest sealed share blob (base64url), for the deploy pipeline to
/// capture and re-inject via KMS_SEALED_SHARE on the next restart. ECIES ciphertext to this
/// node's own TEE key: unusable by anyone else, so exposing it is as safe as logging it.
pub async fn handle_sealed_share(State(state): State<AppState>) -> impl IntoResponse {
    match state.sealed_share.read().await.clone() {
        Some(b64) => (StatusCode::OK, b64),
        None => (StatusCode::NOT_FOUND, "no sealed share yet".to_string()),
    }
}

pub fn router(state: AppState) -> axum::Router {
    axum::Router::new()
        .route("/app-key", axum::routing::post(handle_app_key))
        .route("/refresh", axum::routing::post(handle_refresh))
        .route("/peers", axum::routing::get(handle_peers))
        .route("/sealed-share", axum::routing::get(handle_sealed_share))
        .route("/health", axum::routing::get(handle_health))
        .route("/ready", axum::routing::get(handle_ready))
        .route("/metrics", axum::routing::get(handle_metrics))
        .with_state(state)
}
