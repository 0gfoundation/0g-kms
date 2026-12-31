use std::collections::{hash_map::Entry, HashMap};
use std::time::Duration;

use ethers::types::Address;
use futures::stream::{FuturesUnordered, StreamExt};
use prost::Message;
use tonic::{Request, Response, Status};

use crate::{
    auth::{
        authenticate, cluster_signer, signed_call, signed_call_with_id, verify_cluster_response,
        AuthContext, CallId,
    },
    crypto::{
        dprf_message, dprf_partial, dprf_partial_signing_msg, dprf_sigma, dprf_verify,
        gossip_answer_signing_msg, partial_from_bytes, partial_to_bytes, shard_signing_msg,
        share_from_bytes, sigma_to_app_key, sign_bytes,
    },
    envelope::{
        learn_kem, open_own, open_reply, own_kem_key, request_kem, seal_for, verified_kem_key,
        verified_request_kem_key,
        CONTEXT_KMS_DKG_P2P,
        CONTEXT_KMS_PARTIAL, CONTEXT_KMS_SHARD,
    },
    error::KmsError,
    server::{AppState, PeerInfo},
};

pub(crate) mod proto {
    tonic::include_proto!("kms_cluster");
}

use proto::{
    kms_cluster_server::{KmsCluster, KmsClusterServer},
    AppRequest, DkgRoundAck, DkgRoundMsg, DprfPartialRequest, EncryptedKPart, EncryptedPartial,
    EncryptedShard, GossipAnswer, GossipRequest, GossipResponse, KGenesisAck, KGenesisRequest,
    KemKey, KPartialRequest, KSharesRequest, NodeInfo, ReshareAck, ReshareRequest, ShardRequest,
};

pub fn service(state: AppState) -> KmsClusterServer<KmsClusterService> {
    KmsClusterServer::new(KmsClusterService { state })
}

// ─── Service ──────────────────────────────────────────────────────────────────

pub struct KmsClusterService {
    state: AppState,
}

#[tonic::async_trait]
impl KmsCluster for KmsClusterService {
    /// Threshold-BLS DPRF: sign the derivation message with this node's own share and
    /// return the partial f(i)·H(msg), encrypted for the caller. Computed entirely locally;
    /// the share never leaves the node.
    async fn get_dprf_partial(
        &self,
        request: Request<DprfPartialRequest>,
    ) -> Result<Response<EncryptedPartial>, Status> {
        let ctx = authenticate(
            request.metadata(),
            request.extensions(),
            "GetDprfPartial",
            &self.state.config,
        )
        .await?;
        let req = request.into_inner();
        // Only for a key an app asked for, and not for whichever key this caller names.
        crate::app_request::check_forwarded(
            &self.state,
            &ctx,
            &req.app_id,
            &req.material,
            req.app_request.as_ref(),
            false,
        )
        .await?;

        let shard = self
            .state
            .shard
            .read()
            .await
            .clone()
            .ok_or_else(|| Status::unavailable("node not initialized"))?;
        let share = share_from_bytes(&shard.shard_bytes).map_err(|e| {
            tracing::error!(error = %e, "invalid local shard");
            Status::internal("local shard unavailable")
        })?;

        let msg = dprf_message(&req.app_id, &req.material);
        let partial = dprf_partial(&share, &msg).map_err(|e| {
            tracing::error!(error = %e, "partial sign failed");
            Status::internal("partial signing failed")
        })?;

        let caller_addr: [u8; 20] = ctx.caller_eth_addr.into();
        let caller_kem = self.caller_kem(&caller_addr, req.caller_kem.as_ref()).await;
        let ciphertext = seal_for(
            &ctx.caller_pubkey,
            caller_kem.as_deref(),
            self.state.config.pq.require_cluster,
            CONTEXT_KMS_PARTIAL,
            &partial_to_bytes(&partial),
        )
        .map_err(|e| {
            tracing::error!(error = %e, "partial encryption failed");
            Status::failed_precondition("encryption failed")
        })?;

        // Sign the ciphertext (bound to caller + metadata) so the coordinator can verify the
        // partial came from us unmodified — encryption to a public key alone would let an
        // attacker substitute it.
        let msg = dprf_partial_signing_msg(&caller_addr, shard.shard_index, shard.epoch, &ciphertext);
        let signature = sign_bytes(&self.state.signing_key.private_key, &msg).map_err(|e| {
            tracing::error!(error = %e, "partial response signing failed");
            Status::internal("response signing failed")
        })?;

        Ok(Response::new(EncryptedPartial {
            ciphertext,
            shard_index: shard.shard_index,
            epoch: shard.epoch,
            signature,
        }))
    }

    /// Not served. It handed this node's own share, whole, to any authenticated member, so one
    /// node's key and t-1 calls rebuilt the master. Nothing has ever called it: a node that lost
    /// its share gets a new one by reshare. Kept in the proto only so that old builds' clients
    /// still compile against it.
    async fn get_shard_contribution(
        &self,
        _request: Request<ShardRequest>,
    ) -> Result<Response<EncryptedShard>, Status> {
        Err(Status::unimplemented(
            "GetShardContribution is not served: a share is never handed out whole; a node that \
             lost its share recovers by reshare",
        ))
    }

    /// Assign and return the shard that belongs to the caller.
    async fn request_shard(
        &self,
        request: Request<ShardRequest>,
    ) -> Result<Response<EncryptedShard>, Status> {
        let ctx = authenticate(
            request.metadata(),
            request.extensions(),
            "RequestShard",
            &self.state.config,
        )
        .await?;
        let req = request.into_inner();
        let caller_addr: [u8; 20] = ctx.caller_eth_addr.into();
        let caller_kem = self.caller_kem(&caller_addr, req.caller_kem.as_ref()).await;

        if let Some(shard) = self
            .try_assign_init_shard(&ctx.caller_pubkey, caller_kem.as_deref())
            .await?
        {
            return Ok(Response::new(shard));
        }

        // Can't serve an init shard. Signal whether WE are an initialized cluster member, so
        // the caller's disaster gate can distinguish "the cluster exists" (must NOT let the
        // caller regenerate a master) from "empty/uninitialized cluster" (genesis is fine).
        //   - FailedPrecondition → we hold a shard: the cluster is live but shard recovery
        //     isn't available yet (Phase 4). The caller must refuse to genesis.
        //   - Unavailable → we're not initialized either: not evidence of an existing cluster.
        if self.state.shard.read().await.is_some() {
            return Err(Status::failed_precondition(
                "cluster is active but shard recovery is not yet available (deferred to reshare)",
            ));
        }
        Err(Status::unavailable("node not initialized"))
    }

    /// Gossip: update peer table with caller's info, return full member list.
    async fn gossip(
        &self,
        request: Request<GossipRequest>,
    ) -> Result<Response<GossipResponse>, Status> {
        let ctx = authenticate(
            request.metadata(),
            request.extensions(),
            "Gossip",
            &self.state.config,
        )
        .await?;

        let req = request.into_inner();

        // Update peer table with caller's info
        let caller: [u8; 20] = ctx.caller_eth_addr.into();
        if let Some(info) = req.self_info.filter(|i| !i.grpc_url.is_empty()) {
            let now = chrono::Utc::now().timestamp();
            let peer_url = info.grpc_url.clone();
            let mut table = self.state.peer_table.write().await;
            if caller != self.state.signing_key.eth_address
                && record_own_word(&mut table, caller, &ctx.caller_pubkey, info, now)
            {
                tracing::info!(%peer_url, "gossip: peer registered");
            }
        }

        // Return all known peers
        let peers: Vec<NodeInfo> = self
            .state
            .peer_table
            .read()
            .await
            .iter()
            .map(|(addr, info)| NodeInfo {
                grpc_url: info.grpc_url.clone(),
                eth_addr: hex::encode(addr),
                pubkey: info.pubkey.clone(),
                epoch: info.epoch,
                group_pubkey: info.group_pubkey.clone(),
                // Relayed as-is, its owner's signature with it: the receiver verifies it
                // against the owner, not against us.
                kem: info.kem.clone(),
                // Not relayed: a receiver takes a node's K state from that node alone.
                k: None,
            })
            .collect();

        // Signed, and for this push alone: over the network the answer decides whether a
        // restarting node takes its share for stale and where its calls go.
        let answer = GossipAnswer {
            self_info: Some(own_node_info(&self.state).await.map_err(|e| {
                tracing::error!(error = %e, "gossip: cannot describe this node");
                Status::internal("answer unavailable")
            })?),
            peers: peers.clone(),
        }
        .encode_to_vec();
        let msg = gossip_answer_signing_msg(&caller, &ctx.call, &answer);
        let signature = sign_bytes(&self.state.signing_key.private_key, &msg).map_err(|e| {
            tracing::error!(error = %e, "gossip answer signing failed");
            Status::internal("answer signing failed")
        })?;

        Ok(Response::new(GossipResponse { peers, answer, signature }))
    }

    /// DKG/reshare transport: buffer an inbound round message for the session driver.
    /// The round-1 p2p payload is ECIES-encrypted to us; decrypt it before buffering.
    /// The broadcast is stored as-is (it's public commitment data verified inside gennaro).
    async fn dkg_round(
        &self,
        request: Request<DkgRoundMsg>,
    ) -> Result<Response<DkgRoundAck>, Status> {
        // Authenticate: sender must be a current on-chain node. (Hardening TODO: bind
        // msg.from_index to the caller's nodeList position; gennaro's per-round commitment
        // checks already reject a message routed under the wrong identity.)
        let ctx = authenticate(
            request.metadata(),
            request.extensions(),
            "DkgRound",
            &self.state.config,
        )
        .await?;
        let msg = request.into_inner();

        // A K session has no gennaro checks behind it: the sender must be the node it says.
        let k_session = crate::kmaster::is_k_session(&msg.session_id);
        if k_session {
            require_full_for_k(&ctx, "DkgRound")?;
            let caller: [u8; 20] = ctx.caller_eth_addr.into();
            let id = crate::kmaster::participant_id(&self.state.config, &caller)
                .await
                .map_err(|e| Status::permission_denied(e.to_string()))?;
            if id != msg.from_index {
                return Err(Status::permission_denied(format!(
                    "participant {id} sent a K round message as {}",
                    msg.from_index
                )));
            }
        }

        let p2p = if msg.p2p.is_empty() {
            Vec::new()
        } else if k_session {
            // Sub-keys of K: only ever to the key this node announced for the session.
            let session_kem = self
                .state
                .dkg_sessions
                .read()
                .await
                .get(&msg.session_id)
                .and_then(|s| s.kem.clone())
                .ok_or_else(|| Status::failed_precondition("no session key for this K session"))?;
            open_reply(
                &self.state.signing_key,
                &session_kem,
                true,
                crate::kmaster::CONTEXT_KMS_K_P2P,
                &msg.p2p,
            )
            .map_err(|e| {
                tracing::error!(session = %msg.session_id, from = msg.from_index, error = %e, "K p2p decrypt failed");
                Status::internal("p2p decrypt failed")
            })?
        } else {
            // A round-1 share is sealed to the key this node announced for the session in
            // round 0. With no such key — this node is not in the session yet — it can only
            // be ECIES from a peer that predates ML-KEM keys, which `open_own` takes unless
            // [pq] require_cluster refuses it.
            let session_kem = self
                .state
                .dkg_sessions
                .read()
                .await
                .get(&msg.session_id)
                .and_then(|s| s.kem.clone());
            let require_pq = self.state.config.pq.require_cluster;
            let node = &self.state.signing_key;
            match session_kem {
                Some(kem) => open_reply(node, &kem, require_pq, CONTEXT_KMS_DKG_P2P, &msg.p2p),
                None => open_own(node, require_pq, CONTEXT_KMS_DKG_P2P, &msg.p2p),
            }
            .map_err(|e| {
                tracing::error!(session = %msg.session_id, from = msg.from_index, error = %e, "dkg p2p decrypt failed");
                Status::internal("p2p decrypt failed")
            })?
        };

        self.state
            .dkg_sessions
            .write()
            .await
            .entry(msg.session_id)
            .or_default()
            .record(msg.round, msg.from_index, msg.broadcast, p2p);

        Ok(Response::new(DkgRoundAck {}))
    }

    /// Reshare trigger: a recovering node asks us (a live committee member holding a share)
    /// to participate as a dealer. We run the reshare in the background and replace our own
    /// share with the refreshed one; the master (group pubkey) is preserved.
    async fn start_reshare(
        &self,
        request: Request<ReshareRequest>,
    ) -> Result<Response<ReshareAck>, Status> {
        let _ctx = authenticate(
            request.metadata(),
            request.extensions(),
            "StartReshare",
            &self.state.config,
        )
        .await?;
        let req = request.into_inner();

        // We can only deal if we hold a share.
        if self.state.shard.read().await.is_none() {
            return Err(Status::failed_precondition("no local share to reshare"));
        }

        // Run the dealer side in the background so we can ack promptly; the session
        // synchronises with the recovering node + other dealers via the DkgRound barrier.
        let state = self.state.clone();
        tokio::spawn(async move {
            let r = crate::init::run_reshare_dealer(
                &state,
                req.session_id,
                req.recovering_id,
                req.dealer_ids,
                req.epoch,
            )
            .await;
            let mt = crate::metrics::m();
            crate::metrics::record(&mt.dealer_ok, &mt.dealer_fail, &r);
            if let Err(e) = r {
                tracing::error!(error = %e, "reshare dealer session failed");
            }
        });

        Ok(Response::new(ReshareAck {}))
    }

    /// This node's answers for a v2 derivation, sealed to the caller's per-request ML-KEM key.
    async fn get_k_partial(
        &self,
        request: Request<KPartialRequest>,
    ) -> Result<Response<EncryptedKPart>, Status> {
        let ctx = authenticate(
            request.metadata(),
            request.extensions(),
            "GetKPartial",
            &self.state.config,
        )
        .await?;
        let req = request.into_inner();
        crate::app_request::check_forwarded(
            &self.state,
            &ctx,
            &req.app_id,
            &req.material,
            req.app_request.as_ref(),
            true,
        )
        .await?;
        let caller: [u8; 20] = ctx.caller_eth_addr.into();
        let kem = request_kem_of(&caller, req.caller_kem.as_ref())?;
        if self.state.k.read().await.is_none() {
            return Err(Status::unavailable("this node holds no K"));
        }
        let (ciphertext, from_id, signature) = crate::kmaster::answer_partial(
            &self.state,
            &caller,
            &ctx.caller_pubkey,
            &kem,
            &req.app_id,
            &req.material,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "K partial failed");
            Status::internal("K partial failed")
        })?;
        Ok(Response::new(EncryptedKPart { ciphertext, from_id, signature }))
    }

    /// A node that lost K gets back the sub-keys it shares with this one.
    async fn get_k_shares(
        &self,
        request: Request<KSharesRequest>,
    ) -> Result<Response<EncryptedKPart>, Status> {
        let ctx = authenticate(
            request.metadata(),
            request.extensions(),
            "GetKShares",
            &self.state.config,
        )
        .await?;
        require_full_for_k(&ctx, "GetKShares")?;
        let req = request.into_inner();
        let caller: [u8; 20] = ctx.caller_eth_addr.into();
        let kem = request_kem_of(&caller, req.caller_kem.as_ref())?;
        if self.state.k.read().await.is_none() {
            return Err(Status::unavailable("this node holds no K"));
        }
        let (ciphertext, from_id, signature) =
            crate::kmaster::answer_shares(&self.state, &caller, &ctx.caller_pubkey, &kem)
                .await
                .map_err(|e| {
                    tracing::warn!(error = %e, "K shares refused");
                    Status::failed_precondition(e)
                })?;
        Ok(Response::new(EncryptedKPart { ciphertext, from_id, signature }))
    }

    /// Join a K genesis that participant 1 started. Runs in the background, like a reshare.
    async fn start_k_genesis(
        &self,
        request: Request<KGenesisRequest>,
    ) -> Result<Response<KGenesisAck>, Status> {
        let ctx = authenticate(
            request.metadata(),
            request.extensions(),
            "StartKGenesis",
            &self.state.config,
        )
        .await?;
        require_full_for_k(&ctx, "StartKGenesis")?;
        let req = request.into_inner();
        if !crate::kmaster::valid_genesis_session(&self.state.config.tapp.app_id, &req.session_id) {
            return Err(Status::invalid_argument("not a K genesis session of this cluster"));
        }
        // The disaster gate, K's own: a node that holds K never joins a genesis.
        if self.state.k.read().await.is_some() {
            return Err(Status::failed_precondition("this node already holds K"));
        }
        crate::kmaster::refuse_genesis(&self.state)
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        if !crate::kmaster::capable(&self.state) {
            return Err(Status::failed_precondition("this node cannot hold K"));
        }
        let busy = self
            .state
            .k_busy
            .clone()
            .try_lock_owned()
            .map_err(|_| Status::unavailable("a K session is already running here"))?;
        let state = self.state.clone();
        tokio::spawn(async move {
            let _busy = busy;
            if let Err(e) = crate::kmaster::run_genesis(&state, &req.session_id).await {
                tracing::error!(error = %e, "K genesis failed");
            }
        });
        Ok(Response::new(KGenesisAck {}))
    }
}

/// The ML-KEM key a request for K material offers, verified against its sender. Required:
/// what K answers goes only to a key made for the request, never to a standing one or ECIES.
fn request_kem_of(caller: &[u8; 20], offered: Option<&KemKey>) -> Result<Vec<u8>, Status> {
    verified_request_kem_key(caller, offered)
        .map(|k| k.public_key)
        .ok_or_else(|| Status::failed_precondition("K is sent only to an ML-KEM key the request offers"))
}

impl KmsClusterService {
    /// The caller's ML-KEM key: the one its request carries, signed by the caller — else the
    /// standing key gossip taught us. `None` for a caller that has none (it predates them).
    ///
    /// The standing key only while `[pq] require_cluster` is off. The request signature does
    /// not cover the body, so whoever can alter a request can strip its key; answered to the
    /// standing key, the answer would open for whoever takes that node later. Under
    /// `require_cluster` every node sends a key with each request, and one without gets
    /// `None` here, which `seal_for` then refuses.
    async fn caller_kem(&self, caller: &[u8; 20], in_request: Option<&KemKey>) -> Option<Vec<u8>> {
        if let Some(k) = verified_request_kem_key(caller, in_request) {
            return Some(k.public_key);
        }
        if self.state.config.pq.require_cluster {
            return None;
        }
        self.state
            .peer_table
            .read()
            .await
            .get(caller)
            .and_then(|p| p.kem.as_ref())
            .map(|k| k.public_key.clone())
    }

    /// Init mode: if pending_shards exists, find the shard for the caller by
    /// their position in the on-chain nodeList and return it encrypted.
    async fn try_assign_init_shard(
        &self,
        caller_pubkey: &[u8],
        caller_kem: Option<&[u8]>,
    ) -> Result<Option<EncryptedShard>, Status> {
        let pending = self.state.pending_shards.read().await;
        let shards = match pending.as_ref() {
            Some(s) => s,
            None => return Ok(None),
        };

        let caller_addr = crate::auth::eth_address_from_pubkey(caller_pubkey);

        let node_list = crate::chain::get_signer_addresses(
            &self.state.config.chain.rpc_url,
            &self.state.config.chain.contract_address,
            &self.state.config.tapp.app_id,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "getNodeList failed");
            Status::internal("membership lookup failed")
        })?;

        let position = node_list
            .iter()
            .position(|a| *a == caller_addr)
            .ok_or_else(|| Status::permission_denied("caller not in on-chain nodeList"))?;

        let (shard_index, shard_bytes) = shards
            .get(position)
            .ok_or_else(|| {
                tracing::error!(position, "no shard at caller's nodeList position");
                Status::internal("no shard available")
            })?;

        let ciphertext = seal_for(
            caller_pubkey,
            caller_kem,
            self.state.config.pq.require_cluster,
            CONTEXT_KMS_SHARD,
            shard_bytes,
        )
        .map_err(|e| {
            tracing::error!(error = %e, "init-shard encryption failed");
            Status::failed_precondition("encryption failed")
        })?;

        let addr_bytes: [u8; 20] = caller_addr.into();
        let msg = shard_signing_msg("RequestShard", &addr_bytes, *shard_index, &ciphertext);
        let signature = sign_bytes(&self.state.signing_key.private_key, &msg).map_err(|e| {
            tracing::error!(error = %e, "init-shard response signing failed");
            Status::internal("response signing failed")
        })?;

        Ok(Some(EncryptedShard {
            ciphertext,
            shard_index: *shard_index,
            signature,
        }))
    }

    /// Recovery mode: re-issue the shard for a node that has lost it.
    ///
    /// DEFERRED to S3 (proactive resharing). Polynomial-consistent shard repair on the
    /// BLS12-381 share format requires Lagrange interpolation at an arbitrary point, which
    /// `vsss-rs` does not expose as a library primitive (its `combine` only interpolates at
    /// x=0). Hand-rolling that interpolation would be exactly the self-built crypto we are
    /// avoiding; the master-reconstructing variant is exactly the single point S1 removes.
    /// Recovery will return as library-backed resharing under S3.
    async fn recover_shard_for_caller(
        &self,
        _caller_pubkey: &[u8],
    ) -> Result<EncryptedShard, Status> {
        Err(Status::unimplemented(
            "shard recovery is deferred to S3 (proactive resharing); \
             only initial shard assignment is supported in this build",
        ))
    }
}

// ─── Peer client ──────────────────────────────────────────────────────────────

/// Call GetDprfPartial on a peer, decrypt the response, return (shard_index, partial_bytes).
pub async fn get_dprf_partial(
    peer_url: &str,
    app_id: &str,
    material: &[u8],
    app_request: &AppRequest,
    own: &crate::tee::NodeKey,
    config: &crate::config::Config,
) -> anyhow::Result<(u32, Vec<u8>, u64)> {
    use tonic::transport::Channel;

    // Bound both the TCP connect and each request so an unreachable/black-hole peer
    // (SYN dropped → connect would otherwise block for the OS SYN timeout) fails fast
    // instead of stalling the whole derivation.
    let channel = Channel::from_shared(peer_url.to_string())?
        .connect_timeout(std::time::Duration::from_secs(2))
        .timeout(std::time::Duration::from_secs(3))
        .connect()
        .await?;

    let mut client = proto::kms_cluster_client::KmsClusterClient::new(channel);

    // A key for this request alone, not the node's standing one (see `envelope`): the partial
    // is sealed to it and it goes when this function returns.
    let (kem, offer) = request_kem(own)?;
    let request = signed_call(
        own,
        config,
        "GetDprfPartial",
        DprfPartialRequest {
            app_id: app_id.to_string(),
            material: material.to_vec(),
            caller_kem: Some(offer),
            app_request: Some(app_request.clone()),
        },
    )?;

    let resp = client.get_dprf_partial(request).await?.into_inner();

    // Verify origin + integrity BEFORE decrypting: the signer must be a registered node and
    // the signature must cover this exact ciphertext/metadata bound to us. Without this an
    // active attacker could substitute a ciphertext we would decrypt into an attacker value.
    let signing_msg = dprf_partial_signing_msg(&own.eth_address, resp.shard_index, resp.epoch, &resp.ciphertext);
    verify_cluster_response(&signing_msg, &resp.signature, config)
        .await
        .map_err(|e| anyhow::anyhow!("partial response verification failed: {}", e))?;

    let partial_bytes = open_reply(own, &kem, config.pq.require_cluster, CONTEXT_KMS_PARTIAL, &resp.ciphertext)
        .map_err(|e| anyhow::anyhow!("partial decrypt failed: {}", e))?;

    Ok((resp.shard_index, partial_bytes, resp.epoch))
}

/// Deliver one DKG/reshare round message to a peer (fire-and-forget beyond the ack).
/// `broadcast` is public; `p2p` (round 1 only) must already be ECIES-encrypted for the
/// recipient by the caller (the driver knows each peer's pubkey).
/// Anything to do with K is for nodes that sign their calls in full: every build that can hold
/// K does, so this refuses no one legitimate, and an old-style signature (method and timestamp
/// only, reusable with another body for the tolerance) never reaches K.
fn require_full_for_k(ctx: &AuthContext, method: &str) -> Result<(), Status> {
    if ctx.full {
        Ok(())
    } else {
        Err(Status::permission_denied(format!(
            "{method} for K is only for a node that signs its calls in full"
        )))
    }
}

pub async fn send_dkg_round(
    peer_url: &str,
    session_id: &str,
    round: u32,
    from_index: u32,
    broadcast: Vec<u8>,
    p2p: Vec<u8>,
    own: &crate::tee::NodeKey,
    config: &crate::config::Config,
) -> anyhow::Result<()> {
    use tonic::transport::Channel;

    // Bounded, as every other cluster call is: a round message is retried
    // (dkg::broadcast_round), and a peer that drops packets must cost seconds per try, not the
    // OS connect timeout.
    let channel = Channel::from_shared(peer_url.to_string())?
        .connect_timeout(std::time::Duration::from_secs(2))
        .timeout(std::time::Duration::from_secs(5))
        .connect()
        .await?;
    let mut client = proto::kms_cluster_client::KmsClusterClient::new(channel);

    let request = signed_call(
        own,
        config,
        "DkgRound",
        DkgRoundMsg {
            session_id: session_id.to_string(),
            round,
            from_index,
            broadcast,
            p2p,
        },
    )?;

    client.dkg_round(request).await?;
    Ok(())
}

/// Ask a live committee member (`peer_url`) to join a reshare as a dealer.
pub async fn send_start_reshare(
    peer_url: &str,
    session_id: &str,
    recovering_id: u32,
    dealer_ids: Vec<u32>,
    epoch: u64,
    own: &crate::tee::NodeKey,
    config: &crate::config::Config,
) -> anyhow::Result<()> {
    use tonic::transport::Channel;

    let channel = Channel::from_shared(peer_url.to_string())?
        .connect_timeout(std::time::Duration::from_secs(2))
        .timeout(std::time::Duration::from_secs(3))
        .connect()
        .await?;
    let mut client = proto::kms_cluster_client::KmsClusterClient::new(channel);

    let request = signed_call(
        own,
        config,
        "StartReshare",
        ReshareRequest {
            session_id: session_id.to_string(),
            recovering_id,
            dealer_ids,
            epoch,
        },
    )?;

    client.start_reshare(request).await?;
    Ok(())
}

// ─── Concurrent collect helper (used by server.rs /app-key handler) ───────────

/// Concurrently collect DPRF partials from all peers + own share, then combine them
/// (in-group Lagrange) into the 32-byte app key for (app_id, material). The master scalar
/// is NEVER reconstructed — this is the threshold-BLS derivation that removes the use-time
/// single point. Peer list is read from the dynamic peer table.
/// Which nodes actually served one derive. The coordinator is the only party that knows this —
/// it is the one that collected the partials — and without recording it there is no way to
/// answer "who served this request" after the fact.
pub struct DeriveTrace {
    /// The node that coordinated this derive — its own shard index. It is always present in
    /// `servers` too, but that list is sorted, so without this field there is no way to tell
    /// which of the entries did the collecting. This is what identifies the node in the log:
    /// the same `own_id` that /peers and the dashboard's node table report, so the log needs no
    /// separately-configured hostname to say where it came from.
    pub coordinator: u32,
    /// Polynomial epoch the combine ran on.
    pub epoch: u64,
    /// 1-based shard indices whose partial went into the combine, including this node's own.
    /// Sorted. Its length is how much slack the derive had over `threshold`.
    pub servers: Vec<u32>,
    /// Version 2 only: the participant ids whose K answers went in, including this node's.
    pub k_servers: Vec<u32>,
}

pub async fn collect_and_dprf(
    state: &AppState,
    app_id: &str,
    material: &[u8],
    app_request: &AppRequest,
) -> Result<([u8; 32], DeriveTrace), KmsError> {
    let own = state
        .shard
        .read()
        .await
        .clone()
        .ok_or_else(|| KmsError::ConfigError("node not initialized".into()))?;

    // Own partial, computed locally from this node's share.
    let own_share =
        share_from_bytes(&own.shard_bytes).map_err(|e| KmsError::CryptoError(e.to_string()))?;
    let msg = dprf_message(app_id, material);
    let own_partial =
        dprf_partial(&own_share, &msg).map_err(|e| KmsError::CryptoError(e.to_string()))?;

    let threshold = state.config.cluster.threshold as usize;

    // Collect partials until ONE epoch reaches `threshold`, then STOP and combine that epoch.
    //
    // Two invariants combine here:
    //   * Never mix epochs: partials from two different polynomials Lagrange-combine to a wrong
    //     key, so we bucket by epoch and only ever combine a single-epoch set. (Every epoch
    //     shares the same master, so any single-epoch threshold set yields the same app key —
    //     it doesn't matter which epoch fills first.)
    //   * A dead node must not affect normal use: we return as soon as some epoch has enough,
    //     never waiting for stragglers; pending peer futures (incl. an unreachable one still
    //     connecting) are dropped/cancelled on return.
    let mut buckets: std::collections::HashMap<u64, Vec<_>> = std::collections::HashMap::new();
    // Per-epoch dedup by source shard index (stale peer_table entries can yield a node twice,
    // which would feed a duplicate Lagrange identifier into the combine).
    let mut seen: std::collections::HashMap<u64, std::collections::HashSet<u32>> =
        std::collections::HashMap::new();
    // Which shard indices actually landed in each bucket. Distinct from `seen`, which also
    // holds indices whose payload failed to parse and therefore served nothing.
    let mut contributors: std::collections::HashMap<u64, Vec<u32>> =
        std::collections::HashMap::new();
    let mut ready: Option<u64> = None;

    seen.entry(own.epoch).or_default().insert(own.shard_index);
    buckets.entry(own.epoch).or_default().push(own_partial);
    contributors.entry(own.epoch).or_default().push(own.shard_index);
    if buckets[&own.epoch].len() >= threshold {
        ready = Some(own.epoch);
    }

    let peer_urls = state.peer_urls().await;
    let mut peer_futures: FuturesUnordered<_> = peer_urls
        .iter()
        .map(|url| {
            get_dprf_partial(
                url,
                app_id,
                material,
                app_request,
                &state.signing_key,
                &state.config,
            )
        })
        .collect();

    while ready.is_none() {
        match peer_futures.next().await {
            Some(Ok((idx, bytes, epoch))) => {
                if !seen.entry(epoch).or_default().insert(idx) {
                    continue;
                }
                // Parse best-effort: a peer whose gRPC + ECIES succeed can still return an
                // empty/malformed payload. Discard it individually (don't count it) rather than
                // aborting — tolerate up to n - threshold bad nodes.
                match partial_from_bytes(&bytes) {
                    Ok(p) => {
                        let bucket = buckets.entry(epoch).or_default();
                        bucket.push(p);
                        contributors.entry(epoch).or_default().push(idx);
                        if bucket.len() >= threshold {
                            ready = Some(epoch);
                        }
                    }
                    Err(e) => {
                        crate::metrics::inc(&crate::metrics::m().dprf_discarded_malformed);
                        tracing::warn!(shard_index = idx, epoch, error = %e, "discarding malformed partial");
                    }
                }
            }
            Some(Err(e)) => {
                crate::metrics::inc(&crate::metrics::m().dprf_discarded_peer_error);
                tracing::warn!(error = %e, "peer partial collection failed");
            }
            // No more peers to hear from and still short of threshold in every epoch.
            None => break,
        }
    }

    let epoch = ready.ok_or_else(|| {
        crate::metrics::inc(&crate::metrics::m().dprf_short);
        let best = buckets.values().map(|b| b.len()).max().unwrap_or(0);
        KmsError::CryptoError(format!(
            "not enough valid partials in any single epoch: best {}, need {}",
            best, threshold
        ))
    })?;

    // Combine → VERIFY against the group public key → derive. `from_shares` cannot detect a
    // Byzantine/garbage partial; without this check a bad partial would silently yield a wrong
    // (but deterministic) key. Verifying σ = s·H(msg) against group_pubkey (= s·G) rejects any
    // non-all-honest set instead of handing out a wrong key.
    let sigma = dprf_sigma(&buckets[&epoch]).map_err(|e| KmsError::CryptoError(e.to_string()))?;
    let group_pubkey = state
        .group_pubkey
        .read()
        .await
        .clone()
        .ok_or_else(|| KmsError::CryptoError("no group public key to verify against".into()))?;
    dprf_verify(&sigma, &group_pubkey, &msg).map_err(|e| KmsError::CryptoError(e.to_string()))?;

    let mut servers = contributors.remove(&epoch).unwrap_or_default();
    servers.sort_unstable();
    Ok((
        sigma_to_app_key(&sigma),
        DeriveTrace { coordinator: own.shard_index, epoch, servers, k_servers: Vec::new() },
    ))
}

// ─── Gossip background task ───────────────────────────────────────────────────

/// Spawn the gossip background task. Call once after node initialization.
pub fn start_gossip_task(state: AppState) {
    tokio::spawn(async move {
        // Short initial delay to let both HTTP and gRPC servers come up
        tokio::time::sleep(Duration::from_secs(5)).await;
        loop {
            // Piggyback the sealed-share path probe on this loop so the /metrics scrape path
            // stays free of filesystem I/O. A path that stopped being writable is invisible
            // everywhere else until the next share change tries to persist and fails.
            crate::metrics::probe_share_path(
                crate::init::sealed_share_path(&state).as_deref(),
            );
            gossip_round(&state).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
}

async fn gossip_round(state: &AppState) {
    let self_url = &state.config.cluster.self_url;
    if self_url.is_empty() {
        tracing::debug!("cluster.self_url not set, skipping gossip");
        return;
    }

    // Whom the chain lists. Unreadable (or empty) says nothing about anyone: no peer is dropped
    // for it, and none is taken on another's word.
    let members = crate::chain::get_signer_addresses(
        &state.config.chain.rpc_url,
        &state.config.chain.contract_address,
        &state.config.tapp.app_id,
    )
    .await
    .unwrap_or_default();
    if !members.is_empty() {
        drop_former_members(&mut *state.peer_table.write().await, &members);
    }

    let targets = gossip_targets(
        &*state.peer_table.read().await,
        &state.signing_key.eth_address,
        &members,
        &state.config.cluster,
        chrono::Utc::now().timestamp(),
    );
    if targets.is_empty() {
        return;
    }

    let self_info = match own_node_info(state).await {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!("gossip: cannot sign own ML-KEM key: {}", e);
            return;
        }
    };

    for target in &targets {
        let m = crate::metrics::m();
        let (call, response) =
            match push_gossip(target, self_info.clone(), &state.signing_key, &state.config).await {
                Ok(r) => r,
                Err(e) => {
                    crate::metrics::inc(&m.gossip_push_fail);
                    tracing::warn!(target = %target, error = %e, "gossip push failed");
                    continue;
                }
            };
        let answer = match check_answer(state, target, &call, response).await {
            Ok(a) => a,
            Err(reason) => {
                crate::metrics::inc(&m.gossip_push_refused);
                tracing::warn!(target = %target, %reason, "gossip answer refused");
                continue;
            }
        };
        crate::metrics::inc(&m.gossip_push_ok);
        let now = chrono::Utc::now().timestamp();
        m.gossip_last_success
            .store(now, std::sync::atomic::Ordering::Relaxed);
        learn_from_answer(
            &mut *state.peer_table.write().await,
            &state.signing_key.eth_address,
            self_url,
            &members,
            target,
            answer,
            now,
        );
    }
}

/// Whom to push to. The peer table is the authority on where a node is: each has the one URL it
/// gave, which supersedes the seed for it. The seeds are asked as well while there is a member
/// we do not hear from, which at the start is all of them: if the first peer we know is one
/// whose answers are refused, we would otherwise ask no other and never find the rest.
fn gossip_targets(
    table: &HashMap<[u8; 20], PeerInfo>,
    own_addr: &[u8; 20],
    members: &[Address],
    cluster: &crate::config::ClusterConfig,
    now: i64,
) -> Vec<String> {
    let mut targets: Vec<String> = table.values().map(|p| p.grpc_url.clone()).collect();
    let silent = |m: &Address| m.0 != *own_addr && !table.get(&m.0).is_some_and(|p| p.is_live(now));
    if targets.is_empty() || members.iter().any(silent) {
        for seed in &cluster.seeds {
            if !targets.contains(seed) {
                targets.push(seed.clone());
            }
        }
    }
    targets.retain(|u| *u != cluster.self_url);
    targets
}

/// What this node says of itself, in its pushes and in its answers to those of others.
async fn own_node_info(state: &AppState) -> Result<NodeInfo, KmsError> {
    Ok(NodeInfo {
        grpc_url: state.config.cluster.self_url.clone(),
        eth_addr: hex::encode(state.signing_key.eth_address),
        // Left empty: the receiver takes our pubkey from the signature on the message (see
        // `record_own_word`), not from this field.
        pubkey: Vec::new(),
        epoch: state.shard.read().await.as_ref().map(|s| s.epoch).unwrap_or(0),
        group_pubkey: state.group_pubkey.read().await.clone().unwrap_or_default(),
        kem: Some(own_kem_key(&state.signing_key)?),
        k: crate::kmaster::own_info(state).await,
    })
}

/// Push this node's info to `peer_url`. Returns what came back, unchecked (`check_answer`),
/// and the id of the push it must be signed under.
async fn push_gossip(
    peer_url: &str,
    self_info: NodeInfo,
    own: &crate::tee::NodeKey,
    config: &crate::config::Config,
) -> anyhow::Result<(CallId, GossipResponse)> {
    use tonic::transport::Channel;

    let channel = Channel::from_shared(peer_url.to_string())?
        .connect_timeout(std::time::Duration::from_secs(2))
        .timeout(std::time::Duration::from_secs(3))
        .connect()
        .await?;

    let mut client = proto::kms_cluster_client::KmsClusterClient::new(channel);

    let (request, call) = signed_call_with_id(
        own,
        config,
        "Gossip",
        GossipRequest {
            self_info: Some(self_info),
        },
    )?;

    Ok((call, client.gossip(request).await?.into_inner()))
}

// ─── What a push brings back ──────────────────────────────────────────────────

/// The answer to a push, as far as it can be believed.
#[derive(Debug)]
enum Answer {
    /// Signed for this push by a member: which one, its public key, and what it says.
    Signed {
        signer: [u8; 20],
        pubkey: Vec<u8>,
        answer: GossipAnswer,
    },
    /// LEGACY(unsigned gossip answers): from a node that predates them, or from whoever is on
    /// the path. Goes with `GossipResponse.peers`.
    Unsigned(Vec<NodeInfo>),
}

/// Who answered a push, and whether to listen. An answer without a member's signature on it for
/// this very push (`call`) is refused, but for the unsigned one of an older node: that is taken
/// until `[auth] require_full_cluster` is on, or a node at that URL has signed an answer.
async fn check_answer(
    state: &AppState,
    target: &str,
    call: &CallId,
    response: GossipResponse,
) -> Result<Answer, String> {
    let GossipResponse { peers, answer, signature } = response;
    if answer.is_empty() && signature.is_empty() {
        if state.config.auth.require_full_cluster {
            return Err("it is not signed, and [auth] require_full_cluster is on".into());
        }
        let table = state.peer_table.read().await;
        if table.values().any(|p| p.signs_answers && p.grpc_url == target) {
            return Err("it is not signed, though the node there has signed its answers".into());
        }
        return Ok(Answer::Unsigned(peers));
    }
    let msg = gossip_answer_signing_msg(&state.signing_key.eth_address, call, &answer);
    let (signer, pubkey) = cluster_signer(&msg, &signature, &state.config)
        .await
        .map_err(|e| e.to_string())?;
    let answer = GossipAnswer::decode(answer.as_slice()).map_err(|e| format!("unreadable: {e}"))?;
    Ok(Answer::Signed { signer: signer.into(), pubkey, answer })
}

/// Enter what a member says of itself, in a push or an answer it signed: that replaces whatever
/// was known of it. Returns whether the table did not have it yet.
fn record_own_word(
    table: &mut HashMap<[u8; 20], PeerInfo>,
    addr: [u8; 20],
    pubkey: &[u8],
    info: NodeInfo,
    now: i64,
) -> bool {
    let known = table.remove(&addr);
    let is_new = known.is_none();
    // What we knew of its ML-KEM key carries over: this only replaces it with a later one, or
    // retires it if the node now sends none (see learn_kem).
    let (mut kem, mut kem_floor, signs_answers) = known
        .map(|p| (p.kem, p.kem_floor, p.signs_answers))
        .unwrap_or((None, 0, false));
    learn_kem(
        &mut kem,
        &mut kem_floor,
        verified_kem_key(&addr, info.kem.as_ref()),
        true,
        now.max(0) as u64,
    );
    table.insert(
        addr,
        PeerInfo {
            grpc_url: info.grpc_url,
            last_seen: now,
            // Recovered from its signature (authoritative), not a self-reported field.
            pubkey: pubkey.to_vec(),
            epoch: info.epoch,
            group_pubkey: info.group_pubkey,
            kem,
            kem_floor,
            // Its own word on K, straight from it: none is a node that cannot hold K.
            k: info.k.map(|k| k.check),
            signs_answers,
        },
    );
    is_new
}

/// Drop whoever the chain no longer lists: a node replaced since, whose old signer would
/// otherwise stay known — at a URL that is dead, or its successor's — for as long as this
/// process runs.
fn drop_former_members(table: &mut HashMap<[u8; 20], PeerInfo>, members: &[Address]) {
    table.retain(|addr, p| {
        let listed = members.contains(&Address::from(*addr));
        if !listed {
            tracing::info!(eth_addr = %hex::encode(addr), peer_url = %p.grpc_url, "gossip: dropped a node the chain no longer lists");
        }
        listed
    });
}

/// Enter what the answer to our push to `target` says: of the node that signed it, and of the
/// other members it knows.
///
/// A member's word on another is second hand. It is how a node hears of peers it has not met,
/// and it is taken only for a node the chain lists, and only while we do not hear from that node
/// ourselves: what it says of its own address and epoch is then newer, and no third party's to
/// change.
fn learn_from_answer(
    table: &mut HashMap<[u8; 20], PeerInfo>,
    own_addr: &[u8; 20],
    own_url: &str,
    members: &[Address],
    target: &str,
    answer: Answer,
    now: i64,
) {
    let relayed = match answer {
        Answer::Signed { signer, pubkey, answer } => {
            // The signer is alive, and no one else is on account of sharing its URL.
            if signer != *own_addr {
                let mut info = answer.self_info.unwrap_or_default();
                if info.grpc_url.is_empty() {
                    info.grpc_url = target.to_string();
                }
                record_own_word(table, signer, &pubkey, info, now);
                if let Some(p) = table.get_mut(&signer) {
                    p.signs_answers = true;
                }
            }
            answer.peers
        }
        Answer::Unsigned(peers) => {
            // Something answers there; whoever we know at that URL counts as alive.
            for p in table.values_mut().filter(|p| p.grpc_url == target) {
                p.last_seen = now;
            }
            peers
        }
    };

    for peer in relayed {
        if peer.grpc_url.is_empty() || peer.grpc_url == own_url {
            continue;
        }
        let addr: [u8; 20] = match hex::decode(&peer.eth_addr).map(<[u8; 20]>::try_from) {
            Ok(Ok(a)) => a,
            _ => {
                tracing::warn!(eth_addr = %peer.eth_addr, "gossip: invalid eth_addr in response");
                continue;
            }
        };
        if addr == *own_addr || !members.contains(&Address::from(addr)) {
            continue;
        }
        // Relayed, but signed by the peer itself: whoever passed it on could not have made it up.
        let kem = verified_kem_key(&addr, peer.kem.as_ref());
        // The secp256k1 key is relayed bare, so take it only if it is the key of the address it
        // is listed under — else a relay could have shares encrypted to its own.
        let pubkey_ok = !peer.pubkey.is_empty()
            && crate::auth::eth_address_from_pubkey(&peer.pubkey).0 == addr;
        if !peer.pubkey.is_empty() && !pubkey_ok {
            tracing::warn!(eth_addr = %peer.eth_addr, "gossip: relayed pubkey does not match its address — ignored");
        }
        match table.entry(addr) {
            Entry::Occupied(mut known) => {
                let known = known.get_mut();
                learn_kem(&mut known.kem, &mut known.kem_floor, kem, false, now.max(0) as u64);
                if known.is_live(now) {
                    continue;
                }
                // RELAYED knowledge: update what we know about the peer (url/pubkey/epoch) but
                // NEVER its liveness — otherwise a mesh keeps re-advertising a dead node and it
                // never expires (a dead peer would keep being picked as a reshare dealer and
                // stall every session).
                known.grpc_url = peer.grpc_url;
                if pubkey_ok {
                    known.pubkey = peer.pubkey;
                }
                // Epoch is monotonic per node; take the larger so a stale gossip entry can't
                // drag a peer's known epoch backwards.
                known.epoch = known.epoch.max(peer.epoch);
                // Last non-empty value wins: a peer that has not reported one yet must not
                // erase what we already learned about it, or a fork would flicker in and out
                // of view.
                if !peer.group_pubkey.is_empty() {
                    known.group_pubkey = peer.group_pubkey;
                }
            }
            Entry::Vacant(new) => {
                tracing::info!(peer_url = %peer.grpc_url, "gossip: discovered new peer");
                new.insert(PeerInfo {
                    grpc_url: peer.grpc_url,
                    // Known via relay only — not yet seen alive by US. We'll push to it next
                    // round; its answer bumps this.
                    last_seen: 0,
                    pubkey: if pubkey_ok { peer.pubkey } else { Vec::new() },
                    epoch: peer.epoch,
                    group_pubkey: peer.group_pubkey,
                    kem,
                    kem_floor: 0,
                    // Until it speaks for itself.
                    k: None,
                    signs_answers: false,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::eth_address_from_pubkey, config::Config, server::ShardState, tee::NodeKey};
    use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

    const NOW: i64 = 1_800_000_000;

    fn node() -> NodeKey {
        let sk = k256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let addr = eth_address_from_pubkey(sk.verifying_key().to_encoded_point(false).as_bytes());
        NodeKey::new(sk.to_bytes().into(), addr.0, None)
    }

    fn pubkey(key: &NodeKey) -> Vec<u8> {
        k256::ecdsa::SigningKey::from_slice(&key.private_key)
            .unwrap()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    /// A chain whose nodeList for every app is `members`.
    async fn chain(members: &[&NodeKey]) -> MockServer {
        let mut list = format!("0x{:064x}{:064x}", 0x20, members.len());
        for m in members {
            list += &format!("{:0>64}", hex::encode(m.eth_address));
        }
        let rpc = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": list}),
            ))
            .mount(&rpc)
            .await;
        rpc
    }

    fn config(rpc: &MockServer, self_url: &str, seeds: &[&str], strict: bool) -> Config {
        let mut c: Config = toml::from_str(&format!(
            r#"
            [server]
            [tapp]
            app_id = "kms"
            [chain]
            rpc_url = "{}"
            contract_address = "0x00000000000000000000000000000000000000aa"
            [cluster]
            threshold = 2
            total_nodes = 3
            self_url = "{self_url}"
            seeds = {seeds:?}
            "#,
            rpc.uri()
        ))
        .unwrap();
        c.auth.require_full_cluster = strict;
        c
    }

    /// A node that holds a share of `epoch`, serving at `state.config.cluster.self_url`.
    async fn serve(rpc: &MockServer, key: NodeKey, epoch: u64) -> AppState {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = AppState::new(config(rpc, &url, &[], false), key);
        *state.shard.write().await = Some(ShardState {
            shard_index: 1,
            shard_bytes: vec![],
            epoch,
        });
        let incoming = futures::stream::unfold(listener, |l| async {
            Some((l.accept().await.map(|(socket, _)| socket), l))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .layer(crate::auth::BodyDigestLayer)
                .add_service(service(state.clone()))
                .serve_with_incoming(incoming),
        );
        state
    }

    fn peer(url: &str, epoch: u64, last_seen: i64) -> PeerInfo {
        PeerInfo {
            grpc_url: url.into(),
            last_seen,
            pubkey: vec![],
            epoch,
            group_pubkey: vec![],
            kem: None,
            kem_floor: 0,
            k: None,
            signs_answers: false,
        }
    }

    fn info(key: &NodeKey, url: &str, epoch: u64) -> NodeInfo {
        NodeInfo {
            grpc_url: url.into(),
            eth_addr: hex::encode(key.eth_address),
            pubkey: pubkey(key),
            epoch,
            ..Default::default()
        }
    }

    fn addresses(keys: &[&NodeKey]) -> Vec<Address> {
        keys.iter().map(|k| Address::from(k.eth_address)).collect()
    }

    /// One push is enough to know the peer itself — its address, epoch and key are its own word
    /// — and to hear of the other members it knows. A node the chain does not list is not one.
    #[tokio::test]
    async fn a_push_brings_back_the_peer_s_own_word_and_whom_it_knows() {
        let (a, b, c, gone) = (node(), node(), node(), node());
        let rpc = chain(&[&a, &b, &c]).await;
        let (b_addr, b_pubkey, c_addr) = (b.eth_address, pubkey(&b), c.eth_address);
        let b = serve(&rpc, b, 7).await;
        {
            let mut table = b.peer_table.write().await;
            table.insert(c_addr, peer("http://c", 6, NOW));
            table.insert(gone.eth_address, peer("http://gone", 99, NOW));
        }
        let b_url = b.config.cluster.self_url.clone();
        let a = AppState::new(config(&rpc, "http://a", &[&b_url], false), a);

        gossip_round(&a).await;

        let table = a.peer_table.read().await;
        let seen = &table[&b_addr];
        assert_eq!((seen.grpc_url.as_str(), seen.epoch), (b_url.as_str(), 7));
        assert_eq!(seen.pubkey, b_pubkey);
        assert!(seen.kem.is_some() && seen.signs_answers);
        assert!(seen.is_live(chrono::Utc::now().timestamp()));
        let heard_of = &table[&c_addr];
        assert_eq!((heard_of.epoch, heard_of.last_seen), (6, 0), "second hand: known, not alive");
        assert_eq!(table.len(), 2, "no node that the chain does not list");
        drop(table);
        assert_eq!(a.known_epoch().await, 7);
        assert!(b.peer_table.read().await.contains_key(&a.signing_key.eth_address));
    }

    /// The answer decides which epoch a restarting node takes for the cluster's, so nothing but
    /// what a member signed for this very push may pass.
    #[tokio::test]
    async fn an_answer_no_member_signed_for_this_push_is_refused() {
        let (a, a2, b, stranger) = (node(), node(), node(), node());
        let rpc = chain(&[&a, &a2, &b]).await;
        let b = serve(&rpc, b, 3).await;
        let url = b.config.cluster.self_url.clone();
        let a = AppState::new(config(&rpc, "http://a", &[], false), a);
        let a2 = AppState::new(config(&rpc, "http://a2", &[], false), a2);
        let push = |from: AppState, to: String| async move {
            let me = own_node_info(&from).await.unwrap();
            push_gossip(&to, me, &from.signing_key, &from.config).await.unwrap()
        };

        let (call, good) = push(a.clone(), url.clone()).await;
        assert!(matches!(
            check_answer(&a, &url, &call, good.clone()).await,
            Ok(Answer::Signed { signer, .. }) if signer == b.signing_key.eth_address
        ));

        // Changed on the way: another epoch for the node that signed it.
        let mut said = GossipAnswer::decode(good.answer.as_slice()).unwrap();
        said.self_info.as_mut().unwrap().epoch = u64::MAX - 1;
        let altered = GossipResponse { answer: said.encode_to_vec(), ..good.clone() };
        assert!(check_answer(&a, &url, &call, altered).await.is_err());
        // An answer to an earlier push of ours, and one given to another node.
        let (later, _) = push(a.clone(), url.clone()).await;
        assert!(check_answer(&a, &url, &later, good.clone()).await.is_err());
        assert!(check_answer(&a2, &url, &call, good.clone()).await.is_err());
        // Without the signature, whether the rest is left or not, it is not an older node's.
        let bare = GossipResponse { signature: vec![], ..good.clone() };
        assert!(check_answer(&a, &url, &call, bare).await.is_err());

        // A machine that is no member answers at a peer's address, correctly signed.
        let stranger = serve(&rpc, stranger, 9).await;
        let there = stranger.config.cluster.self_url.clone();
        let (call, theirs) = push(a.clone(), there.clone()).await;
        let e = check_answer(&a, &there, &call, theirs).await.unwrap_err();
        assert!(e.contains("not a registered node"), "{e}");
    }

    /// An older node does not sign its answers. They are taken while the cluster is being
    /// upgraded: not once the switch is on, nor from a node that has signed one.
    #[tokio::test]
    async fn an_unsigned_answer_is_an_older_node_s_until_the_switch_or_a_signed_one() {
        let (a, b) = (node(), node());
        let rpc = chain(&[&a, &b]).await;
        let b_addr = b.eth_address;
        let older = || GossipResponse { peers: vec![info(&b, "http://b", 3)], ..Default::default() };
        let call = [0u8; 32];

        let same = NodeKey::new(a.private_key, a.eth_address, None);
        let lax = AppState::new(config(&rpc, "http://a", &[], false), same);
        assert!(matches!(
            check_answer(&lax, "http://b", &call, older()).await,
            Ok(Answer::Unsigned(peers)) if peers.len() == 1
        ));
        let strict = AppState::new(config(&rpc, "http://a", &[], true), a);
        assert!(check_answer(&strict, "http://b", &call, older()).await.is_err());

        let signs = PeerInfo { signs_answers: true, ..peer("http://b", 3, NOW) };
        lax.peer_table.write().await.insert(b_addr, signs);
        assert!(check_answer(&lax, "http://b", &call, older()).await.is_err());
        assert!(check_answer(&lax, "http://c", &call, older()).await.is_ok(), "another node");
    }

    /// What a member says of another is second hand: it does not move a node we hear from
    /// ourselves, and brings in no one the chain does not list.
    #[test]
    fn a_member_s_word_on_others_does_not_outweigh_their_own() {
        let (own, b, c, stranger) = (node(), node(), node(), node());
        let members = addresses(&[&own, &b, &c]);
        let mut table = HashMap::new();
        record_own_word(&mut table, c.eth_address, &pubkey(&c), info(&c, "http://c", 5), NOW);
        let says = |epoch| Answer::Signed {
            signer: b.eth_address,
            pubkey: pubkey(&b),
            answer: GossipAnswer {
                self_info: Some(info(&b, "http://b", 5)),
                peers: vec![
                    info(&c, "http://elsewhere", epoch),
                    info(&stranger, "http://stranger", 1_000),
                    info(&own, "http://own-old-address", 1_000),
                ],
            },
        };
        let hear = |table: &mut HashMap<_, _>, epoch, now| {
            learn_from_answer(
                table, &own.eth_address, "http://own", &members, "http://b", says(epoch), now,
            )
        };

        hear(&mut table, 1_000, NOW + 60);
        assert_eq!(table.len(), 2, "b and c, not the stranger, not ourselves");
        let known: &PeerInfo = &table[&c.eth_address];
        assert_eq!((known.grpc_url.as_str(), known.epoch, known.last_seen), ("http://c", 5, NOW));

        // Silent for longer than the window: now others' word is all there is.
        hear(&mut table, 6, NOW + 200);
        let known: &PeerInfo = &table[&c.eth_address];
        assert_eq!((known.grpc_url.as_str(), known.epoch), ("http://elsewhere", 6));
        assert_eq!(known.last_seen, NOW, "and it does not bring a node back to life");
        hear(&mut table, 4, NOW + 200);
        assert_eq!(table[&c.eth_address].epoch, 6, "an epoch never goes back on hearsay");
    }

    /// A node replaced at the same address: its successor's answer is not a sign of its life,
    /// and once the chain has dropped it, so have we.
    #[test]
    fn a_replaced_node_does_not_live_on_in_its_successor() {
        let (own, before, after) = (node(), node(), node());
        let members = addresses(&[&own, &after]);
        let mut table = HashMap::new();
        table.insert(before.eth_address, peer("http://b", 9, NOW - 300));
        let answer = Answer::Signed {
            signer: after.eth_address,
            pubkey: pubkey(&after),
            answer: GossipAnswer {
                self_info: Some(info(&after, "http://b", 8)),
                peers: vec![info(&before, "http://b", 9)],
            },
        };
        learn_from_answer(
            &mut table, &own.eth_address, "http://own", &members, "http://b", answer, NOW,
        );
        assert!(table[&after.eth_address].is_live(NOW));
        assert!(!table[&before.eth_address].is_live(NOW));

        drop_former_members(&mut table, &members);
        assert_eq!(table.keys().collect::<Vec<_>>(), [&after.eth_address]);
    }

    /// The seeds are asked until every member is heard from, not only until the first is known:
    /// that one's answers may be of no use. Afterwards a node is asked where it says it is.
    #[test]
    fn the_seeds_are_asked_until_every_member_is_heard_from() {
        let (own, b, c) = (node(), node(), node());
        let members = addresses(&[&own, &b, &c]);
        let cluster: crate::config::ClusterConfig = toml::from_str(
            r#"
            threshold = 2
            total_nodes = 3
            self_url = "http://own"
            seeds = ["http://b", "http://c-before", "http://own"]
            "#,
        )
        .unwrap();
        let mut table = HashMap::new();
        let targets = |table: &HashMap<_, _>, members: &[Address], now| {
            let mut t = gossip_targets(table, &own.eth_address, members, &cluster, now);
            t.sort();
            t
        };
        assert_eq!(targets(&table, &members, NOW), ["http://b", "http://c-before"]);
        assert_eq!(targets(&table, &[], NOW), ["http://b", "http://c-before"], "no node list yet");

        table.insert(b.eth_address, peer("http://b", 1, NOW));
        assert_eq!(targets(&table, &members, NOW), ["http://b", "http://c-before"]);
        table.insert(c.eth_address, peer("http://c", 1, NOW));
        assert_eq!(targets(&table, &members, NOW), ["http://b", "http://c"]);
        // Both fall silent.
        let later = targets(&table, &members, NOW + 200);
        assert_eq!(later, ["http://b", "http://c", "http://c-before"]);
    }

    /// From a node that signs nothing, as before: whoever is known at the address counts as
    /// alive, and it can introduce members.
    #[test]
    fn an_older_node_s_answer_still_introduces_the_members() {
        let (own, b, c, stranger) = (node(), node(), node(), node());
        let members = addresses(&[&own, &b, &c]);
        let mut table = HashMap::new();
        table.insert(b.eth_address, peer("http://b", 5, 0));
        let answer = Answer::Unsigned(vec![info(&c, "http://c", 5), info(&stranger, "http://s", 99)]);
        learn_from_answer(
            &mut table, &own.eth_address, "http://own", &members, "http://b", answer, NOW,
        );
        assert!(table[&b.eth_address].is_live(NOW));
        assert_eq!(table[&c.eth_address].epoch, 5);
        assert_eq!(table.len(), 2);
    }
}
