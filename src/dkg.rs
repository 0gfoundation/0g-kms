//! Distributed DKG / reshare session driver over the `DkgRound` push transport.
//!
//! Drives one gennaro-dkg participant through the 5 rounds, exchanging messages with the
//! other participants: each round's broadcast goes to every peer, and the round-1 p2p share
//! is sealed per recipient. A per-round barrier waits for every expected participant before
//! advancing. Generic over the participant impl, so the same driver runs genesis (fresh
//! `SecretParticipant`), reshare dealers (`SecretParticipant::with_secret`) and a recovering
//! node (`RefreshParticipant`).
//!
//! Round 0 comes first: each participant announces a fresh ML-KEM key for this session alone
//! (`envelope::session_kem`), and round-1 shares are sealed to it, hybrid with the
//! recipient's node key. The key pair is dropped once round 1 is in, so a node taken later
//! cannot open the shares it was dealt in earlier sessions. A peer that predates ML-KEM keys
//! announces none and gets ECIES, unless `[pq] require_cluster` refuses it.
//!
//! The recipient side is `grpc::dkg_round` (buffers into `AppState.dkg_sessions`); this
//! module is the sender/driver side. The resulting scalar share bridges into a blsful
//! `SecretKeyShare` via `crypto::gennaro_share_to_blsful` — the DPRF path is unchanged.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use gennaro_dkg::{
    Participant, ParticipantImpl, Round1BroadcastData, Round1P2PData, Round2EchoBroadcastData,
    Round3BroadcastData, Round4EchoBroadcastData,
};
use prost::Message;

use crate::auth::eth_address_from_pubkey;
use crate::crypto::{DkgGroup, DkgScalar};
use crate::envelope::{seal_for, session_kem, verified_session_kem, CONTEXT_KMS_DKG_P2P};
use crate::grpc::proto::KemKey;
use crate::grpc::send_dkg_round;
use crate::server::AppState;

/// One other participant in a session (self is excluded).
#[derive(Clone)]
pub struct SessionPeer {
    /// 1-based participant id (nodeList position).
    pub id: u32,
    pub grpc_url: String,
    /// Uncompressed secp256k1 pubkey (65 bytes): the classical half of round-1 p2p encryption.
    pub pubkey: Vec<u8>,
    /// The peer's standing ML-KEM-768 key (gossiped, verified). Not sealed to: it says the
    /// peer speaks hybrid, so it will announce a session key in round 0. `None` for a peer
    /// that predates them, which then gets ECIES — unless `[pq] require_cluster`.
    pub kem: Option<Vec<u8>>,
    /// Peer's current polynomial epoch (gossiped; 0 = no share). A peer with epoch > 0 holds
    /// a share and can act as a reshare dealer.
    pub epoch: u64,
}

fn ser<T: serde::Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_bare::to_vec(v).map_err(|e| anyhow!("dkg serialize failed: {}", e))
}
fn de<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_bare::from_slice(b).map_err(|e| anyhow!("dkg deserialize failed: {}", e))
}

/// Await round `round` until messages from all `expected` participant ids are buffered.
/// Returns `from_index -> (broadcast_bytes, decrypted_p2p_bytes)`.
pub(crate) async fn await_round(
    state: &AppState,
    session_id: &str,
    round: u32,
    expected: &[u32],
    timeout: Duration,
) -> Result<HashMap<u32, (Vec<u8>, Vec<u8>)>> {
    // Get (or create) the session's notify handle so we don't miss wakeups.
    let notify = {
        let mut sessions = state.dkg_sessions.write().await;
        sessions
            .entry(session_id.to_string())
            .or_default()
            .notify
            .clone()
    };
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        // Register for notification BEFORE checking, to avoid a lost wakeup.
        let notified = notify.notified();
        {
            let sessions = state.dkg_sessions.read().await;
            let msgs = sessions.get(session_id).and_then(|s| s.rounds.get(&round));
            // Nothing expected is satisfied at once, with whatever is buffered (perhaps
            // nothing). Round 0 waits only for peers that speak hybrid: when none does — the
            // first node of a cluster to run this build, rejoining among older ones — no
            // round-0 message ever arrives, and requiring one timed out every attempt.
            if expected
                .iter()
                .all(|id| msgs.is_some_and(|m| m.contains_key(id)))
            {
                return Ok(msgs.cloned().unwrap_or_default());
            }
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return Err(anyhow!(
                "DKG session '{}' round {} timed out waiting for peers",
                session_id,
                round
            ));
        }
    }
}

/// Send this node's round message to every peer (round-1 also carries per-peer encrypted p2p).
/// How many times a round message is sent to a peer before giving up on it: 1+2+4+8 s of
/// waiting in between, well within a round's timeout.
const ROUND_SEND_ATTEMPTS: u32 = 5;

pub(crate) async fn broadcast_round(
    state: &AppState,
    session_id: &str,
    round: u32,
    own_id: u32,
    broadcast: Vec<u8>,
    p2p_per_peer: &HashMap<u32, Vec<u8>>,
    peers: &[SessionPeer],
) -> Result<()> {
    let sends = peers.iter().map(|peer| {
        let p2p = p2p_per_peer.get(&peer.id).cloned().unwrap_or_default();
        let bcast = broadcast.clone();
        let sid = session_id.to_string();
        let url = peer.grpc_url.clone();
        async move {
            // A send that fails is tried again, well within the round timeout: one dropped
            // message is enough for some participants to finish a session that others time out
            // of, and a genesis that only some finish leaves the rest unable to recover.
            for attempt in 0..ROUND_SEND_ATTEMPTS {
                match send_dkg_round(
                    &url,
                    &sid,
                    round,
                    own_id,
                    bcast.clone(),
                    p2p.clone(),
                    &state.signing_key,
                    &state.config,
                )
                .await
                {
                    Ok(()) => break,
                    Err(e) => {
                        tracing::warn!(peer = %url, round, attempt, error = %e, "dkg round send failed");
                        if attempt + 1 < ROUND_SEND_ATTEMPTS {
                            tokio::time::sleep(std::time::Duration::from_secs(1 << attempt)).await;
                        }
                    }
                }
            }
        }
    });
    futures::future::join_all(sends).await;
    Ok(())
}

/// Drop this node's ML-KEM key pair for the session, if it still holds one.
pub(crate) async fn drop_session_kem(state: &AppState, session_id: &str) {
    if let Some(s) = state.dkg_sessions.write().await.get_mut(session_id) {
        s.kem = None;
    }
}

/// Round 0: announce a fresh ML-KEM key for this session, and collect the peers' keys.
///
/// Returns participant id → that peer's session key. A peer is waited for if it speaks hybrid
/// (it gossips a standing key) or if `[pq] require_cluster` is on; one that announces nothing
/// is absent from the map and gets ECIES, which `seal_for` refuses under `require_cluster`.
/// `force_pq` waits for every peer whatever the config: a session whose secrets must never
/// travel in ECIES (K).
pub(crate) async fn exchange_session_kems(
    state: &AppState,
    session_id: &str,
    own_id: u32,
    peers: &[SessionPeer],
    round_timeout: Duration,
    force_pq: bool,
) -> Result<HashMap<u32, Vec<u8>>> {
    let require_pq = force_pq || state.config.pq.require_cluster;
    let (pair, offer) = session_kem(&state.signing_key, session_id)
        .map_err(|e| anyhow!("session ML-KEM key: {}", e))?;
    {
        let mut sessions = state.dkg_sessions.write().await;
        let session = sessions.entry(session_id.to_string()).or_default();
        // A genesis keeps its session id across retries, so announcements from a failed
        // attempt can still be buffered, their key pairs long dropped. A peer's announcement
        // for this attempt is at most one round timeout old — it waits that long for ours,
        // then gives up and announces afresh — so anything older is dropped, not sealed to.
        let cutoff = chrono::Utc::now().timestamp() - round_timeout.as_secs() as i64;
        if let Some(r0) = session.rounds.get_mut(&0) {
            r0.retain(|_, (announcement, _)| {
                KemKey::decode(announcement.as_slice())
                    .map(|k| k.signed_at as i64 >= cutoff)
                    .unwrap_or(true)
            });
        }
        // Held before it is announced: a peer seals to it only after seeing the announcement.
        session.kem = Some(Arc::new(pair));
    }
    let announcement = offer.encode_to_vec();
    broadcast_round(state, session_id, 0, own_id, announcement, &HashMap::new(), peers).await?;

    let announcing: Vec<u32> = peers
        .iter()
        .filter(|p| require_pq || p.kem.is_some())
        .map(|p| p.id)
        .collect();
    let r0 = await_round(state, session_id, 0, &announcing, round_timeout).await?;

    let now = chrono::Utc::now().timestamp();
    let tolerance = state.config.server.timestamp_tolerance_secs;
    let mut keys = HashMap::new();
    // Also take a key from a peer that was not waited for — one gossip has not yet shown
    // to speak hybrid — if it is already here.
    for peer in peers {
        let Some((announcement, _)) = r0.get(&peer.id) else {
            continue;
        };
        let kem = KemKey::decode(announcement.as_slice())
            .map_err(|e| anyhow!("round 0 from peer {}: {}", peer.id, e))?;
        let addr = eth_address_from_pubkey(&peer.pubkey).0;
        let key = verified_session_kem(&addr, session_id, &kem, now, tolerance)
            .map_err(|e| anyhow!("session ML-KEM key from peer {}: {}", peer.id, e))?;
        keys.insert(peer.id, key);
    }
    let legacy = peers.len() - keys.len();
    tracing::info!(session = %session_id, with_key = keys.len(), legacy, "round 0: session ML-KEM keys in");
    if legacy > 0 {
        tracing::warn!(session = %session_id, legacy, "peers without a session ML-KEM key get round-1 shares in ECIES");
    }
    Ok(keys)
}

/// Drive a full session — round 0, then the 5 gennaro rounds — and return
/// `(secret_share_scalar, group_public_key)`.
pub async fn run_session<I>(
    state: &AppState,
    session_id: &str,
    participant: Participant<I, DkgGroup>,
    peers: &[SessionPeer],
    round_timeout: Duration,
) -> Result<(DkgScalar, DkgGroup)>
where
    I: ParticipantImpl<DkgGroup> + Default,
{
    let result = drive_session(state, session_id, participant, peers, round_timeout).await;
    // However it ended, the session key goes now (a success has already dropped it).
    drop_session_kem(state, session_id).await;
    result
}

async fn drive_session<I>(
    state: &AppState,
    session_id: &str,
    mut participant: Participant<I, DkgGroup>,
    peers: &[SessionPeer],
    round_timeout: Duration,
) -> Result<(DkgScalar, DkgGroup)>
where
    I: ParticipantImpl<DkgGroup> + Default,
{
    let own_id = participant.get_id() as u32;
    let expected: Vec<u32> = peers.iter().map(|p| p.id).collect();
    tracing::info!(session = %session_id, own_id, peers = expected.len(), "DKG session starting");

    // ── Round 0: a fresh ML-KEM key per participant, for this session only ──
    let session_keys =
        exchange_session_kems(state, session_id, own_id, peers, round_timeout, false).await?;

    // ── Round 1: broadcast commitments + per-peer encrypted p2p share ──
    let (b1, p2p1) = participant.round1().map_err(|e| anyhow!("round1: {:?}", e))?;
    let b1_bytes = ser(&b1)?;
    let mut p2p_enc: HashMap<u32, Vec<u8>> = HashMap::new();
    for peer in peers {
        let share = p2p1
            .get(&(peer.id as usize))
            .ok_or_else(|| anyhow!("missing round1 p2p for peer {}", peer.id))?;
        let enc = seal_for(
            &peer.pubkey,
            session_keys.get(&peer.id).map(Vec::as_slice),
            state.config.pq.require_cluster,
            CONTEXT_KMS_DKG_P2P,
            &ser(share)?,
        )
        .map_err(|e| anyhow!("round1 p2p encryption for peer {}: {}", peer.id, e))?;
        p2p_enc.insert(peer.id, enc);
    }
    broadcast_round(state, session_id, 1, own_id, b1_bytes, &p2p_enc, peers).await?;
    let r1 = await_round(state, session_id, 1, &expected, round_timeout).await?;
    // Every round-1 share was opened on arrival: the session key has done its job.
    drop_session_kem(state, session_id).await;

    let mut bmap1: BTreeMap<usize, Round1BroadcastData<DkgGroup>> = BTreeMap::new();
    let mut pmap1: BTreeMap<usize, Round1P2PData> = BTreeMap::new();
    for (from, (bcast, p2p)) in &r1 {
        bmap1.insert(*from as usize, de(bcast)?);
        pmap1.insert(*from as usize, de(p2p)?);
    }
    let b2 = participant
        .round2(bmap1, pmap1)
        .map_err(|e| anyhow!("round2: {:?}", e))?;

    // ── Round 2 (broadcast only) ──
    broadcast_round(state, session_id, 2, own_id, ser(&b2)?, &HashMap::new(), peers).await?;
    let r2 = await_round(state, session_id, 2, &expected, round_timeout).await?;
    // rounds 3+ take the full map INCLUDING self's own broadcast.
    let mut bmap2: BTreeMap<usize, Round2EchoBroadcastData> = BTreeMap::new();
    bmap2.insert(own_id as usize, b2);
    for (from, (bcast, _)) in &r2 {
        bmap2.insert(*from as usize, de(bcast)?);
    }
    let b3 = participant.round3(&bmap2).map_err(|e| anyhow!("round3: {:?}", e))?;

    // ── Round 3 ──
    broadcast_round(state, session_id, 3, own_id, ser(&b3)?, &HashMap::new(), peers).await?;
    let r3 = await_round(state, session_id, 3, &expected, round_timeout).await?;
    let mut bmap3: BTreeMap<usize, Round3BroadcastData<DkgGroup>> = BTreeMap::new();
    bmap3.insert(own_id as usize, b3);
    for (from, (bcast, _)) in &r3 {
        bmap3.insert(*from as usize, de(bcast)?);
    }
    let b4 = participant.round4(&bmap3).map_err(|e| anyhow!("round4: {:?}", e))?;

    // ── Round 4 ──
    broadcast_round(state, session_id, 4, own_id, ser(&b4)?, &HashMap::new(), peers).await?;
    let r4 = await_round(state, session_id, 4, &expected, round_timeout).await?;
    let mut bmap4: BTreeMap<usize, Round4EchoBroadcastData<DkgGroup>> = BTreeMap::new();
    bmap4.insert(own_id as usize, b4);
    for (from, (bcast, _)) in &r4 {
        bmap4.insert(*from as usize, de(bcast)?);
    }
    // ── Round 5 (verification echo) ──
    participant
        .round5(&bmap4)
        .map_err(|e| anyhow!("round5: {:?}", e))?;

    let share = participant
        .get_secret_share()
        .ok_or_else(|| anyhow!("no secret share after round5"))?;
    let pk = participant
        .get_public_key()
        .ok_or_else(|| anyhow!("no public key after round5"))?;

    // Session complete — drop its buffers.
    state.dkg_sessions.write().await.remove(session_id);
    tracing::info!(session = %session_id, own_id, "DKG session complete");
    Ok((share, pk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::tee::NodeKey;

    fn state() -> AppState {
        let config: Config = toml::from_str(
            r#"
            [server]
            [tapp]
            app_id = "0g-kms"
            mock_tee = true
            [chain]
            rpc_url = "http://127.0.0.1:1"
            contract_address = "0x0000000000000000000000000000000000000001"
            [cluster]
            threshold = 2
            total_nodes = 3
            self_url = "http://127.0.0.1:9092"
            seeds = []
            "#,
        )
        .expect("test config");
        AppState::new(config, NodeKey::new([7; 32], [0; 20], None))
    }

    // The first node of a cluster to run this build rejoins among older ones: round 0 waits
    // for nobody, and none of them sends a round-0 message. That must not wait out the timeout.
    #[tokio::test]
    async fn a_round_waiting_for_nobody_returns_at_once_with_nothing_buffered() {
        let state = state();
        let started = std::time::Instant::now();
        let got = await_round(&state, "reshare:t:6:1", 0, &[], Duration::from_secs(30))
            .await
            .expect("an empty wait list is satisfied");
        assert!(got.is_empty());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    // What did arrive is still handed back: round 0 takes a key from a peer gossip had not
    // yet shown to speak hybrid, if its announcement is already here.
    #[tokio::test]
    async fn a_round_waiting_for_nobody_returns_what_is_buffered() {
        let state = state();
        state
            .dkg_sessions
            .write()
            .await
            .entry("s".to_string())
            .or_default()
            .record(0, 3, b"announcement".to_vec(), Vec::new());
        let got = await_round(&state, "s", 0, &[], Duration::from_secs(30))
            .await
            .expect("an empty wait list is satisfied");
        assert_eq!(
            got.get(&3).map(|m| m.0.as_slice()),
            Some(&b"announcement"[..])
        );
    }

    // Unchanged: a peer that is waited for and never sends still times the round out.
    #[tokio::test]
    async fn a_round_still_times_out_on_a_peer_it_waits_for() {
        let state = state();
        let err = await_round(&state, "s", 1, &[2], Duration::from_millis(100))
            .await
            .expect_err("peer 2 never sent round 1");
        assert!(
            err.to_string()
                .contains("round 1 timed out waiting for peers"),
            "{err}"
        );
    }
}
