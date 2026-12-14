//! The symmetric master K on the cluster: its genesis, its recovery, and the v2 derivation.
//!
//! K (`rss`) sits beside the BLS master; it does not replace it. A v2 app key is
//! HKDF(v1 key ‖ F_K(msg)) ([`v2_key`]):
//! - a quantum computer gets the BLS master from its public `group_pubkey`, and with it the v1
//!   part, but F_K has no public counterpart;
//! - K cannot be refreshed (see `rss`), so a sub-key taken from a node stays good; the BLS
//!   shares are refreshed, so an adversary that takes nodes one at a time still needs `t` BLS
//!   shares of one epoch as well.
//!
//! Each half covers the other's gap.
//!
//! **Genesis.** Once every node of the committee can hold K ([`capable`]) and none does,
//! participant 1 starts a session (`k-genesis:{app_id}:{nonce}`) and asks every other node to
//! join it (StartKGenesis). All `n` nodes take part.
//! - Round 0: a fresh ML-KEM key per participant for the session (`dkg::exchange_session_kems`).
//! - Round 1: the dealer of each sub-key (the lowest id that holds it) draws it at random and
//!   sends it to the other holders.
//! - Round 2: every node broadcasts the commitments to the sub-keys it holds and its answers
//!   for `rss::CHECK_MESSAGE`. Every holder of a sub-key must report the same commitment, and
//!   the answers combine into the K check value, which identifies K the way `group_pubkey`
//!   identifies the BLS master.
//!
//! **Recovery.** A node that has lost K asks the holders for it (GetKShares). Each sends the
//! caller's sub-keys it holds too, with the commitments to every sub-key. The commitments must
//! be the same from everyone, and each sub-key must match its commitment. It needs `t` live
//! holders, as recovering a BLS share does.
//!
//! **No refresh.** `/refresh` re-randomises the BLS shares and leaves K as it is.
//!
//! Nothing of K travels in ECIES, whatever `[pq]` says: K is new, and every node that can hold
//! it speaks hybrid.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use ethers::types::Address;
use futures::stream::{FuturesUnordered, StreamExt};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tonic::transport::Channel;
use tracing::info;
use zeroize::{Zeroize, Zeroizing};

use crate::auth::{recover_signer_address, signed_call};
use crate::chain::get_signer_addresses;
use crate::config::Config;
use crate::crypto::k_response_signing_msg;
use crate::dkg::{
    await_round, broadcast_round, drop_session_kem, exchange_session_kems, SessionPeer,
};
use crate::envelope::{open_reply, request_kem, seal_for};
use crate::error::KmsError;
use crate::grpc::proto::{
    kms_cluster_client::KmsClusterClient, AppRequest, KGenesisRequest, KInfo, KPartialRequest,
    KSharesRequest,
};
use crate::rss::{self, Collector, SubKeys, Subset};
use crate::seal::SealedK;
use crate::server::AppState;
use crate::tee::NodeKey;

/// What each kind of K message is sealed as (`hybrid_kem` contexts; kept here so that module
/// stays byte-identical to 0g-tapp's copy).
pub const CONTEXT_KMS_K_PARTIAL: &[u8] = b"0g-kms/k-partial";
pub const CONTEXT_KMS_K_SHARES: &[u8] = b"0g-kms/k-shares";
pub const CONTEXT_KMS_K_P2P: &[u8] = b"0g-kms/k-p2p";
/// What a version-2 `/app-key` answer is sealed as, instead of `CONTEXT_KMS_APP_KEY`. The
/// version is in no signature and in the clear in the response, so this is what tells a
/// requester its answer really is version 2: an attacker on the path who strips `version` from
/// the request and writes it back into the response hands over a version-1 key sealed under the
/// version-1 context, which does not open under this one. tapp-server holds the same constant.
pub const CONTEXT_KMS_APP_KEY_V2: &[u8] = b"0g-kms/app-key/v2";

const K_ROUND_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a node asked to join a K genesis waits for gossip to show it every participant.
/// The node that started it saw all of them; one that started moments later may not have yet.
/// Well inside `K_ROUND_TIMEOUT`, which is how long the others wait for it in round 0.
const K_DISCOVERY_WAIT: Duration = Duration::from_secs(30);
const K_GENESIS_PREFIX: &str = "k-genesis:";
const V2_SALT: &[u8] = b"0g-kms/app-key/v2";

/// Whether a DKG-transport session is a K session, whose messages must be hybrid and must come
/// from the node at their `from_index`.
pub fn is_k_session(session_id: &str) -> bool {
    session_id.starts_with(K_GENESIS_PREFIX)
}

/// The v2 app key: both masters' derivations of the same `(app_id, material)`, through HKDF.
pub fn v2_key(v1: &[u8; 32], from_k: &[u8; 32]) -> [u8; 32] {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(v1);
    ikm[32..].copy_from_slice(from_k);
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(V2_SALT), &ikm[..])
        .expand(b"app-key", &mut out)
        .expect("32 is a valid HKDF-SHA256 output length");
    out
}

// ─── State ────────────────────────────────────────────────────────────────────

/// This node's part of K.
pub struct KState {
    pub n: u32,
    pub t: u32,
    /// The participant id the sub-keys belong to.
    pub own_id: u32,
    pub subkeys: SubKeys,
    /// The commitment to every sub-key of K, this node's or not.
    pub commitments: BTreeMap<Subset, [u8; 32]>,
    /// F_K(CHECK_MESSAGE): the same on every node that holds this K.
    pub check: [u8; 32],
}

impl KState {
    /// Whole and consistent: commitments to exactly the sub-keys of the structure, exactly the
    /// sub-keys `own_id` holds, each matching its commitment.
    pub fn validate(&self) -> Result<(), String> {
        let all = rss::subsets(self.n, self.t)?;
        if !self.commitments.keys().copied().eq(all.iter().copied()) {
            return Err("the commitments do not cover the sub-keys of K exactly".into());
        }
        let mine = rss::held_by(self.n, self.t, self.own_id)?;
        if !self.subkeys.0.keys().copied().eq(mine.iter().copied()) {
            return Err(format!(
                "not the sub-keys participant {} holds",
                self.own_id
            ));
        }
        for (s, k) in &self.subkeys.0 {
            if rss::commitment(*s, k) != self.commitments[s] {
                return Err(format!("sub-key {s:#x} does not match its commitment"));
            }
        }
        Ok(())
    }

    pub fn to_sealed(&self) -> SealedK {
        SealedK {
            n: self.n,
            t: self.t,
            own_id: self.own_id,
            check: self.check,
            commitments: self.commitments.iter().map(|(s, c)| (*s, *c)).collect(),
            subkeys: self.subkeys.0.iter().map(|(s, k)| (*s, *k)).collect(),
        }
    }

    pub fn from_sealed(k: &SealedK) -> Result<Self, String> {
        let state = Self {
            n: k.n,
            t: k.t,
            own_id: k.own_id,
            subkeys: SubKeys(k.subkeys.iter().copied().collect()),
            commitments: k.commitments.iter().copied().collect(),
            check: k.check,
        };
        state.validate()?;
        Ok(state)
    }
}

/// Whether this node can hold K: it seals at rest symmetrically (tapp-server >= 0.12.0 sent a
/// root secret), so K is never written in ECIES, and K supports the committee's shape.
pub fn capable(state: &AppState) -> bool {
    state.signing_key.seal_key.is_some()
        && rss::subsets(
            state.config.cluster.total_nodes,
            state.config.cluster.threshold,
        )
        .is_ok()
}

/// What this node gossips about K: absent if it cannot hold K.
pub async fn own_info(state: &AppState) -> Option<KInfo> {
    if !capable(state) {
        return None;
    }
    let check = state
        .k
        .read()
        .await
        .as_ref()
        .map(|k| k.check.to_vec())
        .unwrap_or_default();
    Some(KInfo { check })
}

/// Adopt `k` and seal it together with the BLS share. The first K this node holds is recorded
/// as its baseline (`k.baseline`, beside `master.baseline`).
async fn store(state: &AppState, k: KState) {
    crate::metrics::check_k_baseline(crate::init::sealed_share_path(state).as_deref(), &k.check);
    *state.k.write().await = Some(Arc::new(k));
    crate::init::persist_current(state).await;
}

/// The K check value this node recorded when it first held K (hex), if any.
fn baseline(state: &AppState) -> Option<String> {
    crate::metrics::recorded_k_baseline(crate::init::sealed_share_path(state).as_deref())
}

/// Refuses a K genesis on a node that has held K before. A new K changes every version-2 key,
/// and whatever was encrypted under the old ones (encrypted volumes moved to version 2) could
/// not be opened again. K is lost for good only when fewer than t nodes hold it; until then
/// it comes back by recovery. Making a new K on purpose means removing `k.baseline` on every
/// node first.
pub fn refuse_genesis(state: &AppState) -> Result<()> {
    match baseline(state) {
        Some(b) => Err(anyhow!(
            "this node held K before (k.baseline {}): a new K genesis would change every \
             version-2 key, so none is run or joined. Bring back nodes that hold K, or, to make a \
             new K on purpose, remove k.baseline on every node",
            if b.is_empty() {
                "unreadable"
            } else {
                &b[..b.len().min(16)]
            }
        )),
        None => Ok(()),
    }
}

// ─── Wire payloads (serde_bare, sealed) ───────────────────────────────────────

/// Round-1 p2p of a genesis: the sub-keys the sender deals the recipient.
#[derive(Serialize, Deserialize, Default)]
struct Dealt {
    subkeys: Vec<(u64, [u8; 32])>,
}

impl Drop for Dealt {
    fn drop(&mut self) {
        for (_, k) in self.subkeys.iter_mut() {
            k.zeroize();
        }
    }
}

/// Round-2 broadcast of a genesis.
#[derive(Serialize, Deserialize)]
struct Round2 {
    commitments: Vec<(u64, [u8; 32])>,
    check: Vec<(u64, [u8; 32])>,
}

/// A GetKPartial answer.
#[derive(Serialize, Deserialize)]
struct KPartial {
    /// The K the answers are from, so a coordinator never mixes two.
    check: [u8; 32],
    answers: Vec<(u64, [u8; 32])>,
}

/// A GetKShares answer.
#[derive(Serialize, Deserialize)]
struct KShares {
    n: u32,
    t: u32,
    check: [u8; 32],
    commitments: Vec<(u64, [u8; 32])>,
    subkeys: Vec<(u64, [u8; 32])>,
}

impl Drop for KShares {
    fn drop(&mut self) {
        for (_, k) in self.subkeys.iter_mut() {
            k.zeroize();
        }
    }
}

fn bare<T: Serialize>(v: &T) -> Result<Zeroizing<Vec<u8>>> {
    serde_bare::to_vec(v)
        .map(Zeroizing::new)
        .map_err(|e| anyhow!("K serialize: {e}"))
}

fn unbare<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_bare::from_slice(b).map_err(|e| anyhow!("K deserialize: {e}"))
}

// ─── Membership ───────────────────────────────────────────────────────────────

/// A nodeList member as far as K is concerned.
struct Member {
    id: u32,
    grpc_url: String,
    live: bool,
    has_pubkey: bool,
    speaks_hybrid: bool,
    /// From its own gossip: `None` = cannot hold K, `Some(empty)` = holds none yet.
    k: Option<Vec<u8>>,
}

struct View {
    own_id: u32,
    /// Every other member of the committee, known to gossip or not.
    others: Vec<Member>,
}

impl View {
    /// The K checks live members report holding, with who holds each.
    fn live_holders(&self) -> BTreeMap<Vec<u8>, Vec<&Member>> {
        let mut out: BTreeMap<Vec<u8>, Vec<&Member>> = BTreeMap::new();
        for m in self.others.iter().filter(|m| m.live) {
            if let Some(check) = m.k.as_ref().filter(|c| !c.is_empty()) {
                out.entry(check.clone()).or_default().push(m);
            }
        }
        out
    }

    /// Who to ask for this node's sub-keys when recovering K: every live member gossip has
    /// shown, whether or not its K has reached this node yet (see `recover`).
    fn askable(&self) -> Vec<&Member> {
        self.others
            .iter()
            .filter(|m| m.live && !m.grpc_url.is_empty())
            .collect()
    }

    /// The first of `participant`'s sub-keys none of `asked` would hold, if any.
    fn uncovered(asked: &[&Member], n: u32, t: u32, participant: u32) -> Option<Subset> {
        rss::held_by(n, t, participant)
            .ok()?
            .into_iter()
            .find(|s| !asked.iter().any(|m| rss::holds(m.id, *s)))
    }

    /// Every other member is live, speaks hybrid, can hold K and holds none.
    fn ready_for_genesis(&self) -> bool {
        self.others.iter().all(|m| {
            m.live && m.has_pubkey && m.speaks_hybrid && m.k.as_ref().is_some_and(|c| c.is_empty())
        })
    }
}

async fn node_list(config: &Config) -> Result<Vec<Address>> {
    get_signer_addresses(
        &config.chain.rpc_url,
        &config.chain.contract_address,
        &config.tapp.app_id,
    )
    .await
    .map_err(|e| anyhow!("nodeList lookup failed: {e}"))
}

/// `addr`'s participant id: its 1-based position in the on-chain nodeList.
pub(crate) async fn participant_id(config: &Config, addr: &[u8; 20]) -> Result<u32> {
    node_list(config)
        .await?
        .iter()
        .position(|a| a.0 == *addr)
        .map(|p| p as u32 + 1)
        .ok_or_else(|| anyhow!("{} is not in the on-chain nodeList", hex::encode(addr)))
}

async fn view(state: &AppState) -> Result<Option<View>> {
    let list = node_list(&state.config).await?;
    let n = state.config.cluster.total_nodes as usize;
    if list.len() < n {
        return Ok(None);
    }
    let own_addr = state.signing_key.eth_address;
    let own_id = list
        .iter()
        .position(|a| a.0 == own_addr)
        .map(|p| p as u32 + 1)
        .ok_or_else(|| anyhow!("this node's address is not in the on-chain nodeList"))?;
    let now = chrono::Utc::now().timestamp();
    let table = state.peer_table.read().await;
    let others = list
        .iter()
        .take(n)
        .enumerate()
        .map(|(i, a)| (i as u32 + 1, a))
        .filter(|(id, _)| *id != own_id)
        .map(|(id, a)| match table.get(&a.0) {
            Some(p) => Member {
                id,
                grpc_url: p.grpc_url.clone(),
                live: p.is_live(now),
                has_pubkey: !p.pubkey.is_empty(),
                speaks_hybrid: p.kem.is_some(),
                k: p.k.clone(),
            },
            None => Member {
                id,
                grpc_url: String::new(),
                live: false,
                has_pubkey: false,
                speaks_hybrid: false,
                k: None,
            },
        })
        .collect();
    Ok(Some(View { own_id, others }))
}

// ─── Genesis ──────────────────────────────────────────────────────────────────

/// Take part in K genesis session `session_id` — as the node that started it or one asked to
/// join. Holds `state.k_busy` throughout (the caller took it).
pub async fn run_genesis(state: &AppState, session_id: &str) -> Result<()> {
    if state.k.read().await.is_some() {
        return Err(anyhow!("this node already holds K"));
    }
    refuse_genesis(state)?;
    if !capable(state) {
        return Err(anyhow!("this node cannot hold K"));
    }
    let (n, t) = (
        state.config.cluster.total_nodes,
        state.config.cluster.threshold,
    );
    let own_id = participant_id(&state.config, &state.signing_key.eth_address).await?;
    let ids: Vec<u32> = (1..=n).collect();
    let peers = discovered_peers(state, &ids, own_id).await?;
    info!(session = %session_id, own_id, n, t, "K genesis session starting");

    let result = genesis_rounds(state, session_id, own_id, &peers, n, t).await;
    // Whatever happened, nothing of the session stays: its key, and the opened round-1 payloads.
    drop_session_kem(state, session_id).await;
    state.dkg_sessions.write().await.remove(session_id);
    let k = result?;
    let check = k.check;
    store(state, k).await;
    info!(own_id, k_check = %hex::encode(check), "K genesis complete — sub-keys stored");
    Ok(())
}

/// Every participant but this node, once gossip has shown each of them: waits up to
/// `K_DISCOVERY_WAIT` rather than failing a genesis another node started on a fuller view.
async fn discovered_peers(state: &AppState, ids: &[u32], own_id: u32) -> Result<Vec<SessionPeer>> {
    let deadline = tokio::time::Instant::now() + K_DISCOVERY_WAIT;
    let mut said = false;
    loop {
        match crate::init::resolve_peers(state, ids, own_id).await {
            Ok(peers) => return Ok(peers),
            Err(e) if tokio::time::Instant::now() < deadline => {
                if !said {
                    info!(error = %e, "K genesis: waiting for gossip to show every participant");
                    said = true;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn round(
    state: &AppState,
    session_id: &str,
    round: u32,
    peers: &[SessionPeer],
) -> Result<HashMap<u32, (Vec<u8>, Vec<u8>)>> {
    if peers.is_empty() {
        return Ok(HashMap::new());
    }
    let expected: Vec<u32> = peers.iter().map(|p| p.id).collect();
    await_round(state, session_id, round, &expected, K_ROUND_TIMEOUT).await
}

/// Record what node `from` reports about the sub-keys it holds: it must report on exactly
/// those, and agree with every other holder.
fn take_commitments(
    into: &mut BTreeMap<Subset, [u8; 32]>,
    n: u32,
    t: u32,
    from: u32,
    reported: &[(u64, [u8; 32])],
) -> Result<()> {
    let held = rss::held_by(n, t, from).map_err(|e| anyhow!(e))?;
    if !reported.iter().map(|(s, _)| *s).eq(held.iter().copied()) {
        return Err(anyhow!(
            "node {from} reported commitments to other sub-keys than its own"
        ));
    }
    for (s, c) in reported {
        match into.get(s) {
            Some(prev) if prev != c => {
                return Err(anyhow!(
                    "holders of sub-key {s:#x} disagree on its commitment (node {from} among them)"
                ))
            }
            _ => {
                into.insert(*s, *c);
            }
        }
    }
    Ok(())
}

async fn genesis_rounds(
    state: &AppState,
    session_id: &str,
    own_id: u32,
    peers: &[SessionPeer],
    n: u32,
    t: u32,
) -> Result<KState> {
    let all = rss::subsets(n, t).map_err(|e| anyhow!(e))?;
    let session_keys =
        exchange_session_kems(state, session_id, own_id, peers, K_ROUND_TIMEOUT, true).await?;

    // ── Round 1: deal ──
    let mut mine = SubKeys::default();
    let mut dealt: HashMap<u32, Dealt> = HashMap::new();
    for s in all.iter().filter(|s| rss::dealer(n, **s) == own_id) {
        let k = rss::fresh_subkey();
        mine.0.insert(*s, k);
        for p in peers.iter().filter(|p| rss::holds(p.id, *s)) {
            dealt.entry(p.id).or_default().subkeys.push((*s, k));
        }
    }
    let mut p2p = HashMap::new();
    for p in peers {
        let key = session_keys
            .get(&p.id)
            .ok_or_else(|| anyhow!("participant {} announced no session ML-KEM key", p.id))?;
        let payload = bare(dealt.get(&p.id).unwrap_or(&Dealt::default()))?;
        let sealed = seal_for(&p.pubkey, Some(key), true, CONTEXT_KMS_K_P2P, &payload)
            .map_err(|e| anyhow!("sealing sub-keys for participant {}: {e}", p.id))?;
        p2p.insert(p.id, sealed);
    }
    drop(dealt);
    broadcast_round(state, session_id, 1, own_id, Vec::new(), &p2p, peers).await?;
    let r1 = round(state, session_id, 1, peers).await?;
    drop_session_kem(state, session_id).await;
    for (from, (_, payload)) in &r1 {
        let d: Dealt = unbare(payload)?;
        for (s, k) in &d.subkeys {
            if all.binary_search(s).is_err()
                || rss::dealer(n, *s) != *from
                || !rss::holds(own_id, *s)
            {
                return Err(anyhow!(
                    "participant {from} dealt sub-key {s:#x}, which is not its to deal us"
                ));
            }
            if mine.0.insert(*s, *k).is_some() {
                return Err(anyhow!("sub-key {s:#x} dealt twice"));
            }
        }
    }
    let held = rss::held_by(n, t, own_id).map_err(|e| anyhow!(e))?;
    if !mine.0.keys().copied().eq(held.iter().copied()) {
        return Err(anyhow!(
            "round 1 left this node without all of its sub-keys"
        ));
    }

    // ── Round 2: commitments and check answers ──
    let own_commitments: Vec<(u64, [u8; 32])> = mine
        .0
        .iter()
        .map(|(s, k)| (*s, rss::commitment(*s, k)))
        .collect();
    let own_check = rss::answer(&mine, rss::CHECK_MESSAGE);
    let r2_out = Round2 {
        commitments: own_commitments.clone(),
        check: own_check.iter().map(|(s, v)| (*s, *v)).collect(),
    };
    broadcast_round(
        state,
        session_id,
        2,
        own_id,
        bare(&r2_out)?.to_vec(),
        &HashMap::new(),
        peers,
    )
    .await?;
    let r2 = round(state, session_id, 2, peers).await?;

    let mut commitments = BTreeMap::new();
    let mut check = Collector::new(n, t).map_err(|e| anyhow!(e))?;
    take_commitments(&mut commitments, n, t, own_id, &own_commitments)?;
    check.add(own_id, &own_check).map_err(|e| anyhow!(e))?;
    for (from, (b, _)) in &r2 {
        let m: Round2 = unbare(b)?;
        take_commitments(&mut commitments, n, t, *from, &m.commitments)?;
        check
            .add(*from, &m.check.into_iter().collect())
            .map_err(|e| anyhow!(e))?;
    }
    let check = check
        .key()
        .ok_or_else(|| anyhow!("round 2 did not cover every sub-key"))?;
    let k = KState {
        n,
        t,
        own_id,
        subkeys: mine,
        commitments,
        check,
    };
    k.validate().map_err(|e| anyhow!("K genesis: {e}"))?;
    Ok(k)
}

/// Start a genesis as participant 1: ask every other member to join, then run it.
async fn start_genesis(state: &AppState, view: &View) -> Result<()> {
    let session_id = format!(
        "{K_GENESIS_PREFIX}{}:{}",
        state.config.tapp.app_id,
        chrono::Utc::now().timestamp()
    );
    for m in &view.others {
        send_start_k_genesis(&m.grpc_url, &session_id, &state.signing_key, &state.config)
            .await
            .map_err(|e| anyhow!("participant {} would not join K genesis: {e}", m.id))?;
    }
    info!(session = %session_id, "K genesis started: every node can hold K and none does");
    run_genesis(state, &session_id).await
}

// ─── Recovery ─────────────────────────────────────────────────────────────────

/// Get this node's sub-keys back for K `check`, which at least one live member gossips.
///
/// Asks every live member, not only those gossiping K: a peer's K reaches this node only by
/// that peer's own push, so right after a restart most holders are not known as such yet, and
/// waiting for them cost a watchdog round. Each answer is held to `check` and to the
/// commitments, so asking more members trusts no one more; one answering another K stops it.
async fn recover(state: &AppState, view: &View, check: &[u8]) -> Result<()> {
    let (n, t) = (
        state.config.cluster.total_nodes,
        state.config.cluster.threshold,
    );
    let own_id = view.own_id;
    let mine = rss::held_by(n, t, own_id).map_err(|e| anyhow!(e))?;
    let asked = view.askable();
    if let Some(s) = View::uncovered(&asked, n, t, own_id) {
        return Err(anyhow!(
            "cannot recover K yet: no live node would hold sub-key {s:#x} ({} live, need {t})",
            asked.len()
        ));
    }

    let answers: Vec<_> = asked
        .iter()
        .map(|m| get_k_shares(&m.grpc_url, &state.signing_key, &state.config))
        .collect::<FuturesUnordered<_>>()
        .collect()
        .await;

    let mut commitments: Option<BTreeMap<Subset, [u8; 32]>> = None;
    let mut subkeys = SubKeys::default();
    for answer in answers {
        let (from, p) = match answer {
            Ok(a) => a,
            Err(e) => {
                // A member that holds no K (yet) says so; one that is down does not answer.
                tracing::debug!(error = %e, "K recovery: a member gave no sub-keys");
                continue;
            }
        };
        if (p.n, p.t) != (n, t) {
            return Err(anyhow!(
                "participant {from} holds K for {} of {}, not {t} of {n}",
                p.t,
                p.n
            ));
        }
        if p.check[..] != *check {
            // The K being recovered is the one t or more hold (choose_k); a member reporting
            // another is passed over, not allowed to stop the recovery.
            tracing::warn!(
                participant = from,
                theirs = %hex::encode(p.check),
                "K recovery: a member holds another K than the one being recovered; ignored"
            );
            continue;
        }
        let theirs: BTreeMap<Subset, [u8; 32]> = p.commitments.iter().copied().collect();
        match &commitments {
            Some(c) if *c != theirs => {
                return Err(anyhow!(
                    "holders of K disagree on its commitments (participant {from} among them)"
                ))
            }
            Some(_) => {}
            None => commitments = Some(theirs.clone()),
        }
        for (s, k) in &p.subkeys {
            if !rss::holds(from, *s) || !rss::holds(own_id, *s) {
                return Err(anyhow!(
                    "participant {from} sent sub-key {s:#x}, which is not ours or not its"
                ));
            }
            if theirs.get(s) != Some(&rss::commitment(*s, k)) {
                return Err(anyhow!(
                    "participant {from} sent a sub-key that does not match its commitment"
                ));
            }
            subkeys.0.insert(*s, *k);
        }
    }
    let commitments = commitments.ok_or_else(|| anyhow!("no holder of K answered"))?;
    if let Some(s) = mine.iter().find(|s| !subkeys.0.contains_key(s)) {
        return Err(anyhow!(
            "cannot recover K yet: no holder of sub-key {s:#x} answered"
        ));
    }
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(check);
    let k = KState {
        n,
        t,
        own_id,
        subkeys,
        commitments,
        check: fixed,
    };
    k.validate().map_err(|e| anyhow!("K recovery: {e}"))?;
    if let Some(b) = baseline(state).filter(|b| !b.is_empty()) {
        if b != hex::encode(check) {
            return Err(anyhow!(
                "live nodes hold K {}, but this node held K {} before (k.baseline): not adopting \
                 another K",
                hex::encode(check),
                b
            ));
        }
    }
    store(state, k).await;
    info!(own_id, k_check = %hex::encode(check), "K recovery complete — sub-keys stored");
    Ok(())
}

// ─── Watchdog ─────────────────────────────────────────────────────────────────

/// Keeps this node's K in step with the cluster: recovers it when lost, starts the genesis
/// when the whole committee is ready for one, and says so when two Ks are about.
pub async fn watchdog(state: AppState) {
    let stagger = (state.signing_key.eth_address[19] as u64) % 11;
    tokio::time::sleep(Duration::from_secs(20 + stagger)).await;
    let mut said_incapable = false;
    loop {
        if !capable(&state) {
            if !said_incapable {
                info!(
                    "this node cannot hold K (no symmetric sealing key — tapp-server < 0.12.0 — or \
                     a committee shape K does not take): v2 keys stay unavailable"
                );
                said_incapable = true;
            }
        } else if let Err(e) = tick(&state).await {
            tracing::warn!(error = %e, "K watchdog");
        }
        tokio::time::sleep(Duration::from_secs(30 + stagger)).await;
    }
}

async fn tick(state: &AppState) -> Result<()> {
    // K comes after the BLS master: a node still forming the cluster has nothing to say.
    if state.shard.read().await.is_none() {
        return Ok(());
    }
    // A K session in progress (as dealer of a genesis) owns K for its duration.
    let Ok(_busy) = state.k_busy.clone().try_lock_owned() else {
        return Ok(());
    };
    let Some(view) = view(state).await? else {
        return Ok(());
    };
    let holders = view.live_holders();
    let own = state.k.read().await.as_ref().map(|k| k.check.to_vec());
    match own {
        Some(own) => {
            for (check, who) in &holders {
                if *check != own {
                    let ids: Vec<u32> = who.iter().map(|m| m.id).collect();
                    tracing::error!(
                        own = %hex::encode(&own),
                        theirs = %hex::encode(check),
                        participants = ?ids,
                        "K has forked: these nodes hold another K"
                    );
                }
            }
            Ok(())
        }
        None => match choose_k(
            holders.iter().map(|(check, who)| (check, who.len())),
            state.config.cluster.threshold as usize,
        )
        .map_err(|e| anyhow!(e))?
        {
            Some(check) => {
                for (other, who) in holders.iter().filter(|(c, _)| *c != check) {
                    let ids: Vec<u32> = who.iter().map(|m| m.id).collect();
                    tracing::warn!(
                        theirs = %hex::encode(other),
                        participants = ?ids,
                        "ignoring nodes that report another K than the one t or more hold"
                    );
                }
                recover(state, &view, check).await
            }
            None if view.own_id == 1 && view.ready_for_genesis() => {
                if let Err(e) = refuse_genesis(state) {
                    // Every node is up and none holds K: K is lost, not yet made.
                    tracing::error!(error = %e, "K LOST — no live node holds K");
                    crate::metrics::m()
                        .k_matches_baseline
                        .store(0, std::sync::atomic::Ordering::Relaxed);
                    return Ok(());
                }
                start_genesis(state, &view).await
            }
            None => Ok(()),
        },
    }
}

/// Which K, among those the live nodes report, a node without K recovers: the only one, or
/// else the one and only one at least `t` nodes hold. Fewer than `t` nodes cannot hold a K of
/// their own making against `t` honest ones, so one node reporting another K — broken, or
/// lying — no longer stops every other node from recovering. Two Ks each held by `t` or more
/// is a real fork, and nothing is recovered. `None`: no live node holds K.
fn choose_k<'a>(
    holders: impl Iterator<Item = (&'a Vec<u8>, usize)>,
    t: usize,
) -> Result<Option<&'a Vec<u8>>, String> {
    let holders: Vec<_> = holders.collect();
    if holders.len() <= 1 {
        return Ok(holders.first().map(|(check, _)| *check));
    }
    let backed: Vec<_> = holders.iter().filter(|(_, n)| *n >= t).collect();
    match backed.as_slice() {
        [(check, _)] => Ok(Some(*check)),
        _ => Err(format!(
            "live nodes hold {} different Ks, and not exactly one of them is held by {t} or more; \
             not recovering from any",
            holders.len()
        )),
    }
}

// ─── Use: the v2 derivation ───────────────────────────────────────────────────

/// F_K(app_id, material), collected from the committee: this node's answers and every peer's,
/// compared wherever two holders answered for the same sub-key. Returns as soon as every
/// sub-key has two agreeing answers. With fewer nodes up than that takes (`t + 1`), refuses
/// once every peer has answered or failed: a sub-key only one node answered for cannot be
/// checked, and a wrong key handed out once (an encrypted volume made under it) is data lost
/// later. Returns the value and who contributed.
pub async fn collect(
    state: &AppState,
    app_id: &str,
    material: &[u8],
    app_request: &AppRequest,
) -> Result<([u8; 32], Vec<u32>), KmsError> {
    let k = state.k.read().await.clone().ok_or_else(|| {
        KmsError::NotReady("this node holds no K yet (v2 keys unavailable)".into())
    })?;
    let msg = rss::derive_message(app_id, material);
    let mut c = Collector::new(k.n, k.t).map_err(KmsError::CryptoError)?;
    c.add(k.own_id, &rss::answer(&k.subkeys, &msg))
        .map_err(KmsError::CryptoError)?;

    let urls = state.peer_urls().await;
    let mut pending: FuturesUnordered<_> = urls
        .iter()
        .map(|url| {
            get_k_partial(
                url,
                app_id,
                material,
                app_request,
                &state.signing_key,
                &state.config,
            )
        })
        .collect();
    while !c.confirmed() {
        match pending.next().await {
            Some(Ok((from, p))) => {
                if p.check != k.check {
                    tracing::warn!(
                        participant = from,
                        "K answer from a node holding another K — ignored"
                    );
                    continue;
                }
                if c.has_answered(from) {
                    continue;
                }
                let answers: BTreeMap<Subset, [u8; 32]> = p.answers.iter().copied().collect();
                // A disagreement means one of two nodes is lying or broken; a key from either
                // could be wrong, so none is handed out.
                c.add(from, &answers).map_err(KmsError::CryptoError)?;
            }
            Some(Err(e)) => tracing::warn!(error = %e, "K answer collection failed for a peer"),
            None => break,
        }
    }
    // Too few holders up: 409 like the unconfirmed case below, so a client moves on rather
    // than retrying a node that cannot answer until more come back.
    let key = c.key().ok_or_else(|| {
        KmsError::NotReady(format!(
            "not enough nodes holding K answered: {:?}, need {} between them",
            c.contributors(),
            k.t
        ))
    })?;
    if !c.confirmed() {
        tracing::warn!(
            servers = ?c.contributors(),
            "v2 derive refused: some sub-keys were answered by one node only, so not cross-checked"
        );
        return Err(KmsError::NotReady(format!(
            "too few nodes holding K are up to cross-check a version-2 key (answered: {:?}; \
             {} are needed): it is not given out until more are back",
            c.contributors(),
            k.t + 1
        )));
    }
    Ok((key, c.contributors()))
}

// ─── Server side ──────────────────────────────────────────────────────────────

/// GetKPartial: this node's answers for `(app_id, material)`, sealed to `caller_kem`.
pub async fn answer_partial(
    state: &AppState,
    caller_addr: &[u8; 20],
    caller_pubkey: &[u8],
    caller_kem: &[u8],
    app_id: &str,
    material: &[u8],
) -> Result<(Vec<u8>, u32, Vec<u8>), String> {
    let k = state.k.read().await.clone().ok_or("this node holds no K")?;
    let msg = rss::derive_message(app_id, material);
    let payload = KPartial {
        check: k.check,
        answers: rss::answer(&k.subkeys, &msg).into_iter().collect(),
    };
    let plain = bare(&payload).map_err(|e| e.to_string())?;
    seal_and_sign(
        state,
        "GetKPartial",
        caller_addr,
        caller_pubkey,
        caller_kem,
        k.own_id,
        CONTEXT_KMS_K_PARTIAL,
        &plain,
    )
}

/// GetKShares: the caller's sub-keys this node holds too, with every commitment.
pub async fn answer_shares(
    state: &AppState,
    caller_addr: &[u8; 20],
    caller_pubkey: &[u8],
    caller_kem: &[u8],
) -> Result<(Vec<u8>, u32, Vec<u8>), String> {
    let k = state.k.read().await.clone().ok_or("this node holds no K")?;
    let caller_id = participant_id(&state.config, caller_addr)
        .await
        .map_err(|e| e.to_string())?;
    if caller_id > k.n {
        return Err(format!(
            "participant {caller_id} is outside the committee of {}",
            k.n
        ));
    }
    let payload = KShares {
        n: k.n,
        t: k.t,
        check: k.check,
        commitments: k.commitments.iter().map(|(s, c)| (*s, *c)).collect(),
        subkeys: k
            .subkeys
            .0
            .iter()
            .filter(|(s, _)| rss::holds(caller_id, **s))
            .map(|(s, v)| (*s, *v))
            .collect(),
    };
    let plain = bare(&payload).map_err(|e| e.to_string())?;
    info!(
        participant = caller_id,
        sub_keys = payload.subkeys.len(),
        "K: sending a node its sub-keys"
    );
    seal_and_sign(
        state,
        "GetKShares",
        caller_addr,
        caller_pubkey,
        caller_kem,
        k.own_id,
        CONTEXT_KMS_K_SHARES,
        &plain,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_and_sign(
    state: &AppState,
    method: &str,
    caller_addr: &[u8; 20],
    caller_pubkey: &[u8],
    caller_kem: &[u8],
    own_id: u32,
    context: &[u8],
    plain: &[u8],
) -> Result<(Vec<u8>, u32, Vec<u8>), String> {
    let ciphertext = seal_for(caller_pubkey, Some(caller_kem), true, context, plain)
        .map_err(|e| e.to_string())?;
    let msg = k_response_signing_msg(method, caller_addr, own_id, &ciphertext);
    let signature = crate::crypto::sign_bytes(&state.signing_key.private_key, &msg)
        .map_err(|e| e.to_string())?;
    Ok((ciphertext, own_id, signature))
}

// ─── Client side ──────────────────────────────────────────────────────────────

async fn client(peer_url: &str) -> Result<KmsClusterClient<Channel>> {
    let channel = Channel::from_shared(peer_url.to_string())?
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(3))
        .connect()
        .await?;
    Ok(KmsClusterClient::new(channel))
}

/// The responder signed this exact ciphertext for us, and is the node at `from_id`.
async fn verify_response(
    method: &str,
    own: &NodeKey,
    from_id: u32,
    ciphertext: &[u8],
    signature: &[u8],
    config: &Config,
) -> Result<()> {
    let msg = k_response_signing_msg(method, &own.eth_address, from_id, ciphertext);
    let signer = recover_signer_address(&msg, signature)?;
    if participant_id(config, &signer.0).await? != from_id {
        return Err(anyhow!(
            "{method} answer signed by a node that is not participant {from_id}"
        ));
    }
    // Attested admission, outbound, as for every other cluster answer
    // (auth::verify_cluster_response): a nodeList entry the inbound gate refuses must not be
    // able to serve K answers either.
    crate::verifier::require_verified(&config.tapp.app_id, &signer, std::time::Duration::ZERO)
        .await
        .map_err(|reason| anyhow!("{method} answer signer failed attestation gate: {reason}"))?;
    Ok(())
}

async fn get_k_partial(
    peer_url: &str,
    app_id: &str,
    material: &[u8],
    app_request: &AppRequest,
    own: &NodeKey,
    config: &Config,
) -> Result<(u32, KPartial)> {
    let mut c = client(peer_url).await?;
    let (kem, offer) = request_kem(own)?;
    let request = signed_call(
        own,
        config,
        "GetKPartial",
        KPartialRequest {
            app_id: app_id.to_string(),
            material: material.to_vec(),
            caller_kem: Some(offer),
            app_request: Some(app_request.clone()),
        },
    )?;
    let resp = c.get_k_partial(request).await?.into_inner();
    verify_response(
        "GetKPartial",
        own,
        resp.from_id,
        &resp.ciphertext,
        &resp.signature,
        config,
    )
    .await?;
    let plain = Zeroizing::new(open_reply(
        own,
        &kem,
        true,
        CONTEXT_KMS_K_PARTIAL,
        &resp.ciphertext,
    )?);
    Ok((resp.from_id, unbare(&plain)?))
}

async fn get_k_shares(peer_url: &str, own: &NodeKey, config: &Config) -> Result<(u32, KShares)> {
    let mut c = client(peer_url).await?;
    let (kem, offer) = request_kem(own)?;
    let request = signed_call(
        own,
        config,
        "GetKShares",
        KSharesRequest {
            caller_kem: Some(offer),
        },
    )?;
    let resp = c.get_k_shares(request).await?.into_inner();
    verify_response(
        "GetKShares",
        own,
        resp.from_id,
        &resp.ciphertext,
        &resp.signature,
        config,
    )
    .await?;
    let plain = Zeroizing::new(open_reply(
        own,
        &kem,
        true,
        CONTEXT_KMS_K_SHARES,
        &resp.ciphertext,
    )?);
    Ok((resp.from_id, unbare(&plain)?))
}

async fn send_start_k_genesis(
    peer_url: &str,
    session_id: &str,
    own: &NodeKey,
    config: &Config,
) -> Result<()> {
    if peer_url.is_empty() {
        return Err(anyhow!("no known address"));
    }
    let mut c = client(peer_url).await?;
    c.start_k_genesis(signed_call(
        own,
        config,
        "StartKGenesis",
        KGenesisRequest {
            session_id: session_id.to_string(),
        },
    )?)
    .await?;
    Ok(())
}

/// The genesis session id a StartKGenesis may name: one of this cluster's (`app_id`).
pub fn valid_genesis_session(app_id: &str, session_id: &str) -> bool {
    session_id
        .strip_prefix(K_GENESIS_PREFIX)
        .and_then(|rest| rest.strip_prefix(app_id))
        .and_then(|rest| rest.strip_prefix(':'))
        .is_some_and(|nonce| !nonce.is_empty() && nonce.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_node_without_k_recovers_the_k_t_or_more_hold_whatever_one_other_says() {
        let (a, b) = (vec![1u8; 32], vec![2u8; 32]);
        // No K anywhere; one K: that one, however many hold it.
        assert_eq!(choose_k(std::iter::empty(), 2), Ok(None));
        assert_eq!(choose_k([(&a, 1)].into_iter(), 2), Ok(Some(&a)));
        // One node reporting another K among four holding the real one: passed over.
        assert_eq!(choose_k([(&a, 4), (&b, 1)].into_iter(), 2), Ok(Some(&a)));
        assert_eq!(choose_k([(&b, 1), (&a, 3)].into_iter(), 3), Ok(Some(&a)));
        // Two Ks each held by t or more: a fork, nothing recovered.
        assert!(choose_k([(&a, 2), (&b, 2)].into_iter(), 2).is_err());
        // Neither held by t: nothing to go by.
        assert!(choose_k([(&a, 1), (&b, 1)].into_iter(), 2).is_err());
    }
    use super::*;

    #[test]
    fn the_v2_key_needs_both_halves() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let k = v2_key(&a, &b);
        assert_eq!(k, v2_key(&a, &b));
        assert_ne!(k, v2_key(&[3u8; 32], &b), "the v1 half matters");
        assert_ne!(k, v2_key(&a, &[3u8; 32]), "the K half matters");
        assert_ne!(k, v2_key(&b, &a), "and which is which");
        assert_ne!(k, a);
        assert_ne!(k, b);
    }

    fn state_for(n: u32, t: u32, own_id: u32) -> KState {
        let all = rss::subsets(n, t).unwrap();
        let keys: BTreeMap<Subset, [u8; 32]> =
            all.iter().map(|s| (*s, rss::fresh_subkey())).collect();
        KState {
            n,
            t,
            own_id,
            subkeys: SubKeys(
                keys.iter()
                    .filter(|(s, _)| rss::holds(own_id, **s))
                    .map(|(s, k)| (*s, *k))
                    .collect(),
            ),
            commitments: keys
                .iter()
                .map(|(s, k)| (*s, rss::commitment(*s, k)))
                .collect(),
            check: [7u8; 32],
        }
    }

    #[test]
    fn a_k_state_is_checked_whole_on_the_way_in() {
        let k = state_for(5, 3, 2);
        assert!(k.validate().is_ok());
        let back = KState::from_sealed(&k.to_sealed()).unwrap();
        assert_eq!(back.subkeys, k.subkeys);
        assert_eq!(back.commitments, k.commitments);

        let mut wrong_id = k.to_sealed();
        wrong_id.own_id = 1;
        assert!(
            KState::from_sealed(&wrong_id).is_err(),
            "someone else's sub-keys"
        );
        let mut tampered = k.to_sealed();
        tampered.subkeys[0].1[0] ^= 1;
        assert!(
            KState::from_sealed(&tampered).is_err(),
            "a sub-key off its commitment"
        );
        let mut short = k.to_sealed();
        short.commitments.pop();
        assert!(KState::from_sealed(&short).is_err(), "commitments missing");
        let mut missing = k.to_sealed();
        missing.subkeys.pop();
        assert!(KState::from_sealed(&missing).is_err(), "a sub-key missing");
    }

    fn member(id: u32, live: bool, k: Option<Vec<u8>>) -> Member {
        Member {
            id,
            grpc_url: format!("http://kms{id}:9092"),
            live,
            has_pubkey: true,
            speaks_hybrid: true,
            k,
        }
    }

    #[test]
    fn recovery_asks_live_members_whose_k_has_not_reached_this_node() {
        // n=3, t=2, node 1 lost K. Right after its restart only node 2's K has reached it by
        // gossip; node 3 holds K too, but has not pushed to node 1 yet. Node 1's sub-keys are
        // {2} (held by 1 and 3) and {3} (held by 1 and 2): asking node 2 alone misses {2}.
        let view = View {
            own_id: 1,
            others: vec![member(2, true, Some(vec![7; 32])), member(3, true, None)],
        };
        assert_eq!(view.live_holders().values().next().unwrap().len(), 1);
        let asked = view.askable();
        assert_eq!(asked.iter().map(|m| m.id).collect::<Vec<_>>(), vec![2, 3]);
        assert_eq!(View::uncovered(&asked, 3, 2, 1), None);
        // Before: only the gossiping holder was asked, and the recovery could not start.
        let gossiping: Vec<&Member> = view.live_holders().into_values().next().unwrap();
        assert!(View::uncovered(&gossiping, 3, 2, 1).is_some());

        // A member that is down, or not yet discovered at all, is not asked.
        let view = View {
            own_id: 1,
            others: vec![member(2, true, Some(vec![7; 32])), member(3, false, None)],
        };
        assert_eq!(view.askable().len(), 1);
        assert!(View::uncovered(&view.askable(), 3, 2, 1).is_some());
    }

    #[test]
    fn only_this_clusters_genesis_sessions_are_joined() {
        let ok = |sid: &str, app: &str| valid_genesis_session(app, sid);
        assert!(ok("k-genesis:0g-kms:1733800000", "0g-kms"));
        assert!(!ok("k-genesis:other:1733800000", "0g-kms"));
        assert!(!ok("k-genesis:0g-kms:", "0g-kms"));
        assert!(!ok("genesis:0g-kms", "0g-kms"));
        assert!(!ok("k-genesis:0g-kms:12x", "0g-kms"));
        assert!(is_k_session("k-genesis:0g-kms:1"));
        assert!(!is_k_session("genesis:0g-kms"));
    }
}
