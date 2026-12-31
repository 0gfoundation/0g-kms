# 0g-kms cluster: lifecycle & API

How the KMS cluster forms and operates: **init (genesis) · join · rejoin/recovery · request
a key · authentication · refresh**, and the second, symmetric master behind version-2 keys
(§7). The master signing key is threshold-shared and **never reconstructed** on any node; app
keys are derived by a threshold-BLS DPRF.

## Concepts

- **nodeList** — the ordered list of node addresses returned by `getNodeList(appId)` on the
  TappRegistry contract. A node's **participant id** is its 1-based position in this list; it
  is also the source of truth for who may participate and who may call.
- **share** — each node holds one Shamir share of the master (in-memory only; see *Rejoin*).
- **group public key** — `master·G` (G1), identical on every node; the "genesis happened"
  witness (logged as `group_pubkey=…`).
- **threshold `t` of `n`** — any `t` shares derive; `< t` cannot. Recovery needs ≥`t` live
  shares.

Config (`kms.toml`):
```toml
[server]  bind = "0.0.0.0:9090"      # HTTP (/app-key, /refresh)
          grpc_bind = "0.0.0.0:9092" # inter-node
          timestamp_tolerance_secs = 300
[tapp]    app_id = "0g-kms"          # namespace; must match on-chain
[chain]   rpc_url = "..."            # reads getNodeList(app_id)
          contract_address = "0x..."
[cluster] threshold = 2
          total_nodes = 3
          self_url = "http://nodeX:9092"   # this node's gRPC URL as peers see it
          seeds = ["http://nodeY:9092", …] # initial gossip contacts
          # bootstrap = …  # LEGACY / ignored (genesis is now symmetric DKG)
```

## 1. Init (genesis)

Genesis is a **distributed DKG with no dealer** — no node ever holds the master.

1. Register the `n` node addresses in the on-chain nodeList for `app_id`.
2. Start all `n` nodes (order doesn't matter). Each starts its HTTP + gRPC servers and gossip.
3. Each node waits for **full membership** (all nodeList members discovered via gossip, with
   their pubkeys), then probes peers: if none is initialized → **fresh cluster** → all nodes
   run the 5-round DKG together (`genesis:{app_id}` session).
4. On completion each node stores its share and the group pubkey (logs
   `genesis DKG complete … group_pubkey=…` — identical on all nodes).

Until genesis completes, `/app-key` returns *not ready*. No manual trigger; nodes converge on
their own (seconds after gossip converges).

Genesis runs only on nodes that have never formed: the first master a node holds is recorded in
`master.baseline`, beside the sealed share, and while that file is there the node runs no
genesis (§3).

## 2. Join (a node joining an already-established cluster)

Adding a node to a live cluster = the recovery path (there is no separate "pull a shard"):
1. Add the new node's address to the on-chain nodeList.
2. Start the node. It discovers the cluster via gossip, sees the cluster is **established**,
   and runs a **reshare** to obtain a consistent share (it joins the session as a
   `RefreshParticipant`; existing members act as dealers). Master unchanged.
3. Done when it logs `reshare recovery complete`. It now serves/participates normally.

## 3. Rejoin / recovery (a node lost its share)

Shares are **in-memory** (TEE model — deliberately no disk persistence, so a compromised disk
never yields a share). A restarted / redeployed node has no share and recovers automatically:

1. On boot it finds the cluster **established** (peers hold shares).
2. **Disaster gate:** it will **never regenerate a master**. It triggers a reshare and rejoins
   as a `RefreshParticipant`; survivors reshare their shares (`StartReshare` → dealer side),
   preserving the master.
3. Done when it logs `reshare recovery complete`; the group pubkey is unchanged.

If fewer than `t` nodes still hold shares, recovery is impossible (inherent to threshold
sharing) — the node fails loudly rather than corrupting the cluster. Recover promptly after
each loss; don't let live shares fall to `t-1`.

That includes the case where **no** node holds a share — every member up, none with a share,
for instance after the whole committee restarted at once with no sealed record that opens. A
node that has formed before (it has `master.baseline`) does not take that for a fresh cluster:
it logs `MASTER LOST — no live node holds a share` every 30 s, `kms_master_matches_baseline`
reads 0, and it runs no genesis — a new master would change every key, version 1 and 2 alike.
A genesis needs every member, so one such node stops it. Making a new master on purpose
(destructive) means deleting `master.baseline` on every node, and `k.baseline` with it (§7).

## 4. Request an app key

`POST /app-key` (HTTP, to any node — that node coordinates the threshold derivation):
```json
{
  "app_id":    "0g-kms",
  "timestamp": 1730000000,
  "pubkey":    "<hex uncompressed secp256k1, 65 bytes>",
  "nonce":     "<16 to 64 hex digits, random, new for every request>",
  "request_signature": "<hex EIP-191 personal_sign over the whole request, 65 bytes r||s||v>",
  "signature": "<hex EIP-191 over GetSecretResource:{timestamp}; for a KMS before request_signature>",
  "material":  "<hex, optional>",  // bound into the key alongside app_id
  "kem_pubkey":    "<hex ML-KEM-768 public key, optional>",
  "kem_signature": "<hex EIP-191 over GetSecretResourceKem:{timestamp}:{sha256(kem_pubkey) hex}>",
  "version":   2   // optional, default 1 — see below
}
```
- `request_signature` is an **EIP-191 `personal_sign`** over the whole request, one line:
  `GetSecretResource:v2:{timestamp}:{nonce}:{version}:{material hex}:{pubkey hex}:{sha256(kem_pubkey) hex, or empty}:{app_id}`
  (`src/app_request.rs`; hex lowercase, of the decoded bytes; `app_id` last, as the one field
  that may contain ':'). It covers `kem_pubkey`, so `kem_signature` is not needed with it. A
  request signed this way is **taken once**: sign every request, retries included, anew.
  Required for `version: 2`.
- `signature` (and `kem_signature`) alone is the form before: it covers the timestamp only, so
  whoever saw a request could change the rest of it for as long as the timestamp is accepted.
  Still taken, and ignored when `request_signature` is present; refused under
  `[auth] require_full_consumers` — turn that on once every consumer is tapp-server ≥ 0.12.0.
- Response: `{ "encrypted_secret": "<hex>", "scheme": "hybrid-v1" | "ecies", "version": 1 | 2 }` — the 32-byte
  app key encrypted to the caller. With `kem_pubkey` (signed by the same key as the request)
  it is **hybrid**: secp256k1 ECDH + ML-KEM-768, combined by HKDF, sealed with AES-256-GCM
  (`src/hybrid_kem.rs`, identical to 0g-tapp's `tapp-common/src/hybrid_kem.rs`); decrypt with
  both private keys. Without it, ECIES to `pubkey` — refused under `[pq] require_consumers`.
- Deterministic: same `(app_id, material, version)` → same key, from any coordinator. Different
  `app_id`, `material` or `version` → different key.
- `version` picks the derivation. **1** (default): the BLS master alone, as always. **2**: both
  the BLS master and the symmetric master K (§7), `HKDF(v1 key ‖ F_K(app_id, material))` — the
  one a quantum computer cannot recompute from the public `group_pubkey`. Version 2 is answered
  only hybrid (a request without `kem_pubkey` gets 400), and only once the cluster holds K
  (before that: 409 "this node holds no K yet"). A KMS that predates the field ignores it and
  answers a version-1 key, so **a caller that asked for 2 must check the response's `version`**
  (absent = 1) and refuse anything else. That field is in the clear, and a KMS before
  `request_signature` checks no signature over the request's, so the check alone stops only an
  honest old KMS. What proves the version is the seal: a version-2 key is sealed under the context `0g-kms/app-key/v2` instead of
  `0g-kms/app-key`, so a caller that asked for 2 opens the answer under that context, and a
  version-1 key passed off as version 2 by someone on the path does not open.

Reference client: `cargo run --example dprf_client -- <node_url> <app_id> <material_hex> <priv_hex>`
(uses the server's own `src/hybrid_kem.rs` and `ecies` so the response decrypts correctly; it
offers an ML-KEM key unless `DPRF_CLIENT_ECIES=1`, and signs the whole request unless
`DPRF_CLIENT_OLD_SIGNATURE=1`). `examples/auth_probe.rs` sends, with a node's key, what a node
key in the wrong hands could: replays, altered bodies, partial requests for keys no app asked
for — and prints what the node refused.

## 5. Authentication

**Client → `/app-key`:** the request signature is recovered to an address, which must be in
the on-chain `getNodeList(app_id)` signer list; `timestamp` must be within
`timestamp_tolerance_secs` (±300s); a request signed in full is taken once. The reply is
encrypted to the caller (§4).

**The app's request reaches every node it is derived on.** The coordinator forwards the signed
request with each partial request (`DprfPartialRequest.app_request`,
`KPartialRequest.app_request`), and a node answers only after checking it itself: within the
timestamp window, signed by a signer of that `app_id` on chain who passes the attestation gate,
for this `material` — and, for a K answer, for a version-2 key. Before, a node answered any
registered node for any `(app_id, material)`, so one node's key — or a node taken over — could
collect partials for every key of every app, threshold or not. Now a node can see only the keys
it coordinates. Since every node asked sees the request, a node serves it for the **first
coordinator that brings it** only (the coordinator records itself on taking it), so a node
asked to answer for a request cannot coordinate the same request again; it could only race the
real coordinator to the other nodes. Removing what the coordinator sees as well would take the
consumer combining the partials itself.

**Node → node (all gRPC RPCs):** every call carries metadata `timestamp`, `nonce` and
`signature-v2`, a recoverable secp256k1 signature over
`"kms:v2:{method}:{timestamp}:{nonce}:{sha256(request message) hex}"` — the request message as
its protobuf bytes, exactly as sent; the responder hashes what it received
(`auth::BodyDigestLayer`), so a field only a later build knows stays covered rather than
breaking the check. A call signed this way is taken once. Nodes also send `signature`, over
`"kms:{method}:{timestamp}"` only, for peers that predate `signature-v2` — which can be lifted
onto any other call of the method within the timestamp window, changing the gossiped
addresses, a DKG message, or the app and material of a partial request. It is refused from a
node once that node has signed in full to this one (until this one restarts), and from every
node under `[auth] require_full_cluster`, which also stops sending it: turn it on once
`/peers` shows `full_signatures: true` and `signed_answers: true` for every peer. The responder
recovers the caller's address, checks the timestamp window, and verifies the caller is in the
on-chain nodeList. Payloads (partials, shares, DKG round-1 p2p) are encrypted to the
recipient — hybrid (secp256k1 + ML-KEM-768) when its ML-KEM key is known, ECIES otherwise. A
node vouches for its standing ML-KEM key with a signature by its node key over
`"kms-kem:v1:" ‖ eth_addr ‖ u64be(signed_at) ‖ SHA-256(key)`; a key whose signature does not
recover to its node is ignored. A node asking for something — a partial, its share, K —
makes a fresh ML-KEM key for that request and sends it along (`DprfPartialRequest.caller_kem`,
`ShardRequest.caller_kem`, the K requests' `caller_kem`), vouched for under its own tag,
`"kms-kem-request:v1:" ‖ eth_addr ‖ u64be(signed_at) ‖ SHA-256(key)`, so that the standing key
cannot be passed off as a request's; the answer is sealed to it and the key is dropped once that is
open, so a node key taken later cannot open answers recorded earlier. A DKG round-1 share is
pushed to a node that did not ask, so every DKG, reshare and refresh session starts with a
round 0: each participant announces a fresh ML-KEM key for that session alone, signed over
`"kms-kem-session:v1:" ‖ eth_addr ‖ u64be(signed_at) ‖ u32be(len) ‖ session_id ‖ SHA-256(key)`,
and its round-1 shares are sealed to that key, which it drops once round 1 is in. The
standing ML-KEM key each node gossips (`NodeInfo.kem`) seals nothing: it says the node speaks
hybrid, so peers wait for its round 0, and it is the fallback key for a request that offers
none — which `require_cluster` refuses, since a request signed the old way does not cover its
body and whoever could alter it could strip its key. Identity is anchored on the on-chain
nodeList — no shared secrets.

**Answers** are signed by the node that gives them, and the caller checks that it is in the
nodeList before using one: those that carry a partial, a share or K, and the one to a gossip
push. That one is not encrypted. It says which epoch every member holds and where to reach it,
and a node goes by it when it decides whether its sealed share is still good and which epoch
comes next, so whoever could write it could make nodes throw their shares away. Its signature
(`GossipResponse.signature`) covers `"kms-resp:Gossip:" ‖ caller_addr ‖ SHA-256(what the caller
signed) ‖ answer`: it fits the one push it answers. An answer without one — from a build that
predates it, or from anyone on the path — is refused from a node that has signed one before
(until this one restarts), and from every node under `[auth] require_full_cluster`. While such a
cluster is upgraded node by node, an upgraded node goes by what the older ones push to it.

What an answer says about nodes other than the one that signed it is second hand. It is used
only for nodes in the nodeList, and only for one this node has not heard from itself within the
liveness window: a node's own word on its address and epoch comes first. A node that leaves the
nodeList is dropped from the peer table at the next round. The `seeds` are asked along with the
known peers while any member of the nodeList is not heard from, so no single peer, or whoever
sits in front of it, can keep a starting node from finding the others.

**Post-quantum.** ECIES to a secp256k1 key alone can be recorded now and opened once a quantum
computer recovers that key from its (public) public key; hybrid needs ML-KEM broken as well.
Rolled out node by node: an older node gets ECIES, and `/peers` shows each peer's `pq`. Once
all are upgraded, `[pq] require_cluster = true` refuses the fallback (and the ECIES sealed
share); once every consuming tapp-server is ≥ 0.12.0, `[pq] require_consumers = true` refuses
requests without an ML-KEM key. A node that speaks hybrid expects a round 0 from every peer
that gossips an ML-KEM key, so it cannot share a session with a build of 0g-kms#19 without
round 0, which gossips a key but announces none: ship the two together. All of this protects
keys in transit. The BLS master itself is a scalar whose `group_pubkey` is public, from which a
quantum computer computes it — and with it every version-1 key, recorded or not. Version-2 keys
(§7) are what that does not reach.

## 6. Refresh (proactive resharing)

`POST /refresh` (to any node) triggers a **committee-wide reshare**: every node reshares its
existing share (all as dealers, no membership change) onto a fresh polynomial with the **same
intercept**. Result: all shares are re-randomized, so any previously-leaked share becomes
useless (proactive security), while the master and every derived app key are unchanged (group
pubkey byte-identical before/after).

Run it periodically (e.g. per epoch) to bound the window in which an attacker must collect
`≥t` shares. Recovery (§3) and refresh share the same machinery. K (§7) is left as it is: it
cannot be refreshed without changing every version-2 key.

> ⚠️ In this build `/refresh` is unauthenticated (test harness). Production must gate it
> (operator auth / on-chain policy). Likewise, avoid running a derive concurrently with a
> reshare/refresh until derivations are quiesced during resharing (see PR follow-ups).

## 7. The symmetric master K (version-2 keys)

The BLS master is computable by a quantum computer from its public `group_pubkey`. K is a
second master with no public counterpart: 32-byte keys and HMAC only (`src/rss.rs`).

**Sharing.** For every set T of `t − 1` participant ids there is a random sub-key k_T; node i
holds every k_T with i ∉ T. Any `t` nodes hold all of them between them; any `t − 1` nodes C lack
k_C. `n = 5, t = 3`: 10 sub-keys, 6 per node. `F_K(msg) = ⊕_T HMAC-SHA256(k_T, msg)`: each node
answers with HMAC(k_T, msg) for the sub-keys it holds (`GetKPartial`, sealed hybrid to a
per-request ML-KEM key), the coordinator XORs one answer per sub-key. Every sub-key has
`n − t + 1` holders, and answers from two holders of the same sub-key must agree — a disagreement
fails the derive rather than hand out a key one of two nodes made up. With only `t` nodes up some
sub-keys have a single answer, which nothing can check, so the derive is refused (409) until
`t + 1` nodes holding K are up: a wrong key handed out once — an encrypted volume made under it
— is data lost later, while a refused one costs only the wait. Version-1 keys, checked against
`group_pubkey`, still need only `t`.

**Why both masters.** F_K is keyed by the sub-keys themselves, so K cannot be refreshed: new
sub-keys are a new F_K, and every key derived so far would change. A sub-key taken from a node
stays good. The BLS shares do get refreshed (§6). A version-2 key is `HKDF(v1 key ‖ F_K)`, so
it takes both: a quantum computer gets the v1 half from `group_pubkey` but not F_K; an attacker
who takes nodes one at a time collects sub-keys of K but still needs `t` BLS shares of one epoch.

**Genesis.** Automatic, once every committee member can hold K — it runs this build and its
tapp-server sends a root secret (≥ 0.12.0), so K is sealed symmetrically and never in ECIES —
and none does. Participant 1 starts a session `k-genesis:{app_id}:{nonce}` and every other node
joins (`StartKGenesis`); all `n` take part. Round 0: per-session ML-KEM keys (§5). Round 1: the
dealer of each sub-key (the lowest id that holds it) draws it and sends it to the other holders.
Round 2: every node broadcasts the commitments (SHA-256) to the sub-keys it holds and its
answers for a fixed check message; every holder of a sub-key must report the same commitment,
and the answers combine into the **K check value**, which identifies K the way `group_pubkey`
identifies the BLS master. Logs `K genesis complete … k_check=…` on every node. A K-round
message must come from the node at its `from_index`. A node that holds K never joins a genesis,
and neither does one that has held K: the first K a node holds is recorded in `k.baseline`, beside
`master.baseline` (README, "Against history"), and while that file is there the node neither starts
nor joins a K genesis, because a new K would change every version-2 key and whatever was
encrypted under them (volumes moved to version 2) could not be opened again. So when every node is
up and none holds K — K lost below `t` holders, or a whole committee restarted without its sealed
records — participant 1 logs `K LOST — no live node holds K` every watchdog round and
`kms_k_matches_baseline` reads 0, instead of minting a new K. Making a new K on purpose
(destructive) means deleting `k.baseline` on every node first.
A node asked to join waits up to 30 s for gossip to show it every participant (logging `K
genesis: waiting for gossip…`): participant 1 started on its own view, and a node that came up
moments later may not have heard from all the others yet.

**Recovery.** A node with no K, once a live node gossips holding one, asks every live member
(`GetKShares`) — not only those whose K has reached it by gossip, since a peer's K travels only
in that peer's own push and right after a restart most have not pushed yet. Each holder sends
the caller's sub-keys it holds too, with the commitments to all of them; a member without K
says so and is skipped. Every answer must be for the K being recovered (another K stops the
recovery), the commitments must be the same from everyone, each sub-key must match its
commitment, and together they must be all of the caller's. A node that recorded another K in
`k.baseline` does not adopt it. Needs `t` live holders, like
recovering a BLS share. Logs `K recovery complete`.

**Persistence.** K rides in the sealed share (record version 2), only in the symmetric envelope;
a restart that reloads the share reloads K (`reloaded K from the sealed record`). A node whose
share is stale still keeps a K it reloaded: K has no epochs.

**Checking it.** `/peers`: `self.k_capable`, `self.k_check`, and each peer's `k_check` (null =
cannot hold K, "" = none yet). Every holder must show the same value; a node that sees another
logs `K has forked`. `kms_k_matches_baseline` on `/metrics`: 1 = this node holds the K it
recorded, 0 = another K or K lost, -1 = nothing recorded yet. Version-2 derives log `version=2 … k_servers=…`.

**Not handled automatically:** a genesis that completes on fewer than `t` nodes (it needs every
node through round 2, but a node can still drop out at the last moment) leaves a K that cannot
be recovered and blocks a new genesis; and changing `total_nodes` or `threshold` would need K
dealt afresh, which no path does yet — a node whose sealed K has another shape does not adopt
it.

## Endpoints & ports (summary)

| Endpoint | Where | Purpose |
|---|---|---|
| `POST /app-key` | HTTP (`server.bind`) | derive an app key (client-authenticated); `version` 1 or 2 |
| `POST /refresh` | HTTP (`server.bind`) | proactive committee-wide reshare |
| `KmsCluster` gRPC | `server.grpc_bind` | inter-node: DPRF partials, DKG/reshare rounds, gossip, K answers / recovery / genesis |

See `test/local-cluster/` for a runnable 3-node example (mock chain + mock TEE keys).
