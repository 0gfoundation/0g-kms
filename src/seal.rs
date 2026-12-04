//! Sealed on-disk share (persistence).
//!
//! A node seals its current share to disk so an app/container restart can reload it WITHOUT a
//! rejoin. This is the only thing that works at the **threshold floor** (exactly `threshold`
//! live share-holders), where rejoin is mathematically impossible (rejoin needs `>= threshold`
//! OTHER live holders).
//!
//! ## Binding to the TEE identity (this is what gives the restart-vs-crash distinction)
//!
//! The record is encrypted under a key only this TEE identity holds, so only it can unseal:
//!   * app / container restart      → key unchanged → unseal succeeds → reload, no rejoin.
//!   * tapp-daemon crash / new host → key changes (with the signer) → decrypt fails
//!                                    → treated as "no usable blob" → fall back to rejoin.
//!
//! Confidentiality of the share at rest comes from the envelope (the TEE key), NOT from the
//! disk — the blob may live on ordinary host storage, and is printed to the log.
//!
//! Two envelopes, told apart by ENVELOPE_VERSION:
//!   * v2 — AES-256-GCM under the node's sealing key, derived from tapp-server's per-app root
//!     secret (tapp-server >= 0.12.0; see `tee::NodeKey`). Symmetric and with no public
//!     counterpart, so it holds against a quantum adversary. Written whenever the key exists.
//!   * v1 — ECIES to the node's own secp256k1 public key. That key's public half is public,
//!     and a quantum computer recovers the private key from it, which opens every v1 blob
//!     ever logged. Written only when there is no root secret; read for compatibility, both
//!     refused under `[pq] require_cluster`.
//!
//! ## Transport (v1) — canonical & versioned
//!
//! The sealed share is a **base64url string** carried in an env var into the container
//! (`KMS_SEALED_SHARE`) and emitted back out on every seal as a `SEALED_SHARE=<b64url>` log
//! line (safe — it is ciphertext, useless without this TEE's key). The deploy pipeline captures
//! the latest from the logs and re-injects it on the next start. No durable disk is assumed.
//! Absent env → the operator is signalling a deliberate fresh start (they know the master
//! changed) → the node rejoins/genesis-es anew.
//!
//! ```text
//! blob v2 = MAGIC(4) ‖ 0x02 ‖ nonce(12) ‖ AES-256-GCM(seal_key, nonce, aad = MAGIC ‖ 0x02,
//!                                                       serde_bare(Record))
//! blob v1 = MAGIC(4) ‖ 0x01 ‖ ECIES(own_uncompressed_pubkey, serde_bare(Record))
//!
//! MAGIC            = b"KMSS"        // KMS Sealed Share
//! ENVELOPE_VERSION = 0x02 | 0x01    // cleartext, so the envelope is detectable
//!
//! Record (serde_bare, encrypted) {
//!     record_version : u16   = 1
//!     shard_index    : u32          // 1-based nodeList participant id (= Lagrange x)
//!     epoch          : u64          // polynomial epoch of this share (staleness check)
//!     master_id      : Vec<u8>      // group public key (BLS12-381 G1, 48B) — identifies master
//!     share          : Vec<u8>      // canonical blsful SecretKeyShare<Bls12381G2Impl> bytes,
//!                                   // exactly crypto::share_to_bytes — the ONE share format
//!                                   // used in-memory, on the wire, and at rest. NOT re-encoded.
//! }
//! ```
//!
//! On boot the caller must still validate the record against the live cluster before trusting
//! it: `master_id` must match the cluster group pubkey (else a re-genesis happened) and `epoch`
//! must not be behind the cluster (else the node fell behind during downtime) — otherwise the
//! share is discarded and the node rejoins.

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::crypto::{ecies_decrypt, ecies_encrypt, pubkey_from_private};
use crate::tee::NodeKey;

const MAGIC: [u8; 4] = *b"KMSS";
const ENVELOPE_V1_ECIES: u8 = 1;
const ENVELOPE_V2_AES: u8 = 2;
const NONCE_LEN: usize = 12;
const RECORD_VERSION: u16 = 1;

/// The versioned, sealed share record (see the module-level format spec).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedShareV1 {
    pub record_version: u16,
    pub shard_index: u32,
    pub epoch: u64,
    /// Group public key bytes (BLS12-381 G1) — identifies which master this share belongs to.
    pub master_id: Vec<u8>,
    /// Canonical blsful `SecretKeyShare<Bls12381G2Impl>` bytes (= `crypto::share_to_bytes`).
    pub share: Vec<u8>,
}

impl SealedShareV1 {
    pub fn new(shard_index: u32, epoch: u64, master_id: Vec<u8>, share: Vec<u8>) -> Self {
        Self {
            record_version: RECORD_VERSION,
            shard_index,
            epoch,
            master_id,
            share,
        }
    }
}

/// Seal `rec` into the raw blob bytes, for `node` alone: envelope v2 under its sealing key
/// when it has one, v1 (ECIES to its own signer) otherwise — which `require_pq` refuses.
pub fn seal_to_bytes(node: &NodeKey, rec: &SealedShareV1, require_pq: bool) -> Result<Vec<u8>> {
    let payload = serde_bare::to_vec(rec).map_err(|e| anyhow!("seal serialize: {}", e))?;
    match &node.seal_key {
        Some(key) => {
            let mut nonce = [0u8; NONCE_LEN];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
            let header = [&MAGIC[..], &[ENVELOPE_V2_AES]].concat();
            let ct = Aes256Gcm::new_from_slice(&key[..])
                .expect("32-byte key")
                .encrypt(Nonce::from_slice(&nonce), Payload { msg: &payload, aad: &header })
                .map_err(|_| anyhow!("seal encrypt failed"))?;
            Ok([header, nonce.to_vec(), ct].concat())
        }
        None if require_pq => Err(anyhow!(
            "no sealing key (tapp-server sent no root secret) and [pq] refuses the ECIES envelope"
        )),
        None => {
            let own_pubkey = pubkey_from_private(&node.private_key)?;
            let ct = ecies_encrypt(&own_pubkey, &payload)
                .map_err(|e| anyhow!("seal encrypt: {}", e))?;
            Ok([&MAGIC[..], &[ENVELOPE_V1_ECIES], &ct].concat())
        }
    }
}

/// Unseal a raw blob with `node`'s keys.
///
/// Returns `Ok(None)` (NOT an error) for every "no usable share, just rejoin" case: foreign /
/// unknown magic or envelope, an envelope this node has no key for, a v1 blob under
/// `require_pq`, or a decrypt failure (a DIFFERENT TEE identity — the crash-vs-restart
/// signal). `Err` only on genuine corruption of an otherwise-ours record (decryptable but
/// unparseable), which the caller should log and then rejoin.
pub fn unseal_from_bytes(
    buf: &[u8],
    node: &NodeKey,
    require_pq: bool,
) -> Result<Option<SealedShareV1>> {
    if buf.len() < 5 || buf[0..4] != MAGIC {
        return Ok(None); // not one of our sealed blobs
    }
    let payload = match buf[4] {
        ENVELOPE_V2_AES => {
            let Some(key) = &node.seal_key else {
                return Ok(None); // sealed by a node with a root secret; we have none now
            };
            if buf.len() < 5 + NONCE_LEN {
                return Ok(None);
            }
            let (nonce, ct) = buf[5..].split_at(NONCE_LEN);
            match Aes256Gcm::new_from_slice(&key[..])
                .expect("32-byte key")
                .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &buf[..5] })
            {
                Ok(p) => p,
                Err(_) => return Ok(None), // another identity's key, or altered
            }
        }
        ENVELOPE_V1_ECIES if require_pq => return Ok(None),
        // Decrypt failure = a different TEE identity (new signer) or a corrupt envelope → no
        // usable share; the node must rejoin. Exactly the recoverable-vs-unrecoverable split.
        ENVELOPE_V1_ECIES => match ecies_decrypt(&node.private_key, &buf[5..]) {
            Ok(p) => p,
            Err(_) => return Ok(None),
        },
        _ => return Ok(None), // unknown envelope version — don't guess
    };
    let rec: SealedShareV1 =
        serde_bare::from_slice(&payload).map_err(|e| anyhow!("unseal deserialize: {}", e))?;
    if rec.record_version != RECORD_VERSION {
        return Ok(None); // future record format we can't read
    }
    Ok(Some(rec))
}

/// Whether a base64url blob is in the ECIES envelope (v1), which a node with a sealing key
/// should replace with v2.
pub fn is_ecies_envelope(b64: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(b64.trim())
        .is_ok_and(|b| b.len() > 4 && b[0..4] == MAGIC && b[4] == ENVELOPE_V1_ECIES)
}

/// Seal to a base64url (no-pad) string for env/log transport.
pub fn seal_b64(node: &NodeKey, rec: &SealedShareV1, require_pq: bool) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(seal_to_bytes(node, rec, require_pq)?))
}

/// Unseal from a base64url string (as carried in `KMS_SEALED_SHARE`). A malformed base64
/// string yields `Ok(None)` — treat as "no usable share" and rejoin.
pub fn unseal_b64(s: &str, node: &NodeKey, require_pq: bool) -> Result<Option<SealedShareV1>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    match URL_SAFE_NO_PAD.decode(s) {
        Ok(buf) => unseal_from_bytes(&buf, node, require_pq),
        Err(_) => Ok(None),
    }
}

/// Atomically persist the base64 blob to `path` (tmp + rename, so a crash mid-write can't
/// leave a truncated file). Used when `KMS_SEALED_SHARE_PATH` points at a durable volume —
/// then a restart reloads automatically, no pipeline capture/inject needed.
pub fn write_blob_file(path: &str, b64: &str) -> Result<()> {
    let tmp = format!("{}.tmp", path);
    std::fs::write(&tmp, b64).map_err(|e| anyhow!("seal write {}: {}", tmp, e))?;
    std::fs::rename(&tmp, path).map_err(|e| anyhow!("seal rename -> {}: {}", path, e))?;
    Ok(())
}

/// Read a persisted blob file. Absent file → `Ok(None)` (fresh start / no durable state).
pub fn read_blob_file(path: &str) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(s) if !s.trim().is_empty() => Ok(Some(s.trim().to_string())),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("seal read {}: {}", path, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec() -> SealedShareV1 {
        SealedShareV1::new(3, 7, vec![0xAAu8; 48], vec![0x11u8; 40])
    }

    /// A node as tapp-server >= 0.12.0 makes it (with a root secret), or as an older one does.
    fn node(sk: u8, root: Option<u8>) -> NodeKey {
        NodeKey::new([sk; 32], [0; 20], root.map(|r| [r; 32]).as_ref())
    }

    #[test]
    fn seal_unseal_roundtrip_same_identity() {
        for n in [node(7, Some(1)), node(7, None)] {
            let s = seal_b64(&n, &rec(), false).unwrap();
            // base64url string: env/log safe (no +, /, =).
            assert!(s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
            let got = unseal_b64(&s, &n, false).unwrap().unwrap();
            assert_eq!(got, rec(), "same TEE identity unseals the exact record");
        }
    }

    #[test]
    fn with_a_root_secret_the_share_is_sealed_symmetrically() {
        let raw = seal_to_bytes(&node(7, Some(1)), &rec(), true).unwrap();
        assert_eq!(raw[4], ENVELOPE_V2_AES);
        let raw = seal_to_bytes(&node(7, None), &rec(), false).unwrap();
        assert_eq!(raw[4], ENVELOPE_V1_ECIES);
    }

    #[test]
    fn unseal_fails_for_different_identity() {
        // A different TEE identity (crash → new signer, new root secret) must NOT unseal.
        for (a, b) in [
            (node(7, Some(1)), node(7, Some(2))),
            (node(7, None), node(9, None)),
            // A v2 blob, and a node that has no sealing key at all.
            (node(7, Some(1)), node(7, None)),
        ] {
            let s = seal_b64(&a, &rec(), false).unwrap();
            assert!(
                unseal_b64(&s, &b, false).unwrap().is_none(),
                "a different key must yield None (→ rejoin), never the share"
            );
        }
    }

    #[test]
    fn the_envelope_of_a_blob_is_recognised() {
        assert!(is_ecies_envelope(&seal_b64(&node(7, None), &rec(), false).unwrap()));
        assert!(!is_ecies_envelope(&seal_b64(&node(7, Some(1)), &rec(), false).unwrap()));
        assert!(!is_ecies_envelope("not base64 !"));
    }

    #[test]
    fn require_pq_neither_writes_nor_reads_the_ecies_envelope() {
        let old = node(7, None);
        assert!(seal_b64(&old, &rec(), true).is_err());
        let v1 = seal_b64(&old, &rec(), false).unwrap();
        assert!(unseal_b64(&v1, &old, true).unwrap().is_none());
        assert!(unseal_b64(&v1, &old, false).unwrap().is_some());
    }

    #[test]
    fn unseal_empty_or_foreign_is_none() {
        let n = node(7, Some(1));
        assert!(unseal_b64("", &n, false).unwrap().is_none(), "empty env → None");
        assert!(unseal_b64("   ", &n, false).unwrap().is_none(), "blank env → None");
        assert!(
            unseal_b64("bm90IGEga21zIHNlYWw", &n, false).unwrap().is_none(),
            "foreign magic → None"
        );
        assert!(
            unseal_b64("!!!not base64!!!", &n, false).unwrap().is_none(),
            "malformed base64 → None"
        );
    }

    #[test]
    fn blob_file_roundtrip_and_absent() {
        let n = node(7, Some(1));
        let path = std::env::temp_dir()
            .join(format!("kms-seal-file-{}.b64", std::process::id()))
            .to_string_lossy()
            .into_owned();
        // Absent → None (fresh start).
        assert!(read_blob_file(&path).unwrap().is_none());
        // Auto-persist + reload: the SAME base64 string round-trips through the file and
        // unseals to the exact record.
        let b64 = seal_b64(&n, &rec(), false).unwrap();
        write_blob_file(&path, &b64).unwrap();
        let loaded = read_blob_file(&path).unwrap().unwrap();
        assert_eq!(loaded, b64);
        assert_eq!(unseal_b64(&loaded, &n, false).unwrap().unwrap(), rec());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tampered_ciphertext_does_not_yield_share() {
        for n in [node(7, Some(1)), node(7, None)] {
            let clean = seal_to_bytes(&n, &rec(), false).unwrap();
            // The envelope version, the nonce (v2) and the last ciphertext byte.
            for i in [6, clean.len() - 1] {
                let mut buf = clean.clone();
                buf[i] ^= 0xFF;
                match unseal_from_bytes(&buf, &n, false) {
                    Ok(None) | Err(_) => {}
                    Ok(Some(_)) => panic!("tampered blob must never yield a usable share"),
                }
            }
        }
    }
}
