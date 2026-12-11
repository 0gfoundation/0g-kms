//! The symmetric master K: replicated (CNF) secret sharing, and a PRF evaluated piecewise.
//!
//! The BLS master behind v1 app keys is a scalar whose `group_pubkey` is public, and a quantum
//! computer computes the scalar from it — and with it every v1 key, without having recorded
//! anything. K has no public counterpart: it is 32-byte symmetric keys and HMAC throughout.
//!
//! **Sharing.** For every set T of `t − 1` participant ids there is a random 32-byte sub-key
//! k_T, and K is the vector of them. Node i holds k_T for every T that does not contain i. Any
//! `t` nodes hold every sub-key between them (a `t`-set never fits inside a `t − 1`-set); any
//! `t − 1` nodes C lack k_C. With `n` = 5, `t` = 3 that is 10 sub-keys, 6 per node.
//!
//! **Derivation.** F(msg) = ⊕_T HMAC-SHA256(k_T, msg). A node answers with HMAC(k_T, msg) for
//! each sub-key it holds, which says nothing about k_T; the coordinator takes one answer per T
//! and XORs them. `t − 1` nodes lack HMAC(k_C, msg), a PRF output under a key they never saw,
//! so F(msg) is unpredictable to them. Several nodes hold each k_T, so their answers are
//! compared, and a node that lies is caught as soon as another holder of the same T answers
//! ([`Collector`]).
//!
//! **No refresh.** F is keyed by the sub-keys themselves, not by any one value they combine
//! to: new sub-keys mean a new F, and every key derived so far would change. So K cannot be
//! re-randomised the way the BLS shares are; a sub-key taken from a node stays good. That is
//! why a v2 key is derived from both masters (`kmaster`): K for the quantum adversary, and the
//! BLS master, whose shares a refresh does expire, for one that collects nodes over time.

use std::collections::{BTreeMap, BTreeSet};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// A set of participant ids as a bitmask: id `i` (1-based) is bit `i − 1`. Sub-key k_T is
/// indexed by its T.
pub type Subset = u64;

/// Most sub-keys a committee may have — C(n, t − 1). n = 7, t = 5 needs 35; this leaves room
/// without letting a misconfiguration make every derive compute thousands of HMACs.
pub const MAX_SUBKEYS: usize = 1024;

const DERIVE_DST: &[u8] = b"0g-kms/k/derive/v1";
const COMMIT_DST: &[u8] = b"0g-kms/k/commit/v1";

/// What the K check value is the derivation of. A derivation message always starts with
/// `DERIVE_DST`, so no app key can ever be this.
pub const CHECK_MESSAGE: &[u8] = b"0g-kms/k/check/v1";

fn bit(id: u32) -> u64 {
    1u64 << (id - 1)
}

/// Whether node `id` holds the sub-key for `s`.
pub fn holds(id: u32, s: Subset) -> bool {
    id >= 1 && id <= 64 && s & bit(id) == 0
}

/// Every (t − 1)-subset of {1..n}, ascending. Errors on a structure this module does not take.
pub fn subsets(n: u32, t: u32) -> Result<Vec<Subset>, String> {
    if t == 0 || t > n || n > 64 {
        return Err(format!(
            "unsupported committee: threshold {t} of {n} (need 1 <= t <= n <= 64)"
        ));
    }
    let k = (t - 1) as usize;
    let count = binomial(n as u64, k as u64);
    if count > MAX_SUBKEYS as u64 {
        return Err(format!(
            "threshold {t} of {n} needs {count} sub-keys of K, more than {MAX_SUBKEYS}"
        ));
    }
    let mut out = Vec::with_capacity(count as usize);
    // Walk combinations of k ids out of n in lexicographic order of their id lists.
    let mut ids: Vec<u32> = (1..=k as u32).collect();
    loop {
        out.push(ids.iter().fold(0u64, |m, &i| m | bit(i)));
        // Advance: find the rightmost id that can still move right.
        let mut i = k;
        loop {
            if i == 0 {
                out.sort_unstable();
                return Ok(out);
            }
            i -= 1;
            if ids[i] < n - (k - 1 - i) as u32 {
                ids[i] += 1;
                for j in i + 1..k {
                    ids[j] = ids[j - 1] + 1;
                }
                break;
            }
        }
    }
}

fn binomial(n: u64, k: u64) -> u64 {
    let k = k.min(n - k);
    (0..k).fold(1u64, |acc, i| acc.saturating_mul(n - i) / (i + 1))
}

/// The sub-keys of `{1..n}` that node `id` holds.
pub fn held_by(n: u32, t: u32, id: u32) -> Result<Vec<Subset>, String> {
    Ok(subsets(n, t)?
        .into_iter()
        .filter(|s| holds(id, *s))
        .collect())
}

/// Who deals k_T at genesis: the lowest id that holds it.
pub fn dealer(n: u32, s: Subset) -> u32 {
    (1..=n)
        .find(|id| holds(*id, s))
        .expect("a (t-1)-subset of n ids leaves one out")
}

/// A node's sub-keys, wiped when dropped.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SubKeys(pub BTreeMap<Subset, [u8; 32]>);

impl Drop for SubKeys {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

impl std::fmt::Debug for SubKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SubKeys({} sub-keys)", self.0.len())
    }
}

/// A fresh random sub-key.
pub fn fresh_subkey() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
    k
}

/// HMAC-SHA256(key, msg).
pub fn prf(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// What a v2 app key is the derivation of: `(app_id, material)`, length-prefixed so no two
/// pairs collide.
pub fn derive_message(app_id: &str, material: &[u8]) -> Vec<u8> {
    let app = app_id.as_bytes();
    let mut m = Vec::with_capacity(DERIVE_DST.len() + 16 + app.len() + material.len());
    m.extend_from_slice(DERIVE_DST);
    m.extend_from_slice(&(app.len() as u64).to_be_bytes());
    m.extend_from_slice(app);
    m.extend_from_slice(&(material.len() as u64).to_be_bytes());
    m.extend_from_slice(material);
    m
}

/// A hash commitment to k_T. Every node keeps the commitments to every sub-key, so a node
/// handed a sub-key — at genesis, or recovering — can tell whether it is the right one.
pub fn commitment(s: Subset, key: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(COMMIT_DST);
    h.update(s.to_be_bytes());
    h.update(key);
    h.finalize().into()
}

/// This node's answers for `msg`: HMAC(k_T, msg) for every sub-key it holds.
pub fn answer(keys: &SubKeys, msg: &[u8]) -> BTreeMap<Subset, [u8; 32]> {
    keys.0.iter().map(|(s, k)| (*s, prf(k, msg))).collect()
}

fn xor_into(acc: &mut [u8; 32], v: &[u8; 32]) {
    for (a, b) in acc.iter_mut().zip(v) {
        *a ^= b;
    }
}

/// Gathers answers for one message from several nodes and combines them, comparing every
/// answer for a sub-key with the others for it.
pub struct Collector {
    n: u32,
    all: Vec<Subset>,
    got: BTreeMap<Subset, ([u8; 32], Vec<u32>)>,
    answered: BTreeSet<u32>,
}

impl Collector {
    pub fn new(n: u32, t: u32) -> Result<Self, String> {
        Ok(Self {
            n,
            all: subsets(n, t)?,
            got: BTreeMap::new(),
            answered: BTreeSet::new(),
        })
    }

    /// Add node `id`'s answers. Errors on an answer for a sub-key `id` does not hold, on a
    /// second batch from the same node, and on an answer that differs from another holder's —
    /// then one of the two nodes is lying, and the combine must not go ahead.
    pub fn add(&mut self, id: u32, answers: &BTreeMap<Subset, [u8; 32]>) -> Result<(), String> {
        if id == 0 || id > self.n {
            return Err(format!("node {id} is not in a committee of {}", self.n));
        }
        if !self.answered.insert(id) {
            return Err(format!("node {id} answered twice"));
        }
        for s in answers.keys() {
            if !holds(id, *s) || self.all.binary_search(s).is_err() {
                return Err(format!(
                    "node {id} answered for sub-key {s:#x}, which it does not hold"
                ));
            }
        }
        for (s, v) in answers {
            match self.got.get_mut(s) {
                Some((prev, ids)) if prev == v => ids.push(id),
                Some((_, ids)) => {
                    return Err(format!(
                        "nodes {ids:?} and {id} disagree on sub-key {s:#x}: one of them is not \
                         answering with the sub-key it was dealt"
                    ))
                }
                None => {
                    self.got.insert(*s, (*v, vec![id]));
                }
            }
        }
        Ok(())
    }

    /// Every sub-key has an answer.
    pub fn covered(&self) -> bool {
        self.got.len() == self.all.len()
    }

    /// Every sub-key has answers from two nodes that agree — or from all of its holders, when
    /// it has only one (threshold = committee size).
    pub fn confirmed(&self) -> bool {
        let holders = self.n as usize - self.all.first().map_or(0, |s| s.count_ones() as usize);
        let want = holders.min(2);
        self.covered() && self.got.values().all(|(_, ids)| ids.len() >= want)
    }

    /// Whether node `id`'s answers are in already.
    pub fn has_answered(&self, id: u32) -> bool {
        self.answered.contains(&id)
    }

    /// The nodes whose answers went in, ascending.
    pub fn contributors(&self) -> Vec<u32> {
        self.answered.iter().copied().collect()
    }

    /// The combined value, once every sub-key has an answer.
    pub fn key(&self) -> Option<[u8; 32]> {
        if !self.covered() {
            return None;
        }
        let mut acc = [0u8; 32];
        for (v, _) in self.got.values() {
            xor_into(&mut acc, v);
        }
        Some(acc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deal a fresh K over {1..n}: every node's sub-keys, and K itself.
    fn deal(n: u32, t: u32) -> (BTreeMap<u32, SubKeys>, [u8; 32]) {
        let all = subsets(n, t).unwrap();
        let keys: BTreeMap<Subset, [u8; 32]> = all.iter().map(|s| (*s, fresh_subkey())).collect();
        let mut k = [0u8; 32];
        for v in keys.values() {
            xor_into(&mut k, v);
        }
        let nodes = (1..=n)
            .map(|id| {
                let mine = keys
                    .iter()
                    .filter(|(s, _)| holds(id, **s))
                    .map(|(s, v)| (*s, *v));
                (id, SubKeys(mine.collect()))
            })
            .collect();
        (nodes, k)
    }

    fn derive_with(
        n: u32,
        t: u32,
        nodes: &BTreeMap<u32, SubKeys>,
        ids: &[u32],
        msg: &[u8],
    ) -> Option<[u8; 32]> {
        let mut c = Collector::new(n, t).unwrap();
        for id in ids {
            c.add(*id, &answer(&nodes[id], msg)).unwrap();
        }
        c.key()
    }

    fn all_subsets_of(ids: &[u32], k: usize) -> Vec<Vec<u32>> {
        if k == 0 {
            return vec![vec![]];
        }
        if ids.len() < k {
            return vec![];
        }
        let mut with: Vec<Vec<u32>> = all_subsets_of(&ids[1..], k - 1)
            .into_iter()
            .map(|mut v| {
                v.insert(0, ids[0]);
                v
            })
            .collect();
        with.extend(all_subsets_of(&ids[1..], k));
        with
    }

    #[test]
    fn the_structure_has_the_expected_shape() {
        for (n, t) in [(1, 1), (3, 2), (3, 3), (4, 2), (5, 3), (7, 4), (7, 5)] {
            let all = subsets(n, t).unwrap();
            assert_eq!(
                all.len() as u64,
                binomial(n as u64, (t - 1) as u64),
                "C({n},{})",
                t - 1
            );
            assert!(all.iter().all(|s| s.count_ones() == t - 1));
            assert!(
                all.windows(2).all(|w| w[0] < w[1]),
                "ascending, no duplicates"
            );
            for id in 1..=n {
                let mine = held_by(n, t, id).unwrap().len() as u64;
                assert_eq!(mine, binomial((n - 1) as u64, (t - 1) as u64));
            }
            for s in &all {
                assert!(holds(dealer(n, *s), *s), "a dealer holds what it deals");
            }
        }
        assert_eq!(held_by(5, 3, 1).unwrap().len(), 6);
        assert!(subsets(5, 0).is_err() && subsets(3, 4).is_err() && subsets(65, 2).is_err());
        assert!(
            subsets(40, 20).is_err(),
            "too many sub-keys is refused, not computed"
        );
    }

    #[test]
    fn any_t_nodes_derive_the_key_and_no_t_minus_1_do() {
        let (n, t) = (5, 3);
        let (nodes, k) = deal(n, t);
        let msg = derive_message("app", b"material");
        // The PRF of K itself, piecewise: ⊕ HMAC(k_T, msg), computed with every sub-key in hand.
        let mut expected = [0u8; 32];
        for s in subsets(n, t).unwrap() {
            xor_into(&mut expected, &prf(&nodes[&dealer(n, s)].0[&s], &msg));
        }
        let ids: Vec<u32> = (1..=n).collect();
        for set in all_subsets_of(&ids, t as usize) {
            assert_eq!(
                derive_with(n, t, &nodes, &set, &msg),
                Some(expected),
                "{set:?}"
            );
        }
        for set in all_subsets_of(&ids, (t - 1) as usize) {
            assert_eq!(
                derive_with(n, t, &nodes, &set, &msg),
                None,
                "{set:?} must fall short"
            );
            // ...and what they lack is exactly the sub-key named by them.
            let missing: Subset = set.iter().fold(0, |m, i| m | bit(*i));
            assert!(set.iter().all(|id| !nodes[id].0.contains_key(&missing)));
        }
        assert_ne!(expected, k, "the derived key is a PRF of K, not K");
        assert_ne!(
            derive_with(n, t, &nodes, &[1, 2, 3], &derive_message("app", b"other")),
            Some(expected)
        );
    }

    #[test]
    fn a_lying_node_is_caught_by_another_holder_of_the_same_sub_key() {
        let (n, t) = (5, 3);
        let (nodes, _) = deal(n, t);
        let msg = derive_message("app", b"");
        let mut bad = answer(&nodes[&2], &msg);
        let s = *bad.keys().next().unwrap();
        bad.get_mut(&s).unwrap()[0] ^= 1;
        let mut c = Collector::new(n, t).unwrap();
        // Order does not matter: whoever comes second is the one compared.
        let honest = (1..=n)
            .filter(|id| *id != 2 && holds(*id, s))
            .next()
            .unwrap();
        c.add(honest, &answer(&nodes[&honest], &msg)).unwrap();
        let err = c.add(2, &bad).unwrap_err();
        assert!(err.contains("disagree"), "{err}");

        // An answer for a sub-key the node does not hold is refused outright.
        let not_held = subsets(n, t)
            .unwrap()
            .into_iter()
            .find(|s| !holds(4, *s))
            .unwrap();
        let mut forged = answer(&nodes[&4], &msg);
        forged.insert(not_held, [7u8; 32]);
        let mut c = Collector::new(n, t).unwrap();
        assert!(c.add(4, &forged).unwrap_err().contains("does not hold"));
        // As is a node answering twice.
        let mut c = Collector::new(n, t).unwrap();
        c.add(1, &answer(&nodes[&1], &msg)).unwrap();
        assert!(c.add(1, &answer(&nodes[&1], &msg)).is_err());
    }

    #[test]
    fn confirmation_needs_two_answers_per_sub_key() {
        let (n, t) = (5, 3);
        let (nodes, _) = deal(n, t);
        let msg = derive_message("app", b"");
        let mut c = Collector::new(n, t).unwrap();
        for id in [1, 2, 3] {
            c.add(id, &answer(&nodes[&id], &msg)).unwrap();
        }
        assert!(
            c.covered() && !c.confirmed(),
            "three nodes leave sub-key {{4,5}} with one holder"
        );
        c.add(4, &answer(&nodes[&4], &msg)).unwrap();
        assert!(
            c.confirmed(),
            "any four nodes put two holders behind every sub-key"
        );
        assert_eq!(c.contributors(), vec![1, 2, 3, 4]);

        // t = n: every sub-key has a single holder, so covering is all there is.
        let (nodes, _) = deal(3, 3);
        let mut c = Collector::new(3, 3).unwrap();
        for id in 1..=3 {
            c.add(id, &answer(&nodes[&id], &msg)).unwrap();
        }
        assert!(c.confirmed());
    }

    /// Why K has no refresh: swapping in new sub-keys that combine to the same XOR still
    /// changes F. Any future "refresh" of K would silently change every v2 key.
    #[test]
    fn the_derivation_is_keyed_by_the_sub_keys_not_their_xor() {
        let (n, t) = (3, 2);
        let (nodes, _) = deal(n, t);
        let msg = derive_message("app", b"m");
        let ids: Vec<u32> = (1..=n).collect();
        let before = derive_with(n, t, &nodes, &ids, &msg);
        // Move a random mask from one sub-key to another: the XOR of all of them is unchanged.
        let all = subsets(n, t).unwrap();
        let mask = fresh_subkey();
        let mut moved = nodes.clone();
        for keys in moved.values_mut() {
            for (s, v) in keys.0.iter_mut() {
                if *s == all[0] || *s == all[1] {
                    xor_into(v, &mask);
                }
            }
        }
        assert_ne!(derive_with(n, t, &moved, &ids, &msg), before);
    }

    #[test]
    fn commitments_bind_the_sub_key_and_its_index() {
        let k = fresh_subkey();
        assert_eq!(commitment(3, &k), commitment(3, &k));
        assert_ne!(commitment(3, &k), commitment(5, &k));
        let mut k2 = k;
        k2[0] ^= 1;
        assert_ne!(commitment(3, &k), commitment(3, &k2));
    }

    #[test]
    fn derive_messages_are_unambiguous_and_never_the_check_message() {
        assert_ne!(derive_message("ab", b"c"), derive_message("a", b"bc"));
        assert!(!derive_message("", b"").starts_with(CHECK_MESSAGE));
        assert_ne!(derive_message("", b""), CHECK_MESSAGE.to_vec());
    }

    /// Pins the construction: HMAC-SHA256 per RFC 4231 test case 2 (key "Jefe").
    #[test]
    fn prf_is_hmac_sha256() {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        // A 4-byte key and the same key zero-padded to 32 bytes give the same HMAC (the key is
        // padded to the block size either way).
        assert_eq!(
            hex::encode(prf(&key, b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
