//! Pure-Minicrypt incremental binary Merkle trie for `note_state_root` (domain-separated `SHAKE256` 256-bit).
//!
//! Properties:
//! - Strictly order-independent: identical sets of live `(note_id, commitment, value)` records
//!   ALWAYS produce the exact same 256-bit root regardless of insertion/deletion order.
//! - Incremental O(log N) updates on insert/remove (never sorts all live notes per call).
//! - Zero external crates, zero algebraic/lattice assumptions (domain-separated `SHAKE256`).

use lc_minicrypt::keccak::{Hash256, Hash512};

/// A single live transparent Post-Quantum Hash Note stored in the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteRecord {
    pub note_id: Hash512,
    pub commitment: Hash512,
    pub public_value: u64,
}

impl NoteRecord {
    pub fn leaf_hash(&self) -> Hash256 {
        Hash256::domain(
            b"VC-NOTE-TRIE-LEAF-V5",
            &[
                &self.note_id.0,
                &self.commitment.0,
                &self.public_value.to_le_bytes(),
            ],
        )
    }
}

/// Bit-level helper: returns bit `depth` (0..512, MSB-first) of a 512-bit `note_id`.
#[inline]
fn key_bit(key: &Hash512, depth: usize) -> bool {
    let byte = key.0[depth >> 3];
    let shift = 7 - (depth & 7);
    ((byte >> shift) & 1) != 0
}

#[derive(Clone, Debug)]
enum TrieNode {
    Leaf {
        key: Hash512,
        leaf_hash: Hash256,
        node_hash: Hash256,
    },
    Branch {
        left: Option<Box<TrieNode>>,
        right: Option<Box<TrieNode>>,
        node_hash: Hash256,
    },
}

const EMPTY_NODE_HASH: Hash256 = Hash256([0u8; 32]);

impl TrieNode {
    fn hash(&self) -> Hash256 {
        match self {
            TrieNode::Leaf { node_hash, .. } | TrieNode::Branch { node_hash, .. } => *node_hash,
        }
    }

    fn make_leaf(key: Hash512, leaf_hash: Hash256) -> Self {
        let node_hash = Hash256::domain(b"VC-TRIE-L", &[&key.0, &leaf_hash.0]);
        TrieNode::Leaf {
            key,
            leaf_hash,
            node_hash,
        }
    }

    fn make_branch(left: Option<Box<TrieNode>>, right: Option<Box<TrieNode>>) -> Self {
        let lh = left.as_ref().map(|n| n.hash()).unwrap_or(EMPTY_NODE_HASH);
        let rh = right.as_ref().map(|n| n.hash()).unwrap_or(EMPTY_NODE_HASH);
        let node_hash = Hash256::domain(b"VC-TRIE-B", &[&lh.0, &rh.0]);
        TrieNode::Branch {
            left,
            right,
            node_hash,
        }
    }

    fn insert(
        node: Option<Box<Self>>,
        key: Hash512,
        leaf_hash: Hash256,
        depth: usize,
    ) -> (Box<Self>, bool) {
        match node {
            None => (Box::new(Self::make_leaf(key, leaf_hash)), true),
            Some(boxed) => match *boxed {
                TrieNode::Leaf {
                    key: existing_key,
                    leaf_hash: existing_lh,
                    ..
                } => {
                    if existing_key == key {
                        return (Box::new(Self::make_leaf(key, leaf_hash)), false);
                    }
                    assert!(depth < 512, "512-bit SHA3-512 collision");
                    // Split into a branch at `depth` and re-insert both keys cleanly.
                    let b_old = key_bit(&existing_key, depth);
                    let b_new = key_bit(&key, depth);
                    if b_old == b_new {
                        let (child, inserted) = Self::insert(
                            Some(Box::new(Self::make_leaf(existing_key, existing_lh))),
                            key,
                            leaf_hash,
                            depth + 1,
                        );
                        let branch = if b_new {
                            Box::new(Self::make_branch(None, Some(child)))
                        } else {
                            Box::new(Self::make_branch(Some(child), None))
                        };
                        (branch, inserted)
                    } else {
                        let old_leaf = Box::new(Self::make_leaf(existing_key, existing_lh));
                        let new_leaf = Box::new(Self::make_leaf(key, leaf_hash));
                        let branch = if b_new {
                            Box::new(Self::make_branch(Some(old_leaf), Some(new_leaf)))
                        } else {
                            Box::new(Self::make_branch(Some(new_leaf), Some(old_leaf)))
                        };
                        (branch, true)
                    }
                }
                TrieNode::Branch {
                    mut left,
                    mut right,
                    ..
                } => {
                    assert!(depth < 512, "512-bit key depth exceeded");
                    let inserted = if key_bit(&key, depth) {
                        let (child, ins) = Self::insert(right, key, leaf_hash, depth + 1);
                        right = Some(child);
                        ins
                    } else {
                        let (child, ins) = Self::insert(left, key, leaf_hash, depth + 1);
                        left = Some(child);
                        ins
                    };
                    (Box::new(Self::make_branch(left, right)), inserted)
                }
            },
        }
    }

    fn remove(node: Option<Box<Self>>, key: &Hash512, depth: usize) -> (Option<Box<Self>>, bool) {
        let Some(boxed) = node else {
            return (None, false);
        };
        match *boxed {
            TrieNode::Leaf {
                key: existing_key,
                leaf_hash,
                node_hash,
            } => {
                if &existing_key == key {
                    (None, true)
                } else {
                    (
                        Some(Box::new(TrieNode::Leaf {
                            key: existing_key,
                            leaf_hash,
                            node_hash,
                        })),
                        false,
                    )
                }
            }
            TrieNode::Branch {
                mut left,
                mut right,
                ..
            } => {
                let removed = if key_bit(key, depth) {
                    let (child, rem) = Self::remove(right, key, depth + 1);
                    right = child;
                    rem
                } else {
                    let (child, rem) = Self::remove(left, key, depth + 1);
                    left = child;
                    rem
                };
                let next = match (left, right) {
                    (None, None) => None,
                    // Canonical path compression: collapse single-leaf branch back into Leaf
                    // so the trie shape is 100% independent of insertion/deletion history!
                    (Some(single), None) | (None, Some(single))
                        if matches!(*single, TrieNode::Leaf { .. }) =>
                    {
                        Some(single)
                    }
                    (l, r) => Some(Box::new(Self::make_branch(l, r))),
                };
                (next, removed)
            }
        }
    }
}

/// Incremental, order-independent `SHAKE256` binary Merkle trie over all live notes.
#[derive(Clone, Debug, Default)]
pub struct NoteMerkleTrie {
    root: Option<Box<TrieNode>>,
    len: usize,
}

impl NoteMerkleTrie {
    pub fn new() -> Self {
        Self { root: None, len: 0 }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Inserts or updates `rec`, returning `true` iff a new key was inserted.
    pub fn insert(&mut self, rec: &NoteRecord) -> bool {
        let lh = rec.leaf_hash();
        let cur = self.root.take();
        let (next, inserted) = TrieNode::insert(cur, rec.note_id, lh, 0);
        self.root = Some(next);
        if inserted {
            self.len += 1;
        }
        inserted
    }

    /// Removes `note_id` if present, returning `true` iff an existing key was removed.
    pub fn remove(&mut self, note_id: &Hash512) -> bool {
        let cur = self.root.take();
        let (next, removed) = TrieNode::remove(cur, note_id, 0);
        self.root = next;
        if removed {
            self.len -= 1;
        }
        removed
    }

    /// Returns the deterministic 256-bit state root in O(1).
    pub fn root(&self) -> Hash256 {
        match &self.root {
            None => Hash256::domain(b"VC-NOTE-TRIE-EMPTY-V5", &[]),
            Some(n) => Hash256::domain(b"VC-NOTE-TRIE-ROOT-V5", &[&n.hash().0]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lc_minicrypt::keccak::sha3_512;

    fn make_rec(tag: &[u8], val: u64) -> NoteRecord {
        NoteRecord {
            note_id: Hash512(sha3_512(tag)),
            commitment: Hash512::domain(b"C", &[tag, &val.to_le_bytes()]),
            public_value: val,
        }
    }

    #[test]
    fn note_trie_root_is_strictly_order_independent_across_inserts_and_deletes() {
        let a = make_rec(b"note-a", 100);
        let b = make_rec(b"note-b", 250);
        let c = make_rec(b"note-c", 500);
        let d = make_rec(b"note-d", 999);

        let mut t1 = NoteMerkleTrie::new();
        assert!(t1.insert(&a));
        assert!(!t1.insert(&a)); // idempotent update does not double-count len
        assert!(t1.insert(&b));
        assert!(t1.insert(&c));
        assert!(t1.insert(&d));
        assert!(t1.remove(&b.note_id));
        assert!(!t1.remove(&b.note_id)); // removing missing key is safe no-op

        let mut t2 = NoteMerkleTrie::new();
        assert!(t2.insert(&d));
        assert!(t2.insert(&a));
        assert!(t2.insert(&c));

        assert_eq!(t1.root(), t2.root());
        assert_eq!(t1.len(), 3);

        assert!(t1.remove(&a.note_id));
        assert!(t1.remove(&c.note_id));
        assert!(t1.remove(&d.note_id));
        assert_eq!(t1.len(), 0);
        assert_eq!(t1.root(), NoteMerkleTrie::new().root());
    }
}
