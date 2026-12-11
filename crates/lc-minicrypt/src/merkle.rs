//! Domain-separated non-algebraic Merkle Tree backed exclusively by SHAKE256.
//!
//! Used by SPHINCS+ (FORS & XMSS hypertree), Pure-Hash ZK-STARK (trace, composition,
//! and FRI layer commitments), and Causal Lattice state roots.

use crate::keccak::Hash256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub index: usize,
    pub siblings: Vec<Hash256>,
}

/// Complete binary Merkle tree with power-of-two leaf count.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    /// Stored in 1-indexed binary heap order: `nodes[1]` is the root,
    /// `nodes[n..2*n]` are the hashed leaves.
    nodes: Vec<Hash256>,
    leaf_count: usize,
}

impl MerkleTree {
    pub fn hash_leaf(raw_leaf: &[u8]) -> Hash256 {
        Hash256::domain(b"LC-MERKLE-LEAF", &[raw_leaf])
    }

    pub fn hash_node(left: &Hash256, right: &Hash256) -> Hash256 {
        Hash256::domain(b"LC-MERKLE-NODE", &[&left.0, &right.0])
    }

    /// Builds a Merkle tree from pre-hashed leaves (`leaves.len()` must be a power of 2).
    pub fn from_hashed_leaves(leaves: &[Hash256]) -> Self {
        let n = leaves.len();
        assert!(n >= 1 && n.is_power_of_two(), "leaf count must be power of two");
        let mut nodes = vec![Hash256::ZERO; 2 * n];
        nodes[n..2 * n].copy_from_slice(leaves);
        for i in (1..n).rev() {
            nodes[i] = Self::hash_node(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Self {
            nodes,
            leaf_count: n,
        }
    }

    /// Builds a Merkle tree from raw byte leaves.
    pub fn from_raw_leaves(raw_leaves: &[Vec<u8>]) -> Self {
        let hashed: Vec<Hash256> = raw_leaves.iter().map(|l| Self::hash_leaf(l)).collect();
        Self::from_hashed_leaves(&hashed)
    }

    pub fn root(&self) -> Hash256 {
        self.nodes[1]
    }

    pub fn leaf_count(&self) -> usize {
        self.leaf_count
    }

    /// Generates an authentication path for leaf `index`.
    pub fn open(&self, index: usize) -> MerkleProof {
        assert!(index < self.leaf_count, "leaf index out of bounds");
        let depth = self.leaf_count.trailing_zeros() as usize;
        let mut siblings = Vec::with_capacity(depth);
        let mut pos = self.leaf_count + index;
        while pos > 1 {
            siblings.push(self.nodes[pos ^ 1]);
            pos >>= 1;
        }
        MerkleProof { index, siblings }
    }

    /// Verifies an authentication path against `root` for a pre-hashed leaf.
    pub fn verify_hashed(root: &Hash256, leaf_hash: &Hash256, proof: &MerkleProof) -> bool {
        let mut current = *leaf_hash;
        let mut idx = proof.index;
        for sib in &proof.siblings {
            if idx & 1 == 0 {
                current = Self::hash_node(&current, sib);
            } else {
                current = Self::hash_node(sib, &current);
            }
            idx >>= 1;
        }
        idx == 0 && current == *root
    }

    /// Verifies an authentication path against `root` for a raw byte leaf.
    pub fn verify_raw(root: &Hash256, raw_leaf: &[u8], proof: &MerkleProof) -> bool {
        let leaf_hash = Self::hash_leaf(raw_leaf);
        Self::verify_hashed(root, &leaf_hash, proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_open_verify_and_tamper_rejection() {
        let leaves: Vec<Vec<u8>> = (0..16u32).map(|i| format!("leaf-{i}").into_bytes()).collect();
        let tree = MerkleTree::from_raw_leaves(&leaves);
        let root = tree.root();

        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.open(i);
            assert!(MerkleTree::verify_raw(&root, leaf, &proof));
            // Tamper with leaf bytes -> must fail
            let mut bad = leaf.clone();
            bad[0] ^= 0x01;
            assert!(!MerkleTree::verify_raw(&root, &bad, &proof));
        }
    }
}
