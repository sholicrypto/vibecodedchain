//! From-scratch Stateless Hash-Based Signatures: SPHINCS+ (SLH-DSA-SHAKE architecture).
//!
//! Pure Minicrypt: ZERO elliptic curves, ZERO RSA, ZERO lattices, ZERO state tracking.
//! Construction:
//!   1. Randomized message digest -> (FORS indices, hypertree index, leaf index)
//!   2. FORS (Forest of Random Subsets): k Merkle trees of height a
//!   3. Hypertree: d layers of XMSS Merkle trees (height h' each) using tweaked WOTS+ leaves
//!
//! Security rests solely on SHAKE256 preimage/second-preimage resistance.

use crate::entropy::{ShakeRng, zeroize_bytes};
use crate::keccak::{Hash256, Sponge};
use crate::merkle::{MerkleProof, MerkleTree};
use crate::wots::{WotsAddress, WotsSignature, wots_pk_from_seeds, wots_pk_from_sig, wots_sign_raw};

/// Configurable SPHINCS+ parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SphincsParams {
    /// Number of hypertree layers `d`.
    pub d: usize,
    /// Height of each XMSS subtree `h'` (leaves per subtree = 2^h').
    pub subtree_height: usize,
    /// Number of FORS trees `k`.
    pub fors_k: usize,
    /// Height of each FORS tree `a` (leaves per FORS tree = 2^a).
    pub fors_a: usize,
}

impl SphincsParams {
    /// Fast lab profile (4,096 leaves, 140-bit FORS).
    pub const LIGHTCONE_FAST: Self = Self {
        d: 3,
        subtree_height: 4,
        fors_k: 20,
        fors_a: 7,
    };

    /// Standard sovereign profile (65,536 leaves across 4 layers, 168-bit FORS).
    pub const LIGHTCONE_STANDARD: Self = Self {
        d: 4,
        subtree_height: 4,
        fors_k: 24,
        fors_a: 7,
    };

    /// High-security post-quantum profile (1,048,576 leaves across 4 layers, 224-bit FORS).
    pub const LIGHTCONE_HIGH: Self = Self {
        d: 4,
        subtree_height: 5,
        fors_k: 28,
        fors_a: 8,
    };

    /// Strict canonical allowlist preventing remote panic/CPU-DoS via malformed parameters.
    pub fn is_allowed(&self) -> bool {
        *self == Self::LIGHTCONE_FAST
            || *self == Self::LIGHTCONE_STANDARD
            || *self == Self::LIGHTCONE_HIGH
    }
}

/// Public key for stateless SPHINCS+ identity root (64 bytes + params).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SphincsPublicKey {
    pub params: SphincsParams,
    pub pk_seed: [u8; 32],
    pub root: Hash256,
}

impl SphincsPublicKey {
    pub fn fingerprint(&self) -> Hash256 {
        Hash256::domain(b"LC-SPHINCS-PK-FP", &[&self.pk_seed, &self.root.0])
    }
}

/// Stateless SPHINCS+ secret key (zeroized on Drop via volatile writes).
pub struct SphincsSecretKey {
    pub params: SphincsParams,
    sk_seed: [u8; 32],
    sk_prf: [u8; 32],
    pub pk: SphincsPublicKey,
}

impl Drop for SphincsSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sk_seed);
        zeroize_bytes(&mut self.sk_prf);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForsTreeSig {
    pub secret_leaf: [u8; 32],
    pub auth_path: MerkleProof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmssLayerSig {
    pub wots_sig: WotsSignature,
    pub auth_path: MerkleProof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SphincsSignature {
    pub randomizer: [u8; 32],
    pub fors_sigs: Vec<ForsTreeSig>,
    pub ht_sigs: Vec<XmssLayerSig>,
}

impl SphincsSignature {
    pub fn approx_byte_len(&self) -> usize {
        32 + self
            .fors_sigs
            .iter()
            .map(|f| 32 + f.auth_path.siblings.len() * 32)
            .sum::<usize>()
            + self
                .ht_sigs
                .iter()
                .map(|x| x.wots_sig.chains.len() * 32 + x.auth_path.siblings.len() * 32)
                .sum::<usize>()
    }
}

/// Derives a FORS secret leaf deterministically from `(sk_seed, pk_seed, tree_addr, leaf_idx, fors_tree, fors_leaf)`.
fn derive_fors_sk(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    tree_idx: u64,
    leaf_idx: u32,
    fors_tree: usize,
    fors_leaf: usize,
) -> [u8; 32] {
    let mut s = Sponge::shake256();
    s.absorb(b"LC-FORS-SK");
    s.absorb(sk_seed);
    s.absorb(pk_seed);
    s.absorb(&tree_idx.to_le_bytes());
    s.absorb(&leaf_idx.to_le_bytes());
    s.absorb(&(fors_tree as u32).to_le_bytes());
    s.absorb(&(fors_leaf as u32).to_le_bytes());
    s.squeeze_array::<32>()
}

fn hash_fors_leaf(pk_seed: &[u8; 32], fors_tree: usize, fors_leaf: usize, sk: &[u8; 32]) -> Hash256 {
    let mut s = Sponge::shake256();
    s.absorb(b"LC-FORS-LEAF");
    s.absorb(pk_seed);
    s.absorb(&(fors_tree as u32).to_le_bytes());
    s.absorb(&(fors_leaf as u32).to_le_bytes());
    s.absorb(sk);
    Hash256(s.squeeze_array::<32>())
}

fn compress_fors_roots(pk_seed: &[u8; 32], tree_idx: u64, leaf_idx: u32, roots: &[Hash256]) -> [u8; 32] {
    let mut s = Sponge::shake256();
    s.absorb(b"LC-FORS-PK");
    s.absorb(pk_seed);
    s.absorb(&tree_idx.to_le_bytes());
    s.absorb(&leaf_idx.to_le_bytes());
    for r in roots {
        s.absorb(&r.0);
    }
    s.squeeze_array::<32>()
}

/// Builds a single XMSS subtree of height `h'` at `(layer, tree_idx)`.
fn build_xmss_tree(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    layer: u32,
    tree_idx: u64,
    subtree_height: usize,
) -> MerkleTree {
    let leaves_count = 1usize << subtree_height;
    let mut leaves = Vec::with_capacity(leaves_count);
    for kp in 0..leaves_count {
        let addr = WotsAddress {
            layer,
            tree: tree_idx,
            keypair: kp as u32,
        };
        leaves.push(wots_pk_from_seeds(sk_seed, pk_seed, &addr));
    }
    MerkleTree::from_hashed_leaves(&leaves)
}

/// Expands `(randomizer, pk_seed, pk_root, msg)` via SHAKE256 into:
/// `(fors_indices, initial_tree_idx, initial_leaf_idx)`.
fn hash_message_to_indices(
    params: &SphincsParams,
    randomizer: &[u8; 32],
    pk: &SphincsPublicKey,
    msg: &[u8],
) -> (Vec<usize>, u64, u32) {
    let mut s = Sponge::shake256();
    s.absorb_len_prefixed(b"LC-SPHINCS-HMSG");
    s.absorb(randomizer);
    s.absorb(&pk.pk_seed);
    s.absorb(&pk.root.0);
    s.absorb_len_prefixed(msg);

    let fors_mask = (1usize << params.fors_a) - 1;
    let mut fors_indices = Vec::with_capacity(params.fors_k);
    for _ in 0..params.fors_k {
        let b = s.squeeze_array::<2>();
        let idx = (u16::from_le_bytes(b) as usize) & fors_mask;
        fors_indices.push(idx);
    }

    let raw_tree = u64::from_le_bytes(s.squeeze_array::<8>());
    let total_upper_bits = (params.d - 1) * params.subtree_height;
    let tree_mask = if total_upper_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << total_upper_bits) - 1
    };
    let tree_idx = raw_tree & tree_mask;

    let raw_leaf = u32::from_le_bytes(s.squeeze_array::<4>());
    let leaf_mask = (1u32 << params.subtree_height) - 1;
    let leaf_idx = raw_leaf & leaf_mask;

    (fors_indices, tree_idx, leaf_idx)
}

impl SphincsSecretKey {
    /// Generates a stateless SPHINCS+ keypair by building the top XMSS root tree.
    pub fn generate(rng: &mut ShakeRng, params: SphincsParams) -> Self {
        let sk_seed = rng.random_array::<32>();
        let sk_prf = rng.random_array::<32>();
        let pk_seed = rng.random_array::<32>();
        let top_layer = (params.d - 1) as u32;
        let top_tree = build_xmss_tree(&sk_seed, &pk_seed, top_layer, 0, params.subtree_height);
        let pk = SphincsPublicKey {
            params,
            pk_seed,
            root: top_tree.root(),
        };
        Self {
            params,
            sk_seed,
            sk_prf,
            pk,
        }
    }

    /// Reconstructs a stateless SPHINCS+ keypair from persisted seeds.
    pub fn from_seeds(
        params: SphincsParams,
        sk_seed: [u8; 32],
        sk_prf: [u8; 32],
        pk_seed: [u8; 32],
    ) -> Self {
        let top_layer = (params.d - 1) as u32;
        let top_tree = build_xmss_tree(&sk_seed, &pk_seed, top_layer, 0, params.subtree_height);
        let pk = SphincsPublicKey {
            params,
            pk_seed,
            root: top_tree.root(),
        };
        Self {
            params,
            sk_seed,
            sk_prf,
            pk,
        }
    }

    /// Exports raw seeds for local Continuum capsule persistence.
    pub fn export_seeds(&self) -> ([u8; 32], [u8; 32], [u8; 32]) {
        (self.sk_seed, self.sk_prf, self.pk.pk_seed)
    }

    pub fn public_key(&self) -> SphincsPublicKey {
        self.pk
    }

    /// Produces a stateless SPHINCS+ signature (hedged with fresh randomness + PRF).
    pub fn sign(&self, msg: &[u8], rng: &mut ShakeRng) -> SphincsSignature {
        let opt_rand = rng.random_array::<32>();
        let mut r_sponge = Sponge::shake256();
        r_sponge.absorb_len_prefixed(b"LC-SPHINCS-PRF-MSG");
        r_sponge.absorb(&self.sk_prf);
        r_sponge.absorb(&opt_rand);
        r_sponge.absorb_len_prefixed(msg);
        let randomizer = r_sponge.squeeze_array::<32>();

        let (fors_indices, mut tree_idx, mut leaf_idx) =
            hash_message_to_indices(&self.params, &randomizer, &self.pk, msg);

        // Step 1: FORS signature across k trees of height a
        let fors_leaves_per_tree = 1usize << self.params.fors_a;
        let mut fors_sigs = Vec::with_capacity(self.params.fors_k);
        let mut fors_roots = Vec::with_capacity(self.params.fors_k);

        for (t, &chosen_leaf) in fors_indices.iter().enumerate() {
            let mut hashed_leaves = Vec::with_capacity(fors_leaves_per_tree);
            let mut chosen_sk = [0u8; 32];
            for l in 0..fors_leaves_per_tree {
                let sk = derive_fors_sk(&self.sk_seed, &self.pk.pk_seed, tree_idx, leaf_idx, t, l);
                if l == chosen_leaf {
                    chosen_sk = sk;
                }
                hashed_leaves.push(hash_fors_leaf(&self.pk.pk_seed, t, l, &sk));
            }
            let tree = MerkleTree::from_hashed_leaves(&hashed_leaves);
            fors_roots.push(tree.root());
            fors_sigs.push(ForsTreeSig {
                secret_leaf: chosen_sk,
                auth_path: tree.open(chosen_leaf),
            });
        }

        let mut current_root = compress_fors_roots(&self.pk.pk_seed, tree_idx, leaf_idx, &fors_roots);

        // Step 2: Hypertree signature climbing d XMSS layers
        let mut ht_sigs = Vec::with_capacity(self.params.d);
        let leaf_mask = (1u64 << self.params.subtree_height) - 1;

        for layer in 0..self.params.d {
            let addr = WotsAddress {
                layer: layer as u32,
                tree: tree_idx,
                keypair: leaf_idx,
            };
            let wots_sig = wots_sign_raw(&self.sk_seed, &self.pk.pk_seed, &addr, &current_root);
            let xmss = build_xmss_tree(
                &self.sk_seed,
                &self.pk.pk_seed,
                layer as u32,
                tree_idx,
                self.params.subtree_height,
            );
            let auth_path = xmss.open(leaf_idx as usize);
            current_root = xmss.root().0;
            ht_sigs.push(XmssLayerSig {
                wots_sig,
                auth_path,
            });

            // Advance to parent layer index
            leaf_idx = (tree_idx & leaf_mask) as u32;
            tree_idx >>= self.params.subtree_height;
        }

        SphincsSignature {
            randomizer,
            fors_sigs,
            ht_sigs,
        }
    }
}

/// Verifies a stateless SPHINCS+ signature against `pk`.
pub fn sphincs_verify(pk: &SphincsPublicKey, msg: &[u8], sig: &SphincsSignature) -> bool {
    let params = &pk.params;
    if !params.is_allowed() {
        return false;
    }
    if sig.fors_sigs.len() != params.fors_k || sig.ht_sigs.len() != params.d {
        return false;
    }

    let (fors_indices, mut tree_idx, mut leaf_idx) =
        hash_message_to_indices(params, &sig.randomizer, pk, msg);

    // Reconstruct FORS roots
    let mut fors_roots = Vec::with_capacity(params.fors_k);
    for (t, (&idx, fsig)) in fors_indices.iter().zip(sig.fors_sigs.iter()).enumerate() {
        if fsig.auth_path.index != idx || fsig.auth_path.siblings.len() != params.fors_a {
            return false;
        }
        let leaf_hash = hash_fors_leaf(&pk.pk_seed, t, idx, &fsig.secret_leaf);
        // Compute implied root by walking auth_path
        let mut cur = leaf_hash;
        let mut pos = idx;
        for sib in &fsig.auth_path.siblings {
            cur = if pos & 1 == 0 {
                MerkleTree::hash_node(&cur, sib)
            } else {
                MerkleTree::hash_node(sib, &cur)
            };
            pos >>= 1;
        }
        fors_roots.push(cur);
    }

    let mut current_root = compress_fors_roots(&pk.pk_seed, tree_idx, leaf_idx, &fors_roots);

    // Climb all d hypertree layers
    let leaf_mask = (1u64 << params.subtree_height) - 1;
    for (layer, xsig) in sig.ht_sigs.iter().enumerate() {
        if xsig.auth_path.index != (leaf_idx as usize)
            || xsig.auth_path.siblings.len() != params.subtree_height
        {
            return false;
        }
        let addr = WotsAddress {
            layer: layer as u32,
            tree: tree_idx,
            keypair: leaf_idx,
        };
        let Some(wots_leaf) = wots_pk_from_sig(&xsig.wots_sig, &current_root, &pk.pk_seed, &addr) else {
            return false;
        };
        let mut cur = wots_leaf;
        let mut pos = leaf_idx as usize;
        for sib in &xsig.auth_path.siblings {
            cur = if pos & 1 == 0 {
                MerkleTree::hash_node(&cur, sib)
            } else {
                MerkleTree::hash_node(sib, &cur)
            };
            pos >>= 1;
        }
        current_root = cur.0;

        leaf_idx = (tree_idx & leaf_mask) as u32;
        tree_idx >>= params.subtree_height;
    }

    Hash256(current_root) == pk.root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sphincs_sign_verify_multiple_messages_stateless() {
        let mut rng = ShakeRng::from_seed(b"sphincs-test");
        let sk = SphincsSecretKey::generate(&mut rng, SphincsParams::LIGHTCONE_FAST);
        let pk = sk.public_key();

        let msg1 = b"LIGHTCONE continuum genesis cell #1";
        let msg2 = b"LIGHTCONE recovery override cell #2";
        let sig1 = sk.sign(msg1, &mut rng);
        let sig2 = sk.sign(msg2, &mut rng);

        assert!(sphincs_verify(&pk, msg1, &sig1));
        assert!(sphincs_verify(&pk, msg2, &sig2));
        assert!(!sphincs_verify(&pk, msg2, &sig1));

        // Flip 1 bit inside FORS secret leaf -> must reject
        let mut forged = sig1.clone();
        forged.fors_sigs[0].secret_leaf[0] ^= 0x01;
        assert!(!sphincs_verify(&pk, msg1, &forged));

        // Flip 1 bit inside Hypertree WOTS+ chain -> must reject
        let mut forged_ht = sig1.clone();
        forged_ht.ht_sigs[1].wots_sig.chains[5][3] ^= 0x40;
        assert!(!sphincs_verify(&pk, msg1, &forged_ht));
    }
}
