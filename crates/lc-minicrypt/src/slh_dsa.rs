//! Exact NIST FIPS 205 `SLH-DSA-SHAKE-128f` + Reusable FIPS 205 WOTS+/XMSS Account Trees.
//!
//! Verified directly against official NIST ACVP FIPS 205 Known-Answer Tests (`usnistgov/ACVP-Server`):
//! - KeyGen (`SLH-DSA-SHAKE-128f`, tcId=31)
//! - Deterministic Internal SigGen & SigVer (`SLH-DSA-SHAKE-128f`, tcId=136, exact 17,088-byte sig)
//!
//! Parameter set `SLH-DSA-SHAKE-128f` (FIPS 205 Table 2, NIST Security Category 1):
//! - n = 16 bytes (128-bit internal hash nodes), h = 66, d = 22, h' = 3, a = 6, k = 33, w = 16
//! - len1 = 32, len2 = 3, len = 35, m = 34 bytes
//! - Public key = 32 bytes | Secret key = 64 bytes | Signature = 17,088 bytes
//! - Stateless signing capacity: 2^64 signatures.
//!
//! Zero external crates, zero algebraic hardness assumptions (SHAKE256 only).

use crate::entropy::{ShakeRng, zeroize_bytes};
use crate::keccak::Sponge;

pub const N: usize = 16;
pub const H: usize = 66;
pub const D: usize = 22;
pub const HP: usize = 3; // H / D = 3 (8 leaves per XMSS subtree)
pub const A: usize = 6; // 64 leaves per FORS tree
pub const K: usize = 33; // 33 FORS trees
pub const W: usize = 16;
pub const LG_W: usize = 4;
pub const LEN1: usize = 2 * N; // 32
pub const LEN2: usize = 3;
pub const WOTS_LEN: usize = LEN1 + LEN2; // 35
pub const M_LEN: usize = 34; // ceil(K*A/8)=25 + ceil((H-HP)/8)=8 + ceil(HP/8)=1

pub const SLH_PK_BYTES: usize = 2 * N; // 32
pub const SLH_SK_BYTES: usize = 4 * N; // 64
pub const SLH_SIG_BYTES: usize = N * (1 + K * (1 + A) + H + D * WOTS_LEN); // 17,088

// FIPS 205 Table 1 ADRS type constants
const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

/// 32-byte big-endian FIPS 205 address structure (`ADRS`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Adrs(pub [u8; 32]);

impl Adrs {
    #[inline]
    pub fn set_layer_address(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    #[inline]
    pub fn set_tree_address(&mut self, tree: u64) {
        self.0[4..8].copy_from_slice(&[0u8; 4]);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    /// Sets ADRS type (`16..20`) and clears the last 12 bytes (`20..32`) per FIPS 205 Section 4.2.
    #[inline]
    pub fn set_type_and_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..32].fill(0);
    }

    #[inline]
    pub fn set_keypair_address(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    #[inline]
    pub fn copy_keypair_address(&mut self, other: &Adrs) {
        self.0[20..24].copy_from_slice(&other.0[20..24]);
    }

    #[inline]
    pub fn set_chain_address(&mut self, chain: u32) {
        self.0[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    #[inline]
    pub fn set_tree_height(&mut self, height: u32) {
        self.0[24..28].copy_from_slice(&height.to_be_bytes());
    }

    #[inline]
    pub fn set_hash_address(&mut self, hash: u32) {
        self.0[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    #[inline]
    pub fn set_tree_index(&mut self, idx: u32) {
        self.0[28..32].copy_from_slice(&idx.to_be_bytes());
    }

    #[inline]
    pub fn get_tree_index(&self) -> u32 {
        u32::from_be_bytes(self.0[28..32].try_into().unwrap())
    }
}

// --- FIPS 205 Section 11.1 SHAKE256 Instantiation ---

#[inline]
fn f_hash(pk_seed: &[u8; N], adrs: &Adrs, m1: &[u8; N]) -> [u8; N] {
    let mut s = Sponge::shake256();
    s.absorb(pk_seed);
    s.absorb(&adrs.0);
    s.absorb(m1);
    s.squeeze_array::<N>()
}

#[inline]
fn h_hash(pk_seed: &[u8; N], adrs: &Adrs, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    let mut s = Sponge::shake256();
    s.absorb(pk_seed);
    s.absorb(&adrs.0);
    s.absorb(left);
    s.absorb(right);
    s.squeeze_array::<N>()
}

#[inline]
fn t_l_hash(pk_seed: &[u8; N], adrs: &Adrs, parts: &[[u8; N]]) -> [u8; N] {
    let mut s = Sponge::shake256();
    s.absorb(pk_seed);
    s.absorb(&adrs.0);
    for p in parts {
        s.absorb(p);
    }
    s.squeeze_array::<N>()
}

#[inline]
fn prf(pk_seed: &[u8; N], sk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let mut s = Sponge::shake256();
    s.absorb(pk_seed);
    s.absorb(&adrs.0);
    s.absorb(sk_seed);
    s.squeeze_array::<N>()
}

#[inline]
fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], msg: &[u8]) -> [u8; N] {
    let mut s = Sponge::shake256();
    s.absorb(sk_prf);
    s.absorb(opt_rand);
    s.absorb(msg);
    s.squeeze_array::<N>()
}

#[inline]
fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], msg: &[u8]) -> [u8; M_LEN] {
    let mut s = Sponge::shake256();
    s.absorb(r);
    s.absorb(pk_seed);
    s.absorb(pk_root);
    s.absorb(msg);
    s.squeeze_array::<M_LEN>()
}

/// FIPS 205 Algorithm 4 (`base_2^b`): extracts `out_len` unsigned `b`-bit integers MSB-first.
fn base_2b(x: &[u8], b: usize, out: &mut [u32]) {
    let mut in_idx = 0usize;
    let mut bits = 0usize;
    let mut total = 0u32;
    let mask = (1u32 << b) - 1;
    for slot in out.iter_mut() {
        while bits < b {
            total = (total << 8) | (x[in_idx] as u32);
            in_idx += 1;
            bits += 8;
        }
        bits -= b;
        *slot = (total >> bits) & mask;
    }
}

/// Computes the 35 base-16 WOTS+ digits (32 message nibbles + 3 checksum nibbles).
fn wots_message_digits(msg: &[u8; N]) -> [u32; WOTS_LEN] {
    let mut digits = [0u32; WOTS_LEN];
    base_2b(msg, LG_W, &mut digits[..LEN1]);
    let mut csum = 0u32;
    for &d in &digits[..LEN1] {
        csum += (W as u32 - 1) - d;
    }
    // FIPS 205 Algorithm 7: csum <<= (8 - ((len2 * lg_w) mod 8)) mod 8 = 4
    let shift = (8 - ((LEN2 * LG_W) % 8)) % 8;
    csum <<= shift;
    let csum_bytes = (csum as u16).to_be_bytes();
    base_2b(&csum_bytes, LG_W, &mut digits[LEN1..]);
    digits
}

/// FIPS 205 Algorithm 5 (`chain`).
#[inline]
fn wots_chain(
    mut x: [u8; N],
    start: u32,
    steps: u32,
    pk_seed: &[u8; N],
    adrs: &mut Adrs,
) -> [u8; N] {
    for j in start..(start + steps) {
        adrs.set_hash_address(j);
        x = f_hash(pk_seed, adrs, &x);
    }
    x
}

/// FIPS 205 Algorithm 6 (`wots_pkGen`).
pub fn fips_wots_pk_gen(sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.copy_keypair_address(adrs);

    let mut hash_adrs = *adrs;
    let mut tmp = [[0u8; N]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        sk_adrs.set_chain_address(i as u32);
        let sk_i = prf(pk_seed, sk_seed, &sk_adrs);
        hash_adrs.set_chain_address(i as u32);
        tmp[i] = wots_chain(sk_i, 0, (W - 1) as u32, pk_seed, &mut hash_adrs);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.copy_keypair_address(adrs);
    t_l_hash(pk_seed, &pk_adrs, &tmp)
}

/// FIPS 205 Algorithm 7 (`wots_sign`).
pub fn fips_wots_sign(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> [[u8; N]; WOTS_LEN] {
    let digits = wots_message_digits(msg);
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.copy_keypair_address(adrs);

    let mut hash_adrs = *adrs;
    let mut sig = [[0u8; N]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        sk_adrs.set_chain_address(i as u32);
        let sk_i = prf(pk_seed, sk_seed, &sk_adrs);
        hash_adrs.set_chain_address(i as u32);
        sig[i] = wots_chain(sk_i, 0, digits[i], pk_seed, &mut hash_adrs);
    }
    sig
}

/// FIPS 205 Algorithm 8 (`wots_pkFromSig`).
pub fn fips_wots_pk_from_sig(
    sig: &[[u8; N]; WOTS_LEN],
    msg: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> [u8; N] {
    let digits = wots_message_digits(msg);
    let mut hash_adrs = *adrs;
    let mut tmp = [[0u8; N]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        hash_adrs.set_chain_address(i as u32);
        tmp[i] = wots_chain(
            sig[i],
            digits[i],
            (W as u32 - 1) - digits[i],
            pk_seed,
            &mut hash_adrs,
        );
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.copy_keypair_address(adrs);
    t_l_hash(pk_seed, &pk_adrs, &tmp)
}

// --- FIPS 205 Algorithms 9-11 (XMSS Subtree) ---

fn xmss_node(
    sk_seed: &[u8; N],
    i: u32,
    z: u32,
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> [u8; N] {
    if z == 0 {
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        leaf_adrs.set_keypair_address(i);
        fips_wots_pk_gen(sk_seed, pk_seed, &leaf_adrs)
    } else {
        let lnode = xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let rnode = xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        let mut tree_adrs = *adrs;
        tree_adrs.set_type_and_clear(ADRS_TREE);
        tree_adrs.set_tree_height(z);
        tree_adrs.set_tree_index(i);
        h_hash(pk_seed, &tree_adrs, &lnode, &rnode)
    }
}

fn xmss_sign(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    idx: u32,
    pk_seed: &[u8; N],
    adrs: &Adrs,
    out: &mut Vec<u8>,
) {
    let mut w_adrs = *adrs;
    w_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    w_adrs.set_keypair_address(idx);
    let sig = fips_wots_sign(msg, sk_seed, pk_seed, &w_adrs);
    for chunk in &sig {
        out.extend_from_slice(chunk);
    }
    for j in 0..HP {
        let k = (idx >> j) ^ 1;
        let sib = xmss_node(sk_seed, k, j as u32, pk_seed, adrs);
        out.extend_from_slice(&sib);
    }
}

fn xmss_pk_from_sig(
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> [u8; N] {
    let mut w_sig = [[0u8; N]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        w_sig[i].copy_from_slice(&sig_xmss[i * N..(i + 1) * N]);
    }
    let mut w_adrs = *adrs;
    w_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    w_adrs.set_keypair_address(idx);
    let mut node = fips_wots_pk_from_sig(&w_sig, msg, pk_seed, &w_adrs);

    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_TREE);
    let auth_base = WOTS_LEN * N;
    for k in 0..HP {
        let mut auth_k = [0u8; N];
        auth_k.copy_from_slice(&sig_xmss[auth_base + k * N..auth_base + (k + 1) * N]);
        tree_adrs.set_tree_height((k + 1) as u32);
        tree_adrs.set_tree_index(idx >> (k + 1));
        if ((idx >> k) & 1) == 0 {
            node = h_hash(pk_seed, &tree_adrs, &node, &auth_k);
        } else {
            node = h_hash(pk_seed, &tree_adrs, &auth_k, &node);
        }
    }
    node
}

// --- FIPS 205 Algorithms 12-13 (Hypertree) ---

fn ht_sign(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    out: &mut Vec<u8>,
) {
    let mut adrs = Adrs::default();
    let mut root = *msg;
    for j in 0..D {
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);
        let sig_start = out.len();
        xmss_sign(&root, sk_seed, idx_leaf, pk_seed, &adrs, out);
        if j + 1 < D {
            root = xmss_pk_from_sig(idx_leaf, &out[sig_start..], &root, pk_seed, &adrs);
            idx_leaf = (idx_tree & ((1u64 << HP) - 1)) as u32;
            idx_tree >>= HP;
        }
    }
}

fn ht_verify(
    msg: &[u8; N],
    sig_ht: &[u8],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8; N],
) -> bool {
    let layer_len = (WOTS_LEN + HP) * N;
    if sig_ht.len() != D * layer_len {
        return false;
    }
    let mut adrs = Adrs::default();
    let mut node = *msg;
    for j in 0..D {
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);
        let slice = &sig_ht[j * layer_len..(j + 1) * layer_len];
        node = xmss_pk_from_sig(idx_leaf, slice, &node, pk_seed, &adrs);
        idx_leaf = (idx_tree & ((1u64 << HP) - 1)) as u32;
        idx_tree >>= HP;
    }
    &node == pk_root
}

// --- FIPS 205 Algorithms 14-17 (FORS) ---

fn fors_sk_gen(sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs, idx: u32) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_FORS_PRF);
    sk_adrs.copy_keypair_address(adrs);
    sk_adrs.set_tree_index(idx);
    prf(pk_seed, sk_seed, &sk_adrs)
}

fn fors_node(sk_seed: &[u8; N], i: u32, z: u32, pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    if z == 0 {
        let sk = fors_sk_gen(sk_seed, pk_seed, adrs, i);
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_tree_height(0);
        leaf_adrs.set_tree_index(i);
        f_hash(pk_seed, &leaf_adrs, &sk)
    } else {
        let lnode = fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let rnode = fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        let mut tree_adrs = *adrs;
        tree_adrs.set_tree_height(z);
        tree_adrs.set_tree_index(i);
        h_hash(pk_seed, &tree_adrs, &lnode, &rnode)
    }
}

fn fors_sign(md: &[u8], sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs, out: &mut Vec<u8>) {
    let mut indices = [0u32; K];
    base_2b(md, A, &mut indices);
    let t = 1u32 << A;
    for (i, &idx) in indices.iter().enumerate() {
        let sk = fors_sk_gen(sk_seed, pk_seed, adrs, (i as u32) * t + idx);
        out.extend_from_slice(&sk);
        for j in 0..A {
            let s = (idx >> j) ^ 1;
            let sib = fors_node(sk_seed, (i as u32) * (1u32 << (A - j)) + s, j as u32, pk_seed, adrs);
            out.extend_from_slice(&sib);
        }
    }
}

fn fors_pk_from_sig(sig_fors: &[u8], md: &[u8], pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let mut indices = [0u32; K];
    base_2b(md, A, &mut indices);
    let t = 1u32 << A;
    let tree_stride = (1 + A) * N;
    let mut roots = [[0u8; N]; K];

    for (i, &idx) in indices.iter().enumerate() {
        let base = i * tree_stride;
        let mut sk = [0u8; N];
        sk.copy_from_slice(&sig_fors[base..base + N]);
        let mut node_adrs = *adrs;
        node_adrs.set_tree_height(0);
        node_adrs.set_tree_index((i as u32) * t + idx);
        let mut node = f_hash(pk_seed, &node_adrs, &sk);

        for j in 0..A {
            let mut auth_j = [0u8; N];
            auth_j.copy_from_slice(&sig_fors[base + (1 + j) * N..base + (2 + j) * N]);
            node_adrs.set_tree_height((j + 1) as u32);
            let cur_idx = node_adrs.get_tree_index();
            if ((idx >> j) & 1) == 0 {
                node_adrs.set_tree_index(cur_idx / 2);
                node = h_hash(pk_seed, &node_adrs, &node, &auth_j);
            } else {
                node_adrs.set_tree_index((cur_idx - 1) / 2);
                node = h_hash(pk_seed, &node_adrs, &auth_j, &node);
            }
        }
        roots[i] = node;
    }

    let mut fors_pk_adrs = *adrs;
    fors_pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    fors_pk_adrs.copy_keypair_address(adrs);
    t_l_hash(pk_seed, &fors_pk_adrs, &roots)
}

// --- Public FIPS 205 SLH-DSA-SHAKE-128f Types & Functions ---

/// FIPS 205 `SLH-DSA-SHAKE-128f` public key (32 bytes: `pk_seed || pk_root`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlhPublicKey {
    pub pk_seed: [u8; N],
    pub pk_root: [u8; N],
}

impl SlhPublicKey {
    pub fn to_bytes(&self) -> [u8; SLH_PK_BYTES] {
        let mut out = [0u8; SLH_PK_BYTES];
        out[0..N].copy_from_slice(&self.pk_seed);
        out[N..2 * N].copy_from_slice(&self.pk_root);
        out
    }

    pub fn from_bytes(b: &[u8; SLH_PK_BYTES]) -> Self {
        Self {
            pk_seed: b[0..N].try_into().unwrap(),
            pk_root: b[N..2 * N].try_into().unwrap(),
        }
    }

    pub fn fingerprint(&self) -> crate::keccak::Hash256 {
        crate::keccak::Hash256::domain(b"VC-SLH-128F-FP", &[&self.pk_seed, &self.pk_root])
    }
}

/// FIPS 205 `SLH-DSA-SHAKE-128f` secret key (64 bytes, volatile-zeroized on Drop).
pub struct SlhSecretKey {
    sk_seed: [u8; N],
    sk_prf: [u8; N],
    pk_seed: [u8; N],
    pk_root: [u8; N],
}

impl Drop for SlhSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sk_seed);
        zeroize_bytes(&mut self.sk_prf);
    }
}

/// FIPS 205 `SLH-DSA-SHAKE-128f` canonical 17,088-byte signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhSignature(pub Vec<u8>);

impl SlhSignature {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl SlhSecretKey {
    /// FIPS 205 Algorithm 18 (`slh_keygen_internal`).
    pub fn from_seeds(sk_seed: [u8; N], sk_prf: [u8; N], pk_seed: [u8; N]) -> Self {
        let mut adrs = Adrs::default();
        adrs.set_layer_address((D - 1) as u32);
        let pk_root = xmss_node(&sk_seed, 0, HP as u32, &pk_seed, &adrs);
        Self {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        }
    }

    pub fn from_bytes(raw: &[u8; SLH_SK_BYTES]) -> Self {
        Self {
            sk_seed: raw[0..N].try_into().unwrap(),
            sk_prf: raw[N..2 * N].try_into().unwrap(),
            pk_seed: raw[2 * N..3 * N].try_into().unwrap(),
            pk_root: raw[3 * N..4 * N].try_into().unwrap(),
        }
    }

    pub fn to_bytes(&self) -> [u8; SLH_SK_BYTES] {
        let mut out = [0u8; SLH_SK_BYTES];
        out[0..N].copy_from_slice(&self.sk_seed);
        out[N..2 * N].copy_from_slice(&self.sk_prf);
        out[2 * N..3 * N].copy_from_slice(&self.pk_seed);
        out[3 * N..4 * N].copy_from_slice(&self.pk_root);
        out
    }

    pub fn export_seeds(&self) -> ([u8; N], [u8; N], [u8; N]) {
        (self.sk_seed, self.sk_prf, self.pk_seed)
    }

    pub fn generate(rng: &mut ShakeRng) -> Self {
        let sk_seed = rng.random_array::<N>();
        let sk_prf = rng.random_array::<N>();
        let pk_seed = rng.random_array::<N>();
        Self::from_seeds(sk_seed, sk_prf, pk_seed)
    }

    pub fn public_key(&self) -> SlhPublicKey {
        SlhPublicKey {
            pk_seed: self.pk_seed,
            pk_root: self.pk_root,
        }
    }

    /// FIPS 205 Algorithm 19 (`slh_sign_internal`). Pass `None` for deterministic signing,
    /// or `Some(addrnd)` for hedged signing.
    pub fn sign_internal(&self, msg: &[u8], addrnd: Option<[u8; N]>) -> SlhSignature {
        let opt_rand = addrnd.unwrap_or(self.pk_seed);
        let r = prf_msg(&self.sk_prf, &opt_rand, msg);
        let digest = h_msg(&r, &self.pk_seed, &self.pk_root, msg);

        let md = &digest[0..25]; // ceil(33 * 6 / 8) = 25 bytes
        let tmp_idx_tree = u64::from_be_bytes(digest[25..33].try_into().unwrap());
        let idx_tree = tmp_idx_tree & ((1u64 << (H - HP)) - 1); // 63 bits
        let idx_leaf = (digest[33] as u32) & ((1u32 << HP) - 1); // 3 bits

        let mut adrs = Adrs::default();
        adrs.set_tree_address(idx_tree);
        adrs.set_type_and_clear(ADRS_FORS_TREE);
        adrs.set_keypair_address(idx_leaf);

        let mut sig = Vec::with_capacity(SLH_SIG_BYTES);
        sig.extend_from_slice(&r);
        let fors_start = sig.len();
        fors_sign(md, &self.sk_seed, &self.pk_seed, &adrs, &mut sig);
        let pk_fors = fors_pk_from_sig(&sig[fors_start..], md, &self.pk_seed, &adrs);
        ht_sign(&pk_fors, &self.sk_seed, &self.pk_seed, idx_tree, idx_leaf, &mut sig);
        debug_assert_eq!(sig.len(), SLH_SIG_BYTES);
        SlhSignature(sig)
    }

    /// Pure FIPS 205 Algorithm 22 (`slh_sign`) with context string (`ctx.len() <= 255`).
    pub fn sign_pure(&self, msg: &[u8], ctx: &[u8], addrnd: Option<[u8; N]>) -> SlhSignature {
        assert!(ctx.len() <= 255, "FIPS 205 context max 255 bytes");
        let mut m_prime = Vec::with_capacity(2 + ctx.len() + msg.len());
        m_prime.push(0x00);
        m_prime.push(ctx.len() as u8);
        m_prime.extend_from_slice(ctx);
        m_prime.extend_from_slice(msg);
        self.sign_internal(&m_prime, addrnd)
    }
}

/// FIPS 205 Algorithm 20 (`slh_verify_internal`).
pub fn slh_verify_internal(pk: &SlhPublicKey, msg: &[u8], sig: &SlhSignature) -> bool {
    if sig.0.len() != SLH_SIG_BYTES {
        return false;
    }
    let r: [u8; N] = sig.0[0..N].try_into().unwrap();
    let fors_len = K * (1 + A) * N;
    let sig_fors = &sig.0[N..N + fors_len];
    let sig_ht = &sig.0[N + fors_len..];

    let digest = h_msg(&r, &pk.pk_seed, &pk.pk_root, msg);
    let md = &digest[0..25];
    let tmp_idx_tree = u64::from_be_bytes(digest[25..33].try_into().unwrap());
    let idx_tree = tmp_idx_tree & ((1u64 << (H - HP)) - 1);
    let idx_leaf = (digest[33] as u32) & ((1u32 << HP) - 1);

    let mut adrs = Adrs::default();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_keypair_address(idx_leaf);

    let pk_fors = fors_pk_from_sig(sig_fors, md, &pk.pk_seed, &adrs);
    ht_verify(&pk_fors, sig_ht, &pk.pk_seed, idx_tree, idx_leaf, &pk.pk_root)
}

/// Pure FIPS 205 Algorithm 24 (`slh_verify`) with context string (`ctx.len() <= 255`).
pub fn slh_verify_pure(pk: &SlhPublicKey, msg: &[u8], ctx: &[u8], sig: &SlhSignature) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let mut m_prime = Vec::with_capacity(2 + ctx.len() + msg.len());
    m_prime.push(0x00);
    m_prime.push(ctx.len() as u8);
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(msg);
    slh_verify_internal(pk, &m_prime, sig)
}

// =================================================================================================
// Reusable FIPS 205 WOTS+ / XMSS Account Tree (used by Continuum wallets in Milestone 2+)
// =================================================================================================

pub const ACCOUNT_XMSS_DEFAULT_HEIGHT: u8 = 10; // 1,024 one-time WOTS+ leaves per tree
pub const ACCOUNT_XMSS_MIN_HEIGHT: u8 = 5; // 32 leaves (for fast unit tests)
pub const ACCOUNT_XMSS_MAX_HEIGHT: u8 = 12; // 4,096 leaves
/// Last 8 leaves of every account XMSS tree are reserved exclusively for planned `TreeRollover`!
pub const ACCOUNT_ROLLOVER_RESERVE: u32 = 8;

/// Public descriptor of an account's active XMSS tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct XmssAccountRoot {
    pub pk_seed: [u8; N],
    pub root: [u8; N],
    pub height: u8,
}

impl XmssAccountRoot {
    pub fn leaf_count(&self) -> u32 {
        if Self::is_valid_height(self.height) {
            1u32 << self.height
        } else {
            0
        }
    }

    pub fn is_valid_height(h: u8) -> bool {
        (ACCOUNT_XMSS_MIN_HEIGHT..=ACCOUNT_XMSS_MAX_HEIGHT).contains(&h)
    }
}

/// One-time randomized XMSS account signature (740 bytes for h=10:
/// leaf_idx + 16B per-signature randomizer `r` + 35*16B WOTS+ + 10*16B Merkle path).
///
/// The secret-keyed per-signature randomizer `r` prevents chosen-message birthday collisions
/// on the 16-byte FIPS 205 WOTS+ message digest (raising security from `2^64` to full `2^128`
/// target second-preimage resistance, analogous to `R` in FIPS 205 `H_msg`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmssAccountSig {
    pub leaf_idx: u32,
    pub randomizer: [u8; N],
    pub wots_sig: [[u8; N]; WOTS_LEN],
    pub auth_path: Vec<[u8; N]>,
}

impl XmssAccountSig {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + N + WOTS_LEN * N + self.auth_path.len() * N);
        out.extend_from_slice(&self.leaf_idx.to_le_bytes());
        out.extend_from_slice(&self.randomizer);
        for w in &self.wots_sig {
            out.extend_from_slice(w);
        }
        out.extend_from_slice(&(self.auth_path.len() as u32).to_le_bytes());
        for s in &self.auth_path {
            out.extend_from_slice(s);
        }
        out
    }
}

/// Derives an unpredictable per-signature 16-byte randomizer `r` using secret `sk_seed` (PRF)
/// plus optional fresh entropy (hedged FIPS 205-style `PRF_msg`).
fn xmss_account_prf_randomizer(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    tree_epoch: u64,
    leaf_idx: u32,
    signing_digest_32: &[u8; 32],
    opt_rand: Option<[u8; N]>,
) -> [u8; N] {
    let mut s = Sponge::shake256();
    s.absorb(b"VC-XMSS-ACCT-RAND-V51");
    s.absorb(sk_seed);
    s.absorb(pk_seed);
    s.absorb(&tree_epoch.to_le_bytes());
    s.absorb(&leaf_idx.to_le_bytes());
    s.absorb(signing_digest_32);
    if let Some(rnd) = opt_rand {
        s.absorb(&rnd);
    }
    s.squeeze_array::<N>()
}

/// Maps a 32-byte cell signing digest into a randomized, domain-separated 16-byte FIPS 205 WOTS+
/// message keyed by `(randomizer, pk_seed, tree_epoch, leaf_idx)`.
pub fn xmss_account_msg_digest(
    randomizer: &[u8; N],
    pk_seed: &[u8; N],
    tree_epoch: u64,
    leaf_idx: u32,
    signing_digest_32: &[u8; 32],
) -> [u8; N] {
    let mut s = Sponge::shake256();
    s.absorb(b"VC-XMSS-ACCT-MSG-V51");
    s.absorb(randomizer);
    s.absorb(pk_seed);
    s.absorb(&tree_epoch.to_le_bytes());
    s.absorb(&leaf_idx.to_le_bytes());
    s.absorb(signing_digest_32);
    s.squeeze_array::<N>()
}

/// Builds the full 1-indexed binary heap of public XMSS nodes (`len = 2^(h+1)`) using FIPS 205
/// WOTS+ leaves and tweaked internal Merkle hashes (`ADRS_TREE`).
/// `nodes[1]` is the tree root; `nodes[n..2*n]` are the `2^h` WOTS+ leaf public keys.
pub fn xmss_account_build_cache(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    tree_epoch: u64,
    height: u8,
) -> Vec<[u8; N]> {
    assert!(XmssAccountRoot::is_valid_height(height));
    let n_leaves = 1usize << height;
    let mut nodes = vec![[0u8; N]; 2 * n_leaves];

    let mut base_adrs = Adrs::default();
    base_adrs.set_layer_address(0);
    base_adrs.set_tree_address(tree_epoch);

    for i in 0..n_leaves {
        let mut leaf_adrs = base_adrs;
        leaf_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        leaf_adrs.set_keypair_address(i as u32);
        nodes[n_leaves + i] = fips_wots_pk_gen(sk_seed, pk_seed, &leaf_adrs);
    }

    for level in 1..=(height as u32) {
        let count = n_leaves >> level;
        let base_idx = count;
        for idx in 0..count {
            let mut tree_adrs = base_adrs;
            tree_adrs.set_type_and_clear(ADRS_TREE);
            tree_adrs.set_tree_height(level);
            tree_adrs.set_tree_index(idx as u32);
            let left = nodes[2 * (base_idx + idx)];
            let right = nodes[2 * (base_idx + idx) + 1];
            nodes[base_idx + idx] = h_hash(pk_seed, &tree_adrs, &left, &right);
        }
    }
    nodes
}

/// Signs a 32-byte digest with one-time leaf `leaf_idx` in O(h) using the cached public tree nodes!
pub fn xmss_account_sign_with_cache(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    tree_epoch: u64,
    height: u8,
    leaf_idx: u32,
    signing_digest_32: &[u8; 32],
    cached_nodes: &[[u8; N]],
) -> XmssAccountSig {
    let n_leaves = 1usize << height;
    assert_eq!(cached_nodes.len(), 2 * n_leaves);
    assert!((leaf_idx as usize) < n_leaves);

    let randomizer = xmss_account_prf_randomizer(
        sk_seed,
        pk_seed,
        tree_epoch,
        leaf_idx,
        signing_digest_32,
        None,
    );
    let msg_n =
        xmss_account_msg_digest(&randomizer, pk_seed, tree_epoch, leaf_idx, signing_digest_32);
    let mut w_adrs = Adrs::default();
    w_adrs.set_layer_address(0);
    w_adrs.set_tree_address(tree_epoch);
    w_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    w_adrs.set_keypair_address(leaf_idx);
    let wots_sig = fips_wots_sign(&msg_n, sk_seed, pk_seed, &w_adrs);

    let mut auth_path = Vec::with_capacity(height as usize);
    let mut pos = n_leaves + (leaf_idx as usize);
    for _ in 0..height {
        auth_path.push(cached_nodes[pos ^ 1]);
        pos >>= 1;
    }

    XmssAccountSig {
        leaf_idx,
        randomizer,
        wots_sig,
        auth_path,
    }
}

/// Verifies an `XmssAccountSig` against `account_root` and `tree_epoch` using FIPS 205 WOTS+/TREE.
pub fn xmss_account_verify(
    account_root: &XmssAccountRoot,
    tree_epoch: u64,
    signing_digest_32: &[u8; 32],
    sig: &XmssAccountSig,
) -> bool {
    if !XmssAccountRoot::is_valid_height(account_root.height) {
        return false;
    }
    if sig.auth_path.len() != account_root.height as usize {
        return false;
    }
    if sig.leaf_idx >= account_root.leaf_count() {
        return false;
    }

    let msg_n = xmss_account_msg_digest(
        &sig.randomizer,
        &account_root.pk_seed,
        tree_epoch,
        sig.leaf_idx,
        signing_digest_32,
    );
    let mut w_adrs = Adrs::default();
    w_adrs.set_layer_address(0);
    w_adrs.set_tree_address(tree_epoch);
    w_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    w_adrs.set_keypair_address(sig.leaf_idx);
    let mut node = fips_wots_pk_from_sig(&sig.wots_sig, &msg_n, &account_root.pk_seed, &w_adrs);

    let mut tree_adrs = Adrs::default();
    tree_adrs.set_layer_address(0);
    tree_adrs.set_tree_address(tree_epoch);
    tree_adrs.set_type_and_clear(ADRS_TREE);

    for (k, auth_k) in sig.auth_path.iter().enumerate() {
        tree_adrs.set_tree_height((k + 1) as u32);
        tree_adrs.set_tree_index(sig.leaf_idx >> (k + 1));
        if ((sig.leaf_idx >> k) & 1) == 0 {
            node = h_hash(&account_root.pk_seed, &tree_adrs, &node, auth_k);
        } else {
            node = h_hash(&account_root.pk_seed, &tree_adrs, auth_k, &node);
        }
    }
    node == account_root.root
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::sha3_256;

    fn from_hex(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        (0..bytes.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(std::str::from_utf8(&bytes[i..i + 2]).unwrap(), 16).unwrap())
            .collect()
    }

    /// Official NIST ACVP FIPS 205 KeyGen KAT (`SLH-DSA-SHAKE-128f`, tcId=31).
    #[test]
    fn nist_fips205_acvp_slh_dsa_shake_128f_keygen_kat() {
        let sk_seed: [u8; 16] = from_hex("F90D489F34B126B49FA16C118464C33A").try_into().unwrap();
        let sk_prf: [u8; 16] = from_hex("59BB92C38104A17EC8A779A284F1C881").try_into().unwrap();
        let pk_seed: [u8; 16] = from_hex("4DA13165D75C1AB54DE5EF827CD52E57").try_into().unwrap();
        let expected_pk = from_hex("4DA13165D75C1AB54DE5EF827CD52E57E638B304AFE165140D9FD0934B110563");
        let expected_sk = from_hex(
            "F90D489F34B126B49FA16C118464C33A59BB92C38104A17EC8A779A284F1C8814DA13165D75C1AB54DE5EF827CD52E57E638B304AFE165140D9FD0934B110563",
        );

        let sk = SlhSecretKey::from_seeds(sk_seed, sk_prf, pk_seed);
        assert_eq!(sk.public_key().to_bytes().as_slice(), expected_pk.as_slice());
        assert_eq!(sk.to_bytes().as_slice(), expected_sk.as_slice());
    }

    /// Official NIST ACVP FIPS 205 Deterministic Internal SigGen & SigVer KAT
    /// (`SLH-DSA-SHAKE-128f`, tcId=136 — exact 17,088-byte signature match!).
    #[test]
    fn nist_fips205_acvp_slh_dsa_shake_128f_siggen_sigver_kat() {
        let sk_bytes: [u8; 64] = from_hex(
            "34EE9BC5ACB50FA9B8D589267C2B9269E1EAEA1411C579588C34538EC80F89B238CEAD312034D1ABED6C8EC4AE11582C911CB8891DA38111401953C1B862ECAF",
        )
        .try_into()
        .unwrap();
        let pk_bytes: [u8; 32] =
            from_hex("38CEAD312034D1ABED6C8EC4AE11582C911CB8891DA38111401953C1B862ECAF")
                .try_into()
                .unwrap();
        let msg = from_hex("5847258CAAAA5A141EBC1C221C236F40896D7FD425BFA3C4C3AC239F5E15F9A5795A91CDEB");
        let expected_sig_sha3_256 =
            from_hex("952681cc2da1b03cea124ea772f2ec8fe82150abe4d0ebf2f8d907d2d54a4ca6");
        let expected_first32 =
            from_hex("b005796cb17f38a745f353e684148bd2b24677960b894a190cbb0b1233f62493");
        let expected_last32 =
            from_hex("3e91a5181bc2169d20f4c9857531c4fafe20111a667ee1a9413adec200a5e66d");

        let sk = SlhSecretKey::from_bytes(&sk_bytes);
        let pk = SlhPublicKey::from_bytes(&pk_bytes);
        assert_eq!(sk.public_key(), pk);

        let sig = sk.sign_internal(&msg, None);
        assert_eq!(sig.len(), SLH_SIG_BYTES);
        assert_eq!(&sig.0[..32], expected_first32.as_slice());
        assert_eq!(&sig.0[SLH_SIG_BYTES - 32..], expected_last32.as_slice());
        assert_eq!(sha3_256(&sig.0).as_slice(), expected_sig_sha3_256.as_slice());

        assert!(slh_verify_internal(&pk, &msg, &sig));

        // 1-bit forgery anywhere MUST fail
        let mut forged = sig.clone();
        forged.0[100] ^= 0x01;
        assert!(!slh_verify_internal(&pk, &msg, &forged));
        assert!(!slh_verify_internal(&pk, b"wrong msg", &sig));
    }

    #[test]
    fn xmss_account_tree_cache_sign_verify_and_tamper_reject() {
        let mut rng = ShakeRng::from_seed(b"xmss-account-tree-v5");
        let sk_seed = rng.random_array::<N>();
        let pk_seed = rng.random_array::<N>();
        let height = 6u8; // 64 leaves
        let cache = xmss_account_build_cache(&sk_seed, &pk_seed, 0, height);
        let root = XmssAccountRoot {
            pk_seed,
            root: cache[1],
            height,
        };

        let digest = sha3_256(b"tx-payload");
        let sig = xmss_account_sign_with_cache(&sk_seed, &pk_seed, 0, height, 17, &digest, &cache);
        assert!(xmss_account_verify(&root, 0, &digest, &sig));
        assert!(!xmss_account_verify(&root, 1, &digest, &sig)); // wrong tree_epoch
        let mut bad_rand = sig.clone();
        bad_rand.randomizer[0] ^= 1;
        assert!(!xmss_account_verify(&root, 0, &digest, &bad_rand));
        let mut bad = sig.clone();
        bad.auth_path[2][0] ^= 1;
        assert!(!xmss_account_verify(&root, 0, &digest, &bad));
    }
}
