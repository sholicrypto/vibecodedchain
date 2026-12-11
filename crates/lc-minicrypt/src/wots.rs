//! Tweaked WOTS+ (Winternitz One-Time Signature Plus) built from scratch on SHAKE256.
//!
//! Affine Rust Type Safety = Compile-Time One-Time Enforcement:
//! `WotsOneTimeKey` intentionally implements NEITHER `Copy` NOR `Clone`, zeroizes
//! its secret seed on `Drop` via volatile writes, and `sign_once(self, msg)` moves
//! and consumes the key by value so accidental key reuse is a COMPILE-TIME ERROR.

use crate::entropy::{ShakeRng, zeroize_bytes};
use crate::keccak::{Hash256, Sponge};

/// Winternitz base w = 16 (4-bit digits).
pub const WOTS_W: usize = 16;
/// Number of 4-bit digits for a 32-byte (256-bit) digest.
pub const WOTS_LEN1: usize = 64;
/// Number of base-16 checksum digits: max checksum = 64 * 15 = 960 < 16^3 = 4096.
pub const WOTS_LEN2: usize = 3;
/// Total hash chains in a WOTS+ key/signature.
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2; // 67

/// Domain address for tweaking every single WOTS+ hash call (immune to multi-target attacks).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct WotsAddress {
    pub layer: u32,
    pub tree: u64,
    pub keypair: u32,
}

impl WotsAddress {
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.layer.to_le_bytes());
        out[4..12].copy_from_slice(&self.tree.to_le_bytes());
        out[12..16].copy_from_slice(&self.keypair.to_le_bytes());
        out
    }
}

/// Tweaked chaining function F(pk_seed, addr, chain_idx, step, x).
#[inline]
fn chain_step(
    pk_seed: &[u8; 32],
    addr: &WotsAddress,
    chain_idx: u16,
    step: u8,
    input: &[u8; 32],
) -> [u8; 32] {
    let mut s = Sponge::shake256();
    s.absorb(b"LC-WOTS-F");
    s.absorb(pk_seed);
    s.absorb(&addr.to_bytes());
    s.absorb(&chain_idx.to_le_bytes());
    s.absorb(&[step]);
    s.absorb(input);
    s.squeeze_array::<32>()
}

/// Iterates the tweaked hash chain `steps` times starting at `start_step`.
fn chain_hash(
    pk_seed: &[u8; 32],
    addr: &WotsAddress,
    chain_idx: u16,
    start_step: u8,
    steps: u8,
    mut val: [u8; 32],
) -> [u8; 32] {
    for offset in 0..steps {
        val = chain_step(pk_seed, addr, chain_idx, start_step + offset, &val);
    }
    val
}

/// Derives the `chain_idx`-th secret chain starting value from `(sk_seed, pk_seed, addr)`.
fn derive_chain_sk(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    addr: &WotsAddress,
    chain_idx: u16,
) -> [u8; 32] {
    let mut s = Sponge::shake256();
    s.absorb(b"LC-WOTS-PRF");
    s.absorb(sk_seed);
    s.absorb(pk_seed);
    s.absorb(&addr.to_bytes());
    s.absorb(&chain_idx.to_le_bytes());
    s.squeeze_array::<32>()
}

/// Compresses all 67 chain endpoints into a single 32-byte WOTS+ public key digest.
fn compress_wots_pk(pk_seed: &[u8; 32], addr: &WotsAddress, endpoints: &[[u8; 32]; WOTS_LEN]) -> Hash256 {
    let mut s = Sponge::shake256();
    s.absorb(b"LC-WOTS-PK");
    s.absorb(pk_seed);
    s.absorb(&addr.to_bytes());
    for ep in endpoints {
        s.absorb(ep);
    }
    Hash256(s.squeeze_array::<32>())
}

/// Converts a 32-byte message digest into 64 base-16 digits + 3 checksum digits.
pub fn msg_to_base_w_with_checksum(msg_digest: &[u8; 32]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut csum: u32 = 0;
    for (i, &byte) in msg_digest.iter().enumerate() {
        let hi = (byte >> 4) & 0x0f;
        let lo = byte & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += ((WOTS_W as u32) - 1 - (hi as u32)) + ((WOTS_W as u32) - 1 - (lo as u32));
    }
    // 3 base-16 digits (big-endian)
    digits[WOTS_LEN1] = ((csum >> 8) & 0x0f) as u8;
    digits[WOTS_LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    digits[WOTS_LEN1 + 2] = (csum & 0x0f) as u8;
    digits
}

/// Public commitment to a one-time WOTS+ key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WotsPublicKey {
    pub pk_seed: [u8; 32],
    pub addr: WotsAddress,
    pub root: Hash256,
}

/// WOTS+ one-time signature (67 x 32 = 2,144 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WotsSignature {
    pub chains: Vec<[u8; 32]>,
}

impl WotsSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.chains.len() * 32);
        for c in &self.chains {
            out.extend_from_slice(c);
        }
        out
    }
}

/// Affine (non-Copy, non-Clone) One-Time Signing Key.
/// Calling `sign_once` consumes and zeroizes this key at compile time!
pub struct WotsOneTimeKey {
    sk_seed: [u8; 32],
    pk: WotsPublicKey,
}

impl Drop for WotsOneTimeKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sk_seed);
    }
}

impl WotsOneTimeKey {
    /// Generates a fresh one-time WOTS+ keypair from CSPRNG entropy.
    pub fn generate(rng: &mut ShakeRng, addr: WotsAddress) -> Self {
        let sk_seed = rng.random_array::<32>();
        let pk_seed = rng.random_array::<32>();
        Self::from_seeds(sk_seed, pk_seed, addr)
    }

    /// Deterministically derives a WOTS+ keypair from explicit seeds (also used inside SPHINCS+).
    pub fn from_seeds(sk_seed: [u8; 32], pk_seed: [u8; 32], addr: WotsAddress) -> Self {
        let root = wots_pk_from_seeds(&sk_seed, &pk_seed, &addr);
        Self {
            sk_seed,
            pk: WotsPublicKey {
                pk_seed,
                addr,
                root,
            },
        }
    }

    pub fn public_key(&self) -> WotsPublicKey {
        self.pk
    }

    /// Exports the current UNBURNED one-time seeds for encrypted/local capsule storage.
    pub fn export_seeds(&self) -> ([u8; 32], [u8; 32], WotsAddress) {
        (self.sk_seed, self.pk.pk_seed, self.pk.addr)
    }

    /// Signs a 32-byte digest and **permanently consumes & wipes** this secret key.
    /// Attempting to sign a second message with the same key will fail to compile!
    pub fn sign_once(self, msg_digest: &[u8; 32]) -> WotsSignature {
        wots_sign_raw(&self.sk_seed, &self.pk.pk_seed, &self.pk.addr, msg_digest)
        // `self` is dropped here, invoking volatile zeroization on `sk_seed`.
    }
}

/// Computes the compressed WOTS+ public key root from `(sk_seed, pk_seed, addr)`.
pub fn wots_pk_from_seeds(sk_seed: &[u8; 32], pk_seed: &[u8; 32], addr: &WotsAddress) -> Hash256 {
    let mut endpoints = [[0u8; 32]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        let sk_i = derive_chain_sk(sk_seed, pk_seed, addr, i as u16);
        endpoints[i] = chain_hash(pk_seed, addr, i as u16, 0, (WOTS_W - 1) as u8, sk_i);
    }
    compress_wots_pk(pk_seed, addr, &endpoints)
}

/// Raw deterministic WOTS+ signing (used internally by SPHINCS+ hypertree layers).
pub fn wots_sign_raw(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    addr: &WotsAddress,
    msg_digest: &[u8; 32],
) -> WotsSignature {
    let digits = msg_to_base_w_with_checksum(msg_digest);
    let mut chains = Vec::with_capacity(WOTS_LEN);
    for (i, &d) in digits.iter().enumerate() {
        let sk_i = derive_chain_sk(sk_seed, pk_seed, addr, i as u16);
        chains.push(chain_hash(pk_seed, addr, i as u16, 0, d, sk_i));
    }
    WotsSignature { chains }
}

/// Recovers the implied WOTS+ public key root from `(signature, msg_digest, pk_seed, addr)`.
pub fn wots_pk_from_sig(
    sig: &WotsSignature,
    msg_digest: &[u8; 32],
    pk_seed: &[u8; 32],
    addr: &WotsAddress,
) -> Option<Hash256> {
    if sig.chains.len() != WOTS_LEN {
        return None;
    }
    let digits = msg_to_base_w_with_checksum(msg_digest);
    let mut endpoints = [[0u8; 32]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        let rem = (WOTS_W as u8 - 1) - digits[i];
        endpoints[i] = chain_hash(pk_seed, addr, i as u16, digits[i], rem, sig.chains[i]);
    }
    Some(compress_wots_pk(pk_seed, addr, &endpoints))
}

/// Verifies a WOTS+ signature against a known `WotsPublicKey`.
pub fn wots_verify(pk: &WotsPublicKey, msg_digest: &[u8; 32], sig: &WotsSignature) -> bool {
    wots_pk_from_sig(sig, msg_digest, &pk.pk_seed, &pk.addr)
        .map(|recovered| recovered == pk.root)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wots_sign_verify_and_forgery_rejection() {
        let mut rng = ShakeRng::from_seed(b"wots-test");
        let addr = WotsAddress {
            layer: 0,
            tree: 42,
            keypair: 7,
        };
        let sk = WotsOneTimeKey::generate(&mut rng, addr);
        let pk = sk.public_key();
        let msg = Hash256::domain(b"TEST-MSG", &[b"causal-cell-0"]).0;

        // `sk` is moved and destroyed by `sign_once`!
        let sig = sk.sign_once(&msg);
        assert!(wots_verify(&pk, &msg, &sig));

        // Wrong message must fail
        let mut bad_msg = msg;
        bad_msg[15] ^= 0x01;
        assert!(!wots_verify(&pk, &bad_msg, &sig));

        // Tampered signature chain must fail
        let mut bad_sig = sig.clone();
        bad_sig.chains[10][0] ^= 0x80;
        assert!(!wots_verify(&pk, &msg, &bad_sig));
    }
}
