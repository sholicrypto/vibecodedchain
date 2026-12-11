//! Fail-Closed OS CSPRNG + SHAKE256 DRBG + volatile memory zeroization (zero external crates).
//!
//! v0.3 Security Hardening:
//! - `fill_raw_os_entropy` is strictly FAIL-CLOSED: it NEVER silently degrades to timestamps!
//! - Physical `.vcpad` OTP pads MUST use `fill_raw_os_entropy` directly (zero PRG stretching).

use crate::keccak::Sponge;
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};
use std::fs::File;
use std::io::{self, Read};

/// Overwrites `buf` with zeros using volatile writes so the compiler cannot elide wiping.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Fills `dest` directly from OS cryptographic entropy (`/dev/urandom`) — STRICTLY FAIL-CLOSED!
/// Never falls back to weak timestamps or pointer addresses.
pub fn fill_raw_os_entropy(dest: &mut [u8]) -> io::Result<()> {
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(dest)?;
    Ok(())
}

/// Convenience fail-closed wrapper for internal cryptographic keygen.
pub fn fill_os_entropy(dest: &mut [u8]) {
    fill_raw_os_entropy(dest).expect("FATAL: OS CSPRNG (/dev/urandom) unavailable — failing closed");
}

/// Pluggable entropy source for MPC secret sharing, blinding, and key generation.
///
/// - [`OsEntropy`] reads directly from fail-closed `/dev/urandom` (computational OS CSPRNG on
///   commodity PCs; zero user-space PRG stretching).
/// - Hardware QRNG / DI-QKD devices can implement this trait directly for information-theoretic
///   randomness.
/// - [`ShakeRng`] implements this trait for deterministic tests and reproducible labs.
pub trait EntropySource {
    fn fill_bytes(&mut self, dest: &mut [u8]);

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
}

/// Direct fail-closed OS entropy source (`/dev/urandom`, no user-space DRBG bottleneck).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl EntropySource for OsEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        fill_os_entropy(dest);
    }
}

impl EntropySource for ShakeRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        ShakeRng::fill_bytes(self, dest);
    }
}

/// Sponge-based cryptographic DRBG (SHAKE256-backed) for Minicrypt / simulations / blinding.
/// DO NOT use this to stretch One-Time Pads — use `fill_raw_os_entropy` for `.vcpad` files!
#[derive(Clone)]
pub struct ShakeRng {
    seed: [u8; 64],
    counter: u64,
}

impl Drop for ShakeRng {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

impl ShakeRng {
    /// Seeds a fresh CSPRNG from 512 bits of fail-closed OS entropy.
    pub fn from_os() -> Self {
        let mut seed = [0u8; 64];
        fill_os_entropy(&mut seed);
        Self { seed, counter: 0 }
    }

    /// Deterministic CSPRNG from an explicit domain seed (for tests & reproducible physics labs ONLY).
    pub fn from_seed(seed_bytes: &[u8]) -> Self {
        let mut s = Sponge::shake256();
        s.absorb_len_prefixed(b"LIGHTCONE-RNG-SEED");
        s.absorb_len_prefixed(seed_bytes);
        let seed = s.squeeze_array::<64>();
        Self { seed, counter: 0 }
    }

    /// Fills `out` with fresh random bytes and ratchets the internal seed (forward secrecy).
    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut s = Sponge::shake256();
        s.absorb(b"LIGHTCONE-RNG-STEP");
        s.absorb(&self.seed);
        s.absorb(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        let next_seed = s.squeeze_array::<64>();
        s.squeeze(out);
        self.seed = next_seed;
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    pub fn next_u128(&mut self) -> u128 {
        let mut b = [0u8; 16];
        self.fill_bytes(&mut b);
        u128::from_le_bytes(b)
    }

    /// Uniform f64 in `[0.0, 1.0)` using 53 bits of precision.
    pub fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Uniform index in `0..bound` without modulo bias.
    pub fn next_usize(&mut self, bound: usize) -> usize {
        assert!(bound > 0);
        let b = bound as u64;
        let zone = u64::MAX - (u64::MAX % b);
        loop {
            let v = self.next_u64();
            if v < zone {
                return (v % b) as usize;
            }
        }
    }

    pub fn random_array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.fill_bytes(&mut a);
        a
    }
}
