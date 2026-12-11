//! Pillar 1 — Minicrypt Primitives (No Algebraic Hardness Assumptions).
//!
//! Pure-Rust, zero-dependency implementations of FIPS 202 (`Keccak-f[1600]` / `SHA3` / `SHAKE256`),
//! NIST FIPS 205 (`SLH-DSA-SHAKE-128f`), FIPS 205 WOTS+/XMSS account trees, and a standalone
//! blinded `F_{p^2}` DEEP-FRI STARK lab primitive over Goldilocks `F_p`.
//!
//! Contains strictly non-algebraic cryptographic primitives built 100% from scratch:
//! - NIST FIPS 202 `Keccak-f[1600]` / `SHA3-256` / `SHA3-512` / `SHAKE256`
//! - Goldilocks prime field F_p + Radix-2 NTT (information-theoretic Reed-Solomon coding)
//! - Domain-separated SHAKE256 Merkle Trees
//! - Affine move-only WOTS+ One-Time Hash-Ratchet Signatures
//! - Stateless SPHINCS+ (FORS + WOTS+ + XMSS Hypertree)
//! - Pure-Hash DEEP-FRI ZK-STARK (zero curves, zero pairings, zero trusted setup)

pub mod entropy;
pub mod field;
pub mod keccak;
pub mod merkle;
pub mod slh_dsa;
pub mod sphincs;
pub mod stark;
pub mod wots;
