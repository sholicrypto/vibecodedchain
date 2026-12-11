//! Pillar 1 — Minicrypt Primitives (No Algebraic Hardness Assumptions).
//!
//! Pure-Rust, zero-dependency implementations of:
//! - NIST FIPS 202 (`Keccak-f[1600]` / `SHA3-256` / `SHA3-512` / `SHAKE256`)
//! - NIST FIPS 205 (`SLH-DSA-SHAKE-128f`) + randomized FIPS 205 WOTS+/XMSS account trees
//! - Goldilocks prime field `F_p` / `F_{p^2}` + Radix-2 NTT
//! - Domain-separated `SHAKE256` Merkle trees
//! - Standalone lab `F_{p^2}` DEEP-FRI STARK IOP over Goldilocks `F_p`

pub mod entropy;
pub mod field;
pub mod keccak;
pub mod merkle;
pub mod slh_dsa;
pub mod stark;
