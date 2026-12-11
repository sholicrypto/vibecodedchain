//! Pillar 3 — Spacetime & Multi-Party Primitives (IT-MPC Custody & Lab Relativistic Commitments).
//!
//! - BGW / Shamir IT-MPC over OTP + single-use MAC links (0 bits leaked below quorum given true QRNG/OTP)
//! - Relativistic Spacetime Geometry & Kent/Lunghi-Kaniewski Commitments (`|dt| < d / c`, lab only)
//! - Decentralized Quantum Money Vault (lab simulator combining Wiesner notes with BGW IT-MPC)

pub mod mpc;
pub mod qvault;
pub mod relativistic;
