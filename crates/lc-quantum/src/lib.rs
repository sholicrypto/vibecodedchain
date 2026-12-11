//! Pillar 2 — Non-Clonability & Secret-Channel Primitives (OTP, Poly1305, Quantum Lab).
//!
//! - Software 1-qubit pure-state & 2-qubit density-matrix simulator (`lab`)
//! - Pluggable `QuantumBellSource` hardware trait + EPR / Eve / Trojan-LHV backends
//! - Device-Independent QKD simulator (CHSH Bell gate + ABGMPS Holevo bound + Cascade EC + Toeplitz PA)
//! - Single-use `OtpTape` + Carter-Wegman MAC over `F_{2^127-1}` and constant-time RFC 8439 Poly1305
//! - Software Wiesner `QuantumNote` banknotes + optimal Bužek-Hillery cloning simulator (`lab`)

pub mod channel;
pub mod diqkd;
pub mod otp;
pub mod poly1305;
pub mod qmoney;
pub mod state;
