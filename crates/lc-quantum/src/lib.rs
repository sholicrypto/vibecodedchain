//! Pillar 2 — Physics of Non-Clonability (Secret Channels & Unclonable Assets).
//!
//! - Exact 1-qubit pure-state & 2-qubit density-matrix quantum physics engine
//! - Pluggable `QuantumBellSource` hardware trait + EPR / Eve / Trojan-LHV backends
//! - Device-Independent QKD (CHSH Bell inequality gate + ABGMPS Holevo bound + Cascade EC + Toeplitz PA)
//! - Shannon-perfect single-use `OtpTape` + Information-Theoretic Carter-Wegman MAC over F_{2^127-1}
//! - Unclonable Wiesner `QuantumNote` banknotes + optimal Bužek-Hillery cloning attack simulator

pub mod channel;
pub mod diqkd;
pub mod otp;
pub mod qmoney;
pub mod state;
