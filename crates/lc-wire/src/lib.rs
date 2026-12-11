//! Pure-Binary Wire Codec, Zero-Wiping On-Disk Store, and Live TCP OTP+Carter-Wegman P2P Node.
//!
//! ZERO HTTP, ZERO JSON, ZERO TLS, ZERO libp2p, ZERO external dependencies.

pub mod codec;
pub mod p2p;
pub mod store;

#[cfg(test)]
mod chaos;
