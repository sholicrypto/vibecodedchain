//! Shannon-Perfect One-Time Pad (OTP) + Information-Theoretic Carter-Wegman MAC.
//!
//! ZERO TLS, ZERO AES, ZERO ChaCha20, ZERO ECDH, ZERO computational assumptions on the wire!
//!
//! Security guarantees:
//! - Confidentiality: Perfect secrecy by Shannon's theorem (strict single-use XOR pad;
//!   burned bytes are immediately overwritten via volatile zeroization).
//! - Integrity/Authenticity: Carter-Wegman polynomial universal hash MAC over Mersenne prime
//!   F_{2^127 - 1} using fresh, strictly single-use `(r, s)` drawn from the OTP tape.
//!   Forgery probability against an INFINITELY POWERFUL adversary <= blocks / (2^127 - 1).
//! - `OtpTape` intentionally implements NEITHER `Copy` NOR `Clone`!

use lc_minicrypt::entropy::zeroize_bytes;

/// Mersenne prime p = 2^127 - 1.
const P127: u128 = (1u128 << 127) - 1;
/// Fresh OTP bytes burned per frame for Carter-Wegman MAC keys `(r, s)` (16 + 16 = 32 bytes).
pub const CW_KEY_BYTES: usize = 32;

/// Exact modular addition over F_{2^127 - 1}.
#[inline]
fn add_p127(a: u128, b: u128) -> u128 {
    let s = a + b;
    let r = (s & P127) + (s >> 127);
    if r >= P127 { r - P127 } else { r }
}

/// Exact modular multiplication over F_{2^127 - 1} using 64-bit limb split (zero overflow).
#[inline]
fn mul_p127(a: u128, b: u128) -> u128 {
    let a0 = a as u64 as u128;
    let a1 = (a >> 64) as u64 as u128;
    let b0 = b as u64 as u128;
    let b1 = (b >> 64) as u64 as u128;

    let lo = a0 * b0;
    let mid1 = a0 * b1;
    let mid2 = a1 * b0;
    let hi = a1 * b1;

    // 2^128 == 2 (mod 2^127 - 1)
    // Combine lo + (mid1 + mid2) * 2^64 + hi * 2^128 mod (2^127 - 1).
    let mid_sum = mid1 + mid2;
    let mid_lo = (mid_sum & ((1u128 << 63) - 1)) << 64; // fits in 127 bits
    let mid_hi = mid_sum >> 63; // because 2^127 == 1 (mod 2^127 - 1)!

    let hi_red = (hi & P127) + (hi >> 127);
    let hi_times_2 = add_p127(hi_red, hi_red); // hi * 2^128 == 2 * hi (mod 2^127 - 1)

    let lo_red = (lo & P127) + (lo >> 127);
    let acc = add_p127(lo_red, mid_lo);
    let acc = add_p127(acc, mid_hi);
    add_p127(acc, hi_times_2)
}

/// Computes the Carter-Wegman universal MAC over `(seq || ciphertext_len || ciphertext)`:
/// `tag = (s + sum_{i=1..k} block_i * r^i) mod (2^127 - 1)`.
pub fn carter_wegman_mac(key_bytes: &[u8; CW_KEY_BYTES], seq: u64, ciphertext: &[u8]) -> [u8; 16] {
    let r = u128::from_le_bytes(key_bytes[0..16].try_into().unwrap()) & P127;
    let s = u128::from_le_bytes(key_bytes[16..32].try_into().unwrap()) & P127;

    // Horner evaluation over 15-byte (120-bit) message blocks (strictly < 2^127 - 1, padded with 0x01)
    let mut header = [0u8; 16];
    header[0..8].copy_from_slice(&seq.to_le_bytes());
    header[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());

    let mut acc = 0u128;
    // Absorb header block (120-bit chunks)
    let h_val = (u128::from_le_bytes(header) & ((1u128 << 120) - 1)) | (1u128 << 120);
    acc = mul_p127(add_p127(acc, h_val), r);

    for chunk in ciphertext.chunks(15) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 0x01; // unambiguous padding sentinel
        let val = u128::from_le_bytes(blk) & P127;
        acc = mul_p127(add_p127(acc, val), r);
    }

    let tag = add_p127(acc, s);
    tag.to_le_bytes()
}

/// Wire frame transmitted over raw untrusted networks (UDP/TCP/fiber) with Shannon secrecy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtpFrame {
    pub seq: u64,
    pub tape_offset: usize,
    pub ciphertext: Vec<u8>,
    pub cw_tag: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OtpError {
    TapeExhausted { needed: usize, remaining: usize },
    OffsetMismatch { expected: usize, got: usize },
    SequenceMismatch { expected: u64, got: u64 },
    MacForgeryDetected,
    /// Circuit-breaker tripped after too many forged probes on this link.
    CircuitBreakerTripped,
    /// Direction mismatch (e.g. TX pad accidentally used on RX side).
    DirectionMismatch,
    /// Two-time pad detected: TX and RX pads share the same `pair_id` (same underlying entropy!).
    SamePairIdTwoTimePad,
    /// Underlying storage read/write/fsync failed (fail-closed: never emit frame without durable cursor!).
    IoFailure,
}

const MAX_CONSECUTIVE_MAC_FAILURES: u32 = 8;

/// Strict single-use One-Time Pad key tape with MAC-Before-Burn DoS protection.
/// Intentionally NOT `Copy` and NOT `Clone`! Every consumed byte is immediately wiped.
pub struct OtpTape {
    bytes: Vec<u8>,
    cursor: usize,
    seq: u64,
    consecutive_failures: u32,
}

impl core::fmt::Debug for OtpTape {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtpTape")
            .field("remaining_bytes", &self.remaining_bytes())
            .field("burned_bytes", &self.burned_bytes())
            .field("seq", &self.seq)
            .field("key_material", &"<REDACTED>")
            .finish()
    }
}

impl Drop for OtpTape {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl OtpTape {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            cursor: 0,
            seq: 0,
            consecutive_failures: 0,
        }
    }

    pub fn remaining_bytes(&self) -> usize {
        self.bytes.len().saturating_sub(self.cursor)
    }

    pub fn burned_bytes(&self) -> usize {
        self.cursor
    }

    /// Appends newly extracted DI-QKD entropy onto this tape.
    pub fn replenish(&mut self, mut fresh: OtpTape) {
        self.bytes.extend_from_slice(&fresh.bytes[fresh.cursor..]);
        zeroize_bytes(&mut fresh.bytes);
    }

    /// Consumes `len` key bytes, copies them out, and IMMEDIATELY zeroizes the burned region.
    fn burn_slice(&mut self, len: usize) -> Result<Vec<u8>, OtpError> {
        let rem = self.remaining_bytes();
        if len > rem {
            return Err(OtpError::TapeExhausted {
                needed: len,
                remaining: rem,
            });
        }
        let start = self.cursor;
        let end = start + len;
        let out = self.bytes[start..end].to_vec();
        zeroize_bytes(&mut self.bytes[start..end]);
        self.cursor = end;
        Ok(out)
    }

    /// Encrypts `plaintext` with a burned OTP pad and attaches a single-use Carter-Wegman MAC.
    /// Layout: FIRST 32 bytes = Carter-Wegman MAC key (enables fixed-offset MAC-before-burn),
    /// NEXT `plaintext.len()` bytes = XOR pad.
    pub fn encrypt_and_auth(&mut self, plaintext: &[u8]) -> Result<OtpFrame, OtpError> {
        let needed = CW_KEY_BYTES + plaintext.len();
        if needed > self.remaining_bytes() {
            return Err(OtpError::TapeExhausted {
                needed,
                remaining: self.remaining_bytes(),
            });
        }
        let tape_offset = self.cursor;
        let seq = self.seq;
        self.seq += 1;

        let mut cw_key_vec = self.burn_slice(CW_KEY_BYTES)?;
        let mut pad = self.burn_slice(plaintext.len())?;
        let mut cw_key: [u8; CW_KEY_BYTES] = cw_key_vec.as_slice().try_into().unwrap();

        let ciphertext: Vec<u8> = plaintext
            .iter()
            .zip(pad.iter())
            .map(|(&p, &k)| p ^ k)
            .collect();
        let cw_tag = carter_wegman_mac(&cw_key, seq, &ciphertext);

        zeroize_bytes(&mut pad);
        zeroize_bytes(&mut cw_key_vec);
        zeroize_bytes(&mut cw_key);

        Ok(OtpFrame {
            seq,
            tape_offset,
            ciphertext,
            cw_tag,
        })
    }

    /// v0.3 MAC-Before-Burn: peeks the 32-byte Carter-Wegman key read-only FIRST and verifies
    /// the MAC BEFORE advancing `seq`/`cursor` or burning a single byte!
    /// Prevents unauthenticated 1-packet OTP-drain DoS attacks.
    pub fn decrypt_and_verify(&mut self, frame: &OtpFrame) -> Result<Vec<u8>, OtpError> {
        if self.consecutive_failures >= MAX_CONSECUTIVE_MAC_FAILURES {
            return Err(OtpError::CircuitBreakerTripped);
        }
        if frame.seq != self.seq {
            return Err(OtpError::SequenceMismatch {
                expected: self.seq,
                got: frame.seq,
            });
        }
        if frame.tape_offset != self.cursor {
            return Err(OtpError::OffsetMismatch {
                expected: self.cursor,
                got: frame.tape_offset,
            });
        }
        let needed = CW_KEY_BYTES + frame.ciphertext.len();
        if needed > self.remaining_bytes() {
            return Err(OtpError::TapeExhausted {
                needed,
                remaining: self.remaining_bytes(),
            });
        }

        // 1. Read-only peek of the 32-byte Carter-Wegman key at `self.cursor` (NO burn yet!).
        let mut cw_key = [0u8; CW_KEY_BYTES];
        cw_key.copy_from_slice(&self.bytes[self.cursor..self.cursor + CW_KEY_BYTES]);
        let expected_tag = carter_wegman_mac(&cw_key, frame.seq, &frame.ciphertext);
        zeroize_bytes(&mut cw_key);

        // Constant-time tag comparison
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= expected_tag[i] ^ frame.cw_tag[i];
        }
        if diff != 0 {
            self.consecutive_failures += 1;
            return Err(OtpError::MacForgeryDetected);
        }

        // 2. MAC VALID! Reset failure counter, now burn CW key + XOR pad and decrypt.
        self.consecutive_failures = 0;
        self.seq += 1;
        let mut burned_cw = self.burn_slice(CW_KEY_BYTES)?;
        zeroize_bytes(&mut burned_cw);
        let mut pad = self.burn_slice(frame.ciphertext.len())?;

        let plaintext: Vec<u8> = frame
            .ciphertext
            .iter()
            .zip(pad.iter())
            .map(|(&c, &k)| c ^ k)
            .collect();
        zeroize_bytes(&mut pad);

        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lc_minicrypt::entropy::ShakeRng;

    #[test]
    fn otp_encrypt_decrypt_burns_pad_and_catches_bitflip_forgery() {
        let mut rng = ShakeRng::from_seed(b"otp-test");
        let mut key = vec![0u8; 512];
        rng.fill_bytes(&mut key);

        let mut alice = OtpTape::new(key.clone());
        let mut bob = OtpTape::new(key);

        let f1 = alice.encrypt_and_auth(b"secret BGW share #1").unwrap();
        let p1 = bob.decrypt_and_verify(&f1).unwrap();
        assert_eq!(p1, b"secret BGW share #1");
        assert_eq!(alice.burned_bytes(), 19 + CW_KEY_BYTES);

        // Active attacker flips 1 bit in ciphertext -> Carter-Wegman MAC MUST detect!
        let mut f2 = alice.encrypt_and_auth(b"secret BGW share #2").unwrap();
        f2.ciphertext[3] ^= 0x01;
        assert_eq!(bob.decrypt_and_verify(&f2), Err(OtpError::MacForgeryDetected));
    }
}
