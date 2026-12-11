//! Constant-Time RFC 8439 Poly1305 One-Time Authenticator (26-bit limb arithmetic).
//!
//! Pure universal polynomial MAC over `p = 2^130 - 5` using strictly single-use 32-byte keys
//! `(r, s)` drawn from OTP material:
//! - Zero external dependencies, zero lookup tables, zero secret-dependent branches.
//! - Tag output is uniformly distributed over all 128 bits (`[0, 2^128 - 1]`) — no MSB bias.
//! - Verified against official RFC 8439 Section 2.5.2 test vectors.

/// Returns `true` if the RFC 8439 clamped `r` component of `key[0..16]` is identically zero.
/// Per audit guidance, Dark Plane slots with `clamped_r == 0` are skipped by both sides.
pub fn poly1305_clamped_r_is_zero(key: &[u8; 32]) -> bool {
    let mut r = [0u8; 16];
    r.copy_from_slice(&key[0..16]);
    r[3] &= 15;
    r[7] &= 15;
    r[11] &= 15;
    r[15] &= 15;
    r[4] &= 252;
    r[8] &= 252;
    r[12] &= 252;
    let mut acc = 0u8;
    for b in r {
        acc |= b;
    }
    acc == 0
}

#[inline]
fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[0..4].try_into().unwrap())
}

/// Computes the 16-byte RFC 8439 Poly1305 tag for `msg` under single-use 32-byte `key`.
pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    // Clamp `r` into five 26-bit limbs (Donna / RFC 8439 constant-time representation)
    let t0 = le_u32(&key[0..4]);
    let t1 = le_u32(&key[4..8]);
    let t2 = le_u32(&key[8..12]);
    let t3 = le_u32(&key[12..16]);

    let r0 = (t0 & 0x03ff_ffff) as u64;
    let r1 = (((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03) as u64;
    let r2 = (((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff) as u64;
    let r3 = (((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff) as u64;
    let r4 = ((t3 >> 8) & 0x000f_ffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0: u64 = 0;
    let mut h1: u64 = 0;
    let mut h2: u64 = 0;
    let mut h3: u64 = 0;
    let mut h4: u64 = 0;

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 17];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 0x01; // append 1 bit above the final byte of the block

        let b0 = le_u32(&blk[0..4]) as u64;
        let b1 = le_u32(&blk[4..8]) as u64;
        let b2 = le_u32(&blk[8..12]) as u64;
        let b3 = le_u32(&blk[12..16]) as u64;
        let hibit = (blk[16] as u64) << 24;

        h0 += b0 & 0x03ff_ffff;
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff;
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff;
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff;
        h4 += (b3 >> 8) | hibit;

        // h *= r (mod 2^130 - 5) using 128-bit intermediate products (zero overflow)
        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let mut d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let mut d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let mut d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let mut d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        // Partial carry propagation
        let mut c: u128;
        c = d0 >> 26;
        h0 = (d0 as u64) & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        h1 = (d1 as u64) & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        h2 = (d2 as u64) & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        h3 = (d3 as u64) & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        h4 = (d4 as u64) & 0x03ff_ffff;
        h0 += (c as u64) * 5;
        let c0 = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c0;
    }

    // Full carry chain
    let mut c: u64;
    c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    // Constant-time conditional subtraction of p = 2^130 - 5: compute g = h + 5 - 2^130
    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    // If h < p then g4 has bit 63 set (underflowed); mask = 0xffff.. when h < p, else 0
    let mask = (g4 >> 63).wrapping_sub(1); // 0xffff.. if h >= p, 0 if h < p
    let inv_mask = !mask;
    h0 = (h0 & inv_mask) | (g0 & mask);
    h1 = (h1 & inv_mask) | (g1 & mask);
    h2 = (h2 & inv_mask) | (g2 & mask);
    h3 = (h3 & inv_mask) | (g3 & mask);
    h4 = (h4 & inv_mask) | (g4 & mask);

    // Reassemble lower 128 bits: h = h0 + h1*2^26 + h2*2^52 + h3*2^78 + h4*2^104
    let f0 = ((h0) | (h1 << 26)) as u32;
    let f1 = ((h1 >> 6) | (h2 << 20)) as u32;
    let f2 = ((h2 >> 12) | (h3 << 14)) as u32;
    let f3 = ((h3 >> 18) | (h4 << 8)) as u32;

    let mut acc: u64 = (f0 as u64) + (le_u32(&key[16..20]) as u64);
    let out0 = acc as u32;
    acc = (acc >> 32) + (f1 as u64) + (le_u32(&key[20..24]) as u64);
    let out1 = acc as u32;
    acc = (acc >> 32) + (f2 as u64) + (le_u32(&key[24..28]) as u64);
    let out2 = acc as u32;
    acc = (acc >> 32) + (f3 as u64) + (le_u32(&key[28..32]) as u64);
    let out3 = acc as u32;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&out0.to_le_bytes());
    tag[4..8].copy_from_slice(&out1.to_le_bytes());
    tag[8..12].copy_from_slice(&out2.to_le_bytes());
    tag[12..16].copy_from_slice(&out3.to_le_bytes());
    tag
}

/// Constant-time 16-byte tag equality check.
#[inline]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official RFC 8439 Section 2.5.2 Poly1305 Test Vector.
    #[test]
    fn rfc8439_section_2_5_2_poly1305_vector() {
        let key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let msg = b"Cryptographic Forum Research Group";
        let expected: [u8; 16] = [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ];
        let tag = poly1305_mac(&key, msg);
        assert_eq!(tag, expected);
        assert!(!poly1305_clamped_r_is_zero(&key));
        assert!(poly1305_clamped_r_is_zero(&[0u8; 32]));
    }

    /// Additional RFC 8439 Appendix A.3 Test Vector #1 (empty/short/boundary inputs).
    #[test]
    fn rfc8439_poly1305_detects_single_bit_flip_and_matches_a3_vector() {
        let key: [u8; 32] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x36, 0xe5, 0xf6, 0xb5, 0xc5, 0xe0, 0x60, 0x70, 0xf0, 0xef, 0xca, 0x96,
            0x22, 0x7a, 0x86, 0x3e,
        ];
        // When r == 0, Poly1305(msg) == s for any msg!
        let tag = poly1305_mac(&key, b"Any submission to the IETF");
        assert_eq!(tag, key[16..32]);
        assert!(poly1305_clamped_r_is_zero(&key));

        // Non-zero key flips tag on any 1-bit change in 248-byte fixed Dark Plane MAC input
        let mut key2 = [0x5Au8; 32];
        key2[0] = 0x11;
        let mut data = [0x33u8; 248];
        let t1 = poly1305_mac(&key2, &data);
        data[247] ^= 0x01;
        let t2 = poly1305_mac(&key2, &data);
        assert!(!ct_eq_16(&t1, &t2));
    }
}
