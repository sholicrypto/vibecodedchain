//! From-scratch NIST FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, and SHAKE256.
//!
//! Pure Minicrypt primitive: unstructured sponge permutation with zero algebraic
//! trapdoors, zero elliptic curves, zero lattice assumptions, and 512-bit post-Grover
//! digest support toward Landauer limits.

use core::fmt;

/// Keccak-f[1600] round constants (24 rounds).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets for the rho step, indexed by lane `x + 5*y`.
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

/// Pi permutation destination lane index: `b[PI[i]] = rotl(a[i], RHO[i])`.
const PI: [usize; 25] = [
    0, 10, 20, 5, 15,
    16, 1, 11, 21, 6,
    7, 17, 2, 12, 22,
    23, 8, 18, 3, 13,
    14, 24, 9, 19, 4,
];

/// In-place Keccak-f[1600] 24-round permutation.
#[inline]
pub fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // Rho + Pi
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[PI[i]] = state[i].rotate_left(RHO[i]);
        }

        // Chi
        for y in 0..5 {
            let row = 5 * y;
            for x in 0..5 {
                state[row + x] = b[row + x] ^ ((!b[row + ((x + 1) % 5)]) & b[row + ((x + 2) % 5)]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}

/// Generic Keccak sponge state supporting arbitrary rate & domain suffix.
#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    finalized: bool,
    domain_pad: u8,
}

impl Sponge {
    /// Creates a new SHAKE256 sponge (rate = 136 bytes = 1088 bits, capacity = 512 bits).
    pub fn shake256() -> Self {
        Self {
            state: [0u64; 25],
            rate: 136,
            pos: 0,
            finalized: false,
            domain_pad: 0x1F,
        }
    }

    /// Creates a new SHA3-256 sponge (rate = 136 bytes, capacity = 512 bits).
    pub fn sha3_256() -> Self {
        Self {
            state: [0u64; 25],
            rate: 136,
            pos: 0,
            finalized: false,
            domain_pad: 0x06,
        }
    }

    /// Creates a new SHA3-512 sponge (rate = 72 bytes, capacity = 1024 bits — Landauer-grade).
    pub fn sha3_512() -> Self {
        Self {
            state: [0u64; 25],
            rate: 72,
            pos: 0,
            finalized: false,
            domain_pad: 0x06,
        }
    }

    /// Absorbs bytes into the sponge. Panics if called after squeezing has started.
    pub fn absorb(&mut self, mut input: &[u8]) {
        assert!(!self.finalized, "cannot absorb after sponge finalization");
        while !input.is_empty() {
            let take = (self.rate - self.pos).min(input.len());
            for i in 0..take {
                let idx = self.pos + i;
                let lane = idx / 8;
                let shift = (idx % 8) * 8;
                self.state[lane] ^= (input[i] as u64) << shift;
            }
            self.pos += take;
            input = &input[take..];
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// Absorbs a length-prefixed slice to guarantee unambiguous domain separation.
    pub fn absorb_len_prefixed(&mut self, data: &[u8]) {
        self.absorb(&(data.len() as u64).to_le_bytes());
        self.absorb(data);
    }

    fn pad_and_permute(&mut self) {
        if self.finalized {
            return;
        }
        let lane = self.pos / 8;
        let shift = (self.pos % 8) * 8;
        self.state[lane] ^= (self.domain_pad as u64) << shift;

        let last = self.rate - 1;
        let last_lane = last / 8;
        let last_shift = (last % 8) * 8;
        self.state[last_lane] ^= 0x80u64 << last_shift;

        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.finalized = true;
    }

    /// Squeezes arbitrary bytes from the finalized sponge (XOF).
    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        self.pad_and_permute();
        while !out.is_empty() {
            let take = (self.rate - self.pos).min(out.len());
            for i in 0..take {
                let idx = self.pos + i;
                let lane = idx / 8;
                let shift = (idx % 8) * 8;
                out[i] = (self.state[lane] >> shift) as u8;
            }
            self.pos += take;
            out = &mut out[take..];
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    pub fn squeeze_array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.squeeze(&mut out);
        out
    }
}

/// Computes SHA3-256 (32 bytes).
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut s = Sponge::sha3_256();
    s.absorb(data);
    s.squeeze_array::<32>()
}

/// Computes SHA3-512 (64 bytes, 1024-bit sponge capacity).
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut s = Sponge::sha3_512();
    s.absorb(data);
    s.squeeze_array::<64>()
}

/// Computes SHAKE256 into `out`.
pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut s = Sponge::shake256();
    s.absorb(data);
    s.squeeze(out);
}

/// 256-bit Minicrypt digest (used inside compact SPHINCS+ / FRI leaves).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn domain(tag: &[u8], parts: &[&[u8]]) -> Self {
        let mut s = Sponge::shake256();
        s.absorb_len_prefixed(tag);
        for p in parts {
            s.absorb_len_prefixed(p);
        }
        Self(s.squeeze_array::<32>())
    }

    pub fn to_hex(&self) -> String {
        bytes_to_hex(&self.0)
    }

    pub fn short_hex(&self) -> String {
        bytes_to_hex(&self.0[..6])
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "H256({}..)", self.short_hex())
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 512-bit post-Grover Minicrypt digest (256-bit quantum security margin).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash512(pub [u8; 64]);

impl Default for Hash512 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Hash512 {
    pub const ZERO: Self = Self([0u8; 64]);

    pub fn domain(tag: &[u8], parts: &[&[u8]]) -> Self {
        let mut s = Sponge::sha3_512();
        s.absorb_len_prefixed(tag);
        for p in parts {
            s.absorb_len_prefixed(p);
        }
        Self(s.squeeze_array::<64>())
    }

    pub fn to_hex(&self) -> String {
        bytes_to_hex(&self.0)
    }

    pub fn short_hex(&self) -> String {
        bytes_to_hex(&self.0[..8])
    }
}

impl fmt::Debug for Hash512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "H512({}..)", self.short_hex())
    }
}

impl fmt::Display for Hash512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Pure-Minicrypt Fiat-Shamir Transcript powered exclusively by SHAKE256.
/// Zero algebraic hash functions (no Poseidon, no Rescue).
#[derive(Clone)]
pub struct Transcript {
    state: Hash512,
    counter: u64,
}

impl Transcript {
    pub fn new(protocol_label: &[u8]) -> Self {
        Self {
            state: Hash512::domain(b"LIGHTCONE-FS-INIT", &[protocol_label]),
            counter: 0,
        }
    }

    pub fn absorb_bytes(&mut self, label: &[u8], data: &[u8]) {
        self.state = Hash512::domain(b"LIGHTCONE-FS-ABSORB", &[&self.state.0, label, data]);
        self.counter = 0;
    }

    pub fn absorb_u64(&mut self, label: &[u8], v: u64) {
        self.absorb_bytes(label, &v.to_le_bytes());
    }

    pub fn challenge_bytes<const N: usize>(&mut self, label: &[u8]) -> [u8; N] {
        let mut s = Sponge::shake256();
        s.absorb_len_prefixed(b"LIGHTCONE-FS-CHALLENGE");
        s.absorb_len_prefixed(&self.state.0);
        s.absorb_len_prefixed(label);
        s.absorb(&self.counter.to_le_bytes());
        self.counter += 1;
        // Ratchet state forward so challenges never alias
        let next_state = s.squeeze_array::<64>();
        let out = s.squeeze_array::<N>();
        self.state = Hash512(next_state);
        out
    }

    pub fn challenge_u64(&mut self, label: &[u8]) -> u64 {
        u64::from_le_bytes(self.challenge_bytes::<8>(label))
    }
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_fips202_sha3_256_vectors() {
        assert_eq!(
            bytes_to_hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            bytes_to_hex(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    #[test]
    fn nist_fips202_sha3_512_vectors() {
        assert_eq!(
            bytes_to_hex(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            bytes_to_hex(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    #[test]
    fn nist_fips202_shake256_vectors() {
        let mut out = [0u8; 32];
        shake256(b"", &mut out);
        assert_eq!(
            bytes_to_hex(&out),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
        shake256(b"abc", &mut out);
        assert_eq!(
            bytes_to_hex(&out),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }

    #[test]
    fn multi_block_shake256_matches_chunked_absorb() {
        let payload: Vec<u8> = (0..1000).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        let mut whole = [0u8; 96];
        shake256(&payload, &mut whole);

        let mut s = Sponge::shake256();
        for chunk in payload.chunks(19) {
            s.absorb(chunk);
        }
        let mut chunked = [0u8; 96];
        s.squeeze(&mut chunked[..33]);
        s.squeeze(&mut chunked[33..]);
        assert_eq!(whole, chunked);
    }

    #[test]
    fn nist_fips202_long_message_vectors() {
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            bytes_to_hex(&sha3_256(&million_a)),
            "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1"
        );
        assert_eq!(
            bytes_to_hex(&sha3_512(&million_a)),
            "3c3a876da14034ab60627c077bb98f7e120a2a5370212dffb3385a18d4f38859\
             ed311d0a9d5141ce9cc5c66ee689b266a8aa18ace8282a0e0db596c90b0a7b87"
        );
        let mut shake_1m = [0u8; 64];
        shake256(&million_a, &mut shake_1m);
        assert_eq!(
            bytes_to_hex(&shake_1m),
            "3578a7a4ca9137569cdf76ed617d31bb994fca9c1bbf8b184013de8234dfd13a\
             3fd124d4df76c0a539ee7dd2f6e1ec346124c815d9410e145eb561bcd97b18ab"
        );

        let m4096: Vec<u8> = (0..4096).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        assert_eq!(
            bytes_to_hex(&sha3_256(&m4096)),
            "5f88784df41974bc3d3706dd885daaed38f2091a682cfc63b48e969b91ca5618"
        );
        assert_eq!(
            bytes_to_hex(&sha3_512(&m4096)),
            "b6fe20e8dca914baedac01100a87b9a7a42044c0ba89abf4ac3d54dc4a8579b6\
             4e5d26dc2629c643e858d45ba79493352e3d150c65ed7e6c48dfbacf0de1c290"
        );
        let mut shake_4k = [0u8; 128];
        shake256(&m4096, &mut shake_4k);
        assert_eq!(
            bytes_to_hex(&shake_4k),
            "a5a1415875b2787b04b11d56939d6edca244e9eb3872ac889daf89b711fe7a87\
             699c53425cd3394823db0529e649b986c3ec3f12c75dc7e45fb59504b1c28113f\
             8ad39d09a8b1d9bdb09ff7b16b2e46e13173cf7f5b6631730e22377743c4a1dd\
             4fc0481ef78890cd2d1d92a87df29cfc9df19808124734871dc1b145abf8639"
        );
    }
}
