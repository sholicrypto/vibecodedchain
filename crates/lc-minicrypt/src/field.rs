//! Goldilocks Prime Field F_p (p = 2^64 - 2^32 + 1) + Radix-2 NTT & Polynomial Arithmetic.
//!
//! Used for:
//! - Pure-Hash ZK-STARK (AIR, Low-Degree Extension, DEEP-ALI, FRI)
//! - BGW Information-Theoretic MPC (Shamir secret sharing & degree reduction)
//! - Relativistic Bit/Hash Commitments over F_p
//!
//! NOTE: No elliptic curves, no pairings, no discrete-log assumptions — F_p is used
//! purely for information-theoretic error-correcting codes (Reed-Solomon / Shamir).

use crate::entropy::EntropySource;
use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// Goldilocks prime: p = 2^64 - 2^32 + 1 = 18446744069414584321.
/// Multiplicative group order: p - 1 = 2^32 * (2^32 - 1).
pub const GOLDILOCKS_MODULUS: u64 = 0xFFFF_FFFF_0000_0001;

/// Multiplicative generator of F_p^*.
pub const GENERATOR: u64 = 7;

/// Primitive 2^32-th root of unity in Goldilocks: 7^((p-1)/2^32) mod p = 7^(2^32 - 1) mod p.
pub const TWO_ADIC_GENERATOR: u64 = 1753635133440165772;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct Fp(pub u64);

impl Fp {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const TWO: Self = Self(2);
    pub const GENERATOR: Self = Self(GENERATOR);

    #[inline]
    pub const fn new(v: u64) -> Self {
        if v >= GOLDILOCKS_MODULUS {
            Self(v - GOLDILOCKS_MODULUS)
        } else {
            Self(v)
        }
    }

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self((v % (GOLDILOCKS_MODULUS as u128)) as u64)
    }

    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub fn to_le_bytes(self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    pub fn from_le_bytes(bytes: [u8; 8]) -> Self {
        Self::new(u64::from_le_bytes(bytes))
    }

    /// Samples a uniformly random element of F_p without modulo bias from any [`EntropySource`].
    pub fn random<E: EntropySource + ?Sized>(rng: &mut E) -> Self {
        loop {
            let v = rng.next_u64();
            if v < GOLDILOCKS_MODULUS {
                return Self(v);
            }
        }
    }

    /// Exponentiation by squaring: self^exp mod p.
    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc *= base;
            }
            base *= base;
            exp >>= 1;
        }
        acc
    }

    /// Multiplicative inverse via Fermat's Little Theorem: a^(p-2) mod p.
    pub fn inv(self) -> Self {
        assert!(self.0 != 0, "division by zero in Goldilocks F_p");
        self.pow(GOLDILOCKS_MODULUS - 2)
    }

    #[inline]
    pub fn square(self) -> Self {
        self * self
    }

    /// Returns a primitive 2^log_n-th root of unity in F_p (for log_n <= 32).
    pub fn two_adic_root(log_n: u32) -> Self {
        assert!(log_n <= 32, "Goldilocks supports 2-adicity up to 2^32");
        let shift = 32 - log_n;
        let mut r = Self(TWO_ADIC_GENERATOR);
        for _ in 0..shift {
            r = r.square();
        }
        r
    }
}

impl fmt::Debug for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fp({})", self.0)
    }
}

impl fmt::Display for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Add for Fp {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        let sum = (self.0 as u128) + (rhs.0 as u128);
        let p = GOLDILOCKS_MODULUS as u128;
        Self(if sum >= p { (sum - p) as u64 } else { sum as u64 })
    }
}

impl AddAssign for Fp {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sub for Fp {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        if self.0 >= rhs.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(GOLDILOCKS_MODULUS - (rhs.0 - self.0))
        }
    }
}

impl SubAssign for Fp {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl Neg for Fp {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(GOLDILOCKS_MODULUS - self.0)
        }
    }
}

impl Mul for Fp {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let prod = (self.0 as u128) * (rhs.0 as u128);
        Self((prod % (GOLDILOCKS_MODULUS as u128)) as u64)
    }
}

impl MulAssign for Fp {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

/// Evaluates polynomial `coeffs[0] + coeffs[1]*x + ...` at `x` using Horner's rule.
pub fn eval_poly(coeffs: &[Fp], x: Fp) -> Fp {
    let mut acc = Fp::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

/// In-place iterative radix-2 Number Theoretic Transform (Cooley-Tukey).
/// `values.len()` must be a power of 2.
pub fn ntt_in_place(values: &mut [Fp], inverse: bool) {
    let n = values.len();
    assert!(n.is_power_of_two(), "NTT length must be power of two");
    if n <= 1 {
        return;
    }
    let log_n = n.trailing_zeros();

    // Bit-reversal permutation
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - log_n);
        if i < j {
            values.swap(i, j);
        }
    }

    let mut omega = Fp::two_adic_root(log_n);
    if inverse {
        omega = omega.inv();
    }

    let mut len = 2;
    while len <= n {
        let step_root = omega.pow((n / len) as u64);
        let half = len / 2;
        for chunk in values.chunks_exact_mut(len) {
            let mut w = Fp::ONE;
            for i in 0..half {
                let u = chunk[i];
                let v = chunk[i + half] * w;
                chunk[i] = u + v;
                chunk[i + half] = u - v;
                w *= step_root;
            }
        }
        len <<= 1;
    }

    if inverse {
        let inv_n = Fp::new(n as u64).inv();
        for v in values.iter_mut() {
            *v *= inv_n;
        }
    }
}

/// Interpolates evaluations over `<omega_N>` into polynomial coefficients.
pub fn interpolate_subgroup(evals: &[Fp]) -> Vec<Fp> {
    let mut coeffs = evals.to_vec();
    ntt_in_place(&mut coeffs, true);
    coeffs
}

/// Evaluates polynomial coefficients on the shifted coset `coset_shift * <omega_M>`
/// where `M = domain_size >= coeffs.len()` is a power of two.
pub fn eval_on_coset(coeffs: &[Fp], domain_size: usize, coset_shift: Fp) -> Vec<Fp> {
    assert!(domain_size.is_power_of_two() && domain_size >= coeffs.len());
    let mut scaled = vec![Fp::ZERO; domain_size];
    let mut shift_pow = Fp::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        scaled[i] = c * shift_pow;
        shift_pow *= coset_shift;
    }
    ntt_in_place(&mut scaled, false);
    scaled
}

/// Evaluates a Lagrange-interpolated polynomial passing through `(xs[i], ys[i])` at point `at`.
pub fn lagrange_eval(xs: &[Fp], ys: &[Fp], at: Fp) -> Fp {
    assert_eq!(xs.len(), ys.len());
    let mut result = Fp::ZERO;
    for i in 0..xs.len() {
        let mut num = Fp::ONE;
        let mut den = Fp::ONE;
        for j in 0..xs.len() {
            if i != j {
                num *= at - xs[j];
                den *= xs[i] - xs[j];
            }
        }
        result += ys[i] * num * den.inv();
    }
    result
}

/// Precomputes Lagrange recombination weights `lambda_i` for evaluating at `x = 0`
/// given distinct support points `xs`.
pub fn lagrange_weights_at_zero(xs: &[Fp]) -> Vec<Fp> {
    let mut weights = Vec::with_capacity(xs.len());
    for i in 0..xs.len() {
        let mut num = Fp::ONE;
        let mut den = Fp::ONE;
        for j in 0..xs.len() {
            if i != j {
                num *= -xs[j];
                den *= xs[i] - xs[j];
            }
        }
        weights.push(num * den.inv());
    }
    weights
}

/// Quadratic extension field `F_{p^2} = F_p[u] / (u^2 - 7)` (~128-bit field size!).
///
/// Since `7` is a primitive multiplicative generator of Goldilocks `F_p^*`, `7^((p-1)/2) == -1`,
/// so `u^2 - 7` is strictly irreducible over Goldilocks `F_p`.
/// Used in our v0.3 DEEP-FRI ZK-STARK to raise OOD/FRI challenge soundness from ~60 bits to ~120+ bits!
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct Fp2 {
    pub c0: Fp,
    pub c1: Fp,
}

impl Fp2 {
    pub const ZERO: Self = Self {
        c0: Fp::ZERO,
        c1: Fp::ZERO,
    };
    pub const ONE: Self = Self {
        c0: Fp::ONE,
        c1: Fp::ZERO,
    };
    pub const TWO: Self = Self {
        c0: Fp::TWO,
        c1: Fp::ZERO,
    };
    /// Irreducible non-residue `W = 7` where `u^2 = 7`.
    pub const NON_RESIDUE: Fp = Fp(7);

    #[inline]
    pub const fn new(c0: Fp, c1: Fp) -> Self {
        Self { c0, c1 }
    }

    #[inline]
    pub const fn from_base(c0: Fp) -> Self {
        Self { c0, c1: Fp::ZERO }
    }

    #[inline]
    pub fn square(self) -> Self {
        self * self
    }

    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc *= base;
            }
            base *= base;
            exp >>= 1;
        }
        acc
    }

    /// Exact inverse in `F_p[u]/(u^2 - 7)`: `(a + b*u)^-1 = (a - b*u) / (a^2 - 7*b^2)`.
    pub fn inv(self) -> Self {
        let norm = self.c0.square() - Self::NON_RESIDUE * self.c1.square();
        let inv_norm = norm.inv();
        Self {
            c0: self.c0 * inv_norm,
            c1: -self.c1 * inv_norm,
        }
    }

    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.c0.to_le_bytes());
        out[8..16].copy_from_slice(&self.c1.to_le_bytes());
        out
    }

    pub fn from_le_bytes(b: [u8; 16]) -> Self {
        Self {
            c0: Fp::from_le_bytes(b[0..8].try_into().unwrap()),
            c1: Fp::from_le_bytes(b[8..16].try_into().unwrap()),
        }
    }
}

impl fmt::Debug for Fp2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fp2({} + {}u)", self.c0.0, self.c1.0)
    }
}

impl Add for Fp2 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 + rhs.c0,
            c1: self.c1 + rhs.c1,
        }
    }
}

impl AddAssign for Fp2 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sub for Fp2 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 - rhs.c0,
            c1: self.c1 - rhs.c1,
        }
    }
}

impl Neg for Fp2 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self {
            c0: -self.c0,
            c1: -self.c1,
        }
    }
}

impl Mul for Fp2 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        // (a0 + a1*u)(b0 + b1*u) = (a0*b0 + 7*a1*b1) + (a0*b1 + a1*b0)*u
        Self {
            c0: self.c0 * rhs.c0 + Self::NON_RESIDUE * self.c1 * rhs.c1,
            c1: self.c0 * rhs.c1 + self.c1 * rhs.c0,
        }
    }
}

impl MulAssign for Fp2 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

/// Evaluates a base-field polynomial `coeffs in F_p[X]` at an extension-field point `z in F_{p^2}`.
pub fn eval_base_poly_at_fp2(coeffs: &[Fp], z: Fp2) -> Fp2 {
    let mut acc = Fp2::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * z + Fp2::from_base(c);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::ShakeRng;

    #[test]
    fn goldilocks_roots_and_inverses() {
        // Verify TWO_ADIC_GENERATOR matches 7^((p-1)/2^32) mod p
        let computed = Fp::GENERATOR.pow((GOLDILOCKS_MODULUS - 1) >> 32);
        assert_eq!(computed.as_u64(), TWO_ADIC_GENERATOR);

        let w32 = Fp::two_adic_root(32);
        assert_eq!(w32.pow(1u64 << 31), -Fp::ONE);
        assert_eq!(w32.pow(1u64 << 32), Fp::ONE);

        let a = Fp::new(12345678901234567);
        assert_eq!(a * a.inv(), Fp::ONE);
    }

    #[test]
    fn ntt_roundtrip_and_coset_eval() {
        let mut rng = ShakeRng::from_seed(b"ntt-test");
        let coeffs: Vec<Fp> = (0..16).map(|_| Fp::random(&mut rng)).collect();

        // Standard NTT roundtrip
        let mut evals = coeffs.clone();
        ntt_in_place(&mut evals, false);
        let recovered = interpolate_subgroup(&evals);
        assert_eq!(coeffs, recovered);

        // Coset LDE matches direct Horner evaluation at every coset point
        let domain_size = 128;
        let shift = Fp::GENERATOR;
        let lde = eval_on_coset(&coeffs, domain_size, shift);
        let omega = Fp::two_adic_root(domain_size.trailing_zeros());
        let mut x = shift;
        for &v in &lde {
            assert_eq!(v, eval_poly(&coeffs, x));
            x *= omega;
        }
    }
}
