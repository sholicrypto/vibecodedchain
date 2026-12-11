//! Exact Complex-Amplitude Quantum Mechanics Engine (1-qubit pure states & 2-qubit density matrices).
//!
//! Rust's affine move semantics enforce the No-Cloning Theorem at compile time:
//! `Qubit` intentionally does NOT implement `Copy` or `Clone`, and `measure(self, ...)`
//! consumes the physical qubit upon wavefunction collapse.

use core::ops::{Add, Mul, Sub};
use lc_minicrypt::entropy::ShakeRng;

/// Exact complex number `re + i * im` (zero external dependencies).
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct C64 {
    pub re: f64,
    pub im: f64,
}

impl C64 {
    pub const ZERO: Self = Self { re: 0.0, im: 0.0 };
    pub const ONE: Self = Self { re: 1.0, im: 0.0 };

    #[inline]
    pub const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }

    #[inline]
    pub fn conj(self) -> Self {
        Self {
            re: self.re,
            im: -self.im,
        }
    }

    #[inline]
    pub fn norm_sq(self) -> f64 {
        self.re * self.re + self.im * self.im
    }

    #[inline]
    pub fn scale(self, s: f64) -> Self {
        Self {
            re: self.re * s,
            im: self.im * s,
        }
    }
}

impl Add for C64 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::new(self.re + rhs.re, self.im + rhs.im)
    }
}

impl Sub for C64 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self::new(self.re - rhs.re, self.im - rhs.im)
    }
}

impl Mul for C64 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self::new(
            self.re * rhs.re - self.im * rhs.im,
            self.re * rhs.im + self.im * rhs.re,
        )
    }
}

/// Conjugate Wiesner measurement bases: Computational (Z: |0>, |1>) vs Hadamard (X: |+>, |->).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    Z = 0,
    X = 1,
}

/// Physical single-qubit pure state `alpha|0> + beta|1>`.
/// Intentionally NOT `Copy` and NOT `Clone` (No-Cloning Theorem enforced by compiler!).
#[derive(Debug)]
pub struct Qubit {
    alpha: C64,
    beta: C64,
}

impl Qubit {
    /// Prepares a Wiesner conjugate-basis eigenstate:
    /// `(Z, 0) -> |0>`, `(Z, 1) -> |1>`, `(X, 0) -> |+>`, `(X, 1) -> |->`.
    pub fn prepare_wiesner(basis: Basis, bit: u8) -> Self {
        let inv_s2 = core::f64::consts::FRAC_1_SQRT_2;
        match (basis, bit & 1) {
            (Basis::Z, 0) => Self {
                alpha: C64::ONE,
                beta: C64::ZERO,
            },
            (Basis::Z, _) => Self {
                alpha: C64::ZERO,
                beta: C64::ONE,
            },
            (Basis::X, 0) => Self {
                alpha: C64::new(inv_s2, 0.0),
                beta: C64::new(inv_s2, 0.0),
            },
            (Basis::X, _) => Self {
                alpha: C64::new(inv_s2, 0.0),
                beta: C64::new(-inv_s2, 0.0),
            },
        }
    }

    /// Destructively measures this qubit in `basis` using exact Born rule probabilities.
    /// Consumes `self` (wavefunction collapse).
    pub fn measure(self, basis: Basis, rng: &mut ShakeRng) -> u8 {
        let p0 = match basis {
            Basis::Z => self.alpha.norm_sq(),
            Basis::X => {
                let inv_s2 = core::f64::consts::FRAC_1_SQRT_2;
                let amp_plus = (self.alpha + self.beta).scale(inv_s2);
                amp_plus.norm_sq()
            }
        };
        if rng.next_f64() < p0 { 0 } else { 1 }
    }

    /// Probability of observing outcome `bit` when measured in `basis` (diagnostic / exact physics).
    pub(crate) fn outcome_prob(&self, basis: Basis, bit: u8) -> f64 {
        let p0 = match basis {
            Basis::Z => self.alpha.norm_sq(),
            Basis::X => {
                let inv_s2 = core::f64::consts::FRAC_1_SQRT_2;
                (self.alpha + self.beta).scale(inv_s2).norm_sq()
            }
        };
        if (bit & 1) == 0 {
            p0.clamp(0.0, 1.0)
        } else {
            (1.0 - p0).clamp(0.0, 1.0)
        }
    }
}

/// 2x2 Hermitian projector `P_s(theta) = 1/2 (I + s * (cos(theta)*Z + sin(theta)*X))`
/// for outcome `s in {+1, -1}` along Bloch angle `theta` in the XZ plane.
fn single_qubit_projector(theta: f64, outcome: i8) -> [[C64; 2]; 2] {
    let s = outcome as f64;
    let c = theta.cos();
    let sn = theta.sin();
    [
        [
            C64::new(0.5 * (1.0 + s * c), 0.0),
            C64::new(0.5 * s * sn, 0.0),
        ],
        [
            C64::new(0.5 * s * sn, 0.0),
            C64::new(0.5 * (1.0 - s * c), 0.0),
        ],
    ]
}

/// Tensor product of two 2x2 matrices -> 4x4 matrix in computational basis `|00>,|01>,|10>,|11>`.
fn kron2(a: &[[C64; 2]; 2], b: &[[C64; 2]; 2]) -> [[C64; 4]; 4] {
    let mut out = [[C64::ZERO; 4]; 4];
    for i in 0..2 {
        for j in 0..2 {
            for k in 0..2 {
                for l in 0..2 {
                    out[2 * i + k][2 * j + l] = a[i][j] * b[k][l];
                }
            }
        }
    }
    out
}

/// Exact 2-qubit density matrix `rho in C^{4x4}`.
#[derive(Clone, Debug)]
pub struct TwoQubitDensity {
    pub m: [[C64; 4]; 4],
}

impl TwoQubitDensity {
    /// Maximally entangled Bell state `|Phi+> = (|00> + |11>) / sqrt(2)`.
    pub fn bell_phi_plus() -> Self {
        let mut m = [[C64::ZERO; 4]; 4];
        m[0][0] = C64::new(0.5, 0.0);
        m[0][3] = C64::new(0.5, 0.0);
        m[3][0] = C64::new(0.5, 0.0);
        m[3][3] = C64::new(0.5, 0.0);
        Self { m }
    }

    /// Werner noisy entangled state `rho_v = v |Phi+><Phi+| + (1 - v) I/4`.
    pub fn werner(visibility: f64) -> Self {
        let v = visibility.clamp(0.0, 1.0);
        let bell = Self::bell_phi_plus();
        let mut m = [[C64::ZERO; 4]; 4];
        for i in 0..4 {
            for j in 0..4 {
                let id = if i == j { 0.25 } else { 0.0 };
                m[i][j] = bell.m[i][j].scale(v) + C64::new((1.0 - v) * id, 0.0);
            }
        }
        Self { m }
    }

    /// Physical density matrix after an eavesdropper Eve performs an intercept-resend attack
    /// along measurement angle `eve_theta` on `|Phi+>` (destroying entanglement into a separable
    /// mixed state `0.5 * (|+_e><+_e| x |+_e><+_e| + |-_e><-_e| x |-_e><-_e|)`).
    pub fn eve_intercept_resend(eve_theta: f64) -> Self {
        let p_plus = single_qubit_projector(eve_theta, 1);
        let p_minus = single_qubit_projector(eve_theta, -1);
        let k_plus = kron2(&p_plus, &p_plus);
        let k_minus = kron2(&p_minus, &p_minus);
        let mut m = [[C64::ZERO; 4]; 4];
        for i in 0..4 {
            for j in 0..4 {
                m[i][j] = (k_plus[i][j] + k_minus[i][j]).scale(0.5);
            }
        }
        Self { m }
    }

    /// Exact Born-rule joint probability `P(a, b | theta_a, theta_b) = Tr((P_a x P_b) * rho)`.
    pub fn joint_prob(&self, theta_a: f64, a: i8, theta_b: f64, b: i8) -> f64 {
        let pa = single_qubit_projector(theta_a, a);
        let pb = single_qubit_projector(theta_b, b);
        let op = kron2(&pa, &pb);
        let mut tr = 0.0;
        for i in 0..4 {
            for j in 0..4 {
                tr += (op[i][j] * self.m[j][i]).re;
            }
        }
        tr.clamp(0.0, 1.0)
    }

    /// Samples a single Bell-pair measurement `(a, b) in {-1, +1}^2` using exact Born probabilities.
    pub fn sample_measurement(&self, theta_a: f64, theta_b: f64, rng: &mut ShakeRng) -> (i8, i8) {
        let outcomes = [(1i8, 1i8), (1, -1), (-1, 1), (-1, -1)];
        let r = rng.next_f64();
        let mut cdf = 0.0;
        for &(a, b) in &outcomes[..3] {
            cdf += self.joint_prob(theta_a, a, theta_b, b);
            if r < cdf {
                return (a, b);
            }
        }
        (-1, -1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::f64::consts::{FRAC_PI_2, FRAC_PI_4};

    #[test]
    fn bell_phi_plus_achieves_tsirelson_bound_and_eve_collapses_chsh() {
        let ideal = TwoQubitDensity::bell_phi_plus();
        let correlator = |rho: &TwoQubitDensity, ta: f64, tb: f64| -> f64 {
            rho.joint_prob(ta, 1, tb, 1) + rho.joint_prob(ta, -1, tb, -1)
                - rho.joint_prob(ta, 1, tb, -1)
                - rho.joint_prob(ta, -1, tb, 1)
        };
        let s_ideal = correlator(&ideal, 0.0, FRAC_PI_4)
            + correlator(&ideal, 0.0, -FRAC_PI_4)
            + correlator(&ideal, FRAC_PI_2, FRAC_PI_4)
            - correlator(&ideal, FRAC_PI_2, -FRAC_PI_4);
        assert!(
            (s_ideal - 2.0 * 2.0f64.sqrt()).abs() < 1e-12,
            "ideal Bell state must achieve Tsirelson bound 2*sqrt(2), got {s_ideal}"
        );

        let eve = TwoQubitDensity::eve_intercept_resend(0.0);
        let s_eve = correlator(&eve, 0.0, FRAC_PI_4)
            + correlator(&eve, 0.0, -FRAC_PI_4)
            + correlator(&eve, FRAC_PI_2, FRAC_PI_4)
            - correlator(&eve, FRAC_PI_2, -FRAC_PI_4);
        assert!(
            s_eve <= 2.0,
            "Eve intercept-resend must collapse CHSH <= 2.0, got {s_eve}"
        );
    }
}
