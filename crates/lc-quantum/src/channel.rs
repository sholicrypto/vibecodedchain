//! Pluggable Quantum Hardware Interface (`QuantumBellSource`) + Exact EPR Physics Backends.
//!
//! Allows LIGHTCONE to run today on an exact density-matrix Bell-pair simulator (including
//! physically honest Eve eavesdropping and compromised-hardware models) while keeping a clean
//! trait boundary for real optical QKD / ETSI GS QKD / QRNG hardware adapters.

use crate::state::TwoQubitDensity;
use core::f64::consts::{FRAC_PI_2, FRAC_PI_4};
use lc_minicrypt::entropy::ShakeRng;

/// Alice's DI-QKD measurement settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliceSetting {
    /// Z basis (theta = 0): used for BOTH key generation and CHSH test.
    A0 = 0,
    /// X basis (theta = pi/2): used for CHSH test.
    A1 = 1,
}

impl AliceSetting {
    pub fn angle(self) -> f64 {
        match self {
            Self::A0 => 0.0,
            Self::A1 => FRAC_PI_2,
        }
    }
}

/// Bob's DI-QKD measurement settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BobSetting {
    /// (Z + X) / sqrt(2) (theta = +pi/4): CHSH test.
    B0 = 0,
    /// (Z - X) / sqrt(2) (theta = -pi/4): CHSH test.
    B1 = 1,
    /// Z basis (theta = 0): aligned with Alice's A0 for key generation.
    B2Key = 2,
}

impl BobSetting {
    pub fn angle(self) -> f64 {
        match self {
            Self::B0 => FRAC_PI_4,
            Self::B1 => -FRAC_PI_4,
            Self::B2Key => 0.0,
        }
    }
}

/// Clean hardware abstraction for any entangled Bell-pair / DI-QKD optical device.
pub trait QuantumBellSource {
    fn label(&self) -> &str;
    /// Measures one entangled pair with settings `(a, b)`, returning outcomes in `{-1, +1}^2`.
    fn measure_pair(&mut self, a: AliceSetting, b: BobSetting) -> (i8, i8);
}

/// Exact density-matrix EPR channel (ideal, realistic noisy fiber, or Eve intercept-resend).
pub struct EprPhysicsChannel {
    label: String,
    rho: TwoQubitDensity,
    rng: ShakeRng,
}

impl EprPhysicsChannel {
    /// Ideal maximally entangled Bell source (`S = 2*sqrt(2) ~ 2.828`, QBER = 0%).
    pub fn ideal(rng: ShakeRng) -> Self {
        Self {
            label: "Ideal EPR |Phi+> Optical Link (v=1.00)".into(),
            rho: TwoQubitDensity::bell_phi_plus(),
            rng,
        }
    }

    /// Realistic noisy quantum fiber (`visibility` in 0.85..1.0, e.g. 0.96 -> S ~ 2.71, QBER ~ 2%).
    pub fn realistic_fiber(visibility: f64, rng: ShakeRng) -> Self {
        Self {
            label: format!("Werner Fiber EPR Link (v={visibility:.2})"),
            rho: TwoQubitDensity::werner(visibility),
            rng,
        }
    }

    /// Physically honest Eve intercept-resend eavesdropper measuring photons along `eve_angle`.
    /// Destroys entanglement -> CHSH collapses to <= sqrt(2) < 2.0!
    pub fn eve_intercept_resend(eve_angle: f64, rng: ShakeRng) -> Self {
        Self {
            label: format!("COMPROMISED: Eve Intercept-Resend (angle={eve_angle:.2} rad)"),
            rho: TwoQubitDensity::eve_intercept_resend(eve_angle),
            rng,
        }
    }
}

impl QuantumBellSource for EprPhysicsChannel {
    fn label(&self) -> &str {
        &self.label
    }

    fn measure_pair(&mut self, a: AliceSetting, b: BobSetting) -> (i8, i8) {
        self.rho
            .sample_measurement(a.angle(), b.angle(), &mut self.rng)
    }
}

/// Adversarial "Trojan QKD Hardware" built by an enemy using deterministic local hidden variables
/// (pre-programmed classical lookup tape shared with the adversary).
/// By Bell's Theorem, NO local hidden-variable box can ever exceed CHSH S = 2.0!
pub struct TrojanClassicalBox {
    rng: ShakeRng,
}

impl TrojanClassicalBox {
    pub fn new(rng: ShakeRng) -> Self {
        Self { rng }
    }
}

impl QuantumBellSource for TrojanClassicalBox {
    fn label(&self) -> &str {
        "ATTACK: Enemy-Manufactured Classical LHV Trojan QKD Box"
    }

    fn measure_pair(&mut self, _a: AliceSetting, _b: BobSetting) -> (i8, i8) {
        // Optimal classical LHV strategy achieves S = 2.0 (always outputs identical random bit
        // for all settings -> E(A0,B0)=1, E(A0,B1)=1, E(A1,B0)=1, E(A1,B1)=1 => S = 1+1+1-1 = 2.0!)
        // AND QBER = 0% on key basis! Standard BB84/QBER checks would be FOOLED,
        // yet DI-QKD CHSH Bell verification IMMEDIATELY catches it because S <= 2.0!
        let lambda = if (self.rng.next_u64() & 1) == 0 { 1 } else { -1 };
        (lambda, lambda)
    }
}
