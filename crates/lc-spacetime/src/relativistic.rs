//! Relativistic Cryptography — Spacetime Geometry & Speed-of-Light Bit/Value Commitments.
//!
//! Grounded purely in Einstein's Special Relativity (c = 299,792,458 m/s):
//! - NO encryption, NO computational hardness assumptions, NO quantum hardware required!
//! - Implements the Kent / Lunghi-Kaniewski-Bussières Relativistic Commitment over F_p:
//!     * Two spatially separated prover agents (P1, P2) at distance `d = ||r1 - r2||`
//!       pre-share a blinding scalar `k in F_p` offline.
//!     * Commit at (r1, t_commit): Verifier V1 sends random `x in F_p`; P1 immediately responds
//!       with `y = m * x + k (mod p)`. Hiding is PERFECT (Shannon 0-bit OTP over `m`).
//!     * Reveal at (r2, t_reveal): Verifier V2 demands `(m, k)` strictly within the spacelike
//!       causal window `|t_reveal - t_commit| < d / c` — faster than light can carry `x` from
//!       P1 to P2!
//!     * Binding is UNCONDITIONAL: opening to `m' != m` requires knowing `x` outside P2's past
//!       light-cone (impossible without faster-than-light signaling!).

use lc_minicrypt::entropy::ShakeRng;
use lc_minicrypt::field::Fp;
use lc_minicrypt::keccak::Hash512;

/// Exact speed of light in vacuum (meters per second).
pub const SPEED_OF_LIGHT_M_PER_S: f64 = 299_792_458.0;
/// Speed of light in meters per nanosecond.
pub const SPEED_OF_LIGHT_M_PER_NS: f64 = 0.299_792_458;
/// Earth mean radius in meters (for converting real geographic lat/lon sectors to 3D ECEF).
const EARTH_RADIUS_M: f64 = 6_371_000.0;

/// 3D spatial position (ECEF meters) paired with a relativistic timestamp (nanoseconds).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpacetimeCoord {
    pub sector_id: u16,
    pub x_m: f64,
    pub y_m: f64,
    pub z_m: f64,
    pub t_ns: f64,
}

impl SpacetimeCoord {
    /// Converts geographic `(lat_deg, lon_deg)` on Earth to 3D chord ECEF coordinates at `t_ns`.
    /// Straight-line chord distance through Earth is the strictest relativistic lower bound
    /// (not even a neutrino beam straight through Earth's mantle can beat chord `d / c`!).
    pub fn from_earth_lat_lon(sector_id: u16, lat_deg: f64, lon_deg: f64, t_ns: f64) -> Self {
        let lat = lat_deg.to_radians();
        let lon = lon_deg.to_radians();
        Self {
            sector_id,
            x_m: EARTH_RADIUS_M * lat.cos() * lon.cos(),
            y_m: EARTH_RADIUS_M * lat.cos() * lon.sin(),
            z_m: EARTH_RADIUS_M * lat.sin(),
            t_ns,
        }
    }

    pub fn at_time(mut self, t_ns: f64) -> Self {
        self.t_ns = t_ns;
        self
    }

    /// Straight-line Euclidean spatial distance in meters.
    pub fn spatial_distance_m(&self, other: &Self) -> f64 {
        let dx = self.x_m - other.x_m;
        let dy = self.y_m - other.y_m;
        let dz = self.z_m - other.z_m;
        (dx * dx + dy * dy + dz * dz).sqrt()
    }

    /// Minimum vacuum light travel time between spatial positions, in nanoseconds (`d / c`).
    pub fn light_travel_time_ns(&self, other: &Self) -> f64 {
        self.spatial_distance_m(other) / SPEED_OF_LIGHT_M_PER_NS
    }

    /// Minkowski spacetime interval squared: `ds^2 = (c * dt)^2 - dr^2`.
    /// Positive => timelike (causally connectable), Negative => spacelike (no light signal possible!).
    pub fn minkowski_interval_sq(&self, other: &Self) -> f64 {
        let c_dt = SPEED_OF_LIGHT_M_PER_NS * (other.t_ns - self.t_ns);
        let d = self.spatial_distance_m(other);
        c_dt * c_dt - d * d
    }

    pub fn is_finite(&self) -> bool {
        self.x_m.is_finite() && self.y_m.is_finite() && self.z_m.is_finite() && self.t_ns.is_finite()
    }

    /// True iff `self` and `other` are STRICTLY spacelike-separated (`|dt| < d / c`).
    pub fn is_spacelike_separated(&self, other: &Self) -> bool {
        self.is_finite()
            && other.is_finite()
            && (other.t_ns - self.t_ns).abs() < self.light_travel_time_ns(other)
    }

    /// True iff `child` lies strictly inside `self`'s future causal light-cone:
    /// `child.t_ns > self.t_ns` AND `c * (child.t_ns - self.t_ns) >= distance(self, child)`.
    pub fn precedes_causally(&self, child: &Self) -> bool {
        if !self.is_finite() || !child.is_finite() {
            return false;
        }
        let dt = child.t_ns - self.t_ns;
        dt > 0.0 && (dt + 1e-6) >= self.light_travel_time_ns(child)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34);
        out.extend_from_slice(&self.sector_id.to_le_bytes());
        out.extend_from_slice(&self.x_m.to_le_bytes());
        out.extend_from_slice(&self.y_m.to_le_bytes());
        out.extend_from_slice(&self.z_m.to_le_bytes());
        out.extend_from_slice(&self.t_ns.to_le_bytes());
        out
    }
}

/// Real planetary sector constellation for Vibecoded Chain nodes.
pub struct PlanetarySectors;

impl PlanetarySectors {
    pub fn tokyo(t_ns: f64) -> SpacetimeCoord {
        SpacetimeCoord::from_earth_lat_lon(0, 35.6762, 139.6503, t_ns)
    }
    pub fn frankfurt(t_ns: f64) -> SpacetimeCoord {
        SpacetimeCoord::from_earth_lat_lon(1, 50.1109, 8.6821, t_ns)
    }
    pub fn sao_paulo(t_ns: f64) -> SpacetimeCoord {
        SpacetimeCoord::from_earth_lat_lon(2, -23.5505, -46.6333, t_ns)
    }
    pub fn reykjavik(t_ns: f64) -> SpacetimeCoord {
        SpacetimeCoord::from_earth_lat_lon(3, 64.1466, -21.9426, t_ns)
    }
    pub fn singapore(t_ns: f64) -> SpacetimeCoord {
        SpacetimeCoord::from_earth_lat_lon(4, 1.3521, 103.8198, t_ns)
    }
}

/// Complete auditable transcript of a Relativistic Commitment round.
#[derive(Clone, Debug, PartialEq)]
pub struct RelativisticCommitTranscript {
    pub commit_coord: SpacetimeCoord,
    pub reveal_coord: SpacetimeCoord,
    /// Random verifier challenge `x` issued by V1 at `commit_coord`.
    pub challenge_x: Fp,
    /// Commit response `y = m * x + k (mod p)` returned by P1 at `commit_coord`.
    pub response_y: Fp,
    /// Revealed committed value `m` (e.g. causal intent digest truncated into F_p).
    pub revealed_value: Fp,
    /// Revealed pre-shared blinding scalar `k` returned by P2 at `reveal_coord`.
    pub revealed_blinding_k: Fp,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RelativisticError {
    /// Reveal happened AFTER a light-speed signal could have carried `x` from P1 to P2!
    CausalWindowViolated {
        elapsed_ns: f64,
        light_limit_ns: f64,
        distance_km: f64,
    },
    /// Algebraic commitment equation `y == m * x + k` failed (forged opening or failed blind guess).
    BindingEquationFailed,
}

impl RelativisticCommitTranscript {
    /// Executes an HONEST spatially separated Relativistic Commitment between `p1_loc` and `p2_loc`.
    /// `reveal_delay_ns` must be strictly `< light_travel_time_ns(p1_loc, p2_loc)`.
    pub fn run_honest(
        p1_coord: SpacetimeCoord,
        p2_spatial: SpacetimeCoord,
        reveal_delay_ns: f64,
        committed_value: Fp,
        rng: &mut ShakeRng,
    ) -> Self {
        let blinding_k = Fp::random(rng); // Pre-shared offline before protocol!
        let challenge_x = Fp::random(rng); // Issued live by V1 at p1_coord.t_ns
        let response_y = committed_value * challenge_x + blinding_k;

        let reveal_coord = p2_spatial.at_time(p1_coord.t_ns + reveal_delay_ns);
        Self {
            commit_coord: p1_coord,
            reveal_coord,
            challenge_x,
            response_y,
            revealed_value: committed_value,
            revealed_blinding_k: blinding_k,
        }
    }

    /// Adversarial Attack A: Superluminal Front-Running / Collusion Attempt!
    /// Prover commits to `original_m` at P1, sees challenge `x`, then tries to relay `x` to P2
    /// at signal velocity `signal_fraction_of_c * c` (e.g. `1.0` for vacuum laser or `0.67` for
    /// fiber optics) so P2 can forge `k' = y - fake_m * x` and switch the commitment to `fake_m`!
    pub fn attempt_collusion_relay(
        p1_coord: SpacetimeCoord,
        p2_spatial: SpacetimeCoord,
        original_m: Fp,
        fake_m: Fp,
        signal_fraction_of_c: f64,
        rng: &mut ShakeRng,
    ) -> Self {
        assert!(
            signal_fraction_of_c > 0.0 && signal_fraction_of_c <= 1.0,
            "special relativity forbids signal velocity > c"
        );
        let blinding_k = Fp::random(rng);
        let challenge_x = Fp::random(rng);
        let response_y = original_m * challenge_x + blinding_k;

        // Physical propagation time of challenge `x` from P1 to P2 at `v <= c`:
        let d_m = p1_coord.spatial_distance_m(&p2_spatial);
        let propagation_ns = (d_m / (SPEED_OF_LIGHT_M_PER_NS * signal_fraction_of_c)) + 150.0;
        let reveal_coord = p2_spatial.at_time(p1_coord.t_ns + propagation_ns);

        // Once `x` arrives, P2 CAN solve for forged `k' = y - fake_m * x`, satisfying algebra —
        // BUT the relativistic causal window `|dt| < d / c` is PHYSICALLY VIOLATED!
        let forged_k = response_y - fake_m * challenge_x;
        Self {
            commit_coord: p1_coord,
            reveal_coord,
            challenge_x,
            response_y,
            revealed_value: fake_m,
            revealed_blinding_k: forged_k,
        }
    }

    /// Adversarial Attack B: Blind Equivocation inside the Light-Cone Window!
    /// P2 respects the deadline (`dt < d / c`), so P2 CANNOT know `x`, and tries to guess `x`
    /// to switch `original_m -> fake_m`. Fails with probability `1 - 1/p ~ 1 - 2^-64`.
    pub fn attempt_blind_guess_cheat(
        p1_coord: SpacetimeCoord,
        p2_spatial: SpacetimeCoord,
        reveal_delay_ns: f64,
        original_m: Fp,
        fake_m: Fp,
        rng: &mut ShakeRng,
    ) -> Self {
        let blinding_k = Fp::random(rng);
        let challenge_x = Fp::random(rng);
        let response_y = original_m * challenge_x + blinding_k;

        let guessed_x = Fp::random(rng);
        let forged_k = blinding_k + (original_m - fake_m) * guessed_x;
        let reveal_coord = p2_spatial.at_time(p1_coord.t_ns + reveal_delay_ns);
        Self {
            commit_coord: p1_coord,
            reveal_coord,
            challenge_x,
            response_y,
            revealed_value: fake_m,
            revealed_blinding_k: forged_k,
        }
    }

    /// Verifies BOTH Special Relativity causal separation (`|dt| < d / c`) AND algebraic binding!
    /// Rejects non-finite (`NaN` / `inf`) spacetime coordinates cleanly.
    pub fn verify(&self) -> Result<(), RelativisticError> {
        let elapsed_ns = (self.reveal_coord.t_ns - self.commit_coord.t_ns).abs();
        let light_limit_ns = self.commit_coord.light_travel_time_ns(&self.reveal_coord);
        if !self.commit_coord.is_finite()
            || !self.reveal_coord.is_finite()
            || !(elapsed_ns < light_limit_ns)
        {
            return Err(RelativisticError::CausalWindowViolated {
                elapsed_ns,
                light_limit_ns,
                distance_km: self.commit_coord.spatial_distance_m(&self.reveal_coord) / 1000.0,
            });
        }
        let expected_y = self.revealed_value * self.challenge_x + self.revealed_blinding_k;
        if expected_y != self.response_y {
            return Err(RelativisticError::BindingEquationFailed);
        }
        Ok(())
    }

    pub fn digest(&self) -> Hash512 {
        Hash512::domain(
            b"VIBECODED-RELATIVISTIC-COMMIT",
            &[
                &self.commit_coord.to_bytes(),
                &self.reveal_coord.to_bytes(),
                &self.challenge_x.to_le_bytes(),
                &self.response_y.to_le_bytes(),
                &self.revealed_value.to_le_bytes(),
                &self.revealed_blinding_k.to_le_bytes(),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relativistic_commit_honest_passes_and_attacks_fail() {
        let mut rng = ShakeRng::from_seed(b"rel-test");
        // Frankfurt <-> Tokyo chord distance ~ 8,400 km -> light travel ~ 28.0 ms
        let frankfurt = PlanetarySectors::frankfurt(1_000_000_000.0);
        let tokyo = PlanetarySectors::tokyo(0.0);
        let light_ns = frankfurt.light_travel_time_ns(&tokyo);
        assert!(light_ns > 25_000_000.0); // > 25 ms

        // 1. Honest reveal 5 ms after commit (< 28 ms light limit) -> PASSES!
        let honest = RelativisticCommitTranscript::run_honest(
            frankfurt,
            tokyo,
            5_000_000.0,
            Fp::new(0xDEAD_BEEF),
            &mut rng,
        );
        assert!(honest.verify().is_ok());

        // Non-finite NaN coordinate MUST be rejected!
        let mut nan_tx = honest.clone();
        nan_tx.reveal_coord.t_ns = f64::NAN;
        assert!(matches!(
            nan_tx.verify(),
            Err(RelativisticError::CausalWindowViolated { .. })
        ));

        // 2. Collusion attack relaying challenge `x` at vacuum speed of light (1.0c) -> REJECTED!
        let relay = RelativisticCommitTranscript::attempt_collusion_relay(
            frankfurt,
            tokyo,
            Fp::new(100),
            Fp::new(999_999),
            1.0,
            &mut rng,
        );
        assert!(matches!(
            relay.verify(),
            Err(RelativisticError::CausalWindowViolated { .. })
        ));

        // 3. Blind guess attack inside the light cone -> REJECTED!
        let blind = RelativisticCommitTranscript::attempt_blind_guess_cheat(
            frankfurt,
            tokyo,
            5_000_000.0,
            Fp::new(100),
            Fp::new(999_999),
            &mut rng,
        );
        assert_eq!(blind.verify(), Err(RelativisticError::BindingEquationFailed));
    }
}
