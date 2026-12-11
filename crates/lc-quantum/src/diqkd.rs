//! Device-Independent Quantum Key Distribution (DI-QKD) via CHSH Bell Inequality Testing.
//!
//! Full end-to-end physical & information-theoretic pipeline:
//!   1. Bell-pair distribution & randomized basis measurement (CHSH test + Z-basis key rounds)
//!   2. Empirical CHSH score S = E(A0,B0) + E(A0,B1) + E(A1,B0) - E(A1,B1) with conservative
//!      statistical lower bound S_cert = S_obs - 2 * sigma_S
//!   3. Bell Gate: ABORT immediately if S_cert <= 2.0 (detects Eve AND Trojan hardware!)
//!   4. ABGMPS / Devetak-Winter min-entropy rate:
//!        chi(B:E) = h((1 + sqrt((S_cert/2)^2 - 1)) / 2)
//!        r = 1 - h(Q) - chi(B:E)
//!   5. Interactive Cascade-style parity/binary-search Error Reconciliation (honestly accounting
//!      for every leaked parity bit!)
//!   6. Information-Theoretic Toeplitz Universal-Hash Privacy Amplification -> paired `OtpTape`s!

use crate::channel::{AliceSetting, BobSetting, QuantumBellSource};
use crate::otp::OtpTape;
use lc_minicrypt::entropy::ShakeRng;

#[derive(Clone, Debug)]
pub struct DiQkdConfig {
    /// Total EPR pairs exchanged in this session.
    pub total_rounds: usize,
    /// Fraction of rounds allocated to CHSH Bell verification (e.g. 0.35).
    pub bell_test_fraction: f64,
    /// Fraction of key rounds sacrificed to estimate QBER directly (e.g. 0.15).
    pub qber_sample_fraction: f64,
    /// Finite-size privacy amplification security margin in bits.
    pub security_margin_bits: usize,
}

impl Default for DiQkdConfig {
    fn default() -> Self {
        Self {
            total_rounds: 24_000,
            bell_test_fraction: 0.35,
            qber_sample_fraction: 0.15,
            security_margin_bits: 128,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DiQkdReport {
    pub channel_label: String,
    pub total_rounds: usize,
    pub bell_rounds: usize,
    pub raw_key_bits: usize,
    pub chsh_observed: f64,
    pub chsh_certified_lower: f64,
    pub qber_observed: f64,
    pub eve_holevo_bound: f64,
    pub leaked_ec_bits: usize,
    pub extracted_otp_bytes: usize,
}

#[derive(Clone, Debug)]
pub enum DiQkdAbort {
    BellInequalityNotViolated {
        channel_label: String,
        chsh_observed: f64,
        chsh_certified_lower: f64,
        qber_observed: f64,
    },
    ZeroExtractableEntropy {
        channel_label: String,
        chsh_certified_lower: f64,
        qber_observed: f64,
        eve_holevo_bound: f64,
        leaked_ec_bits: usize,
    },
}

/// Binary Shannon entropy `h(p) = -p log2(p) - (1-p) log2(1-p)`.
pub fn binary_entropy(p: f64) -> f64 {
    let p = p.clamp(0.0, 1.0);
    if p <= 1e-15 || p >= 1.0 - 1e-15 {
        return 0.0;
    }
    -p * p.log2() - (1.0 - p) * (1.0 - p).log2()
}

/// ABGMPS DI-QKD upper bound on Eve's Holevo information given certified CHSH score `S > 2`.
pub fn abgmps_holevo_bound(s_cert: f64) -> f64 {
    if s_cert <= 2.0 {
        return 1.0;
    }
    let rad = ((s_cert * 0.5).powi(2) - 1.0).clamp(0.0, 1.0);
    binary_entropy(0.5 * (1.0 + rad.sqrt()))
}

/// Interactive Cascade-style block parity & binary-search error reconciliation.
/// Returns `(reconciled_bob_bits, leaked_parity_bits)`.
fn reconcile_errors(alice: &[u8], bob: &[u8], rng: &mut ShakeRng) -> (Vec<u8>, usize) {
    assert_eq!(alice.len(), bob.len());
    let n = alice.len();
    let mut b_rec = bob.to_vec();
    let mut leaked = 0usize;
    if n == 0 {
        return (b_rec, 0);
    }

    // Multiple shuffled passes (like Cascade) with increasing block sizes ensure 100% convergence.
    let block_sizes = [16usize, 32, 64, 128];
    let mut perm: Vec<usize> = (0..n).collect();

    for (pass, &bsize) in block_sizes.iter().enumerate() {
        if pass > 0 {
            // Fisher-Yates shuffle
            for i in (1..n).rev() {
                let j = rng.next_usize(i + 1);
                perm.swap(i, j);
            }
        }
        for chunk in perm.chunks(bsize) {
            let pa: u8 = chunk.iter().fold(0u8, |acc, &idx| acc ^ alice[idx]);
            let pb: u8 = chunk.iter().fold(0u8, |acc, &idx| acc ^ b_rec[idx]);
            leaked += 1;
            if pa != pb {
                // Binary search to locate and flip the odd error inside this block.
                let mut lo = 0usize;
                let mut hi = chunk.len();
                while hi - lo > 1 {
                    let mid = (lo + hi) / 2;
                    let sub = &chunk[lo..mid];
                    let spa: u8 = sub.iter().fold(0u8, |acc, &idx| acc ^ alice[idx]);
                    let spb: u8 = sub.iter().fold(0u8, |acc, &idx| acc ^ b_rec[idx]);
                    leaked += 1;
                    if spa != spb {
                        hi = mid;
                    } else {
                        lo = mid;
                    }
                }
                b_rec[chunk[lo]] ^= 1;
            }
        }
        // Quick verification pass: check if all bits match (in real protocol a 64-bit universal hash
        // confirms reconciliation, costing 64 leaked bits — accounted cleanly below).
        if b_rec == alice {
            leaked += 64;
            break;
        }
    }

    (b_rec, leaked)
}

/// Information-theoretic Privacy Amplification via a random Toeplitz matrix over GF(2).
/// Maps `n` reconciled bits -> `m` uniformly random, Eve-decoupled secret bits (`m / 8` bytes).
fn toeplitz_privacy_amplification(bits: &[u8], out_bits: usize, seed_bits: &[u8]) -> Vec<u8> {
    let n = bits.len();
    assert!(seed_bits.len() >= n + out_bits - 1);
    let out_bytes = out_bits / 8;
    let mut out = vec![0u8; out_bytes];

    for row in 0..(out_bytes * 8) {
        let mut acc = 0u8;
        // Row `row` of Toeplitz matrix uses seed slice `seed_bits[row .. row + n]`.
        for col in 0..n {
            acc ^= seed_bits[row + col] & bits[col];
        }
        if acc == 1 {
            out[row / 8] |= 1u8 << (row % 8);
        }
    }
    out
}

/// Executes a full DI-QKD session over `source`, returning paired single-use `OtpTape`s for
/// Alice and Bob on success, or `DiQkdAbort` if Eve or Trojan hardware collapses the Bell bound.
pub fn run_diqkd_session<S: QuantumBellSource>(
    source: &mut S,
    cfg: &DiQkdConfig,
    rng: &mut ShakeRng,
) -> Result<(OtpTape, OtpTape, DiQkdReport), DiQkdAbort> {
    let label = source.label().to_string();

    // Correlator accumulators for (A0,B0), (A0,B1), (A1,B0), (A1,B1)
    let mut sums = [0i64; 4];
    let mut counts = [0usize; 4];

    let mut alice_key_raw: Vec<u8> = Vec::new();
    let mut bob_key_raw: Vec<u8> = Vec::new();

    for _ in 0..cfg.total_rounds {
        if rng.next_f64() < cfg.bell_test_fraction {
            let pair_idx = rng.next_usize(4);
            let (a_set, b_set) = match pair_idx {
                0 => (AliceSetting::A0, BobSetting::B0),
                1 => (AliceSetting::A0, BobSetting::B1),
                2 => (AliceSetting::A1, BobSetting::B0),
                _ => (AliceSetting::A1, BobSetting::B1),
            };
            let (a_out, b_out) = source.measure_pair(a_set, b_set);
            sums[pair_idx] += (a_out * b_out) as i64;
            counts[pair_idx] += 1;
        } else {
            let (a_out, b_out) = source.measure_pair(AliceSetting::A0, BobSetting::B2Key);
            alice_key_raw.push(if a_out == 1 { 0 } else { 1 });
            bob_key_raw.push(if b_out == 1 { 0 } else { 1 });
        }
    }

    let bell_rounds: usize = counts.iter().sum();
    let mut e_vals = [0.0f64; 4];
    let mut var_s = 0.0f64;
    for i in 0..4 {
        let c = counts[i].max(1) as f64;
        let e = (sums[i] as f64) / c;
        e_vals[i] = e;
        // Variance of mean correlator E_i in {-1, +1} is (1 - E_i^2) / c
        var_s += (1.0 - e * e).max(0.01) / c;
    }

    let chsh_obs = e_vals[0] + e_vals[1] + e_vals[2] - e_vals[3];
    let sigma_s = var_s.sqrt();
    let chsh_cert = chsh_obs - 2.0 * sigma_s;

    // Sacrifice a subset of raw key bits to estimate QBER honestly.
    let sample_n = ((alice_key_raw.len() as f64) * cfg.qber_sample_fraction) as usize;
    let mut mismatches = 0usize;
    for i in 0..sample_n {
        if alice_key_raw[i] != bob_key_raw[i] {
            mismatches += 1;
        }
    }
    let qber_obs = if sample_n > 0 {
        (mismatches as f64) / (sample_n as f64)
    } else {
        0.0
    };

    // === BELL INEQUALITY SECURITY GATE ===
    // Rejects BOTH Eve eavesdropping AND maliciously manufactured local-hidden-variable boxes!
    if chsh_cert <= 2.0 {
        return Err(DiQkdAbort::BellInequalityNotViolated {
            channel_label: label,
            chsh_observed: chsh_obs,
            chsh_certified_lower: chsh_cert,
            qber_observed: qber_obs,
        });
    }

    let alice_rem = &alice_key_raw[sample_n..];
    let bob_rem = &bob_key_raw[sample_n..];
    let n_rec = alice_rem.len();

    // Error reconciliation
    let (bob_reconciled, leaked_ec_bits) = reconcile_errors(alice_rem, bob_rem, rng);
    if bob_reconciled != alice_rem {
        // Noise too high for complete reconciliation -> abort safely
        return Err(DiQkdAbort::ZeroExtractableEntropy {
            channel_label: label,
            chsh_certified_lower: chsh_cert,
            qber_observed: qber_obs,
            eve_holevo_bound: abgmps_holevo_bound(chsh_cert),
            leaked_ec_bits,
        });
    }

    // ABGMPS min-entropy accounting
    let holevo = abgmps_holevo_bound(chsh_cert);
    let cert_entropy_bits = ((n_rec as f64) * (1.0 - holevo)).floor() as isize;
    let extractable_bits =
        cert_entropy_bits - (leaked_ec_bits as isize) - (cfg.security_margin_bits as isize);

    if extractable_bits < 256 {
        return Err(DiQkdAbort::ZeroExtractableEntropy {
            channel_label: label,
            chsh_certified_lower: chsh_cert,
            qber_observed: qber_obs,
            eve_holevo_bound: holevo,
            leaked_ec_bits,
        });
    }

    let out_bits = ((extractable_bits as usize) / 8) * 8;
    let seed_len = n_rec + out_bits;
    let mut seed_bits = Vec::with_capacity(seed_len);
    for _ in 0..seed_len {
        seed_bits.push((rng.next_u64() & 1) as u8);
    }

    let alice_secret = toeplitz_privacy_amplification(alice_rem, out_bits, &seed_bits);
    let bob_secret = toeplitz_privacy_amplification(&bob_reconciled, out_bits, &seed_bits);
    debug_assert_eq!(alice_secret, bob_secret);

    let extracted_otp_bytes = alice_secret.len();
    let report = DiQkdReport {
        channel_label: label,
        total_rounds: cfg.total_rounds,
        bell_rounds,
        raw_key_bits: n_rec,
        chsh_observed: chsh_obs,
        chsh_certified_lower: chsh_cert,
        qber_observed: qber_obs,
        eve_holevo_bound: holevo,
        leaked_ec_bits,
        extracted_otp_bytes,
    };

    Ok((OtpTape::new(alice_secret), OtpTape::new(bob_secret), report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{EprPhysicsChannel, TrojanClassicalBox};

    #[test]
    fn diqkd_succeeds_on_realistic_fiber_and_aborts_on_eve_and_trojan_box() {
        let cfg = DiQkdConfig {
            total_rounds: 16_000,
            ..Default::default()
        };

        // 1. Realistic noisy quantum fiber (v = 0.96 -> S ~ 2.71, QBER ~ 2%)
        let mut fiber = EprPhysicsChannel::realistic_fiber(0.96, ShakeRng::from_seed(b"fiber"));
        let res = run_diqkd_session(&mut fiber, &cfg, &mut ShakeRng::from_seed(b"diqkd-1"));
        let (mut a_tape, mut b_tape, rep) = res.expect("realistic fiber must extract OTP key");
        assert!(rep.chsh_certified_lower > 2.5);
        assert!(rep.extracted_otp_bytes >= 256);
        let frame = a_tape.encrypt_and_auth(b"hello unconditional world").unwrap();
        let plain = b_tape.decrypt_and_verify(&frame).unwrap();
        assert_eq!(plain, b"hello unconditional world");

        // 2. Eve intercept-resend MUST abort!
        let mut eve = EprPhysicsChannel::eve_intercept_resend(0.0, ShakeRng::from_seed(b"eve"));
        let eve_res = run_diqkd_session(&mut eve, &cfg, &mut ShakeRng::from_seed(b"diqkd-2"));
        assert!(
            matches!(eve_res, Err(DiQkdAbort::BellInequalityNotViolated { .. })),
            "Eve intercept-resend must fail Bell inequality and abort!"
        );

        // 3. Trojan enemy-manufactured classical box (0% QBER, S <= 2.0) MUST abort!
        let mut trojan = TrojanClassicalBox::new(ShakeRng::from_seed(b"trojan"));
        let trojan_res = run_diqkd_session(&mut trojan, &cfg, &mut ShakeRng::from_seed(b"diqkd-3"));
        assert!(
            matches!(trojan_res, Err(DiQkdAbort::BellInequalityNotViolated { .. })),
            "Trojan LHV hardware must fail Bell inequality even with 0% QBER!"
        );
    }
}
