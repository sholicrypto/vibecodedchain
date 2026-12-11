//! BGW Multi-Party Computation (IT-MPC) over Single-Use OTP + Universal MAC Channels.
//!
//! Zero computational encryption assumptions when paired with a true hardware QRNG/DI-QKD
//! [`EntropySource`] and physical OTP pads; on commodity PCs [`OsEntropy`] (`/dev/urandom`)
//! supplies computational OS entropy without a user-space PRG bottleneck.
//!
//! Guarantees (conditioned on true random polynomial coefficients & OTP pads):
//! - Any coalition of <= t compromised nodes (with n >= 2t + 1) holds 0 bits of information about
//!   any secret, even against unbounded computational power.
//! - Mitigates Harvest Now, Decrypt Later (HNDL): recording wire frames and dumping <= t nodes
//!   reveals nothing about the shared secret.

use lc_minicrypt::entropy::EntropySource;
use lc_minicrypt::field::{
    Fp, GOLDILOCKS_MODULUS, eval_poly, lagrange_eval, lagrange_weights_at_zero,
};
use lc_quantum::otp::{OtpError, OtpTape};

/// A single party's Shamir share `(x_id, y_val)` in Goldilocks F_p.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    /// 1-indexed party evaluation point `x_i in {1, ..., n}`.
    pub party_id: usize,
    pub value: Fp,
}

/// Pairwise OTP + single-use MAC communication fabric connecting `n` MPC nodes.
/// Every directed link `(from -> to)` owns paired single-use send/receive `OtpTape`s.
pub struct OtpMesh {
    pub num_parties: usize,
    /// `send_tapes[i][j]` is party `i`'s send tape to party `j` (None when `i == j`).
    send_tapes: Vec<Vec<Option<OtpTape>>>,
    /// `recv_tapes[i][j]` is party `j`'s matching receive tape from party `i`.
    recv_tapes: Vec<Vec<Option<OtpTape>>>,
    pub total_frames_sent: usize,
    pub total_otp_bytes_burned: usize,
}

impl OtpMesh {
    /// Provisions an `n`-party mesh from paired DI-QKD tapes for each directed link.
    pub fn from_tape_factory<F>(num_parties: usize, mut make_pair: F) -> Self
    where
        F: FnMut(usize, usize) -> (OtpTape, OtpTape),
    {
        let mut send_tapes: Vec<Vec<Option<OtpTape>>> =
            (0..num_parties).map(|_| (0..num_parties).map(|_| None).collect()).collect();
        let mut recv_tapes: Vec<Vec<Option<OtpTape>>> =
            (0..num_parties).map(|_| (0..num_parties).map(|_| None).collect()).collect();

        for i in 0..num_parties {
            for j in 0..num_parties {
                if i != j {
                    let (tx, rx) = make_pair(i, j);
                    send_tapes[i][j] = Some(tx);
                    recv_tapes[i][j] = Some(rx);
                }
            }
        }

        Self {
            num_parties,
            send_tapes,
            recv_tapes,
            total_frames_sent: 0,
            total_otp_bytes_burned: 0,
        }
    }

    /// Sends one Goldilocks field element from `from` to `to` over a burned OTP + Carter-Wegman frame.
    pub fn send_fp(&mut self, from: usize, to: usize, val: Fp) -> Result<Fp, OtpError> {
        if from == to {
            return Ok(val);
        }
        let tx = self.send_tapes[from][to]
            .as_mut()
            .expect("missing OTP send tape");
        let before = tx.burned_bytes();
        let frame = tx.encrypt_and_auth(&val.to_le_bytes())?;
        let burned = tx.burned_bytes() - before;

        let rx = self.recv_tapes[from][to]
            .as_mut()
            .expect("missing OTP recv tape");
        let plain = rx.decrypt_and_verify(&frame)?;
        self.total_frames_sent += 1;
        self.total_otp_bytes_burned += burned;

        let arr: [u8; 8] = plain.as_slice().try_into().unwrap();
        Ok(Fp::from_le_bytes(arr))
    }

    pub fn min_remaining_bytes(&self) -> usize {
        let mut min_rem = usize::MAX;
        for row in &self.send_tapes {
            for opt in row {
                if let Some(t) = opt {
                    min_rem = min_rem.min(t.remaining_bytes());
                }
            }
        }
        if min_rem == usize::MAX { 0 } else { min_rem }
    }
}

/// Generates `(t, n)` Shamir secret shares of `secret` over Goldilocks F_p using any [`EntropySource`].
/// Degree of random sharing polynomial is `t`; any `t + 1` shares reconstruct `secret`,
/// while any `<= t` shares contain 0 bits of information when `rng` supplies independent randomness.
pub fn shamir_share<E: EntropySource + ?Sized>(
    secret: Fp,
    n: usize,
    t: usize,
    rng: &mut E,
) -> Vec<Share> {
    assert!(n >= 2 * t + 1, "BGW requires n >= 2t + 1 (got n={n}, t={t})");
    let mut coeffs = Vec::with_capacity(t + 1);
    coeffs.push(secret);
    for _ in 0..t {
        coeffs.push(Fp::random(rng));
    }
    (1..=n)
        .map(|id| Share {
            party_id: id,
            value: eval_poly(&coeffs, Fp::new(id as u64)),
        })
        .collect()
}

/// Reconstructs the secret at `x = 0` via exact Lagrange interpolation from `shares`.
/// Panics if any `party_id == 0`, `party_id >= GOLDILOCKS_MODULUS`, or duplicate `party_id` is passed.
pub fn shamir_reconstruct(shares: &[Share]) -> Fp {
    let mut seen = std::collections::HashSet::with_capacity(shares.len());
    for s in shares {
        assert!(
            s.party_id > 0 && (s.party_id as u64) < GOLDILOCKS_MODULUS,
            "Shamir party_id must be in 1..GOLDILOCKS_MODULUS (got {})",
            s.party_id
        );
        assert!(seen.insert(s.party_id), "duplicate Shamir party_id {}", s.party_id);
    }
    let xs: Vec<Fp> = shares.iter().map(|s| Fp::new(s.party_id as u64)).collect();
    let ys: Vec<Fp> = shares.iter().map(|s| s.value).collect();
    lagrange_eval(&xs, &ys, Fp::ZERO)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MpcByzantineError {
    InsufficientShares,
    InvalidOrDuplicatePartyId,
    NoConsistentQuorum,
}

/// Active Byzantine-Resilient Reconstruction (Reed-Solomon Unique Degree-`t` Consistency Check).
///
/// Rejects `party_id == 0` or duplicate `party_id`s, enforces the exact Reed-Solomon unique
/// decoding bound `2 * best_agree > n + t`, and rejects ties between distinct polynomials!
///
/// For default `(n = 5, t = 2)`: requires `best_agree >= 4` (`2 * 4 = 8 > 7`), detecting 1 liar.
/// Note: 2 colluding Byzantine nodes out of 5 cannot be uniquely corrected without external
/// verification (e.g. comparing reconstructed cold key against known `cold_pk`).
pub fn reconstruct_verified_byzantine(
    shares: &[Share],
    t: usize,
) -> Result<(Fp, Vec<usize>), MpcByzantineError> {
    let n = shares.len();
    let k = t + 1;
    if n < k + 1 {
        return Err(MpcByzantineError::InsufficientShares);
    }
    let mut seen = std::collections::HashSet::with_capacity(n);
    for s in shares {
        if s.party_id == 0
            || (s.party_id as u64) >= GOLDILOCKS_MODULUS
            || !seen.insert(s.party_id)
        {
            return Err(MpcByzantineError::InvalidOrDuplicatePartyId);
        }
    }

    // Enumerate k-combinations of indices (fast for federation sizes n <= 15, t <= 4)
    fn next_comb(comb: &mut [usize], n: usize) -> bool {
        let k = comb.len();
        for i in (0..k).rev() {
            if comb[i] < n - k + i {
                comb[i] += 1;
                for j in (i + 1)..k {
                    comb[j] = comb[j - 1] + 1;
                }
                return true;
            }
        }
        false
    }

    let mut comb: Vec<usize> = (0..k).collect();
    let mut best_secret: Option<Fp> = None;
    let mut best_agree = 0usize;
    let mut best_liars: Vec<usize> = Vec::new();
    let mut tied_distinct = false;

    loop {
        let xs: Vec<Fp> = comb.iter().map(|&i| Fp::new(shares[i].party_id as u64)).collect();
        let ys: Vec<Fp> = comb.iter().map(|&i| shares[i].value).collect();

        // Check how many of all `n` shares lie on this exact degree-t polynomial!
        let mut agree = 0usize;
        let mut liars = Vec::new();
        for s in shares {
            let expected = lagrange_eval(&xs, &ys, Fp::new(s.party_id as u64));
            if expected == s.value {
                agree += 1;
            } else {
                liars.push(s.party_id);
            }
        }

        let cand_secret = lagrange_eval(&xs, &ys, Fp::ZERO);
        if agree > best_agree {
            best_agree = agree;
            best_secret = Some(cand_secret);
            best_liars = liars;
            tied_distinct = false;
        } else if agree == best_agree && best_secret != Some(cand_secret) {
            tied_distinct = true;
        }

        if !next_comb(&mut comb, n) {
            break;
        }
    }

    // Reed-Solomon unique decoding bound: strictly `2 * best_agree > n + t` and no distinct tie!
    if !tied_distinct && 2 * best_agree > n + t && best_agree >= k + 1 {
        Ok((best_secret.unwrap(), best_liars))
    } else {
        Err(MpcByzantineError::NoConsistentQuorum)
    }
}

/// Proactive Secret-Sharing Refresh (defeats mobile adversaries compromising nodes sequentially!).
/// Adds a fresh random degree-`t` sharing of ZERO (`0`) to every party's share:
/// secret `S` stays identical, yet old stolen shares become mathematically useless!
pub fn proactive_refresh_shares<E: EntropySource + ?Sized>(
    shares: &[Share],
    t: usize,
    rng: &mut E,
) -> Vec<Share> {
    let zero_shares = shamir_share(Fp::ZERO, shares.len(), t, rng);
    mpc_add(shares, &zero_shares)
}

/// Local linear addition of secret-shared values (0 communication, 0 OTP burned).
pub fn mpc_add(a: &[Share], b: &[Share]) -> Vec<Share> {
    assert_eq!(a.len(), b.len());
    a.iter()
        .zip(b.iter())
        .map(|(sa, sb)| {
            assert_eq!(sa.party_id, sb.party_id);
            Share {
                party_id: sa.party_id,
                value: sa.value + sb.value,
            }
        })
        .collect()
}

/// Local linear subtraction of secret-shared values (0 communication).
pub fn mpc_sub(a: &[Share], b: &[Share]) -> Vec<Share> {
    assert_eq!(a.len(), b.len());
    a.iter()
        .zip(b.iter())
        .map(|(sa, sb)| {
            assert_eq!(sa.party_id, sb.party_id);
            Share {
                party_id: sa.party_id,
                value: sa.value - sb.value,
            }
        })
        .collect()
}

/// Local subtraction of a public constant `c` from a shared secret (`[a] - c`).
pub fn mpc_sub_const(a: &[Share], c: Fp) -> Vec<Share> {
    a.iter()
        .map(|s| Share {
            party_id: s.party_id,
            value: s.value - c,
        })
        .collect()
}

/// Local scalar multiplication by a public constant `c` (0 communication).
pub fn mpc_scale(a: &[Share], c: Fp) -> Vec<Share> {
    a.iter()
        .map(|s| Share {
            party_id: s.party_id,
            value: s.value * c,
        })
        .collect()
}

/// Authentic BGW Information-Theoretic Multiplication (`[a] * [b] -> [a*b]`) over OTP channels!
///
/// Protocol (Ben-Or, Goldwasser, Wigderson 1988, simplified Gennaro-Rabin-Rabin degree reduction):
///   1. Each party `i` computes local product `d_i = a_i * b_i` (lies on a degree-2t polynomial).
///   2. Each party `i` creates a fresh degree-t Shamir sharing `h_i(1..=n)` of `d_i` and transmits
///      `h_i(j)` to every party `j` over the `OtpMesh`.
///   3. Each party `j` computes `c_j = sum_{i=1..n} lambda_i * h_i(j)` using public Lagrange
///      recombination weights `lambda_i` at `0`.
///   Result: fresh degree-t shares of `a * b` leaking 0 bits to any <= t coalition (given true OTP/QRNG).
pub fn bgw_multiply<E: EntropySource + ?Sized>(
    mesh: &mut OtpMesh,
    a: &[Share],
    b: &[Share],
    t: usize,
    rng: &mut E,
) -> Result<Vec<Share>, OtpError> {
    let n = mesh.num_parties;
    assert_eq!(a.len(), n);
    assert_eq!(b.len(), n);
    assert!(n >= 2 * t + 1, "BGW multiplication requires n >= 2t + 1");
    for i in 0..n {
        assert_eq!(a[i].party_id, i + 1, "BGW requires shares ordered party_id=1..=n");
        assert_eq!(b[i].party_id, i + 1, "BGW requires shares ordered party_id=1..=n");
    }

    // Step 1 & 2: local multiplication + fresh degree-t resharing over OTP channels.
    // `received[j][i]` = share `h_i(j)` received by party `j` from party `i`.
    let mut received = vec![vec![Fp::ZERO; n]; n];
    for i in 0..n {
        let local_prod = a[i].value * b[i].value;
        let sub_shares = shamir_share(local_prod, n, t, rng);
        for j in 0..n {
            let delivered = mesh.send_fp(i, j, sub_shares[j].value)?;
            received[j][i] = delivered;
        }
    }

    // Step 3: Lagrange degree-reduction recombination at x = 0 over points {1, ..., n}.
    let xs: Vec<Fp> = (1..=n).map(|id| Fp::new(id as u64)).collect();
    let lambdas = lagrange_weights_at_zero(&xs);

    let mut out = Vec::with_capacity(n);
    for j in 0..n {
        let mut acc = Fp::ZERO;
        for i in 0..n {
            acc += lambdas[i] * received[j][i];
        }
        out.push(Share {
            party_id: j + 1,
            value: acc,
        });
    }

    Ok(out)
}

/// Constructive proof of Shannon 0-bit leakage below threshold `t`:
///
/// Given `<= t` compromised shares `captured` (from an attacker who hacked `t` out of `n` nodes)
/// and ANY arbitrary alternative secret `arbitrary_secret`, this function constructs a complete
/// set of `n` valid degree-`t` shares that:
///   1) Exactly match EVERY single compromised share in `captured`, AND
///   2) Reconstruct to `arbitrary_secret`!
///
/// Because every secret in F_p is equally consistent with the attacker's full view, the mutual
/// information `I(Secret ; Captured_Shares) == 0.0 bits` identically — even for infinite compute!
pub fn construct_consistent_world_for_any_secret(
    captured: &[Share],
    n: usize,
    t: usize,
    arbitrary_secret: Fp,
) -> Vec<Share> {
    assert!(
        captured.len() <= t,
        "must be strictly below quorum (<= t captured shares)"
    );
    // Build t + 1 anchor points: (0, arbitrary_secret) + all `captured` shares
    // (padded with arbitrary deterministic points if captured.len() < t).
    let mut xs = Vec::with_capacity(t + 1);
    let mut ys = Vec::with_capacity(t + 1);
    xs.push(Fp::ZERO);
    ys.push(arbitrary_secret);
    for s in captured {
        xs.push(Fp::new(s.party_id as u64));
        ys.push(s.value);
    }
    let mut pad_id = 1usize;
    while xs.len() < t + 1 {
        let px = Fp::new(pad_id as u64);
        if !xs.contains(&px) {
            xs.push(px);
            ys.push(Fp::new(777));
        }
        pad_id += 1;
    }

    // Evaluate this unique degree-t polynomial at every party x = 1..=n.
    (1..=n)
        .map(|id| Share {
            party_id: id,
            value: lagrange_eval(&xs, &ys, Fp::new(id as u64)),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use lc_minicrypt::entropy::{OsEntropy, ShakeRng};

    fn test_mesh(n: usize, bytes_per_link: usize, rng: &mut ShakeRng) -> OtpMesh {
        OtpMesh::from_tape_factory(n, |_i, _j| {
            let mut key = vec![0u8; bytes_per_link];
            rng.fill_bytes(&mut key);
            (OtpTape::new(key.clone()), OtpTape::new(key))
        })
    }

    #[test]
    fn bgw_arithmetic_over_otp_and_zero_bit_leakage_proof() {
        let mut rng = ShakeRng::from_seed(b"bgw-test");
        let n = 5;
        let t = 2;
        let mut mesh = test_mesh(n, 4096, &mut rng);

        let secret_a = Fp::new(123_456_789);
        let secret_b = Fp::new(987_654_321);
        let shares_a = shamir_share(secret_a, n, t, &mut rng);
        let shares_b = shamir_share(secret_b, n, t, &mut rng);

        // Addition
        let sum_shares = mpc_add(&shares_a, &shares_b);
        assert_eq!(shamir_reconstruct(&sum_shares[..3]), secret_a + secret_b);

        // Real BGW Multiplication over OTP + Carter-Wegman links
        let prod_shares = bgw_multiply(&mut mesh, &shares_a, &shares_b, t, &mut rng).unwrap();
        assert_eq!(shamir_reconstruct(&prod_shares[..3]), secret_a * secret_b);
        assert_eq!(shamir_reconstruct(&prod_shares[2..5]), secret_a * secret_b);
        assert!(mesh.total_otp_bytes_burned > 0);

        // Zero-bit leakage proof: hack t = 2 nodes and verify ANY alternative secret fits identically!
        let stolen = &shares_a[..2];
        for fake in [Fp::ZERO, Fp::new(42), Fp::new(999_999_999_999)] {
            let alt_world = construct_consistent_world_for_any_secret(stolen, n, t, fake);
            assert_eq!(alt_world[0], stolen[0]);
            assert_eq!(alt_world[1], stolen[1]);
            assert_eq!(shamir_reconstruct(&alt_world[..3]), fake);
        }
        // Direct OsEntropy sharing (bypasses 64-byte ShakeRng DRBG bottleneck)
        let os_shares = shamir_share(secret_a, n, t, &mut OsEntropy);
        assert_eq!(shamir_reconstruct(&os_shares[..3]), secret_a);
        let (rec, liars) = reconstruct_verified_byzantine(&os_shares, t).unwrap();
        assert_eq!(rec, secret_a);
        assert!(liars.is_empty());

        // M9: duplicate party_id & party_id==0 MUST fail gracefully (no divide-by-zero panic!)
        let mut dup = os_shares.clone();
        dup[1].party_id = dup[0].party_id;
        assert_eq!(
            reconstruct_verified_byzantine(&dup, t),
            Err(MpcByzantineError::InvalidOrDuplicatePartyId)
        );
        let mut zero_id = os_shares.clone();
        zero_id[0].party_id = 0;
        assert_eq!(
            reconstruct_verified_byzantine(&zero_id, t),
            Err(MpcByzantineError::InvalidOrDuplicatePartyId)
        );

        // M9: unique decoding bound rejects ambiguous (n=5, t=1) with 2 liars agreeing on fake poly
        let s1 = shamir_share(Fp::new(100), 5, 1, &mut OsEntropy);
        let mut fake_s1 = shamir_share(Fp::new(999), 5, 1, &mut OsEntropy);
        let mut mixed = s1.clone();
        // Make shares 3 and 4 lie on fake_s1 sharing point with share 2 (3 agree on s1, 3 on fake -> tie!)
        let xs = [Fp::new(3), Fp::new(4)];
        let ys = [s1[2].value, fake_s1[3].value];
        fake_s1[4].value = lagrange_eval(&xs, &ys, Fp::new(5));
        mixed[3] = fake_s1[3];
        mixed[4] = fake_s1[4];
        assert_eq!(
            reconstruct_verified_byzantine(&mixed, 1),
            Err(MpcByzantineError::NoConsistentQuorum)
        );
    }
}
