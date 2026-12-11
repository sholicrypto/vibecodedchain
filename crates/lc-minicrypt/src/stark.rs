//! Standalone Lab Primitive: DEEP-FRI STARK IOP over Goldilocks `F_p` / `F_{p^2}` + `SHAKE256`.
//!
//! v0.5.1 Status & Honest Threat Model:
//! - Quarantined to the standalone `lab` and unit tests (NOT part of ledger consensus).
//! - **Not full formal zero-knowledge yet:** trace polynomials include random blinding (`Z_H * B_k`)
//!   and every Merkle leaf is salted with 16 random bytes (blocking naive trace interpolation and
//!   leaf-hash dictionary lookups), **but** `C(x)` and FRI layers are not independently blinded and
//!   `final_acc` is a 64-bit Goldilocks demo accumulator, NOT a hiding private-note commitment.
//! - **Range-checked solvency (31-bit bounds on `amount`, `final_sender`, AND `init_receiver`):**
//!   `0 <= amount, final_sender, init_receiver < 2^31` mathematically prevents mod-`p` balance
//!   wraparound on BOTH sender and receiver columns.
//! - **Provable vs. conjectured soundness (`rho = 1/16`, `NUM_FRI_QUERIES = 64`):**
//!   - Provable Johnson-bound query error: `(sqrt(rho))^64 = (1/4)^64 = 2^-128`.
//!   - Conjectured proximity gap up to capacity (`1 - rho`): `rho^64 = 2^-256` (capped by `F_{p^2}`).
//! - Zero elliptic curves, zero pairings, zero trusted setup, zero algebraic hash functions.

use crate::entropy::{EntropySource, ShakeRng};
use crate::field::{Fp, Fp2, eval_base_poly_at_fp2, eval_on_coset, interpolate_subgroup};
use crate::keccak::{Hash256, Transcript};
use crate::merkle::{MerkleProof, MerkleTree};

pub const TRACE_LEN: usize = 32;
pub const LOG_TRACE_LEN: u32 = 5;
/// Random blinding coefficients per trace column (defeats naive Lagrange trace interpolation).
pub const BLIND_COEFFS: usize = 68;
/// FRI starting degree bound: `deg(T~_k) <= 99`, quadratic AIR quotients `deg(C) <= 167 < 256`.
pub const MAX_DEGREE_BOUND: usize = 256;
pub const NUM_FRI_ROUNDS: usize = 8; // log2(256) = 8 folds -> degree-0 constant
pub const BLOWUP_FACTOR: usize = 16; // rho = 1/16
pub const LDE_DOMAIN_LEN: usize = MAX_DEGREE_BOUND * BLOWUP_FACTOR; // 4096
pub const LOG_LDE_LEN: u32 = 12;
/// Index step on LDE domain corresponding to multiplying by `omega_H`: `4096 / 32 = 128`.
const LDE_TRACE_STEP: usize = LDE_DOMAIN_LEN / TRACE_LEN; // 128
pub const NUM_COLS: usize = 9;
pub const NUM_CONSTRAINTS: usize = 17;
/// 64 FRI queries -> provable Johnson-bound query error `(sqrt(1/16))^64 = 2^-128`.
pub const NUM_FRI_QUERIES: usize = 64;
pub const MAX_AMOUNT_BITS: usize = TRACE_LEN - 1; // 31 bits (< 2^31)
pub const LEAF_SALT_LEN: usize = 16;

/// Public statement verified by the lab STARK IOP (prototype: not full formal ZK yet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarkPublicInputs {
    pub total_supply: Fp,
    pub init_acc: Fp,
    pub final_acc: Fp,
}

/// Private witness held only by the prover.
#[derive(Clone, Copy, Debug)]
pub struct TransferWitness {
    pub init_sender: u64,
    pub init_receiver: u64,
    pub amount: u64,
    pub init_acc: Fp,
}

/// Complete trace table: 9 columns x 32 rows.
#[derive(Clone, Debug)]
pub struct ExecutionTrace {
    pub cols: [Vec<Fp>; NUM_COLS],
    pub public_inputs: StarkPublicInputs,
}

impl ExecutionTrace {
    /// Builds a valid causal transition execution trace from a private witness.
    pub fn build(w: TransferWitness) -> Result<Self, &'static str> {
        let max_val = (1u64 << MAX_AMOUNT_BITS) - 1;
        if w.amount > max_val {
            return Err("transfer amount exceeds 31-bit solvency bound");
        }
        if w.init_receiver > max_val {
            return Err("receiver balance exceeds 31-bit solvency bound");
        }
        if w.amount > w.init_sender {
            return Err("insufficient sender balance (solvency violation)");
        }
        let final_sender = w.init_sender - w.amount;
        if final_sender > max_val {
            return Err("remaining sender balance exceeds 31-bit solvency bound");
        }

        let mut cols: [Vec<Fp>; NUM_COLS] = core::array::from_fn(|_| vec![Fp::ZERO; TRACE_LEN]);
        let mut sender = Fp::new(w.init_sender);
        let mut receiver = Fp::new(w.init_receiver);
        let mut pow2 = Fp::ONE;
        let mut acc = w.init_acc;
        let mut rem_acc = Fp::ZERO;
        let mut recv_rem = Fp::new(w.init_receiver);

        for i in 0..TRACE_LEN {
            let bit_u64 = if i < MAX_AMOUNT_BITS {
                (w.amount >> i) & 1
            } else {
                0
            };
            let rem_bit_u64 = if i < MAX_AMOUNT_BITS {
                (final_sender >> i) & 1
            } else {
                0
            };
            let recv_bit_u64 = if i < MAX_AMOUNT_BITS {
                (w.init_receiver >> i) & 1
            } else {
                0
            };
            let bit = Fp::new(bit_u64);
            let rem_bit = Fp::new(rem_bit_u64);
            let recv_bit = Fp::new(recv_bit_u64);

            cols[0][i] = sender;
            cols[1][i] = receiver;
            cols[2][i] = bit;
            cols[3][i] = pow2;
            cols[4][i] = acc;
            cols[5][i] = rem_bit;
            cols[6][i] = rem_acc;
            cols[7][i] = recv_bit;
            cols[8][i] = recv_rem;

            if i + 1 < TRACE_LEN {
                let delta = bit * pow2;
                let next_sender = sender - delta;
                let next_receiver = receiver + delta;
                let next_acc = acc.square()
                    + next_sender * Fp::new(17)
                    + next_receiver * Fp::new(31)
                    + bit * Fp::new(7)
                    + Fp::new(13);
                let next_rem_acc = rem_acc + rem_bit * pow2;
                let next_recv_rem = recv_rem - recv_bit * pow2;

                sender = next_sender;
                receiver = next_receiver;
                pow2 = pow2 + pow2;
                acc = next_acc;
                rem_acc = next_rem_acc;
                recv_rem = next_recv_rem;
            }
        }

        let public_inputs = StarkPublicInputs {
            total_supply: Fp::new(w.init_sender) + Fp::new(w.init_receiver),
            init_acc: w.init_acc,
            final_acc: cols[4][TRACE_LEN - 1],
        };

        Ok(Self {
            cols,
            public_inputs,
        })
    }

    pub fn from_raw(cols: [Vec<Fp>; NUM_COLS], public_inputs: StarkPublicInputs) -> Self {
        Self {
            cols,
            public_inputs,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriLayerOpening {
    pub val_pos: Fp2,
    pub salt_pos: [u8; LEAF_SALT_LEN],
    pub proof_pos: MerkleProof,
    pub val_neg: Fp2,
    pub salt_neg: [u8; LEAF_SALT_LEN],
    pub proof_neg: MerkleProof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkQueryOpening {
    pub index: usize,
    pub trace_row: [Fp; NUM_COLS],
    pub trace_salt: [u8; LEAF_SALT_LEN],
    pub trace_proof: MerkleProof,
    pub comp_val: Fp2,
    pub comp_salt: [u8; LEAF_SALT_LEN],
    pub comp_proof: MerkleProof,
    pub fri_layers: Vec<FriLayerOpening>,
}

/// Complete Pure-Hash Blinded DEEP-FRI STARK Proof over `F_{p^2}` (standalone lab primitive).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkProof {
    pub public_inputs: StarkPublicInputs,
    pub trace_root: Hash256,
    pub comp_root: Hash256,
    /// Out-of-domain evaluations `T~_k(z)` and `T~_k(z * omega_H)` in 128-bit `F_{p^2}`.
    pub ood_trace_curr: [Fp2; NUM_COLS],
    pub ood_trace_next: [Fp2; NUM_COLS],
    /// Out-of-domain evaluation `C(z)` in `F_{p^2}`.
    pub ood_comp: Fp2,
    /// Merkle roots of all 8 FRI folding rounds.
    pub fri_roots: Vec<Hash256>,
    /// Final collapsed constant in `F_{p^2}` after 8 folds.
    pub fri_final_constant: Fp2,
    /// 64 random query openings proving proximity + DEEP consistency.
    pub queries: Vec<StarkQueryOpening>,
}

impl StarkProof {
    /// Exact serialized byte length of this proof (no stale magic constants).
    pub fn approx_byte_len(&self) -> usize {
        let mut total = 3 * 8 // public_inputs (3 x Fp)
            + 2 * 32 // trace_root + comp_root
            + (2 * NUM_COLS + 1) * 16 // ood_trace_curr + ood_trace_next + ood_comp
            + 4 + self.fri_roots.len() * 32 // fri_roots length + roots
            + 16 // fri_final_constant
            + 4; // queries length
        for q in &self.queries {
            total += 8 // index
                + NUM_COLS * 8 // trace_row
                + LEAF_SALT_LEN // trace_salt
                + 8 + 4 + q.trace_proof.siblings.len() * 32 // trace_proof
                + 16 // comp_val
                + LEAF_SALT_LEN // comp_salt
                + 8 + 4 + q.comp_proof.siblings.len() * 32 // comp_proof
                + 4; // fri_layers length
            for fl in &q.fri_layers {
                total += 16 + LEAF_SALT_LEN + 8 + 4 + fl.proof_pos.siblings.len() * 32;
                total += 16 + LEAF_SALT_LEN + 8 + 4 + fl.proof_neg.siblings.len() * 32;
            }
        }
        total
    }
}

fn serialize_salted_row(row: &[Fp; NUM_COLS], salt: &[u8; LEAF_SALT_LEN]) -> Vec<u8> {
    let mut b = Vec::with_capacity(NUM_COLS * 8 + LEAF_SALT_LEN);
    for v in row {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(salt);
    b
}

fn serialize_salted_fp2(val: Fp2, salt: &[u8; LEAF_SALT_LEN]) -> [u8; 16 + LEAF_SALT_LEN] {
    let mut b = [0u8; 16 + LEAF_SALT_LEN];
    b[0..16].copy_from_slice(&val.to_le_bytes());
    b[16..].copy_from_slice(salt);
    b
}

fn random_salt<E: EntropySource + ?Sized>(rng: &mut E) -> [u8; LEAF_SALT_LEN] {
    let mut s = [0u8; LEAF_SALT_LEN];
    rng.fill_bytes(&mut s);
    s
}

fn squeeze_fp(transcript: &mut Transcript, label: &[u8]) -> Fp {
    loop {
        let v = transcript.challenge_u64(label);
        if v < crate::field::GOLDILOCKS_MODULUS {
            return Fp(v);
        }
    }
}

fn squeeze_fp2(transcript: &mut Transcript, label: &[u8]) -> Fp2 {
    Fp2::new(squeeze_fp(transcript, label), squeeze_fp(transcript, label))
}

fn squeeze_ood_point_fp2(transcript: &mut Transcript) -> Fp2 {
    let g_inv = Fp2::from_base(Fp::GENERATOR.inv());
    loop {
        let z = squeeze_fp2(transcript, b"ood-z-fp2");
        if z == Fp2::ZERO {
            continue;
        }
        // Strictly outside H and outside LDE coset g * D (and ensure non-base extension element!)
        if z.c1 == Fp::ZERO {
            continue;
        }
        if z.pow(TRACE_LEN as u64) == Fp2::ONE {
            continue;
        }
        if (z * g_inv).pow(LDE_DOMAIN_LEN as u64) == Fp2::ONE {
            continue;
        }
        return z;
    }
}

/// Evaluates the 17 AIR quotient constraints in 128-bit `F_{p^2}` at point `x in F_{p^2}`.
fn eval_air_composition_fp2(
    x: Fp2,
    curr: &[Fp2; NUM_COLS],
    next: &[Fp2; NUM_COLS],
    pub_in: &StarkPublicInputs,
    alphas: &[Fp2; NUM_CONSTRAINTS],
) -> Fp2 {
    let omega_h = Fp::two_adic_root(LOG_TRACE_LEN);
    let last_h = Fp2::from_base(omega_h.pow((TRACE_LEN - 1) as u64));

    let x_n_minus_1 = x.pow(TRACE_LEN as u64) - Fp2::ONE;
    let z_h_inv = x_n_minus_1.inv();
    let z_trans_inv = (x - last_h) * z_h_inv;
    let b_first_inv = (x - Fp2::ONE).inv();
    let b_last_inv = (x - last_h).inv();

    let total_supply = Fp2::from_base(pub_in.total_supply);
    let init_acc = Fp2::from_base(pub_in.init_acc);
    let final_acc = Fp2::from_base(pub_in.final_acc);
    let c17 = Fp2::from_base(Fp::new(17));
    let c31 = Fp2::from_base(Fp::new(31));
    let c7 = Fp2::from_base(Fp::new(7));
    let c13 = Fp2::from_base(Fp::new(13));

    // Everywhere-on-H constraints (divided by Z_H)
    let e0 = curr[2] * (curr[2] - Fp2::ONE) * z_h_inv;
    let e1 = curr[5] * (curr[5] - Fp2::ONE) * z_h_inv;
    let e2 = (curr[0] + curr[1] - total_supply) * z_h_inv;
    let e3 = curr[7] * (curr[7] - Fp2::ONE) * z_h_inv;

    // Transition constraints on H \ {last} (divided by Z_trans)
    let delta = curr[2] * curr[3];
    let r0 = (next[3] - (curr[3] + curr[3])) * z_trans_inv;
    let r1 = (next[0] - (curr[0] - delta)) * z_trans_inv;
    let r2 = (next[1] - (curr[1] + delta)) * z_trans_inv;
    let expected_acc = curr[4].square() + next[0] * c17 + next[1] * c31 + curr[2] * c7 + c13;
    let r3 = (next[4] - expected_acc) * z_trans_inv;
    let r4 = (next[6] - (curr[6] + curr[5] * curr[3])) * z_trans_inv;
    let r5 = (next[8] - (curr[8] - curr[7] * curr[3])) * z_trans_inv;

    // Boundary constraints at i = 0 (x = 1)
    let b0 = (curr[3] - Fp2::ONE) * b_first_inv;
    let b1 = (curr[4] - init_acc) * b_first_inv;
    let b2 = curr[6] * b_first_inv;
    let b5 = (curr[8] - curr[1]) * b_first_inv;

    // Boundary constraints at i = N - 1 (x = omega_H^(N-1))
    let b3 = (curr[4] - final_acc) * b_last_inv;
    let b4 = (curr[6] - curr[0]) * b_last_inv;
    let b6 = curr[8] * b_last_inv;

    let qs = [e0, e1, e2, e3, r0, r1, r2, r3, r4, r5, b0, b1, b2, b3, b4, b5, b6];
    let mut sum = Fp2::ZERO;
    for i in 0..NUM_CONSTRAINTS {
        sum += alphas[i] * qs[i];
    }
    sum
}

/// Evaluates the DEEP quotient polynomial `Q(x) in F_{p^2}` at coset point `x in F_p`.
fn eval_deep_point_fp2(
    x: Fp,
    trace_row: &[Fp; NUM_COLS],
    comp_val: Fp2,
    z: Fp2,
    z_next: Fp2,
    ood_curr: &[Fp2; NUM_COLS],
    ood_next: &[Fp2; NUM_COLS],
    ood_comp: Fp2,
    betas: &[Fp2; 2 * NUM_COLS + 1],
) -> Fp2 {
    let x2 = Fp2::from_base(x);
    let inv_x_z = (x2 - z).inv();
    let inv_x_z_next = (x2 - z_next).inv();
    let mut acc = Fp2::ZERO;
    for k in 0..NUM_COLS {
        let tk = Fp2::from_base(trace_row[k]);
        acc += betas[k] * (tk - ood_curr[k]) * inv_x_z;
        acc += betas[NUM_COLS + k] * (tk - ood_next[k]) * inv_x_z_next;
    }
    acc += betas[2 * NUM_COLS] * (comp_val - ood_comp) * inv_x_z;
    acc
}

/// Computes blinded trace polynomial `T~_k(x) = T_k(x) + (x^N - 1) * B_k(x)` of degree < N + BLIND_COEFFS.
fn blind_trace_poly<E: EntropySource + ?Sized>(base_poly: &[Fp], rng: &mut E) -> Vec<Fp> {
    debug_assert_eq!(base_poly.len(), TRACE_LEN);
    let blind: Vec<Fp> = (0..BLIND_COEFFS).map(|_| Fp::random(rng)).collect();
    let mut out = vec![Fp::ZERO; TRACE_LEN + BLIND_COEFFS];
    for i in 0..TRACE_LEN {
        out[i] = base_poly[i];
    }
    // Add (x^TRACE_LEN - 1) * blind(x)
    for j in 0..BLIND_COEFFS {
        out[j] -= blind[j];
        out[j + TRACE_LEN] += blind[j];
    }
    out
}

/// Generates a Pure-Hash DEEP-FRI STARK proof with fresh OS-seeded entropy (1 `/dev/urandom` read).
pub fn stark_prove(trace: &ExecutionTrace) -> StarkProof {
    let mut entropy = ShakeRng::from_os();
    stark_prove_with_entropy(trace, &mut entropy)
}

/// Generates a Pure-Hash Blinded DEEP-FRI STARK proof using explicit `ShakeRng` (for deterministic tests).
pub fn stark_prove_with_rng(trace: &ExecutionTrace, rng: &mut ShakeRng) -> StarkProof {
    stark_prove_with_entropy(trace, rng)
}

/// Generates a Pure-Hash Blinded DEEP-FRI STARK proof using any [`EntropySource`].
pub fn stark_prove_with_entropy<E: EntropySource + ?Sized>(
    trace: &ExecutionTrace,
    rng: &mut E,
) -> StarkProof {
    let pub_in = trace.public_inputs;
    let omega_h = Fp::two_adic_root(LOG_TRACE_LEN);
    let omega_d = Fp::two_adic_root(LOG_LDE_LEN);
    let coset_shift = Fp::GENERATOR;

    // 1. Interpolate each trace column over H, add trace blinding Z_H(x)*B_k(x),
    //    and compute Low-Degree Extension on coset g * D (size 4096).
    let mut trace_polys: Vec<Vec<Fp>> = Vec::with_capacity(NUM_COLS);
    let mut trace_lde: Vec<Vec<Fp>> = Vec::with_capacity(NUM_COLS);
    for col in &trace.cols {
        let base_poly = interpolate_subgroup(col);
        let blinded_poly = blind_trace_poly(&base_poly, rng);
        let lde = eval_on_coset(&blinded_poly, LDE_DOMAIN_LEN, coset_shift);
        trace_polys.push(blinded_poly);
        trace_lde.push(lde);
    }

    // 2. Commit salted blinded trace LDE rows in a pure SHAKE256 Merkle tree.
    let mut trace_rows: Vec<[Fp; NUM_COLS]> = Vec::with_capacity(LDE_DOMAIN_LEN);
    let mut trace_salts: Vec<[u8; LEAF_SALT_LEN]> = Vec::with_capacity(LDE_DOMAIN_LEN);
    let mut trace_raw_leaves: Vec<Vec<u8>> = Vec::with_capacity(LDE_DOMAIN_LEN);
    for j in 0..LDE_DOMAIN_LEN {
        let row: [Fp; NUM_COLS] = core::array::from_fn(|k| trace_lde[k][j]);
        let salt = random_salt(rng);
        trace_raw_leaves.push(serialize_salted_row(&row, &salt));
        trace_rows.push(row);
        trace_salts.push(salt);
    }
    let trace_tree = MerkleTree::from_raw_leaves(&trace_raw_leaves);
    let trace_root = trace_tree.root();

    // 3. Fiat-Shamir transcript (SHAKE256): squeeze 128-bit F_{p^2} constraint alphas.
    let mut transcript = Transcript::new(b"VIBECODED-LAB-DEEP-FRI-STARK-V5-FP2");
    transcript.absorb_u64(b"total_supply", pub_in.total_supply.as_u64());
    transcript.absorb_u64(b"init_acc", pub_in.init_acc.as_u64());
    transcript.absorb_u64(b"final_acc", pub_in.final_acc.as_u64());
    transcript.absorb_bytes(b"trace_root", &trace_root.0);

    let alphas: [Fp2; NUM_CONSTRAINTS] =
        core::array::from_fn(|_| squeeze_fp2(&mut transcript, b"alpha-fp2"));

    // 4. Evaluate Composition Polynomial C(x) in F_{p^2} on coset g * D (with per-leaf salts).
    let mut comp_lde = Vec::with_capacity(LDE_DOMAIN_LEN);
    let mut comp_salts = Vec::with_capacity(LDE_DOMAIN_LEN);
    let mut comp_raw_leaves = Vec::with_capacity(LDE_DOMAIN_LEN);
    let mut x = coset_shift;
    for j in 0..LDE_DOMAIN_LEN {
        let next_j = (j + LDE_TRACE_STEP) % LDE_DOMAIN_LEN;
        let curr_fp2: [Fp2; NUM_COLS] = core::array::from_fn(|k| Fp2::from_base(trace_rows[j][k]));
        let next_fp2: [Fp2; NUM_COLS] =
            core::array::from_fn(|k| Fp2::from_base(trace_rows[next_j][k]));
        let c_val = eval_air_composition_fp2(
            Fp2::from_base(x),
            &curr_fp2,
            &next_fp2,
            &pub_in,
            &alphas,
        );
        let salt = random_salt(rng);
        comp_raw_leaves.push(serialize_salted_fp2(c_val, &salt).to_vec());
        comp_lde.push(c_val);
        comp_salts.push(salt);
        x *= omega_d;
    }

    let comp_tree = MerkleTree::from_raw_leaves(&comp_raw_leaves);
    let comp_root = comp_tree.root();
    transcript.absorb_bytes(b"comp_root", &comp_root.0);

    // 5. DEEP-ALI over 128-bit F_{p^2}: sample OOD z and evaluate T~_k(z), T~_k(z*omega_H), C(z).
    let z = squeeze_ood_point_fp2(&mut transcript);
    let z_next = z * Fp2::from_base(omega_h);
    let ood_trace_curr: [Fp2; NUM_COLS] =
        core::array::from_fn(|k| eval_base_poly_at_fp2(&trace_polys[k], z));
    let ood_trace_next: [Fp2; NUM_COLS] =
        core::array::from_fn(|k| eval_base_poly_at_fp2(&trace_polys[k], z_next));
    let ood_comp = eval_air_composition_fp2(z, &ood_trace_curr, &ood_trace_next, &pub_in, &alphas);

    for k in 0..NUM_COLS {
        transcript.absorb_bytes(b"ood_curr", &ood_trace_curr[k].to_le_bytes());
        transcript.absorb_bytes(b"ood_next", &ood_trace_next[k].to_le_bytes());
    }
    transcript.absorb_bytes(b"ood_comp", &ood_comp.to_le_bytes());

    // 6. Build DEEP composition polynomial Q(x) in F_{p^2} on g * D (degree < 256).
    let betas: [Fp2; 2 * NUM_COLS + 1] =
        core::array::from_fn(|_| squeeze_fp2(&mut transcript, b"deep-beta-fp2"));

    let mut current_layer = Vec::with_capacity(LDE_DOMAIN_LEN);
    let mut x = coset_shift;
    for j in 0..LDE_DOMAIN_LEN {
        current_layer.push(eval_deep_point_fp2(
            x,
            &trace_rows[j],
            comp_lde[j],
            z,
            z_next,
            &ood_trace_curr,
            &ood_trace_next,
            ood_comp,
            &betas,
        ));
        x *= omega_d;
    }

    // 7. FRI Commit Phase: 8 folding rounds over F_{p^2} until degree 0 (constant), salted leaves.
    let inv_two = Fp2::from_base(Fp::TWO.inv());
    let mut fri_layers_evals: Vec<Vec<Fp2>> = Vec::with_capacity(NUM_FRI_ROUNDS);
    let mut fri_layers_salts: Vec<Vec<[u8; LEAF_SALT_LEN]>> = Vec::with_capacity(NUM_FRI_ROUNDS);
    let mut fri_trees: Vec<MerkleTree> = Vec::with_capacity(NUM_FRI_ROUNDS);
    let mut fri_roots: Vec<Hash256> = Vec::with_capacity(NUM_FRI_ROUNDS);

    let mut cur_shift = coset_shift;
    let mut cur_omega = omega_d;

    for _round in 0..NUM_FRI_ROUNDS {
        let mut salts = Vec::with_capacity(current_layer.len());
        let mut raw_leaves = Vec::with_capacity(current_layer.len());
        for &v in &current_layer {
            let s = random_salt(rng);
            raw_leaves.push(serialize_salted_fp2(v, &s).to_vec());
            salts.push(s);
        }
        let tree = MerkleTree::from_raw_leaves(&raw_leaves);
        let root = tree.root();
        transcript.absorb_bytes(b"fri_root", &root.0);
        let gamma = squeeze_fp2(&mut transcript, b"fri-gamma-fp2");

        fri_layers_evals.push(current_layer.clone());
        fri_layers_salts.push(salts);
        fri_trees.push(tree);
        fri_roots.push(root);

        let half = current_layer.len() / 2;
        let mut next_layer = Vec::with_capacity(half);
        let mut x = cur_shift;
        for j in 0..half {
            let f_pos = current_layer[j];
            let f_neg = current_layer[j + half];
            let even = (f_pos + f_neg) * inv_two;
            let odd = (f_pos - f_neg) * Fp2::from_base((Fp::TWO * x).inv());
            next_layer.push(even + gamma * odd);
            x *= cur_omega;
        }

        current_layer = next_layer;
        cur_shift = cur_shift.square();
        cur_omega = cur_omega.square();
    }

    let fri_final_constant = current_layer[0];
    transcript.absorb_bytes(b"fri_final", &fri_final_constant.to_le_bytes());

    // 8. FRI Query Phase: open NUM_FRI_QUERIES = 64 random coset positions.
    let mut queries = Vec::with_capacity(NUM_FRI_QUERIES);
    for _ in 0..NUM_FRI_QUERIES {
        let idx0 = (transcript.challenge_u64(b"fri-query") as usize) % LDE_DOMAIN_LEN;
        let mut fri_openings = Vec::with_capacity(NUM_FRI_ROUNDS);
        let mut cur_idx = idx0;
        for r in 0..NUM_FRI_ROUNDS {
            let layer_len = fri_layers_evals[r].len();
            let half = layer_len / 2;
            let pos = cur_idx % half;
            let neg = pos + half;
            fri_openings.push(FriLayerOpening {
                val_pos: fri_layers_evals[r][pos],
                salt_pos: fri_layers_salts[r][pos],
                proof_pos: fri_trees[r].open(pos),
                val_neg: fri_layers_evals[r][neg],
                salt_neg: fri_layers_salts[r][neg],
                proof_neg: fri_trees[r].open(neg),
            });
            cur_idx = pos;
        }
        queries.push(StarkQueryOpening {
            index: idx0,
            trace_row: trace_rows[idx0],
            trace_salt: trace_salts[idx0],
            trace_proof: trace_tree.open(idx0),
            comp_val: comp_lde[idx0],
            comp_salt: comp_salts[idx0],
            comp_proof: comp_tree.open(idx0),
            fri_layers: fri_openings,
        });
    }

    StarkProof {
        public_inputs: pub_in,
        trace_root,
        comp_root,
        ood_trace_curr,
        ood_trace_next,
        ood_comp,
        fri_roots,
        fri_final_constant,
        queries,
    }
}

/// Verifies a Pure-Hash Blinded DEEP-FRI STARK proof over 128-bit `F_{p^2}` (standalone lab primitive).
pub fn stark_verify(proof: &StarkProof) -> bool {
    if proof.fri_roots.len() != NUM_FRI_ROUNDS || proof.queries.len() != NUM_FRI_QUERIES {
        return false;
    }

    let pub_in = &proof.public_inputs;
    let omega_h = Fp::two_adic_root(LOG_TRACE_LEN);
    let omega_d = Fp::two_adic_root(LOG_LDE_LEN);
    let coset_shift = Fp::GENERATOR;

    let mut transcript = Transcript::new(b"VIBECODED-LAB-DEEP-FRI-STARK-V5-FP2");
    transcript.absorb_u64(b"total_supply", pub_in.total_supply.as_u64());
    transcript.absorb_u64(b"init_acc", pub_in.init_acc.as_u64());
    transcript.absorb_u64(b"final_acc", pub_in.final_acc.as_u64());
    transcript.absorb_bytes(b"trace_root", &proof.trace_root.0);

    let alphas: [Fp2; NUM_CONSTRAINTS] =
        core::array::from_fn(|_| squeeze_fp2(&mut transcript, b"alpha-fp2"));

    transcript.absorb_bytes(b"comp_root", &proof.comp_root.0);

    let z = squeeze_ood_point_fp2(&mut transcript);
    let z_next = z * Fp2::from_base(omega_h);

    let expected_ood_comp = eval_air_composition_fp2(
        z,
        &proof.ood_trace_curr,
        &proof.ood_trace_next,
        pub_in,
        &alphas,
    );
    if expected_ood_comp != proof.ood_comp {
        return false;
    }

    for k in 0..NUM_COLS {
        transcript.absorb_bytes(b"ood_curr", &proof.ood_trace_curr[k].to_le_bytes());
        transcript.absorb_bytes(b"ood_next", &proof.ood_trace_next[k].to_le_bytes());
    }
    transcript.absorb_bytes(b"ood_comp", &proof.ood_comp.to_le_bytes());

    let betas: [Fp2; 2 * NUM_COLS + 1] =
        core::array::from_fn(|_| squeeze_fp2(&mut transcript, b"deep-beta-fp2"));

    let mut gammas = Vec::with_capacity(NUM_FRI_ROUNDS);
    for root in &proof.fri_roots {
        transcript.absorb_bytes(b"fri_root", &root.0);
        gammas.push(squeeze_fp2(&mut transcript, b"fri-gamma-fp2"));
    }
    transcript.absorb_bytes(b"fri_final", &proof.fri_final_constant.to_le_bytes());

    let inv_two = Fp2::from_base(Fp::TWO.inv());
    for q in &proof.queries {
        let expected_idx = (transcript.challenge_u64(b"fri-query") as usize) % LDE_DOMAIN_LEN;
        if q.index != expected_idx || q.fri_layers.len() != NUM_FRI_ROUNDS {
            return false;
        }
        // Strict Merkle proof depth & index validation
        if q.trace_proof.index != expected_idx
            || q.trace_proof.siblings.len() != (LOG_LDE_LEN as usize)
            || q.comp_proof.index != expected_idx
            || q.comp_proof.siblings.len() != (LOG_LDE_LEN as usize)
        {
            return false;
        }
        if !MerkleTree::verify_raw(
            &proof.trace_root,
            &serialize_salted_row(&q.trace_row, &q.trace_salt),
            &q.trace_proof,
        ) {
            return false;
        }
        if !MerkleTree::verify_raw(
            &proof.comp_root,
            &serialize_salted_fp2(q.comp_val, &q.comp_salt),
            &q.comp_proof,
        ) {
            return false;
        }

        let x0 = coset_shift * omega_d.pow(expected_idx as u64);
        let mut expected_val = eval_deep_point_fp2(
            x0,
            &q.trace_row,
            q.comp_val,
            z,
            z_next,
            &proof.ood_trace_curr,
            &proof.ood_trace_next,
            proof.ood_comp,
            &betas,
        );

        let mut cur_idx = expected_idx;
        let mut cur_domain_len = LDE_DOMAIN_LEN;
        let mut cur_shift = coset_shift;
        let mut cur_omega = omega_d;

        for (r, opening) in q.fri_layers.iter().enumerate() {
            let expected_depth = (LOG_LDE_LEN as usize) - r;
            let half = cur_domain_len / 2;
            let pos = cur_idx % half;
            let neg = pos + half;

            if opening.proof_pos.index != pos
                || opening.proof_neg.index != neg
                || opening.proof_pos.siblings.len() != expected_depth
                || opening.proof_neg.siblings.len() != expected_depth
            {
                return false;
            }
            if !MerkleTree::verify_raw(
                &proof.fri_roots[r],
                &serialize_salted_fp2(opening.val_pos, &opening.salt_pos),
                &opening.proof_pos,
            ) {
                return false;
            }
            if !MerkleTree::verify_raw(
                &proof.fri_roots[r],
                &serialize_salted_fp2(opening.val_neg, &opening.salt_neg),
                &opening.proof_neg,
            ) {
                return false;
            }

            let opened_at_cur = if cur_idx < half {
                opening.val_pos
            } else {
                opening.val_neg
            };
            if opened_at_cur != expected_val {
                return false;
            }

            let x_pos = cur_shift * cur_omega.pow(pos as u64);
            let even = (opening.val_pos + opening.val_neg) * inv_two;
            let odd = (opening.val_pos - opening.val_neg) * Fp2::from_base((Fp::TWO * x_pos).inv());
            expected_val = even + gammas[r] * odd;

            cur_idx = pos;
            cur_domain_len = half;
            cur_shift = cur_shift.square();
            cur_omega = cur_omega.square();
        }

        if expected_val != proof.fri_final_constant {
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::lagrange_eval;

    #[test]
    fn stark_valid_private_transfer_verifies_and_hides_witness_via_blinding() {
        let trace = ExecutionTrace::build(TransferWitness {
            init_sender: 1_000_000,
            init_receiver: 250_000,
            amount: 314_159,
            init_acc: Fp::new(0xCAFE_BABE_1337),
        })
        .expect("valid witness");

        let p1 = stark_prove(&trace);
        let p2 = stark_prove(&trace);
        assert!(stark_verify(&p1), "blinded F_p2 STARK proof #1 must verify");
        assert!(stark_verify(&p2), "blinded F_p2 STARK proof #2 must verify");

        // Fresh blinding produces completely distinct trace roots on each prove call.
        assert_ne!(p1.trace_root, p2.trace_root);

        // Attempting Lagrange interpolation of 64 opened coset rows
        // CANNOT recover `init_sender = 1_000_000` at x = 1!
        let omega_d = Fp::two_adic_root(LOG_LDE_LEN);
        let mut xs = Vec::new();
        let mut ys = Vec::new();
        for q in &p1.queries {
            let x = Fp::GENERATOR * omega_d.pow(q.index as u64);
            if !xs.contains(&x) {
                xs.push(x);
                ys.push(q.trace_row[0]);
            }
        }
        let interpolated_sender = lagrange_eval(&xs, &ys, Fp::ONE);
        assert_ne!(
            interpolated_sender,
            Fp::new(1_000_000),
            "Lagrange interpolation of opened rows MUST NOT recover private sender balance!"
        );
    }

    #[test]
    fn stark_rejects_inflation_and_field_wraparound_forgeries() {
        let mut dishonest = ExecutionTrace::build(TransferWitness {
            init_sender: 500,
            init_receiver: 100,
            amount: 200,
            init_acc: Fp::new(42),
        })
        .unwrap();

        dishonest.cols[1][TRACE_LEN - 1] += Fp::new(1000);
        let forged_proof = stark_prove(&dishonest);
        assert!(!stark_verify(&forged_proof));

        let mut wrap = dishonest;
        let fake_sender = Fp::new(100);
        let fake_amount = Fp::new(500);
        wrap.cols[0][0] = fake_sender;
        wrap.cols[0][TRACE_LEN - 1] = fake_sender - fake_amount;
        wrap.public_inputs.total_supply = fake_sender + wrap.cols[1][0];
        let wrap_proof = stark_prove(&wrap);
        assert!(!stark_verify(&wrap_proof));

        // Receiver mod-p wraparound forgery (`init_receiver = p - 10`, `amount = 50`, `final_recv = 40`):
        // MUST fail both ExecutionTrace::build AND raw AIR verification!
        let p_minus_10 = crate::field::GOLDILOCKS_MODULUS - 10;
        assert!(
            ExecutionTrace::build(TransferWitness {
                init_sender: 100,
                init_receiver: p_minus_10,
                amount: 50,
                init_acc: Fp::new(7),
            })
            .is_err()
        );
        // Even a dishonest prover forging a raw trace with init_receiver = p - 10 MUST be rejected by AIR!
        let mut raw_cols: [Vec<Fp>; NUM_COLS] = core::array::from_fn(|_| vec![Fp::ZERO; TRACE_LEN]);
        let mut s = Fp::new(100);
        let mut r = Fp::new(p_minus_10);
        let mut pw = Fp::ONE;
        let mut ac = Fp::new(7);
        let mut ra = Fp::ZERO;
        let mut rr = r;
        for i in 0..TRACE_LEN {
            let b = Fp::new(if i < MAX_AMOUNT_BITS { (50u64 >> i) & 1 } else { 0 });
            let rb = Fp::new(if i < MAX_AMOUNT_BITS { (50u64 >> i) & 1 } else { 0 });
            let rcv_b = Fp::new(if i < MAX_AMOUNT_BITS { (p_minus_10 >> i) & 1 } else { 0 });
            raw_cols[0][i] = s;
            raw_cols[1][i] = r;
            raw_cols[2][i] = b;
            raw_cols[3][i] = pw;
            raw_cols[4][i] = ac;
            raw_cols[5][i] = rb;
            raw_cols[6][i] = ra;
            raw_cols[7][i] = rcv_b;
            raw_cols[8][i] = rr;
            if i + 1 < TRACE_LEN {
                let d = b * pw;
                let ns = s - d;
                let nr = r + d;
                ac = ac.square() + ns * Fp::new(17) + nr * Fp::new(31) + b * Fp::new(7) + Fp::new(13);
                ra = ra + rb * pw;
                rr = rr - rcv_b * pw;
                s = ns;
                r = nr;
                pw = pw + pw;
            }
        }
        let forged_recv_trace = ExecutionTrace::from_raw(
            raw_cols.clone(),
            StarkPublicInputs {
                total_supply: Fp::new(100) + Fp::new(p_minus_10),
                init_acc: Fp::new(7),
                final_acc: raw_cols[4][TRACE_LEN - 1],
            },
        );
        let forged_recv_proof = stark_prove(&forged_recv_trace);
        assert!(
            !stark_verify(&forged_recv_proof),
            "receiver mod-p wraparound forgery MUST be rejected by AIR!"
        );
    }

    #[test]
    fn stark_rejects_tampered_proof_transcript() {
        let trace = ExecutionTrace::build(TransferWitness {
            init_sender: 10_000,
            init_receiver: 5_000,
            amount: 2_500,
            init_acc: Fp::new(99),
        })
        .unwrap();
        let mut proof = stark_prove(&trace);
        assert_eq!(proof.queries.len(), 64);
        assert_eq!(proof.fri_roots.len(), 8);
        assert!(proof.approx_byte_len() > 200_000);

        // Tampering a single bit in a Merkle leaf salt MUST reject!
        let mut bad_salt = proof.clone();
        bad_salt.queries[0].trace_salt[0] ^= 1;
        assert!(!stark_verify(&bad_salt));

        let mut bad_fri_salt = proof.clone();
        bad_fri_salt.queries[0].fri_layers[0].salt_pos[0] ^= 1;
        assert!(!stark_verify(&bad_fri_salt));

        proof.fri_final_constant += Fp2::ONE;
        assert!(!stark_verify(&proof));
    }
}
