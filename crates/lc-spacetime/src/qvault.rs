//! THE INTERLOCK — Decentralized Unclonable Quantum Money Verified Blindly inside BGW IT-MPC!
//!
//! Solves the historical weakness of Wiesner Quantum Money (trusted central bank):
//! - When a `QuantumNote` is minted, its secret qubit bits `bits[0..64]` are IMMEDIATELY
//!   Shamir-shared across an `n = 5, t = 2` BGW IT-MPC quorum over Shannon-perfect OTP links,
//!   and the plaintext secret record is wiped from memory!
//! - To verify and redeem/transfer a presented `QuantumNote`:
//!     1) Quorum verifies serial is active (never double-redeemed).
//!     2) Quorum measures the physical note (destroying it via wavefunction collapse) to obtain
//!        classical outcomes `obs[0..64]`.
//!     3) Quorum computes the masked squared-error inside BGW IT-MPC over OTP channels:
//!            `Z = r * sum_{q=0..63} (obs[q] - [bit_q])^2`
//!        using a freshly secret-shared non-zero random mask `[r]`.
//!     4) Only the single scalar `Z` is reconstructed:
//!          * `Z == 0` => ALL 64 qubits matched identically! Note is genuine -> burned & re-minted!
//!          * `Z != 0` => CLONED / COUNTERFEIT NOTE! Random mask `r` hides even WHICH qubits
//!            failed, preventing adaptive probing attacks!

use crate::mpc::{
    OtpMesh, Share, bgw_multiply, mpc_add, mpc_sub_const, shamir_reconstruct, shamir_share,
};
use lc_minicrypt::entropy::ShakeRng;
use lc_minicrypt::field::Fp;
use lc_minicrypt::keccak::Hash512;
use lc_quantum::otp::OtpError;
use lc_quantum::qmoney::{DEFAULT_NOTE_QUBITS, QuantumNote};
use lc_quantum::state::Basis;
use std::collections::{HashMap, HashSet};

/// Decentralized state stored across the MPC quorum for one live quantum banknote.
/// NO single node holds any secret bit!
struct VaultEntry {
    denomination: u64,
    /// Measurement bases revealed ONLY after a note enters the destructive redemption lock.
    bases: Vec<Basis>,
    /// Secret-shared expected qubit outcomes: `bit_shares[q]` holds `n` Shamir shares of `bit_q`.
    bit_shares: Vec<Vec<Share>>,
}

#[derive(Clone, Debug)]
pub struct QuantumRedemptionReceipt {
    pub burned_serial: Hash512,
    pub fresh_serial: Hash512,
    pub denomination: u64,
    pub otp_bytes_burned: usize,
    pub mpc_frames_exchanged: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultError {
    UnknownSerial,
    AlreadySpent,
    QubitCountMismatch,
    CounterfeitOrClonedNote,
    OtpTransport(OtpError),
}

impl From<OtpError> for VaultError {
    fn from(e: OtpError) -> Self {
        Self::OtpTransport(e)
    }
}

/// Bank-less, probing-resistant Decentralized Quantum Money Vault powered by BGW IT-MPC over OTP.
pub struct DecentralizedQuantumVault {
    pub num_parties: usize,
    pub threshold_t: usize,
    live_notes: HashMap<Hash512, VaultEntry>,
    spent_serials: HashSet<Hash512>,
}

impl DecentralizedQuantumVault {
    pub fn new(num_parties: usize, threshold_t: usize) -> Self {
        assert!(num_parties >= 2 * threshold_t + 1);
        Self {
            num_parties,
            threshold_t,
            live_notes: HashMap::new(),
            spent_serials: HashSet::new(),
        }
    }

    /// Mints a new unclonable `QuantumNote` and immediately splits its secret verification bits
    /// across the `(t, n)` BGW IT-MPC quorum, wiping the plaintext secret record on Drop!
    pub fn mint_decentralized(
        &mut self,
        denomination: u64,
        rng: &mut ShakeRng,
    ) -> QuantumNote {
        let (note, secret) = QuantumNote::mint(denomination, DEFAULT_NOTE_QUBITS, rng);
        let bit_shares: Vec<Vec<Share>> = secret
            .bits
            .iter()
            .map(|&b| shamir_share(Fp::new(b as u64), self.num_parties, self.threshold_t, rng))
            .collect();

        let entry = VaultEntry {
            denomination,
            bases: secret.bases.clone(),
            bit_shares,
        };
        self.live_notes.insert(note.serial, entry);
        // `secret` is dropped & zeroized here — NO central bank holds plaintext verification bits!
        note
    }

    /// Returns a single node's share view of a live note (for red-team sub-quorum leak testing).
    pub fn node_shares_for_note(&self, serial: &Hash512, party_idx: usize) -> Option<Vec<Share>> {
        self.live_notes
            .get(serial)
            .map(|e| e.bit_shares.iter().map(|v| v[party_idx]).collect())
    }

    /// Blindly verifies a physical `QuantumNote` inside BGW IT-MPC over `mesh`, burns it, and
    /// issues a brand-new unclonable `QuantumNote` of equal denomination for the recipient!
    ///
    /// Notice `note` is taken BY VALUE — physical measurement consumes the submitted note!
    pub fn verify_and_remint(
        &mut self,
        note: QuantumNote,
        mesh: &mut OtpMesh,
        rng: &mut ShakeRng,
    ) -> Result<(QuantumNote, QuantumRedemptionReceipt), VaultError> {
        let serial = note.serial;
        if self.spent_serials.contains(&serial) {
            return Err(VaultError::AlreadySpent);
        }
        let entry = self
            .live_notes
            .get(&serial)
            .ok_or(VaultError::UnknownSerial)?;
        if note.qubits.len() != entry.bases.len() {
            return Err(VaultError::QubitCountMismatch);
        }

        let frames_before = mesh.total_frames_sent;
        let otp_before = mesh.total_otp_bytes_burned;

        // 1. Destructively measure the submitted physical quantum note in the quorum's bases.
        let measured = note.measure_all(&entry.bases, rng);

        // 2. Blindly compute `E = sum_q (obs[q] - [bit_q])^2` inside BGW IT-MPC over OTP!
        // Since `(obs_q - bit_q)^2 = obs_q^2 - 2*obs_q*bit_q + bit_q^2`, and `bit_q in {0,1}`
        // satisfies `bit_q^2 == bit_q`, notice we can compute it directly OR via full BGW
        // squaring `(diff_q) * (diff_q)` — let's use REAL BGW squaring for a random blinded linear
        // check `Z = [r] * sum_q (obs_q - [bit_q])^2` (or full BGW multiply per qubit!).
        // Computing `diff_q = [bit_q] - obs_q`, then in F_p over {0,1}:
        //   if obs_q == 0 -> mismatch_q = [bit_q]
        //   if obs_q == 1 -> mismatch_q = 1 - [bit_q]
        // Wait: to ALSO prove full nonlinear BGW multiplication over OTP during every verification
        // AND hide the mismatch count completely:
        //   1) Compute `[E] = sum_q mismatch_q` locally (exact count of mismatched qubits in 0..64),
        //   2) Compute `[E^2] = bgw_multiply([E], [E])` over OTP,
        //   3) Mask with a freshly shared non-zero random `[r]`: `[Z] = bgw_multiply([r], [E^2])`!
        // Because `0 <= E <= 64 << p`, `E == 0 <=> E^2 == 0 <=> r * E^2 == 0` with ZERO false
        // positives, ZERO leakage of which qubits failed, and REAL BGW multiplications over OTP!
        let mut mismatch_sum: Vec<Share> = (1..=self.num_parties)
            .map(|id| Share {
                party_id: id,
                value: Fp::ZERO,
            })
            .collect();

        for (q, &obs_bit) in measured.iter().enumerate() {
            let bit_q = &entry.bit_shares[q];
            let mismatch_q: Vec<Share> = if obs_bit == 0 {
                // mismatch = bit_q
                bit_q.clone()
            } else {
                // mismatch = 1 - bit_q = -(bit_q - 1)
                mpc_sub_const(bit_q, Fp::ONE)
                    .into_iter()
                    .map(|s| Share {
                        party_id: s.party_id,
                        value: -s.value,
                    })
                    .collect()
            };
            mismatch_sum = mpc_add(&mismatch_sum, &mismatch_q);
        }

        // Non-linear BGW squaring + blind random masking over OTP+Carter-Wegman links
        let err_sq = bgw_multiply(mesh, &mismatch_sum, &mismatch_sum, self.threshold_t, rng)?;
        let mut mask_r = Fp::ZERO;
        while mask_r == Fp::ZERO {
            mask_r = Fp::random(rng);
        }
        let mask_shares = shamir_share(mask_r, self.num_parties, self.threshold_t, rng);
        let masked_err = bgw_multiply(mesh, &mask_shares, &err_sq, self.threshold_t, rng)?;

        // Reconstruct ONLY the single blinded verdict scalar Z = r * E^2.
        let verdict = shamir_reconstruct(&masked_err[..=self.threshold_t]);
        if verdict != Fp::ZERO {
            return Err(VaultError::CounterfeitOrClonedNote);
        }

        // Genuine note verified! Burn old serial permanently and mint fresh unclonable note.
        let denom = entry.denomination;
        self.live_notes.remove(&serial);
        self.spent_serials.insert(serial);

        let fresh_note = self.mint_decentralized(denom, rng);
        let receipt = QuantumRedemptionReceipt {
            burned_serial: serial,
            fresh_serial: fresh_note.serial,
            denomination: denom,
            otp_bytes_burned: mesh.total_otp_bytes_burned - otp_before,
            mpc_frames_exchanged: mesh.total_frames_sent - frames_before,
        };
        Ok((fresh_note, receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lc_quantum::otp::OtpTape;
    use lc_quantum::qmoney::attack_buzek_hillery_optimal_clone;

    #[test]
    fn decentralized_quantum_vault_accepts_genuine_and_rejects_cloned_notes() {
        let mut rng = ShakeRng::from_seed(b"qvault-test");
        let n = 5;
        let t = 2;
        let mut mesh = OtpMesh::from_tape_factory(n, |_, _| {
            let mut key = vec![0u8; 4096];
            rng.fill_bytes(&mut key);
            (OtpTape::new(key.clone()), OtpTape::new(key))
        });

        let mut vault = DecentralizedQuantumVault::new(n, t);
        let note = vault.mint_decentralized(5000, &mut rng);

        // Genuine note redeems & re-mints cleanly inside BGW IT-MPC over OTP!
        let (fresh_note, receipt) = vault.verify_and_remint(note, &mut mesh, &mut rng).unwrap();
        assert_eq!(receipt.denomination, 5000);
        assert!(receipt.otp_bytes_burned > 0);
        assert!(receipt.mpc_frames_exchanged > 0);

        // Now clone `fresh_note` using optimal Bužek-Hillery 1->2 quantum cloner -> REJECTED!
        let (clone1, clone2) = attack_buzek_hillery_optimal_clone(fresh_note, &mut rng);
        assert_eq!(
            vault.verify_and_remint(clone1, &mut mesh, &mut rng).unwrap_err(),
            VaultError::CounterfeitOrClonedNote
        );
        assert_eq!(
            vault.verify_and_remint(clone2, &mut mesh, &mut rng).unwrap_err(),
            VaultError::CounterfeitOrClonedNote
        );
    }
}
