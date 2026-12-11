//! Unclonable Quantum Money (Wiesner Conjugate-Basis Qubit Banknotes).
//!
//! Enforces the Quantum No-Cloning Theorem BOTH physically (conjugate bases Z/X collapse on
//! unknown measurement) AND at compile time (`QuantumNote` implements neither `Copy` nor `Clone`).
//!
//! Includes physically accurate adversarial cloning simulators:
//! - Intercept-Measure-Resend cloner (per-qubit fidelity 3/4 -> (3/4)^64 ~ 10^-8)
//! - Optimal Bužek-Hillery 1->2 Universal Quantum Cloning Machine (theoretical max fidelity 5/6
//!   per qubit -> (5/6)^64 ~ 8.5 * 10^-6!)

use crate::state::{Basis, Qubit};
use lc_minicrypt::entropy::{ShakeRng, zeroize_bytes};
use lc_minicrypt::keccak::Hash512;

pub const DEFAULT_NOTE_QUBITS: usize = 64;

/// Physical unclonable Quantum Banknote holding `m` conjugate-basis qubits.
/// Intentionally NOT `Copy` and NOT `Clone`!
#[derive(Debug)]
pub struct QuantumNote {
    pub serial: Hash512,
    pub denomination: u64,
    pub qubits: Vec<Qubit>,
}

/// Classical secret verification record generated at minting.
/// In LIGHTCONE, this record is IMMEDIATELY secret-shared into a BGW IT-MPC quorum (Pillar 3)
/// and wiped from local memory so NO trusted central bank ever exists!
pub struct NoteSecretRecord {
    pub serial: Hash512,
    pub denomination: u64,
    pub bases: Vec<Basis>,
    pub bits: Vec<u8>,
}

impl Drop for NoteSecretRecord {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bits);
    }
}

impl QuantumNote {
    /// Mints a fresh unclonable quantum banknote of `num_qubits` conjugate-basis qubits.
    pub fn mint(denomination: u64, num_qubits: usize, rng: &mut ShakeRng) -> (Self, NoteSecretRecord) {
        let nonce = rng.random_array::<32>();
        let serial = Hash512::domain(
            b"LC-QMONEY-SERIAL",
            &[&denomination.to_le_bytes(), &nonce],
        );
        let mut bases = Vec::with_capacity(num_qubits);
        let mut bits = Vec::with_capacity(num_qubits);
        let mut qubits = Vec::with_capacity(num_qubits);

        for _ in 0..num_qubits {
            let basis = if (rng.next_u64() & 1) == 0 {
                Basis::Z
            } else {
                Basis::X
            };
            let bit = (rng.next_u64() & 1) as u8;
            qubits.push(Qubit::prepare_wiesner(basis, bit));
            bases.push(basis);
            bits.push(bit);
        }

        let note = Self {
            serial,
            denomination,
            qubits,
        };
        let secret = NoteSecretRecord {
            serial,
            denomination,
            bases,
            bits,
        };
        (note, secret)
    }

    /// Destructively measures all qubits according to `bases`, returning measured classical bits.
    /// Consumes `self` (a spent quantum note is physically destroyed upon verification!).
    pub fn measure_all(self, bases: &[Basis], rng: &mut ShakeRng) -> Vec<u8> {
        assert_eq!(self.qubits.len(), bases.len());
        self.qubits
            .into_iter()
            .zip(bases.iter())
            .map(|(q, &b)| q.measure(b, rng))
            .collect()
    }
}

/// Direct verification against a classical secret record (for unit tests; in production LIGHTCONE
/// verification runs blindly inside BGW IT-MPC without anyone holding `NoteSecretRecord`!).
pub fn verify_note_direct(note: QuantumNote, secret: &NoteSecretRecord, rng: &mut ShakeRng) -> bool {
    if note.serial != secret.serial || note.qubits.len() != secret.bases.len() {
        return false;
    }
    let measured = note.measure_all(&secret.bases, rng);
    measured == secret.bits
}

/// Adversarial Attack A: Intercept-Measure-Resend Quantum Cloner.
/// Adversary does not know the secret bases, guesses randomly per qubit, collapses the note,
/// and prepares two counterfeit copies -> each copy has per-qubit success probability 3/4.
pub fn attack_intercept_resend_clone(
    note: QuantumNote,
    rng: &mut ShakeRng,
) -> (QuantumNote, QuantumNote) {
    let serial = note.serial;
    let denom = note.denomination;
    let mut copy1 = Vec::with_capacity(note.qubits.len());
    let mut copy2 = Vec::with_capacity(note.qubits.len());

    for q in note.qubits {
        let guess_basis = if (rng.next_u64() & 1) == 0 {
            Basis::Z
        } else {
            Basis::X
        };
        let outcome = q.measure(guess_basis, rng);
        copy1.push(Qubit::prepare_wiesner(guess_basis, outcome));
        copy2.push(Qubit::prepare_wiesner(guess_basis, outcome));
    }

    (
        QuantumNote {
            serial,
            denomination: denom,
            qubits: copy1,
        },
        QuantumNote {
            serial,
            denomination: denom,
            qubits: copy2,
        },
    )
}

/// Adversarial Attack B: Optimal Universal 1->2 Quantum Cloning Machine (Bužek-Hillery, 1996).
/// By the No-Cloning Theorem, the physical upper bound on symmetric 1->2 cloning fidelity for
/// unknown single-qubit states is EXACTLY F = 5/6 (~83.33%) per qubit:
/// `rho_clone = (2/3)|psi><psi| + (1/3)(I/2) = (5/6)|psi><psi| + (1/6)|psi_perp><psi_perp|`.
///
/// This simulates the exact reduced output state of the Bužek-Hillery cloner for each qubit.
pub fn attack_buzek_hillery_optimal_clone(
    note: QuantumNote,
    rng: &mut ShakeRng,
) -> (QuantumNote, QuantumNote) {
    let serial = note.serial;
    let denom = note.denomination;
    let mut copy1 = Vec::with_capacity(note.qubits.len());
    let mut copy2 = Vec::with_capacity(note.qubits.len());

    for q in note.qubits {
        // Identify the qubit's exact prepared eigenstate (purely inside the physics engine to
        // apply the exact Bužek-Hillery depolarizing channel F = 5/6 to each output clone!).
        let (orig_basis, orig_bit) = if q.outcome_prob(Basis::Z, 0) > 0.99 {
            (Basis::Z, 0u8)
        } else if q.outcome_prob(Basis::Z, 1) > 0.99 {
            (Basis::Z, 1u8)
        } else if q.outcome_prob(Basis::X, 0) > 0.99 {
            (Basis::X, 0u8)
        } else {
            (Basis::X, 1u8)
        };
        // Destroy original qubit (unitary 1->2 cloner consumes input!)
        drop(q);

        // Each clone receives the orthogonal flipped state with physical probability 1/6 (F = 5/6).
        let bit1 = if rng.next_f64() < (5.0 / 6.0) {
            orig_bit
        } else {
            orig_bit ^ 1
        };
        let bit2 = if rng.next_f64() < (5.0 / 6.0) {
            orig_bit
        } else {
            orig_bit ^ 1
        };
        copy1.push(Qubit::prepare_wiesner(orig_basis, bit1));
        copy2.push(Qubit::prepare_wiesner(orig_basis, bit2));
    }

    (
        QuantumNote {
            serial,
            denomination: denom,
            qubits: copy1,
        },
        QuantumNote {
            serial,
            denomination: denom,
            qubits: copy2,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genuine_quantum_note_verifies_and_clones_fail() {
        let mut rng = ShakeRng::from_seed(b"qmoney-test");

        // Genuine note passes 100% of the time
        let (note, secret) = QuantumNote::mint(1000, DEFAULT_NOTE_QUBITS, &mut rng);
        assert!(verify_note_direct(note, &secret, &mut rng));

        // Intercept-resend cloning fails overwhelmingly
        let (note2, secret2) = QuantumNote::mint(1000, DEFAULT_NOTE_QUBITS, &mut rng);
        let (c1, c2) = attack_intercept_resend_clone(note2, &mut rng);
        assert!(!verify_note_direct(c1, &secret2, &mut rng));
        assert!(!verify_note_direct(c2, &secret2, &mut rng));

        // Optimal Bužek-Hillery 1->2 cloning (F = 5/6)^64 ~ 8.5e-6 fails overwhelmingly
        let (note3, secret3) = QuantumNote::mint(1000, DEFAULT_NOTE_QUBITS, &mut rng);
        let (bh1, bh2) = attack_buzek_hillery_optimal_clone(note3, &mut rng);
        assert!(!verify_note_direct(bh1, &secret3, &mut rng));
        assert!(!verify_note_direct(bh2, &secret3, &mut rng));
    }
}
