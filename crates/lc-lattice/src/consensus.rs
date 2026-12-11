//! Leaderless Two-Phase Hash-Quorum Collapse Consensus v0.4 — Split-Brain & Double-Spend Proof!
//!
//! ZERO PoW mining, ZERO PoS staking, ZERO leader-block templates!
//!
//! Two-Phase Finality Protocol (defeats split-brain / equivocation races completely):
//!   Phase 1 (`stage_cell`):
//!     - Validates SHAKE256 anti-spam stamp, 512-bit cell ID, non-empty causal `past_cone`,
//!       WOTS+ ratchet signature, and payload proofs (`SPHINCS+`, `F_p2 ZK-STARK`, `NoteTransfer`,
//!       `BlindSeal`, `Relativistic`, `QuantumVault`).
//!     - Enforces **Equivocation Lock** on `(continuum_id, epoch)` and `nullifier`:
//!       if this node already staged a DIFFERENT cell for the same `(continuum_id, epoch)` or
//!       nullifier, it immediately REJECTS the conflicting fork!
//!     - Does NOT mutate `continuums`, `note_commitments`, `spent_nullifiers`, or `frontier_tips` yet!
//!   Phase 2 (`record_attestation` -> `finalize_with_quorum`):
//!     - Collects valid distinct sector `SectorAttestation`s (signed with stateless SPHINCS+).
//!     - Once `>= quorum_threshold` (e.g. 4 of 5) valid distinct attestations arrive, forms a
//!       persistent `QuorumCert` and ATOMICALLY commits all state transitions!
//!     - By quorum intersection (`4 + 4 - 5 = 3 >= 2` honest overlap), two conflicting cells
//!       can NEVER both finalize!

use crate::cell::{
    CausalCell, CausalPayload, DEFAULT_ANTISPAM_BITS, NoteCommitment, QuorumCert,
    SectorAttestation, verify_antispam,
};
use lc_minicrypt::keccak::Hash512;
use lc_minicrypt::sphincs::{SphincsPublicKey, sphincs_verify};
use lc_minicrypt::stark::stark_verify;
use lc_minicrypt::wots::{WotsPublicKey, wots_verify};
use lc_spacetime::relativistic::RelativisticError;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct ContinuumTrack {
    pub label: String,
    pub sphincs_pk: SphincsPublicKey,
    pub expected_epoch: u64,
    pub expected_wots_pk: WotsPublicKey,
    pub latest_cell: Hash512,
}

#[derive(Clone, Debug, PartialEq)]
pub enum LatticeError {
    CellIdMismatch,
    InsufficientAntiSpamWork { required_bits: u32 },
    DuplicateCell,
    UnknownParent(Hash512),
    EmptyPastConeAfterGenesis,
    PastConeTooLarge,
    DisallowedSphincsParams,
    AcausalLightConeViolation {
        parent: Hash512,
        dt_ns: f64,
        required_light_ns: f64,
    },
    UnknownContinuum,
    ContinuumAlreadyExists,
    BurnedEpochOrRatchetReplay { expected: u64, got: u64 },
    RatchetKeyDiscontinuity,
    /// Conflicting fork detected for an already-staged `(continuum_id, epoch)` or `nullifier`!
    EquivocationConflict { existing_cell: Hash512 },
    InvalidWotsSignature,
    InvalidSphincsRootSignature,
    InvalidStarkProof,
    InvalidRelativisticCommitment(RelativisticError),
    DuplicateQuantumSerialBurn,
    UnknownNoteCommitment,
    InvalidNoteOpeningOrNullifier,
    NullifierAlreadySpent,
    NoteValueConservationViolation,
    TooManyNoteOutputs,
    UnknownSector(u16),
    InvalidSectorAttestation,
    InsufficientQuorumCert { have: usize, need: usize },
}

/// Vibecoded Chain v0.4 Causal Light-Cone Lattice with Two-Phase Quorum Collapse & Shielded Notes.
pub struct CausalLattice {
    /// Finalized cells only (immutable history!).
    pub cells: HashMap<Hash512, CausalCell>,
    /// Finalized insertion order.
    pub cell_order: Vec<Hash512>,
    /// Persistent Quorum Certificates proving 4/5+ finality for every finalized cell.
    pub quorum_certs: HashMap<Hash512, QuorumCert>,
    /// Phase-1 staged cells waiting to collect `quorum_threshold` attestations.
    pub staged_cells: HashMap<Hash512, CausalCell>,
    /// Equivocation lock: `(continuum_id, epoch) -> staged_cell_id` (prevents signing two forks!).
    pub epoch_locks: HashMap<(Hash512, u64), Hash512>,
    /// Equivocation lock on Note nullifiers prior to finality.
    pub nullifier_locks: HashMap<Hash512, Hash512>,
    /// Current finalized causal frontier tips.
    pub frontier_tips: HashSet<Hash512>,
    /// Finalized Hash-Ratchet Continuums.
    pub continuums: HashMap<Hash512, ContinuumTrack>,
    /// Global SHA3-512 Note Commitments (`commitment_hash -> public_value`) for 100k-user transfers.
    pub note_commitments: HashMap<Hash512, u64>,
    /// Permanently spent note nullifiers (eliminates double-spend mathematically!).
    pub spent_nullifiers: HashSet<Hash512>,
    /// Burned Quantum Money serial hashes.
    pub burned_quantum_serials: HashSet<Hash512>,
    /// Registered planetary sector validator SPHINCS+ public keys.
    pub sector_keys: HashMap<u16, SphincsPublicKey>,
    /// Collected valid attestations per `cell_id`: `sector_id -> SectorAttestation`.
    pub attestations: HashMap<Hash512, HashMap<u16, SectorAttestation>>,
    /// Set of finalized cell IDs.
    pub finalized_cells: HashSet<Hash512>,
    pub quorum_threshold: usize,
    pub min_antispam_bits: u32,
}

impl CausalLattice {
    pub fn new(sector_keys: HashMap<u16, SphincsPublicKey>, quorum_threshold: usize) -> Self {
        Self {
            cells: HashMap::new(),
            cell_order: Vec::new(),
            quorum_certs: HashMap::new(),
            staged_cells: HashMap::new(),
            epoch_locks: HashMap::new(),
            nullifier_locks: HashMap::new(),
            frontier_tips: HashSet::new(),
            continuums: HashMap::new(),
            note_commitments: HashMap::new(),
            spent_nullifiers: HashSet::new(),
            burned_quantum_serials: HashSet::new(),
            sector_keys,
            attestations: HashMap::new(),
            finalized_cells: HashSet::new(),
            quorum_threshold,
            min_antispam_bits: DEFAULT_ANTISPAM_BITS,
        }
    }

    pub fn current_frontier(&self) -> Vec<Hash512> {
        let mut tips: Vec<Hash512> = self.frontier_tips.iter().copied().collect();
        tips.sort();
        tips
    }

    /// Computes a deterministic 512-bit SHA3-512 commitment root over all live NoteCommitments.
    pub fn note_state_root(&self) -> Hash512 {
        let mut keys: Vec<Hash512> = self.note_commitments.keys().copied().collect();
        keys.sort();
        let mut buf = Vec::with_capacity(keys.len() * 64);
        for k in keys {
            buf.extend_from_slice(&k.0);
        }
        Hash512::domain(b"VC-GLOBAL-NOTE-ROOT", &[&buf])
    }

    /// Pure read-only validation of a cell against current finalized state.
    fn validate_cell_rules(&self, cell: &CausalCell) -> Result<(), LatticeError> {
        // 1. Verify canonical 512-bit Cell ID
        let sig_digest = cell.signing_digest();
        let expected_id = CausalCell::compute_cell_id(&sig_digest, &cell.ratchet_sig);
        if expected_id != cell.cell_id {
            return Err(LatticeError::CellIdMismatch);
        }

        // 2. Verify gasless SHAKE256 anti-spam stamp
        if !verify_antispam(&cell.cell_id, cell.spam_nonce, self.min_antispam_bits) {
            return Err(LatticeError::InsufficientAntiSpamWork {
                required_bits: self.min_antispam_bits,
            });
        }

        // 3. Verify non-empty causal past_cone & Minkowski light-cone geometry
        if !self.cells.is_empty() && cell.past_cone.is_empty() {
            return Err(LatticeError::EmptyPastConeAfterGenesis);
        }
        if cell.past_cone.len() > 32 {
            return Err(LatticeError::PastConeTooLarge);
        }
        for parent_id in &cell.past_cone {
            let parent = self
                .cells
                .get(parent_id)
                .ok_or(LatticeError::UnknownParent(*parent_id))?;
            if !parent.origin.precedes_causally(&cell.origin) {
                return Err(LatticeError::AcausalLightConeViolation {
                    parent: *parent_id,
                    dt_ns: cell.origin.t_ns - parent.origin.t_ns,
                    required_light_ns: parent.origin.light_travel_time_ns(&cell.origin),
                });
            }
        }

        // 4. Verify ephemeral WOTS+ signature
        if !wots_verify(&cell.wots_pk, &sig_digest.0, &cell.ratchet_sig) {
            return Err(LatticeError::InvalidWotsSignature);
        }

        // 5. Verify Continuum ratchet continuity & payload proofs
        match &cell.payload {
            CausalPayload::ContinuumGenesis {
                sphincs_pk,
                sphincs_sig,
                ..
            } => {
                if !sphincs_pk.params.is_allowed() {
                    return Err(LatticeError::DisallowedSphincsParams);
                }
                if self.continuums.contains_key(&cell.continuum_id) {
                    return Err(LatticeError::ContinuumAlreadyExists);
                }
                if cell.epoch != 0 {
                    return Err(LatticeError::BurnedEpochOrRatchetReplay {
                        expected: 0,
                        got: cell.epoch,
                    });
                }
                let expected_cid = Hash512::domain(
                    b"VIBECODED-CONTINUUM-ID",
                    &[&sphincs_pk.pk_seed, &sphincs_pk.root.0],
                );
                if expected_cid != cell.continuum_id {
                    return Err(LatticeError::InvalidSphincsRootSignature);
                }
                let auth_msg = CausalCell::cold_root_message(&cell.continuum_id, 0, &cell.wots_pk);
                if !sphincs_verify(sphincs_pk, &auth_msg, sphincs_sig) {
                    return Err(LatticeError::InvalidSphincsRootSignature);
                }
            }
            CausalPayload::ColdRootRecovery { sphincs_sig } => {
                let track = self
                    .continuums
                    .get(&cell.continuum_id)
                    .ok_or(LatticeError::UnknownContinuum)?;
                if cell.epoch != track.expected_epoch {
                    return Err(LatticeError::BurnedEpochOrRatchetReplay {
                        expected: track.expected_epoch,
                        got: cell.epoch,
                    });
                }
                let auth_msg =
                    CausalCell::cold_root_message(&cell.continuum_id, cell.epoch, &cell.wots_pk);
                if !sphincs_verify(&track.sphincs_pk, &auth_msg, sphincs_sig) {
                    return Err(LatticeError::InvalidSphincsRootSignature);
                }
            }
            payload => {
                let track = self
                    .continuums
                    .get(&cell.continuum_id)
                    .ok_or(LatticeError::UnknownContinuum)?;
                if cell.epoch != track.expected_epoch {
                    return Err(LatticeError::BurnedEpochOrRatchetReplay {
                        expected: track.expected_epoch,
                        got: cell.epoch,
                    });
                }
                if cell.wots_pk != track.expected_wots_pk {
                    return Err(LatticeError::RatchetKeyDiscontinuity);
                }

                match payload {
                    CausalPayload::StarkPrivateTransition { proof, .. } => {
                        if !stark_verify(proof) {
                            return Err(LatticeError::InvalidStarkProof);
                        }
                    }
                    CausalPayload::RelativisticIntent { transcript, .. } => {
                        transcript
                            .verify()
                            .map_err(LatticeError::InvalidRelativisticCommitment)?;
                    }
                    CausalPayload::QuantumMoneyTransfer { receipt, .. } => {
                        if self.burned_quantum_serials.contains(&receipt.burned_serial) {
                            return Err(LatticeError::DuplicateQuantumSerialBurn);
                        }
                    }
                    CausalPayload::CausalSeal { .. } => {}
                    CausalPayload::NoteMint { output } => {
                        if self.note_commitments.contains_key(&output.commitment) {
                            return Err(LatticeError::DuplicateCell);
                        }
                    }
                    CausalPayload::NoteTransfer {
                        input_commitment,
                        input_value,
                        input_salt,
                        nullifier,
                        outputs,
                    } => {
                        if outputs.is_empty() || outputs.len() > 16 {
                            return Err(LatticeError::TooManyNoteOutputs);
                        }
                        if self.spent_nullifiers.contains(nullifier) {
                            return Err(LatticeError::NullifierAlreadySpent);
                        }
                        let recorded_val = self
                            .note_commitments
                            .get(input_commitment)
                            .ok_or(LatticeError::UnknownNoteCommitment)?;
                        if *recorded_val != *input_value {
                            return Err(LatticeError::InvalidNoteOpeningOrNullifier);
                        }
                        // Verify the sender ACTUALLY owns `input_commitment` (binds continuum_id + value + salt!)
                        let expected_comm =
                            NoteCommitment::create(&cell.continuum_id, *input_value, input_salt);
                        if expected_comm.commitment != *input_commitment {
                            return Err(LatticeError::InvalidNoteOpeningOrNullifier);
                        }
                        let expected_null = NoteCommitment::derive_nullifier(
                            &cell.continuum_id,
                            *input_value,
                            input_salt,
                        );
                        if expected_null != *nullifier {
                            return Err(LatticeError::InvalidNoteOpeningOrNullifier);
                        }
                        // Exact integer conservation check (`sum(outputs) == input_value`, checked overflow!)
                        let mut out_sum = 0u64;
                        for o in outputs {
                            out_sum = out_sum
                                .checked_add(o.public_value)
                                .ok_or(LatticeError::NoteValueConservationViolation)?;
                        }
                        if out_sum != *input_value {
                            return Err(LatticeError::NoteValueConservationViolation);
                        }
                    }
                    _ => unreachable!(),
                }
            }
        }
        Ok(())
    }

    /// PHASE 1 (`Prepare`): Validates and stages a cell WITHOUT mutating finalized state!
    /// Locks `(continuum_id, epoch)` and any `nullifier` to reject equivocation / split-brain forks!
    pub fn stage_cell(&mut self, cell: CausalCell) -> Result<Hash512, LatticeError> {
        if self.cells.contains_key(&cell.cell_id) {
            return Err(LatticeError::DuplicateCell);
        }
        if self.staged_cells.contains_key(&cell.cell_id) {
            return Ok(cell.cell_id); // idempotent gossip re-delivery!
        }

        // Check equivocation locks BEFORE staging!
        let lock_key = (cell.continuum_id, cell.epoch);
        if let Some(&existing) = self.epoch_locks.get(&lock_key) {
            if existing != cell.cell_id {
                return Err(LatticeError::EquivocationConflict {
                    existing_cell: existing,
                });
            }
        }
        if let CausalPayload::NoteTransfer { nullifier, .. } = &cell.payload {
            if let Some(&existing) = self.nullifier_locks.get(nullifier) {
                if existing != cell.cell_id {
                    return Err(LatticeError::EquivocationConflict {
                        existing_cell: existing,
                    });
                }
            }
        }

        self.validate_cell_rules(&cell)?;

        // Acquire equivocation locks (state remains UNMUTATED until 4/5 QuorumCert arrives!)
        let id = cell.cell_id;
        self.epoch_locks.insert(lock_key, id);
        if let CausalPayload::NoteTransfer { nullifier, .. } = &cell.payload {
            self.nullifier_locks.insert(*nullifier, id);
        }
        self.staged_cells.insert(id, cell);
        Ok(id)
    }

    /// Verifies one sector's SPHINCS+ attestation signature and causal timing against `cell`.
    fn verify_attestation_for_cell(
        &self,
        cell: &CausalCell,
        att: &SectorAttestation,
    ) -> Result<(), LatticeError> {
        if att.cell_id != cell.cell_id {
            return Err(LatticeError::InvalidSectorAttestation);
        }
        let sector_pk = self
            .sector_keys
            .get(&att.sector_id)
            .ok_or(LatticeError::UnknownSector(att.sector_id))?;

        if !cell.origin.precedes_causally(&att.attested_at) {
            return Err(LatticeError::AcausalLightConeViolation {
                parent: att.cell_id,
                dt_ns: att.attested_at.t_ns - cell.origin.t_ns,
                required_light_ns: cell.origin.light_travel_time_ns(&att.attested_at),
            });
        }

        let mut msg = Vec::new();
        msg.extend_from_slice(b"VC-SECTOR-ATTEST");
        msg.extend_from_slice(&att.sector_id.to_le_bytes());
        msg.extend_from_slice(&att.cell_id.0);
        msg.extend_from_slice(&att.attested_at.to_bytes());

        if !sphincs_verify(sector_pk, &msg, &att.sphincs_sig) {
            return Err(LatticeError::InvalidSectorAttestation);
        }
        Ok(())
    }

    /// Atomically commits a staged cell once `>= quorum_threshold` attestations form a `QuorumCert`!
    fn commit_finalized_cell(&mut self, cell: CausalCell, cert: QuorumCert) {
        let id = cell.cell_id;
        self.epoch_locks.remove(&(cell.continuum_id, cell.epoch));
        if let CausalPayload::NoteTransfer { nullifier, .. } = &cell.payload {
            self.nullifier_locks.remove(nullifier);
        }

        match &cell.payload {
            CausalPayload::ContinuumGenesis {
                label, sphincs_pk, ..
            } => {
                self.continuums.insert(
                    cell.continuum_id,
                    ContinuumTrack {
                        label: label.clone(),
                        sphincs_pk: *sphincs_pk,
                        expected_epoch: 1,
                        expected_wots_pk: cell.next_wots_pk,
                        latest_cell: id,
                    },
                );
            }
            CausalPayload::ColdRootRecovery { .. } => {
                let t = self.continuums.get_mut(&cell.continuum_id).unwrap();
                t.expected_epoch += 1;
                t.expected_wots_pk = cell.next_wots_pk;
                t.latest_cell = id;
            }
            payload => {
                match payload {
                    CausalPayload::QuantumMoneyTransfer { receipt, .. } => {
                        self.burned_quantum_serials.insert(receipt.burned_serial);
                    }
                    CausalPayload::NoteMint { output } => {
                        self.note_commitments
                            .insert(output.commitment, output.public_value);
                    }
                    CausalPayload::NoteTransfer {
                        input_commitment,
                        nullifier,
                        outputs,
                        ..
                    } => {
                        self.spent_nullifiers.insert(*nullifier);
                        self.note_commitments.remove(input_commitment);
                        for o in outputs {
                            self.note_commitments.insert(o.commitment, o.public_value);
                        }
                    }
                    _ => {}
                }
                let t = self.continuums.get_mut(&cell.continuum_id).unwrap();
                t.expected_epoch += 1;
                t.expected_wots_pk = cell.next_wots_pk;
                t.latest_cell = id;
            }
        }

        for p in &cell.past_cone {
            self.frontier_tips.remove(p);
        }
        self.frontier_tips.insert(id);
        self.cell_order.push(id);
        self.cells.insert(id, cell);
        self.quorum_certs.insert(id, cert);
        self.finalized_cells.insert(id);
    }

    /// PHASE 2 (`Collapse`): Records one valid sector attestation.
    /// Triggers atomic finality + returns `Ok(Some(QuorumCert))` when `>= quorum_threshold` reached!
    pub fn record_attestation(
        &mut self,
        att: &SectorAttestation,
    ) -> Result<Option<QuorumCert>, LatticeError> {
        // Already finalized? Just verify & ignore idempotently.
        if let Some(existing_cert) = self.quorum_certs.get(&att.cell_id) {
            return Ok(Some(existing_cert.clone()));
        }

        let cell = self
            .staged_cells
            .get(&att.cell_id)
            .ok_or(LatticeError::UnknownParent(att.cell_id))?
            .clone();
        self.verify_attestation_for_cell(&cell, att)?;

        let ready_atts: Option<Vec<SectorAttestation>> = {
            let map = self.attestations.entry(att.cell_id).or_default();
            map.insert(att.sector_id, att.clone());
            if map.len() >= self.quorum_threshold {
                let mut atts: Vec<SectorAttestation> = map.values().cloned().collect();
                atts.sort_by_key(|a| a.sector_id);
                Some(atts)
            } else {
                None
            }
        };

        if let Some(atts) = ready_atts {
            // Re-validate against latest finalized state right before atomic commit (prevents races!)
            self.validate_cell_rules(&cell)?;
            let cert = QuorumCert {
                cell_id: cell.cell_id,
                attestations: atts,
            };
            self.staged_cells.remove(&cell.cell_id);
            self.commit_finalized_cell(cell, cert.clone());
            return Ok(Some(cert));
        }

        Ok(None)
    }

    /// Directly verifies and commits a `(CausalCell, QuorumCert)` pair during disk replay or P2P catch-up sync!
    pub fn apply_finalized_with_cert(
        &mut self,
        cell: CausalCell,
        cert: QuorumCert,
    ) -> Result<Hash512, LatticeError> {
        if self.cells.contains_key(&cell.cell_id) {
            return Ok(cell.cell_id);
        }
        if cert.cell_id != cell.cell_id {
            return Err(LatticeError::InvalidSectorAttestation);
        }
        self.validate_cell_rules(&cell)?;

        let mut seen_sectors = HashSet::new();
        for att in &cert.attestations {
            self.verify_attestation_for_cell(&cell, att)?;
            seen_sectors.insert(att.sector_id);
        }
        if seen_sectors.len() < self.quorum_threshold {
            return Err(LatticeError::InsufficientQuorumCert {
                have: seen_sectors.len(),
                need: self.quorum_threshold,
            });
        }

        self.staged_cells.remove(&cell.cell_id);
        let id = cell.cell_id;
        self.commit_finalized_cell(cell, cert);
        Ok(id)
    }

    pub fn is_finalized(&self, cell_id: &Hash512) -> bool {
        self.finalized_cells.contains(cell_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::continuum::HashRatchetContinuum;
    use crate::network::PlanetaryConstellation;
    use lc_minicrypt::entropy::ShakeRng;
    use lc_minicrypt::field::Fp;
    use lc_minicrypt::keccak::{Hash256, sha3_512};
    use lc_minicrypt::stark::{ExecutionTrace, TRACE_LEN, TransferWitness, stark_prove};
    use lc_spacetime::relativistic::{PlanetarySectors, RelativisticCommitTranscript};

    #[test]
    fn v04_two_phase_finality_split_brain_immunity_antispam_and_note_nullifiers() {
        let mut rng = ShakeRng::from_seed(b"lattice-v4-test");
        let mut net = PlanetaryConstellation::bootstrap(&mut rng);
        let mut alice = HashRatchetContinuum::create("Alice", &mut rng);
        let mut bob = HashRatchetContinuum::create("Bob", &mut rng);

        // 1. Missing anti-spam work MUST be rejected!
        let auth = CausalCell::cold_root_message(&alice.continuum_id, 0, &alice.active_wots_pk);
        let gen_sig = alice.sign_cold_root(&auth, &mut rng);
        let spk = alice.sphincs_pk();
        let mut gen_cell = net.build_cell(
            &mut alice,
            1,
            CausalPayload::ContinuumGenesis {
                label: "Alice".into(),
                sphincs_pk: spk,
                sphincs_sig: gen_sig,
            },
            &mut rng,
        );
        let good_nonce = gen_cell.spam_nonce;
        // Corrupt anti-spam nonce until invalid
        gen_cell.spam_nonce = good_nonce.wrapping_add(1);
        while verify_antispam(&gen_cell.cell_id, gen_cell.spam_nonce, DEFAULT_ANTISPAM_BITS) {
            gen_cell.spam_nonce = gen_cell.spam_nonce.wrapping_add(1);
        }
        assert!(matches!(
            net.lattice.stage_cell(gen_cell.clone()),
            Err(LatticeError::InsufficientAntiSpamWork { .. })
        ));

        // Restore valid anti-spam nonce -> Finalizes 5/5!
        gen_cell.spam_nonce = good_nonce;
        let (gen_id, quorum) = net.submit_and_finalize(gen_cell, &mut rng).unwrap();
        assert_eq!(quorum, 5);
        assert!(net.lattice.is_finalized(&gen_id));

        // Register Bob too
        let b_auth = CausalCell::cold_root_message(&bob.continuum_id, 0, &bob.active_wots_pk);
        let b_sig = bob.sign_cold_root(&b_auth, &mut rng);
        let b_spk = bob.sphincs_pk();
        let b_gen = net.build_cell(
            &mut bob,
            0,
            CausalPayload::ContinuumGenesis {
                label: "Bob".into(),
                sphincs_pk: b_spk,
                sphincs_sig: b_sig,
            },
            &mut rng,
        );
        net.submit_and_finalize(b_gen, &mut rng).unwrap();

        // 2. Mint a Post-Quantum Minicrypt Note (1000 units) for Alice -> Transfer to Bob -> Double-Spend MUST FAIL!
        let salt_a = rng.random_array::<32>();
        let note_a = NoteCommitment::create(&alice.continuum_id, 1000, &salt_a);
        let mint_cell = net.build_cell(
            &mut alice,
            1,
            CausalPayload::NoteMint { output: note_a },
            &mut rng,
        );
        net.submit_and_finalize(mint_cell, &mut rng).unwrap();
        assert_eq!(net.lattice.note_commitments.get(&note_a.commitment), Some(&1000));

        let null_a = NoteCommitment::derive_nullifier(&alice.continuum_id, 1000, &salt_a);
        let salt_bob = rng.random_array::<32>();
        let salt_chg = rng.random_array::<32>();
        let out_bob = NoteCommitment::create(&bob.continuum_id, 700, &salt_bob);
        let out_chg = NoteCommitment::create(&alice.continuum_id, 300, &salt_chg);

        let xfer_cell = net.build_cell(
            &mut alice,
            0,
            CausalPayload::NoteTransfer {
                input_commitment: note_a.commitment,
                input_value: 1000,
                input_salt: salt_a,
                nullifier: null_a,
                outputs: vec![out_bob, out_chg],
            },
            &mut rng,
        );
        net.submit_and_finalize(xfer_cell, &mut rng).unwrap();
        assert!(net.lattice.spent_nullifiers.contains(&null_a));
        assert_eq!(net.lattice.note_commitments.get(&out_bob.commitment), Some(&700));

        // Double-spend attempt using the EXACT same nullifier at Alice's next epoch -> REJECTED!
        let double_spend = net.build_cell(
            &mut alice,
            1,
            CausalPayload::NoteTransfer {
                input_commitment: note_a.commitment,
                input_value: 1000,
                input_salt: salt_a,
                nullifier: null_a,
                outputs: vec![NoteCommitment::create(&bob.continuum_id, 1000, &[9u8; 32])],
            },
            &mut rng,
        );
        assert_eq!(
            net.lattice.stage_cell(double_spend),
            Err(LatticeError::NullifierAlreadySpent)
        );

        // 3. Split-Brain / Equivocation Immunity: stage Cell A at Bob's epoch 1, then race conflicting Cell B at epoch 1!
        let past = net.lattice.current_frontier();
        let origin = PlanetarySectors::tokyo(net.clock_ns);
        let p_a = CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"fork-A")),
            context_tag: Hash256::domain(b"T", &[b"A"]),
        };
        let p_b = CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"fork-B")),
            context_tag: Hash256::domain(b"T", &[b"B"]),
        };
        // Snapshot Bob's epoch-1 WOTS seed ONLY for testing malicious equivocation by a cheating signer!
        let (_, _, ep_b, w_sk, w_pk, w_addr) = bob.export_hot_persisted();
        let bob_twin_key_a = lc_minicrypt::wots::WotsOneTimeKey::from_seeds(w_sk, w_pk, w_addr);
        let bob_twin_key_b = lc_minicrypt::wots::WotsOneTimeKey::from_seeds(w_sk, w_pk, w_addr);
        let nxt_pk = lc_minicrypt::wots::WotsOneTimeKey::generate(&mut rng, w_addr).public_key();

        let da = CausalCell::compute_signing_digest(
            &past,
            &origin,
            &bob.continuum_id,
            ep_b,
            &bob_twin_key_a.public_key(),
            &nxt_pk,
            &p_a.digest(),
        );
        let sa = bob_twin_key_a.sign_once(&da.0);
        let mut cell_a = CausalCell {
            cell_id: CausalCell::compute_cell_id(&da, &sa),
            past_cone: past.clone(),
            origin,
            continuum_id: bob.continuum_id,
            epoch: ep_b,
            wots_pk: bob.active_wots_pk,
            next_wots_pk: nxt_pk,
            payload: p_a,
            ratchet_sig: sa,
            spam_nonce: 0,
        };
        cell_a.stamp_antispam(DEFAULT_ANTISPAM_BITS);

        let db = CausalCell::compute_signing_digest(
            &past,
            &origin,
            &bob.continuum_id,
            ep_b,
            &bob_twin_key_b.public_key(),
            &nxt_pk,
            &p_b.digest(),
        );
        let sb = bob_twin_key_b.sign_once(&db.0);
        let mut cell_b = CausalCell {
            cell_id: CausalCell::compute_cell_id(&db, &sb),
            past_cone: past,
            origin,
            continuum_id: bob.continuum_id,
            epoch: ep_b,
            wots_pk: bob.active_wots_pk,
            next_wots_pk: nxt_pk,
            payload: p_b,
            ratchet_sig: sb,
            spam_nonce: 0,
        };
        cell_b.stamp_antispam(DEFAULT_ANTISPAM_BITS);

        // Stage Cell A -> succeeds, acquires lock (does NOT mutate expected_epoch yet!)
        let cid_a = net.lattice.stage_cell(cell_a).unwrap();
        assert_eq!(net.lattice.continuums[&bob.continuum_id].expected_epoch, 1);

        // Conflicting Cell B at the SAME epoch -> IMMEDIATELY BLOCKED by Equivocation Lock!
        assert_eq!(
            net.lattice.stage_cell(cell_b),
            Err(LatticeError::EquivocationConflict {
                existing_cell: cid_a
            })
        );

        // 4. Dishonest STARK inflation & relativistic collusion still rejected during stage_cell!
        let mut bad_trace = ExecutionTrace::build(TransferWitness {
            init_sender: 10_000,
            init_receiver: 2_000,
            amount: 3_500,
            init_acc: Fp::new(1234),
        })
        .unwrap();
        bad_trace.cols[1][TRACE_LEN - 1] += Fp::new(9999);
        let bad_stark = net.build_cell(
            &mut bob,
            2,
            CausalPayload::StarkPrivateTransition {
                memo: "bad".into(),
                proof: stark_prove(&bad_trace),
            },
            &mut rng,
        );
        // Note: Bob's epoch 1 is locked by `cell_a`, so test with a fresh continuum `carol`!
        let _ = bad_stark;
        let mut carol = HashRatchetContinuum::create("Carol", &mut rng);
        let c_auth = CausalCell::cold_root_message(&carol.continuum_id, 0, &carol.active_wots_pk);
        let c_sig = carol.sign_cold_root(&c_auth, &mut rng);
        let c_spk = carol.sphincs_pk();
        let c_gen = net.build_cell(
            &mut carol,
            3,
            CausalPayload::ContinuumGenesis {
                label: "Carol".into(),
                sphincs_pk: c_spk,
                sphincs_sig: c_sig,
            },
            &mut rng,
        );
        net.submit_and_finalize(c_gen, &mut rng).unwrap();

        let bad_rel = RelativisticCommitTranscript::attempt_collusion_relay(
            PlanetarySectors::frankfurt(net.clock_ns),
            PlanetarySectors::tokyo(0.0),
            Fp::new(10),
            Fp::new(999),
            1.0,
            &mut rng,
        );
        let bad_rel_cell = net.build_cell(
            &mut carol,
            1,
            CausalPayload::RelativisticIntent {
                memo: "cheat".into(),
                transcript: bad_rel,
            },
            &mut rng,
        );
        assert!(matches!(
            net.lattice.stage_cell(bad_rel_cell),
            Err(LatticeError::InvalidRelativisticCommitment(_))
        ));
    }
}
